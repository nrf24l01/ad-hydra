//! L2 semantic full-prefix HTTP/1.x parser.
//!
//! Every pass starts at byte zero and reads the accumulated prefix through a
//! bounded [`MessageReader`] window. It re-validates the start line, ordered
//! headers, body framing, trailers and entity accounting; L1 metadata is used
//! only as a cross-check or as request-method context (HEAD).
//!
//! Raw bytes are the primary artifact. Parsed fields, headers, trailers and
//! the preview are supplemental; a failure never hides the stored prefix.

use super::boundary::{BodyFraming, StartLine};
use super::headers;
use super::reader::{MessageReader, ReaderError};
use hydra_domain::capture::{
    CAPTURE_HEADER_BLOCK_MAX, CAPTURE_READ_WINDOW, CaptureDirection, HeaderField,
};
use hydra_protocol_sdk::Value;
use std::collections::BTreeMap;

/// Bounded display preview of the raw prefix.
pub const PREVIEW_BYTES: usize = 4096;
/// Bound on one chunk size line, extensions included.
const CHUNK_LINE_MAX: usize = 128;

/// Result of one complete full-prefix pass.
#[derive(Clone, Debug, PartialEq)]
pub struct FullParse {
    /// Typed decoder output. Supplemental to [`FullParse::headers`] and the raw prefix.
    pub fields: BTreeMap<String, Value>,
    /// Ordered initial header fields exactly as observed (duplicates, casing, whitespace).
    pub headers: Vec<HeaderField>,
    /// Ordered chunked trailer fields, when the pass reached them.
    pub trailers: Vec<HeaderField>,
    /// Transfer-decoded body bytes observed by this pass (chunk framing removed).
    pub entity_bytes: u64,
    /// Raw body bytes observed by this pass (chunk framing included).
    pub body_bytes_seen: u64,
    /// Declared or known body length, when available.
    pub body_length: Option<u64>,
    /// True only when this pass consumed `0..reader.len()` and framing completed.
    pub entire_parse: bool,
    /// First [`PREVIEW_BYTES`] of the raw prefix.
    pub preview: Vec<u8>,
}

/// Explicit, bounded full-prefix parse failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseFailure {
    /// A header/trailer block or reader window exceeded its contiguous bound.
    WindowLimit,
    /// The prefix ended before a complete header block, or the reader short-read.
    Incomplete,
    /// The observed bytes are syntactically invalid or disagree with the hint.
    Malformed(&'static str),
    /// The prefix is longer than `max_bytes`; exactly at the cap is allowed.
    CapExceeded,
}

impl ParseFailure {
    /// Stable reason label for capture state/reason mapping.
    pub fn reason(self) -> &'static str {
        match self {
            Self::WindowLimit => "window_limit",
            Self::Incomplete => "incomplete",
            Self::Malformed(reason) => reason,
            Self::CapExceeded => "message_cap",
        }
    }
}

/// How the caller knows the observed prefix relates to message completion.
///
/// `entire_parse` reports **framing completion**, not merely that the prefix
/// scan succeeded. The two are distinct for close-delimited framing, whose end
/// is only observable at a clean direction EOF.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ParseCompletion {
    /// The prefix may still grow; no completion was observed (a milestone pass).
    #[default]
    Open,
    /// L1 observed a clean EOF for this direction; a close-delimited body ends here.
    CleanEof,
    /// The direction was reset, timed out or shut down. The prefix is final but
    /// framing never completed, so it is never an entire parse.
    Aborted,
}

impl ParseCompletion {
    /// Stable label for diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::CleanEof => "clean_eof",
            Self::Aborted => "aborted",
        }
    }
}

/// Re-parse one message prefix from byte zero.
///
/// This is the milestone form: the prefix is treated as still open, so a
/// close-delimited pass reports `entire_parse=false`. A final pass that observed
/// a clean EOF must use [`parse_full_with_completion`] with
/// [`ParseCompletion::CleanEof`].
///
/// `start` and `framing` are L1 hints. They are cross-checked against the raw
/// bytes; the only context the parser cannot derive itself is a response to
/// `HEAD` (L1's bodyless hint), which is accepted only when the prefix ends at
/// the header block. A mismatch is never spliced silently.
pub fn parse_full(
    reader: &dyn MessageReader,
    direction: CaptureDirection,
    start: &StartLine,
    framing: BodyFraming,
    max_bytes: u64,
) -> Result<FullParse, ParseFailure> {
    parse_full_with_completion(
        reader,
        direction,
        start,
        framing,
        max_bytes,
        ParseCompletion::Open,
    )
}

/// Re-parse one message prefix from byte zero with explicit completion context.
///
/// `completion` is the only input that can make a close-delimited pass an
/// entire parse. Fixed and chunked framing report `entire_parse` from their own
/// observed terminal bytes and do not depend on it.
pub fn parse_full_with_completion(
    reader: &dyn MessageReader,
    direction: CaptureDirection,
    start: &StartLine,
    framing: BodyFraming,
    max_bytes: u64,
    completion: ParseCompletion,
) -> Result<FullParse, ParseFailure> {
    let len = reader.len();
    if len > max_bytes {
        return Err(ParseFailure::CapExceeded);
    }
    if len == 0 {
        return Err(ParseFailure::Incomplete);
    }

    let first = read_prefix_window(reader, len).map_err(reader_failure)?;
    let header_end = find_header_end(&first, len)?;
    let (parsed, header_fields, preview) = {
        let header_block = &first[..header_end];
        let parsed = headers::parse_header_block(direction, header_block)
            .map_err(ParseFailure::Malformed)?;
        let header_fields =
            headers::parse_header_fields(header_block).map_err(ParseFailure::Malformed)?;
        check_start_hint(start, &parsed.start)?;
        let preview = first[..first.len().min(PREVIEW_BYTES)].to_vec();
        (parsed, header_fields, preview)
    };
    let framing = resolve_framing(direction, framing, &parsed)?;

    let mut stream = WindowStream::new(reader, len, first, header_end);
    let body = parse_body(&mut stream, framing, &parsed, &header_fields, completion)?;
    let body_bytes_seen = len - header_end as u64;
    let fields = build_fields(direction, &parsed.start, &header_fields, &body);

    Ok(FullParse {
        fields,
        headers: header_fields,
        trailers: body.trailers,
        entity_bytes: body.entity_bytes,
        body_bytes_seen,
        body_length: body.body_length,
        entire_parse: body.entire_parse,
        preview,
    })
}

/// Read the first bounded window from offset zero.
fn read_prefix_window(reader: &dyn MessageReader, len: u64) -> Result<Vec<u8>, ReaderError> {
    let want = usize::try_from(len.min(CAPTURE_READ_WINDOW as u64)).unwrap_or(CAPTURE_READ_WINDOW);
    let mut buf = vec![0u8; want];
    let filled = fill_window(reader, 0, &mut buf)?;
    if filled == 0 && len > 0 {
        return Err(ReaderError::Unavailable);
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Fill `buf` from `offset`, looping over short reads.
fn fill_window(
    reader: &dyn MessageReader,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, ReaderError> {
    let mut filled = 0;
    while filled < buf.len() {
        let count = reader.read_at(offset + filled as u64, &mut buf[filled..])?;
        if count == 0 {
            break;
        }
        if count > buf.len() - filled {
            return Err(ReaderError::Unavailable);
        }
        filled += count;
    }
    Ok(filled)
}

fn reader_failure(error: ReaderError) -> ParseFailure {
    match error {
        ReaderError::WindowLimit => ParseFailure::WindowLimit,
        ReaderError::Unavailable => ParseFailure::Incomplete,
    }
}

/// Find the header-block terminator within the contiguous header bound.
fn find_header_end(first: &[u8], len: u64) -> Result<usize, ParseFailure> {
    let search_len = first.len().min(CAPTURE_HEADER_BLOCK_MAX);
    if let Some(position) = first[..search_len]
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
    {
        return Ok(position + 4);
    }
    let expected = usize::try_from(len.min(CAPTURE_HEADER_BLOCK_MAX as u64))
        .unwrap_or(CAPTURE_HEADER_BLOCK_MAX);
    if first.len() < expected {
        return Err(ParseFailure::Incomplete);
    }
    if first.len() >= CAPTURE_HEADER_BLOCK_MAX || len >= CAPTURE_HEADER_BLOCK_MAX as u64 {
        return Err(ParseFailure::WindowLimit);
    }
    Err(ParseFailure::Incomplete)
}

/// Cross-check the L1 start line against the bytes re-parsed from zero.
fn check_start_hint(hint: &StartLine, parsed: &StartLine) -> Result<(), ParseFailure> {
    if hint.version.is_empty() {
        // A default hint means "no context"; the parser still validates the raw start line.
        return Ok(());
    }
    if hint.version != parsed.version {
        return Err(ParseFailure::Malformed("start_mismatch"));
    }
    if !hint.message_type.is_empty() && hint.message_type != parsed.message_type {
        return Err(ParseFailure::Malformed("start_mismatch"));
    }
    if hint.method.is_some() && hint.method != parsed.method {
        return Err(ParseFailure::Malformed("start_mismatch"));
    }
    if hint.target.is_some() && hint.target != parsed.target {
        return Err(ParseFailure::Malformed("start_mismatch"));
    }
    if hint.status.is_some() && hint.status != parsed.status {
        return Err(ParseFailure::Malformed("start_mismatch"));
    }
    Ok(())
}

/// Resolve body framing from raw headers, using the L1 hint only as HEAD context.
fn resolve_framing(
    direction: CaptureDirection,
    hint: BodyFraming,
    parsed: &headers::ParsedHeaderBlock,
) -> Result<BodyFraming, ParseFailure> {
    let computed = parsed.framing;
    if computed == hint {
        return Ok(computed);
    }
    // L1 knows the request method; a bodyless response hint on a body-capable
    // status is the HEAD context. The prefix must still end at the header block.
    if direction == CaptureDirection::ServerToClient
        && hint == BodyFraming::None
        && !parsed.no_body
        && parsed.start.status.is_some_and(|status| status >= 200)
    {
        return Ok(BodyFraming::None);
    }
    Err(ParseFailure::Malformed("framing_mismatch"))
}

/// Sequential bounded window over the prefix, starting after the header block.
struct WindowStream<'a> {
    reader: &'a dyn MessageReader,
    len: u64,
    buf: Vec<u8>,
    start: u64,
    end: usize,
    pos: usize,
}

impl<'a> WindowStream<'a> {
    fn new(reader: &'a dyn MessageReader, len: u64, first: Vec<u8>, pos: usize) -> Self {
        let end = first.len();
        Self {
            reader,
            len,
            buf: first,
            start: 0,
            end,
            pos,
        }
    }

    fn absolute(&self) -> u64 {
        self.start + self.pos as u64
    }

    fn remaining(&self) -> u64 {
        self.len.saturating_sub(self.absolute())
    }

    fn ensure(&mut self) -> Result<bool, ParseFailure> {
        if self.pos < self.end {
            return Ok(true);
        }
        let next = self.start + self.end as u64;
        if next >= self.len {
            return Ok(false);
        }
        let want = usize::try_from((self.len - next).min(CAPTURE_READ_WINDOW as u64))
            .unwrap_or(CAPTURE_READ_WINDOW);
        self.buf.clear();
        self.buf.resize(want, 0);
        let count = fill_window(self.reader, next, &mut self.buf).map_err(reader_failure)?;
        if count == 0 {
            return Err(ParseFailure::Incomplete);
        }
        self.buf.truncate(count);
        self.start = next;
        self.end = count;
        self.pos = 0;
        Ok(true)
    }

    fn peek(&mut self) -> Result<Option<u8>, ParseFailure> {
        if !self.ensure()? {
            return Ok(None);
        }
        Ok(Some(self.buf[self.pos]))
    }

    fn advance(&mut self, count: usize) {
        self.pos += count;
    }

    fn take(&mut self, max: usize) -> Result<&[u8], ParseFailure> {
        if !self.ensure()? {
            return Ok(&[]);
        }
        let count = max.min(self.end - self.pos);
        let start = self.pos;
        self.pos += count;
        Ok(&self.buf[start..start + count])
    }
}

struct BodyOutcome {
    entity_bytes: u64,
    body_length: Option<u64>,
    entire_parse: bool,
    trailers: Vec<HeaderField>,
    body_text: Option<String>,
    text_truncated: bool,
}

fn parse_body(
    stream: &mut WindowStream<'_>,
    framing: BodyFraming,
    parsed: &headers::ParsedHeaderBlock,
    header_fields: &[HeaderField],
    completion: ParseCompletion,
) -> Result<BodyOutcome, ParseFailure> {
    let content_type = first_header_value(header_fields, "content-type")
        .map(str::trim)
        .unwrap_or("");
    let content_encoded = content_encoding_label(header_fields)
        .as_deref()
        .is_some_and(|label| !is_identity(label));
    // `Transfer-Encoding: <coding>, chunked` removes chunk framing only; the
    // earlier codings are still compressed, so their bytes are never text.
    let transfer_encoded = transfer_encoding_label(header_fields)
        .as_deref()
        .is_some_and(has_transfer_content_coding);
    let collect_text = is_textual(content_type) && !content_encoded && !transfer_encoded;

    match framing {
        BodyFraming::None => {
            if stream.remaining() > 0 {
                return Err(ParseFailure::Malformed("body_overrun"));
            }
            Ok(BodyOutcome {
                entity_bytes: 0,
                body_length: parsed.content_length.or(Some(0)),
                entire_parse: true,
                trailers: Vec::new(),
                body_text: None,
                text_truncated: false,
            })
        }
        BodyFraming::Fixed => {
            let declared = parsed
                .content_length
                .ok_or(ParseFailure::Malformed("invalid_content_length"))?;
            let available = stream.remaining();
            if available > declared {
                return Err(ParseFailure::Malformed("body_overrun"));
            }
            let mut entity = 0u64;
            let mut text = TextSink::new(collect_text);
            while entity < available {
                let want = (available - entity).min(CAPTURE_READ_WINDOW as u64);
                let chunk = stream.take(want as usize)?;
                if chunk.is_empty() {
                    return Err(ParseFailure::Incomplete);
                }
                entity += chunk.len() as u64;
                text.push(chunk);
            }
            Ok(BodyOutcome {
                entity_bytes: entity,
                body_length: Some(declared),
                entire_parse: available == declared,
                trailers: Vec::new(),
                body_text: text.finish(),
                text_truncated: text.truncated(entity),
            })
        }
        BodyFraming::CloseDelimited => {
            let available = stream.remaining();
            let mut entity = 0u64;
            let mut text = TextSink::new(collect_text);
            while entity < available {
                let want = (available - entity).min(CAPTURE_READ_WINDOW as u64);
                let chunk = stream.take(want as usize)?;
                if chunk.is_empty() {
                    return Err(ParseFailure::Incomplete);
                }
                entity += chunk.len() as u64;
                text.push(chunk);
            }
            Ok(BodyOutcome {
                entity_bytes: entity,
                body_length: None,
                // A close-delimited body ends only at a clean direction EOF.
                // A reset/aborted or still-growing prefix is never entire.
                entire_parse: completion == ParseCompletion::CleanEof,
                trailers: Vec::new(),
                body_text: text.finish(),
                text_truncated: text.truncated(entity),
            })
        }
        BodyFraming::Chunked => parse_chunked(stream, collect_text),
    }
}

enum Line {
    Complete(Vec<u8>),
    Partial,
}

fn read_line(
    stream: &mut WindowStream<'_>,
    max: usize,
    limit: ParseFailure,
) -> Result<Line, ParseFailure> {
    let mut line = Vec::new();
    loop {
        let Some(byte) = stream.peek()? else {
            return Ok(Line::Partial);
        };
        stream.advance(1);
        if byte == b'\n' {
            if line.last() != Some(&b'\r') {
                return Err(ParseFailure::Malformed("bare_lf"));
            }
            line.pop();
            return Ok(Line::Complete(line));
        }
        line.push(byte);
        if line.len() > max {
            return Err(limit);
        }
    }
}

enum Crlf {
    Complete,
    Partial,
}

fn read_crlf(stream: &mut WindowStream<'_>) -> Result<Crlf, ParseFailure> {
    let mut bytes = [0u8; 2];
    for slot in &mut bytes {
        let Some(byte) = stream.peek()? else {
            return Ok(Crlf::Partial);
        };
        stream.advance(1);
        *slot = byte;
    }
    if &bytes == b"\r\n" {
        Ok(Crlf::Complete)
    } else {
        Err(ParseFailure::Malformed("chunk_terminator"))
    }
}

fn parse_chunked(
    stream: &mut WindowStream<'_>,
    collect_text: bool,
) -> Result<BodyOutcome, ParseFailure> {
    let mut entity = 0u64;
    let mut text = TextSink::new(collect_text);
    loop {
        let line = read_line(
            stream,
            CHUNK_LINE_MAX,
            ParseFailure::Malformed("chunk_size"),
        )?;
        let Line::Complete(line) = line else {
            return Ok(chunked_partial(entity, &text));
        };
        let size = parse_chunk_size(&line).ok_or(ParseFailure::Malformed("chunk_size"))?;
        if size == 0 {
            let (trailers, complete) = read_trailers(stream)?;
            if !complete {
                return Ok(chunked_partial(entity, &text));
            }
            if stream.remaining() > 0 {
                return Err(ParseFailure::Malformed("body_overrun"));
            }
            return Ok(BodyOutcome {
                entity_bytes: entity,
                body_length: Some(entity),
                entire_parse: true,
                trailers,
                body_text: text.finish(),
                text_truncated: text.truncated(entity),
            });
        }
        let mut left = size;
        while left > 0 {
            let want = left.min(CAPTURE_READ_WINDOW as u64);
            let chunk = stream.take(want as usize)?;
            if chunk.is_empty() {
                return Ok(chunked_partial(entity, &text));
            }
            entity += chunk.len() as u64;
            left -= chunk.len() as u64;
            text.push(chunk);
        }
        match read_crlf(stream)? {
            Crlf::Complete => {}
            Crlf::Partial => return Ok(chunked_partial(entity, &text)),
        }
    }
}

fn chunked_partial(entity: u64, text: &TextSink) -> BodyOutcome {
    BodyOutcome {
        entity_bytes: entity,
        body_length: None,
        entire_parse: false,
        trailers: Vec::new(),
        body_text: text.finish(),
        text_truncated: text.truncated(entity),
    }
}

fn read_trailers(stream: &mut WindowStream<'_>) -> Result<(Vec<HeaderField>, bool), ParseFailure> {
    let mut block = Vec::new();
    loop {
        let line = read_line(stream, CAPTURE_HEADER_BLOCK_MAX, ParseFailure::WindowLimit)?;
        let Line::Complete(line) = line else {
            return Ok((Vec::new(), false));
        };
        if line.is_empty() {
            if block.len() + 2 > CAPTURE_HEADER_BLOCK_MAX {
                return Err(ParseFailure::WindowLimit);
            }
            block.extend_from_slice(b"\r\n");
            let trailers = headers::parse_trailer_block(&block).map_err(ParseFailure::Malformed)?;
            return Ok((trailers, true));
        }
        if block.len() + line.len() + 2 > CAPTURE_HEADER_BLOCK_MAX {
            return Err(ParseFailure::WindowLimit);
        }
        block.extend_from_slice(&line);
        block.extend_from_slice(b"\r\n");
    }
}

fn parse_chunk_size(line: &[u8]) -> Option<u64> {
    let size = line.split(|byte| *byte == b';').next()?;
    let size = std::str::from_utf8(size).ok()?;
    if size.is_empty() || !size.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(size, 16).ok()
}

struct TextSink {
    collect: bool,
    buf: Vec<u8>,
    truncated: bool,
}

impl TextSink {
    fn new(collect: bool) -> Self {
        Self {
            collect,
            buf: Vec::new(),
            truncated: false,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        if !self.collect || bytes.is_empty() {
            return;
        }
        if self.buf.len() >= PREVIEW_BYTES {
            self.truncated = true;
            return;
        }
        let take = (PREVIEW_BYTES - self.buf.len()).min(bytes.len());
        self.buf.extend_from_slice(&bytes[..take]);
        if take < bytes.len() {
            self.truncated = true;
        }
    }

    fn finish(&self) -> Option<String> {
        if !self.collect || self.buf.is_empty() {
            return None;
        }
        utf8_prefix(&self.buf)
    }

    fn truncated(&self, entity: u64) -> bool {
        self.truncated || entity > PREVIEW_BYTES as u64
    }
}

fn utf8_prefix(bytes: &[u8]) -> Option<String> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Some(text.to_owned()),
        Err(error) if error.valid_up_to() > 0 => {
            Some(String::from_utf8_lossy(&bytes[..error.valid_up_to()]).into_owned())
        }
        Err(_) => None,
    }
}

fn first_header_value<'a>(headers: &'a [HeaderField], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.as_str())
}

fn last_header_value<'a>(headers: &'a [HeaderField], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .rev()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.as_str())
}

fn content_encoding_label(headers: &[HeaderField]) -> Option<String> {
    let labels: Vec<&str> = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-encoding"))
        .map(|header| header.value.trim())
        .filter(|value| !value.is_empty())
        .collect();
    if labels.is_empty() {
        None
    } else {
        Some(labels.join(", "))
    }
}

fn transfer_encoding_label(headers: &[HeaderField]) -> Option<String> {
    let labels: Vec<&str> = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("transfer-encoding"))
        .map(|header| header.value.trim())
        .filter(|value| !value.is_empty())
        .collect();
    if labels.is_empty() {
        None
    } else {
        Some(labels.join(", "))
    }
}

/// True when any coding before the final `chunked` is not `identity`.
///
/// L1 accepts `Transfer-Encoding: gzip, chunked` and removes only chunk
/// framing; the entity is still transfer-coded and must never be shown as text.
fn has_transfer_content_coding(label: &str) -> bool {
    let mut tokens: Vec<&str> = label
        .split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .collect();
    if tokens
        .last()
        .is_some_and(|last| last.eq_ignore_ascii_case("chunked"))
    {
        tokens.pop();
    }
    tokens
        .iter()
        .any(|token| !token.eq_ignore_ascii_case("identity"))
}

fn is_identity(label: &str) -> bool {
    label
        .split(',')
        .all(|token| token.trim().eq_ignore_ascii_case("identity"))
}

fn is_textual(content_type: &str) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media.starts_with("text/")
        || media == "application/json"
        || media.ends_with("+json")
        || media == "application/xml"
        || media.ends_with("+xml")
}

fn build_fields(
    direction: CaptureDirection,
    start: &StartLine,
    headers: &[HeaderField],
    body: &BodyOutcome,
) -> BTreeMap<String, Value> {
    let mut fields = BTreeMap::new();
    if direction == CaptureDirection::ClientToServer {
        if let Some(method) = &start.method {
            fields.insert("http.method".to_owned(), Value::String(method.clone()));
        }
        if let Some(target) = &start.target {
            fields.insert("http.path".to_owned(), Value::String(target.clone()));
        }
        if let Some(agent) = last_header_value(headers, "user-agent") {
            fields.insert(
                "http.user_agent".to_owned(),
                Value::String(agent.trim().to_owned()),
            );
        }
    } else {
        if let Some(status) = start.status {
            fields.insert(
                "http.status_code".to_owned(),
                Value::Unsigned(u64::from(status)),
            );
        }
        fields.insert(
            "http.reason".to_owned(),
            Value::String(start.reason.clone().unwrap_or_default()),
        );
    }
    fields.insert(
        "http.headers".to_owned(),
        Value::List(header_values(headers)),
    );
    if !body.trailers.is_empty() {
        fields.insert(
            "http.trailers".to_owned(),
            Value::List(header_values(&body.trailers)),
        );
    }
    fields.insert(
        "http.body_length".to_owned(),
        Value::Unsigned(body.entity_bytes),
    );
    if let Some(content_type) = first_header_value(headers, "content-type") {
        fields.insert(
            "http.content_type".to_owned(),
            Value::String(content_type.trim().to_owned()),
        );
    }
    if let Some(encoding) = content_encoding_label(headers) {
        fields.insert("http.content_encoding".to_owned(), Value::String(encoding));
    }
    if let Some(transfer) = transfer_encoding_label(headers) {
        fields.insert("http.transfer_encoding".to_owned(), Value::String(transfer));
    }
    if let Some(text) = &body.body_text {
        fields.insert("http.body_text".to_owned(), Value::String(text.clone()));
    }
    fields.insert(
        "http.body_preview_truncated".to_owned(),
        Value::Bool(body.text_truncated || body.entity_bytes > PREVIEW_BYTES as u64),
    );
    fields
}

fn header_values(headers: &[HeaderField]) -> Vec<Value> {
    headers
        .iter()
        .map(|header| {
            let mut object = BTreeMap::new();
            object.insert("name".to_owned(), Value::String(header.name.clone()));
            object.insert("value".to_owned(), Value::String(header.value.clone()));
            Value::Object(object)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_stream::reader::ReaderError;
    use hydra_domain::capture::MAX_MESSAGE_BYTES;
    use std::cell::RefCell;

    const CAP: u64 = MAX_MESSAGE_BYTES;

    fn response_start() -> StartLine {
        StartLine {
            method: None,
            target: None,
            version: "HTTP/1.1".to_owned(),
            status: Some(200),
            reason: Some("OK".to_owned()),
            message_type: "response",
        }
    }

    fn created_start() -> StartLine {
        StartLine {
            status: Some(201),
            reason: Some("Created".to_owned()),
            ..response_start()
        }
    }

    fn informational_start() -> StartLine {
        StartLine {
            status: Some(100),
            reason: Some("Continue".to_owned()),
            message_type: "informational",
            ..response_start()
        }
    }

    fn no_content_start() -> StartLine {
        StartLine {
            status: Some(204),
            reason: Some("No Content".to_owned()),
            ..response_start()
        }
    }

    fn not_modified_start() -> StartLine {
        StartLine {
            status: Some(304),
            reason: Some("Not Modified".to_owned()),
            ..response_start()
        }
    }

    fn request_start(method: &str, target: &str) -> StartLine {
        StartLine {
            method: Some(method.to_owned()),
            target: Some(target.to_owned()),
            version: "HTTP/1.1".to_owned(),
            status: None,
            reason: None,
            message_type: "request",
        }
    }

    fn fixed_response(body: &[u8]) -> Vec<u8> {
        fixed_response_with_headers(body, &[])
    }

    fn fixed_response_with_headers(body: &[u8], extra_headers: &[&str]) -> Vec<u8> {
        let mut wire =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n", body.len()).into_bytes();
        for header in extra_headers {
            wire.extend_from_slice(header.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(body);
        wire
    }

    fn chunked_response(chunks: &[&[u8]], trailers: &[&str]) -> Vec<u8> {
        let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for chunk in chunks {
            wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n");
        for trailer in trailers {
            wire.extend_from_slice(trailer.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"\r\n");
        wire
    }

    fn header_end(wire: &[u8]) -> usize {
        wire.windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("header terminator")
            + 4
    }

    struct SliceReader<'a> {
        bytes: &'a [u8],
    }

    impl<'a> SliceReader<'a> {
        fn new(bytes: &'a [u8]) -> Self {
            Self { bytes }
        }
    }

    impl MessageReader for SliceReader<'_> {
        fn len(&self) -> u64 {
            self.bytes.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReaderError> {
            self.bytes.read_at(offset, buf)
        }
    }

    struct CountingReader<'a> {
        bytes: &'a [u8],
        reads: RefCell<Vec<(u64, usize)>>,
    }

    impl<'a> CountingReader<'a> {
        fn new(bytes: &'a [u8]) -> Self {
            Self {
                bytes,
                reads: RefCell::new(Vec::new()),
            }
        }

        fn reads(&self) -> Vec<(u64, usize)> {
            self.reads.borrow().clone()
        }
    }

    impl MessageReader for CountingReader<'_> {
        fn len(&self) -> u64 {
            self.bytes.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReaderError> {
            let count = self.bytes.read_at(offset, buf)?;
            self.reads.borrow_mut().push((offset, count));
            Ok(count)
        }
    }

    struct WindowLimitedReader<'a> {
        bytes: &'a [u8],
        limit: u64,
    }

    impl MessageReader for WindowLimitedReader<'_> {
        fn len(&self) -> u64 {
            self.bytes.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReaderError> {
            if offset >= self.limit {
                return Err(ReaderError::WindowLimit);
            }
            let max =
                usize::try_from((self.limit - offset).min(buf.len() as u64)).unwrap_or(buf.len());
            let Ok(start) = usize::try_from(offset) else {
                return Ok(0);
            };
            if start >= self.bytes.len() {
                return Ok(0);
            }
            let count = max.min(self.bytes.len() - start);
            buf[..count].copy_from_slice(&self.bytes[start..start + count]);
            Ok(count)
        }
    }

    struct ShortReader<'a> {
        bytes: &'a [u8],
        available: u64,
    }

    impl MessageReader for ShortReader<'_> {
        fn len(&self) -> u64 {
            self.bytes.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReaderError> {
            if offset >= self.available {
                return Ok(0);
            }
            let max = usize::try_from((self.available - offset).min(buf.len() as u64))
                .unwrap_or(buf.len());
            let Ok(start) = usize::try_from(offset) else {
                return Ok(0);
            };
            if start >= self.bytes.len() {
                return Ok(0);
            }
            let count = max.min(self.bytes.len() - start);
            buf[..count].copy_from_slice(&self.bytes[start..start + count]);
            Ok(count)
        }
    }

    struct FailingReader {
        len: u64,
    }

    impl MessageReader for FailingReader {
        fn len(&self) -> u64 {
            self.len
        }

        fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, ReaderError> {
            Err(ReaderError::Unavailable)
        }
    }

    #[test]
    fn full_prefix_reparses_large_response_from_zero() {
        let body = vec![b'x'; 300_000];
        let wire = fixed_response(&body);
        let reader = SliceReader::new(&wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Fixed,
            CAP,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        assert_eq!(parsed.body_bytes_seen, 300_000);
        assert_eq!(parsed.entity_bytes, 300_000);
        assert_eq!(parsed.body_length, Some(300_000));
        assert_eq!(parsed.fields["http.status_code"], Value::Unsigned(200));
        assert_eq!(parsed.preview.len(), PREVIEW_BYTES);
        assert_eq!(parsed.preview.as_slice(), &wire[..PREVIEW_BYTES]);
    }

    #[test]
    fn full_parse_reads_every_byte_from_zero_in_bounded_windows() {
        let body = vec![b'y'; 300_000];
        let wire = fixed_response(&body);
        let reader = CountingReader::new(&wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Fixed,
            CAP,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        let reads = reader.reads();
        assert_eq!(reads.first().map(|(offset, _)| *offset), Some(0));
        let mut expected = 0u64;
        for &(offset, count) in &reads {
            assert_eq!(offset, expected, "reads must be sequential from zero");
            assert!(count <= CAPTURE_READ_WINDOW, "window must stay bounded");
            expected += count as u64;
        }
        assert_eq!(expected, wire.len() as u64);
        assert!(reads.len() > 1, "a large message must use several windows");
    }

    #[test]
    fn window_limit_is_explicit_not_silent() {
        let body = vec![b'z'; 100_000];
        let wire = fixed_response(&body);
        let reader = WindowLimitedReader {
            bytes: &wire,
            limit: CAPTURE_READ_WINDOW as u64,
        };
        let failure = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Fixed,
            CAP,
        )
        .unwrap_err();
        assert_eq!(failure, ParseFailure::WindowLimit);
        assert_eq!(failure.reason(), "window_limit");
    }

    #[test]
    fn incomplete_header_prefix_is_explicit() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n";
        let reader = SliceReader::new(wire);
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::Fixed,
                CAP,
            ),
            Err(ParseFailure::Incomplete)
        );
    }

    #[test]
    fn zero_length_prefix_is_incomplete() {
        let wire: &[u8] = &[];
        let reader = SliceReader::new(wire);
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::Fixed,
                CAP,
            ),
            Err(ParseFailure::Incomplete)
        );
    }

    #[test]
    fn reader_shortfall_is_incomplete() {
        let wire = fixed_response(b"hello");
        let reader = ShortReader {
            bytes: &wire,
            available: 10,
        };
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::Fixed,
                CAP,
            ),
            Err(ParseFailure::Incomplete)
        );
    }

    #[test]
    fn reader_failure_is_incomplete() {
        let reader = FailingReader { len: 100 };
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::Fixed,
                CAP,
            ),
            Err(ParseFailure::Incomplete)
        );
    }

    #[test]
    fn partial_fixed_body_reports_partial_fields_and_entire_parse_false() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Fixed,
            CAP,
        )
        .unwrap();
        assert!(!parsed.entire_parse);
        assert_eq!(parsed.body_bytes_seen, 3);
        assert_eq!(parsed.entity_bytes, 3);
        assert_eq!(parsed.body_length, Some(100));
        assert_eq!(parsed.fields["http.status_code"], Value::Unsigned(200));
    }

    #[test]
    fn fixed_body_overrun_is_malformed() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcd";
        let reader = SliceReader::new(wire);
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::Fixed,
                CAP,
            ),
            Err(ParseFailure::Malformed("body_overrun"))
        );
    }

    #[test]
    fn chunked_response_counts_entity_bytes_and_trailers() {
        let wire = chunked_response(&[b"hello", b" world"], &["X-Sum:  abc  ", "X-Sum: second"]);
        let reader = SliceReader::new(&wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Chunked,
            CAP,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        assert_eq!(parsed.entity_bytes, 11);
        assert_eq!(
            parsed.body_bytes_seen,
            (wire.len() - header_end(&wire)) as u64
        );
        assert_eq!(parsed.body_length, Some(11));
        assert_eq!(
            parsed.trailers,
            vec![
                HeaderField {
                    name: "X-Sum".to_owned(),
                    value: "  abc  ".to_owned(),
                },
                HeaderField {
                    name: "X-Sum".to_owned(),
                    value: " second".to_owned(),
                },
            ]
        );
        assert_eq!(parsed.fields["http.body_length"], Value::Unsigned(11));
    }

    #[test]
    fn partial_chunked_body_is_partial_and_counts_seen_entity_bytes() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Chunked,
            CAP,
        )
        .unwrap();
        assert!(!parsed.entire_parse);
        assert_eq!(parsed.entity_bytes, 3);
        assert_eq!(
            parsed.body_bytes_seen,
            (wire.len() - header_end(wire)) as u64
        );
        assert_eq!(parsed.body_length, None);
        assert!(parsed.trailers.is_empty());
    }

    #[test]
    fn chunked_body_and_trailers_cross_window_boundaries() {
        let chunk = vec![b'q'; 70_000];
        let wire = chunked_response(&[&chunk], &["X-Tail: value"]);
        let reader = CountingReader::new(&wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Chunked,
            CAP,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        assert_eq!(parsed.entity_bytes, 70_000);
        assert_eq!(parsed.trailers.len(), 1);
        assert_eq!(parsed.trailers[0].name, "X-Tail");
        let reads = reader.reads();
        assert!(reads.len() > 1, "the body must cross a window boundary");
        assert_eq!(
            reads.iter().map(|(_, count)| *count as u64).sum::<u64>(),
            wire.len() as u64
        );
    }

    #[test]
    fn chunk_extensions_and_uppercase_hex_are_accepted() {
        let wire =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nA;foo=bar\r\n0123456789\r\n0\r\n\r\n";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Chunked,
            CAP,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        assert_eq!(parsed.entity_bytes, 10);
    }

    #[test]
    fn malformed_chunk_size_is_explicit() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n";
        let reader = SliceReader::new(wire);
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::Chunked,
                CAP,
            ),
            Err(ParseFailure::Malformed("chunk_size"))
        );
    }

    #[test]
    fn chunk_terminator_mismatch_is_explicit() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n";
        let reader = SliceReader::new(wire);
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::Chunked,
                CAP,
            ),
            Err(ParseFailure::Malformed("chunk_terminator"))
        );
    }

    #[test]
    fn chunked_body_overrun_is_malformed() {
        let mut wire = chunked_response(&[b"hello"], &[]);
        wire.extend_from_slice(b"junk");
        let reader = SliceReader::new(&wire);
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::Chunked,
                CAP,
            ),
            Err(ParseFailure::Malformed("body_overrun"))
        );
    }

    #[test]
    fn header_block_over_window_is_window_limit() {
        let wire = format!(
            "HTTP/1.1 200 OK\r\nX-Big: {}\r\nContent-Length: 0\r\n\r\n",
            "a".repeat(CAPTURE_HEADER_BLOCK_MAX + 1024)
        );
        let reader = SliceReader::new(wire.as_bytes());
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::None,
                CAP,
            ),
            Err(ParseFailure::WindowLimit)
        );
    }

    #[test]
    fn trailer_block_over_window_is_window_limit() {
        let wire = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Big: {}\r\n\r\n",
            "a".repeat(CAPTURE_HEADER_BLOCK_MAX + 1024)
        );
        let reader = SliceReader::new(wire.as_bytes());
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::Chunked,
                CAP,
            ),
            Err(ParseFailure::WindowLimit)
        );
    }

    #[test]
    fn trailer_block_with_final_crlf_over_window_is_window_limit() {
        // A field line that fills the block exactly still needs the final CRLF;
        // that last two-byte line must also respect the 16 KiB block bound.
        let value_len = CAPTURE_HEADER_BLOCK_MAX - 3 - 2;
        let wire = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: {}\r\n\r\n",
            "a".repeat(value_len)
        );
        let reader = SliceReader::new(wire.as_bytes());
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::Chunked,
                CAP,
            ),
            Err(ParseFailure::WindowLimit)
        );
    }

    #[test]
    fn head_response_has_no_body_even_with_content_length() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::None,
            CAP,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        assert_eq!(parsed.body_bytes_seen, 0);
        assert_eq!(parsed.entity_bytes, 0);
        assert_eq!(parsed.body_length, Some(100));
        // The typed body-length field reports the observed entity, never a
        // declared length that was not sent.
        assert_eq!(parsed.fields["http.body_length"], Value::Unsigned(0));
    }

    #[test]
    fn head_response_with_body_bytes_is_rejected() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nbody";
        let reader = SliceReader::new(wire);
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::None,
                CAP,
            ),
            Err(ParseFailure::Malformed("body_overrun"))
        );
    }

    #[test]
    fn informational_response_is_bodyless() {
        let wire = b"HTTP/1.1 100 Continue\r\n\r\n";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &informational_start(),
            BodyFraming::None,
            CAP,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        assert_eq!(parsed.fields["http.status_code"], Value::Unsigned(100));
        assert_eq!(
            parsed.fields["http.reason"],
            Value::String("Continue".to_owned())
        );
        assert_eq!(parsed.body_bytes_seen, 0);
    }

    #[test]
    fn no_content_and_not_modified_are_bodyless() {
        for (wire, start) in [
            (
                b"HTTP/1.1 204 No Content\r\n\r\n".as_slice(),
                no_content_start(),
            ),
            (
                b"HTTP/1.1 304 Not Modified\r\n\r\n".as_slice(),
                not_modified_start(),
            ),
        ] {
            let reader = SliceReader::new(wire);
            let parsed = parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &start,
                BodyFraming::None,
                CAP,
            )
            .unwrap();
            assert!(parsed.entire_parse);
            assert_eq!(parsed.body_bytes_seen, 0);
            assert_eq!(parsed.body_length, Some(0));
        }
    }

    #[test]
    fn close_delimited_partial_prefix_is_not_an_entire_parse() {
        let wire = b"HTTP/1.1 200 OK\r\n\r\nhello";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::CloseDelimited,
            CAP,
        )
        .unwrap();
        // An open prefix may still grow: framing is not complete, so this pass
        // must never claim an entire parse.
        assert!(!parsed.entire_parse);
        assert_eq!(parsed.body_bytes_seen, 5);
        assert_eq!(parsed.entity_bytes, 5);
        assert_eq!(parsed.body_length, None);
        assert_eq!(parsed.fields["http.body_length"], Value::Unsigned(5));
    }

    #[test]
    fn close_delimited_is_entire_only_with_a_clean_eof_completion() {
        let wire = b"HTTP/1.1 200 OK\r\n\r\nhello";
        let reader = SliceReader::new(wire);
        let parsed = parse_full_with_completion(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::CloseDelimited,
            CAP,
            ParseCompletion::CleanEof,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        assert_eq!(parsed.body_bytes_seen, 5);
        assert_eq!(parsed.entity_bytes, 5);
        assert_eq!(parsed.body_length, None);
        assert_eq!(parsed.fields["http.body_length"], Value::Unsigned(5));
    }

    #[test]
    fn reset_close_delimited_prefix_is_never_entire() {
        let wire = b"HTTP/1.1 200 OK\r\n\r\nhello";
        let reader = SliceReader::new(wire);
        let parsed = parse_full_with_completion(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::CloseDelimited,
            CAP,
            ParseCompletion::Aborted,
        )
        .unwrap();
        assert!(!parsed.entire_parse);
        // Raw visibility and accounting are independent of framing completion.
        assert_eq!(parsed.body_bytes_seen, 5);
        assert_eq!(parsed.entity_bytes, 5);
        assert_eq!(parsed.preview, wire);
    }

    #[test]
    fn fixed_body_completed_before_a_reset_stays_entire() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        let reader = SliceReader::new(wire);
        let parsed = parse_full_with_completion(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Fixed,
            CAP,
            ParseCompletion::Aborted,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        assert_eq!(parsed.entity_bytes, 2);
    }

    #[test]
    fn compressed_content_label_does_not_emit_body_text() {
        let wire = fixed_response_with_headers(
            b"hello",
            &["Content-Type: text/plain", "Content-Encoding: gzip"],
        );
        let reader = SliceReader::new(&wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Fixed,
            CAP,
        )
        .unwrap();
        assert_eq!(
            parsed.fields["http.content_encoding"],
            Value::String("gzip".to_owned())
        );
        assert!(!parsed.fields.contains_key("http.body_text"));
        assert!(
            parsed
                .headers
                .iter()
                .any(|header| header.name == "Content-Encoding" && header.value == " gzip")
        );
    }

    #[test]
    fn deflate_chunked_body_is_dechunked_but_never_rendered_as_text() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: deflate, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Chunked,
            CAP,
        )
        .unwrap();
        // Chunk framing is removed and counted, but the entity is still coded.
        assert!(parsed.entire_parse);
        assert_eq!(parsed.entity_bytes, 5);
        assert_eq!(
            parsed.fields["http.transfer_encoding"],
            Value::String("deflate, chunked".to_owned())
        );
        assert!(!parsed.fields.contains_key("http.body_text"));
        // The raw prefix stays visible and exact.
        assert_eq!(parsed.preview, wire);
    }

    #[test]
    fn gzip_chunked_body_is_dechunked_but_never_rendered_as_text() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Chunked,
            CAP,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        assert_eq!(parsed.entity_bytes, 5);
        assert_eq!(
            parsed.fields["http.transfer_encoding"],
            Value::String("gzip, chunked".to_owned())
        );
        assert!(!parsed.fields.contains_key("http.body_text"));
    }

    #[test]
    fn identity_chunked_body_still_emits_bounded_text() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: identity, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Chunked,
            CAP,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        assert_eq!(
            parsed.fields["http.body_text"],
            Value::String("hello".to_owned())
        );
        assert_eq!(
            parsed.fields["http.transfer_encoding"],
            Value::String("identity, chunked".to_owned())
        );
    }

    #[test]
    fn chunked_only_transfer_encoding_is_labeled_but_not_treated_as_compressed() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Chunked,
            CAP,
        )
        .unwrap();
        assert_eq!(
            parsed.fields["http.transfer_encoding"],
            Value::String("chunked".to_owned())
        );
        assert_eq!(
            parsed.fields["http.body_text"],
            Value::String("hello".to_owned())
        );
    }

    #[test]
    fn content_encoding_plus_transfer_coding_stays_non_textual() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: br\r\nTransfer-Encoding: deflate, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Chunked,
            CAP,
        )
        .unwrap();
        assert!(!parsed.fields.contains_key("http.body_text"));
        assert_eq!(
            parsed.fields["http.content_encoding"],
            Value::String("br".to_owned())
        );
        assert_eq!(
            parsed.fields["http.transfer_encoding"],
            Value::String("deflate, chunked".to_owned())
        );
    }

    #[test]
    fn uncompressed_text_body_emits_bounded_body_text() {
        let body = vec![b'a'; 5000];
        let wire = fixed_response_with_headers(&body, &["Content-Type: text/plain"]);
        let reader = SliceReader::new(&wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Fixed,
            CAP,
        )
        .unwrap();
        let Value::String(text) = &parsed.fields["http.body_text"] else {
            panic!("body text must be a string");
        };
        assert_eq!(text.len(), PREVIEW_BYTES);
        assert_eq!(
            parsed.fields["http.body_preview_truncated"],
            Value::Bool(true)
        );
    }

    #[test]
    fn header_order_casing_and_whitespace_are_preserved() {
        let wire = b"GET /p HTTP/1.1\r\nX-Foo:  Bar  \r\nx-foo: baz\r\nHost: x\r\n\r\n";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ClientToServer,
            &request_start("GET", "/p"),
            BodyFraming::None,
            CAP,
        )
        .unwrap();
        assert_eq!(
            parsed.headers,
            vec![
                HeaderField {
                    name: "X-Foo".to_owned(),
                    value: "  Bar  ".to_owned(),
                },
                HeaderField {
                    name: "x-foo".to_owned(),
                    value: " baz".to_owned(),
                },
                HeaderField {
                    name: "Host".to_owned(),
                    value: " x".to_owned(),
                },
            ]
        );
        let Value::List(fields) = &parsed.fields["http.headers"] else {
            panic!("headers must be a list");
        };
        assert_eq!(fields.len(), 3);
        let Value::Object(first) = &fields[0] else {
            panic!("header must be an object");
        };
        assert_eq!(first["name"], Value::String("X-Foo".to_owned()));
        assert_eq!(first["value"], Value::String("  Bar  ".to_owned()));
    }

    #[test]
    fn obs_text_header_value_is_preserved_lossy() {
        let wire = b"GET / HTTP/1.1\r\nX-Obs: caf\xe9\r\n\r\n";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ClientToServer,
            &request_start("GET", "/"),
            BodyFraming::None,
            CAP,
        )
        .unwrap();
        assert_eq!(parsed.headers.len(), 1);
        assert_eq!(parsed.headers[0].name, "X-Obs");
        assert_eq!(parsed.headers[0].value, " caf\u{fffd}");
    }

    #[test]
    fn start_line_hint_mismatch_is_explicit() {
        let wire = b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n";
        let reader = SliceReader::new(wire);
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::None,
                CAP,
            ),
            Err(ParseFailure::Malformed("start_mismatch"))
        );
        // The parsed start is still available to a caller that ignores the hint.
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &created_start(),
            BodyFraming::None,
            CAP,
        )
        .unwrap();
        assert_eq!(parsed.fields["http.status_code"], Value::Unsigned(201));
    }

    #[test]
    fn framing_hint_mismatch_is_explicit() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let reader = SliceReader::new(wire);
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::Fixed,
                CAP,
            ),
            Err(ParseFailure::Malformed("framing_mismatch"))
        );
    }

    #[test]
    fn request_parse_reports_method_path_and_body() {
        let wire = b"POST /x HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";
        let reader = SliceReader::new(wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ClientToServer,
            &request_start("POST", "/x"),
            BodyFraming::Fixed,
            CAP,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        assert_eq!(
            parsed.fields["http.method"],
            Value::String("POST".to_owned())
        );
        assert_eq!(parsed.fields["http.path"], Value::String("/x".to_owned()));
        assert_eq!(parsed.body_bytes_seen, 3);
        assert_eq!(parsed.entity_bytes, 3);
    }

    #[test]
    fn cap_is_inclusive_and_oversize_is_explicit() {
        let mut body_len = CAP.saturating_sub(64);
        loop {
            let header_len =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\n\r\n").len() as u64;
            let candidate = CAP.saturating_sub(header_len);
            if candidate == body_len {
                break;
            }
            body_len = candidate;
        }
        let wire = fixed_response(&vec![b'x'; body_len as usize]);
        assert_eq!(wire.len() as u64, CAP);
        let reader = SliceReader::new(&wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Fixed,
            CAP,
        )
        .unwrap();
        assert!(parsed.entire_parse);
        assert_eq!(parsed.body_bytes_seen, body_len);
        assert_eq!(parsed.preview.len(), PREVIEW_BYTES);

        let oversize = vec![b'x'; (CAP + 1) as usize];
        let reader = SliceReader::new(&oversize);
        assert_eq!(
            parse_full(
                &reader,
                CaptureDirection::ServerToClient,
                &response_start(),
                BodyFraming::Fixed,
                CAP,
            ),
            Err(ParseFailure::CapExceeded)
        );
    }

    #[test]
    fn preview_is_short_when_the_prefix_is_short() {
        let wire = fixed_response(b"hi");
        let reader = SliceReader::new(&wire);
        let parsed = parse_full(
            &reader,
            CaptureDirection::ServerToClient,
            &response_start(),
            BodyFraming::Fixed,
            CAP,
        )
        .unwrap();
        assert_eq!(parsed.preview, wire);
    }
}
