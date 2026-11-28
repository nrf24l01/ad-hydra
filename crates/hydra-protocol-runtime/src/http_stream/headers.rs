//! One-shot header-block validation and ordered raw-field scanning.
//!
//! The completed header block is validated once with `httparse` and scanned
//! once for ordered `{name, value}` fields exactly as observed. `httparse` is
//! never used as the storage representation. Any disagreement or smuggling
//! shape becomes a bounded `opaque` reason; no normalized view is invented.

use super::{BodyFraming, StartLine};
use super::{FIELD_VALUE_MAX, TARGET_MAX};
use hydra_domain::capture::{
    CAPTURE_HEADER_BLOCK_MAX, CAPTURE_HEADER_FIELDS_MAX, CaptureDirection, HeaderField,
};

/// Result of validating one complete request/response header block.
pub(crate) struct ParsedHeaderBlock {
    pub start: StartLine,
    pub framing: BodyFraming,
    pub content_length: Option<u64>,
    /// The request/response advertised `Upgrade`.
    pub upgrade: bool,
    /// The request method is CONNECT.
    pub connect: bool,
    /// The response status forbids a body (1xx/204/304).
    pub no_body: bool,
}

/// One ordered field as observed in the raw block. Header validation borrows
/// these slices; only trailers are materialized as owned fields. Values stay
/// raw bytes because obs-text (0x80–0xFF) is legal in field values
/// (RFC 9110 §5.5); only names are guaranteed ASCII tokens.
struct RawField<'a> {
    name: &'a str,
    value: &'a [u8],
}

pub(crate) fn parse_header_block(
    direction: CaptureDirection,
    block: &[u8],
) -> Result<ParsedHeaderBlock, &'static str> {
    if block.len() > CAPTURE_HEADER_BLOCK_MAX {
        return Err("header_limit");
    }
    // Cleartext HTTP/2 connection preface: no semantic HTTP/1.x framing.
    if block.starts_with(b"PRI * HTTP/2.0\r\n\r\n") {
        return Err("http2_passthrough");
    }

    let start_line_end = block
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or("header_syntax")?;
    let fields = scan_fields(block, start_line_end + 2, "header_limit", "header_syntax")?;

    let mut content_lengths = Vec::new();
    let mut transfer_encodings = Vec::new();
    let mut upgrade = false;
    let mut h2c = false;
    for field in &fields {
        if field.name.eq_ignore_ascii_case("content-length") {
            content_lengths.push(field.value.trim_ascii());
        } else if field.name.eq_ignore_ascii_case("transfer-encoding") {
            transfer_encodings.push(field.value.trim_ascii());
        } else if field.name.eq_ignore_ascii_case("upgrade") {
            upgrade = true;
            if field
                .value
                .split(|byte| *byte == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"h2c"))
            {
                h2c = true;
            }
        }
    }
    if h2c {
        return Err("http2_passthrough");
    }

    // Reject ambiguity; never guess a framing.
    if !content_lengths.is_empty() && !transfer_encodings.is_empty() {
        return Err("conflicting_framing");
    }
    if content_lengths.len() > 1 {
        return Err("conflicting_content_length");
    }
    let content_length = match content_lengths.first() {
        Some(value) => {
            if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return Err("invalid_content_length");
            }
            let digits = std::str::from_utf8(value).map_err(|_| "invalid_content_length")?;
            Some(
                digits
                    .parse::<u64>()
                    .map_err(|_| "invalid_content_length")?,
            )
        }
        None => None,
    };
    let chunked = if transfer_encodings.is_empty() {
        false
    } else {
        // `chunked` must be the final coding. Earlier codings are allowed but
        // are not content-decoded here; L1 only removes chunk framing.
        if transfer_encodings.len() > 1 {
            return Err("unsupported_transfer_encoding");
        }
        let tokens: Vec<&[u8]> = transfer_encodings[0]
            .split(|byte| *byte == b',')
            .map(<[u8]>::trim_ascii)
            .collect();
        if tokens.is_empty() || tokens.iter().any(|token| token.is_empty()) {
            return Err("unsupported_transfer_encoding");
        }
        let last = tokens[tokens.len() - 1];
        if !last.eq_ignore_ascii_case(b"chunked")
            || tokens[..tokens.len() - 1]
                .iter()
                .any(|token| token.eq_ignore_ascii_case(b"chunked"))
        {
            return Err("unsupported_transfer_encoding");
        }
        true
    };

    let mut headers = [httparse::EMPTY_HEADER; CAPTURE_HEADER_FIELDS_MAX];
    match direction {
        CaptureDirection::ClientToServer => {
            let mut request = httparse::Request::new(&mut headers);
            match request.parse(block).map_err(httparse_reason)? {
                httparse::Status::Complete(consumed) if consumed == block.len() => {}
                _ => return Err("header_syntax"),
            }
            if request.headers.len() != fields.len() {
                return Err("header_syntax");
            }
            for (parsed, raw) in request.headers.iter().zip(fields.iter()) {
                if parsed.name != raw.name {
                    return Err("header_syntax");
                }
            }
            let method = request.method.ok_or("header_syntax")?;
            let target = request.path.ok_or("header_syntax")?;
            if method.is_empty() {
                return Err("header_syntax");
            }
            if target.is_empty() {
                return Err("header_syntax");
            }
            if target.len() > TARGET_MAX {
                return Err("header_limit");
            }
            if target.bytes().any(|byte| byte <= 0x20 || byte == 0x7f) {
                return Err("header_syntax");
            }
            let version = version_string(request.version)?;
            let connect = method.eq_ignore_ascii_case("CONNECT");
            let framing = if connect {
                // A CONNECT request ends at its headers; post-request bytes are
                // tunnel payload until the response says otherwise.
                BodyFraming::None
            } else if chunked {
                BodyFraming::Chunked
            } else if content_length.is_some_and(|length| length > 0) {
                BodyFraming::Fixed
            } else {
                BodyFraming::None
            };
            Ok(ParsedHeaderBlock {
                start: StartLine {
                    method: Some(method.to_owned()),
                    target: Some(target.to_owned()),
                    version,
                    status: None,
                    reason: None,
                    message_type: "request",
                },
                framing,
                content_length,
                upgrade,
                connect,
                no_body: false,
            })
        }
        CaptureDirection::ServerToClient => {
            let mut response = httparse::Response::new(&mut headers);
            match response.parse(block).map_err(httparse_reason)? {
                httparse::Status::Complete(consumed) if consumed == block.len() => {}
                _ => return Err("header_syntax"),
            }
            if response.headers.len() != fields.len() {
                return Err("header_syntax");
            }
            for (parsed, raw) in response.headers.iter().zip(fields.iter()) {
                if parsed.name != raw.name {
                    return Err("header_syntax");
                }
            }
            let status = response.code.ok_or("header_syntax")?;
            if !(100..=599).contains(&status) {
                return Err("header_syntax");
            }
            let reason = response.reason.map(str::to_owned);
            if let Some(reason) = &reason
                && reason
                    .bytes()
                    .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
            {
                return Err("header_syntax");
            }
            let version = version_string(response.version)?;
            let no_body = status < 200 || status == 204 || status == 304;
            let framing = if no_body {
                BodyFraming::None
            } else if chunked {
                BodyFraming::Chunked
            } else if content_length.is_some_and(|length| length > 0) {
                BodyFraming::Fixed
            } else if content_length.is_some() {
                BodyFraming::None
            } else {
                BodyFraming::CloseDelimited
            };
            Ok(ParsedHeaderBlock {
                start: StartLine {
                    method: None,
                    target: None,
                    version,
                    status: Some(status),
                    reason,
                    message_type: if status < 200 {
                        "informational"
                    } else {
                        "response"
                    },
                },
                framing,
                content_length,
                upgrade,
                connect: false,
                no_body,
            })
        }
    }
}

/// Materialize the ordered initial header fields exactly as observed.
///
/// L1 validates and frames from borrowed slices; L2 needs owned fields for its
/// supplemental output. Names keep their casing and values keep their raw
/// whitespace; only non-UTF-8 octets become a lossy view while the exact bytes
/// stay in the stored prefix.
pub(crate) fn parse_header_fields(block: &[u8]) -> Result<Vec<HeaderField>, &'static str> {
    if block.len() > CAPTURE_HEADER_BLOCK_MAX {
        return Err("header_limit");
    }
    let start_line_end = block
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or("header_syntax")?;
    Ok(
        scan_fields(block, start_line_end + 2, "header_limit", "header_syntax")?
            .into_iter()
            .map(|field| HeaderField {
                name: field.name.to_owned(),
                value: String::from_utf8_lossy(field.value).into_owned(),
            })
            .collect(),
    )
}

/// Validate one complete chunked trailer block and return its ordered fields.
///
/// Trailer names are ASCII tokens. Values may contain obs-text, so the owned
/// `HeaderField` carries a lossy UTF-8 view; the exact raw bytes stay in the
/// message prefix delivered to the sink and are re-parsed by L2.
pub(crate) fn parse_trailer_block(block: &[u8]) -> Result<Vec<HeaderField>, &'static str> {
    if block.len() > CAPTURE_HEADER_BLOCK_MAX {
        return Err("trailer_limit");
    }
    Ok(scan_fields(block, 0, "trailer_limit", "trailer_syntax")?
        .into_iter()
        .map(|field| HeaderField {
            name: field.name.to_owned(),
            value: String::from_utf8_lossy(field.value).into_owned(),
        })
        .collect())
}

fn scan_fields<'a>(
    block: &'a [u8],
    mut position: usize,
    limit_reason: &'static str,
    syntax_reason: &'static str,
) -> Result<Vec<RawField<'a>>, &'static str> {
    let mut fields = Vec::new();
    while position < block.len() {
        let line_end = block[position..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or(syntax_reason)?;
        let line = &block[position..position + line_end];
        if line.is_empty() {
            if position + 2 != block.len() {
                return Err(syntax_reason);
            }
            return Ok(fields);
        }
        if line[0] == b' ' || line[0] == b'\t' {
            return Err("obs_fold");
        }
        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or(syntax_reason)?;
        let name = &line[..colon];
        let value = &line[colon + 1..];
        if name.is_empty() {
            return Err(syntax_reason);
        }
        if name.iter().any(|byte| byte.is_ascii_whitespace()) {
            return Err("whitespace_before_colon");
        }
        if !name.iter().all(|byte| is_token(*byte)) {
            return Err(syntax_reason);
        }
        if value.len() > FIELD_VALUE_MAX {
            return Err(limit_reason);
        }
        if value
            .iter()
            .any(|byte| (*byte < 0x20 && *byte != b'\t') || *byte == 0x7f)
        {
            return Err(syntax_reason);
        }
        if fields.len() >= CAPTURE_HEADER_FIELDS_MAX {
            return Err(limit_reason);
        }
        let name = std::str::from_utf8(name).map_err(|_| "header_encoding")?;
        fields.push(RawField { name, value });
        position += line_end + 2;
    }
    Err(syntax_reason)
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn version_string(version: Option<u8>) -> Result<String, &'static str> {
    match version {
        Some(0) => Ok("HTTP/1.0".to_owned()),
        Some(1) => Ok("HTTP/1.1".to_owned()),
        _ => Err("unsupported_version"),
    }
}

fn httparse_reason(error: httparse::Error) -> &'static str {
    match error {
        httparse::Error::TooManyHeaders => "header_limit",
        _ => "header_syntax",
    }
}
