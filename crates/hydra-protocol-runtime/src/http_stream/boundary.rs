//! Incremental L1 boundary state machine.
//!
//! The framer consumes new bytes only. Header terminator detection advances a
//! small scanner; the completed header block is validated once with `httparse`
//! and scanned once for ordered raw fields. Body framing is then counted
//! incrementally. A framing or ambiguity failure ends semantic framing for
//! this direction only.

use super::headers;
use super::method_queue::{MethodNote, MethodQueue};
use hydra_domain::capture::{CAPTURE_HEADER_BLOCK_MAX, CaptureDirection, HeaderField};

/// Maximum messages started per `feed` call.
const FEED_MAX_MESSAGES: u32 = 64;
/// Maximum input bytes consumed per `feed` call.
const FEED_MAX_BYTES: usize = 256 * 1024;
/// Bound on opaque tunnel-pending bytes.
pub const TUNNEL_PENDING_MAX: u64 = 16 * 1024;
/// Bound on one chunk size line, extensions included.
const CHUNK_LINE_MAX: usize = 128;

/// How the current message body is delimited.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BodyFraming {
    /// No body bytes belong to this message.
    #[default]
    None,
    /// Exactly the declared number of bytes.
    Fixed,
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// Body ends at direction EOF.
    CloseDelimited,
}

/// Per-direction framing state. These are boundary states, never parse states.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FramingState {
    #[default]
    Idle,
    Headers,
    Body,
    TunnelPending,
    Tunnel,
    Opaque,
    Done,
}

/// Observed start line for one message.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StartLine {
    pub method: Option<String>,
    pub target: Option<String>,
    pub version: String,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub message_type: &'static str,
}

/// Framing result reported at message completion.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MessageEnd {
    pub framing: BodyFraming,
    /// Raw body bytes after the header block, chunk framing included.
    pub body_bytes: u64,
    /// Transfer-decoded body bytes (chunk framing removed).
    pub entity_bytes: u64,
    pub trailers: Vec<HeaderField>,
}

/// Per-feed accounting. Aborted terminals are reported through
/// [`BoundarySink::message_aborted`] only and are not counted here.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BoundaryOutcome {
    pub consumed: usize,
    pub messages_started: u32,
    pub messages_completed: u32,
    pub messages_opaque: u32,
}

/// Cheap observability for bounded-work tests and diagnostics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FramerWork {
    pub bytes_consumed: u64,
    /// Bytes visited by the incremental header terminator scanner.
    pub header_scan_bytes: u64,
    pub header_blocks_validated: u64,
    pub httparse_calls: u64,
    /// Bytes visited by the one ordered raw-field scan per header block.
    pub raw_header_scan_bytes: u64,
}

/// Consumer of L1 boundary events.
///
/// ## Event ordering contract
///
/// Ordinals are allocated once per header-block attempt and are monotonic per
/// direction with no gaps. Two lifecycles exist:
///
/// - **Framed message:** `message_started` (the raw header block) → zero or
///   more `message_bytes` → exactly one of `message_complete`,
///   `message_opaque`, `message_aborted`.
/// - **Unframed message:** zero or more `message_bytes` → exactly one of
///   `message_opaque`, `message_aborted`. No `message_started` is emitted
///   because no start line was validated. This is how a malformed header block
///   or a header block truncated by EOF stays visible.
///
/// ## Raw byte ownership
///
/// Every byte the framer attributes to a message is delivered to the sink
/// exactly once and in order: the header block through `message_started` for a
/// framed message, or through `message_bytes` for an unframed one; body bytes,
/// chunk framing and trailers through `message_bytes`. The terminal
/// `offset`/`observed` value equals the total number of delivered bytes for
/// that message, so a sink can verify `prefix_len` without re-deriving it.
/// Bytes after a terminal event belong to no message (opaque tail or tunnel
/// payload) and are only counted in [`BoundaryOutcome::consumed`].
///
/// The sink owns accumulation and must bound it at
/// `hydra_domain::capture::MAX_MESSAGE_BYTES`; L1 keeps framing counters beyond
/// that cap so the store can mark the message `incomplete`/`message_cap`
/// instead of the framer turning a large message `opaque`.
pub trait BoundarySink {
    fn message_started(&mut self, ordinal: u32, start: &StartLine, header_block: &[u8]);
    fn message_bytes(&mut self, ordinal: u32, bytes: &[u8]);
    fn message_complete(&mut self, ordinal: u32, end: &MessageEnd);
    fn message_aborted(&mut self, ordinal: u32, reason: &'static str, observed: u64);
    fn message_opaque(&mut self, ordinal: u32, reason: &'static str, offset: u64);
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum TerminatorState {
    #[default]
    Start,
    Cr,
    CrLf,
    CrLfCr,
    Done,
}

/// `Start|CR|CRLF|CRLFCR|Done` scanner over new bytes only.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct TerminatorScanner {
    state: TerminatorState,
}

impl TerminatorScanner {
    fn reset(&mut self) {
        self.state = TerminatorState::Start;
    }

    /// Advance one byte; `true` means the `CRLFCRLF` terminator just ended.
    fn push(&mut self, byte: u8) -> bool {
        if self.state == TerminatorState::Done {
            return true;
        }
        self.state = match (self.state, byte) {
            (TerminatorState::Start, b'\r') | (TerminatorState::Cr, b'\r') => TerminatorState::Cr,
            (TerminatorState::Cr, b'\n') => TerminatorState::CrLf,
            (TerminatorState::Cr, _) => TerminatorState::Start,
            (TerminatorState::CrLf, b'\r') => TerminatorState::CrLfCr,
            (TerminatorState::CrLf, _) => TerminatorState::Start,
            (TerminatorState::CrLfCr, b'\n') => {
                self.state = TerminatorState::Done;
                return true;
            }
            (TerminatorState::CrLfCr, b'\r') => TerminatorState::Cr,
            (TerminatorState::CrLfCr, _) | (TerminatorState::Start, _) => TerminatorState::Start,
            (TerminatorState::Done, _) => TerminatorState::Done,
        };
        false
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ChunkState {
    SizeLine,
    Data { remaining: u64 },
    DataCrlf { remaining: u8 },
    TrailerStart,
    TrailerStartCr,
    TrailerScan,
    Done,
}

struct ResponseContext {
    status: u16,
    head: bool,
    connect: bool,
}

struct CurrentMessage {
    framing: BodyFraming,
    remaining: u64,
    chunk: ChunkState,
    body_bytes: u64,
    entity_bytes: u64,
    trailers: Vec<HeaderField>,
    header_len: u64,
    response: Option<ResponseContext>,
    upgrade: bool,
    connect: bool,
}

impl CurrentMessage {
    fn observed(&self) -> u64 {
        self.header_len.saturating_add(self.body_bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ChunkStep {
    Continue,
    Complete,
    Opaque(&'static str, u64),
}

/// Incremental boundary framer for one direction.
pub struct BoundaryFramer {
    direction: CaptureDirection,
    state: FramingState,
    ordinal: u32,
    header: Vec<u8>,
    scanner: TerminatorScanner,
    prev: u8,
    chunk_line: Vec<u8>,
    current: Option<CurrentMessage>,
    methods: MethodQueue,
    methods_overflow: bool,
    pending_bytes: u64,
    pending_overflow: bool,
    work: FramerWork,
    finished: bool,
}

impl BoundaryFramer {
    pub fn new(direction: CaptureDirection) -> Self {
        Self {
            direction,
            state: FramingState::Idle,
            ordinal: 0,
            header: Vec::with_capacity(CAPTURE_HEADER_BLOCK_MAX),
            scanner: TerminatorScanner::default(),
            prev: 0,
            chunk_line: Vec::with_capacity(CHUNK_LINE_MAX),
            current: None,
            methods: MethodQueue::new(),
            methods_overflow: false,
            pending_bytes: 0,
            pending_overflow: false,
            work: FramerWork::default(),
            finished: false,
        }
    }

    /// Consume new bytes and report boundaries. Unconsumed bytes stay with the
    /// caller and must be fed again; nothing is dropped.
    pub fn feed(&mut self, bytes: &[u8], sink: &mut dyn BoundarySink) -> BoundaryOutcome {
        let mut outcome = BoundaryOutcome::default();
        if self.finished || matches!(self.state, FramingState::Done | FramingState::Opaque) {
            outcome.consumed = bytes.len();
            self.work.bytes_consumed = self.work.bytes_consumed.saturating_add(bytes.len() as u64);
            return outcome;
        }

        let mut index = 0;
        while index < bytes.len() {
            if outcome.messages_started >= FEED_MAX_MESSAGES || index >= FEED_MAX_BYTES {
                break;
            }
            // The whole feed is capped at 256 KiB of work; unconsumed bytes
            // stay with the caller and are fed again.
            let end = FEED_MAX_BYTES.min(bytes.len());
            let slice = &bytes[index..end];
            match self.state {
                FramingState::Idle => self.begin_headers(),
                FramingState::Headers => {
                    index += self.feed_headers(slice, sink, &mut outcome);
                }
                FramingState::Body => {
                    index += self.feed_body(slice, sink, &mut outcome);
                }
                FramingState::TunnelPending => {
                    let take = slice.len();
                    if self.pending_bytes.saturating_add(take as u64) > TUNNEL_PENDING_MAX {
                        self.pending_overflow = true;
                    }
                    self.pending_bytes = self
                        .pending_bytes
                        .saturating_add(take as u64)
                        .min(TUNNEL_PENDING_MAX);
                    index = end;
                }
                FramingState::Tunnel | FramingState::Opaque | FramingState::Done => {
                    index = bytes.len();
                }
            }
        }
        outcome.consumed = index;
        self.work.bytes_consumed = self.work.bytes_consumed.saturating_add(index as u64);
        outcome
    }

    /// Finish this direction at a **clean** EOF. A close-delimited body is
    /// complete; an unterminated header block or a fixed/chunked body that has
    /// not finished is `aborted` with `eof_incomplete`. Only this direction is
    /// affected; the opposite direction is untouched.
    pub fn finish(&mut self, sink: &mut dyn BoundarySink) -> BoundaryOutcome {
        self.terminate(None, sink)
    }

    /// Terminate this direction on a reset, timeout, shutdown or enforced drop.
    /// An open message is reported `aborted` with `reason`, never `complete`,
    /// so a truncated close-delimited body cannot be published as `final`.
    pub fn abort(&mut self, reason: &'static str, sink: &mut dyn BoundarySink) -> BoundaryOutcome {
        self.terminate(Some(reason), sink)
    }

    fn terminate(
        &mut self,
        abort: Option<&'static str>,
        sink: &mut dyn BoundarySink,
    ) -> BoundaryOutcome {
        let mut outcome = BoundaryOutcome::default();
        if self.finished {
            return outcome;
        }
        match self.state {
            FramingState::Headers => {
                if !self.header.is_empty() {
                    let observed = self.header.len() as u64;
                    self.deliver_header_bytes(sink);
                    sink.message_aborted(self.ordinal, abort.unwrap_or("eof_incomplete"), observed);
                    self.ordinal = self.ordinal.wrapping_add(1);
                }
            }
            FramingState::Body => {
                if let Some(current) = self.current.take() {
                    if abort.is_none() && current.framing == BodyFraming::CloseDelimited {
                        let end = MessageEnd {
                            framing: current.framing,
                            body_bytes: current.body_bytes,
                            entity_bytes: current.entity_bytes,
                            trailers: current.trailers,
                        };
                        sink.message_complete(self.ordinal, &end);
                        outcome.messages_completed = outcome.messages_completed.saturating_add(1);
                        if current
                            .response
                            .as_ref()
                            .is_some_and(|context| context.status >= 200)
                        {
                            self.methods.pop();
                        }
                        self.ordinal = self.ordinal.wrapping_add(1);
                    } else {
                        sink.message_aborted(
                            self.ordinal,
                            abort.unwrap_or("eof_incomplete"),
                            current.observed(),
                        );
                        self.ordinal = self.ordinal.wrapping_add(1);
                    }
                }
            }
            FramingState::Idle
            | FramingState::TunnelPending
            | FramingState::Tunnel
            | FramingState::Opaque
            | FramingState::Done => {}
        }
        self.state = FramingState::Done;
        self.finished = true;
        self.current = None;
        self.header.clear();
        self.chunk_line.clear();
        outcome
    }

    fn begin_headers(&mut self) {
        self.state = FramingState::Headers;
        self.header.clear();
        self.scanner.reset();
        self.prev = 0;
    }

    fn feed_headers(
        &mut self,
        bytes: &[u8],
        sink: &mut dyn BoundarySink,
        outcome: &mut BoundaryOutcome,
    ) -> usize {
        let mut index = 0;
        while index < bytes.len() {
            let byte = bytes[index];
            if self.header.len() >= CAPTURE_HEADER_BLOCK_MAX {
                self.fail_headers(sink, "header_limit", outcome);
                return index;
            }
            let previous = self.prev;
            self.header.push(byte);
            self.work.header_scan_bytes = self.work.header_scan_bytes.saturating_add(1);
            self.prev = byte;
            index += 1;
            if byte == b'\n' && previous != b'\r' {
                self.fail_headers(sink, "bare_lf", outcome);
                return index;
            }
            if self.scanner.push(byte) {
                self.finish_headers(sink, outcome);
                return index;
            }
        }
        index
    }

    /// Deliver the observed header bytes to the sink exactly once, then report
    /// one `opaque`. Used when the header block itself cannot be framed.
    fn fail_headers(
        &mut self,
        sink: &mut dyn BoundarySink,
        reason: &'static str,
        outcome: &mut BoundaryOutcome,
    ) {
        let observed = self.header.len() as u64;
        self.deliver_header_bytes(sink);
        self.emit_opaque(sink, reason, observed, outcome);
    }

    /// Hand the accumulated (partial) header block to the sink as raw message
    /// bytes, preserving the buffer allocation. Clears the block afterwards.
    fn deliver_header_bytes(&mut self, sink: &mut dyn BoundarySink) {
        if self.header.is_empty() {
            return;
        }
        let ordinal = self.ordinal;
        let bytes = std::mem::take(&mut self.header);
        sink.message_bytes(ordinal, &bytes);
        self.header = bytes;
        self.header.clear();
    }

    fn finish_headers(&mut self, sink: &mut dyn BoundarySink, outcome: &mut BoundaryOutcome) {
        self.work.header_blocks_validated = self.work.header_blocks_validated.saturating_add(1);
        self.work.httparse_calls = self.work.httparse_calls.saturating_add(1);
        self.work.raw_header_scan_bytes = self
            .work
            .raw_header_scan_bytes
            .saturating_add(self.header.len() as u64);

        let block = std::mem::take(&mut self.header);
        let parsed = match headers::parse_header_block(self.direction, &block) {
            Ok(parsed) => parsed,
            Err(reason) => {
                self.header = block;
                self.fail_headers(sink, reason, outcome);
                return;
            }
        };
        self.header = block;

        if self.direction == CaptureDirection::ServerToClient {
            if self.methods_overflow {
                self.fail_headers(sink, "method_queue_limit", outcome);
                return;
            }
            if self.methods.front().is_none() {
                self.fail_headers(sink, "method_unknown", outcome);
                return;
            }
        }

        let ordinal = self.ordinal;
        if self.direction == CaptureDirection::ClientToServer {
            let method = parsed.start.method.as_deref().unwrap_or("");
            if self.methods.push(method, parsed.upgrade) == MethodNote::Full {
                self.methods_overflow = true;
            }
        }

        sink.message_started(ordinal, &parsed.start, &self.header);
        outcome.messages_started = outcome.messages_started.saturating_add(1);

        let response = if self.direction == CaptureDirection::ServerToClient {
            let method = self.methods.front();
            let head = method.is_some_and(|entry| entry.method.eq_ignore_ascii_case("HEAD"));
            let connect = method.is_some_and(|entry| entry.method.eq_ignore_ascii_case("CONNECT"));
            let status = parsed.start.status.unwrap_or(0);
            Some(ResponseContext {
                status,
                head,
                connect,
            })
        } else {
            None
        };

        let bodyless = response.as_ref().is_some_and(|context| {
            parsed.no_body
                || context.head
                || (context.connect && (200..300).contains(&context.status))
        });
        let framing = if bodyless {
            BodyFraming::None
        } else {
            parsed.framing
        };
        let current = CurrentMessage {
            framing,
            remaining: if framing == BodyFraming::Fixed {
                parsed.content_length.unwrap_or(0)
            } else {
                0
            },
            chunk: ChunkState::SizeLine,
            body_bytes: 0,
            entity_bytes: 0,
            trailers: Vec::new(),
            header_len: self.header.len() as u64,
            response,
            upgrade: parsed.upgrade,
            connect: parsed.connect,
        };
        self.current = Some(current);
        self.header.clear();

        if framing == BodyFraming::None {
            self.complete_current(sink, outcome);
        } else {
            self.state = FramingState::Body;
        }
    }

    fn feed_body(
        &mut self,
        bytes: &[u8],
        sink: &mut dyn BoundarySink,
        outcome: &mut BoundaryOutcome,
    ) -> usize {
        let Some(mut current) = self.current.take() else {
            self.state = FramingState::Idle;
            return 0;
        };
        match current.framing {
            BodyFraming::Fixed => {
                let take = usize::try_from(current.remaining.min(bytes.len() as u64))
                    .unwrap_or(bytes.len());
                if take > 0 {
                    sink.message_bytes(self.ordinal, &bytes[..take]);
                    current.body_bytes = current.body_bytes.saturating_add(take as u64);
                    current.entity_bytes = current.entity_bytes.saturating_add(take as u64);
                    current.remaining -= take as u64;
                }
                let done = current.remaining == 0;
                self.current = Some(current);
                if done {
                    self.complete_current(sink, outcome);
                }
                take
            }
            BodyFraming::CloseDelimited => {
                sink.message_bytes(self.ordinal, bytes);
                current.body_bytes = current.body_bytes.saturating_add(bytes.len() as u64);
                current.entity_bytes = current.entity_bytes.saturating_add(bytes.len() as u64);
                self.current = Some(current);
                bytes.len()
            }
            BodyFraming::Chunked => {
                let (consumed, step) = self.feed_chunked(&mut current, bytes, sink);
                self.current = Some(current);
                match step {
                    ChunkStep::Complete => self.complete_current(sink, outcome),
                    ChunkStep::Opaque(reason, offset) => {
                        self.emit_opaque(sink, reason, offset, outcome);
                    }
                    ChunkStep::Continue => {}
                }
                consumed
            }
            BodyFraming::None => {
                self.current = Some(current);
                self.complete_current(sink, outcome);
                0
            }
        }
    }

    fn feed_chunked(
        &mut self,
        current: &mut CurrentMessage,
        bytes: &[u8],
        sink: &mut dyn BoundarySink,
    ) -> (usize, ChunkStep) {
        let mut index = 0;
        while index < bytes.len() {
            match current.chunk {
                ChunkState::SizeLine => {
                    let byte = bytes[index];
                    if byte == b'\n' && self.prev != b'\r' {
                        return (index + 1, ChunkStep::Opaque("bare_lf", current.observed()));
                    }
                    if self.chunk_line.len() >= CHUNK_LINE_MAX {
                        return (index, ChunkStep::Opaque("chunk_size", current.observed()));
                    }
                    self.chunk_line.push(byte);
                    self.prev = byte;
                    index += 1;
                    sink.message_bytes(self.ordinal, &bytes[index - 1..index]);
                    current.body_bytes = current.body_bytes.saturating_add(1);
                    if self.chunk_line.ends_with(b"\r\n") {
                        let line = &self.chunk_line[..self.chunk_line.len() - 2];
                        let Some(size) = parse_chunk_size(line) else {
                            return (index, ChunkStep::Opaque("chunk_size", current.observed()));
                        };
                        self.chunk_line.clear();
                        self.prev = 0;
                        if size == 0 {
                            current.chunk = ChunkState::TrailerStart;
                            self.header.clear();
                            self.scanner.reset();
                        } else {
                            current.chunk = ChunkState::Data { remaining: size };
                        }
                    }
                }
                ChunkState::Data { remaining } => {
                    let take = usize::try_from(remaining.min((bytes.len() - index) as u64))
                        .unwrap_or(bytes.len() - index);
                    if take == 0 {
                        return (index, ChunkStep::Continue);
                    }
                    sink.message_bytes(self.ordinal, &bytes[index..index + take]);
                    current.body_bytes = current.body_bytes.saturating_add(take as u64);
                    current.entity_bytes = current.entity_bytes.saturating_add(take as u64);
                    let left = remaining - take as u64;
                    current.chunk = if left == 0 {
                        ChunkState::DataCrlf { remaining: 2 }
                    } else {
                        ChunkState::Data { remaining: left }
                    };
                    index += take;
                }
                ChunkState::DataCrlf { remaining } => {
                    let byte = bytes[index];
                    let expected = if remaining == 2 { b'\r' } else { b'\n' };
                    if byte != expected {
                        return (
                            index,
                            ChunkStep::Opaque("chunk_terminator", current.observed()),
                        );
                    }
                    sink.message_bytes(self.ordinal, &bytes[index..index + 1]);
                    current.body_bytes = current.body_bytes.saturating_add(1);
                    index += 1;
                    current.chunk = if remaining == 2 {
                        ChunkState::DataCrlf { remaining: 1 }
                    } else {
                        ChunkState::SizeLine
                    };
                }
                ChunkState::TrailerStart => {
                    let byte = bytes[index];
                    if byte == b'\r' {
                        sink.message_bytes(self.ordinal, &bytes[index..index + 1]);
                        current.body_bytes = current.body_bytes.saturating_add(1);
                        index += 1;
                        current.chunk = ChunkState::TrailerStartCr;
                    } else if byte == b'\n' {
                        return (index + 1, ChunkStep::Opaque("bare_lf", current.observed()));
                    } else {
                        if self.header.len() >= CAPTURE_HEADER_BLOCK_MAX {
                            return (
                                index,
                                ChunkStep::Opaque("trailer_limit", current.observed()),
                            );
                        }
                        self.header.push(byte);
                        self.work.header_scan_bytes = self.work.header_scan_bytes.saturating_add(1);
                        self.prev = byte;
                        index += 1;
                        sink.message_bytes(self.ordinal, &bytes[index - 1..index]);
                        current.body_bytes = current.body_bytes.saturating_add(1);
                        current.chunk = ChunkState::TrailerScan;
                        if self.scanner.push(byte) {
                            return (
                                index,
                                ChunkStep::Opaque("trailer_syntax", current.observed()),
                            );
                        }
                    }
                }
                ChunkState::TrailerStartCr => {
                    let byte = bytes[index];
                    if byte != b'\n' {
                        return (
                            index,
                            ChunkStep::Opaque("trailer_syntax", current.observed()),
                        );
                    }
                    sink.message_bytes(self.ordinal, &bytes[index..index + 1]);
                    current.body_bytes = current.body_bytes.saturating_add(1);
                    index += 1;
                    current.chunk = ChunkState::Done;
                    return (index, ChunkStep::Complete);
                }
                ChunkState::TrailerScan => {
                    let byte = bytes[index];
                    if byte == b'\n' && self.prev != b'\r' {
                        return (index + 1, ChunkStep::Opaque("bare_lf", current.observed()));
                    }
                    if self.header.len() >= CAPTURE_HEADER_BLOCK_MAX {
                        return (
                            index,
                            ChunkStep::Opaque("trailer_limit", current.observed()),
                        );
                    }
                    self.header.push(byte);
                    self.work.header_scan_bytes = self.work.header_scan_bytes.saturating_add(1);
                    self.prev = byte;
                    index += 1;
                    sink.message_bytes(self.ordinal, &bytes[index - 1..index]);
                    current.body_bytes = current.body_bytes.saturating_add(1);
                    if self.scanner.push(byte) {
                        let block = std::mem::take(&mut self.header);
                        let trailers = match headers::parse_trailer_block(&block) {
                            Ok(trailers) => trailers,
                            Err(reason) => {
                                self.header = block;
                                return (index, ChunkStep::Opaque(reason, current.observed()));
                            }
                        };
                        self.header = block;
                        self.header.clear();
                        current.trailers = trailers;
                        current.chunk = ChunkState::Done;
                        return (index, ChunkStep::Complete);
                    }
                }
                ChunkState::Done => return (index, ChunkStep::Complete),
            }
        }
        (index, ChunkStep::Continue)
    }

    fn complete_current(&mut self, sink: &mut dyn BoundarySink, outcome: &mut BoundaryOutcome) {
        let Some(current) = self.current.take() else {
            self.state = FramingState::Idle;
            return;
        };
        let end = MessageEnd {
            framing: current.framing,
            body_bytes: current.body_bytes,
            entity_bytes: current.entity_bytes,
            trailers: current.trailers,
        };
        sink.message_complete(self.ordinal, &end);
        outcome.messages_completed = outcome.messages_completed.saturating_add(1);

        let status = current.response.as_ref().map(|context| context.status);
        if status.is_some_and(|status| status >= 200) {
            self.methods.pop();
        }
        let tunnel_established = current
            .response
            .as_ref()
            .is_some_and(|context| context.connect && (200..300).contains(&context.status));
        let tunnel_pending = match self.direction {
            CaptureDirection::ClientToServer => current.upgrade || current.connect,
            CaptureDirection::ServerToClient => status == Some(101) && !tunnel_established,
        };
        self.ordinal = self.ordinal.wrapping_add(1);
        self.state = if tunnel_established {
            FramingState::Tunnel
        } else if tunnel_pending {
            FramingState::TunnelPending
        } else {
            FramingState::Idle
        };
        self.pending_bytes = 0;
        self.pending_overflow = false;
        self.header.clear();
        self.scanner.reset();
        self.prev = 0;
        self.chunk_line.clear();
    }

    fn emit_opaque(
        &mut self,
        sink: &mut dyn BoundarySink,
        reason: &'static str,
        offset: u64,
        outcome: &mut BoundaryOutcome,
    ) {
        sink.message_opaque(self.ordinal, reason, offset);
        outcome.messages_opaque = outcome.messages_opaque.saturating_add(1);
        self.state = FramingState::Opaque;
        self.ordinal = self.ordinal.wrapping_add(1);
        self.current = None;
        self.header.clear();
        self.chunk_line.clear();
        self.scanner.reset();
        self.prev = 0;
        self.pending_bytes = 0;
    }

    pub fn state(&self) -> FramingState {
        self.state
    }

    pub fn work(&self) -> FramerWork {
        self.work
    }

    pub fn methods(&self) -> &MethodQueue {
        &self.methods
    }

    pub fn methods_overflowed(&self) -> bool {
        self.methods_overflow
    }

    /// Record a completed request method for response-direction framing.
    /// Task 7 forwards methods from the request direction through its bounded
    /// relay channel; a full queue marks the response direction opaque.
    pub fn note_request_method(&mut self, method: &str, upgrade: bool) -> MethodNote {
        let note = self.methods.push(method, upgrade);
        if note == MethodNote::Full {
            self.methods_overflow = true;
        }
        note
    }

    pub fn pending_bytes(&self) -> u64 {
        self.pending_bytes
    }

    pub fn pending_overflowed(&self) -> bool {
        self.pending_overflow
    }

    /// Cross-direction wiring: enter `TunnelPending` after an upgrade request
    /// or a 101 response observed on the opposite direction.
    pub fn tunnel_pending(&mut self) {
        if self.state == FramingState::Idle {
            self.state = FramingState::TunnelPending;
            self.pending_bytes = 0;
            self.pending_overflow = false;
        }
    }

    /// Cross-direction wiring: a CONNECT 2xx established the tunnel.
    pub fn tunnel_established(&mut self) {
        if self.state == FramingState::TunnelPending {
            self.state = FramingState::Tunnel;
            self.pending_bytes = 0;
            self.pending_overflow = false;
        }
    }

    /// Cross-direction wiring: a CONNECT non-2xx returned to normal HTTP.
    pub fn tunnel_failed(&mut self) {
        if self.state == FramingState::TunnelPending {
            self.state = FramingState::Idle;
            self.pending_bytes = 0;
            self.pending_overflow = false;
        }
    }

    /// Capacity of the reused header/trailer accumulator.
    pub fn header_buffer_capacity(&self) -> usize {
        self.header.capacity()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_stream::method_queue::METHOD_QUEUE_MAX;
    use crate::http_stream::{FIELD_VALUE_MAX, TARGET_MAX};
    use hydra_domain::capture::{CAPTURE_HEADER_FIELDS_MAX, HeaderField};

    #[derive(Clone, Debug, Default, Eq, PartialEq)]
    struct Recorded {
        ordinal: u32,
        start: Option<StartLine>,
        header_block: Vec<u8>,
        bytes: Vec<u8>,
        end: Option<MessageEnd>,
        aborted: Option<(&'static str, u64)>,
        opaque: Option<(&'static str, u64)>,
    }

    impl Recorded {
        /// Exact raw bytes the sink received for this message, in order.
        fn raw(&self) -> Vec<u8> {
            let mut raw = self.header_block.clone();
            raw.extend_from_slice(&self.bytes);
            raw
        }
    }

    #[derive(Default)]
    struct Recorder {
        messages: Vec<Recorded>,
    }

    impl Recorder {
        fn index(&self, ordinal: u32) -> Option<usize> {
            self.messages.iter().position(|m| m.ordinal == ordinal)
        }
    }

    impl BoundarySink for Recorder {
        fn message_started(&mut self, ordinal: u32, start: &StartLine, header_block: &[u8]) {
            if let Some(index) = self.index(ordinal) {
                self.messages[index].start = Some(start.clone());
                self.messages[index].header_block = header_block.to_vec();
            } else {
                self.messages.push(Recorded {
                    ordinal,
                    start: Some(start.clone()),
                    header_block: header_block.to_vec(),
                    ..Recorded::default()
                });
            }
        }

        fn message_bytes(&mut self, ordinal: u32, bytes: &[u8]) {
            if let Some(index) = self.index(ordinal) {
                let message = &mut self.messages[index];
                if message.end.is_none() && message.aborted.is_none() && message.opaque.is_none() {
                    message.bytes.extend_from_slice(bytes);
                }
            } else {
                self.messages.push(Recorded {
                    ordinal,
                    bytes: bytes.to_vec(),
                    ..Recorded::default()
                });
            }
        }

        fn message_complete(&mut self, ordinal: u32, end: &MessageEnd) {
            if let Some(index) = self.index(ordinal) {
                self.messages[index].end = Some(end.clone());
            }
        }

        fn message_aborted(&mut self, ordinal: u32, reason: &'static str, observed: u64) {
            if let Some(index) = self.index(ordinal) {
                self.messages[index].aborted = Some((reason, observed));
            } else {
                self.messages.push(Recorded {
                    ordinal,
                    aborted: Some((reason, observed)),
                    ..Recorded::default()
                });
            }
        }

        fn message_opaque(&mut self, ordinal: u32, reason: &'static str, offset: u64) {
            if let Some(index) = self.index(ordinal) {
                self.messages[index].opaque = Some((reason, offset));
            } else {
                self.messages.push(Recorded {
                    ordinal,
                    opaque: Some((reason, offset)),
                    ..Recorded::default()
                });
            }
        }
    }

    fn run_direction(
        direction: CaptureDirection,
        wire: &[u8],
        methods: &[(&str, bool)],
    ) -> Vec<Recorded> {
        let mut framer = BoundaryFramer::new(direction);
        for (method, upgrade) in methods {
            assert_eq!(
                framer.note_request_method(method, *upgrade),
                MethodNote::Recorded
            );
        }
        let mut sink = Recorder::default();
        let outcome = framer.feed(wire, &mut sink);
        assert_eq!(outcome.consumed, wire.len());
        framer.finish(&mut sink);
        sink.messages
    }

    fn run(wire: &[u8]) -> Vec<Recorded> {
        run_direction(CaptureDirection::ClientToServer, wire, &[])
    }

    fn run_two(a: &[u8], b: &[u8]) -> Vec<Recorded> {
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        for part in [a, b] {
            let outcome = framer.feed(part, &mut sink);
            assert_eq!(outcome.consumed, part.len());
        }
        framer.finish(&mut sink);
        sink.messages
    }

    fn run_response(wire: &[u8]) -> Vec<Recorded> {
        run_direction(CaptureDirection::ServerToClient, wire, &[("GET", false)])
    }

    fn run_response_two(a: &[u8], b: &[u8]) -> Vec<Recorded> {
        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        framer.note_request_method("GET", false);
        let mut sink = Recorder::default();
        for part in [a, b] {
            let outcome = framer.feed(part, &mut sink);
            assert_eq!(outcome.consumed, part.len());
        }
        framer.finish(&mut sink);
        sink.messages
    }

    fn run_parts(
        direction: CaptureDirection,
        wire: &[u8],
        methods: &[(&str, bool)],
        split: usize,
    ) -> Vec<Recorded> {
        let mut framer = BoundaryFramer::new(direction);
        for (method, upgrade) in methods {
            assert_eq!(
                framer.note_request_method(method, *upgrade),
                MethodNote::Recorded
            );
        }
        let mut sink = Recorder::default();
        let (a, b) = wire.split_at(split);
        for part in [a, b] {
            let outcome = framer.feed(part, &mut sink);
            assert_eq!(outcome.consumed, part.len());
        }
        framer.finish(&mut sink);
        sink.messages
    }

    fn first_opaque_reason(wire: &[u8]) -> Option<&'static str> {
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        framer.feed(wire, &mut sink);
        framer.finish(&mut sink);
        sink.messages.iter().find_map(|m| m.opaque.map(|(r, _)| r))
    }

    fn first_opaque_reason_response(wire: &[u8]) -> Option<&'static str> {
        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        framer.note_request_method("GET", false);
        let mut sink = Recorder::default();
        framer.feed(wire, &mut sink);
        framer.finish(&mut sink);
        sink.messages.iter().find_map(|m| m.opaque.map(|(r, _)| r))
    }

    /// Terminal event for a single feed + finish, with its exact raw prefix.
    fn terminal_with_raw(wire: &[u8]) -> (Vec<u8>, Option<(&'static str, u64)>, Option<u64>) {
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        framer.feed(wire, &mut sink);
        framer.finish(&mut sink);
        assert_eq!(
            sink.messages.len(),
            1,
            "expected exactly one message record"
        );
        let message = &sink.messages[0];
        assert_eq!(message.ordinal, 0);
        assert!(
            message.start.is_none(),
            "an unframed message has no start line"
        );
        (
            message.raw(),
            message.opaque,
            message.aborted.map(|(_, observed)| observed),
        )
    }

    #[test]
    fn every_split_point_yields_the_same_boundaries() {
        let wire = b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhelloGET /b HTTP/1.1\r\nHost: y\r\n\r\n";
        let whole = run(&wire[..]);
        for split in 0..=wire.len() {
            let (a, b) = wire.split_at(split);
            assert_eq!(run_two(a, b), whole, "split at {split}");
        }
    }

    #[test]
    fn header_terminator_scan_is_incremental() {
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        for _ in 0..64 {
            let outcome = framer.feed(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n", &mut sink);
            assert_eq!(outcome.consumed, 41);
        }
        assert!(framer.work().header_scan_bytes <= 64 * 42);
        assert_eq!(framer.work().header_scan_bytes, 64 * 41);
        assert_eq!(framer.state(), FramingState::Headers);
        assert!(sink.messages.is_empty());
    }

    #[test]
    fn smuggling_shapes_become_opaque() {
        for (wire, reason) in [
            (
                b"POST / HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"
                    .as_slice(),
                "conflicting_framing",
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n".as_slice(),
                "conflicting_content_length",
            ),
            (
                b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n".as_slice(),
                "unsupported_transfer_encoding",
            ),
            (
                b"POST / HTTP/1.1\r\nX: a\r\n b\r\n\r\n".as_slice(),
                "obs_fold",
            ),
            (
                b"POST / HTTP/1.1\r\nX : a\r\n\r\n".as_slice(),
                "whitespace_before_colon",
            ),
            (b"GET / HTTP/1.1\nHost: x\n\n".as_slice(), "bare_lf"),
        ] {
            assert_eq!(first_opaque_reason(wire), Some(reason));
        }
    }

    #[test]
    fn header_oversize_is_opaque_and_the_other_direction_still_frames() {
        let mut wire = b"GET / HTTP/1.1\r\nX: ".to_vec();
        wire.extend(vec![b'a'; CAPTURE_HEADER_BLOCK_MAX]);
        wire.extend_from_slice(b"\r\n\r\n");
        let mut client = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        let outcome = client.feed(&wire, &mut sink);
        assert_eq!(outcome.messages_opaque, 1);
        assert_eq!(client.state(), FramingState::Opaque);
        assert_eq!(
            sink.messages[0].opaque.map(|(reason, _)| reason),
            Some("header_limit")
        );

        let mut server = BoundaryFramer::new(CaptureDirection::ServerToClient);
        server.note_request_method("GET", false);
        let mut server_sink = Recorder::default();
        server.feed(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
            &mut server_sink,
        );
        assert_eq!(server.state(), FramingState::Idle);
        assert_eq!(server_sink.messages.len(), 1);
        assert!(server_sink.messages[0].end.is_some());
    }

    #[test]
    fn headerless_request_and_http_1_0_frame() {
        let messages = run(b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(messages.len(), 1);
        assert_eq!(
            messages[0].end.as_ref().map(|end| end.framing),
            Some(BodyFraming::None)
        );
        assert_eq!(messages[0].header_block, b"GET / HTTP/1.1\r\n\r\n");

        let messages = run(b"GET / HTTP/1.0\r\n\r\n");
        assert_eq!(
            messages[0]
                .start
                .as_ref()
                .map(|start| start.version.as_str()),
            Some("HTTP/1.0")
        );
    }

    #[test]
    fn header_field_count_is_bounded_at_128() {
        let mut allowed = b"GET / HTTP/1.1\r\n".to_vec();
        for index in 0..CAPTURE_HEADER_FIELDS_MAX {
            allowed.extend_from_slice(format!("X-{index}: v\r\n").as_bytes());
        }
        allowed.extend_from_slice(b"\r\n");
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        let outcome = framer.feed(&allowed, &mut sink);
        assert_eq!(outcome.messages_started, 1);
        assert_eq!(framer.state(), FramingState::Idle);

        let mut denied = b"GET / HTTP/1.1\r\n".to_vec();
        for index in 0..=CAPTURE_HEADER_FIELDS_MAX {
            denied.extend_from_slice(format!("X-{index}: v\r\n").as_bytes());
        }
        denied.extend_from_slice(b"\r\n");
        assert_eq!(first_opaque_reason(&denied), Some("header_limit"));
    }

    #[test]
    fn target_and_field_value_caps_are_opaque() {
        let mut target = b"GET /".to_vec();
        target.extend(vec![b'a'; TARGET_MAX + 1]);
        target.extend_from_slice(b" HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(first_opaque_reason(&target), Some("header_limit"));

        let mut field = b"GET / HTTP/1.1\r\nX: ".to_vec();
        field.extend(vec![b'a'; FIELD_VALUE_MAX + 1]);
        field.extend_from_slice(b"\r\n\r\n");
        assert_eq!(first_opaque_reason(&field), Some("header_limit"));
    }

    #[test]
    fn large_body_over_64_kib_does_not_disable_framing() {
        let body = vec![b'x'; 300_000];
        let mut wire = b"HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n".to_vec();
        wire.extend_from_slice(&body);
        wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");

        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        framer.note_request_method("GET", false);
        framer.note_request_method("GET", false);
        let mut sink = Recorder::default();
        let mut offset = 0;
        while offset < wire.len() {
            let end = (offset + 7_000).min(wire.len());
            let outcome = framer.feed(&wire[offset..end], &mut sink);
            assert_eq!(outcome.consumed, end - offset);
            offset = end;
        }

        assert_eq!(sink.messages.len(), 2);
        assert_eq!(sink.messages[0].bytes.len(), 300_000);
        assert_eq!(
            sink.messages[0].end.as_ref().map(|end| end.body_bytes),
            Some(300_000)
        );
        assert_eq!(sink.messages[1].bytes, b"hello");
        assert_eq!(framer.state(), FramingState::Idle);
    }

    #[test]
    fn feed_byte_cap_leaves_unconsumed_bytes_for_the_next_feed() {
        let body = vec![b'x'; FEED_MAX_BYTES + 1024];
        let mut wire =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        wire.extend_from_slice(&body);

        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        framer.note_request_method("GET", false);
        let mut sink = Recorder::default();
        let first = framer.feed(&wire, &mut sink);
        assert_eq!(first.consumed, FEED_MAX_BYTES);
        assert_eq!(framer.state(), FramingState::Body);

        let second = framer.feed(&wire[first.consumed..], &mut sink);
        assert_eq!(second.consumed, wire.len() - first.consumed);
        assert_eq!(sink.messages.len(), 1);
        assert_eq!(
            sink.messages[0].end.as_ref().map(|end| end.body_bytes),
            Some(body.len() as u64)
        );
        assert_eq!(framer.state(), FramingState::Idle);
    }

    #[test]
    fn close_delimited_clean_eof_completes_and_reset_aborts() {
        let wire = b"HTTP/1.1 200 OK\r\n\r\nhello";

        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        framer.note_request_method("GET", false);
        let mut sink = Recorder::default();
        framer.feed(wire, &mut sink);
        framer.finish(&mut sink);
        let end = sink.messages[0].end.as_ref().unwrap();
        assert_eq!(end.framing, BodyFraming::CloseDelimited);
        assert_eq!(end.body_bytes, 5);
        assert!(sink.messages[0].aborted.is_none());
        assert_eq!(sink.messages[0].raw(), wire);

        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        framer.note_request_method("GET", false);
        let mut sink = Recorder::default();
        framer.feed(wire, &mut sink);
        let outcome = framer.abort("reset", &mut sink);
        assert_eq!(outcome.messages_completed, 0);
        assert!(sink.messages[0].end.is_none(), "a reset is never `final`");
        assert_eq!(
            sink.messages[0].aborted,
            Some(("reset", sink.messages[0].raw().len() as u64))
        );
        assert_eq!(sink.messages[0].raw(), wire);
        assert_eq!(framer.state(), FramingState::Done);

        // A reset mid-headers aborts the partial message with its observed bytes.
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        framer.feed(b"GET / HTTP/1.1\r\nHost: x\r\n", &mut sink);
        framer.abort("reset", &mut sink);
        assert_eq!(sink.messages[0].aborted, Some(("reset", 25)));
        assert_eq!(sink.messages[0].raw(), b"GET / HTTP/1.1\r\nHost: x\r\n");
        assert!(sink.messages[0].start.is_none());
    }

    #[test]
    fn header_eof_abort_delivers_the_observed_bytes_once() {
        let wire = b"GET / HTTP/1.1\r\nHost:";
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        framer.feed(wire, &mut sink);
        framer.finish(&mut sink);

        assert_eq!(sink.messages.len(), 1);
        assert_eq!(sink.messages[0].ordinal, 0);
        assert!(sink.messages[0].start.is_none());
        assert_eq!(sink.messages[0].aborted, Some(("eof_incomplete", 21)));
        assert_eq!(sink.messages[0].raw(), wire);
    }

    #[test]
    fn opaque_header_failures_deliver_the_raw_prefix_once() {
        let shapes: [&[u8]; 7] = [
            b"POST / HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
            b"POST / HTTP/1.1\r\nX: a\r\n b\r\n\r\n",
            b"POST / HTTP/1.1\r\nX : a\r\n\r\n",
            b"GET / HTTP/1.1\nHost: x\n\n",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        ];
        for wire in shapes {
            let (raw, opaque, aborted) = terminal_with_raw(wire);
            assert!(opaque.is_some(), "expected an opaque terminal");
            assert!(aborted.is_none());
            let (reason, offset) = opaque.unwrap();
            assert!(!reason.is_empty());
            assert_eq!(
                offset,
                raw.len() as u64,
                "offset must equal the delivered prefix for {reason}"
            );
            assert!(
                wire.starts_with(&raw),
                "delivered bytes must be a raw wire prefix for {reason}"
            );
            assert!(!raw.is_empty());
        }

        // A capped header block delivers exactly the accumulated 16 KiB once.
        let mut wire = b"GET / HTTP/1.1\r\nX: ".to_vec();
        wire.extend(vec![b'a'; CAPTURE_HEADER_BLOCK_MAX]);
        wire.extend_from_slice(b"\r\n\r\n");
        let (raw, opaque, _) = terminal_with_raw(&wire);
        assert_eq!(opaque.map(|(reason, _)| reason), Some("header_limit"));
        assert_eq!(raw.len(), CAPTURE_HEADER_BLOCK_MAX);
        assert!(wire.starts_with(&raw));
        assert_eq!(opaque.map(|(_, offset)| offset), Some(raw.len() as u64));
    }

    #[test]
    fn raw_prefix_is_exact_at_every_split_for_valid_and_malformed() {
        let valid = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
        let malformed = b"GET /b HTTP/1.1\nHost: y\n\n".to_vec();
        let wire = [valid.clone(), malformed.clone()].concat();
        let expected = vec![valid, malformed[..16].to_vec()];

        for split in 0..=wire.len() {
            let (a, b) = wire.split_at(split);
            let messages = run_two(a, b);
            let raws: Vec<Vec<u8>> = messages.iter().map(Recorded::raw).collect();
            assert_eq!(raws, expected, "split at {split}");
            assert_eq!(
                messages[1].opaque,
                Some(("bare_lf", 16)),
                "split at {split}"
            );
        }
    }

    #[test]
    fn obs_text_header_values_frame_instead_of_opaque() {
        let wire = b"GET / HTTP/1.1\r\nX-Latin1: caf\xe9\r\nX-Space:  a  b \r\n\r\n";
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        let outcome = framer.feed(wire, &mut sink);
        assert_eq!(outcome.messages_started, 1);
        assert_eq!(outcome.messages_opaque, 0);
        assert_eq!(sink.messages[0].raw(), wire);
        assert_eq!(framer.state(), FramingState::Idle);

        let wire = b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"caf\xe9.txt\"\r\nContent-Length: 0\r\n\r\n";
        let messages = run_response(wire);
        assert!(messages[0].opaque.is_none());
        assert_eq!(messages[0].raw(), wire);
    }

    #[test]
    fn obs_text_trailer_value_is_lossy_but_message_completes() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nX-Trailer: caf\xe9\r\n\r\n";
        let messages = run_response(wire);
        assert!(messages[0].opaque.is_none());
        let end = messages[0].end.as_ref().unwrap();
        assert_eq!(end.framing, BodyFraming::Chunked);
        assert_eq!(end.trailers.len(), 1);
        assert_eq!(end.trailers[0].name, "X-Trailer");
        assert_eq!(end.trailers[0].value, " caf\u{fffd}");
        // The exact raw bytes, including the obs-text trailer, remain delivered.
        assert_eq!(messages[0].raw(), wire);
    }

    #[test]
    fn method_unknown_still_delivers_the_header_bytes() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        let mut sink = Recorder::default();
        framer.feed(wire, &mut sink);
        assert_eq!(
            sink.messages[0].opaque,
            Some(("method_unknown", wire.len() as u64))
        );
        assert_eq!(sink.messages[0].raw(), wire);
        assert!(sink.messages[0].start.is_none());
    }

    #[test]
    fn expect_headers_start_accumulation_before_body() {
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        let outcome = framer.feed(
            b"POST /upload HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
            &mut sink,
        );
        assert_eq!(outcome.messages_started, 1);
        assert_eq!(framer.state(), FramingState::Body);
        assert_eq!(sink.messages.len(), 1);
        assert!(sink.messages[0].end.is_none());
        assert_eq!(
            sink.messages[0].start.as_ref().unwrap().method.as_deref(),
            Some("POST")
        );

        framer.feed(b"hello", &mut sink);
        assert_eq!(
            sink.messages[0].end.as_ref().map(|end| end.body_bytes),
            Some(5)
        );
        assert_eq!(framer.state(), FramingState::Idle);
    }

    #[test]
    fn pipelining_is_capped_per_feed_without_dropping_bytes() {
        let request = b"GET /p HTTP/1.1\r\nHost: x\r\n\r\n";
        let wire: Vec<u8> = request
            .iter()
            .copied()
            .cycle()
            .take(request.len() * 100)
            .collect();
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();

        let first = framer.feed(&wire, &mut sink);
        assert_eq!(first.messages_started, FEED_MAX_MESSAGES);
        assert!(first.consumed < wire.len());

        let second = framer.feed(&wire[first.consumed..], &mut sink);
        assert_eq!(
            first.messages_started + second.messages_started,
            100,
            "every pipelined message must be reported"
        );
        assert_eq!(sink.messages.len(), 100);
        assert_eq!(framer.state(), FramingState::Idle);
    }

    #[test]
    fn tunnel_101_stops_http_parsing() {
        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        framer.note_request_method("GET", true);
        let mut sink = Recorder::default();
        let outcome = framer.feed(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x00\x01raw",
            &mut sink,
        );
        assert_eq!(outcome.messages_completed, 1);
        assert_eq!(framer.state(), FramingState::TunnelPending);
        assert_eq!(framer.pending_bytes(), 5);
        assert_eq!(sink.messages.len(), 1);
        assert_eq!(
            sink.messages[0].end.as_ref().map(|end| end.framing),
            Some(BodyFraming::None)
        );

        let more = framer.feed(b"GET /nope HTTP/1.1\r\n\r\n", &mut sink);
        assert_eq!(more.messages_started, 0);
        assert_eq!(framer.state(), FramingState::TunnelPending);

        framer.tunnel_established();
        assert_eq!(framer.state(), FramingState::Tunnel);
        let after = framer.feed(b"GET /still-nope HTTP/1.1\r\n\r\n", &mut sink);
        assert_eq!(after.messages_started, 0);
        assert_eq!(sink.messages.len(), 1);
    }

    #[test]
    fn connect_request_enters_tunnel_pending_and_can_fail_back() {
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        let outcome = framer.feed(
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nearly",
            &mut sink,
        );
        assert_eq!(outcome.messages_completed, 1);
        assert_eq!(framer.state(), FramingState::TunnelPending);
        assert_eq!(framer.pending_bytes(), 5);
        assert_eq!(
            sink.messages[0].end.as_ref().map(|end| end.framing),
            Some(BodyFraming::None)
        );

        framer.tunnel_failed();
        assert_eq!(framer.state(), FramingState::Idle);
        let outcome = framer.feed(b"GET /after HTTP/1.1\r\nHost: x\r\n\r\n", &mut sink);
        assert_eq!(outcome.messages_started, 1);
        assert_eq!(sink.messages.len(), 2);
        assert_eq!(framer.state(), FramingState::Idle);
    }

    #[test]
    fn head_and_bodyless_statuses_complete_at_headers() {
        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        for method in ["HEAD", "GET", "GET", "GET"] {
            framer.note_request_method(method, false);
        }
        let mut sink = Recorder::default();
        let outcome = framer.feed(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nHTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 304 Not Modified\r\nContent-Length: 50\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
            &mut sink,
        );
        assert_eq!(outcome.messages_completed, 4);
        assert_eq!(
            sink.messages[0].end.as_ref().map(|end| end.framing),
            Some(BodyFraming::None)
        );
        assert_eq!(
            sink.messages[1].end.as_ref().map(|end| end.framing),
            Some(BodyFraming::None)
        );
        assert_eq!(
            sink.messages[2].end.as_ref().map(|end| end.framing),
            Some(BodyFraming::None)
        );
        assert_eq!(sink.messages[3].bytes, b"hi");
        assert_eq!(framer.state(), FramingState::Idle);
        assert!(framer.methods().is_empty());
    }

    #[test]
    fn informational_response_does_not_consume_the_method() {
        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        framer.note_request_method("GET", false);
        let mut sink = Recorder::default();
        framer.feed(b"HTTP/1.1 100 Continue\r\n\r\n", &mut sink);
        assert_eq!(framer.methods().len(), 1);
        assert_eq!(
            sink.messages[0]
                .start
                .as_ref()
                .map(|start| start.message_type),
            Some("informational")
        );
        framer.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi", &mut sink);
        assert_eq!(framer.methods().len(), 0);
        assert_eq!(
            sink.messages[1]
                .start
                .as_ref()
                .map(|start| start.message_type),
            Some("response")
        );
    }

    #[test]
    fn chunked_body_reports_raw_and_entity_bytes_with_trailers() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: yes\r\n\r\n";
        let header_end = wire
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()
            + 4;
        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        framer.note_request_method("GET", false);
        let mut sink = Recorder::default();
        for byte in wire {
            let outcome = framer.feed(std::slice::from_ref(byte), &mut sink);
            assert_eq!(outcome.consumed, 1);
        }

        assert_eq!(sink.messages.len(), 1);
        let end = sink.messages[0].end.as_ref().unwrap();
        assert_eq!(end.framing, BodyFraming::Chunked);
        assert_eq!(end.entity_bytes, 11);
        assert_eq!(end.body_bytes, (wire.len() - header_end) as u64);
        assert_eq!(
            end.trailers,
            vec![HeaderField {
                name: "X-Trailer".into(),
                value: " yes".into(),
            }]
        );
        assert_eq!(framer.state(), FramingState::Idle);
    }

    #[test]
    fn chunked_must_be_final_but_earlier_codings_are_framed() {
        let wire =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let messages = run_response(wire);
        assert_eq!(
            messages[0].end.as_ref().map(|end| end.framing),
            Some(BodyFraming::Chunked)
        );
        assert_eq!(
            messages[0].end.as_ref().map(|end| end.entity_bytes),
            Some(5)
        );

        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n";
        assert_eq!(
            first_opaque_reason_response(wire),
            Some("unsupported_transfer_encoding")
        );
    }

    #[test]
    fn malformed_chunk_framing_and_trailers_are_opaque() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZ\r\n";
        assert_eq!(first_opaque_reason_response(wire), Some("chunk_size"));

        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nxX\r\n";
        assert_eq!(first_opaque_reason_response(wire), Some("chunk_terminator"));

        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nbad\r\n\r\n";
        assert_eq!(first_opaque_reason_response(wire), Some("trailer_syntax"));
    }

    #[test]
    fn every_split_point_of_a_chunked_message_yields_the_same_end() {
        let wire =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0\r\n\r\n";
        let whole = run_response(wire);
        for split in 0..=wire.len() {
            let (a, b) = wire.split_at(split);
            assert_eq!(run_response_two(a, b), whole, "split at {split}");
        }
    }

    #[test]
    fn every_split_point_of_mixed_responses_is_stable() {
        let wire = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloHTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n";
        let methods = [("GET", false), ("GET", false), ("GET", false)];
        let whole = run_direction(CaptureDirection::ServerToClient, wire, &methods);
        for split in 0..=wire.len() {
            assert_eq!(
                run_parts(CaptureDirection::ServerToClient, wire, &methods, split),
                whole,
                "split at {split}"
            );
        }
    }

    #[test]
    fn every_split_point_of_head_and_get_responses_is_stable() {
        let wire =
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        let methods = [("HEAD", false), ("GET", false)];
        let whole = run_direction(CaptureDirection::ServerToClient, wire, &methods);
        for split in 0..=wire.len() {
            assert_eq!(
                run_parts(CaptureDirection::ServerToClient, wire, &methods, split),
                whole,
                "split at {split}"
            );
        }
    }

    #[test]
    fn every_split_point_of_a_close_delimited_response_is_stable() {
        let wire = b"HTTP/1.1 200 OK\r\n\r\nhello";
        let methods = [("GET", false)];
        let whole = run_direction(CaptureDirection::ServerToClient, wire, &methods);
        for split in 0..=wire.len() {
            assert_eq!(
                run_parts(CaptureDirection::ServerToClient, wire, &methods, split),
                whole,
                "split at {split}"
            );
        }
    }

    #[test]
    fn close_delimited_completes_at_finish() {
        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        framer.note_request_method("GET", false);
        let mut sink = Recorder::default();
        framer.feed(b"HTTP/1.1 200 OK\r\n\r\nhello", &mut sink);
        assert_eq!(framer.state(), FramingState::Body);
        assert!(sink.messages[0].end.is_none());

        framer.finish(&mut sink);
        let end = sink.messages[0].end.as_ref().unwrap();
        assert_eq!(end.framing, BodyFraming::CloseDelimited);
        assert_eq!(end.body_bytes, 5);
        assert_eq!(end.entity_bytes, 5);
        assert_eq!(framer.state(), FramingState::Done);
    }

    #[test]
    fn incomplete_fixed_body_aborts_at_finish() {
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        framer.feed(
            b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc",
            &mut sink,
        );
        framer.finish(&mut sink);
        let aborted = sink.messages[0].aborted.unwrap();
        assert_eq!(aborted.0, "eof_incomplete");
        assert!(aborted.1 > 3);
        assert_eq!(framer.state(), FramingState::Done);
    }

    #[test]
    fn method_unknown_is_opaque() {
        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        let mut sink = Recorder::default();
        let outcome = framer.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", &mut sink);
        assert_eq!(outcome.messages_opaque, 1);
        assert_eq!(
            sink.messages[0].opaque.map(|(reason, _)| reason),
            Some("method_unknown")
        );
        assert_eq!(framer.state(), FramingState::Opaque);
    }

    #[test]
    fn method_queue_overflow_marks_the_response_opaque() {
        let mut framer = BoundaryFramer::new(CaptureDirection::ServerToClient);
        for _ in 0..METHOD_QUEUE_MAX {
            assert_eq!(
                framer.note_request_method("GET", false),
                MethodNote::Recorded
            );
        }
        assert_eq!(framer.note_request_method("GET", false), MethodNote::Full);
        let mut sink = Recorder::default();
        let outcome = framer.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", &mut sink);
        assert_eq!(outcome.messages_opaque, 1);
        assert_eq!(
            sink.messages[0].opaque.map(|(reason, _)| reason),
            Some("method_queue_limit")
        );
    }

    #[test]
    fn http2_signals_are_opaque_passthrough() {
        for wire in [
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n".as_slice(),
        ] {
            let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
            let mut sink = Recorder::default();
            let outcome = framer.feed(wire, &mut sink);
            assert_eq!(outcome.messages_opaque, 1);
            assert_eq!(
                sink.messages[0].opaque.map(|(reason, _)| reason),
                Some("http2_passthrough")
            );
            assert_eq!(framer.state(), FramingState::Opaque);
        }
    }

    #[test]
    fn half_close_is_per_direction() {
        let mut client = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut server = BoundaryFramer::new(CaptureDirection::ServerToClient);
        server.note_request_method("GET", false);
        let mut client_sink = Recorder::default();
        let mut server_sink = Recorder::default();

        client.feed(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", &mut client_sink);
        client.finish(&mut client_sink);
        assert_eq!(client.state(), FramingState::Done);
        assert_eq!(client_sink.messages.len(), 1);
        assert!(client_sink.messages[0].end.is_some());

        server.feed(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
            &mut server_sink,
        );
        assert_eq!(server.state(), FramingState::Idle);
        assert_eq!(server_sink.messages.len(), 1);
        assert!(server_sink.messages[0].end.is_some());
    }

    #[test]
    fn work_and_memory_bounds_are_explicit() {
        let mut framer = BoundaryFramer::new(CaptureDirection::ClientToServer);
        let mut sink = Recorder::default();
        let wire = b"GET / HTTP/1.1\r\nHost: x\r\nX-A: 1\r\n\r\n";
        let outcome = framer.feed(wire, &mut sink);
        assert_eq!(outcome.messages_started, 1);
        assert_eq!(framer.work().header_blocks_validated, 1);
        assert_eq!(framer.work().httparse_calls, 1);
        assert_eq!(framer.work().raw_header_scan_bytes, wire.len() as u64);
        assert!(framer.header_buffer_capacity() <= CAPTURE_HEADER_BLOCK_MAX);
        assert!(framer.methods().len() <= METHOD_QUEUE_MAX);

        let mut server = BoundaryFramer::new(CaptureDirection::ServerToClient);
        server.note_request_method("GET", true);
        let mut server_sink = Recorder::default();
        server.feed(
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
            &mut server_sink,
        );
        server.feed(&vec![b'z'; 32 * 1024], &mut server_sink);
        assert!(server.pending_bytes() <= TUNNEL_PENDING_MAX);
        assert!(server.pending_overflowed());
    }
}
