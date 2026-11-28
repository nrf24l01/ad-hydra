//! L1 incremental HTTP/1.x boundary framing for visible capture.
//!
//! L1 is deliberately cheap: it finds message boundaries and body framing from
//! the newly received bytes only. It never re-parses the accumulated message.
//! Full-prefix semantic parsing is L2 (a later task) and always starts at byte
//! zero of the message prefix.
//!
//! Byte reporting contract:
//!
//! - [`BoundarySink::message_started`] carries the complete raw header block
//!   (start line, ordered fields and the terminating `CRLFCRLF`) exactly once.
//! - [`BoundarySink::message_bytes`] carries every subsequent raw wire byte of
//!   the message: body bytes, chunk size lines, chunk extensions, chunk CRLFs
//!   and trailers. A consumer appends the header block first and then these
//!   slices to reconstruct the exact raw prefix.
//!
//! Framing failures never change relay bytes. They end semantic framing for
//! the affected direction only; the other direction keeps its own state.

mod boundary;
mod headers;
mod method_queue;

/// Bound on one request target (design §5.2.3 / §13).
pub(crate) const TARGET_MAX: usize = 8 * 1024;
/// Bound on one header or trailer field value.
pub(crate) const FIELD_VALUE_MAX: usize = 8 * 1024;

pub use boundary::{
    BodyFraming, BoundaryFramer, BoundaryOutcome, BoundarySink, FramerWork, FramingState,
    MessageEnd, StartLine,
};
pub use method_queue::{MethodNote, MethodQueue, RequestMethod};
