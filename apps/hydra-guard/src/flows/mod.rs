//! Flow identity, coverage and bounded TCP/UDP tracking.
//!
//! The capture pipeline hands decoded observations to [`table::FlowTable`] and
//! receives ordered lifecycle events. This module is pure: no sockets, files,
//! async runtime, Core dependency or verdict logic.

pub mod coverage;
pub mod key;
pub mod table;

#[cfg(test)]
mod tests;

pub use coverage::{Coverage, CoverageAccum};
pub use key::{Direction, FlowKey, Identity, Transport};
pub use table::{
    ClosedEvent, DroppedEvent, FlowEvent, FlowTable, Limits, LossEvent, MessageEvent, MessageState,
    Observation, OpenedEvent, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN, TableStats,
};
