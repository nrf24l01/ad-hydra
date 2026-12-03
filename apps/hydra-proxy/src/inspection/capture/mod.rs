//! Visible-traffic capture: raw bytes first, parsed fields supplemental.
//!
//! Layout:
//!
//! - [`store`] owns the bounded raw-message store (RAM tier + crash-safe disk
//!   tier, non-blocking append admission).
//! - [`workers`] owns the bounded L2 reparse pool and event assembly.
//! - [`relay`] is the relay-side pipeline: L1 framing, bounded store admission
//!   and worker scheduling, one per flow direction.
//!
//! Task 7 wires the store and workers into the relay, so the temporary
//! `dead_code` allow from Task 4 is gone: real dead code must not hide here.
//! Body-fetch readers (Task 8) and spool replay (Task 10) are the remaining
//! consumers of the store's read API.

pub(crate) mod append;
pub(crate) mod probe_trace;
pub mod relay;
pub mod store;
pub mod workers;
