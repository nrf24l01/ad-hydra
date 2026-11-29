//! Visible-traffic capture: raw bytes first, parsed fields supplemental.
//!
//! Task 4 owns the bounded raw-message store and its append pipeline. Parser
//! workers, publication and relay integration are later tasks.
//!
//! Task 4 owns the tested store; Task 5 (workers/publication) and Task 7 (relay
//! wiring) are the first production consumers. The `dead_code` allow is scoped
//! to this module tree and must be removed when Task 7 wires the store, so real
//! dead code cannot hide behind it.
#![allow(dead_code)]

pub(crate) mod append;
pub mod store;
pub mod workers;
