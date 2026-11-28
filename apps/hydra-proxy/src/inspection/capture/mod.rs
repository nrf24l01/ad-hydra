#![allow(dead_code)] // Task 7 wires this store into the relay; Task 4 owns the tested module.

//! Visible-traffic capture: raw bytes first, parsed fields supplemental.
//!
//! Task 4 owns the bounded raw-message store and its append pipeline. Parser
//! workers, publication and relay integration are later tasks.

pub(crate) mod append;
pub mod store;
