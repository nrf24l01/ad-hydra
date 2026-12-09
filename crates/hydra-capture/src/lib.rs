//! Bounded durable capture primitives shared by both data planes.
//!
//! This crate is the **extraction** of the Proxy's approved capture spool (design §9): the
//! producer side that turns one parsed capture event into a durable, sequence-ordered record and
//! serves replay/tail/ACK to the Core consumer. Nothing here inspects traffic, opens a network
//! socket, or touches SQLite; the spool is a bounded local append-only log with explicit loss.
//!
//! Two concrete producers share it:
//!
//! * `hydra-proxy` on its existing capture path (unchanged semantics, import rewiring only);
//! * `hydra-guard` on its kernel-capture path.
//!
//! Core is **not** a producer: it only consumes and commits. Core never depends on this crate;
//! the durable wire events it already reads are unchanged.
//!
//! `#![forbid(unsafe_code)]` (inherited from the workspace lint) is kept here: the spool is
//! ordinary safe Rust over `std`/`tokio` file and channel primitives.
//!
//! ## Guarantees preserved by the extraction
//!
//! * fsync-before-publication: `durable_seq` advances only after segment bytes **and**
//!   `state.json` are durable;
//! * a single writer thread assigns every sequence, so the durable stream is contiguous;
//! * epoch identity is a directory property and an epoch change is never a silent renumber;
//! * `range_state` is the only authority on a gap; a higher sequence arriving never proves loss;
//! * an ACK floor is persisted before segments are trimmed;
//! * a persistent write failure halts admission and is visible in status;
//! * quarantine/recovery never silently drops or reuses a sequence.
//!
//! ## Producer-observer seam
//!
//! [`SpoolObserver`], [`SpoolObservation`], [`SpoolStage`] and [`SpoolTraceIdentity`] are the
//! primitive, tracer-free observation surface. `wants` runs before any identity clone so the
//! default (no observer) path is inert.

#![forbid(unsafe_code)]

pub mod spool;

pub use spool::loss::{LossReason, LossSnapshot};
pub use spool::state::{Gate, RangeState};
pub use spool::{
    AdmissionOutcome, CaptureSpool, CaptureSpoolConfig, SpoolObservation, SpoolObserver,
    SpoolStage, SpoolStatus, SpoolTraceIdentity,
};
