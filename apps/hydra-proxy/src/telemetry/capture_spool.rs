//! Capture spool, now provided by the shared `hydra-capture` crate.
//!
//! The bounded durable spool was extracted to `crates/hydra-capture` so the Proxy and Guard
//! share one implementation (the approved M2 extraction). The Proxy keeps its existing module
//! path and re-exports, so no Proxy call site or test changed its meaning; only the import target
//! moved.
//!
//! Nothing here is Proxy-specific: re-export only. The full module paths are kept because
//! existing Proxy code (and its tests) names them explicitly, even where a given build does not
//! touch every one.
#![allow(unused_imports)]

pub use hydra_capture::spool::{SpoolStatus, loss::LossSnapshot, state::Gate, state::RangeState};
pub use hydra_capture::spool::{admission, format, loss, recovery, segments, state, writer};
pub use hydra_capture::{AdmissionOutcome, CaptureSpool, CaptureSpoolConfig};
pub use hydra_capture::{SpoolObservation, SpoolObserver, SpoolStage, SpoolTraceIdentity};

/// Test-only helper that other Proxy test modules used from this path.
#[cfg(test)]
pub mod tests {
    pub use hydra_capture::spool::offsets::record_offsets as record_offsets_for_test;
}
