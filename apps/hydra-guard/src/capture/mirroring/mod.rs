//! Diagnostic mirroring engine owned by the active data plane.
//!
//! This module is wired as `capture::mirroring` by the Guard crate owner. It exposes:
//!
//! * [`MirrorEngine::try_enqueue`] — nonblocking normalized-observation enqueue;
//! * [`MirrorEngine::apply`] — revisioned, validated snapshot replacement;
//! * [`MirrorEngine::status`] — bounded counters/health;
//! * [`MirrorEngine::shutdown`] — bounded drain with explicit loss.
//!
//! No function here mutates service or filter state. Mirror records are independent diagnostics;
//! forwarding, flag substitution, response selection and enforcement are different subsystems.

pub mod clock;
pub mod config;
pub mod dedupe;
pub mod engine;
pub mod observation;
pub mod queue;
pub mod record;
pub mod sink;
pub mod stats;
#[cfg(test)]
pub(crate) mod testing;

pub use clock::{ManualClock, MirrorClock, SystemClock};
pub use config::{ArchiveLimits, DEFAULT_ARCHIVE_ROOT, MirrorEngineConfig, MirrorEngineError};
pub use engine::{
    ApplyOutcome, DropReason, EnqueueOutcome, FilterReason, MirrorEngine, ShutdownReport,
};
pub use observation::{MirrorObservation, MirrorOrigin, ObservationKey};
pub use record::{MirrorRecord, RECORD_FORMAT_VERSION};
pub use sink::archive::ArchiveSink;
pub use sink::collector::{CollectorSink, CollectorTransport, StdCollectorTransport};
pub use sink::secret::{SecretBytes, SecretError, SecretResolver};
pub use sink::{
    GuardSinkFactory, MirrorSink, MirrorSinkFactory, SinkError, SinkErrorKind, SinkKind,
};
pub use stats::{MirrorHealth, MirrorStatus, PolicyStatus, SinkHealth, SinkState};
