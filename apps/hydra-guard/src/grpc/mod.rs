//! Guard gRPC services.
//!
//! Guard exposes three bounded services over one protected Unix-domain socket:
//!
//! * `GuardControl` — status, desired snapshot apply, ACK floor;
//! * `GuardTelemetry` — bounded durable `EventBatch` stream;
//! * `GuardDiagnostics` — bounded flow history and raw-prefix reads.
//!
//! Handlers validate and translate; they never touch the kernel directly and
//! never await Core. The data path continues while a client is absent or slow.

pub mod control;
pub mod diagnostics;
pub mod mirror;
mod networks;
pub mod snapshot;
pub mod telemetry;

use crate::capture::mirroring::engine::MirrorEngine;
use crate::capture::supervisor::CaptureSupervisor;
use crate::state::State;
use crate::telemetry::CapturePipeline;
use hydra_capture::CaptureSpool;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

/// Maximum encode size for one diagnostics response: a 4 KiB guard body page
/// plus bounded metadata. Wider than the page so the exact page size fits.
pub const DIAGNOSTICS_ENCODING_LIMIT: usize = 64 * 1024;

/// Maximum events sent in one telemetry batch. Mirrors the proxy consumer's
/// coalescing bound so Core observes the same shape from both data planes.
pub const MAX_BATCH_EVENTS: u32 = 128;

/// Maximum events read from the spool per tail attempt.
pub const MAX_TAIL_EVENTS: usize = 64;

/// Shared RPC handle.
#[derive(Clone)]
pub struct Rpc {
    pub state: Arc<State>,
    pub shutdown: CancellationToken,
    /// One `GuardTelemetry` stream per Guard process: a second concurrent
    /// consumer would split the durable timeline and produce duplicate rows.
    pub telemetry: Arc<Semaphore>,
    pub spool: Option<Arc<CaptureSpool>>,
    pub spool_path: Option<PathBuf>,
    pub pipeline: Option<Arc<CapturePipeline>>,
    /// Diagnostic mirror engine. `None` until the app constructs it; mirroring
    /// then reports disabled and an apply is refused.
    pub mirror: Option<Arc<MirrorEngine>>,
    /// Live capture gauges (current flows, pending bytes), shared with the
    /// capture task. `None` before capture starts.
    pub live: Option<Arc<crate::capture::task::LiveStats>>,
    /// Capture lifecycle owner. The service snapshot handler goes through it so
    /// the kernel scope, userspace index and drain task change together.
    pub supervisor: Option<Arc<CaptureSupervisor>>,
    /// Applied rule snapshot coordinator. `None` until the app constructs it;
    /// rule applies are then refused instead of recorded as applied.
    pub rules: Option<Arc<crate::inspection::rules::RuleCoordinator>>,
    /// INLINE packet decision lifecycle. `None` unless the build has the
    /// `inline` feature and `[inline].enabled` is set.
    pub inline: Option<Arc<crate::enforcement::inline::lifecycle::InlineLifecycle>>,
    /// Whether the compiled inline decision path is enabled by configuration.
    /// Snapshot validation refuses INLINE services otherwise.
    pub inline_enabled: bool,
    /// Relay listeners (fake-flag substitution). `None` never happens in the
    /// production wiring, but tests may omit it; a relay apply without a
    /// manager is then a typed refusal, never a silent no-op.
    pub relay: Option<Arc<crate::relay::RelayManager>>,
}

impl Rpc {
    pub fn new(state: Arc<State>, shutdown: CancellationToken) -> Self {
        Self {
            state,
            shutdown,
            telemetry: Arc::new(Semaphore::new(1)),
            spool: None,
            spool_path: None,
            pipeline: None,
            mirror: None,
            live: None,
            supervisor: None,
            rules: None,
            inline: None,
            inline_enabled: false,
            relay: None,
        }
    }

    pub fn with_capture(
        mut self,
        spool: Arc<CaptureSpool>,
        spool_path: PathBuf,
        pipeline: Arc<CapturePipeline>,
    ) -> Self {
        self.spool = Some(spool);
        self.spool_path = Some(spool_path);
        self.pipeline = Some(pipeline.clone());
        self.rules = Some(Arc::new(crate::inspection::rules::RuleCoordinator::new()));
        if let Some(rules) = self.rules.as_ref() {
            pipeline.set_inspector(rules.clone());
        }
        self
    }

    pub fn with_mirror(mut self, mirror: Arc<MirrorEngine>) -> Self {
        self.mirror = Some(mirror);
        self
    }

    pub fn with_live(mut self, live: Arc<crate::capture::task::LiveStats>) -> Self {
        self.live = Some(live);
        self
    }

    pub fn with_supervisor(mut self, supervisor: Arc<CaptureSupervisor>) -> Self {
        self.live = Some(supervisor.live());
        self.supervisor = Some(supervisor);
        self
    }

    /// Project the relay manager's measured listener rows onto the wire.
    /// `running` and `failed` are measured listener states, never an inferred
    /// apply outcome.
    pub async fn relay_rows(&self) -> Vec<crate::relay::ListenerRow> {
        match self.relay.as_ref() {
            Some(relay) => relay.status_rows().await,
            None => Vec::new(),
        }
    }
}

pub(crate) fn now() -> prost_types::Timestamp {
    prost_types::Timestamp::from(std::time::SystemTime::now())
}

#[cfg(test)]
mod tests;
