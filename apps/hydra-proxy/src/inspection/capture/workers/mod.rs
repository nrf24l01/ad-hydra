//! Bounded L2 reparse workers and capture event publication.
//!
//! L1 boundary framing runs on the relay task. This module owns the second
//! layer: a fixed pool of blocking worker threads re-parses immutable message
//! prefixes from byte zero and publishes supplemental parsed results.
//!
//! Invariants:
//!
//! - A worker parses exactly `0..generation` from its job. It never reads the
//!   store's later length under an older generation.
//! - Non-final passes are owned here: [`CaptureWorkers::observe`] routes an
//!   observed prefix through that message's [`MilestoneSchedule`], so the
//!   geometric thresholds (and the proven `< 3n` work bound) have exactly one
//!   owner and cannot be skipped by a caller that submits per chunk.
//! - `final` requires the store durability fence (`durable_prefix >=
//!   final_len`) *and* a successful full-prefix pass. A queue-full, fsync or
//!   parse failure is published as an honest terminal state, never as `final`.
//! - Raw bytes remain visible: every publication carries a `body_ref` when the
//!   store still holds the message, including `opaque`/`incomplete` results.
//! - Blocking work (store seal/checkpoint, disk reads, parsing) never runs on
//!   the relay or a Tokio worker thread. The pool is fixed and spawned once.
//! - `submit`/`observe` never block on a publisher, a parse or disk. A rejected
//!   final is handed to the bounded rejection lane and published by a worker,
//!   so the relay never waits on the capture sink.
//! - Shutdown is bounded: queued jobs are dropped, an in-flight pass aborts at
//!   its next bounded read window, and worker threads are joined.

pub(crate) mod publish;
pub(crate) mod queue;

use super::probe_trace::{self, Stage};
use crate::inspection::capture::store::{
    CaptureStore, FinalParseContext, MessageHandle, MessageStatus, RecoveredFinal, RecoveryReport,
    SealedMessage,
};
use hydra_domain::capture::{
    CaptureDirection, CaptureMessageId, CapturePlacement, CaptureState, MAX_MESSAGE_BYTES,
};
use hydra_protocol_runtime::http_stream::{
    BodyFraming, BoundaryFramer, BoundarySink, MessageEnd, MessageReader, MilestoneSchedule,
    ParseCompletion, ParseFailure, StartLine, parse_full, parse_full_with_completion,
};
use std::{
    collections::{HashMap, VecDeque},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

#[allow(unused_imports)] // Task 7 consumes the event type through this module.
pub use publish::{CaptureEvent, CapturePublisher};

/// Hard bound on the startup recovery backlog. The store's active-message cap
/// is smaller, so this only guards against a malformed recovery report.
const RECOVERY_BACKLOG_MAX: usize = 4096;
/// Hard bound on the rejection lane: finals that could not be admitted are
/// published by a worker, never on the caller's thread.
const REJECTION_LANE_MAX: usize = 256;
/// Bound on a protocol id carried by a terminal event (matches the SDK's
/// 128-byte protocol-name bound).
const TERMINAL_PROTOCOL_ID_MAX: usize = 128;

/// A protocol id must be non-empty, bounded, and limited to `[A-Za-z0-9._-]`
/// so it can never bloat the event or smuggle control bytes.
fn is_bounded_protocol_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= TERMINAL_PROTOCOL_ID_MAX
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Bounded wait for the store worker to commit an admitted prefix before an L1
/// terminal is published. Worker-thread only; never on the relay.
const TERMINAL_FLUSH_MAX_MS: u64 = 2_000;
const TERMINAL_FLUSH_STEP_MS: u64 = 2;

/// Fixed worker pool and queue bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkersConfig {
    /// Blocking reparse threads (1-4, default 2).
    pub workers: usize,
    /// Maximum queued jobs (default 64).
    pub jobs: usize,
    /// Maximum queued metadata bytes (default 8 MiB).
    pub metadata_bytes: u64,
    /// Coalescing gate in milliseconds (default 250).
    pub gate_ms: u64,
}

impl Default for WorkersConfig {
    fn default() -> Self {
        Self {
            workers: 2,
            jobs: 64,
            metadata_bytes: 8 * 1024 * 1024,
            gate_ms: 250,
        }
    }
}

/// One immutable reparse job. `generation` is the exact prefix length to parse.
#[derive(Clone, Debug)]
pub struct ReparseJob {
    pub message_id: CaptureMessageId,
    pub service_id: String,
    pub direction: CaptureDirection,
    pub generation: u64,
    /// `Some(final_len)` for the mandatory final pass.
    pub final_len: Option<u64>,
    pub start: StartLine,
    pub framing: BodyFraming,
    pub placement: CapturePlacement,
    /// Completion context for a final pass (Open for milestones).
    pub completion: ParseCompletion,
    /// Raw L1 bytes accumulated for the message. This is `wire_bytes`; it can
    /// exceed `generation` for a capped or backpressured message.
    pub observed_len: u64,
    /// Recovery jobs derive their L1 hints from the durable bytes. A recovered
    /// final with a persisted context sets this to `false` and supplies the
    /// exact original context instead.
    pub recovered: bool,
    /// Persisted final identity, republished verbatim on recovery.
    pub checkpoint: Option<FinalCheckpoint>,
    /// A recovery-side defect (for example a torn tail) that must stay
    /// `incomplete` even if the shortened prefix happens to parse cleanly.
    pub recovery_reason: Option<&'static str>,
    /// L1-decided terminal state. When set the job publishes this outcome
    /// instead of parsing, so a message with no trustworthy framing still gets
    /// an ordered, revision-tracked terminal event.
    pub terminal: Option<TerminalOutcome>,
}

/// A terminal outcome decided by L1 rather than by an L2 parse.
///
/// Used when the relay must publish `opaque`/`incomplete`/`aborted` for a
/// message it cannot reparse. Routing it through the worker facade keeps the
/// producer revision, the per-message serial and the terminal barrier intact;
/// publishing it inline from the relay would let a queued milestone overwrite
/// it with a lower revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TerminalOutcome {
    pub state: CaptureState,
    /// Bounded reason code (`body_level_failure`, `header_limit`, ...).
    pub reason: &'static str,
    /// Byte offset of the failure when L1 knows it (`opaque` only). `None`
    /// means "unknown", never a fabricated `0`.
    pub opaque_offset: Option<u64>,
    /// Protocol identity of the message (`http`, `raw`, `utf8`, or a plugin id).
    /// Defaults to native HTTP, the only protocol the L2 parser handles.
    pub protocol_id: &'static str,
    /// Whether a whole-prefix reparse is supported for this protocol. Native
    /// HTTP is; raw/UTF-8/WASM are not, and a terminal for them must not claim
    /// otherwise.
    pub entire_parse_supported: bool,
}

impl TerminalOutcome {
    /// Only `opaque`/`incomplete`/`aborted` are L1 terminal outcomes. `final`
    /// must go through [`CaptureWorkers::observe_final`] so both fences run.
    pub fn is_l1_terminal(&self) -> bool {
        matches!(
            self.state,
            CaptureState::Opaque | CaptureState::Incomplete | CaptureState::Aborted
        )
    }

    pub fn new(state: CaptureState, reason: &'static str) -> Self {
        Self {
            state,
            reason,
            opaque_offset: None,
            protocol_id: "http",
            entire_parse_supported: true,
        }
    }

    /// Describe the message's protocol and reparse capability.
    ///
    /// `protocol_id` is an untrusted plugin identifier: it is bounded and
    /// sanitized here, once per terminal (never per read), so a hostile value
    /// cannot grow the event or carry control bytes.
    pub fn with_protocol(
        mut self,
        protocol_id: &'static str,
        entire_parse_supported: bool,
    ) -> Self {
        self.protocol_id = protocol_id;
        self.entire_parse_supported = entire_parse_supported;
        self
    }

    /// Bounded, sanitized protocol id. Unknown/oversized ids collapse to `raw`
    /// with no reparse claim.
    fn normalized_protocol(&self) -> (&'static str, bool) {
        if !is_bounded_protocol_id(self.protocol_id) {
            return ("raw", false);
        }
        // Only native HTTP can claim a whole-prefix reparse.
        if self.protocol_id != "http" && self.entire_parse_supported {
            return (self.protocol_id, false);
        }
        (self.protocol_id, self.entire_parse_supported)
    }

    pub fn with_opaque_offset(mut self, offset: Option<u64>) -> Self {
        self.opaque_offset = offset;
        self
    }
}

/// Persisted final `event_id`/`revision` from a recovered sidecar.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalCheckpoint {
    pub event_id: String,
    pub revision: u64,
}

impl ReparseJob {
    /// Build an already-scheduled milestone job.
    ///
    /// Production callers use [`CaptureWorkers::observe`], which derives the
    /// generation from the message's geometric schedule. This constructor is
    /// the low-level path for tests and for recovery.
    pub fn milestone(
        message_id: CaptureMessageId,
        service_id: impl Into<String>,
        generation: u64,
        start: StartLine,
        framing: BodyFraming,
        placement: CapturePlacement,
    ) -> Self {
        Self {
            direction: message_id.direction,
            message_id,
            service_id: service_id.into(),
            generation,
            final_len: None,
            start,
            framing,
            placement,
            completion: ParseCompletion::Open,
            observed_len: generation,
            recovered: false,
            checkpoint: None,
            recovery_reason: None,
            terminal: None,
        }
    }

    pub fn final_pass(
        message_id: CaptureMessageId,
        service_id: impl Into<String>,
        final_len: u64,
        start: StartLine,
        framing: BodyFraming,
        placement: CapturePlacement,
        completion: ParseCompletion,
    ) -> Self {
        Self {
            direction: message_id.direction,
            message_id,
            service_id: service_id.into(),
            generation: final_len,
            final_len: Some(final_len),
            start,
            framing,
            placement,
            completion,
            observed_len: final_len,
            recovered: false,
            checkpoint: None,
            recovery_reason: None,
            terminal: None,
        }
    }

    pub(crate) fn recovered_final(
        id: CaptureMessageId,
        service_id: impl Into<String>,
        placement: CapturePlacement,
        durable_prefix: u64,
        checkpoint: Option<FinalCheckpoint>,
        recovery_reason: Option<&'static str>,
        context: Option<FinalParseContext>,
    ) -> Self {
        // A persisted final carries the exact context that produced it. Without
        // one (older sidecar) the bytes alone cannot reproduce a
        // close-delimited or bodyless-`HEAD` final, so the job derives hints and
        // is treated as aborted; it then publishes with a fresh event id rather
        // than reusing the persisted final identity for a different state.
        let (start, framing, completion, recovered) = match context {
            Some(context) => (context.start, context.framing, context.completion, false),
            None => (
                StartLine::default(),
                BodyFraming::None,
                ParseCompletion::Aborted,
                true,
            ),
        };
        Self {
            direction: id.direction,
            message_id: id,
            service_id: service_id.into(),
            generation: durable_prefix,
            final_len: Some(durable_prefix),
            start,
            framing,
            placement,
            completion,
            observed_len: durable_prefix,
            recovered,
            checkpoint,
            recovery_reason,
            terminal: None,
        }
    }

    /// A terminal job for a message L1 could not hand to a normal L2 pass.
    ///
    /// It is a *final* job (`final_len = Some(prefix)`) so it uses the reserved
    /// final share, supersedes a queued milestone and gets worker priority. It
    /// never parses and never claims `final`.
    #[allow(clippy::too_many_arguments)] // Mirrors ReparseJob's explicit context fields; one constructor call site.
    pub fn terminal_pass(
        message_id: CaptureMessageId,
        service_id: impl Into<String>,
        captured_prefix: u64,
        observed_len: u64,
        start: StartLine,
        framing: BodyFraming,
        placement: CapturePlacement,
        outcome: TerminalOutcome,
    ) -> Self {
        Self {
            direction: message_id.direction,
            message_id,
            service_id: service_id.into(),
            generation: captured_prefix,
            final_len: Some(captured_prefix),
            start,
            framing,
            placement,
            completion: ParseCompletion::Aborted,
            observed_len,
            recovered: false,
            checkpoint: None,
            recovery_reason: None,
            terminal: Some(outcome),
        }
    }

    /// Record the raw L1 byte total for `wire_bytes`.
    pub fn with_observed_len(mut self, observed_len: u64) -> Self {
        self.observed_len = observed_len;
        self
    }

    pub fn is_final(&self) -> bool {
        self.final_len.is_some()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmitOutcome {
    /// The job was admitted to the queue.
    Queued,
    /// An existing queued job for the message already covers this generation,
    /// or no new geometric threshold was crossed.
    Coalesced,
    /// A non-final job was discarded because the queue was full.
    Dropped,
    /// A final job could not be admitted; a worker publishes an incomplete
    /// event from the bounded rejection lane.
    FinalRejected,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WorkerCounters {
    /// Cumulative jobs admitted to the queue.
    pub queued: u64,
    /// Non-final jobs dropped because the queue (or the service share) was full.
    pub dropped_non_final: u64,
    /// Final jobs that could not be admitted.
    pub final_rejected: u64,
    /// Dispatched jobs discarded because a newer generation existed. This is the
    /// expected coalescing outcome and is **not** loss.
    pub stale: u64,
    /// Rejections dropped because the bounded rejection lane was full.
    pub rejection_dropped: u64,
    /// Any actual loss happened (dropped non-final, rejected final or a dropped
    /// rejection). Stale suppression does not set this.
    pub lag: bool,
}

pub struct CaptureWorkers {
    shared: Arc<Shared>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

struct Shared {
    store: Arc<CaptureStore>,
    publisher: Arc<dyn CapturePublisher>,
    queue: Mutex<JobQueue>,
    /// Bounded recovery work. It bypasses the live queue so a persisted final
    /// can never be rejected as `worker_queue_full` during startup catch-up.
    recovery: Mutex<VecDeque<ReparseJob>>,
    /// Bounded terminal lane for rejections. `submit` never calls the publisher.
    rejections: Mutex<VecDeque<Rejection>>,
    wake: Condvar,
    index: Mutex<ActiveIndex>,
    stop: AtomicBool,
    shutdown: CancellationToken,
    stale: AtomicU64,
    rejection_dropped: AtomicU64,
    /// Finals rejected outside `JobQueue::submit` (index full / no workers).
    final_rejected: AtomicU64,
    alive: AtomicUsize,
}

struct Rejection {
    job: ReparseJob,
    reason: &'static str,
}

impl CaptureWorkers {
    /// Start the fixed blocking worker pool and enqueue recovery work.
    pub fn start(
        store: Arc<CaptureStore>,
        publisher: Arc<dyn CapturePublisher>,
        config: WorkersConfig,
        shutdown: CancellationToken,
    ) -> Arc<Self> {
        let workers = config.workers.clamp(1, 4);
        let shared = Arc::new(Shared {
            store,
            publisher,
            queue: Mutex::new(JobQueue::new(
                config.jobs.max(1),
                config.metadata_bytes.max(1),
                config.gate_ms,
            )),
            recovery: Mutex::new(VecDeque::new()),
            rejections: Mutex::new(VecDeque::new()),
            wake: Condvar::new(),
            index: Mutex::new(ActiveIndex::new(
                (config.jobs.max(1).saturating_mul(64)).clamp(256, 8192),
            )),
            stop: AtomicBool::new(false),
            shutdown,
            stale: AtomicU64::new(0),
            rejection_dropped: AtomicU64::new(0),
            final_rejected: AtomicU64::new(0),
            alive: AtomicUsize::new(0),
        });
        let mut threads = Vec::with_capacity(workers);
        shared.alive.store(workers, Ordering::Release);
        for index in 0..workers {
            let worker_shared = shared.clone();
            match thread::Builder::new()
                .name(format!("capture-reparse-{index}"))
                .spawn(move || run_worker(worker_shared))
            {
                Ok(handle) => threads.push(handle),
                Err(error) => {
                    shared.alive.fetch_sub(1, Ordering::AcqRel);
                    tracing::error!(%error, "capture reparse worker spawn failed");
                }
            }
        }
        let report = shared.store.recovery();
        resume_shared(&shared, &report);
        Arc::new(Self {
            shared,
            threads: Mutex::new(threads),
        })
    }

    /// Production milestone entry point.
    ///
    /// Routes the observed L1 prefix through this message's geometric
    /// [`MilestoneSchedule`]. A pass exists only when a `B0`/doubling threshold
    /// was crossed; the 250 ms gate only coalesces already-created jobs, and
    /// elapsed time never creates one. The returned job's generation is the
    /// immutable prefix to parse (`0..generation`).
    ///
    /// `Coalesced` means no new pass was created (no threshold crossed, or the
    /// crossing merged into a queued job).
    pub fn observe(
        &self,
        message_id: CaptureMessageId,
        service_id: impl Into<String>,
        observed_len: u64,
        start: StartLine,
        framing: BodyFraming,
        placement: CapturePlacement,
    ) -> SubmitOutcome {
        let generation = {
            let mut index = self.shared.index.lock().unwrap_or_else(|e| e.into_inner());
            if index.ensure(&message_id.as_string(), 0).is_err() {
                return SubmitOutcome::Dropped;
            }
            index.observe(&message_id.as_string(), observed_len)
        };
        let Some(generation) = generation else {
            return SubmitOutcome::Coalesced;
        };
        let job = ReparseJob::milestone(
            message_id, service_id, generation, start, framing, placement,
        )
        .with_observed_len(observed_len);
        submit_shared(&self.shared, job)
    }

    /// Production final entry point. Records the mandatory final pass in the
    /// message's schedule, then submits it.
    ///
    /// `observed_len` is the raw L1 byte total (`wire_bytes`), which can exceed
    /// `final_len` for a capped or backpressured message.
    #[allow(clippy::too_many_arguments)] // Mirrors ReparseJob's explicit context fields.
    pub fn observe_final(
        &self,
        message_id: CaptureMessageId,
        service_id: impl Into<String>,
        final_len: u64,
        observed_len: u64,
        start: StartLine,
        framing: BodyFraming,
        placement: CapturePlacement,
        completion: ParseCompletion,
    ) -> SubmitOutcome {
        let key = message_id.as_string();
        let ensured = {
            // The index guard must never be held while taking the rejection lane:
            // that would invert the worker's `serial -> index` order into
            // `index -> rejections` and can deadlock the relay.
            let mut index = self.shared.index.lock().unwrap_or_else(|e| e.into_inner());
            match index.ensure(&key, final_len) {
                Ok(()) => {
                    index.finalize(&key, final_len);
                    Ok(())
                }
                Err(()) => Err(()),
            }
        };
        let job = ReparseJob::final_pass(
            message_id, service_id, final_len, start, framing, placement, completion,
        )
        .with_observed_len(observed_len);
        if ensured.is_err() {
            enqueue_rejection(&self.shared, &job, "worker_index_full", true);
            return SubmitOutcome::FinalRejected;
        }
        probe_trace::ProbeTrace::global().mark(
            Stage::EnqueueAttempt,
            &message_key(&job),
            pass_kind(&job),
            job.generation,
            0,
        );
        submit_shared(&self.shared, job)
    }

    /// Production terminal entry point for a message L1 cannot reparse.
    ///
    /// The relay calls this instead of publishing an event itself. The outcome
    /// is routed through the same bounded terminal queue, per-message serial and
    /// revision index as a normal final, so:
    ///
    /// - it is emitted in revision order (a queued milestone can never overwrite
    ///   it with a lower revision),
    /// - it sets the terminal barrier, so any later milestone is suppressed as
    ///   stale,
    /// - it keeps the raw prefix visible through `body_ref` and never claims
    ///   `entire_parse`.
    ///
    /// Non-blocking: it takes only the index mutex, never the serial, never a
    /// store lock, and never calls the publisher.
    #[allow(clippy::too_many_arguments)] // Mirrors ReparseJob's explicit context fields.
    pub fn observe_terminal(
        &self,
        message_id: CaptureMessageId,
        service_id: impl Into<String>,
        captured_prefix: u64,
        observed_len: u64,
        start: StartLine,
        framing: BodyFraming,
        placement: CapturePlacement,
        outcome: TerminalOutcome,
    ) -> SubmitOutcome {
        // An L1 terminal can never be `final`: that state requires the store
        // durability fence and a successful full-prefix pass, neither of which
        // this path performs. Sanitize instead of trusting the caller.
        let outcome = if outcome.is_l1_terminal() {
            outcome
        } else {
            TerminalOutcome::new(CaptureState::Incomplete, "invalid_terminal_state")
        };
        let key = message_id.as_string();
        let ensured = {
            // Never hold the index across the rejection lane (lock order).
            let mut index = self.shared.index.lock().unwrap_or_else(|e| e.into_inner());
            match index.ensure(&key, captured_prefix) {
                Ok(()) => {
                    // Record the terminal pass in the schedule: a pending
                    // milestone is superseded, and no further pass is created.
                    index.finalize(&key, captured_prefix);
                    Ok(())
                }
                Err(()) => Err(()),
            }
        };
        let job = ReparseJob::terminal_pass(
            message_id,
            service_id,
            captured_prefix,
            observed_len,
            start,
            framing,
            placement,
            outcome,
        );
        if ensured.is_err() {
            enqueue_rejection(&self.shared, &job, "worker_index_full", true);
            return SubmitOutcome::FinalRejected;
        }
        submit_shared(&self.shared, job)
    }

    /// Admit an already-scheduled job. The worker tests use this; production
    /// milestones go through [`CaptureWorkers::observe`] so the geometric bound
    /// has a single owner.
    #[allow(dead_code)] // Only caller today is `workers/tests.rs`; production enters through `observe*`.
    pub(crate) fn submit(&self, job: ReparseJob) -> SubmitOutcome {
        submit_shared(&self.shared, job)
    }

    pub fn counters(&self) -> WorkerCounters {
        let queue = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
        let stats = queue.stats();
        let rejection_dropped = self.shared.rejection_dropped.load(Ordering::Relaxed);
        let final_rejected = stats
            .final_rejected
            .saturating_add(self.shared.final_rejected.load(Ordering::Relaxed));
        WorkerCounters {
            queued: stats.queued,
            dropped_non_final: stats.dropped_non_final,
            final_rejected,
            stale: self.shared.stale.load(Ordering::Relaxed),
            rejection_dropped,
            lag: stats.dropped_non_final > 0 || final_rejected > 0 || rejection_dropped > 0,
        }
    }

    /// Jobs currently waiting in the reparse queue.
    ///
    /// `counters().queued` is cumulative admissions, so it can never answer
    /// "how deep is the queue right now". `GetStatus` needs the live depth to
    /// report real reparse pressure instead of a misleading zero.
    pub fn queue_depth(&self) -> u64 {
        let queue = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.len() as u64
    }

    /// Re-enqueue durable-but-unparsed messages and republish persisted finals.
    ///
    /// `start` already performs this for the store's recovery report; this is
    /// the public restart entry point for later wiring. Repeated calls are
    /// coalesced by message id.
    #[allow(dead_code)] // Public restart wrapper; `start` calls `resume_shared` directly, no external caller yet.
    pub fn resume(&self, report: &RecoveryReport) -> usize {
        resume_shared(&self.shared, report)
    }
}

impl Drop for CaptureWorkers {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        {
            let mut queue = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            queue.close();
        }
        self.shared.wake.notify_all();
        let threads = self
            .threads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect::<Vec<_>>();
        for handle in threads {
            let _ = handle.join();
        }
        // Bounded, secret-free probe summary: only printed when the opt-in prefix was
        // set AND something matching it was actually traced. Nothing per packet.
        if let Some(summary) = probe_trace::ProbeTrace::global().flush() {
            tracing::info!(%summary, "capture probe trace");
        }
    }
}

/// The full identity of the message a job belongs to.
///
/// Keying the tracer by flow alone would let a request's enqueue and a response's
/// seal share one timeline, so direction and ordinal are part of the key.
fn message_key(job: &ReparseJob) -> probe_trace::MessageKey {
    probe_trace::MessageKey {
        flow_id: job.message_id.flow_id.clone(),
        direction: job.message_id.direction.code(),
        ordinal: u64::from(job.message_id.ordinal),
    }
}

/// Whether this job is the terminal pass or an earlier milestone pass.
fn pass_kind(job: &ReparseJob) -> probe_trace::Pass {
    if job.is_final() || job.terminal.is_some() {
        probe_trace::Pass::Final
    } else {
        probe_trace::Pass::Milestone
    }
}

fn submit_shared(shared: &Arc<Shared>, job: ReparseJob) -> SubmitOutcome {
    if shared.alive.load(Ordering::Acquire) == 0 {
        // Every worker thread failed to spawn. Never accept a job that no one
        // can run: a final becomes an explicit incomplete event.
        if job.is_final() {
            enqueue_rejection(shared, &job, "worker_unavailable", true);
            return SubmitOutcome::FinalRejected;
        }
        return SubmitOutcome::Dropped;
    }
    let key = job.message_id.as_string();
    let ensured = shared
        .index
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .ensure(&key, job.generation);
    if ensured.is_err() {
        if job.is_final() {
            enqueue_rejection(shared, &job, "worker_index_full", true);
            return SubmitOutcome::FinalRejected;
        }
        return SubmitOutcome::Dropped;
    }
    let trace = probe_trace::ProbeTrace::global();
    let tracing = trace.enabled();
    let (outcome, queued_finals) = {
        let mut queue = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
        let outcome = queue.submit(job.clone());
        // Only counted when tracing: this scans the queue, and the disabled path must
        // stay a single cached-flag branch with no extra work per submit.
        let queued_finals = if tracing { queue.queued_finals() } else { 0 };
        (outcome, queued_finals)
    };
    if tracing && outcome == SubmitOutcome::Queued {
        trace.mark(
            Stage::Enqueued,
            &message_key(&job),
            pass_kind(&job),
            job.generation,
            queued_finals as u64,
        );
    }
    shared.wake.notify_all();
    if outcome == SubmitOutcome::FinalRejected {
        // `JobQueue::submit` already counted this refusal.
        enqueue_rejection(shared, &job, "worker_queue_full", false);
    }
    outcome
}

/// Hand a rejected final to the bounded terminal lane.
///
/// Never blocks on the publisher and never takes a store lock: `submit` must be
/// safe on the relay task (design §5.5.4 "The relay is never blocked").
///
/// `counted` is false when the rejection was already counted by
/// `JobQueue::submit` (a queue-full refusal), so `final_rejected` counts each
/// lost final exactly once.
fn enqueue_rejection(shared: &Arc<Shared>, job: &ReparseJob, reason: &'static str, counted: bool) {
    if counted {
        shared.final_rejected.fetch_add(1, Ordering::Relaxed);
    }
    let mut lane = shared.rejections.lock().unwrap_or_else(|e| e.into_inner());
    if lane.len() >= REJECTION_LANE_MAX {
        shared.rejection_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }
    lane.push_back(Rejection {
        job: job.clone(),
        reason,
    });
    drop(lane);
    shared.wake.notify_all();
}

fn resume_shared(shared: &Arc<Shared>, report: &RecoveryReport) -> usize {
    if report.messages.is_empty() && report.finals.is_empty() {
        return 0;
    }
    let mut by_id: HashMap<String, &crate::inspection::capture::store::RecoveredMessage> =
        HashMap::new();
    for message in &report.messages {
        by_id.insert(message.id.as_string(), message);
    }
    let mut finals: HashMap<String, &RecoveredFinal> = HashMap::new();
    let mut jobs = Vec::new();
    for final_pass in &report.finals {
        finals.insert(final_pass.id.as_string(), final_pass);
        let key = final_pass.id.as_string();
        let Some(message) = by_id.get(&key) else {
            continue;
        };
        jobs.push(ReparseJob::recovered_final(
            final_pass.id.clone(),
            message.service_id.clone(),
            message.placement,
            final_pass.durable_prefix,
            Some(FinalCheckpoint {
                event_id: final_pass.event_id.clone(),
                revision: final_pass.revision,
            }),
            message.reason,
            final_pass.context.clone(),
        ));
    }
    for message in &report.messages {
        let key = message.id.as_string();
        if finals.contains_key(&key) || message.durable_prefix == 0 {
            continue;
        }
        jobs.push(ReparseJob::recovered_final(
            message.id.clone(),
            message.service_id.clone(),
            message.placement,
            message.durable_prefix,
            None,
            message.reason,
            None,
        ));
    }
    let mut pending = shared.recovery.lock().unwrap_or_else(|e| e.into_inner());
    let mut enqueued = 0usize;
    for job in jobs {
        if pending.iter().any(|queued| {
            queued.message_id == job.message_id
                && queued.generation == job.generation
                && queued.checkpoint == job.checkpoint
        }) {
            continue;
        }
        if pending.len() >= RECOVERY_BACKLOG_MAX {
            tracing::warn!("capture recovery backlog is full; remaining messages stay durable");
            break;
        }
        pending.push_back(job);
        enqueued += 1;
    }
    drop(pending);
    shared.wake.notify_all();
    enqueued
}

fn run_worker(shared: Arc<Shared>) {
    // If a worker ever exits early, the pool stops advertising capacity and
    // `submit` fails honestly instead of queueing work no thread will run.
    struct Alive(Arc<Shared>);
    impl Drop for Alive {
        fn drop(&mut self) {
            self.0.alive.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let _alive = Alive(shared.clone());
    loop {
        if shared.stop.load(Ordering::Acquire) || shared.shutdown.is_cancelled() {
            break;
        }
        // Scoped: the lane guard is dropped before `publish_rejected`, which
        // takes the per-message serial and the index. Holding the lane here
        // would invert lock order and deadlock against `enqueue_rejection`.
        let rejection = {
            let mut lane = shared.rejections.lock().unwrap_or_else(|e| e.into_inner());
            lane.pop_front()
        };
        if let Some(rejection) = rejection {
            publish_rejected(&shared, &rejection.job, rejection.reason);
            continue;
        }
        let job = if let Some(job) = shared
            .recovery
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
        {
            Some(job)
        } else {
            let mut queue = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(deadline) = queue.gate_deadline()
                && Instant::now() >= deadline
            {
                queue.open_gate();
            }
            if let Some(job) = queue.pop_eligible() {
                Some(job)
            } else {
                let timeout = queue.wait_hint();
                let _unused = shared
                    .wake
                    .wait_timeout(queue, timeout)
                    .unwrap_or_else(|e| e.into_inner());
                None
            }
        };
        if let Some(job) = job {
            process_job(&shared, job);
        }
    }
}

fn process_job(shared: &Arc<Shared>, job: ReparseJob) {
    if shared.stop.load(Ordering::Acquire) || shared.shutdown.is_cancelled() {
        return;
    }
    {
        let trace = probe_trace::ProbeTrace::global();
        if trace.enabled() {
            // Only when tracing: parse the pool ordinal out of "capture-reparse-N".
            let worker: u32 = std::thread::current()
                .name()
                .and_then(|name| name.rsplit('-').next())
                .and_then(|index| index.parse::<u32>().ok())
                .unwrap_or(0);
            let still_queued = shared
                .queue
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .queued_finals();
            trace.mark(
                Stage::DequeueStart,
                &message_key(&job),
                pass_kind(&job),
                job.generation,
                u64::from(worker | (still_queued.min(u16::MAX as usize) as u32) << 16),
            );
        }
    }
    let handle = match shared.store.handle(&job.message_id) {
        Ok(handle) => handle,
        Err(error) => {
            if job.is_final() {
                publish_unavailable(shared, &job, error.reason);
            }
            return;
        }
    };
    let (start, framing) = if job.recovered {
        derive_hints(shared, &handle, job.generation, job.direction)
    } else {
        (job.start.clone(), job.framing)
    };
    if !job.is_final() {
        let key = job.message_id.as_string();
        if shared
            .index
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_stale(&key, job.generation)
        {
            shared.stale.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    if job.terminal.is_some() {
        process_terminal(shared, &job, &handle);
        return;
    }
    match job.final_len {
        Some(final_len) => process_final(shared, &job, &handle, final_len, &start, framing),
        None => process_milestone(shared, &job, &handle, &start, framing),
    }
}

fn process_milestone(
    shared: &Arc<Shared>,
    job: &ReparseJob,
    handle: &MessageHandle,
    start: &StartLine,
    framing: BodyFraming,
) {
    // A milestone never reads past its immutable generation. If the store has
    // not committed that generation yet, a later milestone covers it.
    if job.generation > handle.len() {
        return;
    }
    let reader = GenerationReader::new(
        shared.store.as_ref(),
        handle,
        job.generation,
        &shared.stop,
        &shared.shutdown,
    );
    let parsed = parse_full(&reader, job.direction, start, framing, MAX_MESSAGE_BYTES);
    let work = reader.bytes_read();
    if shared.stop.load(Ordering::Acquire) || shared.shutdown.is_cancelled() {
        return;
    }
    let Ok(parsed) = parsed else {
        // A failed milestone is not a successful publication: it must not bump
        // the producer revision. The raw prefix stays visible and the final
        // pass decides the terminal state.
        record_work(shared, job, work, false);
        return;
    };
    let Ok(status) = shared.store.status(handle) else {
        // The message was evicted between the handle lookup and publication.
        return;
    };
    if matches!(
        status.state,
        CaptureState::Incomplete | CaptureState::Aborted
    ) {
        // The store already knows this message can never be complete. Publish
        // the terminal state now instead of a misleading `partial`.
        let reason = if status.reason.is_empty() {
            "incomplete"
        } else {
            status.reason
        };
        publish_terminal(
            shared,
            job,
            handle,
            job.generation,
            status.state,
            reason,
            Some(&parsed),
            work,
        );
        return;
    }
    publish(
        shared,
        PublicationRequest {
            job,
            generation: job.generation,
            status,
            store_id: Some(&handle.store_id),
            state: CaptureState::Partial,
            reason: "",
            entire_parse: false,
            parse: Some(&parsed),
            work_bytes: work,
            terminal: false,
            checkpoint: None,
            opaque_offset: None,
            protocol_id: None,
            entire_parse_supported: None,
        },
    );
}

/// Publish an L1-decided terminal state without parsing.
///
/// No durability claim is made (this is never `final`): the store records the
/// terminal state so retention/eviction can release it, the raw prefix stays
/// readable through `body_ref`, and `entire_parse` is false. The store abort is
/// a non-blocking enqueue and runs here, on the worker, not on the relay.
fn process_terminal(shared: &Arc<Shared>, job: &ReparseJob, handle: &MessageHandle) {
    let Some(outcome) = job.terminal else {
        return;
    };
    // Validate the untrusted protocol metadata once, for this terminal only.
    let (protocol_id, supported) = outcome.normalized_protocol();
    // Flush barrier first, for **every** terminal (healthy or already broken).
    //
    // The admitted prefix may still be queued for the store worker, and a
    // broken message is not a stopped one: its queued chunks still commit. So
    // waiting here is what makes the published prefix readable instead of a
    // transient zero that would hide accepted bytes forever.
    let committed = wait_for_committed(shared, handle, job.generation);

    // Snapshot the store **after** the barrier, immediately before emit: a store
    // failure that happened while waiting must win over the L1 semantic reason,
    // and the prefix must be the length that is readable at publish time.
    let status = store_status(shared, handle, job);
    let store_broken = matches!(
        status.state,
        CaptureState::Incomplete | CaptureState::Aborted
    );
    let generation = committed.min(job.generation);
    let (state, reason) = if store_broken {
        // The store knows the message can never be complete. Report its first
        // failure (preserved by `mark_broken`), never the parse-only reason, so
        // a storage gap is not disguised as `opaque`.
        (
            CaptureState::Incomplete,
            if status.reason.is_empty() {
                outcome.reason
            } else {
                status.reason
            },
        )
    } else if committed >= job.generation {
        (outcome.state, outcome.reason)
    } else {
        // Healthy but the tail was not readable in time: never claim bytes that
        // cannot be served.
        (CaptureState::Incomplete, "store_tail_lost")
    };
    // Terminal for retention/eviction only; bytes stay readable.
    shared.store.abort(handle, reason);
    publish(
        shared,
        PublicationRequest {
            job,
            generation,
            status,
            store_id: Some(&handle.store_id),
            state,
            reason,
            entire_parse: false,
            parse: None,
            work_bytes: 0,
            terminal: true,
            checkpoint: None,
            opaque_offset: outcome.opaque_offset,
            protocol_id: Some(protocol_id),
            entire_parse_supported: Some(supported),
        },
    );
}

/// Bounded wait for the store worker to commit `target` bytes of `handle`.
///
/// Runs on a blocking capture worker, never on the relay. Returns the committed
/// prefix observed at the deadline, shutdown, or when the target is reached.
fn wait_for_committed(shared: &Arc<Shared>, handle: &MessageHandle, target: u64) -> u64 {
    let deadline = Instant::now() + Duration::from_millis(TERMINAL_FLUSH_MAX_MS);
    loop {
        let committed = handle.len();
        if committed >= target
            || shared.stop.load(Ordering::Acquire)
            || shared.shutdown.is_cancelled()
        {
            return committed;
        }
        let now = Instant::now();
        if now >= deadline {
            return committed;
        }
        thread::sleep(Duration::from_millis(TERMINAL_FLUSH_STEP_MS));
    }
}

fn process_final(
    shared: &Arc<Shared>,
    job: &ReparseJob,
    handle: &MessageHandle,
    final_len: u64,
    start: &StartLine,
    framing: BodyFraming,
) {
    let initial = store_status(shared, handle, job);
    let trace = probe_trace::ProbeTrace::global();
    let tracing = trace.enabled();
    let key = message_key(job);
    let pass = pass_kind(job);
    let sealed = if initial.state == CaptureState::Final {
        // Already sealed (a recovered final). No second fsync, no new fence.
        Ok(SealedMessage {
            durable_prefix: initial.durable_prefix,
            placement: initial.placement,
        })
    } else {
        if tracing {
            trace.mark(Stage::SealBegin, &key, pass, job.generation, 0);
        }
        let sealed = shared.store.seal_durable(handle, final_len);
        if tracing {
            trace.mark(Stage::SealEnd, &key, pass, job.generation, 0);
        }
        sealed
    };
    let sealed = match sealed {
        Ok(sealed) => sealed,
        Err(error) => {
            let state = if job.completion == ParseCompletion::Aborted && !job.recovered {
                CaptureState::Aborted
            } else {
                CaptureState::Incomplete
            };
            // Report the prefix that actually exists, never the L1 final length
            // that the store could not make durable.
            let raw_len = handle.len().min(final_len).min(job.generation);
            publish_terminal(shared, job, handle, raw_len, state, error.reason, None, 0);
            return;
        }
    };
    if sealed.durable_prefix < final_len {
        publish_terminal(
            shared,
            job,
            handle,
            sealed.durable_prefix,
            CaptureState::Incomplete,
            "store_tail_lost",
            None,
            0,
        );
        return;
    }
    let status = store_status(shared, handle, job);
    if status.state != CaptureState::Final {
        publish_terminal(
            shared,
            job,
            handle,
            sealed.durable_prefix,
            CaptureState::Incomplete,
            if status.reason.is_empty() {
                "store_fsync_failed"
            } else {
                status.reason
            },
            None,
            0,
        );
        return;
    }
    let generation = sealed.durable_prefix;
    if generation == 0 {
        publish_terminal(
            shared,
            job,
            handle,
            0,
            CaptureState::Incomplete,
            "store_unavailable",
            None,
            0,
        );
        return;
    }
    let reader = GenerationReader::new(
        shared.store.as_ref(),
        handle,
        generation,
        &shared.stop,
        &shared.shutdown,
    );
    let parsed = parse_full_with_completion(
        &reader,
        job.direction,
        start,
        framing,
        MAX_MESSAGE_BYTES,
        job.completion,
    );
    let work = reader.bytes_read();
    if trace.enabled() {
        trace.mark(Stage::ParseEnd, &key, pass, generation, 0);
    }
    if shared.stop.load(Ordering::Acquire) || shared.shutdown.is_cancelled() {
        return;
    }
    match parsed {
        Ok(parsed) => {
            if let Some(reason) = job.recovery_reason {
                // The durable prefix is shorter than the message that was
                // being captured (a torn tail). Parsed fields stay supplemental;
                // the state must not become final.
                publish_terminal(
                    shared,
                    job,
                    handle,
                    generation,
                    CaptureState::Incomplete,
                    reason,
                    Some(&parsed),
                    work,
                );
                return;
            }
            let (state, reason, entire_parse) =
                if !job.recovered && job.completion == ParseCompletion::Aborted {
                    (CaptureState::Aborted, "aborted", false)
                } else if parsed.entire_parse {
                    (CaptureState::Final, "", true)
                } else {
                    (CaptureState::Incomplete, "incomplete", false)
                };
            if trace.enabled() {
                trace.mark(Stage::Publish, &key, pass, generation, 0);
            }
            publish(
                shared,
                PublicationRequest {
                    job,
                    generation,
                    status,
                    store_id: Some(&handle.store_id),
                    state,
                    reason,
                    entire_parse,
                    parse: Some(&parsed),
                    work_bytes: work,
                    terminal: true,
                    checkpoint: job.checkpoint.clone(),
                    opaque_offset: None,
                    protocol_id: None,
                    entire_parse_supported: None,
                },
            );
        }
        Err(failure) => {
            let (state, reason) = if !job.recovered && job.completion == ParseCompletion::Aborted {
                (CaptureState::Aborted, "aborted")
            } else if let Some(reason) = job.recovery_reason {
                (CaptureState::Incomplete, reason)
            } else {
                let state = match failure {
                    ParseFailure::Malformed(_) if !job.recovered => CaptureState::Opaque,
                    _ => CaptureState::Incomplete,
                };
                (state, failure.reason())
            };
            publish_terminal(shared, job, handle, generation, state, reason, None, work);
        }
    }
}

#[allow(clippy::too_many_arguments)] // Explicit terminal outcome fields read better than a builder here.
fn publish_terminal(
    shared: &Arc<Shared>,
    job: &ReparseJob,
    handle: &MessageHandle,
    generation: u64,
    state: CaptureState,
    reason: &'static str,
    parse: Option<&hydra_protocol_runtime::http_stream::FullParse>,
    work: u64,
) {
    let status = store_status(shared, handle, job);
    publish(
        shared,
        PublicationRequest {
            job,
            generation,
            status,
            store_id: Some(&handle.store_id),
            state,
            reason,
            entire_parse: false,
            parse,
            work_bytes: work,
            terminal: true,
            checkpoint: job.checkpoint.clone(),
            opaque_offset: None,
            protocol_id: None,
            entire_parse_supported: None,
        },
    );
}

fn publish_unavailable(shared: &Arc<Shared>, job: &ReparseJob, reason: &'static str) {
    let status = MessageStatus {
        state: CaptureState::Incomplete,
        reason,
        prefix_len: job.generation,
        durable_prefix: 0,
        placement: job.placement,
    };
    publish(
        shared,
        PublicationRequest {
            job,
            generation: job.generation,
            status,
            store_id: None,
            state: CaptureState::Incomplete,
            reason,
            entire_parse: false,
            parse: None,
            work_bytes: 0,
            terminal: true,
            checkpoint: job.checkpoint.clone(),
            opaque_offset: None,
            protocol_id: None,
            entire_parse_supported: None,
        },
    );
}

/// Publish the honest `incomplete` outcome of a final that could not be
/// admitted. Runs on a worker thread, never on the caller's.
fn publish_rejected(shared: &Arc<Shared>, job: &ReparseJob, reason: &'static str) {
    // The message is still in the store: a queue-full final must not hide the
    // raw bytes. Only a message the store no longer holds loses its body_ref.
    let handle = shared.store.handle(&job.message_id).ok();
    let status = handle
        .as_ref()
        .and_then(|handle| shared.store.status(handle).ok())
        .unwrap_or(MessageStatus {
            state: CaptureState::Incomplete,
            reason,
            prefix_len: job.generation,
            durable_prefix: 0,
            placement: job.placement,
        });
    let store_id = handle.as_ref().map(|handle| handle.store_id.as_str());
    // Report the prefix that actually exists, not the L1 final length the store
    // may not have committed.
    let raw_len = handle.as_ref().map_or(job.generation, |handle| {
        handle.len().min(job.final_len.unwrap_or(job.generation))
    });
    publish(
        shared,
        PublicationRequest {
            job,
            generation: raw_len,
            status,
            store_id,
            state: CaptureState::Incomplete,
            reason,
            entire_parse: false,
            parse: None,
            work_bytes: 0,
            terminal: true,
            // A rejected final never reuses a persisted final identity: the
            // published state is not the payload that identity describes.
            checkpoint: None,
            opaque_offset: None,
            protocol_id: None,
            entire_parse_supported: None,
        },
    );
}

fn store_status(shared: &Arc<Shared>, handle: &MessageHandle, job: &ReparseJob) -> MessageStatus {
    shared.store.status(handle).unwrap_or(MessageStatus {
        state: CaptureState::Incomplete,
        reason: "store_unavailable",
        prefix_len: job.generation,
        durable_prefix: 0,
        placement: job.placement,
    })
}

struct PublicationRequest<'a> {
    job: &'a ReparseJob,
    generation: u64,
    status: MessageStatus,
    store_id: Option<&'a str>,
    state: CaptureState,
    reason: &'static str,
    entire_parse: bool,
    parse: Option<&'a hydra_protocol_runtime::http_stream::FullParse>,
    work_bytes: u64,
    terminal: bool,
    checkpoint: Option<FinalCheckpoint>,
    /// Explicit opaque failure offset from L1. `None` falls back to the
    /// existing behaviour (`Some(0)` for an `opaque` parse failure).
    opaque_offset: Option<u64>,
    /// Terminal-only protocol metadata; `None` keeps the native-HTTP defaults.
    protocol_id: Option<&'static str>,
    entire_parse_supported: Option<bool>,
}

/// Decide the revision, record the terminal state, then emit — under a
/// per-message serial lock.
///
/// The serial lock is what makes emission order match revision order: without
/// it, two workers can reserve N+1 and N+2 and emit out of order, so an older
/// `partial` could be delivered after a `final`. The index transition (including
/// `terminal`) happens before the publisher is called, so a panicking sink
/// cannot let a later milestone publish a `partial` after a terminal event.
///
/// Only worker threads reach this path. `submit`/`observe` never take the serial
/// lock and never call the publisher, so a sink that re-enters `submit` cannot
/// deadlock a worker. Lock order is always serial -> index; no path takes the
/// serial while holding the index.
fn publish(shared: &Arc<Shared>, request: PublicationRequest<'_>) {
    let key = request.job.message_id.as_string();
    let serial = {
        let mut index = shared.index.lock().unwrap_or_else(|e| e.into_inner());
        if index.lock_for(&key).is_none() {
            // Recovery jobs bypass the live queue, so make sure the entry (and
            // its serial) exists before publication.
            let _ = index.ensure(&key, request.generation);
        }
        index.lock_for(&key)
    };
    let _serial = serial
        .as_ref()
        .map(|lock| lock.lock().unwrap_or_else(|e| e.into_inner()));
    let reservation = {
        let mut index = shared.index.lock().unwrap_or_else(|e| e.into_inner());
        index.reserve(
            &key,
            request.generation,
            request.terminal,
            request
                .checkpoint
                .as_ref()
                .map(|checkpoint| checkpoint.revision),
        )
    };
    let (revision, prior) = match reservation {
        Reservation::Stale => {
            shared.stale.fetch_add(1, Ordering::Relaxed);
            return;
        }
        Reservation::Publish { revision, prior } => (revision, prior),
    };
    publish_event(shared, request, revision, prior);
}

enum Reservation {
    Stale,
    Publish {
        revision: u64,
        prior: Option<PriorCounters>,
    },
}

fn publish_event(
    shared: &Arc<Shared>,
    request: PublicationRequest<'_>,
    revision: u64,
    prior: Option<PriorCounters>,
) {
    let prior = prior.unwrap_or_default();
    let success = request.parse.is_some();
    let parsed_through = if success {
        prior.parsed_through.max(request.generation)
    } else {
        prior.parsed_through
    };
    let reparse_count = prior.reparse_count.saturating_add(u32::from(success));
    let bytes_reparsed = prior.work_bytes.saturating_add(request.work_bytes);
    let counters = hydra_domain::capture::CaptureCounters {
        // Raw L1 bytes accumulated, not the parsed generation (a capped or
        // backpressured message has more wire bytes than prefix bytes).
        wire_bytes: request.job.observed_len,
        durable_prefix: request.status.durable_prefix,
        entity_bytes: request.parse.map_or(0, |p| p.entity_bytes),
        parsed_through,
        reparse_count,
        bytes_reparsed,
        body_bytes_seen: request.parse.map_or(0, |p| p.body_bytes_seen),
        body_length: request.parse.and_then(|p| p.body_length),
    };
    let mut state = request.state;
    let mut reason = request.reason;
    // A persisted final identity may only be reused for the same successful
    // final. Any other state gets a fresh id so Core never records a downgraded
    // state under a final's `event_id`.
    let mut checkpoint = request.checkpoint;
    if checkpoint.is_some() && state != CaptureState::Final {
        checkpoint = None;
    }
    let event_id = if let Some(checkpoint) = &checkpoint {
        checkpoint.event_id.clone()
    } else if request.terminal && state == CaptureState::Final {
        let event_id = uuid::Uuid::new_v4().to_string();
        let context = FinalParseContext {
            start: request.job.start.clone(),
            framing: request.job.framing,
            completion: request.job.completion,
        };
        let handle = shared.store.handle(&request.job.message_id).ok();
        let trace = probe_trace::ProbeTrace::global();
        let tracing = trace.enabled();
        if tracing {
            trace.mark(
                Stage::CheckpointBegin,
                &message_key(request.job),
                pass_kind(request.job),
                request.generation,
                0,
            );
        }
        let persisted = handle.as_ref().is_some_and(|handle| {
            shared
                .store
                .record_final_checkpoint(handle, &event_id, revision, &context)
                .is_ok()
        });
        if tracing {
            trace.mark(
                Stage::CheckpointEnd,
                &message_key(request.job),
                pass_kind(request.job),
                request.generation,
                0,
            );
        }
        if !persisted {
            state = CaptureState::Incomplete;
            reason = "store_meta_failed";
            uuid::Uuid::new_v4().to_string()
        } else {
            event_id
        }
    } else {
        uuid::Uuid::new_v4().to_string()
    };
    let terminal = request.terminal;
    let event = publish::assemble(publish::EventParts {
        job: request.job,
        generation: request.generation,
        status: request.status,
        store_id: request.store_id,
        state,
        reason,
        entire_parse: request.entire_parse && state == CaptureState::Final,
        parse: request.parse,
        counters,
        event_id,
        revision,
        terminal,
        opaque_offset: request.opaque_offset,
        protocol_id: request.protocol_id,
        entire_parse_supported: request.entire_parse_supported,
    });
    // A misbehaving sink must not take a worker (and its terminal state) down.
    let emitted = catch_unwind(AssertUnwindSafe(|| shared.publisher.publish(event)));
    if emitted.is_err() {
        tracing::error!(
            message = %request.job.message_id.as_string(),
            "capture publisher panicked; event dropped"
        );
    }
    shared
        .index
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .finish(
            &request.job.message_id.as_string(),
            parsed_through,
            reparse_count,
            bytes_reparsed,
        );
}

fn record_work(shared: &Arc<Shared>, job: &ReparseJob, work: u64, success: bool) {
    let key = job.message_id.as_string();
    let mut index = shared.index.lock().unwrap_or_else(|e| e.into_inner());
    let Some(prior) = index.snapshot(&key) else {
        return;
    };
    index.finish(
        &key,
        if success {
            prior.parsed_through.max(job.generation)
        } else {
            prior.parsed_through
        },
        prior.reparse_count.saturating_add(u32::from(success)),
        prior.work_bytes.saturating_add(work),
    );
}

/// Bounded reader that can never expose bytes beyond one immutable generation.
struct GenerationReader<'a> {
    store: &'a CaptureStore,
    handle: &'a MessageHandle,
    generation: u64,
    stop: &'a AtomicBool,
    shutdown: &'a CancellationToken,
    bytes_read: AtomicU64,
}

impl<'a> GenerationReader<'a> {
    fn new(
        store: &'a CaptureStore,
        handle: &'a MessageHandle,
        generation: u64,
        stop: &'a AtomicBool,
        shutdown: &'a CancellationToken,
    ) -> Self {
        Self {
            store,
            handle,
            generation,
            stop,
            shutdown,
            bytes_read: AtomicU64::new(0),
        }
    }

    fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }
}

impl MessageReader for GenerationReader<'_> {
    fn len(&self) -> u64 {
        self.generation
    }

    fn read_at(
        &self,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, hydra_protocol_runtime::http_stream::ReaderError> {
        if self.stop.load(Ordering::Acquire) || self.shutdown.is_cancelled() {
            return Err(hydra_protocol_runtime::http_stream::ReaderError::Unavailable);
        }
        if offset >= self.generation {
            return Ok(0);
        }
        let want = buf
            .len()
            .min((self.generation - offset).min(usize::MAX as u64) as usize);
        let read = self
            .store
            .read_at(self.handle, offset, &mut buf[..want])
            .map_err(|_| hydra_protocol_runtime::http_stream::ReaderError::Unavailable)?;
        self.bytes_read.fetch_add(read as u64, Ordering::Relaxed);
        Ok(read)
    }
}

#[derive(Default)]
struct HintSink {
    start: Option<StartLine>,
    framing: Option<BodyFraming>,
    complete: bool,
    failed: bool,
}

impl BoundarySink for HintSink {
    fn message_started(&mut self, _ordinal: u32, start: &StartLine, _header_block: &[u8]) {
        if self.start.is_none() {
            self.start = Some(start.clone());
        }
    }

    fn message_bytes(&mut self, _ordinal: u32, _bytes: &[u8]) {}

    fn message_complete(&mut self, _ordinal: u32, end: &MessageEnd) {
        if self.framing.is_none() {
            self.framing = Some(end.framing);
        }
        self.complete = true;
    }

    fn message_aborted(&mut self, _ordinal: u32, _reason: &'static str, _observed: u64) {
        self.failed = true;
    }

    fn message_opaque(&mut self, _ordinal: u32, _reason: &'static str, _offset: u64) {
        self.failed = true;
    }
}

/// Re-derive L1 hints from the durable bytes of a recovered message that has no
/// persisted final context (a durable-but-unparsed message, or an older
/// sidecar). Such a final is never claimed: close-delimited framing cannot be
/// proven from bytes alone.
fn derive_hints(
    shared: &Arc<Shared>,
    handle: &MessageHandle,
    generation: u64,
    direction: CaptureDirection,
) -> (StartLine, BodyFraming) {
    let mut framer = BoundaryFramer::new(direction);
    let mut sink = HintSink::default();
    let mut buffer = vec![0u8; hydra_domain::capture::CAPTURE_READ_WINDOW];
    let mut offset = 0u64;
    while offset < generation
        && !shared.stop.load(Ordering::Acquire)
        && !shared.shutdown.is_cancelled()
        && !sink.complete
        && !sink.failed
    {
        let want = buffer.len().min((generation - offset) as usize);
        let Ok(read) = shared.store.read_at(handle, offset, &mut buffer[..want]) else {
            break;
        };
        if read == 0 {
            break;
        }
        let mut consumed = 0usize;
        while consumed < read {
            let outcome = framer.feed(&buffer[consumed..read], &mut sink);
            if outcome.consumed == 0 {
                break;
            }
            consumed += outcome.consumed;
        }
        // Advance by what the framer actually consumed, never by what was read.
        offset += consumed as u64;
    }
    if !sink.complete {
        let _ = framer.finish(&mut sink);
    }
    (
        sink.start.unwrap_or_default(),
        sink.framing.unwrap_or(BodyFraming::None),
    )
}

#[derive(Default)]
struct PriorCounters {
    parsed_through: u64,
    reparse_count: u32,
    work_bytes: u64,
}

struct IndexEntry {
    latest_generation: u64,
    revision: u64,
    parsed_through: u64,
    reparse_count: u32,
    work_bytes: u64,
    terminal: bool,
    schedule: MilestoneSchedule,
    /// Serializes revision reservation and emission for this message so that
    /// delivery order matches revision order.
    serial: Arc<Mutex<()>>,
}

/// Bounded per-message generation/revision/schedule index.
///
/// Every operation is O(1) or amortized O(1): entries are evicted by popping a
/// FIFO of terminal keys, so the submit path never scans the whole index.
struct ActiveIndex {
    entries: HashMap<String, IndexEntry>,
    terminal_order: VecDeque<String>,
    max: usize,
}

impl ActiveIndex {
    fn new(max: usize) -> Self {
        Self {
            entries: HashMap::new(),
            terminal_order: VecDeque::new(),
            max: max.max(1),
        }
    }

    fn ensure(&mut self, key: &str, generation: u64) -> Result<(), ()> {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.latest_generation = entry.latest_generation.max(generation);
            return Ok(());
        }
        if self.entries.len() >= self.max {
            // Amortized O(1): drop the oldest terminal entries until a slot is
            // free. Stale queue keys are skipped as they are popped.
            while let Some(victim) = self.terminal_order.pop_front() {
                if self
                    .entries
                    .get(&victim)
                    .is_some_and(|entry| entry.terminal)
                {
                    self.entries.remove(&victim);
                    break;
                }
            }
            if self.entries.len() >= self.max {
                return Err(());
            }
        }
        self.entries.insert(
            key.to_owned(),
            IndexEntry {
                latest_generation: generation,
                revision: 0,
                parsed_through: 0,
                reparse_count: 0,
                work_bytes: 0,
                terminal: false,
                schedule: MilestoneSchedule::new(),
                serial: Arc::new(Mutex::new(())),
            },
        );
        Ok(())
    }

    fn lock_for(&self, key: &str) -> Option<Arc<Mutex<()>>> {
        self.entries.get(key).map(|entry| entry.serial.clone())
    }

    /// Route an observed prefix through this message's geometric schedule.
    fn observe(&mut self, key: &str, observed_len: u64) -> Option<u64> {
        self.entries
            .get_mut(key)
            .and_then(|entry| entry.schedule.observe(observed_len))
    }

    /// Record the mandatory final pass (idempotent).
    fn finalize(&mut self, key: &str, final_len: u64) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.schedule.final_pass(final_len);
        }
    }

    fn is_stale(&self, key: &str, generation: u64) -> bool {
        self.entries
            .get(key)
            .is_some_and(|entry| entry.terminal || entry.latest_generation > generation)
    }

    /// Reserve a publication slot and record the terminal transition.
    ///
    /// The terminal flag is set here, before the event is emitted, so a
    /// panicking sink cannot let a later milestone publish after a terminal.
    fn reserve(
        &mut self,
        key: &str,
        generation: u64,
        terminal: bool,
        checkpoint_revision: Option<u64>,
    ) -> Reservation {
        let Some(entry) = self.entries.get_mut(key) else {
            if !terminal {
                // Every admitted job had an entry; its absence means the index
                // evicted a terminal record. A late milestone is stale.
                return Reservation::Stale;
            }
            return Reservation::Publish {
                revision: checkpoint_revision.unwrap_or(1),
                prior: None,
            };
        };
        if !terminal && (entry.terminal || entry.latest_generation > generation) {
            return Reservation::Stale;
        }
        if terminal && entry.terminal && checkpoint_revision.is_none() {
            return Reservation::Stale;
        }
        let revision = match checkpoint_revision {
            Some(revision) => {
                entry.revision = entry.revision.max(revision);
                revision
            }
            None => {
                entry.revision = entry.revision.saturating_add(1);
                entry.revision
            }
        };
        let prior = PriorCounters {
            parsed_through: entry.parsed_through,
            reparse_count: entry.reparse_count,
            work_bytes: entry.work_bytes,
        };
        if terminal && !entry.terminal {
            entry.terminal = true;
            self.terminal_order.push_back(key.to_owned());
        }
        Reservation::Publish {
            revision,
            prior: Some(prior),
        }
    }

    fn snapshot(&self, key: &str) -> Option<PriorCounters> {
        self.entries.get(key).map(|entry| PriorCounters {
            parsed_through: entry.parsed_through,
            reparse_count: entry.reparse_count,
            work_bytes: entry.work_bytes,
        })
    }

    fn finish(&mut self, key: &str, parsed_through: u64, reparse_count: u32, work_bytes: u64) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.parsed_through = entry.parsed_through.max(parsed_through);
            entry.reparse_count = entry.reparse_count.max(reparse_count);
            entry.work_bytes = entry.work_bytes.max(work_bytes);
        }
    }
}

pub(crate) use queue::JobQueue;

#[cfg(test)]
mod tests;
