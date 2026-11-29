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
//! - `final` requires the store durability fence (`durable_prefix >=
//!   final_len`) *and* a successful full-prefix pass. A queue-full, fsync or
//!   parse failure is published as an honest terminal state, never as `final`.
//! - Raw bytes remain visible: every publication carries a `body_ref` when the
//!   store still holds the message, including `opaque`/`incomplete` results.
//! - Blocking work (store seal/checkpoint, disk reads, parsing) never runs on
//!   the relay or a Tokio worker thread. The pool is fixed and spawned once.
//! - Shutdown is bounded: queued jobs are dropped, an in-flight pass aborts at
//!   its next bounded read window, and worker threads are joined.

pub(crate) mod publish;
pub(crate) mod queue;

use crate::inspection::capture::store::{
    CaptureStore, MessageHandle, MessageStatus, RecoveredFinal, RecoveryReport, SealedMessage,
};
use hydra_domain::capture::{
    CaptureDirection, CaptureMessageId, CapturePlacement, CaptureState, MAX_MESSAGE_BYTES,
};
use hydra_protocol_runtime::http_stream::{
    BodyFraming, BoundaryFramer, BoundarySink, MessageEnd, MessageReader, ParseCompletion,
    ParseFailure, StartLine, parse_full, parse_full_with_completion,
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

#[allow(unused_imports)] // Task 7 consumes the event type through this module.
pub use publish::{CaptureEvent, CapturePublisher};

/// Hard bound on the startup recovery backlog. The store's active-message cap
/// is smaller, so this only guards against a malformed recovery report.
const RECOVERY_BACKLOG_MAX: usize = 4096;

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
    /// Recovery jobs derive their L1 hints from the durable bytes.
    pub recovered: bool,
    /// Persisted final identity, republished verbatim on recovery.
    pub checkpoint: Option<FinalCheckpoint>,
    /// A recovery-side defect (for example a torn tail) that must stay
    /// `incomplete` even if the shortened prefix happens to parse cleanly.
    pub recovery_reason: Option<&'static str>,
}

/// Persisted final `event_id`/`revision` from a recovered sidecar.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalCheckpoint {
    pub event_id: String,
    pub revision: u64,
}

impl ReparseJob {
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
            recovered: false,
            checkpoint: None,
            recovery_reason: None,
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
            recovered: false,
            checkpoint: None,
            recovery_reason: None,
        }
    }

    pub(crate) fn recovered_final(
        id: CaptureMessageId,
        service_id: impl Into<String>,
        placement: CapturePlacement,
        durable_prefix: u64,
        checkpoint: Option<FinalCheckpoint>,
        recovery_reason: Option<&'static str>,
    ) -> Self {
        Self {
            direction: id.direction,
            message_id: id,
            service_id: service_id.into(),
            generation: durable_prefix,
            final_len: Some(durable_prefix),
            start: StartLine::default(),
            framing: BodyFraming::None,
            placement,
            completion: ParseCompletion::Aborted,
            recovered: true,
            checkpoint,
            recovery_reason,
        }
    }

    pub fn is_final(&self) -> bool {
        self.final_len.is_some()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmitOutcome {
    Queued,
    Coalesced,
    /// A non-final job was discarded because the queue is full.
    Dropped,
    /// A final job could not be admitted; an incomplete event was published.
    FinalRejected,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WorkerCounters {
    /// Cumulative jobs admitted to the queue.
    pub queued: u64,
    /// Non-final jobs dropped because the queue was full.
    pub dropped_non_final: u64,
    /// Final jobs that could not be admitted.
    pub final_rejected: u64,
    /// Dispatched jobs discarded because a newer generation existed.
    pub stale: u64,
    /// Any loss (drop, rejection or stale discard) happened.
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
    wake: Condvar,
    index: Mutex<ActiveIndex>,
    stop: AtomicBool,
    shutdown: CancellationToken,
    stale: AtomicU64,
    alive: AtomicUsize,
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
            wake: Condvar::new(),
            index: Mutex::new(ActiveIndex::new(
                (config.jobs.max(1).saturating_mul(64)).clamp(256, 8192),
            )),
            stop: AtomicBool::new(false),
            shutdown,
            stale: AtomicU64::new(0),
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

    /// Admit one reparse job. Never blocks on parsing or disk.
    pub fn submit(&self, job: ReparseJob) -> SubmitOutcome {
        submit_shared(&self.shared, job)
    }

    pub fn counters(&self) -> WorkerCounters {
        let queue = self.shared.queue.lock().unwrap_or_else(|e| e.into_inner());
        WorkerCounters {
            queued: queue.stats().queued,
            dropped_non_final: queue.stats().dropped_non_final,
            final_rejected: queue.stats().final_rejected,
            stale: self.shared.stale.load(Ordering::Relaxed),
            lag: queue.stats().lag || self.shared.stale.load(Ordering::Relaxed) > 0,
        }
    }

    /// Re-enqueue durable-but-unparsed messages and republish persisted finals.
    ///
    /// `start` already performs this for the store's recovery report; this is
    /// exposed for tests and for a later explicit restart hook.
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
    }
}

fn submit_shared(shared: &Arc<Shared>, job: ReparseJob) -> SubmitOutcome {
    if shared.alive.load(Ordering::Acquire) == 0 {
        // Every worker thread failed to spawn. Never accept a job that no one
        // can run: a final becomes an explicit incomplete event.
        if job.is_final() {
            publish_rejected(shared, &job, "worker_unavailable");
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
            publish_rejected(shared, &job, "worker_index_full");
            return SubmitOutcome::FinalRejected;
        }
        return SubmitOutcome::Dropped;
    }
    let rejected = if job.is_final() {
        Some(job.clone())
    } else {
        None
    };
    let outcome = shared
        .queue
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .submit(job);
    shared.wake.notify_all();
    if outcome == SubmitOutcome::FinalRejected
        && let Some(job) = rejected
    {
        publish_rejected(shared, &job, "worker_queue_full");
    }
    outcome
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
        ));
    }
    let mut pending = shared.recovery.lock().unwrap_or_else(|e| e.into_inner());
    let mut enqueued = 0usize;
    for job in jobs {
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
    // If a worker ever exits early (including a panic in a publisher), the
    // pool stops advertising capacity and `submit` fails honestly instead of
    // queueing work no thread will run.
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
        },
    );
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
    let sealed = if job.recovered && initial.state == CaptureState::Final {
        Ok(SealedMessage {
            durable_prefix: initial.durable_prefix,
            placement: initial.placement,
        })
    } else {
        shared.store.seal_durable(handle, final_len)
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
        },
    );
}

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
            checkpoint: job.checkpoint.clone(),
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
}

fn publish(shared: &Arc<Shared>, request: PublicationRequest<'_>) {
    let key = request.job.message_id.as_string();
    let lock = {
        let mut index = shared.index.lock().unwrap_or_else(|e| e.into_inner());
        if index.lock_for(&key).is_none() {
            // Recovery jobs bypass the live queue, so make sure their
            // generation/revision entry exists before publication.
            let _ = index.ensure(&key, request.generation);
        }
        index.lock_for(&key)
    };
    let Some(lock) = lock else {
        if !request.terminal {
            // A milestone must not publish without its revision entry: that
            // could regress a later final's revision.
            return;
        }
        // A terminal event is still published honestly; it simply cannot be
        // revision-ordered.
        let revision = request
            .checkpoint
            .as_ref()
            .map_or(1, |checkpoint| checkpoint.revision);
        publish_event(shared, request, revision, None);
        return;
    };
    let _serial = lock.lock().unwrap_or_else(|e| e.into_inner());
    let (stale, revision, prior) = {
        let mut index = shared.index.lock().unwrap_or_else(|e| e.into_inner());
        index.prepare(
            &key,
            request.generation,
            request.terminal,
            request.checkpoint.as_ref().map(|c| c.revision),
        )
    };
    if stale {
        shared.stale.fetch_add(1, Ordering::Relaxed);
        return;
    }
    publish_event(shared, request, revision, prior);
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
        wire_bytes: request.generation,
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
    let event_id = if let Some(checkpoint) = &request.checkpoint {
        checkpoint.event_id.clone()
    } else if request.terminal && state == CaptureState::Final {
        let event_id = uuid::Uuid::new_v4().to_string();
        let handle = shared.store.handle(&request.job.message_id).ok();
        let persisted = handle.as_ref().is_some_and(|handle| {
            shared
                .store
                .record_final_checkpoint(handle, &event_id, revision)
                .is_ok()
        });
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
    });
    shared.publisher.publish(event);
    shared
        .index
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .finish(
            &request.job.message_id.as_string(),
            parsed_through,
            reparse_count,
            bytes_reparsed,
            terminal,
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
        false,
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

/// Re-derive L1 hints from the durable bytes of a recovered message.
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
        offset += read as u64;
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
    lock: Arc<Mutex<()>>,
}

/// Bounded per-message generation/revision index.
struct ActiveIndex {
    entries: HashMap<String, IndexEntry>,
    order: VecDeque<String>,
    max: usize,
}

impl ActiveIndex {
    fn new(max: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max: max.max(1),
        }
    }

    fn ensure(&mut self, key: &str, generation: u64) -> Result<(), ()> {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.latest_generation = entry.latest_generation.max(generation);
            return Ok(());
        }
        if self.entries.len() >= self.max {
            let victim = self
                .order
                .iter()
                .position(|candidate| {
                    self.entries
                        .get(candidate)
                        .is_some_and(|entry| entry.terminal)
                })
                .and_then(|position| self.order.remove(position));
            match victim {
                Some(victim) => {
                    self.entries.remove(&victim);
                }
                None => return Err(()),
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
                lock: Arc::new(Mutex::new(())),
            },
        );
        self.order.push_back(key.to_owned());
        Ok(())
    }

    fn lock_for(&self, key: &str) -> Option<Arc<Mutex<()>>> {
        self.entries.get(key).map(|entry| entry.lock.clone())
    }

    fn is_stale(&self, key: &str, generation: u64) -> bool {
        self.entries
            .get(key)
            .is_some_and(|entry| entry.terminal || entry.latest_generation > generation)
    }

    fn prepare(
        &mut self,
        key: &str,
        generation: u64,
        terminal: bool,
        checkpoint_revision: Option<u64>,
    ) -> (bool, u64, Option<PriorCounters>) {
        let Some(entry) = self.entries.get_mut(key) else {
            if !terminal {
                // Every admitted job had an entry; its absence means the index
                // evicted a terminal record. A late milestone is stale.
                return (true, 0, None);
            }
            return (false, checkpoint_revision.unwrap_or(1), None);
        };
        if !terminal && (entry.terminal || entry.latest_generation > generation) {
            return (true, 0, None);
        }
        if terminal && entry.terminal && checkpoint_revision.is_none() {
            return (true, 0, None);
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
        (false, revision, Some(prior))
    }

    fn snapshot(&self, key: &str) -> Option<PriorCounters> {
        self.entries.get(key).map(|entry| PriorCounters {
            parsed_through: entry.parsed_through,
            reparse_count: entry.reparse_count,
            work_bytes: entry.work_bytes,
        })
    }

    fn finish(
        &mut self,
        key: &str,
        parsed_through: u64,
        reparse_count: u32,
        work_bytes: u64,
        terminal: bool,
    ) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.parsed_through = entry.parsed_through.max(parsed_through);
            entry.reparse_count = entry.reparse_count.max(reparse_count);
            entry.work_bytes = entry.work_bytes.max(work_bytes);
            if terminal {
                entry.terminal = true;
            }
        }
    }
}

pub(crate) use queue::JobQueue;

#[cfg(test)]
mod tests;
