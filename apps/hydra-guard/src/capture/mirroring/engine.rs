//! Bounded diagnostic mirror engine.
//!
//! `try_enqueue` is synchronous and never awaits: it validates selection, deduplicates, applies
//! redaction and pushes a bounded record under short locks. Workers write sinks on their own
//! threads. A slow, full or unavailable sink can only fill/drop mirror records; it cannot block the
//! capture caller or mutate service/filter state.

use hydra_domain::mirroring::{
    CollectorEndpoint, MirrorErrorCode, MirrorPolicy, MirrorSnapshot, MirrorValidationError,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::clock::MirrorClock;
use super::config::{MirrorEngineConfig, MirrorEngineError};
use super::dedupe::DedupeWindow;
use super::observation::{MirrorObservation, MirrorOrigin};
use super::queue::{PolicyQueue, PushError};
use super::record::{MirrorRecord, RECORD_HEADER_BYTES, RECORD_RETAINED_OVERHEAD};
use super::sink::{MirrorSink, MirrorSinkFactory};
use super::stats::{
    EngineCounters, MirrorHealth, MirrorStatus, PolicyCounters, PolicyStatus, SinkHealth, SinkState,
};

/// Why an observation did not produce a mirror record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterReason {
    NotSelected,
    DuplicateObservation,
    SelfCapture,
    OriginMirrored,
    PolicyDisabled,
}

impl FilterReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotSelected => "not_selected",
            Self::DuplicateObservation => "duplicate_observation",
            Self::SelfCapture => "self_capture",
            Self::OriginMirrored => "origin_mirrored",
            Self::PolicyDisabled => "policy_disabled",
        }
    }
}

/// Why a selected observation was lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    QueueFull,
    ByteBudget,
    InvalidObservation,
    ShuttingDown,
}

impl DropReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::ByteBudget => "byte_budget",
            Self::InvalidObservation => "invalid_observation",
            Self::ShuttingDown => "shutting_down",
        }
    }
}

/// Result of one nonblocking enqueue attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Queued { policies: u32, record_bytes: u64 },
    Disabled,
    Filtered(FilterReason),
    Dropped(DropReason),
}

/// Result of applying one revisioned snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied {
        revision: u64,
        active_policies: usize,
        dropped_records: u64,
    },
    Unchanged {
        revision: u64,
    },
    Stale {
        revision: u64,
        applied_revision: u64,
    },
    Rejected {
        revision: u64,
        error: MirrorValidationError,
    },
    ShuttingDown,
}

/// Bounded shutdown result. `drained` is false exactly when workers did not stop within the
/// requested timeout; remaining records are reported, not hidden.
///
/// `forwarded_records`/`dropped_records` are cumulative mirror counters at the end of shutdown;
/// `remaining_records`/`remaining_bytes` are in-flight writes that did not finish in time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShutdownReport {
    pub already_shut_down: bool,
    pub forwarded_records: u64,
    pub dropped_records: u64,
    pub remaining_records: u64,
    pub remaining_bytes: u64,
    pub drained: bool,
    pub timed_out: bool,
    pub workers_stopped: usize,
    pub workers_total: usize,
}

pub struct MirrorEngine {
    inner: Arc<EngineInner>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

struct EngineInner {
    config: MirrorEngineConfig,
    factory: Arc<dyn MirrorSinkFactory>,
    clock: Arc<dyn MirrorClock>,
    state: Mutex<EngineState>,
    work_cv: Condvar,
    shutdown_cv: Condvar,
    counters: EngineCounters,
}

struct EngineState {
    desired_revision: u64,
    applied_revision: u64,
    policies: BTreeMap<String, Arc<PolicyRuntime>>,
    global_queue_records: u64,
    global_queue_bytes: u64,
    in_flight_records: u64,
    in_flight_bytes: u64,
    shutting_down: bool,
    shutdown_started: bool,
    health: MirrorHealth,
    health_detail: Option<String>,
    workers_running: usize,
    workers_done: usize,
}

struct PolicyRuntime {
    policy: MirrorPolicy,
    enabled: bool,
    sink: Option<Arc<dyn MirrorSink>>,
    queue: PolicyQueue,
    dedupe: Mutex<DedupeWindow>,
    stop: AtomicBool,
    counters: PolicyCounters,
}

impl PolicyRuntime {
    fn new(
        policy: MirrorPolicy,
        sink: Option<Arc<dyn MirrorSink>>,
        dedupe_capacity: usize,
        dedupe_ttl_ms: u64,
    ) -> Self {
        let enabled = policy.enabled();
        Self {
            queue: PolicyQueue::new(
                policy.spec.limits.queue_records,
                policy.spec.limits.queue_bytes,
            ),
            policy,
            enabled,
            sink,
            dedupe: Mutex::new(DedupeWindow::new(dedupe_capacity, dedupe_ttl_ms)),
            stop: AtomicBool::new(false),
            counters: PolicyCounters::default(),
        }
    }
}

impl MirrorEngine {
    pub fn new(
        config: MirrorEngineConfig,
        factory: Arc<dyn MirrorSinkFactory>,
        clock: Arc<dyn MirrorClock>,
    ) -> Result<Self, MirrorEngineError> {
        config.validate()?;
        let inner = Arc::new(EngineInner {
            state: Mutex::new(EngineState {
                desired_revision: 0,
                applied_revision: 0,
                policies: BTreeMap::new(),
                global_queue_records: 0,
                global_queue_bytes: 0,
                in_flight_records: 0,
                in_flight_bytes: 0,
                shutting_down: false,
                shutdown_started: false,
                health: MirrorHealth::Disabled,
                health_detail: None,
                workers_running: config.max_workers,
                workers_done: 0,
            }),
            config,
            factory,
            clock,
            work_cv: Condvar::new(),
            shutdown_cv: Condvar::new(),
            counters: EngineCounters::default(),
        });
        let mut workers = Vec::with_capacity(inner.config.max_workers);
        for index in 0..inner.config.max_workers {
            let worker_inner = Arc::clone(&inner);
            match thread::Builder::new()
                .name(format!("hydra-mirror-{index}"))
                .spawn(move || worker_loop(worker_inner))
            {
                Ok(handle) => workers.push(handle),
                Err(error) => {
                    let mut state = inner.lock_state();
                    state.shutting_down = true;
                    inner.work_cv.notify_all();
                    drop(state);
                    for handle in workers {
                        let _ = handle.join();
                    }
                    return Err(MirrorEngineError::Worker(error.to_string()));
                }
            }
        }
        Ok(Self {
            inner,
            workers: Mutex::new(workers),
        })
    }

    /// Nonblocking enqueue of one normalized observation. Never waits for I/O or a worker.
    pub fn try_enqueue(&self, observation: MirrorObservation) -> EnqueueOutcome {
        if let Err(error) = observation.validate() {
            self.inner.counters.record_error(&error.to_string());
            self.inner.counters.record_dropped(1, 0);
            return EnqueueOutcome::Dropped(DropReason::InvalidObservation);
        }
        let now = self.inner.clock.now_ms();
        let mut state = self.inner.lock_state();
        if state.shutting_down {
            return EnqueueOutcome::Dropped(DropReason::ShuttingDown);
        }
        if state.policies.is_empty() {
            return EnqueueOutcome::Disabled;
        }
        if observation.origin == MirrorOrigin::Mirrored {
            self.inner.counters.record_filtered(1);
            for runtime in state.policies.values() {
                runtime.counters.record_filtered();
            }
            return EnqueueOutcome::Filtered(FilterReason::OriginMirrored);
        }
        if self.inner.is_self_capture(&observation) {
            self.inner.counters.record_filtered(1);
            for runtime in state.policies.values() {
                runtime.counters.record_filtered();
            }
            return EnqueueOutcome::Filtered(FilterReason::SelfCapture);
        }

        let runtimes: Vec<Arc<PolicyRuntime>> = state.policies.values().cloned().collect();
        let mut any_enabled = false;
        let mut queued_policies = 0u32;
        let mut queued_bytes = 0u64;
        let mut filtered = None;
        let mut dropped = None;
        let key = observation.key();

        for runtime in runtimes {
            if !runtime.enabled {
                runtime.counters.record_filtered();
                filtered.get_or_insert(FilterReason::PolicyDisabled);
                continue;
            }
            any_enabled = true;
            if !runtime.policy.spec.selection.matches(
                &observation.service_id,
                observation.direction,
                observation.transport,
                observation.local.port(),
                observation.remote.port(),
            ) {
                runtime.counters.record_filtered();
                filtered.get_or_insert(FilterReason::NotSelected);
                continue;
            }
            {
                let mut dedupe = runtime
                    .dedupe
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                if dedupe.contains(key, now) {
                    runtime.counters.record_filtered();
                    filtered.get_or_insert(FilterReason::DuplicateObservation);
                    continue;
                }
            }
            // Cheap pre-check before copying the payload prefix: when the global quota is already
            // exhausted, refuse without allocating a transient record. The exact retained-weight
            // check still runs after the record is built.
            let emitted = runtime
                .policy
                .spec
                .emitted_payload_len(observation.payload.len())
                .min(self.inner.config.max_record_bytes as usize);
            let estimated =
                emitted as u64 + (RECORD_HEADER_BYTES + RECORD_RETAINED_OVERHEAD) as u64;
            if state.global_queue_bytes.saturating_add(estimated)
                > self.inner.config.global_queue_bytes
            {
                // Admission drop: no record was serialized, so report the payload bytes we
                // refused to duplicate (not the retained overhead used for the memory check).
                runtime.counters.record_dropped(1, emitted as u64);
                self.inner.counters.record_dropped(1, emitted as u64);
                dropped.get_or_insert(DropReason::ByteBudget);
                continue;
            }
            let record = match MirrorRecord::from_observation(
                &runtime.policy,
                &observation,
                self.inner.config.max_record_bytes,
                now,
            ) {
                Ok(record) => Arc::new(record),
                Err(error) => {
                    runtime.counters.record_error(&error.to_string());
                    self.inner.counters.record_error(&error.to_string());
                    dropped.get_or_insert(DropReason::InvalidObservation);
                    continue;
                }
            };
            // Queue memory is charged in retained weight (payload prefix + fixed overhead). Drop
            // metrics below report encoded wire bytes so they match `forwarded_bytes`.
            let record_bytes = record.retained_len() as u64;
            let wire_bytes = record.encoded_len() as u64;
            if state.global_queue_records.saturating_add(1)
                > u64::from(self.inner.config.global_queue_records)
            {
                runtime.counters.record_dropped(1, wire_bytes);
                self.inner.counters.record_dropped(1, wire_bytes);
                dropped.get_or_insert(DropReason::QueueFull);
                continue;
            }
            if state.global_queue_bytes.saturating_add(record_bytes)
                > self.inner.config.global_queue_bytes
            {
                runtime.counters.record_dropped(1, wire_bytes);
                self.inner.counters.record_dropped(1, wire_bytes);
                dropped.get_or_insert(DropReason::ByteBudget);
                continue;
            }
            match runtime.queue.try_push(Arc::clone(&record)) {
                Ok(()) => {
                    state.global_queue_records = state.global_queue_records.saturating_add(1);
                    state.global_queue_bytes =
                        state.global_queue_bytes.saturating_add(record_bytes);
                    runtime
                        .dedupe
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .insert(key, now);
                    queued_policies += 1;
                    queued_bytes = queued_bytes.saturating_add(record_bytes);
                }
                Err(PushError::RecordLimit) => {
                    runtime.counters.record_dropped(1, wire_bytes);
                    self.inner.counters.record_dropped(1, wire_bytes);
                    dropped.get_or_insert(DropReason::QueueFull);
                }
                Err(PushError::ByteLimit) => {
                    runtime.counters.record_dropped(1, wire_bytes);
                    self.inner.counters.record_dropped(1, wire_bytes);
                    dropped.get_or_insert(DropReason::ByteBudget);
                }
                Err(PushError::Closed) => {
                    runtime.counters.record_dropped(1, wire_bytes);
                    self.inner.counters.record_dropped(1, wire_bytes);
                    dropped.get_or_insert(DropReason::ShuttingDown);
                }
            }
        }

        self.inner.work_cv.notify_all();
        if queued_policies > 0 {
            EnqueueOutcome::Queued {
                policies: queued_policies,
                record_bytes: queued_bytes,
            }
        } else if let Some(reason) = dropped {
            EnqueueOutcome::Dropped(reason)
        } else if !any_enabled {
            EnqueueOutcome::Disabled
        } else if let Some(reason) = filtered {
            self.inner.counters.record_filtered(1);
            EnqueueOutcome::Filtered(reason)
        } else {
            self.inner.counters.record_filtered(1);
            EnqueueOutcome::Filtered(FilterReason::NotSelected)
        }
    }

    /// Apply one validated snapshot. The revision is monotonic; a stale revision is ignored. A
    /// rejected snapshot retains the previous applied state and publishes a structured reason.
    ///
    /// Validation and sink construction happen **outside** the engine state lock so a concurrent
    /// `try_enqueue` never blocks on archive filesystem work. The state is rechecked after
    /// preparation in case another apply won the race.
    pub fn apply(&self, snapshot: Arc<MirrorSnapshot>) -> ApplyOutcome {
        // Revision 0 is never a valid applied snapshot. Reject it before the "revision ==
        // applied_revision (both start at 0) => Unchanged" fast path, which the RPC layer would
        // otherwise report as an applied configuration. The applied/desired revisions are not
        // changed, but health is marked degraded with a detail so `status()` cannot report
        // `healthy` alongside a `last_error`.
        if snapshot.revision == 0 {
            let error = MirrorValidationError::new(
                MirrorErrorCode::InvalidRevision,
                "a mirror snapshot revision must be at least 1",
            );
            self.inner.counters.record_error(&error.to_string());
            let mut state = self.inner.lock_state();
            if state.shutting_down {
                return ApplyOutcome::ShuttingDown;
            }
            state.health = MirrorHealth::Degraded;
            state.health_detail = Some(error.to_string());
            return ApplyOutcome::Rejected { revision: 0, error };
        }
        {
            let state = self.inner.lock_state();
            if state.shutting_down {
                return ApplyOutcome::ShuttingDown;
            }
            if let Some(outcome) = revision_outcome(snapshot.revision, state.applied_revision) {
                return outcome;
            }
        }
        let prepared = self.prepare_snapshot(&snapshot);
        let (new_policies, active_policies) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                let mut state = self.inner.lock_state();
                if state.shutting_down {
                    return ApplyOutcome::ShuttingDown;
                }
                if let Some(outcome) = revision_outcome(snapshot.revision, state.applied_revision) {
                    return outcome;
                }
                state.desired_revision = state.desired_revision.max(snapshot.revision);
                return reject(&self.inner, &mut state, snapshot.revision, error);
            }
        };
        let mut state = self.inner.lock_state();
        if state.shutting_down {
            return ApplyOutcome::ShuttingDown;
        }
        if let Some(outcome) = revision_outcome(snapshot.revision, state.applied_revision) {
            return outcome;
        }
        state.desired_revision = state.desired_revision.max(snapshot.revision);
        let previous = std::mem::replace(&mut state.policies, new_policies);
        state.applied_revision = snapshot.revision;
        state.health = if active_policies == 0 {
            MirrorHealth::Disabled
        } else {
            MirrorHealth::Healthy
        };
        state.health_detail = None;
        let mut dropped_records = 0u64;
        let mut dropped_bytes = 0u64;
        for runtime in previous.values() {
            runtime.stop.store(true, Ordering::SeqCst);
            let (records, retained, wire) = runtime.queue.close_and_clear();
            state.global_queue_records = state.global_queue_records.saturating_sub(records);
            state.global_queue_bytes = state.global_queue_bytes.saturating_sub(retained);
            runtime.counters.record_dropped(records, wire);
            dropped_records = dropped_records.saturating_add(records);
            dropped_bytes = dropped_bytes.saturating_add(wire);
        }
        if dropped_records > 0 {
            self.inner
                .counters
                .record_dropped(dropped_records, dropped_bytes);
        }
        drop(state);
        self.inner.work_cv.notify_all();
        ApplyOutcome::Applied {
            revision: snapshot.revision,
            active_policies,
            dropped_records,
        }
    }

    /// Validate and construct all runtimes without holding the engine state lock.
    fn prepare_snapshot(
        &self,
        snapshot: &MirrorSnapshot,
    ) -> Result<(BTreeMap<String, Arc<PolicyRuntime>>, usize), MirrorValidationError> {
        if snapshot.policies.len() > self.inner.config.max_policies {
            return Err(MirrorValidationError::new(
                MirrorErrorCode::TooManyPolicies,
                format!(
                    "snapshot has {} policies, above the local cap of {}",
                    snapshot.policies.len(),
                    self.inner.config.max_policies
                ),
            ));
        }
        snapshot.validate_against(
            &self.inner.config.local_allowlist,
            &self.inner.config.opposing_addresses,
        )?;
        let mut requested_queue_bytes = 0u64;
        let mut requested_queue_records = 0u64;
        for policy in snapshot.enabled_policies() {
            requested_queue_bytes = requested_queue_bytes
                .checked_add(policy.spec.limits.queue_bytes)
                .ok_or_else(|| {
                    MirrorValidationError::new(
                        MirrorErrorCode::BudgetExceeded,
                        "mirror queue byte budget overflow",
                    )
                })?;
            requested_queue_records = requested_queue_records
                .checked_add(u64::from(policy.spec.limits.queue_records))
                .ok_or_else(|| {
                    MirrorValidationError::new(
                        MirrorErrorCode::BudgetExceeded,
                        "mirror queue record budget overflow",
                    )
                })?;
        }
        if requested_queue_bytes > self.inner.config.global_queue_bytes
            || requested_queue_records > u64::from(self.inner.config.global_queue_records)
        {
            return Err(MirrorValidationError::new(
                MirrorErrorCode::BudgetExceeded,
                format!(
                    "snapshot requests {requested_queue_bytes} queue bytes / \
                     {requested_queue_records} records, above the local Guard budget"
                ),
            ));
        }

        let mut new_policies = BTreeMap::new();
        let mut active_policies = 0usize;
        for policy in &snapshot.policies {
            let destination = snapshot
                .destinations
                .iter()
                .find(|destination| destination.id == policy.spec.destination_id)
                .expect("policy validation checked the destination");
            let sink = if policy.enabled() {
                active_policies += 1;
                Some(
                    self.inner
                        .factory
                        .create(policy, destination, &self.inner.config)
                        .map_err(|error| {
                            MirrorValidationError::new(
                                MirrorErrorCode::SinkUnavailable,
                                error.to_string(),
                            )
                        })?,
                )
            } else {
                None
            };
            let runtime = Arc::new(PolicyRuntime::new(
                {
                    let mut applied = policy.clone();
                    applied.applied_revision = Some(snapshot.revision);
                    applied
                },
                sink,
                self.inner.config.dedupe_capacity,
                self.inner.config.dedupe_ttl_ms,
            ));
            new_policies.insert(policy.id.clone(), runtime);
        }
        Ok((new_policies, active_policies))
    }

    /// Bounded current status. No lock is held across a sink write.
    pub fn status(&self) -> MirrorStatus {
        let state = self.inner.lock_state();
        let mut policies = Vec::with_capacity(state.policies.len());
        let mut first_sink_error = None;
        for runtime in state.policies.values() {
            let (queued_records, queued_bytes) = runtime.queue.depth();
            let sink = runtime
                .sink
                .as_ref()
                .map(|sink| sink.health())
                .unwrap_or(SinkHealth {
                    state: SinkState::Closed,
                    last_error: None,
                    records: 0,
                    bytes: 0,
                });
            if first_sink_error.is_none() {
                first_sink_error = sink.last_error.clone();
            }
            policies.push(PolicyStatus {
                policy_id: runtime.policy.id.clone(),
                enabled: runtime.enabled,
                desired_revision: runtime.policy.desired_revision,
                applied_revision: runtime.policy.applied_revision,
                queued_records,
                queued_bytes,
                forwarded_records: runtime.counters.forwarded_records.load(Ordering::Relaxed),
                forwarded_bytes: runtime.counters.forwarded_bytes.load(Ordering::Relaxed),
                filtered_records: runtime.counters.filtered_records.load(Ordering::Relaxed),
                dropped_records: runtime.counters.dropped_records.load(Ordering::Relaxed),
                dropped_bytes: runtime.counters.dropped_bytes.load(Ordering::Relaxed),
                errors: runtime.counters.errors.load(Ordering::Relaxed),
                last_error: runtime.counters.last_error(),
                sink,
            });
        }
        let health = recompute_health(&state);
        let health_detail = state.health_detail.clone().or(first_sink_error);
        let counters = self.inner.counters.snapshot();
        MirrorStatus {
            desired_revision: state.desired_revision,
            applied_revision: state.applied_revision,
            health,
            health_detail,
            queued_records: state.global_queue_records,
            queued_bytes: state.global_queue_bytes,
            forwarded_records: counters.forwarded_records,
            forwarded_bytes: counters.forwarded_bytes,
            filtered_records: counters.filtered_records,
            dropped_records: counters.dropped_records,
            dropped_bytes: counters.dropped_bytes,
            errors: counters.errors,
            last_error: counters.last_error,
            workers_running: state.workers_running.saturating_sub(state.workers_done),
            workers_total: state.workers_running,
            policies,
        }
    }

    /// Stop accepting, drop queued records with explicit counts and wait up to `timeout` for
    /// bounded drain. Idempotent.
    pub fn shutdown(&self, timeout: Duration) -> ShutdownReport {
        let mut state = self.inner.lock_state();
        if state.shutdown_started {
            let counters = self.inner.counters.snapshot();
            return ShutdownReport {
                already_shut_down: true,
                forwarded_records: counters.forwarded_records,
                dropped_records: counters.dropped_records,
                remaining_records: state.in_flight_records,
                remaining_bytes: state.in_flight_bytes,
                drained: state.workers_done >= state.workers_running,
                timed_out: state.workers_done < state.workers_running,
                workers_stopped: state.workers_done,
                workers_total: state.workers_running,
            };
        }
        state.shutdown_started = true;
        state.shutting_down = true;
        state.health = MirrorHealth::ShutDown;
        let mut dropped_records = 0u64;
        let mut dropped_bytes = 0u64;
        let runtimes: Vec<Arc<PolicyRuntime>> = state.policies.values().cloned().collect();
        for runtime in runtimes {
            runtime.stop.store(true, Ordering::SeqCst);
            let (records, retained, wire) = runtime.queue.close_and_clear();
            state.global_queue_records = state.global_queue_records.saturating_sub(records);
            state.global_queue_bytes = state.global_queue_bytes.saturating_sub(retained);
            runtime.counters.record_dropped(records, wire);
            dropped_records = dropped_records.saturating_add(records);
            dropped_bytes = dropped_bytes.saturating_add(wire);
        }
        if dropped_records > 0 {
            self.inner
                .counters
                .record_dropped(dropped_records, dropped_bytes);
        }
        self.inner.work_cv.notify_all();
        let deadline = Instant::now() + timeout;
        while state.workers_done < state.workers_running {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .inner
                .shutdown_cv
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|error| error.into_inner());
            state = guard;
        }
        let timed_out = state.workers_done < state.workers_running;
        let counters = self.inner.counters.snapshot();
        let report = ShutdownReport {
            already_shut_down: false,
            forwarded_records: counters.forwarded_records,
            dropped_records: counters.dropped_records,
            remaining_records: state.in_flight_records,
            remaining_bytes: state.in_flight_bytes,
            drained: !timed_out,
            timed_out,
            workers_stopped: state.workers_done,
            workers_total: state.workers_running,
        };
        drop(state);
        if !timed_out {
            let mut workers = self
                .workers
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            for worker in workers.drain(..) {
                let _ = worker.join();
            }
        }
        report
    }
}

impl Drop for MirrorEngine {
    fn drop(&mut self) {
        let _ = self.shutdown(Duration::from_millis(200));
    }
}

fn revision_outcome(revision: u64, applied_revision: u64) -> Option<ApplyOutcome> {
    if revision > applied_revision {
        None
    } else if revision == applied_revision {
        Some(ApplyOutcome::Unchanged { revision })
    } else {
        Some(ApplyOutcome::Stale {
            revision,
            applied_revision,
        })
    }
}

fn reject(
    inner: &EngineInner,
    state: &mut EngineState,
    revision: u64,
    error: MirrorValidationError,
) -> ApplyOutcome {
    inner.counters.record_error(&error.to_string());
    state.health = MirrorHealth::Degraded;
    state.health_detail = Some(error.to_string());
    ApplyOutcome::Rejected { revision, error }
}

impl EngineInner {
    fn lock_state(&self) -> MutexGuard<'_, EngineState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn is_self_capture(&self, observation: &MirrorObservation) -> bool {
        self.config
            .local_allowlist
            .collectors
            .iter()
            .filter(|collector| collector.enabled)
            .any(|collector| match &collector.endpoint {
                CollectorEndpoint::Tcp { address } => {
                    *address == observation.local || *address == observation.remote
                }
                CollectorEndpoint::Unix { .. } => false,
            })
    }

    fn finish_in_flight(&self, bytes: u64) {
        let mut state = self.lock_state();
        state.in_flight_records = state.in_flight_records.saturating_sub(1);
        state.in_flight_bytes = state.in_flight_bytes.saturating_sub(bytes);
    }
}

fn recompute_health(state: &EngineState) -> MirrorHealth {
    if state.shutting_down {
        return MirrorHealth::ShutDown;
    }
    if state.workers_done > 0 {
        return MirrorHealth::Failing;
    }
    if state.health_detail.is_some() {
        return MirrorHealth::Degraded;
    }
    if state.applied_revision == 0 {
        return MirrorHealth::Disabled;
    }
    let enabled: Vec<&Arc<PolicyRuntime>> = state
        .policies
        .values()
        .filter(|runtime| runtime.enabled)
        .collect();
    if enabled.is_empty() {
        return MirrorHealth::Disabled;
    }
    if state.desired_revision != state.applied_revision {
        return MirrorHealth::Degraded;
    }
    let mut degraded = state.health_detail.is_some();
    for runtime in enabled {
        let Some(sink) = runtime.sink.as_ref() else {
            return MirrorHealth::Failing;
        };
        match sink.health().state {
            SinkState::Failing => return MirrorHealth::Failing,
            SinkState::Degraded => degraded = true,
            SinkState::Closed => return MirrorHealth::Failing,
            SinkState::Ready => {}
        }
    }
    if degraded {
        MirrorHealth::Degraded
    } else {
        MirrorHealth::Healthy
    }
}

fn pop_next(state: &mut EngineState) -> Option<(Arc<PolicyRuntime>, Arc<MirrorRecord>, u64)> {
    for runtime in state.policies.values() {
        if !runtime.enabled {
            continue;
        }
        if let Some(record) = runtime.queue.pop() {
            let bytes = record.retained_len() as u64;
            state.global_queue_records = state.global_queue_records.saturating_sub(1);
            state.global_queue_bytes = state.global_queue_bytes.saturating_sub(bytes);
            state.in_flight_records = state.in_flight_records.saturating_add(1);
            state.in_flight_bytes = state.in_flight_bytes.saturating_add(bytes);
            return Some((Arc::clone(runtime), record, bytes));
        }
    }
    None
}

struct WorkerExitGuard {
    inner: Arc<EngineInner>,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        let mut state = self.inner.lock_state();
        state.workers_done = state.workers_done.saturating_add(1);
        self.inner.shutdown_cv.notify_all();
    }
}

fn worker_loop(inner: Arc<EngineInner>) {
    let _exit = WorkerExitGuard {
        inner: Arc::clone(&inner),
    };
    loop {
        let job = {
            let mut state = inner.lock_state();
            if state.shutting_down {
                break;
            }
            pop_next(&mut state)
        };
        match job {
            Some((runtime, record, retained_bytes)) => {
                // Queue memory is accounted in retained weight; forwarded/dropped data is reported
                // in encoded wire bytes so `forwarded_bytes` matches the record contract and the
                // sink's own frame-byte accounting.
                let wire_bytes = record.encoded_len() as u64;
                if runtime.stop.load(Ordering::SeqCst) {
                    runtime.counters.record_dropped(1, wire_bytes);
                    inner.counters.record_dropped(1, wire_bytes);
                    inner.finish_in_flight(retained_bytes);
                    continue;
                }
                let Some(sink) = runtime.sink.as_ref() else {
                    runtime.counters.record_dropped(1, wire_bytes);
                    inner.counters.record_dropped(1, wire_bytes);
                    inner.finish_in_flight(retained_bytes);
                    continue;
                };
                match sink.write(&record) {
                    Ok(()) => {
                        runtime.counters.record_forwarded(wire_bytes);
                        inner.counters.record_forwarded(1, wire_bytes);
                    }
                    Err(error) => {
                        runtime.counters.record_error(&error.to_string());
                        runtime.counters.record_dropped(1, wire_bytes);
                        inner.counters.record_error(&error.to_string());
                        inner.counters.record_dropped(1, wire_bytes);
                    }
                }
                inner.finish_in_flight(retained_bytes);
            }
            None => {
                let state = inner.lock_state();
                if state.shutting_down {
                    break;
                }
                let _ = inner
                    .work_cv
                    .wait_timeout(state, Duration::from_millis(100))
                    .unwrap_or_else(|error| error.into_inner());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::mirroring::clock::ManualClock;
    use crate::capture::mirroring::sink::GuardSinkFactory;
    use crate::capture::mirroring::sink::archive::read_archive_file;
    use crate::capture::mirroring::sink::collector::StdCollectorTransport;
    use crate::capture::mirroring::sink::secret::UnavailableSecrets;
    use crate::capture::mirroring::testing::{
        FakeSinkFactory, FakeTransport, TEST_ARCHIVE_ID, TempDir, archive_destination,
        archive_destination_with, collector_destination, engine_config, snapshot, test_allowlist,
        test_observation, test_policy, test_policy_with,
    };
    use hydra_domain::Transport;
    use hydra_domain::capture::CaptureDirection;
    use hydra_domain::mirroring::{
        ApprovedCollector, ApprovedCollectorAllowlist, CollectorAuth, CollectorEndpoint,
        MirrorCaptureLevel, MirrorRedaction,
    };
    use std::fs;

    fn make_engine(temp: &TempDir) -> (MirrorEngine, FakeSinkFactory, Arc<ManualClock>) {
        let factory = FakeSinkFactory::default();
        let clock = Arc::new(ManualClock::new(1_000));
        let mut config = engine_config(temp.path());
        // One worker keeps the blocking-queue assertions deterministic.
        config.max_workers = 1;
        let engine = MirrorEngine::new(config, Arc::new(factory.clone()), clock.clone()).unwrap();
        (engine, factory, clock)
    }

    fn apply_archive(engine: &MirrorEngine, revision: u64, policy: MirrorPolicy) -> ApplyOutcome {
        engine.apply(Arc::new(snapshot(
            revision,
            vec![policy],
            vec![archive_destination("d1")],
        )))
    }

    fn wait_for_forwarded(engine: &MirrorEngine, count: u64) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if engine.status().forwarded_records >= count {
                return true;
            }
            std::thread::yield_now();
        }
        false
    }

    fn wait_for_status(engine: &MirrorEngine, predicate: impl Fn(&MirrorStatus) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if predicate(&engine.status()) {
                return true;
            }
            std::thread::yield_now();
        }
        false
    }

    #[test]
    fn disabled_engine_queues_nothing() {
        let temp = TempDir::new();
        let (engine, _factory, _clock) = make_engine(&temp);
        assert_eq!(
            engine.try_enqueue(test_observation("svc", 1, b"x")),
            EnqueueOutcome::Disabled
        );
        let status = engine.status();
        assert_eq!(status.health, MirrorHealth::Disabled);
        assert_eq!(status.forwarded_records, 0);
        assert_eq!(status.queued_records, 0);
        assert!(status.policies.is_empty());
        let report = engine.shutdown(Duration::from_millis(500));
        assert!(report.drained);
    }

    #[test]
    fn applies_and_forwards_binary_records() {
        let temp = TempDir::new();
        let (engine, factory, _clock) = make_engine(&temp);
        let policy = test_policy_with(
            "p1",
            "d1",
            true,
            MirrorCaptureLevel::FullFrame,
            MirrorRedaction::CapturedPrefix { max_bytes: 64 },
        );
        assert!(matches!(
            apply_archive(&engine, 1, policy),
            ApplyOutcome::Applied {
                revision: 1,
                active_policies: 1,
                ..
            }
        ));
        let sink = factory.sink("p1");
        assert_eq!(
            engine.try_enqueue(test_observation("svc", 1, b"\0\xffbinary")),
            EnqueueOutcome::Queued {
                policies: 1,
                record_bytes: 68
                    + "p1".len() as u64
                    + "svc".len() as u64
                    + "guard-1".len() as u64
                    + "192.0.2.10:8080".len() as u64
                    + "198.51.100.5:5555".len() as u64
                    + 8
                    + RECORD_RETAINED_OVERHEAD as u64,
            }
        );
        assert!(sink.wait_records(1, Duration::from_secs(2)));
        let decoded = sink.decoded();
        assert_eq!(decoded[0].payload.as_ref(), b"\0\xffbinary");
        assert_eq!(decoded[0].original_len, 8);
        // The worker increments `forwarded_records` only after `sink.write` returns, so a status
        // read right after the sink stores the record can still observe 0. Await the actual
        // counter with the bounded helper instead of racing the worker.
        assert!(
            wait_for_status(&engine, |status| status.forwarded_records == 1),
            "worker did not record the forwarded copy within the bounded timeout"
        );
        let status = engine.status();
        assert_eq!(status.health, MirrorHealth::Healthy);
        assert_eq!(status.forwarded_records, 1);
        assert_eq!(status.policies[0].applied_revision, Some(1));
        // The global queue gauge is released with the same weight it was charged, so it cannot
        // leak after a full enqueue/forward cycle.
        assert_eq!(status.queued_records, 0);
        assert_eq!(status.queued_bytes, 0);
        assert!(engine.shutdown(Duration::from_secs(1)).drained);
    }

    #[test]
    fn metadata_only_is_the_default_and_clears_payload() {
        let temp = TempDir::new();
        let (engine, factory, _clock) = make_engine(&temp);
        let policy = test_policy("p1", "d1", true);
        apply_archive(&engine, 1, policy);
        let sink = factory.sink("p1");
        engine.try_enqueue(test_observation("svc", 1, b"flag{secret}"));
        assert!(sink.wait_records(1, Duration::from_secs(2)));
        let decoded = sink.decoded();
        assert_eq!(decoded[0].captured_len, 0);
        assert!(!decoded[0].payload_included);
        assert_eq!(decoded[0].original_len, 12);
    }

    #[test]
    fn zero_length_udp_datagram_is_forwarded_as_complete_empty_payload() {
        let temp = TempDir::new();
        let (engine, factory, _clock) = make_engine(&temp);
        let policy = test_policy_with(
            "p1",
            "d1",
            true,
            MirrorCaptureLevel::FullFrame,
            MirrorRedaction::CapturedPrefix { max_bytes: 16 },
        );
        apply_archive(&engine, 1, policy);
        let sink = factory.sink("p1");
        let mut observation = test_observation("svc", 1, b"");
        observation.transport = Transport::Udp;
        assert!(matches!(
            engine.try_enqueue(observation),
            EnqueueOutcome::Queued { .. }
        ));
        assert!(sink.wait_records(1, Duration::from_secs(2)));
        let decoded = sink.decoded();
        assert!(decoded[0].payload_included);
        assert_eq!(decoded[0].captured_len, 0);
        assert_eq!(decoded[0].original_len, 0);
        assert_eq!(
            decoded[0].completeness,
            hydra_domain::mirroring::MirrorCompleteness::Complete
        );
    }

    #[test]
    fn revision_conflict_stale_and_disable_are_explicit() {
        let temp = TempDir::new();
        let (engine, _factory, _clock) = make_engine(&temp);
        assert!(matches!(
            apply_archive(&engine, 1, test_policy("p1", "d1", true)),
            ApplyOutcome::Applied { .. }
        ));
        assert_eq!(
            apply_archive(&engine, 1, test_policy("p1", "d1", true)),
            ApplyOutcome::Unchanged { revision: 1 }
        );
        // Revision 0 is never accepted as "Unchanged".
        match apply_archive(&engine, 0, test_policy("p1", "d1", true)) {
            ApplyOutcome::Rejected { revision, error } => {
                assert_eq!(revision, 0);
                assert_eq!(error.code, MirrorErrorCode::InvalidRevision);
            }
            other => panic!("revision 0 must be rejected, got {other:?}"),
        }
        assert_eq!(engine.status().desired_revision, 1);
        assert_eq!(engine.status().applied_revision, 1);
        let outcome = apply_archive(&engine, 2, test_policy("p1", "d1", false));
        assert!(matches!(
            outcome,
            ApplyOutcome::Applied {
                revision: 2,
                active_policies: 0,
                ..
            }
        ));
        let status = engine.status();
        assert_eq!(status.health, MirrorHealth::Disabled);
        assert_eq!(status.applied_revision, 2);
        assert_eq!(
            engine.try_enqueue(test_observation("svc", 1, b"x")),
            EnqueueOutcome::Disabled
        );
    }

    #[test]
    fn disabling_while_active_stops_new_copies_and_counts_queue_loss() {
        let temp = TempDir::new();
        let (engine, factory, _clock) = make_engine(&temp);
        apply_archive(&engine, 1, test_policy("p1", "d1", true));
        let sink = factory.sink("p1");
        sink.block();
        assert!(matches!(
            engine.try_enqueue(test_observation("svc", 1, b"one")),
            EnqueueOutcome::Queued { .. }
        ));
        assert!(sink.wait_started(1, Duration::from_secs(2)));
        assert!(matches!(
            engine.try_enqueue(test_observation("svc", 2, b"two")),
            EnqueueOutcome::Queued { .. }
        ));
        let outcome = apply_archive(&engine, 2, test_policy("p1", "d1", false));
        assert!(matches!(
            outcome,
            ApplyOutcome::Applied {
                dropped_records: 1,
                ..
            }
        ));
        assert_eq!(
            engine.try_enqueue(test_observation("svc", 3, b"three")),
            EnqueueOutcome::Disabled
        );
        sink.unblock();
        assert!(sink.wait_finished(1, Duration::from_secs(2)));
        let status = engine.status();
        assert_eq!(status.health, MirrorHealth::Disabled);
        assert!(status.dropped_records >= 1);
        assert_eq!(status.queued_records, 0);
    }

    #[test]
    fn queue_full_drops_only_mirror_records_and_returns_immediately() {
        let temp = TempDir::new();
        let (engine, factory, _clock) = make_engine(&temp);
        let mut policy = test_policy("p1", "d1", true);
        policy.spec.limits.queue_records = 16;
        let mut config = engine_config(temp.path());
        config.global_queue_records = 16;
        config.max_workers = 1;
        drop(engine);
        let engine = MirrorEngine::new(
            config,
            Arc::new(factory.clone()),
            Arc::new(ManualClock::new(1_000)),
        )
        .unwrap();
        apply_archive(&engine, 1, policy);
        let sink = factory.sink("p1");
        sink.block();
        assert!(matches!(
            engine.try_enqueue(test_observation("svc", 0, b"x")),
            EnqueueOutcome::Queued { .. }
        ));
        assert!(sink.wait_started(1, Duration::from_secs(2)));
        for id in 1..=16 {
            assert!(matches!(
                engine.try_enqueue(test_observation("svc", id, b"x")),
                EnqueueOutcome::Queued { .. }
            ));
        }
        assert_eq!(
            engine.try_enqueue(test_observation("svc", 17, b"x")),
            EnqueueOutcome::Dropped(DropReason::QueueFull)
        );
        sink.unblock();
        assert!(sink.wait_finished(17, Duration::from_secs(3)));
        let status = engine.status();
        assert_eq!(status.forwarded_records, 17);
        assert_eq!(status.policies[0].dropped_records, 1);
    }

    #[test]
    fn global_queue_budget_is_checked_at_apply_time() {
        let temp = TempDir::new();
        let factory = FakeSinkFactory::default();
        let mut config = engine_config(temp.path());
        config.global_queue_bytes = 64 * 1024;
        let engine =
            MirrorEngine::new(config, Arc::new(factory), Arc::new(ManualClock::new(1_000)))
                .unwrap();
        let mut first = test_policy("p1", "d1", true);
        first.spec.limits.queue_bytes = 64 * 1024;
        let mut second = test_policy("p2", "d2", true);
        second.spec.limits.queue_bytes = 64 * 1024;
        second.spec.selection.service_ids = vec!["svc2".into()];
        let outcome = engine.apply(Arc::new(snapshot(
            1,
            vec![first, second],
            vec![
                archive_destination("d1"),
                archive_destination_with("d2", "1b2c3d4e-5f60-4718-9a2b-3c4d5e6f7a8b"),
            ],
        )));
        match outcome {
            ApplyOutcome::Rejected { error, .. } => {
                assert_eq!(error.code, MirrorErrorCode::BudgetExceeded);
            }
            other => panic!("expected budget rejection, got {other:?}"),
        }
        let status = engine.status();
        assert_eq!(status.applied_revision, 0);
        assert_eq!(status.health, MirrorHealth::Degraded);
    }

    #[test]
    fn duplicates_are_per_policy_and_expire_with_the_clock() {
        let temp = TempDir::new();
        let (engine, factory, clock) = make_engine(&temp);
        let mut policy = test_policy("p1", "d1", true);
        policy.spec.selection.directions = vec![
            CaptureDirection::ClientToServer,
            CaptureDirection::ServerToClient,
        ];
        apply_archive(&engine, 1, policy);
        let sink = factory.sink("p1");
        let observation = test_observation("svc", 1, b"x");
        assert!(matches!(
            engine.try_enqueue(observation.clone()),
            EnqueueOutcome::Queued { .. }
        ));
        assert_eq!(
            engine.try_enqueue(observation.clone()),
            EnqueueOutcome::Filtered(FilterReason::DuplicateObservation)
        );
        let mut other_direction = observation.clone();
        other_direction.direction = CaptureDirection::ServerToClient;
        assert!(matches!(
            engine.try_enqueue(other_direction),
            EnqueueOutcome::Queued { .. }
        ));
        clock.advance(31_000);
        assert!(matches!(
            engine.try_enqueue(observation),
            EnqueueOutcome::Queued { .. }
        ));
        assert!(sink.wait_records(3, Duration::from_secs(2)));
    }

    #[test]
    fn selection_and_self_capture_are_filtered_before_queueing() {
        let temp = TempDir::new();
        let (engine, _factory, _clock) = make_engine(&temp);
        apply_archive(&engine, 1, test_policy("p1", "d1", true));
        assert_eq!(
            engine.try_enqueue(test_observation("other", 1, b"x")),
            EnqueueOutcome::Filtered(FilterReason::NotSelected)
        );
        let mut wrong_direction = test_observation("svc", 2, b"x");
        wrong_direction.direction = CaptureDirection::ServerToClient;
        assert_eq!(
            engine.try_enqueue(wrong_direction),
            EnqueueOutcome::Filtered(FilterReason::NotSelected)
        );
        let mut mirrored = test_observation("svc", 3, b"x");
        mirrored.origin = MirrorOrigin::Mirrored;
        assert_eq!(
            engine.try_enqueue(mirrored),
            EnqueueOutcome::Filtered(FilterReason::OriginMirrored)
        );
        let status = engine.status();
        assert!(status.filtered_records >= 3);
        assert_eq!(status.forwarded_records, 0);
    }

    #[test]
    fn collector_self_capture_is_filtered_by_endpoint_identity() {
        let temp = TempDir::new();
        let mut config = engine_config(temp.path());
        config.local_allowlist = ApprovedCollectorAllowlist {
            lab_mode: true,
            collectors: vec![ApprovedCollector {
                collector_id: "lab".into(),
                endpoint: CollectorEndpoint::Tcp {
                    address: "127.0.0.1:9000".parse().unwrap(),
                },
                auth: CollectorAuth::LabNoAuth,
                enabled: true,
            }],
        };
        let factory = FakeSinkFactory::default();
        let allowlist = config.local_allowlist.clone();
        let engine = MirrorEngine::new(
            config,
            Arc::new(factory.clone()),
            Arc::new(ManualClock::new(1_000)),
        )
        .unwrap();
        let mut snapshot = snapshot(
            1,
            vec![test_policy("p1", "d1", true)],
            vec![collector_destination("d1", "lab")],
        );
        snapshot.allowlist = allowlist;
        assert!(matches!(
            engine.apply(Arc::new(snapshot)),
            ApplyOutcome::Applied { .. }
        ));
        let mut observation = test_observation("svc", 1, b"x");
        observation.local = "127.0.0.1:9000".parse().unwrap();
        assert_eq!(
            engine.try_enqueue(observation),
            EnqueueOutcome::Filtered(FilterReason::SelfCapture)
        );
        assert_eq!(
            engine.try_enqueue(test_observation("svc", 2, b"x")),
            EnqueueOutcome::Queued {
                policies: 1,
                record_bytes: 68
                    + "p1".len() as u64
                    + "svc".len() as u64
                    + "guard-1".len() as u64
                    + "192.0.2.10:8080".len() as u64
                    + "198.51.100.5:5555".len() as u64
                    + RECORD_RETAINED_OVERHEAD as u64,
            }
        );
    }

    #[test]
    fn rejected_snapshot_keeps_previous_applied_policy() {
        let temp = TempDir::new();
        let (engine, factory, _clock) = make_engine(&temp);
        apply_archive(&engine, 1, test_policy("p1", "d1", true));
        let bad = snapshot(
            2,
            vec![test_policy("p1", "d1", true)],
            vec![collector_destination("d1", "missing")],
        );
        match engine.apply(Arc::new(bad)) {
            ApplyOutcome::Rejected { revision, error } => {
                assert_eq!(revision, 2);
                assert_eq!(error.code, MirrorErrorCode::CollectorNotApproved);
            }
            other => panic!("expected rejection, got {other:?}"),
        }
        let status = engine.status();
        assert_eq!(status.applied_revision, 1);
        assert_eq!(status.desired_revision, 2);
        assert_eq!(status.health, MirrorHealth::Degraded);
        // The previous archive policy still works.
        assert!(matches!(
            engine.try_enqueue(test_observation("svc", 1, b"x")),
            EnqueueOutcome::Queued { .. }
        ));
        assert!(factory.sink("p1").wait_records(1, Duration::from_secs(2)));
    }

    #[test]
    fn sink_creation_failure_rejects_the_snapshot() {
        let temp = TempDir::new();
        let (engine, factory, _clock) = make_engine(&temp);
        factory.fail_creation("archive unavailable");
        match apply_archive(&engine, 1, test_policy("p1", "d1", true)) {
            ApplyOutcome::Rejected { error, .. } => {
                assert_eq!(error.code, MirrorErrorCode::SinkUnavailable);
            }
            other => panic!("expected sink rejection, got {other:?}"),
        }
        let status = engine.status();
        assert_eq!(status.applied_revision, 0);
        assert_eq!(status.health, MirrorHealth::Degraded);
        assert!(status.last_error.is_some());
    }

    #[test]
    fn sink_error_is_bounded_redacted_and_does_not_kill_the_worker() {
        let temp = TempDir::new();
        let (engine, factory, _clock) = make_engine(&temp);
        apply_archive(&engine, 1, test_policy("p1", "d1", true));
        let sink = factory.sink("p1");
        let noisy = format!("first\nsecond\tline\u{0}{}", "x".repeat(600));
        sink.fail_with(noisy);
        engine.try_enqueue(test_observation("svc", 1, b"x"));
        assert!(sink.wait_finished(1, Duration::from_secs(2)));
        assert!(wait_for_status(&engine, |status| {
            status.errors >= 1 && status.dropped_records >= 1
        }));
        let status = engine.status();
        assert!(status.errors >= 1);
        assert!(status.dropped_records >= 1);
        let message = status.last_error.expect("error recorded");
        assert!(message.len() <= 256);
        assert!(!message.chars().any(char::is_control));
        assert_eq!(status.health, MirrorHealth::Failing);
        // The worker survives and forwards after the sink recovers.
        sink.clear_failure();
        engine.try_enqueue(test_observation("svc", 2, b"x"));
        assert!(wait_for_forwarded(&engine, 1));
        let status = engine.status();
        assert_eq!(status.forwarded_records, 1);
        assert_eq!(status.health, MirrorHealth::Healthy);
    }

    #[test]
    fn shutdown_reports_bounded_loss_and_is_idempotent() {
        let temp = TempDir::new();
        let (engine, factory, _clock) = make_engine(&temp);
        apply_archive(&engine, 1, test_policy("p1", "d1", true));
        let sink = factory.sink("p1");
        sink.block();
        engine.try_enqueue(test_observation("svc", 1, b"x"));
        assert!(sink.wait_started(1, Duration::from_secs(2)));
        engine.try_enqueue(test_observation("svc", 2, b"x"));
        let report = engine.shutdown(Duration::from_millis(0));
        assert!(report.timed_out);
        assert!(!report.drained);
        assert!(report.dropped_records >= 1);
        assert!(report.remaining_records >= 1);
        let second = engine.shutdown(Duration::from_secs(1));
        assert!(second.already_shut_down);
        assert_eq!(
            engine.try_enqueue(test_observation("svc", 3, b"x")),
            EnqueueOutcome::Dropped(DropReason::ShuttingDown)
        );
        assert_eq!(
            apply_archive(&engine, 2, test_policy("p1", "d1", true)),
            ApplyOutcome::ShuttingDown
        );
        sink.unblock();
    }

    #[test]
    fn oversized_observation_is_rejected_without_panic() {
        let temp = TempDir::new();
        let (engine, _factory, _clock) = make_engine(&temp);
        apply_archive(&engine, 1, test_policy("p1", "d1", true));
        let payload = vec![0u8; 64 * 1024 + 1];
        assert_eq!(
            engine.try_enqueue(test_observation("svc", 1, &payload)),
            EnqueueOutcome::Dropped(DropReason::InvalidObservation)
        );
        let status = engine.status();
        assert!(status.errors >= 1);
        assert_eq!(status.forwarded_records, 0);
    }

    #[test]
    fn archive_sink_end_to_end_writes_a_decodable_file() {
        let temp = TempDir::new();
        let clock = Arc::new(ManualClock::new(1_000));
        let factory = Arc::new(GuardSinkFactory::new(
            clock.clone(),
            Arc::new(StdCollectorTransport),
            Arc::new(UnavailableSecrets),
        ));
        let engine = MirrorEngine::new(engine_config(temp.path()), factory, clock).unwrap();
        let policy = test_policy_with(
            "p1",
            "d1",
            true,
            MirrorCaptureLevel::FullFrame,
            MirrorRedaction::CapturedPrefix { max_bytes: 32 },
        );
        apply_archive(&engine, 1, policy);
        engine.try_enqueue(test_observation("svc", 1, b"\0\xffarchive"));
        assert!(wait_for_forwarded(&engine, 1));
        let dir = temp.path().join(TEST_ARCHIVE_ID);
        let file = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .next()
            .expect("archive file");
        let records = read_archive_file(&file).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].payload.as_ref(), b"\0\xffarchive");
        assert!(engine.shutdown(Duration::from_secs(1)).drained);
    }

    #[test]
    fn collector_sink_end_to_end_uses_the_fake_transport() {
        let temp = TempDir::new();
        let clock = Arc::new(ManualClock::new(1_000));
        let transport = Arc::new(FakeTransport::default());
        let factory = Arc::new(GuardSinkFactory::new(
            clock.clone(),
            transport.clone(),
            Arc::new(UnavailableSecrets),
        ));
        let mut config = engine_config(temp.path());
        config.local_allowlist = test_allowlist();
        let engine = MirrorEngine::new(config, factory, clock).unwrap();
        let policy = test_policy("p1", "d1", true);
        let snapshot = snapshot(1, vec![policy], vec![collector_destination("d1", "local")]);
        assert!(matches!(
            engine.apply(Arc::new(snapshot)),
            ApplyOutcome::Applied { .. }
        ));
        engine.try_enqueue(test_observation("svc", 1, b"x"));
        assert!(wait_for_forwarded(&engine, 1));
        let bytes = transport.written();
        let handshake = crate::capture::mirroring::sink::collector::collector_handshake("local");
        assert_eq!(&bytes[..handshake.len()], handshake.as_slice());
        assert!(engine.shutdown(Duration::from_secs(1)).drained);
    }

    #[test]
    fn archive_policy_does_not_mutate_or_require_service_state() {
        // The engine has no service/filter handle at all. A full enqueue/apply/shutdown cycle
        // only changes mirror status counters.
        let temp = TempDir::new();
        let (engine, factory, _clock) = make_engine(&temp);
        let policy = test_policy("p1", "d1", true);
        apply_archive(&engine, 1, policy);
        let before = engine.status();
        engine.try_enqueue(test_observation("svc", 1, b"x"));
        assert!(factory.sink("p1").wait_records(1, Duration::from_secs(2)));
        assert_eq!(factory.sink("p1").record_count(), 1);
        let after = engine.status();
        assert_eq!(after.forwarded_records, before.forwarded_records + 1);
        assert_eq!(after.applied_revision, before.applied_revision);
    }

    // ---- B4-R1: a crash tail must not block engine apply ----

    #[test]
    fn b4r1_engine_apply_succeeds_after_crash_tail() {
        use crate::capture::mirroring::config::ArchiveLimits;
        use crate::capture::mirroring::record::tests_support::test_record;
        use crate::capture::mirroring::sink::archive::ArchiveSink;
        use hydra_domain::mirroring::MirrorPolicyLimits;

        let temp = TempDir::new();
        // Build a real crash artifact: two valid frames then a truncated length prefix.
        let writer = ArchiveSink::new(
            temp.path(),
            TEST_ARCHIVE_ID,
            MirrorPolicyLimits::default(),
            ArchiveLimits::default(),
            Arc::new(ManualClock::new(1_000)),
        )
        .unwrap();
        writer.write(&Arc::new(test_record(1, b"one"))).unwrap();
        writer.write(&Arc::new(test_record(2, b"two"))).unwrap();
        writer.flush().unwrap();
        drop(writer);
        let dir = temp.path().join(TEST_ARCHIVE_ID);
        let file = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .next()
            .unwrap();
        {
            use std::io::Write;
            let mut file = fs::OpenOptions::new().append(true).open(file).unwrap();
            file.write_all(&[0, 0, 0, 200]).unwrap();
        }

        let clock = Arc::new(ManualClock::new(2_000));
        let factory = Arc::new(GuardSinkFactory::new(
            clock.clone(),
            Arc::new(StdCollectorTransport),
            Arc::new(UnavailableSecrets),
        ));
        let engine = MirrorEngine::new(engine_config(temp.path()), factory, clock).unwrap();
        let outcome = apply_archive(&engine, 1, test_policy("p1", "d1", true));
        assert!(
            matches!(
                outcome,
                ApplyOutcome::Applied {
                    revision: 1,
                    active_policies: 1,
                    ..
                }
            ),
            "apply after a crash tail must succeed, got {outcome:?}"
        );
        assert_eq!(engine.status().health, MirrorHealth::Healthy);
        assert!(engine.shutdown(Duration::from_secs(1)).drained);
    }

    #[test]
    fn forwarded_bytes_are_wire_bytes_not_retained_weight() {
        let temp = TempDir::new();
        let (engine, factory, _clock) = make_engine(&temp);
        apply_archive(&engine, 1, test_policy("p1", "d1", true));
        let sink = factory.sink("p1");
        engine.try_enqueue(test_observation("svc", 1, b"payload"));
        assert!(sink.wait_records(1, Duration::from_secs(2)));
        let wire = sink.decoded()[0].encoded_len() as u64;
        assert!(wait_for_status(&engine, |status| {
            status.forwarded_records == 1
        }));
        let status = engine.status();
        assert_eq!(
            status.forwarded_bytes, wire,
            "forwarded_bytes must be encoded wire bytes"
        );
        // Queue memory gauge is released on forward.
        assert_eq!(status.queued_bytes, 0);
    }

    #[test]
    fn revision_zero_marks_health_degraded() {
        let temp = TempDir::new();
        let (engine, _factory, _clock) = make_engine(&temp);
        let empty = MirrorSnapshot {
            revision: 0,
            policies: Vec::new(),
            destinations: Vec::new(),
            allowlist: ApprovedCollectorAllowlist::default(),
        };
        match engine.apply(Arc::new(empty)) {
            ApplyOutcome::Rejected { revision, error } => {
                assert_eq!(revision, 0);
                assert_eq!(error.code, MirrorErrorCode::InvalidRevision);
            }
            other => panic!("revision 0 must be rejected, got {other:?}"),
        }
        let status = engine.status();
        assert_eq!(status.applied_revision, 0);
        assert_eq!(status.desired_revision, 0);
        assert_eq!(status.health, MirrorHealth::Degraded);
        assert!(status.last_error.is_some());
    }
}
