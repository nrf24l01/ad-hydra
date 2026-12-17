//! Bounded durable capture-event spool (design §9).
//!
//! The spool sits between the capture publisher (Task 7) and Core's durable
//! consumer (Task 11). It exists so a **transient** Core restart, slow writer or
//! short subscriber lag does not silently lose parsed capture events. It does
//! **not** make capture lossless:
//!
//! - an event can be lost before admission (oversize, queue full, reserve);
//! - an event can be lost after admission but before fsync (crash/power loss);
//! - an event can be lost beyond quota (disk full, unacked data owns the budget);
//! - raw bytes are never in the spool, only parsed events and bounded previews;
//! - live-only events (`capture_sequence = 0`) cannot advance the ACK floor.
//!
//! Every loss mode increments a separate [`loss::LossLedger`] counter. A sequence
//! is assigned only when the single writer appends a record; admission drops
//! consume no sequence, so the durable stream stays contiguous and a sequence
//! gap is a trustworthy recovery signal. [`CaptureSpool::range_state`] answers
//! authoritatively whether a range is present, trimmed, never durable or lost;
//! Core must never infer a gap from an out-of-order/delayed event.
//!
//! ## Integration hook
//!
//! Task 7 owns `telemetry/mod.rs`; add `pub mod capture_spool;` there, then call
//! `try_admit(wire_event)` on the durable path in `Telemetry::capture` **before**
//! the live `events.send(...)`. The live broadcast stays separate and carries
//! `capture_sequence = 0`. The spool never performs socket, storage or fsync work
//! on the relay task.
//!
//! ## Directory
//!
//! ```text
//! <path>/epoch                  UUID text
//! <path>/state.json             atomic commit watermark
//! <path>/segments/NNNN.seg      8 MiB max, append-only records
//! ```

// Task 7 consumes `try_admit`/`status`/`epoch`; Task 11 adds the ACK RPC and the
// replay/tail consumer, and Task 13 exposes the counters. The remaining public
// API is therefore exercised by this module's tests before its callers land.
#![allow(dead_code)]

pub mod admission;
pub mod format;
pub mod loss;
pub mod offsets;
pub mod recovery;
pub mod segments;
pub mod state;
pub mod writer;

#[cfg(test)]
#[path = "tests.rs"]
pub(crate) mod tests;

use self::{
    admission::{Account, Priority},
    format::EVENT_ENCODED_MAX,
    loss::{LossLedger, LossReason, LossSnapshot},
    state::{Gate, Holes, Metrics, RangeState},
    writer::{Admission, Control, Disk},
};
use anyhow::{Context, bail};
use hydra_wire::v1;
use prost::Message;
use sha2::{Digest, Sha256};
use std::{
    io,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::Ordering,
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::sync::{Notify, mpsc as tokio_mpsc, oneshot};

/// Control lane depth. Management calls wait (bounded) rather than bypassing the
/// single writer.
const CONTROL_QUEUE: usize = 8;
/// `tail` waits at most this long for a durable append before returning empty.
const TAIL_WAIT: Duration = Duration::from_millis(250);
/// Production quota bounds (design §9.4). Tests use a smaller floor so recovery,
/// rotation and quota can be exercised with small files.
#[cfg(not(any(test, feature = "test-support")))]
const MIN_QUOTA: u64 = 8 * 1024 * 1024;
#[cfg(any(test, feature = "test-support"))]
const MIN_QUOTA: u64 = 8 * 1024;
const MAX_QUOTA: u64 = 512 * 1024 * 1024;
/// Bounded `try_lock` attempts when undoing a reservation. The writer's critical
/// section is a few map updates, so this essentially always succeeds at once.
const ROLLBACK_SPINS: usize = 256;

/// Configuration owned by the Proxy (Core never configures this path).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureSpoolConfig {
    pub path: PathBuf,
    pub quota_bytes: u64,
}

impl Default for CaptureSpoolConfig {
    fn default() -> Self {
        Self {
            // The proxy data plane is removed product-wide; the capture spool
            // is Guard's own bounded state (see DECISIONS040-era notes and the
            // Core+Guard pair amendment). The real path comes from Guard's
            // configuration; this default matches its state directory.
            path: PathBuf::from("/var/lib/hydra-guard/capture-spool"),
            quota_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Result of a non-blocking admission attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionOutcome {
    /// Accepted into the bounded in-memory queue; not yet durable.
    Admitted,
    /// Encoded event above `CAPTURE_EVENT_ENCODED_MAX`; no sequence consumed.
    Oversize,
    /// The bounded admission queue itself was full (in-memory count, encoded
    /// bytes, or the channel after a successful reservation); no sequence
    /// consumed. This is the only outcome that may be reported as a queue
    /// overflow.
    QueueFull,
    /// The byte-account lock could not be taken within the bounded `try_lock`,
    /// so admission refused the event instead of waiting for the writer. This is
    /// relay/account contention, **not** queue overflow: the event is still
    /// lost and still counted (`LossReason::AdmissionBusy`), it is only
    /// attributed correctly. No sequence consumed.
    Busy,
    /// The writer is poisoned (durability uncertain after a failed rollback, an
    /// unrecoverable replay error or a writer-thread panic). Admission is
    /// refused with its own outcome, never misreported as queue or quota
    /// exhaustion. Restart required; `status().degraded` is true.
    Poisoned,
    /// Durable quota (global or per-service reserve) exhausted; no sequence
    /// consumed.
    QuotaFull,
}

/// Diagnostic stage observed on the durable path. The spool itself has no
/// knowledge of the probe tracer; the application composes an observer, so this
/// module stays free of `inspection`/crate-root dependencies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpoolStage {
    /// `try_admit` entered admission for this event. Recorded after the
    /// observer's `wants` filter and identity extraction, before the encoded
    /// size, poison/halt, quota/account and channel checks. It is an attempt,
    /// not a success: a refusal follows with `Dropped`.
    AdmitAttempt,
    /// The channel `try_send` returned `Ok`. This is the only success stage;
    /// it is never emitted for a refused send.
    Admitted,
    /// `try_admit` refused the event (any reason).
    Dropped,
    /// The single writer assigned a durable sequence.
    Assigned,
    /// The record bytes and `state.json` are fsynced; the sequence is durable.
    Durable,
}

/// Message identity extracted from an admitted event. Owned only when an
/// observer is installed; the default path allocates nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpoolTraceIdentity {
    pub flow_id: String,
    pub direction: i32,
    /// Wire ordinal (`uint64`); the tracer narrows it for display.
    pub ordinal: u64,
    pub generation: u64,
    /// Producer publication revision. Two publications of the same message are
    /// different observations and must not share a durable timeline.
    pub revision: u64,
    pub state: i32,
}

/// One observation handed to a [`SpoolObserver`]. Primitives only: the spool
/// never imports the tracer.
#[derive(Clone, Copy, Debug)]
pub struct SpoolObservation<'a> {
    pub stage: SpoolStage,
    pub flow_id: &'a str,
    pub direction: i32,
    pub ordinal: u64,
    pub generation: u64,
    pub revision: u64,
    /// Assigned/durable sequence; 0 for attempt/admission observations.
    pub sequence: u64,
    pub state: i32,
}

/// Optional diagnostic sink, installed only when the probe tracer is enabled.
pub trait SpoolObserver: Send + Sync {
    /// Cheap pre-filter called before any identity is cloned. Returning false
    /// keeps the default-OFF cost at one predicate per event: no `String`, no
    /// observation, no tracer lock. The spool itself stays tracer-free.
    fn wants(&self, flow_id: &str) -> bool;

    fn observe(&self, observation: SpoolObservation<'_>);
}

/// Status snapshot for Task 13.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpoolStatus {
    pub epoch: String,
    /// Highest sequence backed by a valid durable record.
    pub durable_seq: u64,
    /// Highest sequence that was ever durable (records or trusted state). Above
    /// this a sequence was never assigned, so it is `NeverDurable`, not lost.
    pub resolved_through: u64,
    pub acked_floor: u64,
    pub bytes: u64,
    pub degraded: bool,
    /// Admission is currently stopped after a persistent write failure.
    pub halted: bool,
    /// Admissions refused because the spool was halted (lifetime).
    pub halt_rejections: u64,
    /// Times admission re-opened after a halt (lifetime).
    pub resumes: u64,
    /// Healthy -> degraded transitions (lifetime).
    pub degraded_events: u64,
    /// Total time spent halted, in milliseconds (current episode included).
    pub halted_ms: u64,
    /// Segment unlink/truncate failures during ACK/trim (lifetime). Non-zero with
    /// `bytes` still high means acked data is still occupying disk.
    pub unlink_failures: u64,
    /// Recovery probe attempts / successes (lifetime).
    pub probe_attempts: u64,
    pub probe_successes: u64,
    /// Isolated corrupt records (one lost sequence each).
    pub corrupt_records: u64,
    /// Ranges quarantined because their framing was unusable.
    pub quarantined_ranges: u64,
    /// Admission resumed after a quarantine without a restart.
    pub resumes_after_quarantine: u64,
    /// SHA-256 hex of the canonical spool path (never the path itself).
    pub path_hash: String,
}

/// Producer-side durable capture spool. Cheap to clone via `Arc`; dropping the
/// last handle flushes accepted events and joins the writer thread.
pub struct CaptureSpool {
    epoch: String,
    path_hash: String,
    admit_tx: Option<SyncSender<Admission>>,
    control_tx: Option<tokio_mpsc::Sender<Control>>,
    wake: thread::Thread,
    metrics: Arc<Metrics>,
    account: Arc<Mutex<Account>>,
    loss: Arc<LossLedger>,
    /// Shared with the writer: it quarantines a corrupt record at runtime, and
    /// `range_state`/`lost_range_after` must see that immediately.
    holes: Arc<std::sync::Mutex<Holes>>,
    /// Mirrors `holes.complete == false` for `range_state`; the writer owns the
    /// real value, tests may force it.
    holes_incomplete: std::sync::atomic::AtomicBool,
    notify: Arc<Notify>,
    /// Test-only writer park; `Drop` opens it before joining.
    gate: Option<Arc<Gate>>,
    /// Test-only per-instance writer panic injection.
    #[cfg(any(test, feature = "test-support"))]
    panic_inject: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Optional diagnostic observer. `None` is the default: no allocation, no
    /// call, no tracer dependency on the hot path.
    observer: Option<Arc<dyn SpoolObserver>>,
    worker: Option<JoinHandle<()>>,
}

impl CaptureSpool {
    /// Open (or recover) the spool. Blocking startup-only filesystem access.
    pub fn open(config: &CaptureSpoolConfig) -> anyhow::Result<Arc<Self>> {
        Self::open_inner(config, None, None, admission::QUEUE_COUNT)
    }

    /// Open with an optional diagnostic observer. The application composes this
    /// only when the probe tracer is enabled; the spool stays tracer-free.
    pub fn open_with_observer(
        config: &CaptureSpoolConfig,
        observer: Arc<dyn SpoolObserver>,
    ) -> anyhow::Result<Arc<Self>> {
        Self::open_inner(config, None, Some(observer), admission::QUEUE_COUNT)
    }

    /// Test-only: start with the writer parked on `gate` so admission can be
    /// observed before any record is durable.
    #[cfg(any(test, feature = "test-support"))]
    pub fn open_paused(config: &CaptureSpoolConfig, gate: Arc<Gate>) -> anyhow::Result<Arc<Self>> {
        Self::open_inner(config, Some(gate), None, admission::QUEUE_COUNT)
    }

    /// Test-only: a paused writer plus an observer and a deliberately small
    /// channel. The account still admits, so a later `try_send` can fail after
    /// the reservation exactly as it can in production when the queue races
    /// full. Used to prove a refused send never emits `Admitted`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn open_paused_with_observer(
        config: &CaptureSpoolConfig,
        gate: Arc<Gate>,
        observer: Arc<dyn SpoolObserver>,
        channel_capacity: usize,
    ) -> anyhow::Result<Arc<Self>> {
        Self::open_inner(config, Some(gate), Some(observer), channel_capacity.max(1))
    }

    fn open_inner(
        config: &CaptureSpoolConfig,
        gate: Option<Arc<Gate>>,
        observer: Option<Arc<dyn SpoolObserver>>,
        channel_capacity: usize,
    ) -> anyhow::Result<Arc<Self>> {
        if config.path.as_os_str().is_empty() {
            bail!("capture spool path is required");
        }
        if !(MIN_QUOTA..=MAX_QUOTA).contains(&config.quota_bytes) {
            bail!("capture spool quota must be {MIN_QUOTA}..{MAX_QUOTA} bytes");
        }
        let loss = Arc::new(LossLedger::new());
        let recovered = recovery::recover(&config.path, &loss).context("capture spool recovery")?;
        let dir = config
            .path
            .canonicalize()
            .context("capture spool canonical path")?;
        let path_hash = path_hash(&dir);
        let mut account = Account::new(config.quota_bytes);
        account.seed(&recovered.per_service);
        let metrics = Arc::new(Metrics::default());
        metrics
            .durable_seq
            .store(recovered.durable_seq, Ordering::Release);
        metrics
            .acked_floor
            .store(recovered.acked_floor, Ordering::Release);
        metrics
            .resolved
            .store(recovered.resolved_through, Ordering::Release);
        metrics
            .bytes
            .store(account.durable_bytes(), Ordering::Release);
        let earliest = recovered
            .refs
            .first()
            .map_or(recovered.durable_seq.saturating_add(1), |record| record.seq);
        metrics.earliest.store(earliest, Ordering::Release);
        if recovered.degraded {
            // A recovery that lost data must be *visible*: route it through the
            // composite so `degraded` is true and one episode is counted. Without
            // this the status field would report healthy after data loss.
            metrics.note_recovered_degraded();
        }
        if recovered.poisoned {
            metrics.poisoned.store(true, Ordering::Release);
        }
        // Recovery-level corruption is visible from the first status read, and
        // the loss ledger carries it too (never a silent skip).
        for _ in 0..recovered.corrupt_records {
            metrics.record_corrupt_record();
            loss.record(loss::LossReason::SpoolTailTruncated, 1);
        }
        for _ in 0..recovered.quarantined_ranges {
            metrics.record_quarantine();
        }
        let holes = Arc::new(std::sync::Mutex::new(recovered.holes.clone()));
        let holes_complete = recovered.holes.complete;
        // Test-only per-instance writer panic injection: a global flag would leak
        // across concurrently running spool tests, so each spool owns its flag.
        #[cfg(any(test, feature = "test-support"))]
        let panic_inject_flag = Some(Arc::new(std::sync::atomic::AtomicBool::new(false)));
        #[cfg(not(any(test, feature = "test-support")))]
        let panic_inject_flag = None;
        let disk = Disk::from_recovered(dir, recovered, holes.clone(), panic_inject_flag.clone())
            .context("capture spool writer")?;
        let epoch = disk.epoch.clone();

        let (admit_tx, admit_rx) = mpsc::sync_channel(channel_capacity);
        let (control_tx, control_rx) = tokio_mpsc::channel(CONTROL_QUEUE);
        let account = Arc::new(Mutex::new(account));
        let notify = Arc::new(Notify::new());
        let writer_account = account.clone();
        let writer_metrics = metrics.clone();
        let writer_loss = loss.clone();
        let writer_notify = notify.clone();
        let worker_gate = gate.clone();
        let writer_observer = observer.clone();
        let worker = thread::Builder::new()
            .name("capture-spool".into())
            .spawn(move || {
                writer::run(
                    disk,
                    admit_rx,
                    control_rx,
                    writer_account,
                    writer_metrics,
                    writer_loss,
                    writer_notify,
                    worker_gate,
                    writer_observer,
                );
            })
            .context("capture spool writer thread")?;
        let wake = worker.thread().clone();

        Ok(Arc::new(Self {
            epoch,
            path_hash,
            admit_tx: Some(admit_tx),
            control_tx: Some(control_tx),
            wake,
            metrics,
            account,
            loss,
            holes_incomplete: std::sync::atomic::AtomicBool::new(!holes_complete),
            holes,
            notify,
            gate,
            observer,
            #[cfg(any(test, feature = "test-support"))]
            panic_inject: panic_inject_flag,
            worker: Some(worker),
        }))
    }

    /// Emit one diagnostic observation, if an observer is installed.
    fn observe(&self, stage: SpoolStage, identity: &SpoolTraceIdentity, sequence: u64) {
        let Some(observer) = &self.observer else {
            return;
        };
        observer.observe(SpoolObservation {
            stage,
            flow_id: &identity.flow_id,
            direction: identity.direction,
            ordinal: identity.ordinal,
            generation: identity.generation,
            revision: identity.revision,
            sequence,
            state: identity.state,
        });
    }

    /// Extract the message identity used by the tracer. `None` for a non-capture
    /// payload; the spool only ever carries capture events on this path.
    fn trace_identity(event: &v1::Event) -> Option<SpoolTraceIdentity> {
        let v1::event::Payload::Capture(message) = event.payload.as_ref()? else {
            return None;
        };
        Some(SpoolTraceIdentity {
            flow_id: event.flow_id.clone(),
            direction: message.direction,
            ordinal: message.ordinal,
            generation: message.generation,
            revision: message.revision,
            state: message.state,
        })
    }

    /// Enqueue one capture event. Never performs I/O, never assigns a sequence and
    /// never waits on the writer. A successful call means "accepted into memory",
    /// not "durable".
    ///
    /// The shared byte account is taken with a bounded `try_lock`: if the writer
    /// happens to hold it for a batch commit, the event is rejected as
    /// `QueueFull` and counted instead of blocking the relay task. The writer
    /// never holds that lock across disk I/O, so contention is a few microseconds
    /// of map updates.
    pub fn try_admit(&self, mut event: v1::Event) -> AdmissionOutcome {
        // The record header is the durable source of the sequence and the epoch
        // is a directory property; never duplicate them inside every event.
        event.capture_sequence = 0;
        event.spool_epoch_id.clear();
        // Extracted once, only when an observer is installed **and** wants this
        // flow. `wants` is the cheap pre-filter, so an unrelated flow costs one
        // predicate and never clones its id or locks the tracer.
        let trace = self.observer.as_ref().and_then(|observer| {
            observer
                .wants(&event.flow_id)
                .then(|| Self::trace_identity(&event))
                .flatten()
        });
        // Attempt is the pre-check bracket: it is recorded before the encoded
        // size, poison/halt, quota and channel checks. `Admitted` is recorded
        // only after `try_send` returns `Ok`, so a refused attempt can never
        // look like a success to a generic observer.
        if let Some(identity) = &trace {
            self.observe(SpoolStage::AdmitAttempt, identity, 0);
        }
        let encoded = event.encoded_len();
        if encoded > EVENT_ENCODED_MAX {
            if let Some(identity) = &trace {
                self.observe(SpoolStage::Dropped, identity, 0);
            }
            self.loss.record(LossReason::AdmissionOversize, 1);
            return AdmissionOutcome::Oversize;
        }
        if self.metrics.poisoned.load(Ordering::Acquire) {
            if let Some(identity) = &trace {
                self.observe(SpoolStage::Dropped, identity, 0);
            }
            self.loss.record(LossReason::SpoolWriteError, 1);
            return AdmissionOutcome::Poisoned;
        }
        // A persistent append/fsync/quota failure stopped admission (design
        // §9.11). Two things re-open it, both evidence-based and bounded:
        //
        // 1. ACK/trim on the writer thread (the normal path) — `Disk::note_progress`.
        // 2. A bounded probe admission on this thread. A failed probe **cannot**
        //    lose pre-existing durable records: `fail_batch` releases only its own
        //    reservation, `rollback` restores `durable_seq`/`next_seq`, and only
        //    `commit` publishes `durable_seq`. So the probe does not need "nothing
        //    is at risk" (which was false in the exact gate state `acked = durable
        //    - 1`, leaving admission halted forever). It is constrained instead by
        //    the trickle: one probe in flight per writer cycle, plus a bounded
        //    backoff after repeated failures.
        //
        // The claim is an RAII guard, so it is released on every early return and
        // on panic; leaking it was itself a permanent halt.
        let mut probe: Option<state::ProbeClaim> = None;
        if self.metrics.halted() {
            match self.metrics.try_claim_probe() {
                Some(claim) => probe = Some(claim),
                None => {
                    if let Some(identity) = &trace {
                        self.observe(SpoolStage::Dropped, identity, 0);
                    }
                    self.metrics.reject_halted();
                    self.loss.record(LossReason::AdmissionHalted, 1);
                    return AdmissionOutcome::QuotaFull;
                }
            }
        }
        let size = (format::RECORD_OVERHEAD + encoded) as u64;
        let service = event.service_id.clone();
        let priority = Priority::of(&event);
        let verdict = {
            // `probe` is still held here, so this early return releases the claim
            // through the guard's `Drop` — no leak, no permanent halt.
            let Ok(mut account) = self.account.try_lock() else {
                if let Some(identity) = &trace {
                    self.observe(SpoolStage::Dropped, identity, 0);
                }
                self.loss.record(LossReason::AdmissionBusy, 1);
                return AdmissionOutcome::Busy;
            };
            account.admit(&service, size, priority)
        };
        match verdict {
            admission::Verdict::Admitted => {
                let admission = Admission {
                    event,
                    service: service.clone(),
                    size,
                    probe: probe.is_some(),
                    trace,
                };
                // Keep the identity for the post-send success callback. The
                // writer may assign a sequence as soon as `try_send` succeeds,
                // so `Assigned` can be observed before this `Admitted` callback.
                // That race is expected; the queue wait is bracketed by
                // `AdmitAttempt` (before the send) and `Admitted` (after it),
                // never by `Assigned - Admitted`.
                let admitted = admission.trace.clone();
                let refused = match self.admit_tx.as_ref() {
                    Some(sender) => match sender.try_send(admission) {
                        Ok(()) => None,
                        Err(mpsc::TrySendError::Full(admission))
                        | Err(mpsc::TrySendError::Disconnected(admission)) => Some(admission),
                    },
                    None => Some(admission),
                };
                match refused {
                    None => {
                        // Success is recorded only after the channel accepted
                        // the event. A generic observer therefore never sees
                        // `Admitted` for a refused send.
                        if let Some(identity) = &admitted {
                            self.observe(SpoolStage::Admitted, identity, 0);
                        }
                        // The writer now owns the slot: it clears it on success
                        // (`note_progress`) or on failure (`record_probe_failure`).
                        if let Some(claim) = probe.take() {
                            claim.disarm();
                        }
                        self.wake.unpark();
                        AdmissionOutcome::Admitted
                    }
                    Some(admission) => {
                        // The channel raced full after the reservation. Undo it
                        // with a bounded spin, never a blocking lock on the relay
                        // thread. The attempt already has its `AdmitAttempt`
                        // observation; only `Dropped` is added here.
                        if let Some(identity) = &admission.trace {
                            self.observe(SpoolStage::Dropped, identity, 0);
                        }
                        if self.release_reservation(&service, size) {
                            self.loss.record(LossReason::AdmissionQueueFull, 1);
                        } else {
                            // The queue was full (that is why the send failed),
                            // so the outcome stays `QueueFull`. The rollback
                            // itself lost the bounded spin, so the account stays
                            // conservative (over-counted) and that separate
                            // accounting failure is visible as `admission_busy`.
                            self.loss.record(LossReason::AdmissionBusy, 1);
                        }
                        AdmissionOutcome::QueueFull
                    }
                }
            }
            admission::Verdict::QueueFull => {
                if let Some(identity) = &trace {
                    self.observe(SpoolStage::Dropped, identity, 0);
                }
                self.loss.record(LossReason::AdmissionQueueFull, 1);
                AdmissionOutcome::QueueFull
            }
            admission::Verdict::Budget => {
                // Ordinary per-service fairness pressure. This is not a spool
                // health problem, so it must not mark the spool degraded.
                if let Some(identity) = &trace {
                    self.observe(SpoolStage::Dropped, identity, 0);
                }
                self.loss.record(LossReason::AdmissionBudget, 1);
                AdmissionOutcome::QuotaFull
            }
            admission::Verdict::Full => {
                if let Some(identity) = &trace {
                    self.observe(SpoolStage::Dropped, identity, 0);
                }
                self.loss.record(LossReason::SpoolFull, 1);
                self.metrics.note_capacity_pressure();
                AdmissionOutcome::QuotaFull
            }
        }
    }

    /// Undo a reservation whose `try_send` failed. Bounded: the writer's critical
    /// section is a few map updates, so this succeeds almost immediately.
    fn release_reservation(&self, service: &str, size: u64) -> bool {
        for attempt in 0..ROLLBACK_SPINS {
            if let Ok(mut account) = self.account.try_lock() {
                account.release(service, size);
                return true;
            }
            if attempt % 8 == 0 {
                std::thread::yield_now();
            }
        }
        false
    }

    /// Replay durable records after `after`. A wrong epoch starts at the earliest
    /// retained record; an `after` below the acked floor is counted as
    /// `late_after_floor`. Bounded to 256 events per call.
    pub async fn replay(
        &self,
        epoch: &str,
        after: u64,
        max: usize,
    ) -> io::Result<Vec<v1::EventBatch>> {
        let (reply, receiver) = oneshot::channel();
        self.send(Control::Replay {
            epoch: epoch.to_owned(),
            after,
            max,
            late: true,
            reply,
        })
        .await?;
        receiver
            .await
            .map_err(|_| io::Error::other("capture spool stopped"))?
    }

    /// Continuous tail: wait (bounded) for a durable append after `after`, then
    /// replay. Replay and tail are the same ordered stream, so there is no
    /// handoff gap and no "live after replay" mode.
    pub async fn tail(
        &self,
        epoch: &str,
        after: u64,
        max: usize,
    ) -> io::Result<Vec<v1::EventBatch>> {
        // Clamp once, before any wait. The effective cursor can never be below the
        // acked floor, so comparing against the raw parameter would spin for the
        // whole bounded wait (and re-count `late_after_floor` per iteration) when a
        // consumer resumes at 0 on a spool whose prefix was already trimmed.
        let acked = self.metrics.acked_floor.load(Ordering::Acquire);
        let mut cursor = after;
        if cursor < acked {
            if epoch == self.epoch {
                // Exactly one accounting record per call, not per wait iteration.
                self.loss.record(LossReason::LateAfterFloor, 1);
            }
            cursor = acked;
        }
        let deadline = Instant::now() + TAIL_WAIT;
        // Bounded re-checks after a lost wakeup; never an unbounded spin.
        let mut rechecks = 0u8;
        loop {
            let (reply, receiver) = oneshot::channel();
            self.send(Control::Replay {
                epoch: epoch.to_owned(),
                after: cursor,
                max,
                late: false,
                reply,
            })
            .await?;
            let batches = receiver
                .await
                .map_err(|_| io::Error::other("capture spool stopped"))??;
            if !batches.is_empty() {
                return Ok(batches);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(Vec::new());
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // A durable record at or above `cursor` exists only if something is
            // retained; otherwise the writer must append before there is anything
            // to deliver, so waiting is the correct action.
            let durable = self.metrics.durable_seq.load(Ordering::Acquire);
            if rechecks < 2 && durable > cursor && self.earliest_seq() <= durable {
                rechecks += 1;
                continue;
            }
            let _ = tokio::time::timeout(deadline - now, notified).await;
        }
    }

    /// Advance the ACK watermark. Core calls this only after its SQLite commit
    /// returns; the spool persists the new floor before unlinking segments.
    pub async fn ack(&self, epoch: &str, through: u64) -> io::Result<u64> {
        let (reply, receiver) = oneshot::channel();
        self.send(Control::Ack {
            epoch: epoch.to_owned(),
            through,
            reply,
        })
        .await?;
        receiver
            .await
            .map_err(|_| io::Error::other("capture spool stopped"))?
    }

    async fn send(&self, command: Control) -> io::Result<()> {
        self.control_tx
            .as_ref()
            .ok_or_else(|| io::Error::other("capture spool stopped"))?
            .send(command)
            .await
            .map_err(|_| io::Error::other("capture spool stopped"))?;
        self.wake.unpark();
        Ok(())
    }

    pub fn status(&self) -> SpoolStatus {
        SpoolStatus {
            epoch: self.epoch.clone(),
            durable_seq: self.metrics.durable_seq.load(Ordering::Acquire),
            resolved_through: self.resolved_through(),
            acked_floor: self.metrics.acked_floor.load(Ordering::Acquire),
            bytes: self.metrics.bytes.load(Ordering::Acquire),
            degraded: self.metrics.degraded(),
            halted: self.metrics.halted(),
            halt_rejections: self.metrics.halt_rejections(),
            resumes: self.metrics.resumes(),
            degraded_events: self.metrics.degraded_events(),
            halted_ms: self.metrics.halted_ms(),
            unlink_failures: self.metrics.unlink_failures(),
            probe_attempts: self.metrics.probe_attempts(),
            probe_successes: self.metrics.probe_successes(),
            corrupt_records: self.metrics.corrupt_records(),
            quarantined_ranges: self.metrics.quarantined_ranges(),
            resumes_after_quarantine: self.metrics.resumes_after_quarantine(),
            path_hash: self.path_hash.clone(),
        }
    }

    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    /// True while admission is stopped after a persistent write/quota failure
    /// (design §9.11). Cleared only by a subsequent successful commit.
    pub fn halted(&self) -> bool {
        self.metrics.halted()
    }

    /// True when the writer is poisoned (durability uncertain). Admission
    /// reports [`AdmissionOutcome::Poisoned`] while this is set.
    pub fn poisoned(&self) -> bool {
        self.metrics.poisoned.load(Ordering::Acquire)
    }

    pub fn loss(&self) -> LossSnapshot {
        self.loss.snapshot()
    }

    /// Earliest retained durable sequence (`durable_seq + 1` when empty).
    pub fn earliest_seq(&self) -> u64 {
        self.metrics.earliest.load(Ordering::Acquire)
    }

    /// Highest sequence that was ever durable: valid records, or the watermark a
    /// trusted state file proved. Never invented from an unfsynced tail.
    /// The trimmed prefix a fresh consumer must be told about: `[1..=floor]`.
    /// Persisted evidence (`acked_floor` lives in state.json), so the loss
    /// proof survives a restart (audit #60) — the *counter* is process-local
    /// by design, the proof is not.
    pub fn trimmed_prefix(&self, epoch: &str) -> Option<(u64, u64)> {
        self.floor_gap_after(epoch, 0)
    }

    pub fn resolved_through(&self) -> u64 {
        self.metrics
            .resolved
            .load(Ordering::Acquire)
            .max(self.metrics.durable_seq.load(Ordering::Acquire))
    }

    /// The range the caller can never see because the ACK floor is above its
    /// cursor, as `(first, last)` — the trimmed prefix a consumer that lost its
    /// own state (a restored Core database) must be told about explicitly.
    /// `None` when the cursor is at or above the floor or the epoch differs.
    pub fn floor_gap_after(&self, epoch: &str, after: u64) -> Option<(u64, u64)> {
        if epoch != self.epoch {
            return None;
        }
        let acked = self.metrics.acked_floor.load(Ordering::Acquire);
        (after < acked).then_some((after.saturating_add(1), acked))
    }

    /// First authoritative hole that ends after `after`, as `(first, last)`.
    ///
    /// A hole is a sequence that *was* durable and is now provably gone (torn
    /// tail, corrupt record, state ahead of records). It may lie **above**
    /// `durable_seq`, which is why `range_state` alone cannot report it: the
    /// consumer would wait forever for a record that can never arrive. Bounded:
    /// the hole list is capped at [`state::MAX_HOLES`] sorted ranges.
    pub fn lost_range_after(&self, after: u64) -> Option<(u64, u64)> {
        if self.metrics.poisoned.load(Ordering::Acquire) {
            return None;
        }
        let first_after = after.saturating_add(1);
        let holes = self.holes.lock().unwrap_or_else(|error| error.into_inner());
        holes
            .ranges
            .iter()
            .find(|(_, last)| *last >= first_after)
            .map(|(first, last)| ((*first).max(first_after), *last))
    }

    /// Authoritative range answer for Core's gap handling. Never infers a gap
    /// from an out-of-order or delayed event.
    ///
    /// A category is returned only when the **entire** `first..=last` range has
    /// it. A range that straddles two categories (say trimmed below the acked
    /// floor and present above it) answers [`RangeState::Unknown`], and the caller
    /// must split the range rather than treat the answer as loss.
    ///
    /// Precedence for a single sequence: a recovered hole is `Lost` even below
    /// `earliest`, because the sequence was assigned and will never be reused;
    /// then `NeverDurable` above the watermark; then `Trimmed` at or below the
    /// acked floor; then `Present` inside the retained stream.
    pub fn range_state(&self, first: u64, last: u64) -> RangeState {
        if first > last {
            return RangeState::Present;
        }
        if self.metrics.poisoned.load(Ordering::Acquire) {
            return RangeState::Unknown;
        }
        let holes = self.holes.lock().unwrap_or_else(|error| error.into_inner());
        if self.holes_incomplete.load(Ordering::Acquire) || !holes.complete {
            // A genuinely dropped hole could hide inside any range: no proof.
            return RangeState::Unknown;
        }
        let acked = self.metrics.acked_floor.load(Ordering::Acquire);
        let durable = self.metrics.durable_seq.load(Ordering::Acquire);
        let resolved = self.resolved_through();
        let earliest = self.earliest_seq();
        let class = |seq: u64| -> Option<RangeState> {
            // A recovered hole outranks everything: the sequence was assigned and
            // will never be reused, even when it sits below `earliest` or above
            // the valid-record watermark.
            if holes.contains(seq) {
                return Some(RangeState::Lost);
            }
            if seq <= acked {
                return Some(RangeState::Trimmed);
            }
            if seq > resolved {
                return Some(RangeState::NeverDurable);
            }
            if seq >= earliest && seq <= durable {
                return Some(RangeState::Present);
            }
            // Inside the resolved bound, not a recorded hole, but no valid record:
            // the spool cannot explain it, so it proves nothing.
            None
        };

        // The classification is piecewise constant, so evaluating every segment
        // start is enough. The point set is bounded by the hole cap (64 ranges ->
        // 128 edges) plus the four watermark boundaries: O(1) with a fixed cap.
        let mut points: Vec<u64> = Vec::with_capacity(16);
        points.push(first);
        for boundary in [
            acked.saturating_add(1),
            earliest,
            durable.saturating_add(1),
            resolved.saturating_add(1),
        ] {
            if boundary > first && boundary <= last {
                points.push(boundary);
            }
        }
        for (hole_first, hole_last) in &holes.ranges {
            if *hole_first > first && *hole_first <= last {
                points.push(*hole_first);
            }
            let after_hole = hole_last.saturating_add(1);
            if after_hole > first && after_hole <= last {
                points.push(after_hole);
            }
        }
        points.sort_unstable();
        points.dedup();

        let mut answer: Option<RangeState> = None;
        for point in points {
            let Some(current) = class(point) else {
                return RangeState::Unknown;
            };
            match answer {
                None => answer = Some(current),
                Some(previous) if previous != current => return RangeState::Unknown,
                Some(_) => {}
            }
        }
        answer.unwrap_or(RangeState::Present)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn holes_for_test(&self) -> Vec<(u64, u64)> {
        self.holes
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .ranges
            .clone()
    }

    /// Test-only: the poisoned flag, without going through `status()`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn poisoned_for_test(&self) -> bool {
        self.metrics.poisoned.load(Ordering::Acquire)
    }

    /// Test-only: make every ambiguous range answer `Unknown`, as a full hole
    /// index does.
    #[cfg(any(test, feature = "test-support"))]
    pub fn force_holes_incomplete_for_test(&self) {
        self.holes_incomplete.store(true, Ordering::Release);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn probe_state_for_test(&self) -> bool {
        self.metrics.probe_state_for_test()
    }

    /// Test-only: hold the byte account so a probe hits the `try_lock` early
    /// return deterministically.
    #[cfg(any(test, feature = "test-support"))]
    pub fn lock_account_for_test(&self) -> std::sync::MutexGuard<'_, admission::Account> {
        self.account
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// Test-only: queued-but-not-yet-written admissions (count, bytes).
    #[cfg(any(test, feature = "test-support"))]
    pub fn pending_for_test(&self) -> (usize, u64) {
        self.account
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .pending()
    }

    /// Test-only: clear the probe slot so a test can claim it deterministically.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_probe_for_test(&self) {
        self.metrics.reset_probe();
    }

    /// Test-only: claim the probe slot directly, to prove the guard releases it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn claim_probe_for_test(&self) -> state::ProbeClaim {
        self.metrics
            .clone()
            .try_claim_probe()
            .expect("probe slot must be free")
    }

    /// Test-only: mark the spool poisoned so `replay`/`tail` fail.
    #[cfg(any(test, feature = "test-support"))]
    pub fn poison_for_test(&self) {
        self.metrics.poisoned.store(true, Ordering::Release);
    }

    /// Test-only: nudge the writer without waiting for durability.
    #[cfg(any(test, feature = "test-support"))]
    pub fn wake_for_test(&self) {
        self.wake.unpark();
    }

    /// Test-only: arm one writer-loop panic for *this* spool, so the
    /// poisoned-writer path is observable deterministically without leaking
    /// into other spools.
    #[cfg(any(test, feature = "test-support"))]
    pub fn arm_writer_panic_for_test(&self) {
        if let Some(flag) = &self.panic_inject {
            flag.store(true, Ordering::Release);
        }
    }

    /// Test-only deterministic flush: wait until every currently admitted event
    /// is durable. The writer must not be paused.
    #[cfg(any(test, feature = "test-support"))]
    pub fn flush_for_test(&self) {
        let pending = {
            let account = self
                .account
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            account.pending().0 as u64
        };
        let target = self
            .metrics
            .durable_seq
            .load(Ordering::Acquire)
            .saturating_add(pending);
        self.wake.unpark();
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.metrics.durable_seq.load(Ordering::Acquire) < target {
            // A halted spool cannot commit, so the remaining accepted events are
            // deliberately not durable. That is the behaviour under test, not a
            // flush failure: return once the writer has published its halt.
            if self.metrics.halted() || self.metrics.poisoned.load(Ordering::Acquire) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "capture spool flush timed out at {} of {}",
                self.metrics.durable_seq.load(Ordering::Acquire),
                target
            );
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for CaptureSpool {
    fn drop(&mut self) {
        // Never leave a parked writer behind: open the test gate first, then
        // close the lanes so the writer drains and exits.
        if let Some(gate) = self.gate.take() {
            gate.open();
        }
        self.admit_tx.take();
        self.control_tx.take();
        self.wake.unpark();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn path_hash(path: &std::path::Path) -> String {
    let digest = Sha256::digest(path.as_os_str().as_encoded_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
