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
pub mod recovery;
pub mod segments;
pub mod state;
pub mod writer;

#[cfg(test)]
mod tests;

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
#[cfg(not(test))]
const MIN_QUOTA: u64 = 8 * 1024 * 1024;
#[cfg(test)]
const MIN_QUOTA: u64 = 8 * 1024;
const MAX_QUOTA: u64 = 512 * 1024 * 1024;

/// Configuration owned by the Proxy (Core never configures this path).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureSpoolConfig {
    pub path: PathBuf,
    pub quota_bytes: u64,
}

impl Default for CaptureSpoolConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("/var/lib/hydra-proxy/capture-spool"),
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
    /// Admission queue (count/bytes/reserve) was full; no sequence consumed.
    QueueFull,
    /// Durable quota (global or per-service reserve) exhausted; no sequence
    /// consumed. A poisoned spool also reports this: it has no capacity and
    /// `status().degraded` is true.
    QuotaFull,
}

/// Status snapshot for Task 13.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpoolStatus {
    pub epoch: String,
    pub durable_seq: u64,
    pub acked_floor: u64,
    pub bytes: u64,
    pub degraded: bool,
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
    holes: Holes,
    notify: Arc<Notify>,
    /// Test-only writer park; `Drop` opens it before joining.
    gate: Option<Arc<Gate>>,
    worker: Option<JoinHandle<()>>,
}

impl CaptureSpool {
    /// Open (or recover) the spool. Blocking startup-only filesystem access.
    pub fn open(config: &CaptureSpoolConfig) -> anyhow::Result<Arc<Self>> {
        Self::open_inner(config, None)
    }

    /// Test-only: start with the writer parked on `gate` so admission can be
    /// observed before any record is durable.
    #[cfg(test)]
    pub fn open_paused(config: &CaptureSpoolConfig, gate: Arc<Gate>) -> anyhow::Result<Arc<Self>> {
        Self::open_inner(config, Some(gate))
    }

    fn open_inner(
        config: &CaptureSpoolConfig,
        gate: Option<Arc<Gate>>,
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
            .bytes
            .store(account.durable_bytes(), Ordering::Release);
        let earliest = recovered
            .refs
            .first()
            .map_or(recovered.durable_seq.saturating_add(1), |record| record.seq);
        metrics.earliest.store(earliest, Ordering::Release);
        if recovered.degraded {
            metrics.mark_degraded();
        }
        if recovered.poisoned {
            metrics.poisoned.store(true, Ordering::Release);
        }
        let holes = recovered.holes.clone();
        let disk = Disk::from_recovered(dir, recovered).context("capture spool writer")?;
        let epoch = disk.epoch.clone();

        let (admit_tx, admit_rx) = mpsc::sync_channel(admission::QUEUE_COUNT);
        let (control_tx, control_rx) = tokio_mpsc::channel(CONTROL_QUEUE);
        let account = Arc::new(Mutex::new(account));
        let notify = Arc::new(Notify::new());
        let writer_account = account.clone();
        let writer_metrics = metrics.clone();
        let writer_loss = loss.clone();
        let writer_notify = notify.clone();
        let worker_gate = gate.clone();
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
            holes,
            notify,
            gate,
            worker: Some(worker),
        }))
    }

    /// Enqueue one capture event. Never blocks, never performs I/O, never assigns
    /// a sequence. A successful call means "accepted into memory", not "durable".
    pub fn try_admit(&self, mut event: v1::Event) -> AdmissionOutcome {
        // The record header is the durable source of the sequence and the epoch
        // is a directory property; never duplicate them inside every event.
        event.capture_sequence = 0;
        event.spool_epoch_id.clear();
        let encoded = event.encoded_len();
        if encoded > EVENT_ENCODED_MAX {
            self.loss.record(LossReason::AdmissionOversize, 1);
            return AdmissionOutcome::Oversize;
        }
        if self.metrics.poisoned.load(Ordering::Acquire) {
            self.loss.record(LossReason::SpoolWriteError, 1);
            return AdmissionOutcome::QuotaFull;
        }
        let size = (format::RECORD_OVERHEAD + encoded) as u64;
        let service = event.service_id.clone();
        let priority = Priority::of(&event);
        let verdict = {
            let mut account = self
                .account
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            account.admit(&service, size, priority)
        };
        match verdict {
            admission::Verdict::Admitted => {
                let admission = Admission {
                    event,
                    service: service.clone(),
                    size,
                };
                let sent = self
                    .admit_tx
                    .as_ref()
                    .is_some_and(|sender| sender.try_send(admission).is_ok());
                if sent {
                    self.wake.unpark();
                    AdmissionOutcome::Admitted
                } else {
                    let mut account = self
                        .account
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    account.release(&service, size);
                    self.loss.record(LossReason::AdmissionQueueFull, 1);
                    AdmissionOutcome::QueueFull
                }
            }
            admission::Verdict::QueueFull => {
                self.loss.record(LossReason::AdmissionQueueFull, 1);
                AdmissionOutcome::QueueFull
            }
            admission::Verdict::Budget => {
                self.loss.record(LossReason::AdmissionBudget, 1);
                self.metrics.mark_degraded();
                AdmissionOutcome::QuotaFull
            }
            admission::Verdict::Full => {
                self.loss.record(LossReason::SpoolFull, 1);
                self.metrics.mark_degraded();
                AdmissionOutcome::QuotaFull
            }
        }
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
        let deadline = Instant::now() + TAIL_WAIT;
        loop {
            let batches = self.replay(epoch, after, max).await?;
            if !batches.is_empty() {
                return Ok(batches);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(Vec::new());
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            if self.metrics.durable_seq.load(Ordering::Acquire) > after {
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
            acked_floor: self.metrics.acked_floor.load(Ordering::Acquire),
            bytes: self.metrics.bytes.load(Ordering::Acquire),
            degraded: self.metrics.degraded(),
            path_hash: self.path_hash.clone(),
        }
    }

    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    pub fn loss(&self) -> LossSnapshot {
        self.loss.snapshot()
    }

    /// Earliest retained durable sequence (`durable_seq + 1` when empty).
    pub fn earliest_seq(&self) -> u64 {
        self.metrics.earliest.load(Ordering::Acquire)
    }

    /// Authoritative range answer for Core's gap handling. Never infers a gap
    /// from an out-of-order or delayed event.
    pub fn range_state(&self, first: u64, last: u64) -> RangeState {
        if self.metrics.poisoned.load(Ordering::Acquire) {
            return RangeState::Unknown;
        }
        if first > last {
            return RangeState::Present;
        }
        let earliest = self.earliest_seq();
        let durable = self.metrics.durable_seq.load(Ordering::Acquire);
        if last < earliest {
            return RangeState::Trimmed;
        }
        // A recovered hole is permanent (the sequence was assigned and will never
        // be reused), so it outranks "above the watermark", which is transient.
        if self.holes.intersects(first, last) {
            return RangeState::Lost;
        }
        if first > durable {
            return RangeState::NeverDurable;
        }
        if !self.holes.complete {
            return RangeState::Unknown;
        }
        RangeState::Present
    }

    /// Test-only: nudge the writer without waiting for durability.
    #[cfg(test)]
    pub fn wake_for_test(&self) {
        self.wake.unpark();
    }

    /// Test-only deterministic flush: wait until every currently admitted event
    /// is durable. The writer must not be paused.
    #[cfg(test)]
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
