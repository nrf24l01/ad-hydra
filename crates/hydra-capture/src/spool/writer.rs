//! The single disk writer: append batches, fsync, commit the watermark, replay,
//! ACK and trim.
//!
//! Exactly one thread owns the directory. The relay only calls `try_admit`
//! (bounded `try_send`); it never awaits this thread, a socket, fsync or storage.
//! `durable_seq` advances only after the segment bytes and `state.json` are
//! fsynced (design §9.5/§9.6).
//!
//! Batches are capped at 256 KiB / 1024 records, so the in-memory batch is a
//! bounded reservation and the active segment can never grow without bound. A
//! batch is written into one segment: rotation happens *before* the batch when
//! it would not fit, so a failure truncates a single file and restores
//! `next_seq`; a sequence is never assigned to a record that did not become
//! durable.

use super::{
    admission::{Account, BATCH_BYTES, BATCH_RECORDS},
    format::{self, SEGMENT_MAX, State},
    loss::{LossLedger, LossReason},
    segments,
    state::{Gate, Holes, Metrics, RecordRef, SegmentMeta, ServiceTable},
};
use hydra_wire::v1;
use prost::Message;
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, Seek, SeekFrom, Write},
    os::unix::fs::FileExt,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::Ordering,
        mpsc::{Receiver, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::{Notify, mpsc, oneshot};

const BATCH_WINDOW: Duration = Duration::from_millis(100);
const IDLE_PARK: Duration = Duration::from_millis(20);
const BATCH_PARK: Duration = Duration::from_millis(5);
const MAX_REPLAY_EVENTS: usize = 256;
/// Consecutive failed batches before admission is halted (design §9.11).
const HALT_AFTER_FAILURES: u32 = 3;
const MAX_BATCH_EVENTS: usize = 128;
const MAX_BATCH_REPLAY_BYTES: usize = 256 * 1024;

/// One admitted event waiting for the writer. `size` is the exact encoded
/// record length, reserved against the quota at admission.
#[derive(Debug)]
pub struct Admission {
    pub event: v1::Event,
    pub service: String,
    pub size: u64,
    /// This record was admitted as the single halted-recovery probe, so a
    /// successful commit of its batch is the probe that restored service.
    pub probe: bool,
    /// Diagnostic identity, present only when a spool observer is installed.
    /// It lets the writer label the assigned/durable stages without re-parsing
    /// the event or depending on the tracer.
    pub trace: Option<super::SpoolTraceIdentity>,
}

/// Management commands. They share one bounded lane and never bypass the writer.
pub enum Control {
    Replay {
        epoch: String,
        after: u64,
        max: usize,
        /// Record `late_after_floor` for this call. `tail` accounts it once for
        /// the whole call and disables it for its internal replays, so a bounded
        /// wait can never inflate the counter.
        late: bool,
        reply: oneshot::Sender<io::Result<Vec<v1::EventBatch>>>,
    },
    Ack {
        epoch: String,
        through: u64,
        reply: oneshot::Sender<io::Result<u64>>,
    },
}

/// The writer-owned directory state.
pub struct Disk {
    pub dir: PathBuf,
    pub epoch: String,
    pub spool_path: String,
    pub current_index: u64,
    current: File,
    pub current_len: u64,
    pub next_seq: u64,
    pub durable_seq: u64,
    /// Highest sequence that was ever durable (records or trusted state).
    pub resolved_through: u64,
    pub acked_floor: u64,
    refs: Vec<RecordRef>,
    head: usize,
    segments: Vec<SegmentMeta>,
    services: ServiceTable,
    /// Shared with `CaptureSpool`: runtime quarantine must be visible to
    /// `range_state`/`lost_range_after` immediately.
    holes: Arc<std::sync::Mutex<Holes>>,
    pub poisoned: bool,
    pub degraded: bool,
    /// Consecutive failed batches; drives the §9.11 admission halt.
    failures: u32,
}

impl Disk {
    pub fn from_recovered(
        dir: PathBuf,
        recovered: super::recovery::Recovered,
        holes: Arc<std::sync::Mutex<Holes>>,
    ) -> io::Result<Self> {
        let current = segments::open_segment_append(&dir, recovered.segment_index)?;
        let metadata_len = current.metadata()?.len();
        let mut current_len = recovered.current_len;
        if metadata_len > current_len {
            // Recovery may have truncated an invalid tail; never append after it.
            current.set_len(current_len)?;
            current.sync_all()?;
        } else if metadata_len < current_len {
            current_len = metadata_len;
        }
        Ok(Self {
            dir,
            epoch: recovered.epoch,
            spool_path: recovered.spool_path,
            current_index: recovered.segment_index,
            current,
            current_len,
            next_seq: recovered.next_seq,
            durable_seq: recovered.durable_seq,
            resolved_through: recovered.resolved_through,
            acked_floor: recovered.acked_floor,
            refs: recovered.refs,
            head: 0,
            segments: recovered.segments,
            services: recovered.services,
            holes,
            poisoned: recovered.poisoned,
            degraded: recovered.degraded,
            failures: 0,
        })
    }

    pub fn earliest(&self) -> u64 {
        self.refs
            .get(self.head)
            .map_or(self.durable_seq.saturating_add(1), |record| record.seq)
    }

    fn save_state(&self) -> io::Result<()> {
        format::save_state(
            &self.dir,
            &State {
                version: format::STATE_VERSION,
                epoch: self.epoch.clone(),
                spool_path: self.spool_path.clone(),
                durable_seq: self.durable_seq,
                resolved_through: self.resolved_through,
                next_seq: self.next_seq,
                acked_floor: self.acked_floor,
                segment_index: self.current_index,
                holes: {
                    let holes = self.holes.lock().unwrap_or_else(|error| error.into_inner());
                    holes.ranges.clone()
                },
                holes_complete: self
                    .holes
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .complete,
                updated_ms: format::now_ms(),
            },
        )
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.current.sync_all()?;
        let next = self.current_index.saturating_add(1);
        if next > u32::MAX as u64 {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "capture spool segment index exhausted",
            ));
        }
        let file = segments::create_segment(&self.dir, next)?;
        // The new directory entry must be durable before any record is exposed.
        // If that fsync fails the empty file must not survive: it would make
        // every later rotation fail with `AlreadyExists` until a restart.
        if let Err(error) = format::sync_dir(&self.dir.join("segments")) {
            drop(file);
            let _ = fs::remove_file(format::segment_path(&self.dir, next));
            return Err(error);
        }
        self.current = file;
        self.current_index = next;
        self.current_len = 0;
        self.segments.push(SegmentMeta {
            index: next,
            first_seq: 0,
            last_seq: 0,
            bytes: 0,
            per_service: Vec::new(),
            unlink_failed: false,
        });
        Ok(())
    }

    /// Append and fsync one batch, then commit the watermark.
    ///
    /// On failure the batch is rolled back to the pre-batch segment offset and
    /// `next_seq`; the accepted events are lost and counted by phase. A failure
    /// to truncate/fsync the rollback poisons the spool (durability uncertain).
    pub fn commit(
        &mut self,
        batch: &[Admission],
        account: &Arc<Mutex<Account>>,
        metrics: &Metrics,
        loss: &LossLedger,
        observer: Option<&dyn super::SpoolObserver>,
    ) {
        if batch.is_empty() {
            return;
        }
        if self.poisoned {
            self.fail_batch(batch, account, metrics, loss, LossReason::SpoolWriteError);
            return;
        }
        if batch.len() as u64 > u64::MAX - self.next_seq {
            self.fail_batch(batch, account, metrics, loss, LossReason::SpoolFull);
            return;
        }
        let pre = (
            self.current_index,
            self.current_len,
            self.next_seq,
            self.durable_seq,
        );
        let mut created: Vec<u64> = Vec::new();

        let mut buf = Vec::with_capacity(64 * 1024);
        let mut new_refs = Vec::with_capacity(batch.len());
        let mut new_records = Vec::with_capacity(batch.len());
        // Per-segment first/last sequence, byte totals and per-service bytes for
        // this batch, so a later unlink can release exactly what it freed.
        let mut segments_touched: HashMap<u32, Touched> = HashMap::new();
        let mut last_seq = 0u64;
        let mut failure: Option<io::Error> = None;
        for admission in batch {
            let seq = self.next_seq;
            if seq == 0 {
                failure = Some(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "capture spool sequence exhausted",
                ));
                break;
            }
            // Sequence assigned, before any bytes are written or fsynced. This
            // separates queue wait from the durable append.
            if let (Some(observer), Some(identity)) = (observer, &admission.trace) {
                observer.observe(super::SpoolObservation {
                    stage: super::SpoolStage::Assigned,
                    flow_id: &identity.flow_id,
                    direction: identity.direction,
                    ordinal: identity.ordinal,
                    generation: identity.generation,
                    revision: identity.revision,
                    sequence: seq,
                    state: identity.state,
                });
            }
            let encoded = match format::encode_record(seq, &admission.event, &mut buf) {
                Ok(encoded) => encoded,
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            };
            // Rotate before the record when it would not fit. A single record
            // larger than a segment still gets its own segment, so the physical
            // bound is "one segment plus one record", never a growing file.
            if self.current_len > 0 && self.current_len.saturating_add(encoded as u64) > SEGMENT_MAX
            {
                match self.rotate() {
                    Ok(()) => created.push(self.current_index),
                    Err(error) => {
                        failure = Some(error);
                        break;
                    }
                }
            }
            if let Err(error) = self.current.write_all(&buf) {
                failure = Some(error);
                break;
            }
            let service = self.services.id(&admission.service);
            new_refs.push(RecordRef {
                seq,
                segment: self.current_index as u32,
                offset: self.current_len as u32,
                len: encoded as u32,
                service,
            });
            new_records.push((admission.service.clone(), admission.size));
            let segment = segments_touched
                .entry(self.current_index as u32)
                .or_insert_with(|| Touched {
                    first: seq,
                    last: seq,
                    bytes: 0,
                    services: HashMap::new(),
                });
            segment.last = seq;
            segment.bytes = segment.bytes.saturating_add(encoded as u64);
            *segment.services.entry(service).or_default() += encoded as u64;
            last_seq = seq;
            self.current_len = self.current_len.saturating_add(encoded as u64);
            self.next_seq = self.next_seq.saturating_add(1);
        }

        if failure.is_none()
            && let Err(error) = self.current.sync_data()
        {
            failure = Some(error);
        }
        if failure.is_none() {
            self.durable_seq = last_seq;
            // The persisted state must already carry the high bound: a state file
            // whose `resolved_through` lags `durable_seq` fails validation and
            // would be discarded as untrusted on the next start.
            self.resolved_through = self.resolved_through.max(last_seq);
            if let Err(error) = self.save_state() {
                failure = Some(error);
            }
        }
        if let Some(error) = failure {
            tracing::warn!(
                kind = ?error.kind(),
                seq = self.next_seq,
                batch = batch.len(),
                "capture spool commit failed"
            );
            if !self.rollback(pre, &created) {
                self.mark_poisoned(metrics, loss);
            }
            let reason = if error.kind() == io::ErrorKind::StorageFull {
                LossReason::SpoolFull
            } else {
                LossReason::SpoolWriteError
            };
            self.fail_batch(batch, account, metrics, loss, reason);
            return;
        }

        // Durable: the segment bytes and `state.json` are fsynced and the
        // watermark has advanced. Only now may a record be labelled durable.
        if let Some(observer) = observer {
            for (admission, record) in batch.iter().zip(new_refs.iter()) {
                if let Some(identity) = &admission.trace {
                    observer.observe(super::SpoolObservation {
                        stage: super::SpoolStage::Durable,
                        flow_id: &identity.flow_id,
                        direction: identity.direction,
                        ordinal: identity.ordinal,
                        generation: identity.generation,
                        revision: identity.revision,
                        sequence: record.seq,
                        state: identity.state,
                    });
                }
            }
        }
        self.refs.extend(new_refs);
        for (segment, touched) in segments_touched {
            if let Some(meta) = self
                .segments
                .iter_mut()
                .find(|meta| meta.index == u64::from(segment))
            {
                if meta.first_seq == 0 {
                    meta.first_seq = touched.first;
                }
                meta.last_seq = touched.last;
                meta.bytes = meta.bytes.saturating_add(touched.bytes);
                for (service, bytes) in touched.services {
                    match meta.per_service.iter_mut().find(|(id, _)| *id == service) {
                        Some((_, total)) => *total = total.saturating_add(bytes),
                        None => meta.per_service.push((service, bytes)),
                    }
                }
            }
        }
        {
            let mut account = account.lock().unwrap_or_else(|error| error.into_inner());
            account.commit(&new_records);
            metrics
                .bytes
                .store(account.durable_bytes(), Ordering::Release);
        }
        // A committed probe is the recovery route that worked: count it before
        // `note_progress` clears the slot, so `probe_successes` can prove the C1
        // path actually ran.
        if batch.iter().any(|admission| admission.probe) {
            metrics.record_probe_success();
        }
        self.note_progress(metrics);
        metrics
            .durable_seq
            .store(self.durable_seq, Ordering::Release);
        metrics
            .resolved
            .store(self.resolved_through, Ordering::Release);
        metrics.earliest.store(self.earliest(), Ordering::Release);
        // Bounded retry (one pass) for segments whose unlink previously failed.
        if self.acked_floor > 0 {
            self.trim_acked(account, metrics);
        }
    }

    /// Roll a failed batch back to the pre-batch offset and sequence.
    ///
    /// Every segment created for the batch is removed; the previous segment is
    /// truncated to its pre-batch length and fsynced. Returns `false` when the
    /// rollback itself cannot be proven durable.
    fn rollback(&mut self, pre: (u64, u64, u64, u64), created: &[u64]) -> bool {
        let (pre_index, pre_len, pre_next, pre_durable) = pre;
        let result = (|| -> io::Result<()> {
            if self.current_index != pre_index {
                self.current = segments::open_segment_append(&self.dir, pre_index)?;
                self.current.set_len(pre_len)?;
                self.current.sync_all()?;
            } else {
                self.current.set_len(pre_len)?;
                self.current.sync_all()?;
            }
            for index in created.iter().filter(|index| **index != pre_index) {
                let _ = segments::remove_segment(&self.dir, *index);
            }
            Ok(())
        })();
        self.segments.retain(|meta| meta.index <= pre_index);
        self.current_len = pre_len;
        self.current_index = pre_index;
        self.next_seq = pre_next;
        self.durable_seq = pre_durable;
        result.is_ok()
    }

    fn fail_batch(
        &mut self,
        batch: &[Admission],
        account: &Arc<Mutex<Account>>,
        metrics: &Metrics,
        loss: &LossLedger,
        reason: LossReason,
    ) {
        let records: Vec<(String, u64)> = batch
            .iter()
            .map(|admission| (admission.service.clone(), admission.size))
            .collect();
        {
            let mut account = account.lock().unwrap_or_else(|error| error.into_inner());
            account.fail(&records);
            metrics
                .bytes
                .store(account.durable_bytes(), Ordering::Release);
        }
        loss.record(reason, batch.len() as u64);
        self.degraded = true;
        // A failed batch lost data, so the spool is degraded immediately. Design
        // §9.11 additionally requires a *persistent* ENOSPC/EIO to stop admission
        // instead of burning CPU and counters on a device that keeps failing; a
        // short streak tolerance keeps one transient error from disabling capture
        // for the whole process.
        metrics.note_write_failed();
        // A failed probe is also a failed batch: arm the bounded probe backoff so
        // a genuinely dead disk sees a trickle, not a spin.
        metrics.record_probe_failure();

        // Do not latch while trimming can still make room: a quota/ENOSPC failure
        // with acked data waiting to be trimmed is not a dead device. One bounded
        // trim pass here; if it frees bytes, the device works and capacity exists,
        // so the failure streak resets instead of halting.
        if self.acked_floor > 0 {
            let before = account_bytes(account);
            self.trim_acked(account, metrics);
            if account_bytes(account) < before {
                self.failures = 0;
                self.note_progress(metrics);
                return;
            }
        }

        self.failures = self.failures.saturating_add(1);
        if self.failures >= HALT_AFTER_FAILURES {
            // Log the *transition* only: `failures` stays above the threshold, so
            // an unguarded log here would emit on every later failure.
            if !metrics.halted() {
                tracing::warn!(
                    failures = self.failures,
                    durable_seq = self.durable_seq,
                    acked_floor = self.acked_floor,
                    "capture spool halted admission after persistent write failures"
                );
            }
            metrics.halt();
        }
        // Release the single probe slot: the next halted admission may probe
        // again. Bounded to one per writer cycle, so a broken device sees a
        // trickle rather than a retry storm.
        metrics.clear_probe();
    }

    /// Record real, observable progress: the writer thread is alive, the device
    /// accepted an fsync, and the spool is usable again.
    ///
    /// This is the only way out of a halt besides a successful commit. It runs on
    /// the single writer thread — no watchdog, no timer, no busy loop.
    fn note_progress(&mut self, metrics: &Metrics) {
        self.failures = 0;
        self.degraded = false;
        // A quarantine that stopped admission is re-opened by the next commit,
        // which is the observable "resumed without a restart" signal.
        if metrics.quarantined_ranges() > metrics.resumes_after_quarantine() {
            metrics.record_resume_after_quarantine();
        }
        metrics.resume();
        // A successful commit also proves health: this is a real degraded ->
        // healthy transition, so clear the flag here (not inside `resume`, which
        // runs on ACK/trim too and must not flap health on a broken unlink).
        metrics.note_healthy();
    }

    /// Record a *real* health transition, so `degraded_events` counts episodes
    /// rather than commits. `mark_degraded` already dedupes while degraded.
    fn note_unhealthy(metrics: &Metrics) {
        metrics.mark_degraded();
    }

    fn mark_poisoned(&mut self, metrics: &Metrics, loss: &LossLedger) {
        // `mark_poisoned` is re-entered on every failed replay, so log the
        // transition once. A poisoned spool refuses replay forever, and an
        // unguarded `error!` here would emit per consumer attempt.
        if !self.poisoned {
            tracing::error!(
                durable_seq = self.durable_seq,
                acked_floor = self.acked_floor,
                "capture spool durability uncertain; admission stopped until restart"
            );
        }
        self.poisoned = true;
        self.degraded = true;
        metrics.poisoned.store(true, Ordering::Release);
        metrics.halt();
        loss.record(LossReason::SpoolWriteError, 1);
    }

    /// Return durable records after `after`, in sequence order.
    pub fn replay(
        &mut self,
        epoch: &str,
        after: u64,
        max: usize,
        loss: &LossLedger,
        metrics: &Metrics,
        late: bool,
    ) -> io::Result<Vec<v1::EventBatch>> {
        if self.poisoned {
            return Err(io::Error::other(
                "capture spool durability uncertain; restart required",
            ));
        }
        let mut after = after;
        let same_epoch = epoch == self.epoch;
        if !same_epoch {
            after = 0;
        }
        if after < self.acked_floor {
            if same_epoch && late {
                // The consumer asked for records this spool already trimmed. One
                // record per explicit request; `tail` accounts once per call and
                // passes `late = false` for its internal replays.
                loss.record(LossReason::LateAfterFloor, 1);
            }
            after = self.acked_floor;
        }
        if after > self.durable_seq {
            after = self.durable_seq;
        }
        let max = max.clamp(1, MAX_REPLAY_EVENTS);
        let start =
            self.head + self.refs[self.head..].partition_point(|record| record.seq <= after);
        // Snapshot the candidate refs so quarantine can mutate the index while we
        // walk it. Bounded: at most one batch of events plus the hole cap of
        // skippable records, so a corrupt-heavy spool cannot make one call
        // unbounded.
        let candidates: Vec<RecordRef> = self.refs[start..]
            .iter()
            .copied()
            .take(max.saturating_add(super::state::MAX_HOLES))
            .collect();
        let mut cache: Option<(u32, File)> = None;
        let mut events = Vec::new();
        for record in candidates {
            if events.len() >= max {
                break;
            }
            match self.read_record(&record, &mut cache) {
                Ok(event) => events.push(event),
                Err(error) if is_isolatable(&error) => {
                    // One unreadable record must never kill the whole spool: mark
                    // exactly that sequence as a proven loss, count it, and keep
                    // serving. The consumer turns the hole into one gap marker and
                    // may ACK past it; the bytes were fsynced, so this is a
                    // reported loss, not a durability violation.
                    self.quarantine_record(record.seq, loss, metrics);
                }
                Err(error) => {
                    // The segment itself cannot be read: quarantine its whole
                    // range rather than poisoning the spool.
                    let segment = u64::from(record.segment);
                    let last = self.last_seq_in_segment(segment).max(record.seq);
                    if !self.quarantine_segment(segment, record.seq, last, loss, metrics) {
                        // Even the loss record could not be established: this is
                        // the only remaining last resort.
                        return Err(error);
                    }
                }
            }
        }
        Ok(batch_events(&self.epoch, events))
    }

    /// Mark exactly one sequence as a proven loss (corrupt record) and persist it,
    /// so it is reported once and never replayed forever.
    fn quarantine_record(&mut self, seq: u64, loss: &LossLedger, metrics: &Metrics) {
        {
            let mut holes = self.holes.lock().unwrap_or_else(|error| error.into_inner());
            if holes.contains(seq) {
                return;
            }
            holes.add(seq, seq);
        }
        loss.record(LossReason::SpoolTailTruncated, 1);
        metrics.record_corrupt_record();
        tracing::warn!(
            seq,
            "capture spool isolated a corrupt record; the range is reported as loss"
        );
        // Persist the hole so a restart does not replay the corrupt record.
        if let Err(error) = self.save_state() {
            tracing::warn!(kind = ?error.kind(), "capture spool could not persist a hole");
        }
    }

    /// Quarantine a whole unreadable segment range `[first, last]`.
    ///
    /// Returns false when even the loss record could not be established, in which
    /// case the caller surfaces the error (the only remaining last resort).
    fn quarantine_segment(
        &mut self,
        segment: u64,
        first: u64,
        last: u64,
        loss: &LossLedger,
        metrics: &Metrics,
    ) -> bool {
        if last < first {
            return false;
        }
        {
            let mut holes = self.holes.lock().unwrap_or_else(|error| error.into_inner());
            holes.add(first, last);
        }
        loss.record(LossReason::SpoolTailTruncated, last - first + 1);
        metrics.record_quarantine();
        tracing::warn!(
            segment,
            first,
            last,
            "capture spool quarantined an unreadable segment range; admission continues"
        );
        if self.save_state().is_err() {
            return false;
        }
        // Drop the unreadable records from the index so replay never re-reads them.
        self.refs
            .retain(|record| u64::from(record.segment) != segment);
        self.segments.retain(|meta| meta.index != segment);
        true
    }

    /// Last sequence the index attributes to `segment`.
    fn last_seq_in_segment(&self, segment: u64) -> u64 {
        self.refs
            .iter()
            .rev()
            .find(|record| u64::from(record.segment) == segment)
            .map_or(0, |record| record.seq)
    }

    fn read_record(
        &mut self,
        record: &RecordRef,
        cache: &mut Option<(u32, File)>,
    ) -> io::Result<v1::Event> {
        let needs_open = cache
            .as_ref()
            .is_none_or(|(segment, _)| *segment != record.segment);
        if needs_open {
            let file = segments::open_segment_read(&self.dir, u64::from(record.segment))?;
            *cache = Some((record.segment, file));
        }
        let Some((_, file)) = cache.as_mut() else {
            return Err(io::Error::other("capture spool replay cache"));
        };
        let mut buf = vec![0u8; record.len as usize];
        file.read_exact_at(&mut buf, u64::from(record.offset))?;
        // Every decode failure here is attributable to this one record: the buffer
        // is exactly `record.len` bytes taken from the record's own offset, so the
        // spool always knows where the next record starts.
        let (decoded, _) = format::decode_record(&buf)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.reason()))?;
        if decoded.seq != record.seq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "capture spool record sequence mismatch",
            ));
        }
        let mut event = decoded.event;
        event.capture_sequence = record.seq;
        event.spool_epoch_id = self.epoch.clone();
        Ok(event)
    }

    /// Advance the ACK watermark, persist it, then delete fully acked segments.
    pub fn ack(
        &mut self,
        epoch: &str,
        through: u64,
        account: &Arc<Mutex<Account>>,
        metrics: &Metrics,
    ) -> io::Result<u64> {
        if self.poisoned {
            return Err(io::Error::other(
                "capture spool durability uncertain; restart required",
            ));
        }
        if epoch != self.epoch {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "capture spool ACK epoch mismatch",
            ));
        }
        if through > self.resolved_through {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "capture spool ACK beyond the resolved durable bound",
            ));
        }
        if through <= self.acked_floor {
            return Ok(self.acked_floor);
        }

        let mut end = self.head;
        while end < self.refs.len() && self.refs[end].seq <= through {
            end += 1;
        }

        let old_floor = self.acked_floor;
        self.acked_floor = through;
        if let Err(error) = self.save_state() {
            self.acked_floor = old_floor;
            return Err(error);
        }
        // The device accepted a durable write, and the floor just moved: that is
        // real, observable progress. A spool halted by a transient write failure
        // must re-open here, otherwise a halted spool can never produce the
        // successful commit that used to be the only path back to admission.
        self.note_progress(metrics);
        // Logical ACK is now durable. Physical space is released only by
        // `trim_acked`, after each unlink/truncate is verified.
        self.head = end;
        if self.head > 4096 && self.head * 2 > self.refs.len() {
            self.refs.drain(..self.head);
            self.head = 0;
        }
        metrics.acked_floor.store(through, Ordering::Release);
        metrics.earliest.store(self.earliest(), Ordering::Release);
        self.trim_acked(account, metrics);
        Ok(through)
    }

    /// Delete/truncate fully acknowledged segments and release quota **only** for
    /// the space actually freed.
    ///
    /// Order is state → unlink → directory fsync (design §9.6). A failed unlink or
    /// truncate keeps the bytes accounted and the segment tracked, so admissions
    /// cannot grow the spool past the quota while acked data still occupies the
    /// disk. The retry is bounded: one pass here, and one more at the end of the
    /// next successful commit. No loop, no unbounded churn.
    fn trim_acked(&mut self, account: &Arc<Mutex<Account>>, metrics: &Metrics) {
        let through = self.acked_floor;
        let mut released: Vec<(u32, u64)> = Vec::new();
        let mut keep: Vec<SegmentMeta> = Vec::with_capacity(self.segments.len());
        for mut meta in std::mem::take(&mut self.segments) {
            if meta.index == self.current_index || meta.last_seq == 0 || meta.last_seq > through {
                keep.push(meta);
                continue;
            }
            match segments::remove_segment(&self.dir, meta.index) {
                Ok(()) => {
                    if meta.unlink_failed {
                        // Clear the flag: this segment contributes at most one
                        // pending decrement for the lifetime of its failure, so a
                        // later success cannot cancel *another* segment's failure.
                        meta.unlink_failed = false;
                        metrics.record_unlink_recovered();
                    }
                    released.extend(meta.per_service.iter().copied());
                }
                Err(_) => {
                    // The file still occupies disk: keep it tracked and accounted,
                    // and make the condition observable (a non-zero
                    // `unlink_failures` with bytes still accounted). Count the
                    // segment as pending **once**: health is derived from that
                    // set, so a persistent failure is one episode, not one per
                    // commit.
                    let mut meta = meta;
                    if !meta.unlink_failed {
                        meta.unlink_failed = true;
                        metrics.record_unlink_failure();
                    }
                    keep.push(meta);
                }
            }
        }
        self.segments = keep;

        // A fully acked current segment is truncated, not unlinked, so the next
        // append reuses its index without a new directory entry.
        if let Some(meta) = self
            .segments
            .iter_mut()
            .find(|meta| meta.index == self.current_index)
            && meta.last_seq > 0
            && meta.last_seq <= through
        {
            match self
                .current
                .set_len(0)
                // Rewind explicitly as well: `set_len` does not move the handle's
                // file position, and a stale position would write the next records
                // past a sparse zero hole (unreadable on replay).
                .and_then(|_| self.current.seek(SeekFrom::Start(0)).map(|_| ()))
                .and_then(|_| self.current.sync_all())
            {
                Ok(()) => {
                    if meta.unlink_failed {
                        // Same invariant on the truncate path: the current segment
                        // is truncated repeatedly, so a sticky flag would decrement
                        // the global pending count on every later truncate.
                        meta.unlink_failed = false;
                        metrics.record_unlink_recovered();
                    }
                    released.extend(meta.per_service.iter().copied());
                    self.current_len = 0;
                    meta.first_seq = 0;
                    meta.last_seq = 0;
                    meta.bytes = 0;
                    meta.per_service.clear();
                }
                Err(_) => {
                    if !meta.unlink_failed {
                        meta.unlink_failed = true;
                        metrics.record_unlink_failure();
                    }
                }
            }
        }

        if !released.is_empty() {
            let per_service: Vec<(String, u64)> = released
                .into_iter()
                .map(|(id, bytes)| (self.services.name(id).to_owned(), bytes))
                .collect();
            metrics.clear_capacity_pressure();
            let mut account = account.lock().unwrap_or_else(|error| error.into_inner());
            account.ack(&per_service);
            metrics
                .bytes
                .store(account.durable_bytes(), Ordering::Release);
        }
    }
}

/// Per-segment totals for one committed batch.
struct Touched {
    first: u64,
    last: u64,
    bytes: u64,
    services: HashMap<u32, u64>,
}

/// True when a replay error is attributable to one record, so the spool can skip
/// exactly that sequence and keep serving. Segment open/read failures are not.
fn is_isolatable(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::InvalidData
}

/// Durable bytes currently accounted (used to prove a trim freed space).
fn account_bytes(account: &Arc<Mutex<Account>>) -> u64 {
    let account = account.lock().unwrap_or_else(|error| error.into_inner());
    account.durable_bytes()
}

fn batch_events(epoch: &str, events: Vec<v1::Event>) -> Vec<v1::EventBatch> {
    let mut batches = Vec::new();
    let mut chunk = Vec::new();
    let mut bytes = 0usize;
    let mut first = 0u64;
    for event in events {
        let size = event.encoded_len();
        if !chunk.is_empty()
            && (chunk.len() >= MAX_BATCH_EVENTS || bytes + size > MAX_BATCH_REPLAY_BYTES)
        {
            batches.push(v1::EventBatch {
                proxy_epoch_id: epoch.to_owned(),
                first_sequence: first,
                critical: false,
                events: std::mem::take(&mut chunk),
            });
            bytes = 0;
        }
        if chunk.is_empty() {
            first = event.capture_sequence;
        }
        bytes += size;
        chunk.push(event);
    }
    if !chunk.is_empty() {
        batches.push(v1::EventBatch {
            proxy_epoch_id: epoch.to_owned(),
            first_sequence: first,
            critical: false,
            events: chunk,
        });
    }
    batches
}

/// The dedicated writer loop. One thread; bounded parks; joins on `Drop`.
#[allow(clippy::too_many_arguments)]
pub fn run(
    mut disk: Disk,
    admit_rx: Receiver<Admission>,
    mut control_rx: mpsc::Receiver<Control>,
    account: Arc<Mutex<Account>>,
    metrics: Arc<Metrics>,
    loss: Arc<LossLedger>,
    notify: Arc<Notify>,
    gate: Option<Arc<Gate>>,
    observer: Option<Arc<dyn super::SpoolObserver>>,
) {
    if let Some(gate) = gate {
        gate.wait();
    }
    let mut batch: Vec<Admission> = Vec::new();
    let mut batch_bytes = 0u64;
    let mut last_flush = Instant::now();
    let mut admit_closed = false;
    let mut control_closed = false;
    loop {
        let mut did_work = false;
        loop {
            match control_rx.try_recv() {
                Ok(Control::Replay {
                    epoch,
                    after,
                    max,
                    late,
                    reply,
                }) => {
                    // A poisoned spool (durability uncertain) must never answer a
                    // replay with a stream that merely looks contiguous.
                    let result = if metrics.poisoned.load(Ordering::Acquire) {
                        Err(io::Error::other(
                            "capture spool durability uncertain; restart required",
                        ))
                    } else {
                        disk.replay(&epoch, after, max, &loss, &metrics, late)
                    };
                    if let Err(error) = &result
                        && !metrics.poisoned.load(Ordering::Acquire)
                    {
                        tracing::warn!(kind = ?error.kind(), "capture spool replay failed");
                        disk.mark_poisoned(&metrics, &loss);
                    }
                    let _ = reply.send(result);
                    did_work = true;
                }
                Ok(Control::Ack {
                    epoch,
                    through,
                    reply,
                }) => {
                    let result = disk.ack(&epoch, through, &account, &metrics);
                    let _ = reply.send(result);
                    did_work = true;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    control_closed = true;
                    break;
                }
            }
        }
        while batch.len() < BATCH_RECORDS && batch_bytes < BATCH_BYTES {
            match admit_rx.try_recv() {
                Ok(admission) => {
                    batch_bytes = batch_bytes.saturating_add(admission.size);
                    batch.push(admission);
                    did_work = true;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    admit_closed = true;
                    break;
                }
            }
        }
        let window_elapsed = last_flush.elapsed() >= BATCH_WINDOW;
        let full = batch.len() >= BATCH_RECORDS || batch_bytes >= BATCH_BYTES;
        if !batch.is_empty() && (full || window_elapsed || admit_closed || control_closed) {
            disk.commit(&batch, &account, &metrics, &loss, observer.as_deref());
            batch.clear();
            batch_bytes = 0;
            last_flush = Instant::now();
            notify.notify_waiters();
        }
        if admit_closed && control_closed && batch.is_empty() {
            break;
        }
        if !did_work {
            if batch.is_empty() {
                thread::park_timeout(IDLE_PARK);
            } else {
                thread::park_timeout(BATCH_PARK);
            }
        }
    }
    // Drop flushes whatever was accepted before shutdown.
    if !batch.is_empty() {
        disk.commit(&batch, &account, &metrics, &loss, observer.as_deref());
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        let _ = self.current.sync_all();
    }
}

#[cfg(test)]
mod tests {
    use super::batch_events;
    use hydra_wire::v1;

    fn event(seq: u64) -> v1::Event {
        v1::Event {
            capture_sequence: seq,
            ..Default::default()
        }
    }

    /// N2 regression: a segment's `unlink_failed` must be cleared on the
    /// successful truncate path, or the current segment (truncated repeatedly)
    /// decrements the global pending count on every later success and can cancel
    /// another, permanently-unlinkable segment's pending failure.
    ///
    /// Lives here because the trim decision and `SegmentMeta` are private to this
    /// module; a public-API test cannot make the current segment fail and then
    /// truncate successfully.
    #[test]
    fn a_successful_truncate_clears_the_pending_flag_exactly_once() {
        use super::super::{admission::Account as ByteAccount, loss::LossLedger, recovery};
        use super::{Disk, Metrics};
        use std::sync::{Arc, Mutex};

        let dir = std::env::temp_dir().join(format!("hydra-spool-n2-{}", uuid::Uuid::new_v4()));
        let loss = LossLedger::new();
        let recovered = recovery::recover(&dir, &loss).unwrap();
        let holes = Arc::new(Mutex::new(recovered.holes.clone()));
        let mut disk = Disk::from_recovered(dir.clone(), recovered, holes).unwrap();
        let account = Arc::new(Mutex::new(ByteAccount::new(8 * 1024 * 1024)));
        let metrics = Metrics::default();

        // Segment A is permanently unlinkable: pending = 1.
        metrics.record_unlink_failure();
        // The current segment B also failed once, so it is pending too: 2.
        metrics.record_unlink_failure();
        assert_eq!(metrics.unlink_pending(), 2);

        // B is now acked, so the next trim truncates it successfully.
        disk.acked_floor = 1;
        {
            // Update the *existing* metadata entry for the current segment.
            let meta = disk
                .segments
                .iter_mut()
                .find(|meta| meta.index == disk.current_index)
                .expect("recovery always tracks the current segment");
            meta.first_seq = 1;
            meta.last_seq = 1;
            meta.unlink_failed = true;
        }

        disk.trim_acked(&account, &metrics);
        assert!(
            !disk
                .segments
                .iter()
                .find(|meta| meta.index == disk.current_index)
                .is_some_and(|meta| meta.unlink_failed),
            "a successful truncate must clear the flag"
        );
        assert_eq!(
            metrics.unlink_pending(),
            1,
            "B's success releases only B; A's pending failure must survive"
        );

        // A second successful truncate must not decrement A's pending failure.
        disk.acked_floor = 1;
        if let Some(meta) = disk
            .segments
            .iter_mut()
            .find(|meta| meta.index == disk.current_index)
        {
            meta.last_seq = 1;
        }
        disk.trim_acked(&account, &metrics);
        assert_eq!(
            metrics.unlink_pending(),
            1,
            "a sticky flag would let B's repeat success cancel A's failure"
        );

        drop(disk);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn replay_batches_are_bounded_and_keep_sequence_order() {
        let events: Vec<v1::Event> = (1..=200).map(event).collect();
        let batches = batch_events("epoch", events);
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].first_sequence, 1);
        assert_eq!(batches[0].events.len(), 128);
        assert_eq!(batches[1].first_sequence, 129);
        assert_eq!(batches[1].events.len(), 72);
    }
}
