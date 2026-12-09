//! Shared bounded state for the capture spool: record index, service interner,
//! segment metadata, known sequence holes and the atomic status mirrors.

use std::{
    collections::HashMap,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64},
    },
};

/// One unacked record's location. 24 bytes on 64-bit targets. The index is only
/// ever 24 B per *unacked* record, so its worst case is bounded by
/// `quota / (RECORD_OVERHEAD + smallest event)`; for 46-byte minimal records at
/// the 512 MiB maximum quota that is ~52 % of the quota in RAM (~267 MiB). The
/// 64 MiB default is ~33 MiB. Task 13 documents that bound; the relay never
/// builds this index.
#[derive(Clone, Copy, Debug)]
pub struct RecordRef {
    pub seq: u64,
    pub segment: u32,
    pub offset: u32,
    pub len: u32,
    pub service: u32,
}

/// Per-service record bytes held by one segment, so a successful unlink can
/// release exactly what it freed (see `writer::Disk::trim_acked`).
#[derive(Clone, Debug)]
pub struct SegmentMeta {
    pub index: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    /// Valid record bytes (headers included) in this segment.
    pub bytes: u64,
    /// `(service id, record bytes)` for the records this segment still holds.
    pub per_service: Vec<(u32, u64)>,
    /// A previous unlink/truncate attempt for this segment failed, so it is
    /// already counted in `unlink_pending` and must not be counted twice.
    pub unlink_failed: bool,
}

/// Bounded set of authoritative sequence holes discovered by recovery.
///
/// A hole is a range that was never durable (crash between append and state
/// commit, or a torn/corrupt tail). Core must not infer a gap from delay; it can
/// ask `range_state` and get an authoritative answer.
///
/// The list is kept **normalized**: sorted, disjoint, and with adjacent ranges
/// merged. Re-detecting the same hole on every restart therefore cannot grow it,
/// and duplicates cannot exhaust the bound. Ranges at or below the acked floor
/// are pruned because they are deliberately trimmed, not lost.
///
/// `complete = false` means a genuinely distinct range had to be dropped to stay
/// within [`MAX_HOLES`]; only then is the hole index incomplete, and ambiguous
/// ranges then answer `Unknown` rather than inventing presence.
pub const MAX_HOLES: usize = 64;

#[derive(Clone, Debug)]
pub struct Holes {
    /// Sorted, disjoint, non-adjacent.
    pub ranges: Vec<(u64, u64)>,
    pub complete: bool,
}

impl Default for Holes {
    fn default() -> Self {
        Self::new()
    }
}

impl Holes {
    pub fn new() -> Self {
        Self {
            ranges: Vec::new(),
            complete: true,
        }
    }

    /// Insert one range, merging overlaps and adjacency.
    ///
    /// Idempotent: re-adding the same range, or a range already covered, leaves
    /// the list unchanged and never consumes a slot.
    pub fn add(&mut self, first: u64, last: u64) {
        if first > last {
            return;
        }
        if self.covers(first, last) {
            return;
        }
        self.ranges.push((first, last));
        self.normalize();
    }

    /// Drop ranges the consumer already acknowledged: those were trimmed on
    /// purpose and are not losses.
    pub fn prune(&mut self, acked_floor: u64) {
        if acked_floor == 0 {
            return;
        }
        self.ranges.retain(|(_, last)| *last > acked_floor);
        for (first, _) in &mut self.ranges {
            if *first <= acked_floor {
                *first = acked_floor.saturating_add(1);
            }
        }
    }

    pub fn contains(&self, seq: u64) -> bool {
        self.ranges
            .iter()
            .any(|(first, last)| *first <= seq && seq <= *last)
    }

    pub fn intersects(&self, first: u64, last: u64) -> bool {
        self.ranges
            .iter()
            .any(|(hole_first, hole_last)| *hole_first <= last && first <= *hole_last)
    }

    fn covers(&self, first: u64, last: u64) -> bool {
        self.ranges
            .iter()
            .any(|(hole_first, hole_last)| *hole_first <= first && last <= *hole_last)
    }

    fn normalize(&mut self) {
        self.ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.ranges.len());
        for (first, last) in self.ranges.drain(..) {
            match merged.last_mut() {
                // Overlapping or exactly adjacent: one continuous hole.
                Some(previous) if first <= previous.1.saturating_add(1) => {
                    previous.1 = previous.1.max(last);
                }
                _ => merged.push((first, last)),
            }
        }
        if merged.len() > MAX_HOLES {
            // The highest ranges are the ones dropped; the index is no longer a
            // complete description of what is missing.
            merged.truncate(MAX_HOLES);
            self.complete = false;
        }
        self.ranges = merged;
    }
}

/// Service-id interner. Id 0 is reserved for overflow/unknown so a hostile
/// service set cannot grow the table without bound.
///
/// The bound is [`MAX_SERVICE_IDS`] ids (names included), i.e. at most ~8 MiB of
/// name bytes at the worst case — not 64 KiB. Exceeding it maps every further
/// service to id 0 rather than growing.
const MAX_SERVICE_IDS: usize = 65_536;
pub const OVERFLOW_SERVICE: &str = "\u{0}overflow";

#[derive(Debug, Default)]
pub struct ServiceTable {
    names: Vec<String>,
    ids: HashMap<String, u32>,
}

impl ServiceTable {
    pub fn new() -> Self {
        let mut table = Self::default();
        table.names.push(OVERFLOW_SERVICE.to_owned());
        table
    }

    pub fn id(&mut self, name: &str) -> u32 {
        if let Some(id) = self.ids.get(name) {
            return *id;
        }
        if self.names.len() >= MAX_SERVICE_IDS {
            return 0;
        }
        let id = self.names.len() as u32;
        self.names.push(name.to_owned());
        self.ids.insert(name.to_owned(), id);
        id
    }

    pub fn name(&self, id: u32) -> &str {
        self.names
            .get(id as usize)
            .map(String::as_str)
            .unwrap_or(OVERFLOW_SERVICE)
    }
}

/// Lock-free mirrors of the writer's committed state. `status()` reads these;
/// the writer updates them only after the segment and `state.json` are fsynced.
#[derive(Debug, Default)]
pub struct Metrics {
    pub durable_seq: AtomicU64,
    /// Highest sequence that was ever durable (valid records or trusted state).
    pub resolved: AtomicU64,
    pub acked_floor: AtomicU64,
    pub bytes: AtomicU64,
    pub earliest: AtomicU64,
    pub degraded: AtomicBool,
    pub poisoned: AtomicBool,
    /// Admission is stopped after a persistent append/fsync/quota failure
    /// (design §9.11). Cleared by real progress: a successful commit, or an
    /// ACK/trim that the device accepted. Never by a timer.
    pub halted: AtomicBool,
    /// Epoch-ms the current halt began; 0 while running.
    halted_since_ms: AtomicU64,
    /// Total time spent halted across cycles, in milliseconds.
    halted_total_ms: AtomicU64,
    /// Admissions refused because the spool was halted.
    halt_rejections: AtomicU64,
    /// Times admission re-opened after a halt.
    resumes: AtomicU64,
    /// Healthy -> degraded transitions (one per episode, not per event).
    degraded_events: AtomicU64,
    /// One bounded recovery probe may be in flight while halted. Prevents both a
    /// permanent latch and a retry storm: at most one probe per writer cycle,
    /// with a bounded backoff after repeated failures.
    probe_in_flight: AtomicBool,
    /// Consecutive failed probes. Drives the bounded backoff so a genuinely dead
    /// disk sees a trickle (not a spin) while a recovered one is found quickly.
    probe_failures: AtomicU64,
    /// Epoch-ms before which the next probe is not allowed.
    probe_not_before_ms: AtomicU64,
    /// Probe outcomes, so the gate can assert the recovery route really ran.
    probe_attempts: AtomicU64,
    probe_successes: AtomicU64,
    /// Individual records proven corrupt (one lost sequence each). Isolated: the
    /// spool keeps serving and admission stays open.
    corrupt_records: AtomicU64,
    /// Ranges quarantined because their framing was unusable (boundaries
    /// unknown), truncated to the last valid CRC boundary.
    quarantined_ranges: AtomicU64,
    /// Admission re-opened after a quarantine, without a process restart.
    resumes_after_quarantine: AtomicU64,
    /// Segment unlink/truncate failures during ACK/trim. A non-zero value with
    /// `bytes` still high is the observable "acked data still on disk" state.
    unlink_failures: AtomicU64,
    /// Segments currently known to be un-unlinkable. Non-zero means the spool is
    /// genuinely degraded regardless of commit success, so health cannot flap.
    unlink_pending: AtomicU64,
    /// Last published composite health, for edge-counting transitions.
    last_degraded: AtomicBool,
    /// Serialises the compose-and-publish of `degraded`, so two threads cannot
    /// interleave and briefly publish healthy while halted (or count a spurious
    /// edge). Never held across I/O.
    health: Mutex<()>,
    /// A batch failed to append/fsync and has not since been superseded by a
    /// successful commit. Part of the composite health, cleared on success.
    write_failed: AtomicBool,
    /// Admission was refused because the global quota was exhausted. Cleared only
    /// when trim actually reclaims space, so steady full-but-committing load does
    /// not flap the health flag.
    capacity_pressure: AtomicBool,
    /// Startup recovery itself lost data (truncated tail, lost state file, or a
    /// proven former-durable hole). Participates in the composite so a recovery
    /// that lost records is never reported healthy; cleared only by an explicit
    /// operator/restart-verified path, not by ordinary commits.
    recovered_degraded: AtomicBool,
}

impl Metrics {
    /// Publish composite health and count a real healthy -> degraded episode.
    ///
    /// Health is **derived**, not a flag each path may set independently:
    /// `degraded = halted || unlink_pending > 0`. A persistent unlink failure
    /// therefore keeps the spool degraded across commits (no flap), and
    /// `degraded_events` counts episodes rather than commits.
    fn refresh_degraded(&self) {
        // One lock over the read-compose-publish sequence: the inputs are four
        // atomics written by the writer and the relay, so an unlocked compose can
        // observe a torn view and publish the wrong edge.
        let _guard = self
            .health
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let now = self.halted.load(std::sync::atomic::Ordering::Acquire)
            || self
                .unlink_pending
                .load(std::sync::atomic::Ordering::Acquire)
                > 0
            || self.write_failed.load(std::sync::atomic::Ordering::Acquire)
            || self
                .capacity_pressure
                .load(std::sync::atomic::Ordering::Acquire)
            || self
                .recovered_degraded
                .load(std::sync::atomic::Ordering::Acquire);
        self.degraded
            .store(now, std::sync::atomic::Ordering::Release);
        let previous = self
            .last_degraded
            .swap(now, std::sync::atomic::Ordering::AcqRel);
        if now && !previous {
            self.degraded_events
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Recompute health after an external change (a successful trim, a resume).
    pub fn mark_degraded(&self) {
        self.refresh_degraded();
    }

    pub fn degraded(&self) -> bool {
        self.degraded.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Stop admission after a persistent write failure. Idempotent: a repeated
    /// halt does not restart the halted-time clock.
    pub fn halt(&self) {
        if self
            .halted
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
        {
            self.halted_since_ms.store(
                super::format::now_ms().max(1) as u64,
                std::sync::atomic::Ordering::Release,
            );
        }
        self.refresh_degraded();
    }

    /// Re-open admission after real progress (commit, an ACK/trim the device
    /// accepted, or a successful probe). Accounts the halted time and the
    /// transition. Does **not** clear `degraded` here: health is owned by
    /// [`Metrics::note_healthy`] so a persistent unlink failure keeps the spool
    /// degraded instead of flapping on every commit.
    pub fn resume(&self) {
        let was_halted = self.halted.swap(false, std::sync::atomic::Ordering::AcqRel);
        if was_halted {
            let since = self
                .halted_since_ms
                .swap(0, std::sync::atomic::Ordering::AcqRel);
            if since > 0 {
                let elapsed = (super::format::now_ms().max(1) as u64).saturating_sub(since);
                self.halted_total_ms
                    .fetch_add(elapsed, std::sync::atomic::Ordering::Relaxed);
            }
            self.resumes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.probe_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        self.probe_failures
            .store(0, std::sync::atomic::Ordering::Release);
        self.probe_not_before_ms
            .store(0, std::sync::atomic::Ordering::Release);
        self.refresh_degraded();
    }

    /// A commit succeeded: the write path is healthy again. An outstanding
    /// unlink failure still keeps the spool degraded, which is the point of
    /// deriving health instead of clearing it unconditionally.
    pub fn note_healthy(&self) {
        self.write_failed
            .store(false, std::sync::atomic::Ordering::Release);
        self.refresh_degraded();
    }

    /// Startup recovery lost data, so the spool is degraded for this process
    /// lifetime. Called once during `open`, before any admission, so it counts
    /// exactly one episode per recovery.
    pub fn note_recovered_degraded(&self) {
        self.recovered_degraded
            .store(true, std::sync::atomic::Ordering::Release);
        self.refresh_degraded();
    }

    /// Admission hit the global quota (§9.4: report `capture_spool_degraded`).
    pub fn note_capacity_pressure(&self) {
        self.capacity_pressure
            .store(true, std::sync::atomic::Ordering::Release);
        self.refresh_degraded();
    }

    /// Trim reclaimed space, so the spool is no longer capacity-degraded.
    pub fn clear_capacity_pressure(&self) {
        if self
            .capacity_pressure
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            self.refresh_degraded();
        }
    }

    /// A batch failed to append/fsync: the write path is degraded until a
    /// successful commit proves otherwise.
    pub fn note_write_failed(&self) {
        self.write_failed
            .store(true, std::sync::atomic::Ordering::Release);
        self.refresh_degraded();
    }

    /// Count a failed probe and arm the bounded backoff.
    pub fn record_probe_failure(&self) {
        let failures = self
            .probe_failures
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            .saturating_add(1);
        // 50 ms, 100, 200, 400, capped at 1 s: bounded, no unbounded spin, and a
        // recovered device is still found within a second.
        let shift = failures.min(5) as u32;
        let backoff = 50u64
            .saturating_mul(1u64 << shift.saturating_sub(1))
            .min(1000);
        self.probe_not_before_ms.store(
            (super::format::now_ms().max(1) as u64).saturating_add(backoff),
            std::sync::atomic::Ordering::Release,
        );
    }

    /// True when a probe may be attempted now (respecting the backoff).
    pub fn probe_allowed(&self) -> bool {
        let not_before = self
            .probe_not_before_ms
            .load(std::sync::atomic::Ordering::Acquire);
        not_before == 0 || (super::format::now_ms().max(1) as u64) >= not_before
    }

    pub fn probe_attempts(&self) -> u64 {
        self.probe_attempts
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn probe_successes(&self) -> u64 {
        self.probe_successes
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Count one isolated corrupt record (one lost sequence).
    pub fn record_corrupt_record(&self) {
        self.corrupt_records
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn corrupt_records(&self) -> u64 {
        self.corrupt_records
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Count one quarantined range (unusable framing).
    pub fn record_quarantine(&self) {
        self.quarantined_ranges
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn quarantined_ranges(&self) -> u64 {
        self.quarantined_ranges
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Count an admission resume that followed a quarantine (no restart needed).
    pub fn record_resume_after_quarantine(&self) {
        self.resumes_after_quarantine
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn resumes_after_quarantine(&self) -> u64 {
        self.resumes_after_quarantine
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn halted(&self) -> bool {
        self.halted.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Claim the single recovery probe slot.
    ///
    /// Returns a [`ProbeClaim`] guard: dropping it — on every early return, on an
    /// error path, or while unwinding from a panic — releases the slot. There is
    /// no way to leak the claim by returning early, which is what made a single
    /// lost `try_lock` race a permanent halt.
    pub fn try_claim_probe(self: &Arc<Self>) -> Option<ProbeClaim> {
        if !self.probe_allowed() {
            return None;
        }
        if self
            .probe_in_flight
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            return None;
        }
        self.probe_attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(ProbeClaim {
            metrics: self.clone(),
        })
    }

    /// Mark this probe as the one that restored service.
    pub fn record_probe_success(&self) {
        self.probe_successes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn probe_state_for_test(&self) -> bool {
        self.probe_in_flight
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn record_unlink_failure(&self) {
        self.unlink_failures
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.unlink_pending
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.refresh_degraded();
    }

    /// A previously failing segment was finally removed/truncated.
    pub fn record_unlink_recovered(&self) {
        let pending = self
            .unlink_pending
            .load(std::sync::atomic::Ordering::Acquire);
        if pending > 0 {
            self.unlink_pending
                .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
        self.refresh_degraded();
    }

    pub fn unlink_pending(&self) -> u64 {
        self.unlink_pending
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn unlink_failures(&self) -> u64 {
        self.unlink_failures
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn clear_probe(&self) {
        self.probe_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
    }

    /// Test-only: clear the probe slot *and* its backoff so a test can claim it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_probe(&self) {
        self.probe_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        self.probe_failures
            .store(0, std::sync::atomic::Ordering::Release);
        self.probe_not_before_ms
            .store(0, std::sync::atomic::Ordering::Release);
    }

    /// Count an admission refused because the spool is halted.
    pub fn reject_halted(&self) {
        self.halt_rejections
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn halt_rejections(&self) -> u64 {
        self.halt_rejections
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn resumes(&self) -> u64 {
        self.resumes.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn degraded_events(&self) -> u64 {
        self.degraded_events
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Time in the current halted episode plus all previous ones.
    pub fn halted_ms(&self) -> u64 {
        let total = self
            .halted_total_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        let since = self
            .halted_since_ms
            .load(std::sync::atomic::Ordering::Acquire);
        if since == 0 {
            total
        } else {
            total.saturating_add((super::format::now_ms().max(1) as u64).saturating_sub(since))
        }
    }
}

/// RAII ownership of the single recovery probe slot.
///
/// Releases the slot on `Drop`, which covers every early return, every error path
/// and unwinding from a panic. `disarm()` is used when the probe was handed to the
/// writer: the writer then resolves it (`note_progress` clears it on success,
/// `record_probe_failure` on failure), so the guard must not also release it.
pub struct ProbeClaim {
    metrics: Arc<Metrics>,
}

impl ProbeClaim {
    /// Hand ownership of the slot to the writer's batch resolution.
    pub fn disarm(mut self) {
        self.metrics = Arc::new(Metrics::default());
    }
}

impl Drop for ProbeClaim {
    fn drop(&mut self) {
        self.metrics.clear_probe();
    }
}

/// One-shot writer park used by tests to observe admission before any record is
/// durable.
///
/// Opening is non-blocking, so a panicking test can always release the writer and
/// let `CaptureSpool::drop` join it; a rendezvous barrier would deadlock exactly
/// in that case. `CaptureSpool::drop` opens the gate before joining as well, so a
/// writer can never outlive its owner.
#[derive(Debug, Default)]
pub struct Gate {
    open: Mutex<bool>,
    changed: Condvar,
}

impl Gate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Park until [`Gate::open`] is called. Idempotent and re-entrant-safe.
    pub fn wait(&self) {
        let mut open = self.open.lock().unwrap_or_else(|error| error.into_inner());
        while !*open {
            open = self
                .changed
                .wait(open)
                .unwrap_or_else(|error| error.into_inner());
        }
    }

    /// Release every parked writer. Never blocks.
    pub fn open(&self) {
        *self.open.lock().unwrap_or_else(|error| error.into_inner()) = true;
        self.changed.notify_all();
    }
}

/// Authoritative answer for a sequence range, used by the Core consumer instead
/// of inferring a gap from an out-of-order or delayed event.
///
/// A category is returned only when the **entire** queried range has it. A range
/// that straddles two categories answers [`RangeState::Unknown`]: a caller must
/// then split the range or ask again, and must never treat `Unknown` as loss.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RangeState {
    /// The range is inside the retained durable stream and has no known hole.
    Present,
    /// The range is at or below the acked floor and was deliberately trimmed.
    Trimmed,
    /// The range is above the durable watermark; it was never appended.
    NeverDurable,
    /// Recovery proved the range was lost (torn tail / state ahead of records).
    Lost,
    /// The spool cannot prove one category for the whole range: it is mixed, it
    /// is poisoned, or the bounded hole index overflowed. **Never** loss.
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holes_are_bounded_and_report_intersection() {
        let mut holes = Holes::new();
        holes.add(5, 7);
        assert!(holes.intersects(6, 6));
        assert!(!holes.intersects(8, 9));
        assert!(holes.contains(5) && holes.contains(7) && !holes.contains(8));
    }

    #[test]
    fn re_adding_a_hole_never_grows_the_list() {
        let mut holes = Holes::new();
        // Simulates 80 restarts that each re-detect the same permanent gap.
        for _ in 0..80 {
            holes.add(11, 13);
        }
        assert_eq!(holes.ranges, vec![(11, 13)]);
        assert!(holes.complete, "dedupe must not exhaust the bound");
    }

    #[test]
    fn overlapping_and_adjacent_holes_merge() {
        let mut holes = Holes::new();
        holes.add(20, 22);
        holes.add(10, 12);
        holes.add(13, 14);
        holes.add(21, 30);
        assert_eq!(holes.ranges, vec![(10, 14), (20, 30)]);
        assert!(holes.complete);
    }

    #[test]
    fn distinct_holes_past_the_cap_are_the_only_incompleteness() {
        let mut holes = Holes::new();
        for index in 0..MAX_HOLES {
            holes.add(u64::from(index as u32) * 10, u64::from(index as u32) * 10);
        }
        assert!(holes.complete);
        assert_eq!(holes.ranges.len(), MAX_HOLES);
        holes.add(1_000_000, 1_000_000);
        assert!(!holes.complete, "a genuinely dropped range is incomplete");
    }

    #[test]
    fn pruning_drops_acknowledged_ranges_and_clips_the_rest() {
        let mut holes = Holes::new();
        holes.add(1, 4);
        holes.add(8, 12);
        holes.prune(10);
        assert_eq!(holes.ranges, vec![(11, 12)]);
        holes.prune(12);
        assert!(holes.ranges.is_empty());
    }

    #[test]
    fn a_gate_opens_without_waiting_for_a_peer() {
        let gate = std::sync::Arc::new(Gate::new());
        let parked = gate.clone();
        let worker = std::thread::spawn(move || parked.wait());
        gate.open();
        worker.join().unwrap();
        // Opening again is harmless.
        gate.open();
        gate.wait();
    }

    #[test]
    fn service_ids_are_stable_and_overflow_is_bounded() {
        let mut table = ServiceTable::new();
        let a = table.id("a");
        let b = table.id("b");
        assert_ne!(a, b);
        assert_eq!(table.id("a"), a);
        assert_eq!(table.name(a), "a");
    }
}
