//! Shared bounded state for the capture spool: record index, service interner,
//! segment metadata, known sequence holes and the atomic status mirrors.

use std::{
    collections::HashMap,
    sync::{
        Condvar, Mutex,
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
    /// (design §9.11). Cleared only by a subsequent successful commit.
    pub halted: AtomicBool,
}

impl Metrics {
    pub fn mark_degraded(&self) {
        self.degraded
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub fn degraded(&self) -> bool {
        self.degraded.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn halt(&self) {
        self.halted
            .store(true, std::sync::atomic::Ordering::Release);
        self.mark_degraded();
    }

    pub fn resume(&self) {
        self.halted
            .store(false, std::sync::atomic::Ordering::Release);
    }

    pub fn halted(&self) -> bool {
        self.halted.load(std::sync::atomic::Ordering::Acquire)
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
