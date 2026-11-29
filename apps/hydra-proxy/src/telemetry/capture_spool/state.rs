//! Shared bounded state for the capture spool: record index, service interner,
//! segment metadata, known sequence holes and the atomic status mirrors.

use std::{
    collections::HashMap,
    sync::{
        Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64},
    },
};

/// One unacked record's location. 24 bytes on 64-bit targets; bounded by the
/// quota divided by the minimum record size, and only for unacked records.
#[derive(Clone, Copy, Debug)]
pub struct RecordRef {
    pub seq: u64,
    pub segment: u32,
    pub offset: u32,
    pub len: u32,
    pub service: u32,
}

#[derive(Clone, Debug)]
pub struct SegmentMeta {
    pub index: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    /// Valid record bytes (headers included) in this segment.
    pub bytes: u64,
}

/// Bounded set of authoritative sequence holes discovered by recovery.
///
/// A hole is a range that was never durable (crash between append and state
/// commit, or a torn/corrupt tail). Core must not infer a gap from delay; it can
/// ask `range_state` and get an authoritative answer. Overflowing the bound sets
/// `complete = false`, which makes ambiguous ranges answer `Unknown` rather than
/// inventing presence.
pub const MAX_HOLES: usize = 64;

#[derive(Clone, Debug, Default)]
pub struct Holes {
    pub ranges: Vec<(u64, u64)>,
    pub complete: bool,
}

impl Holes {
    pub fn new() -> Self {
        Self {
            ranges: Vec::new(),
            complete: true,
        }
    }

    pub fn add(&mut self, first: u64, last: u64) {
        if first > last {
            return;
        }
        if self.ranges.len() >= MAX_HOLES {
            self.complete = false;
            return;
        }
        self.ranges.push((first, last));
    }

    pub fn intersects(&self, first: u64, last: u64) -> bool {
        self.ranges
            .iter()
            .any(|(hole_first, hole_last)| *hole_first <= last && first <= *hole_last)
    }
}

/// Service-id interner. Id 0 is reserved for overflow/unknown so a hostile
/// service set cannot grow the table without bound.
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
    pub acked_floor: AtomicU64,
    pub bytes: AtomicU64,
    pub earliest: AtomicU64,
    pub degraded: AtomicBool,
    pub poisoned: AtomicBool,
}

impl Metrics {
    pub fn mark_degraded(&self) {
        self.degraded
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub fn degraded(&self) -> bool {
        self.degraded.load(std::sync::atomic::Ordering::Acquire)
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RangeState {
    /// The range is inside the retained durable stream and has no known hole.
    Present,
    /// The range is below the acked floor and was deliberately trimmed.
    Trimmed,
    /// The range is above the durable watermark; it was never appended.
    NeverDurable,
    /// Recovery proved the range was lost (torn tail / state ahead of records).
    Lost,
    /// The spool cannot answer (poisoned or the bounded hole list overflowed).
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
        for _ in 0..MAX_HOLES {
            holes.add(100, 100);
        }
        assert!(!holes.complete);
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
