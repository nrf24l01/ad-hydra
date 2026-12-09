//! Bounded, phase-separated capture-spool loss ledger (design §9.9).
//!
//! Counters are never merged into one generic "dropped" value: an operator must
//! be able to tell admission loss from disk loss, quota loss from recovery
//! truncation. Every counter is an atomic so the relay can record a loss without
//! taking a lock or performing I/O.
//!
//! The ledger is intentionally process-local and bounded: it is a fixed set of
//! counters, not a queue. A crash loses the counts, exactly like the critical
//! spool's pending-loss counter; the durable evidence for a lost range is the
//! sequence gap (`range_state`) plus the spool's own counters surfaced through
//! status (Task 13).

use std::sync::atomic::{AtomicU64, Ordering};

/// One loss phase. The set mirrors the capture-spool rows of design §9.9.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LossReason {
    /// Encoded event above `CAPTURE_EVENT_ENCODED_MAX`; no sequence consumed.
    AdmissionOversize,
    /// Admission queue (count or encoded bytes) was full; no sequence consumed.
    AdmissionQueueFull,
    /// Per-service admission/quota reserve rejected the event (fairness, not a
    /// spool health problem).
    AdmissionBudget,
    /// Admission could not take the byte-account lock within its bounded
    /// `try_lock`; the relay is never allowed to wait for the writer.
    AdmissionBusy,
    /// Admission is stopped because a persistent append/fsync/quota failure made
    /// the device unusable (design §9.11). Cleared only by a successful commit.
    AdmissionHalted,
    /// Writer append/fsync failed; the accepted events were not made durable.
    SpoolWriteError,
    /// Global spool quota (or sequence space) exhausted.
    SpoolFull,
    /// Startup recovery truncated a torn/corrupt tail.
    SpoolTailTruncated,
    /// `state.json` was missing or corrupt; all valid records are unacked.
    SpoolStateMissing,
    /// Corrupt epoch/state forced a new epoch (the old directory is quarantined).
    SpoolReset,
    /// A consumer asked to replay below the acked floor (trimmed records).
    LateAfterFloor,
}

impl LossReason {
    /// Stable wire/status code. These names are part of the observable contract.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AdmissionOversize => "admission_oversize",
            Self::AdmissionQueueFull => "admission_queue_full",
            Self::AdmissionBudget => "admission_budget",
            Self::AdmissionBusy => "admission_busy",
            Self::AdmissionHalted => "admission_halted",
            Self::SpoolWriteError => "spool_write_error",
            Self::SpoolFull => "spool_full",
            Self::SpoolTailTruncated => "spool_tail_truncated",
            Self::SpoolStateMissing => "spool_state_missing",
            Self::SpoolReset => "spool_reset",
            Self::LateAfterFloor => "late_after_floor",
        }
    }
}

/// Fixed-size counter set shared by the relay, the writer and recovery.
#[derive(Default)]
pub struct LossLedger {
    admission_oversize: AtomicU64,
    admission_queue_full: AtomicU64,
    admission_budget: AtomicU64,
    admission_busy: AtomicU64,
    admission_halted: AtomicU64,
    spool_write_error: AtomicU64,
    spool_full: AtomicU64,
    spool_tail_truncated: AtomicU64,
    spool_state_missing: AtomicU64,
    spool_reset: AtomicU64,
    late_after_floor: AtomicU64,
}

impl LossLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `count` to the counter for `reason`. Never allocates and never blocks.
    pub fn record(&self, reason: LossReason, count: u64) {
        if count == 0 {
            return;
        }
        let counter = match reason {
            LossReason::AdmissionOversize => &self.admission_oversize,
            LossReason::AdmissionQueueFull => &self.admission_queue_full,
            LossReason::AdmissionBudget => &self.admission_budget,
            LossReason::AdmissionBusy => &self.admission_busy,
            LossReason::AdmissionHalted => &self.admission_halted,
            LossReason::SpoolWriteError => &self.spool_write_error,
            LossReason::SpoolFull => &self.spool_full,
            LossReason::SpoolTailTruncated => &self.spool_tail_truncated,
            LossReason::SpoolStateMissing => &self.spool_state_missing,
            LossReason::SpoolReset => &self.spool_reset,
            LossReason::LateAfterFloor => &self.late_after_floor,
        };
        counter.fetch_add(count, Ordering::Relaxed);
    }

    /// Read every counter once. Values may move between fields during the read;
    /// this is an observability snapshot, not a transaction.
    pub fn snapshot(&self) -> LossSnapshot {
        LossSnapshot {
            admission_oversize: self.admission_oversize.load(Ordering::Relaxed),
            admission_queue_full: self.admission_queue_full.load(Ordering::Relaxed),
            admission_budget: self.admission_budget.load(Ordering::Relaxed),
            admission_busy: self.admission_busy.load(Ordering::Relaxed),
            admission_halted: self.admission_halted.load(Ordering::Relaxed),
            spool_write_error: self.spool_write_error.load(Ordering::Relaxed),
            spool_full: self.spool_full.load(Ordering::Relaxed),
            spool_tail_truncated: self.spool_tail_truncated.load(Ordering::Relaxed),
            spool_state_missing: self.spool_state_missing.load(Ordering::Relaxed),
            spool_reset: self.spool_reset.load(Ordering::Relaxed),
            late_after_floor: self.late_after_floor.load(Ordering::Relaxed),
        }
    }
}

/// One consistent-enough copy of the loss ledger.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LossSnapshot {
    pub admission_oversize: u64,
    pub admission_queue_full: u64,
    pub admission_budget: u64,
    pub admission_busy: u64,
    pub admission_halted: u64,
    pub spool_write_error: u64,
    pub spool_full: u64,
    pub spool_tail_truncated: u64,
    pub spool_state_missing: u64,
    pub spool_reset: u64,
    pub late_after_floor: u64,
}

#[cfg(test)]
mod tests {
    use super::{LossLedger, LossReason};

    #[test]
    fn counters_are_separate_by_phase() {
        let ledger = LossLedger::new();
        ledger.record(LossReason::AdmissionOversize, 2);
        ledger.record(LossReason::AdmissionQueueFull, 3);
        ledger.record(LossReason::SpoolFull, 5);
        let snapshot = ledger.snapshot();
        assert_eq!(snapshot.admission_oversize, 2);
        assert_eq!(snapshot.admission_queue_full, 3);
        assert_eq!(snapshot.spool_full, 5);
        // Phases never merge into each other.
        assert_eq!(snapshot.spool_write_error, 0);
        assert_eq!(snapshot.spool_reset, 0);
    }

    #[test]
    fn reason_codes_are_stable() {
        assert_eq!(LossReason::AdmissionOversize.as_str(), "admission_oversize");
        assert_eq!(
            LossReason::SpoolTailTruncated.as_str(),
            "spool_tail_truncated"
        );
        assert_eq!(LossReason::SpoolReset.as_str(), "spool_reset");
        assert_eq!(LossReason::AdmissionHalted.as_str(), "admission_halted");
    }
}
