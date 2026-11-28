//! Geometric milestone schedule for L2 reparse passes.
//!
//! Thresholds are the only trigger: `B0 = 4 KiB`, then doubling up to
//! `MAX_MESSAGE_BYTES`. Time never creates a pass. The optional coalescing gate
//! is a boolean supplied by the caller (Task 5 owns the clock); a closed gate
//! merges already-crossed thresholds into one pending pass at the latest
//! generation, and the final pass is always recorded.
//!
//! A dispatched generation is the exact immutable prefix length of one job: the
//! caller parses `0..generation` and publishes that generation. It never reads a
//! later store length under the same job, which is what keeps total parse work
//! below `3n`.

use hydra_domain::capture::{CAPTURE_B0, MAX_MESSAGE_BYTES};

/// Defensive bound on recorded passes. With the approved bounds a message has
/// at most 12 geometric thresholds plus one final pass; a wider `with_bounds`
/// range still cannot exceed the 64 doublings available in `u64`.
const MAX_SCHEDULE_PASSES: usize = 128;

/// Geometric pass scheduler for one message.
#[derive(Clone, Debug)]
pub struct MilestoneSchedule {
    b0: u64,
    max_bytes: u64,
    next_threshold: u64,
    pending: Option<u64>,
    passes: Vec<u64>,
    finished: bool,
}

impl Default for MilestoneSchedule {
    fn default() -> Self {
        Self::new()
    }
}

impl MilestoneSchedule {
    pub fn new() -> Self {
        Self::with_bounds(CAPTURE_B0, MAX_MESSAGE_BYTES)
    }

    /// Build a schedule with explicit bounds (tests and future configuration).
    pub fn with_bounds(b0: u64, max_bytes: u64) -> Self {
        let b0 = b0.max(1);
        let max_bytes = max_bytes.max(b0);
        Self {
            b0,
            max_bytes,
            next_threshold: b0,
            pending: None,
            passes: Vec::with_capacity(16),
            finished: false,
        }
    }

    /// First geometric threshold (`B0`).
    pub fn b0(&self) -> u64 {
        self.b0
    }

    /// Inclusive cap for geometric thresholds.
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Observe an accumulated prefix length with an open gate.
    ///
    /// Returns the latest geometric threshold crossed since the previous
    /// observation. Several thresholds crossed by one observation coalesce
    /// into that latest one. Returns `None` when no threshold was crossed.
    ///
    /// The returned value is the **exact, immutable prefix length** of the job:
    /// the caller must parse `0..returned` and publish that same generation. It
    /// never returns a value above the observed `prefix_len`, and a later store
    /// length must not be parsed under the returned generation. Because each
    /// generation is a geometric milestone, total parse work stays `< 3n`.
    pub fn observe(&mut self, prefix_len: u64) -> Option<u64> {
        self.observe_gated(prefix_len, true)
    }

    /// Observe an accumulated prefix length with an explicit gate.
    ///
    /// A closed gate never creates a pass. Crossed thresholds are retained as
    /// one pending generation; opening the gate dispatches that latest
    /// generation. The gate is a boolean, not a clock: calling this repeatedly
    /// with the same prefix and an open gate creates nothing.
    ///
    /// Like [`MilestoneSchedule::observe`], the returned value is the exact
    /// immutable prefix length to parse (`0..returned`). Reading the store's
    /// current, longer length under the same generation would break the `< 3n`
    /// bound and is not the contract.
    pub fn observe_gated(&mut self, prefix_len: u64, gate_open: bool) -> Option<u64> {
        if self.finished {
            return None;
        }
        if self.next_threshold != u64::MAX && prefix_len >= self.next_threshold {
            let mut latest = self.next_threshold;
            while latest < self.max_bytes {
                let Some(doubled) = latest.checked_mul(2) else {
                    break;
                };
                if doubled > self.max_bytes || doubled > prefix_len {
                    break;
                }
                latest = doubled;
            }
            if prefix_len >= self.max_bytes {
                latest = self.max_bytes;
            }
            self.pending = Some(latest);
            self.next_threshold = if latest >= self.max_bytes {
                u64::MAX
            } else {
                latest.saturating_mul(2)
            };
        }
        if gate_open {
            let due = self.pending.take();
            if let Some(len) = due {
                self.record_pass(len);
            }
            due
        } else {
            None
        }
    }

    /// Record the mandatory final pass at message completion.
    ///
    /// A pending non-final pass is superseded, never coalesced into the final.
    /// Repeated calls are idempotent and never record twice.
    pub fn final_pass(&mut self, prefix_len: u64) -> u64 {
        if !self.finished {
            self.pending = None;
            self.finished = true;
            self.record_pass(prefix_len);
        }
        prefix_len
    }

    /// Dispatched pass generations in order, final last.
    pub fn passes(&self) -> &[u64] {
        &self.passes
    }

    /// Latest crossed-but-not-dispatched generation, if the gate is closed.
    pub fn pending(&self) -> Option<u64> {
        self.pending
    }

    fn record_pass(&mut self, len: u64) {
        if self.passes.len() < MAX_SCHEDULE_PASSES {
            self.passes.push(len);
        } else if let Some(last) = self.passes.last_mut() {
            // Defensive bound: keep the mandatory final generation.
            *last = len;
        }
    }
}

/// Actual reparse work recorded by a schedule test or worker.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WorkCounter {
    pub bytes_read: u64,
    pub passes: Vec<u64>,
}

impl WorkCounter {
    pub fn record(&mut self, bytes: u64) {
        self.bytes_read = self.bytes_read.saturating_add(bytes);
        if self.passes.len() < MAX_SCHEDULE_PASSES {
            self.passes.push(bytes);
        } else if let Some(last) = self.passes.last_mut() {
            *last = bytes;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_domain::capture::MAX_MESSAGE_BYTES;

    #[test]
    fn milestone_passes_are_geometric_and_bounded_by_three_n() {
        let mut schedule = MilestoneSchedule::new();
        let mut counter = WorkCounter::default();
        let mut passes = vec![];
        for len in 1..=200_000u64 {
            if let Some(g) = schedule.observe(len) {
                passes.push(g);
                counter.record(g);
            }
        }
        let final_len = 200_000;
        let final_pass = schedule.final_pass(final_len);
        counter.record(final_pass);
        passes.push(final_pass);
        assert_eq!(
            passes,
            vec![4096, 8192, 16384, 32768, 65536, 131072, 200000]
        );
        assert!(counter.bytes_read <= 3 * final_len);
        assert_eq!(schedule.passes(), passes.as_slice());
    }

    #[test]
    fn no_crossing_and_no_completion_schedules_no_non_final_pass() {
        let mut schedule = MilestoneSchedule::new();
        assert_eq!(schedule.observe(4095), None);
        assert!(schedule.passes().is_empty());
    }

    #[test]
    fn gate_coalesces_crossings_without_creating_a_pass() {
        let mut schedule = MilestoneSchedule::new();
        assert_eq!(schedule.observe_gated(10_000, false), None);
        assert_eq!(schedule.observe_gated(30_000, false), None);
        assert!(schedule.passes().is_empty());
        assert_eq!(schedule.pending(), Some(16_384));
        assert_eq!(schedule.observe_gated(30_000, true), Some(16_384));
        assert_eq!(schedule.passes(), &[16_384]);
        // Elapsed time alone cannot create a pass: no new crossing, no pass.
        assert_eq!(schedule.observe_gated(30_000, true), None);
        assert_eq!(schedule.observe_gated(30_000, true), None);
        assert_eq!(schedule.passes(), &[16_384]);
    }

    #[test]
    fn final_pass_is_always_recorded_and_clears_pending() {
        let mut schedule = MilestoneSchedule::new();
        assert_eq!(schedule.observe_gated(8192, false), None);
        assert_eq!(schedule.final_pass(9000), 9000);
        assert_eq!(schedule.passes(), &[9000]);
        assert_eq!(schedule.pending(), None);
        // A final pass is never coalesced away or double counted.
        assert_eq!(schedule.final_pass(9000), 9000);
        assert_eq!(schedule.passes(), &[9000]);
        assert_eq!(schedule.observe_gated(9000, true), None);
    }

    #[test]
    fn small_message_below_b0_only_has_the_final_pass() {
        let mut schedule = MilestoneSchedule::new();
        assert_eq!(schedule.observe(4095), None);
        assert_eq!(schedule.final_pass(4095), 4095);
        assert_eq!(schedule.passes(), &[4095]);
    }

    #[test]
    fn thresholds_stop_at_the_message_cap() {
        let mut schedule = MilestoneSchedule::new();
        assert_eq!(schedule.observe(MAX_MESSAGE_BYTES), Some(MAX_MESSAGE_BYTES));
        assert_eq!(schedule.observe(MAX_MESSAGE_BYTES), None);
        assert_eq!(schedule.passes(), &[MAX_MESSAGE_BYTES]);
    }

    #[test]
    fn coalesced_actual_work_stays_below_three_n() {
        let n = 200_000u64;
        let mut schedule = MilestoneSchedule::new();
        let mut counter = WorkCounter::default();
        for len in 1..=n {
            // The gate opens every 10 KiB, so several thresholds coalesce.
            let gate_open = len % 10_000 == 0;
            if let Some(generation) = schedule.observe_gated(len, gate_open) {
                // A dispatched job parses exactly `0..generation`; it never
                // reads a later store length under the same generation.
                counter.record(generation);
            }
        }
        counter.record(schedule.final_pass(n));
        assert!(!counter.passes.is_empty());
        assert!(counter.bytes_read <= 3 * n);
        assert_eq!(counter.passes.last().copied(), Some(n));
    }

    #[test]
    fn returned_generation_is_the_exact_immutable_prefix_to_parse() {
        let mut schedule = MilestoneSchedule::new();
        // One irregular jump crosses 4096..262144 at once and coalesces to the
        // largest eligible milestone, never the observed length.
        assert_eq!(schedule.observe(300_000), Some(262_144));
        // The same generation is never re-issued while the prefix is unchanged.
        assert_eq!(schedule.observe(300_000), None);
        assert_eq!(schedule.passes(), &[262_144]);
    }

    #[test]
    fn overshoot_and_irregular_prefixes_never_return_more_than_observed() {
        let mut schedule = MilestoneSchedule::new();
        let mut last = 0u64;
        for len in [
            1u64, 4_096, 4_097, 9_000, 9_000, 30_000, 30_001, 100_000, 100_000, 200_000,
        ] {
            if let Some(generation) = schedule.observe_gated(len, true) {
                assert!(generation <= len, "{generation} > observed {len}");
                assert!(generation > last, "generations must advance");
                last = generation;
            }
        }
        assert_eq!(schedule.final_pass(200_000), 200_000);
        assert_eq!(schedule.passes().last().copied(), Some(200_000));
        for pair in schedule.passes().windows(2) {
            assert!(pair[0] < pair[1], "passes must be strictly increasing");
        }
    }

    #[test]
    fn adversarial_gate_cadence_parses_only_returned_generations() {
        let n = 200_000u64;
        let cadence = [8_191u64, 16_383, 32_767, 65_535, 131_071, 199_999, 200_000];
        let mut schedule = MilestoneSchedule::new();
        let mut counter = WorkCounter::default();
        for len in cadence {
            if let Some(generation) = schedule.observe_gated(len, true) {
                assert!(generation <= len);
                counter.record(generation);
            }
        }
        counter.record(schedule.final_pass(n));
        assert!(
            counter.bytes_read <= 3 * n,
            "actual work {} exceeded 3n",
            counter.bytes_read
        );
        // The review's counterexample: parsing the observed length at each
        // dispatch would exceed the bound. Only immutable generations keep it.
        let observed_sum: u64 = cadence.iter().sum();
        assert!(observed_sum > 3 * n);
    }

    #[test]
    fn work_counter_records_bytes_and_passes() {
        let mut counter = WorkCounter::default();
        counter.record(4096);
        counter.record(8192);
        assert_eq!(counter.bytes_read, 12_288);
        assert_eq!(counter.passes, vec![4096, 8192]);
    }
}
