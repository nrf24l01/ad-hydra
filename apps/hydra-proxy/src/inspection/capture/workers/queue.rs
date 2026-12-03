//! Bounded reparse job queue with a reserved final share, a per-service fair
//! share and a coalescing gate.
//!
//! The queue is deliberately clock-free: it stores a deadline and exposes it to
//! the worker loop, which owns the monotonic clock. Elapsed time only opens the
//! gate for jobs that already exist; it never creates a pass.

use super::{ReparseJob, SubmitOutcome};
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

/// Fixed metadata overhead charged per queued job, on top of the owned strings.
pub(crate) const JOB_METADATA_OVERHEAD: u64 = 128;
/// Fallback wait so a worker always observes shutdown even without a deadline.
pub(crate) const WORKER_WAIT_MAX_MS: u64 = 50;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct QueueStats {
    pub(crate) queued: u64,
    pub(crate) dropped_non_final: u64,
    pub(crate) final_rejected: u64,
}

/// Non-final jobs and metadata bytes currently queued for one service.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ServiceUsage {
    jobs: usize,
    bytes: u64,
}

pub(crate) struct JobQueue {
    max_jobs: usize,
    max_bytes: u64,
    final_reserve_jobs: usize,
    final_reserve_bytes: u64,
    /// Per-service cap on non-final jobs and metadata bytes. Half of the
    /// non-final share, so at least two services always make progress; one busy
    /// service cannot consume the whole non-final budget (design §5.5.4).
    service_jobs: usize,
    service_bytes: u64,
    gate_ms: u64,
    gate_open: bool,
    gate_deadline: Option<Instant>,
    jobs: VecDeque<ReparseJob>,
    bytes: u64,
    services: HashMap<String, ServiceUsage>,
    closed: bool,
    stats: QueueStats,
}

impl JobQueue {
    pub(crate) fn new(max_jobs: usize, max_bytes: u64, gate_ms: u64) -> Self {
        let max_jobs = max_jobs.max(1);
        let max_bytes = max_bytes.max(1);
        let final_reserve_jobs = (max_jobs / 8).max(usize::from(max_jobs > 1));
        let final_reserve_bytes = (max_bytes / 8).max(u64::from(max_bytes > 1));
        let non_final_jobs = max_jobs.saturating_sub(final_reserve_jobs).max(1);
        let non_final_bytes = max_bytes
            .saturating_sub(final_reserve_bytes)
            .max(JOB_METADATA_OVERHEAD + 1);
        Self {
            max_jobs,
            max_bytes,
            final_reserve_jobs,
            final_reserve_bytes,
            service_jobs: (non_final_jobs / 2).max(1),
            service_bytes: (non_final_bytes / 2).max(JOB_METADATA_OVERHEAD + 1),
            gate_ms,
            gate_open: false,
            gate_deadline: None,
            jobs: VecDeque::new(),
            bytes: 0,
            services: HashMap::new(),
            closed: false,
            stats: QueueStats::default(),
        }
    }

    pub(crate) fn submit(&mut self, job: ReparseJob) -> SubmitOutcome {
        let final_job = job.is_final();
        if self.closed {
            self.count_rejection(final_job);
            return if final_job {
                SubmitOutcome::FinalRejected
            } else {
                SubmitOutcome::Dropped
            };
        }
        let bytes = job_metadata_bytes(&job);
        if final_job {
            // A final supersedes a queued milestone for the same message and is
            // itself never coalesced away. A duplicate final keeps the version
            // that already carries a recovered checkpoint.
            if let Some(position) = self
                .jobs
                .iter()
                .position(|queued| queued.message_id == job.message_id)
            {
                if self.jobs[position].is_final() {
                    if self.jobs[position].checkpoint.is_some() && job.checkpoint.is_none() {
                        return SubmitOutcome::Coalesced;
                    }
                    self.replace(position, job);
                    return SubmitOutcome::Coalesced;
                }
                let removed = self.jobs.remove(position).expect("position");
                self.bytes = self.bytes.saturating_sub(job_metadata_bytes(&removed));
                self.release_service(&removed);
            }
        } else if let Some(position) = self
            .jobs
            .iter()
            .position(|queued| queued.message_id == job.message_id)
        {
            if self.jobs[position].is_final() {
                // The final already covers this generation; a late milestone
                // must not displace it.
                return SubmitOutcome::Coalesced;
            }
            self.replace(position, job);
            return SubmitOutcome::Coalesced;
        }
        let (limit_jobs, limit_bytes) = if final_job {
            (self.max_jobs, self.max_bytes)
        } else {
            (
                self.max_jobs.saturating_sub(self.final_reserve_jobs),
                self.max_bytes.saturating_sub(self.final_reserve_bytes),
            )
        };
        if self.jobs.len() >= limit_jobs || self.bytes.saturating_add(bytes) > limit_bytes {
            self.count_rejection(final_job);
            return if final_job {
                SubmitOutcome::FinalRejected
            } else {
                SubmitOutcome::Dropped
            };
        }
        if !final_job {
            // Per-service fairness: a service that already holds its share
            // cannot add more non-final work. A single job larger than the
            // share is still admitted when the service holds nothing, so a
            // message can always make progress.
            let usage = self
                .services
                .get(&job.service_id)
                .copied()
                .unwrap_or_default();
            if usage.jobs > 0
                && (usage.jobs >= self.service_jobs
                    || usage.bytes.saturating_add(bytes) > self.service_bytes)
            {
                self.count_rejection(false);
                return SubmitOutcome::Dropped;
            }
            self.services.insert(
                job.service_id.clone(),
                ServiceUsage {
                    jobs: usage.jobs.saturating_add(1),
                    bytes: usage.bytes.saturating_add(bytes),
                },
            );
        }
        self.jobs.push_back(job);
        self.bytes = self.bytes.saturating_add(bytes);
        self.stats.queued = self.stats.queued.saturating_add(1);
        if !final_job && !self.gate_open && self.gate_deadline.is_none() {
            self.gate_deadline = Some(Instant::now() + Duration::from_millis(self.gate_ms));
        }
        SubmitOutcome::Queued
    }

    /// Replace a queued job in place, keeping byte and service accounting exact.
    fn replace(&mut self, position: usize, job: ReparseJob) {
        let old = job_metadata_bytes(&self.jobs[position]);
        let new = job_metadata_bytes(&job);
        let previous = std::mem::replace(&mut self.jobs[position], job);
        if !previous.is_final() {
            self.release_service(&previous);
        }
        self.bytes = self.bytes.saturating_sub(old).saturating_add(new);
        if !self.jobs[position].is_final() {
            let service = self.jobs[position].service_id.clone();
            let usage = self.services.get(&service).copied().unwrap_or_default();
            self.services.insert(
                service,
                ServiceUsage {
                    jobs: usage.jobs.saturating_add(1),
                    bytes: usage.bytes.saturating_add(new),
                },
            );
        }
    }

    fn release_service(&mut self, job: &ReparseJob) {
        if job.is_final() {
            return;
        }
        let Some(usage) = self.services.get_mut(&job.service_id) else {
            return;
        };
        usage.jobs = usage.jobs.saturating_sub(1);
        usage.bytes = usage.bytes.saturating_sub(job_metadata_bytes(job));
        if usage.jobs == 0 {
            self.services.remove(&job.service_id);
        }
    }

    fn count_rejection(&mut self, final_job: bool) {
        if final_job {
            self.stats.final_rejected = self.stats.final_rejected.saturating_add(1);
        } else {
            self.stats.dropped_non_final = self.stats.dropped_non_final.saturating_add(1);
        }
    }

    pub(crate) fn open_gate(&mut self) {
        self.gate_open = true;
        self.gate_deadline = None;
    }

    pub(crate) fn gate_deadline(&self) -> Option<Instant> {
        self.gate_deadline
    }

    pub(crate) fn wait_hint(&self) -> Duration {
        let limit = Duration::from_millis(WORKER_WAIT_MAX_MS);
        match self.gate_deadline {
            Some(deadline) => deadline
                .saturating_duration_since(Instant::now())
                .min(limit),
            None => limit,
        }
    }

    /// Final jobs currently queued.
    ///
    /// The probe trace records this at enqueue and at dequeue: the end-of-run total
    /// queue depth says nothing about how many terminals were pending when one specific
    /// message was handed over or picked up.
    pub(crate) fn queued_finals(&self) -> usize {
        self.jobs.iter().filter(|job| job.is_final()).count()
    }

    pub(crate) fn pop_eligible(&mut self) -> Option<ReparseJob> {
        // Final jobs are always eligible and take priority over milestones.
        if let Some(position) = self.jobs.iter().position(|job| job.is_final()) {
            let job = self.jobs.remove(position)?;
            self.bytes = self.bytes.saturating_sub(job_metadata_bytes(&job));
            return Some(job);
        }
        if !self.gate_open {
            return None;
        }
        let job = self.jobs.pop_front()?;
        self.bytes = self.bytes.saturating_sub(job_metadata_bytes(&job));
        self.release_service(&job);
        if !self.jobs.iter().any(|queued| !queued.is_final()) {
            self.gate_open = false;
        }
        Some(job)
    }

    /// Test hook: drain every currently eligible job.
    #[cfg(test)]
    pub(crate) fn take_eligible(&mut self) -> Vec<ReparseJob> {
        let mut jobs = Vec::new();
        while let Some(job) = self.pop_eligible() {
            jobs.push(job);
        }
        jobs
    }

    pub(crate) fn close(&mut self) {
        self.closed = true;
        self.gate_open = false;
        self.gate_deadline = None;
        self.jobs.clear();
        self.bytes = 0;
        self.services.clear();
    }

    pub(crate) fn stats(&self) -> QueueStats {
        self.stats
    }

    pub(crate) fn len(&self) -> usize {
        self.jobs.len()
    }

    /// Test hook: queued metadata bytes.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }

    #[cfg(test)]
    pub(crate) fn service_usage(&self, service: &str) -> (usize, u64) {
        self.services
            .get(service)
            .map_or((0, 0), |usage| (usage.jobs, usage.bytes))
    }
}

pub(crate) fn job_metadata_bytes(job: &ReparseJob) -> u64 {
    let mut bytes = JOB_METADATA_OVERHEAD;
    bytes += job.message_id.flow_id.len() as u64;
    bytes += job.service_id.len() as u64;
    bytes += job.start.method.as_ref().map_or(0, |value| value.len()) as u64;
    bytes += job.start.target.as_ref().map_or(0, |value| value.len()) as u64;
    bytes += job.start.version.len() as u64;
    bytes += job.start.reason.as_ref().map_or(0, |value| value.len()) as u64;
    bytes += job
        .checkpoint
        .as_ref()
        .map_or(0, |checkpoint| checkpoint.event_id.len()) as u64;
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_domain::capture::{CaptureDirection, CaptureMessageId, CapturePlacement};
    use hydra_protocol_runtime::http_stream::{BodyFraming, ParseCompletion, StartLine};

    fn job_for(ordinal: u32, service: &str, generation: u64, final_len: Option<u64>) -> ReparseJob {
        ReparseJob {
            message_id: CaptureMessageId::new("flow", CaptureDirection::ClientToServer, ordinal),
            service_id: service.to_owned(),
            direction: CaptureDirection::ClientToServer,
            generation,
            final_len,
            start: StartLine {
                method: Some("GET".to_owned()),
                target: Some("/".to_owned()),
                version: "HTTP/1.1".to_owned(),
                ..StartLine::default()
            },
            framing: BodyFraming::None,
            placement: CapturePlacement::Ram,
            completion: if final_len.is_some() {
                ParseCompletion::CleanEof
            } else {
                ParseCompletion::Open
            },
            observed_len: generation,
            recovered: false,
            checkpoint: None,
            recovery_reason: None,
            terminal: None,
        }
    }

    fn job(ordinal: u32, generation: u64, final_len: Option<u64>) -> ReparseJob {
        job_for(ordinal, "svc", generation, final_len)
    }

    fn generations(jobs: Vec<ReparseJob>) -> Vec<u64> {
        jobs.into_iter().map(|job| job.generation).collect()
    }

    #[test]
    fn gate_coalesces_but_never_creates_a_pass() {
        let mut queue = JobQueue::new(64, 8 * 1024 * 1024, 250);
        assert_eq!(queue.submit(job(1, 4096, None)), SubmitOutcome::Queued);
        assert_eq!(queue.submit(job(1, 8192, None)), SubmitOutcome::Coalesced);
        // The gate is closed: nothing is dispatched, even though a threshold
        // was crossed.
        assert!(queue.take_eligible().is_empty());
        queue.open_gate();
        assert_eq!(generations(queue.take_eligible()), vec![8192]);
        // Elapsed time alone creates nothing.
        assert!(queue.take_eligible().is_empty());
        assert_eq!(queue.len(), 0);
    }

    #[test]
    fn final_job_uses_the_reserved_share_while_milestones_are_dropped() {
        let mut queue = JobQueue::new(8, 1024 * 1024, 250);
        // Non-final capacity is 8 - 1 reserved slot = 7. Distinct services keep
        // this a global-bound test, not a fairness test.
        for ordinal in 0..7 {
            assert_eq!(
                queue.submit(job_for(ordinal, &format!("s{ordinal}"), 4096, None)),
                SubmitOutcome::Queued
            );
        }
        assert_eq!(queue.submit(job(7, 8192, None)), SubmitOutcome::Dropped);
        assert_eq!(
            queue.submit(job(8, 8192, Some(8192))),
            SubmitOutcome::Queued
        );
        let stats = queue.stats();
        assert_eq!(stats.dropped_non_final, 1);
        assert_eq!(stats.final_rejected, 0);
        assert_eq!(queue.len(), 8);
    }

    #[test]
    fn final_is_rejected_when_even_the_reserve_is_full() {
        let mut queue = JobQueue::new(2, 1024 * 1024, 250);
        assert_eq!(queue.submit(job(1, 4096, None)), SubmitOutcome::Queued);
        assert_eq!(queue.submit(job(2, 8192, None)), SubmitOutcome::Dropped);
        assert_eq!(
            queue.submit(job(3, 8192, Some(8192))),
            SubmitOutcome::Queued
        );
        assert_eq!(
            queue.submit(job(4, 8192, Some(8192))),
            SubmitOutcome::FinalRejected
        );
        let stats = queue.stats();
        assert_eq!(stats.final_rejected, 1);
        assert_eq!(queue.len(), 2);
    }

    #[test]
    fn final_supersedes_a_queued_milestone_for_the_same_message() {
        let mut queue = JobQueue::new(64, 8 * 1024 * 1024, 250);
        assert_eq!(queue.submit(job(1, 4096, None)), SubmitOutcome::Queued);
        assert_eq!(
            queue.submit(job(1, 8192, Some(8192))),
            SubmitOutcome::Queued
        );
        assert_eq!(queue.len(), 1);
        // A final is always eligible, even with the gate closed.
        assert_eq!(generations(queue.take_eligible()), vec![8192]);
        assert!(queue.take_eligible().is_empty());
        // The superseded milestone released its service accounting.
        assert_eq!(queue.service_usage("svc"), (0, 0));
    }

    #[test]
    fn a_late_milestone_cannot_displace_a_queued_final() {
        let mut queue = JobQueue::new(64, 8 * 1024 * 1024, 250);
        assert_eq!(
            queue.submit(job(1, 8192, Some(8192))),
            SubmitOutcome::Queued
        );
        assert_eq!(queue.submit(job(1, 4096, None)), SubmitOutcome::Coalesced);
        assert_eq!(queue.len(), 1);
        assert_eq!(generations(queue.take_eligible()), vec![8192]);
    }

    #[test]
    fn final_has_priority_over_an_eligible_milestone() {
        let mut queue = JobQueue::new(64, 8 * 1024 * 1024, 250);
        assert_eq!(queue.submit(job(1, 4096, None)), SubmitOutcome::Queued);
        assert_eq!(
            queue.submit(job(2, 8192, Some(8192))),
            SubmitOutcome::Queued
        );
        queue.open_gate();
        let first = queue.pop_eligible().expect("final first");
        assert!(first.is_final());
        let second = queue.pop_eligible().expect("milestone second");
        assert!(!second.is_final());
        assert!(queue.pop_eligible().is_none());
    }

    #[test]
    fn coalescing_keeps_the_latest_generation_and_recomputes_bytes() {
        let mut queue = JobQueue::new(64, 8 * 1024 * 1024, 250);
        queue.submit(job(1, 4096, None));
        let first_bytes = queue.bytes();
        let first_service = queue.service_usage("svc");
        queue.submit(job(1, 8192, None));
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.bytes(), first_bytes);
        // Coalescing must not double-count the service either.
        assert_eq!(queue.service_usage("svc"), first_service);
    }

    #[test]
    fn metadata_bytes_bound_admission() {
        let mut queue = JobQueue::new(64, 100, 250);
        // The fixed overhead alone exceeds the non-final byte budget, so even a
        // milestone is dropped rather than admitted over the byte bound.
        assert_eq!(queue.submit(job(1, 4096, None)), SubmitOutcome::Dropped);
        assert!(queue.bytes() <= 100);
    }

    #[test]
    fn close_rejects_and_clears_queued_work() {
        let mut queue = JobQueue::new(64, 8 * 1024 * 1024, 250);
        queue.submit(job(1, 4096, None));
        queue.close();
        assert_eq!(queue.len(), 0);
        assert_eq!(
            queue.submit(job(2, 4096, Some(4096))),
            SubmitOutcome::FinalRejected
        );
    }

    #[test]
    fn first_pending_milestone_arms_the_gate_deadline() {
        let mut queue = JobQueue::new(64, 8 * 1024 * 1024, 250);
        assert!(queue.gate_deadline().is_none());
        queue.submit(job(1, 4096, None));
        assert!(queue.gate_deadline().is_some());
        // A final does not need the gate and does not move the deadline.
        let deadline = queue.gate_deadline();
        queue.submit(job(2, 8192, Some(8192)));
        assert_eq!(queue.gate_deadline(), deadline);
    }

    #[test]
    fn one_service_cannot_consume_the_non_final_share() {
        // 64 jobs => 8 reserved, 56 non-final, per-service cap 28.
        let mut queue = JobQueue::new(64, 8 * 1024 * 1024, 250);
        for ordinal in 0..28 {
            assert_eq!(
                queue.submit(job_for(ordinal, "busy", 4096, None)),
                SubmitOutcome::Queued,
                "job {ordinal} should fit the busy service's share"
            );
        }
        assert_eq!(
            queue.submit(job_for(99, "busy", 8192, None)),
            SubmitOutcome::Dropped
        );
        // A second service still has room: fairness is not a global stop.
        assert_eq!(
            queue.submit(job_for(100, "quiet", 4096, None)),
            SubmitOutcome::Queued
        );
        assert_eq!(queue.stats().dropped_non_final, 1);
        assert_eq!(queue.len(), 29);
        assert_eq!(queue.service_usage("busy").0, 28);
        assert_eq!(queue.service_usage("quiet").0, 1);
    }

    #[test]
    fn service_share_is_released_when_a_job_is_dispatched() {
        let mut queue = JobQueue::new(64, 8 * 1024 * 1024, 250);
        for ordinal in 0..28 {
            queue.submit(job_for(ordinal, "busy", 4096, None));
        }
        assert_eq!(
            queue.submit(job_for(99, "busy", 8192, None)),
            SubmitOutcome::Dropped
        );
        queue.open_gate();
        let dispatched = queue.pop_eligible().expect("dispatched");
        assert!(!dispatched.is_final());
        // Sustained fairness: the released slot admits the next milestone.
        assert_eq!(
            queue.submit(job_for(99, "busy", 8192, None)),
            SubmitOutcome::Queued
        );
    }

    #[test]
    fn finals_bypass_the_per_service_share() {
        let mut queue = JobQueue::new(64, 8 * 1024 * 1024, 250);
        for ordinal in 0..28 {
            queue.submit(job_for(ordinal, "busy", 4096, None));
        }
        // A final for the same service is never blocked by the non-final share.
        assert_eq!(
            queue.submit(job_for(200, "busy", 8192, Some(8192))),
            SubmitOutcome::Queued
        );
    }
}
