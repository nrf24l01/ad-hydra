//! Bounded, byte-accounted admission with priority and per-service fairness.
//!
//! The relay calls [`CaptureSpool::try_admit`](super::CaptureSpool::try_admit)
//! only. Admission never touches disk: it checks two independent budgets under
//! one short mutex and then `try_send`s into the writer's bounded channel.
//!
//! Two budgets exist, matching design §9.3/§9.4:
//!
//! - **Admission queue**: 4 MiB / 4096 events, with a 25 % reserve that only
//!   lifecycle/terminal events may use. `started` gets 90 %, `partial`/`pending`
//!   get 75 %, so progress can never crowd out terminal state.
//! - **Durable quota**: global, never overwrites unacked records. A service may
//!   borrow unused reservation below 75 % pressure; at or above pressure it is
//!   admitted only against its own `quota / active_services` reserve (capped at
//!   half the quota).
//!
//! Per-service shares use the number of *observed* services (pending or durable
//! usage, retained at zero). With one service the share is the whole budget, so a
//! single-service deployment is never artificially throttled.
//!
//! Rejected admissions consume no sequence. The writer assigns sequences only
//! when it appends, so an admission drop leaves a contiguous durable stream.

use hydra_wire::v1::{self, event::Payload};

/// Admission queue bounds (design §9.3, Task 10 brief).
pub const QUEUE_COUNT: usize = 4096;
pub const QUEUE_BYTES: u64 = 4 * 1024 * 1024;
/// Lifecycle/terminal reserve inside the queue (25 %).
const HIGH_PERCENT: u64 = 100;
const MID_PERCENT: u64 = 90;
const LOW_PERCENT: u64 = 75;
/// Writer batch bound: one fsync per batch, never a growing reservation.
pub const BATCH_RECORDS: usize = 1024;
pub const BATCH_BYTES: u64 = 256 * 1024;
/// Hard cap on the per-service accounting map; beyond it all overflow shares one
/// bucket so a hostile/unbounded service set cannot grow memory.
const MAX_SERVICES: usize = 4096;
const OVERFLOW_SERVICE: &str = "\u{0}overflow";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Priority {
    /// Lifecycle and terminal: flow opened/closed, final/aborted/opaque/
    /// incomplete, rule hits, flag findings, loss markers.
    High,
    /// `started` and counters.
    Mid,
    /// `pending`/`partial` progress.
    Low,
}

impl Priority {
    pub fn of(event: &v1::Event) -> Self {
        match event.payload.as_ref() {
            Some(Payload::Capture(message)) => match message.state {
                // CaptureState::Final | Aborted | Opaque | Incomplete.
                4..=7 => Self::High,
                // CaptureState::Started.
                1 => Self::Mid,
                // Pending / Partial / unknown.
                _ => Self::Low,
            },
            Some(
                Payload::FlowOpened(_)
                | Payload::FlowClosed(_)
                | Payload::RuleHit(_)
                | Payload::Flag(_)
                | Payload::Loss(_),
            ) => Self::High,
            Some(Payload::Counters(_) | Payload::Message(_)) => Self::Mid,
            None => Self::Low,
        }
    }

    fn percent(self) -> u64 {
        match self {
            Self::High => HIGH_PERCENT,
            Self::Mid => MID_PERCENT,
            Self::Low => LOW_PERCENT,
        }
    }
}

/// Internal verdict. `Budget`/`Full` both map to the public `QuotaFull`, but the
/// ledger must keep the phases separate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Admitted,
    QueueFull,
    Budget,
    Full,
}

#[derive(Clone, Debug, Default)]
struct ServiceBytes {
    pending: u64,
    pending_count: usize,
    durable: u64,
}

/// One mutex-protected accounting domain. The writer moves bytes from `pending`
/// to `durable` only after the segment and state are fsynced.
#[derive(Debug)]
pub struct Account {
    quota: u64,
    pending_count: usize,
    pending_bytes: u64,
    durable_bytes: u64,
    services: std::collections::HashMap<String, ServiceBytes>,
}

impl Account {
    pub fn new(quota: u64) -> Self {
        Self {
            quota,
            pending_count: 0,
            pending_bytes: 0,
            durable_bytes: 0,
            services: std::collections::HashMap::new(),
        }
    }

    /// Restore durable per-service bytes after recovery.
    pub fn seed(&mut self, per_service: &[(String, u64)]) {
        for (service, bytes) in per_service {
            self.durable_bytes = self.durable_bytes.saturating_add(*bytes);
            let entry = self.entry(service);
            entry.durable = entry.durable.saturating_add(*bytes);
        }
    }

    pub fn quota(&self) -> u64 {
        self.quota
    }

    pub fn pending(&self) -> (usize, u64) {
        (self.pending_count, self.pending_bytes)
    }

    pub fn durable_bytes(&self) -> u64 {
        self.durable_bytes
    }

    pub fn used(&self) -> u64 {
        self.pending_bytes.saturating_add(self.durable_bytes)
    }

    pub fn service_count(&self) -> usize {
        self.services.len().max(1)
    }

    /// Admit one record of `size` bytes. The caller has already enforced the
    /// encoded-event cap. No sequence is assigned here.
    pub fn admit(&mut self, service: &str, size: u64, priority: Priority) -> Verdict {
        let count_limit = scaled_count(priority);
        let byte_limit = scaled_bytes(priority);
        if self.pending_count >= count_limit || self.pending_bytes.saturating_add(size) > byte_limit
        {
            return Verdict::QueueFull;
        }

        let services = self.service_count() as u64;
        let fair_bytes = (byte_limit / services).max(size);
        let fair_count = (count_limit as u64 / services).max(1) as usize;
        let service_pending = self.services.get(service).map_or(0, |entry| entry.pending);
        let service_pending_count = self
            .services
            .get(service)
            .map_or(0, |entry| entry.pending_count);
        let service_durable = self.services.get(service).map_or(0, |entry| entry.durable);
        if service_pending.saturating_add(size) > fair_bytes || service_pending_count >= fair_count
        {
            return Verdict::Budget;
        }

        if self.used().saturating_add(size) > self.quota {
            return Verdict::Full;
        }
        // Under pressure a service is admitted against its own reservation first.
        if self.used().saturating_mul(4) >= self.quota.saturating_mul(3) {
            // Own fair share of the global quota. With one observed service that
            // is the whole quota, so a single-service deployment is never
            // artificially throttled to half its budget.
            let reserve = (self.quota / services).max(size);
            let total = service_pending.saturating_add(service_durable);
            if total.saturating_add(size) > reserve {
                return Verdict::Budget;
            }
        }

        let entry = self.entry(service);
        entry.pending = entry.pending.saturating_add(size);
        entry.pending_count += 1;
        self.pending_count += 1;
        self.pending_bytes = self.pending_bytes.saturating_add(size);
        Verdict::Admitted
    }

    /// Undo an admission whose `try_send` failed.
    pub fn release(&mut self, service: &str, size: u64) {
        let entry = self.entry(service);
        entry.pending = entry.pending.saturating_sub(size);
        entry.pending_count = entry.pending_count.saturating_sub(1);
        self.pending_count = self.pending_count.saturating_sub(1);
        self.pending_bytes = self.pending_bytes.saturating_sub(size);
    }

    /// Move a successfully committed batch from pending to durable.
    pub fn commit(&mut self, records: &[(String, u64)]) {
        for (service, size) in records {
            let entry = self.entry(service);
            entry.pending = entry.pending.saturating_sub(*size);
            entry.pending_count = entry.pending_count.saturating_sub(1);
            entry.durable = entry.durable.saturating_add(*size);
            self.pending_count = self.pending_count.saturating_sub(1);
            self.pending_bytes = self.pending_bytes.saturating_sub(*size);
            self.durable_bytes = self.durable_bytes.saturating_add(*size);
        }
    }

    /// Drop a batch that could not be appended/fsynced. The writer keeps running;
    /// the events are lost and counted by phase.
    pub fn fail(&mut self, records: &[(String, u64)]) {
        for (service, size) in records {
            let entry = self.entry(service);
            entry.pending = entry.pending.saturating_sub(*size);
            entry.pending_count = entry.pending_count.saturating_sub(1);
            self.pending_count = self.pending_count.saturating_sub(1);
            self.pending_bytes = self.pending_bytes.saturating_sub(*size);
        }
    }

    /// Remove durably acknowledged bytes.
    pub fn ack(&mut self, per_service: &[(String, u64)]) {
        for (service, size) in per_service {
            let entry = self.entry(service);
            entry.durable = entry.durable.saturating_sub(*size);
            self.durable_bytes = self.durable_bytes.saturating_sub(*size);
        }
    }

    fn entry(&mut self, service: &str) -> &mut ServiceBytes {
        if !self.services.contains_key(service) && self.services.len() >= MAX_SERVICES {
            return self
                .services
                .entry(OVERFLOW_SERVICE.to_owned())
                .or_default();
        }
        self.services.entry(service.to_owned()).or_default()
    }
}

fn scaled_count(priority: Priority) -> usize {
    QUEUE_COUNT.saturating_mul(priority.percent() as usize) / 100
}

fn scaled_bytes(priority: Priority) -> u64 {
    QUEUE_BYTES.saturating_mul(priority.percent()) / 100
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_wire::v1::CaptureMessage;

    fn event(state: i32) -> v1::Event {
        v1::Event {
            payload: Some(Payload::Capture(CaptureMessage {
                state,
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    #[test]
    fn terminal_outranks_started_which_outranks_partial() {
        assert_eq!(Priority::of(&event(4)), Priority::High);
        assert_eq!(Priority::of(&event(1)), Priority::Mid);
        assert_eq!(Priority::of(&event(3)), Priority::Low);
    }

    #[test]
    fn queue_bounds_are_count_and_bytes() {
        let mut account = Account::new(1 << 30);
        // A single service gets the whole low-priority budget.
        let mut admitted = 0u64;
        while account.admit("svc", 1024, Priority::Low) == Verdict::Admitted {
            admitted += 1;
            assert!(admitted < 100_000);
        }
        assert!(account.pending().1 <= QUEUE_BYTES * LOW_PERCENT / 100);
        assert!(account.pending().0 <= QUEUE_COUNT * LOW_PERCENT as usize / 100);
    }

    #[test]
    fn the_reserve_is_available_to_terminal_events_only() {
        let mut account = Account::new(1 << 30);
        while account.admit("svc", 4096, Priority::Low) == Verdict::Admitted {}
        assert_eq!(
            account.admit("svc", 4096, Priority::Low),
            Verdict::QueueFull
        );
        // Terminal events may still use the last quarter.
        assert_eq!(
            account.admit("svc", 4096, Priority::High),
            Verdict::Admitted
        );
    }

    #[test]
    fn one_service_cannot_starve_another() {
        let mut account = Account::new(1 << 30);
        account.seed(&[("a".into(), 1), ("b".into(), 1)]);
        let share = QUEUE_BYTES * LOW_PERCENT / 100 / 2;
        let mut used = 0u64;
        while account.admit("a", 1024, Priority::Low) == Verdict::Admitted {
            used += 1024;
        }
        assert!(used <= share + 1024);
        assert_eq!(account.admit("b", 1024, Priority::Low), Verdict::Admitted);
    }

    #[test]
    fn quota_is_never_overwritten_and_ack_frees_space() {
        let mut account = Account::new(4096);
        assert_eq!(account.admit("svc", 2048, Priority::Low), Verdict::Admitted);
        account.commit(&[("svc".into(), 2048)]);
        assert_eq!(account.admit("svc", 2048, Priority::Low), Verdict::Admitted);
        account.commit(&[("svc".into(), 2048)]);
        assert_eq!(account.admit("svc", 2048, Priority::Low), Verdict::Full);
        account.ack(&[("svc".into(), 4096)]);
        assert_eq!(account.admit("svc", 2048, Priority::Low), Verdict::Admitted);
    }
}
