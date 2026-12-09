//! Bounded duplicate-observation window.
//!
//! The window is per policy, so two policies that intentionally select the same observation each
//! deliver one copy. Within one policy, the same `(source_epoch, observation_id, direction)` is
//! delivered once. Direction is part of the key: the two directions of a flow are not duplicates.

use std::collections::{HashSet, VecDeque};

use super::observation::ObservationKey;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DedupeResult {
    New,
    Duplicate,
}

#[derive(Debug)]
pub struct DedupeWindow {
    capacity: usize,
    ttl_ms: u64,
    order: VecDeque<(ObservationKey, u64)>,
    seen: HashSet<ObservationKey>,
}

impl DedupeWindow {
    pub fn new(capacity: usize, ttl_ms: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_ms,
            order: VecDeque::new(),
            seen: HashSet::new(),
        }
    }

    fn expire(&mut self, now_ms: u64) {
        while let Some((_, timestamp)) = self.order.front() {
            if now_ms.saturating_sub(*timestamp) > self.ttl_ms {
                if let Some((key, _)) = self.order.pop_front() {
                    self.seen.remove(&key);
                }
            } else {
                break;
            }
        }
    }

    /// Check whether the key is already present after expiring old entries.
    pub fn contains(&mut self, key: ObservationKey, now_ms: u64) -> bool {
        self.expire(now_ms);
        self.seen.contains(&key)
    }

    /// Insert a key. The caller must have checked [`Self::contains`] under the same lock.
    pub fn insert(&mut self, key: ObservationKey, now_ms: u64) {
        self.expire(now_ms);
        if !self.seen.insert(key) {
            return;
        }
        self.order.push_back((key, now_ms));
        while self.order.len() > self.capacity {
            if let Some((old, _)) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
    }

    /// Convenience for callers that are not already serialized by a policy lock.
    pub fn check_and_insert(&mut self, key: ObservationKey, now_ms: u64) -> DedupeResult {
        if self.contains(key, now_ms) {
            DedupeResult::Duplicate
        } else {
            self.insert(key, now_ms);
            DedupeResult::New
        }
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_domain::capture::CaptureDirection;

    fn key(id: u64) -> ObservationKey {
        ObservationKey {
            source_epoch: 1,
            observation_id: id,
            direction: CaptureDirection::ClientToServer,
        }
    }

    #[test]
    fn duplicate_is_detected_within_ttl() {
        let mut window = DedupeWindow::new(16, 1000);
        assert_eq!(window.check_and_insert(key(1), 0), DedupeResult::New);
        assert_eq!(
            window.check_and_insert(key(1), 500),
            DedupeResult::Duplicate
        );
    }

    #[test]
    fn different_directions_are_not_duplicates() {
        let mut window = DedupeWindow::new(16, 1000);
        let mut other = key(1);
        other.direction = CaptureDirection::ServerToClient;
        assert_eq!(window.check_and_insert(key(1), 0), DedupeResult::New);
        assert_eq!(window.check_and_insert(other, 0), DedupeResult::New);
    }

    #[test]
    fn entry_expires_after_ttl() {
        let mut window = DedupeWindow::new(16, 1000);
        window.check_and_insert(key(1), 0);
        assert_eq!(
            window.check_and_insert(key(1), 1000),
            DedupeResult::Duplicate
        );
        assert_eq!(window.check_and_insert(key(1), 1001), DedupeResult::New);
    }

    #[test]
    fn capacity_evicts_oldest_entry() {
        let mut window = DedupeWindow::new(2, 60_000);
        window.check_and_insert(key(1), 0);
        window.check_and_insert(key(2), 1);
        window.check_and_insert(key(3), 2);
        assert_eq!(window.len(), 2);
        assert_eq!(window.check_and_insert(key(1), 3), DedupeResult::New);
    }
}
