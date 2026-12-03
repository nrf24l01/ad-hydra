//! Bounded FIFO membership cache for live Legacy event IDs that `Traffic::ingest`
//! actually committed. This is a performance filter, never an authority: the DB
//! `UNIQUE(event_id)` remains the durable dedup.

use std::{
    collections::{HashSet, VecDeque},
    sync::Arc,
};

/// Hard entry cap. Capacity-only FIFO with no TTL or global clock.
pub(crate) const COMMITTED_LIVE_IDS_CAPACITY: usize = 32_768;
/// The wire `event_id` bound already enforced by `convert`/`project_capture`.
const ID_MAX_BYTES: usize = 128;

/// Deterministic FIFO set of committed live event IDs.
///
/// One `Arc<str>` allocation is shared by the membership set and the eviction
/// queue, so a unique ID costs one payload plus two fat pointers. No payload is
/// retained.
pub(crate) struct CommittedLiveIds {
    set: HashSet<Arc<str>>,
    order: VecDeque<Arc<str>>,
    capacity: usize,
}

impl Default for CommittedLiveIds {
    fn default() -> Self {
        Self::new(COMMITTED_LIVE_IDS_CAPACITY)
    }
}

impl CommittedLiveIds {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// Membership by the full byte string. No parse, no truncation.
    pub(crate) fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    /// Record `id` as committed. Returns `false` when it was already known (the
    /// FIFO position is not refreshed) or when it is not cache-eligible.
    pub(crate) fn insert(&mut self, id: &str) -> bool {
        if id.is_empty() || id.len() > ID_MAX_BYTES {
            // Defensive only: `prepare` already bounded the key. An ineligible
            // ID falls back to the existing DB validation, never to a drop.
            return false;
        }
        if self.set.contains(id) {
            return false;
        }
        if self.order.len() >= self.capacity
            && let Some(evicted) = self.order.pop_front()
        {
            self.set.remove(&evicted);
        }
        let shared: Arc<str> = Arc::from(id);
        self.set.insert(shared.clone());
        self.order.push_back(shared);
        true
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn len(&self) -> usize {
        self.order.len()
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    /// Structural + payload accounting, not allocator RSS.
    ///
    /// Per unique ID: the `Arc<str>` allocation header plus payload. Plus one
    /// membership slot with its hashbrown control byte, and one queue slot.
    #[cfg(test)]
    pub(crate) fn estimated_bytes(&self) -> usize {
        let payload = self.order.iter().map(|id| id.len()).sum::<usize>();
        let arc_headers = self.order.len() * 2 * std::mem::size_of::<usize>();
        let set_slots = self.set.capacity() * (std::mem::size_of::<Arc<str>>() + 1);
        let queue_slots = self.order.capacity() * std::mem::size_of::<Arc<str>>();
        payload + arc_headers + set_slots + queue_slots
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committed_ids_contains_inserts_and_reports_new() {
        let mut cache = CommittedLiveIds::new(4);
        assert!(!cache.contains("a"));
        assert!(cache.insert("a"));
        assert!(cache.contains("a"));
        assert!(!cache.insert("a"), "re-insert is not new");
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn committed_ids_evicts_oldest_at_capacity() {
        let mut cache = CommittedLiveIds::new(2);
        cache.insert("a");
        cache.insert("b");
        cache.insert("c");
        assert!(!cache.contains("a"));
        assert!(cache.contains("b"));
        assert!(cache.contains("c"));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.capacity(), 2);
    }

    #[test]
    fn committed_ids_reinsert_preserves_fifo_order() {
        let mut cache = CommittedLiveIds::new(2);
        cache.insert("a");
        cache.insert("b");
        assert!(!cache.insert("a"));
        cache.insert("c");
        assert!(!cache.contains("a"), "re-insert must not refresh a");
        assert!(cache.contains("b"));
        assert!(cache.contains("c"));
    }

    #[test]
    fn committed_ids_preserves_full_length_ids() {
        let id = "x".repeat(128);
        let mut cache = CommittedLiveIds::new(2);
        assert!(cache.insert(&id));
        assert!(cache.contains(&id));
        assert!(!cache.contains(&"x".repeat(127)));
    }

    #[test]
    fn committed_ids_preserves_unicode_full_bytes() {
        // 64 x U+00E9 is 128 UTF-8 bytes, exactly the wire cap.
        let id = "é".repeat(64);
        assert_eq!(id.len(), 128);
        let mut cache = CommittedLiveIds::new(2);
        assert!(cache.insert(&id));
        assert!(cache.contains(&id));
        // 65 x U+00E9 is 130 bytes and is not cache-eligible.
        let oversize = "é".repeat(65);
        assert!(!cache.insert(&oversize));
        assert!(!cache.contains(&oversize));
    }

    #[test]
    fn committed_ids_rejects_empty_and_oversize_ids() {
        let mut cache = CommittedLiveIds::new(2);
        assert!(!cache.insert(""));
        assert!(!cache.insert(&"x".repeat(129)));
        assert_eq!(cache.len(), 0);
        assert!(!cache.contains(""));
        assert!(!cache.contains(&"x".repeat(129)));
    }

    #[test]
    fn committed_ids_estimated_bytes_is_bounded() {
        let mut cache = CommittedLiveIds::new(COMMITTED_LIVE_IDS_CAPACITY);
        for index in 0..COMMITTED_LIVE_IDS_CAPACITY {
            cache.insert(&format!("{index:08x}-0000-4000-8000-000000000000"));
        }
        assert_eq!(cache.len(), COMMITTED_LIVE_IDS_CAPACITY);
        let measured = cache.estimated_bytes();
        assert!(
            measured < 8 * 1024 * 1024,
            "typical measured {measured} bytes"
        );
        eprintln!("committed_ids typical estimated_bytes={measured}");
    }

    #[test]
    fn committed_ids_worst_case_bytes_is_bounded() {
        let mut cache = CommittedLiveIds::new(COMMITTED_LIVE_IDS_CAPACITY);
        for index in 0..COMMITTED_LIVE_IDS_CAPACITY {
            let id = format!("{index:032x}{index:096x}");
            assert_eq!(id.len(), 128);
            cache.insert(&id);
        }
        assert_eq!(cache.len(), COMMITTED_LIVE_IDS_CAPACITY);
        let measured = cache.estimated_bytes();
        assert!(
            measured < 12 * 1024 * 1024,
            "worst-case measured {measured} bytes"
        );
        eprintln!("committed_ids worst-case estimated_bytes={measured}");
    }
}
