//! Bounded Guard-owned raw-preview history.
//!
//! Core owns SQLite and the committed metadata; the producing data plane keeps
//! the bounded raw prefix that a Streams body view may request. This store is
//! deliberately independent of the mirror archive and of Core retention:
//!
//! * it is bounded by its own byte quota and TTL;
//! * ACK only advances a diagnostic floor and **does not erase** a preview that
//!   Core may still need to display;
//! * an evicted/expired/unknown message returns an explicit reason, never an
//!   empty success that could be mistaken for a zero-byte body.
//!
//! A zero-length UDP datagram is a real entry with `preview.len() == 0`, so the
//! reader distinguishes it from `NotFound`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use crate::flows::{Coverage, Direction};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryConfig {
    pub quota_bytes: u64,
    pub ttl_ms: u64,
    pub max_preview_bytes: usize,
    pub sample_max_bytes: usize,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            quota_bytes: 32 * 1024 * 1024,
            ttl_ms: 3_600_000,
            max_preview_bytes: crate::capture::MAX_PREVIEW_BYTES,
            sample_max_bytes: 4096,
        }
    }
}

impl HistoryConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.quota_bytes < 1024 * 1024 || self.quota_bytes > 256 * 1024 * 1024 {
            return Err("history quota must be 1 MiB..256 MiB".into());
        }
        if self.ttl_ms == 0 || self.ttl_ms > 24 * 60 * 60 * 1000 {
            return Err("history ttl must be 1 s..24 h".into());
        }
        if self.max_preview_bytes == 0 || self.max_preview_bytes > crate::capture::MAX_PREVIEW_BYTES
        {
            return Err("history preview must be 1..=128 bytes".into());
        }
        if self.sample_max_bytes == 0 || self.sample_max_bytes > 4096 {
            return Err("sample_max_bytes must be 1..=4096".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredPreview {
    pub message_id: String,
    pub flow_id: String,
    pub service_id: String,
    pub direction: Direction,
    pub ordinal: u32,
    pub prefix_len: u64,
    pub truncated_bytes: u32,
    pub coverage: Coverage,
    pub occurred_at_ms: u64,
    pub preview: Arc<[u8]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnavailableReason {
    NotFound,
    Expired,
    Evicted,
    QuotaRejected,
}

impl UnavailableReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "history_not_found",
            Self::Expired => "history_expired",
            Self::Evicted => "history_evicted",
            Self::QuotaRejected => "history_quota_rejected",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadOutcome {
    /// The stored preview, possibly cut to the caller's bound.
    ///
    /// `flow_id` and `generation` describe the *stored* observation, so a body
    /// reader can reject a message id from another flow and a generation that
    /// does not match the retained prefix instead of serving the wrong bytes.
    Found {
        preview: Arc<[u8]>,
        truncated_by_request: bool,
        flow_id: String,
        generation: u64,
    },
    Unavailable(UnavailableReason),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HistoryStats {
    pub entries: usize,
    pub bytes: u64,
    pub evicted: u64,
    pub expired: u64,
    pub rejected: u64,
    pub acked_through: u64,
}

struct Entry {
    preview: StoredPreview,
    bytes: u64,
    stored_at_ms: u64,
}

pub struct HistoryStore {
    config: HistoryConfig,
    entries: HashMap<String, Entry>,
    order: VecDeque<String>,
    evicted_ids: HashSet<String>,
    evicted_order: VecDeque<String>,
    bytes: u64,
    stats: HistoryStats,
}

impl HistoryStore {
    pub fn new(config: HistoryConfig) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            config,
            entries: HashMap::new(),
            order: VecDeque::new(),
            evicted_ids: HashSet::new(),
            evicted_order: VecDeque::new(),
            bytes: 0,
            stats: HistoryStats::default(),
        })
    }

    pub fn config(&self) -> &HistoryConfig {
        &self.config
    }

    pub fn stats(&self) -> HistoryStats {
        HistoryStats {
            entries: self.entries.len(),
            bytes: self.bytes,
            ..self.stats
        }
    }

    /// Insert or replace one preview. Replaying the same `message_id` is
    /// idempotent and never double-counts bytes.
    pub fn insert(&mut self, mut preview: StoredPreview, now_ms: u64) -> ReadOutcome {
        if preview.preview.len() > self.config.max_preview_bytes {
            let truncated: Arc<[u8]> = Arc::from(&preview.preview[..self.config.max_preview_bytes]);
            preview.preview = truncated;
        }
        let bytes = preview.preview.len() as u64;
        if bytes > self.config.quota_bytes {
            self.stats.rejected = self.stats.rejected.saturating_add(1);
            return ReadOutcome::Unavailable(UnavailableReason::QuotaRejected);
        }
        if let Some(existing) = self.entries.remove(&preview.message_id) {
            self.bytes = self.bytes.saturating_sub(existing.bytes);
            self.order.retain(|id| id != &preview.message_id);
        }
        while self.bytes.saturating_add(bytes) > self.config.quota_bytes {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(entry) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(entry.bytes);
                self.stats.evicted = self.stats.evicted.saturating_add(1);
                self.remember_evicted(oldest);
            }
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.order.push_back(preview.message_id.clone());
        let preview_id = preview.message_id.clone();
        let stored = preview.preview.clone();
        self.entries.insert(
            preview_id.clone(),
            Entry {
                preview,
                bytes,
                stored_at_ms: now_ms,
            },
        );
        ReadOutcome::Found {
            preview: stored,
            truncated_by_request: false,
            flow_id: self
                .entries
                .get(&preview_id)
                .map(|entry| entry.preview.flow_id.clone())
                .unwrap_or_default(),
            generation: self
                .entries
                .get(&preview_id)
                .map(|entry| entry.preview.prefix_len)
                .unwrap_or(0),
        }
    }

    /// Read at most `max_bytes` of the stored prefix. The caller's bound is
    /// always applied; `truncated_by_request` distinguishes a page limit from a
    /// capture truncation already recorded in `truncated_bytes`.
    pub fn read(&mut self, message_id: &str, max_bytes: usize, now_ms: u64) -> ReadOutcome {
        let Some((expired, stored_bytes, preview_len)) =
            self.entries.get(message_id).map(|entry| {
                (
                    now_ms.saturating_sub(entry.stored_at_ms) > self.config.ttl_ms,
                    entry.bytes,
                    entry.preview.preview.len(),
                )
            })
        else {
            return ReadOutcome::Unavailable(if self.evicted_ids.contains(message_id) {
                UnavailableReason::Evicted
            } else {
                UnavailableReason::NotFound
            });
        };
        if expired {
            self.entries.remove(message_id);
            self.order.retain(|id| id != message_id);
            self.bytes = self.bytes.saturating_sub(stored_bytes);
            self.stats.expired = self.stats.expired.saturating_add(1);
            return ReadOutcome::Unavailable(UnavailableReason::Expired);
        }
        let bound = max_bytes.min(self.config.sample_max_bytes);
        let truncated = preview_len > bound;
        let entry = self.entries.get(message_id).expect("entry checked above");
        let preview: Arc<[u8]> =
            Arc::from(&entry.preview.preview[..bound.min(entry.preview.preview.len())]);
        ReadOutcome::Found {
            preview,
            truncated_by_request: truncated,
            flow_id: entry.preview.flow_id.clone(),
            generation: entry.preview.prefix_len,
        }
    }

    fn remember_evicted(&mut self, id: String) {
        if self.evicted_ids.insert(id.clone()) {
            self.evicted_order.push_back(id);
            while self.evicted_order.len() > 1024 {
                if let Some(old) = self.evicted_order.pop_front() {
                    self.evicted_ids.remove(&old);
                }
            }
        }
    }

    /// ACK is diagnostic only. It never deletes a preview Core may still show;
    /// quota/TTL eviction is the only removal policy.
    pub fn acknowledge(&mut self, through_sequence: u64) {
        self.stats.acked_through = self.stats.acked_through.max(through_sequence);
    }

    /// Remove expired entries. Called from a control-path timer, never the
    /// packet path.
    pub fn evict_expired(&mut self, now_ms: u64) {
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| now_ms.saturating_sub(entry.stored_at_ms) > self.config.ttl_ms)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(entry) = self.entries.remove(&id) {
                self.bytes = self.bytes.saturating_sub(entry.bytes);
                self.stats.expired = self.stats.expired.saturating_add(1);
            }
        }
        self.order.retain(|id| self.entries.contains_key(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn preview(id: &str, bytes: &[u8]) -> StoredPreview {
        StoredPreview {
            message_id: id.into(),
            flow_id: "flow".into(),
            service_id: "svc".into(),
            direction: Direction::ClientToServer,
            ordinal: 0,
            prefix_len: bytes.len() as u64,
            truncated_bytes: 0,
            coverage: Coverage::CompleteForScope,
            occurred_at_ms: 1,
            preview: Arc::from(bytes),
        }
    }

    fn config() -> HistoryConfig {
        HistoryConfig {
            quota_bytes: 1024 * 1024,
            ttl_ms: 1000,
            max_preview_bytes: 128,
            sample_max_bytes: 4096,
        }
    }

    #[test]
    fn zero_length_preview_is_found_not_missing() {
        let mut store = HistoryStore::new(config()).unwrap();
        store.insert(preview("empty", &[]), 1);
        match store.read("empty", 4096, 2) {
            ReadOutcome::Found {
                preview,
                truncated_by_request,
                ..
            } => {
                assert!(preview.is_empty());
                assert!(!truncated_by_request);
            }
            other => panic!("expected found, got {other:?}"),
        }
        assert_eq!(
            store.read("absent", 4096, 2),
            ReadOutcome::Unavailable(UnavailableReason::NotFound)
        );
    }

    #[test]
    fn replaying_the_same_id_is_idempotent() {
        let mut store = HistoryStore::new(config()).unwrap();
        store.insert(preview("m1", b"hello"), 1);
        store.insert(preview("m1", b"hello"), 2);
        assert_eq!(store.stats().entries, 1);
        assert_eq!(store.stats().bytes, 5);
    }

    #[test]
    fn quota_evicts_oldest_and_reports_it() {
        let mut store = HistoryStore::new(HistoryConfig {
            quota_bytes: 1024 * 1024,
            ..config()
        })
        .unwrap();
        // Use a tiny quota directly to exercise eviction without a huge fixture.
        store.config.quota_bytes = 8;
        store.insert(preview("a", b"1234"), 1);
        store.insert(preview("b", b"5678"), 2);
        store.insert(preview("c", b"90ab"), 3);
        assert!(store.stats().evicted >= 1);
        assert_eq!(
            store.read("a", 4096, 4),
            ReadOutcome::Unavailable(UnavailableReason::Evicted)
        );
    }

    #[test]
    fn ack_does_not_erase_a_preview() {
        let mut store = HistoryStore::new(config()).unwrap();
        store.insert(preview("m1", b"PING"), 1);
        store.acknowledge(9);
        assert!(matches!(
            store.read("m1", 4096, 2),
            ReadOutcome::Found { .. }
        ));
        assert_eq!(store.stats().acked_through, 9);
    }

    #[test]
    fn ttl_expiry_is_explicit() {
        let mut store = HistoryStore::new(HistoryConfig {
            ttl_ms: 100,
            ..config()
        })
        .unwrap();
        store.insert(preview("m1", b"PING"), 1);
        assert_eq!(
            store.read("m1", 4096, 200),
            ReadOutcome::Unavailable(UnavailableReason::Expired)
        );
        assert_eq!(store.stats().expired, 1);
    }

    #[test]
    fn request_bound_truncates_without_losing_the_entry() {
        let mut store = HistoryStore::new(config()).unwrap();
        store.insert(preview("m1", &[7u8; 100]), 1);
        match store.read("m1", 10, 2) {
            ReadOutcome::Found {
                preview,
                truncated_by_request,
                ..
            } => {
                assert_eq!(preview.len(), 10);
                assert!(truncated_by_request);
            }
            other => panic!("expected found, got {other:?}"),
        }
        assert!(matches!(
            store.read("m1", 4096, 2),
            ReadOutcome::Found { .. }
        ));
    }

    #[test]
    fn oversized_single_preview_is_rejected() {
        let mut store = HistoryStore::new(HistoryConfig {
            quota_bytes: 1024 * 1024,
            ..config()
        })
        .unwrap();
        store.config.quota_bytes = 4;
        assert_eq!(
            store.insert(preview("m1", b"12345"), 1),
            ReadOutcome::Unavailable(UnavailableReason::QuotaRejected)
        );
        assert_eq!(store.stats().rejected, 1);
    }
}
