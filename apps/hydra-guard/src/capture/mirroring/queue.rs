//! Per-policy bounded queue. Enqueue never waits for a worker or I/O.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};

use super::record::MirrorRecord;

/// Why a record was not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushError {
    RecordLimit,
    ByteLimit,
    Closed,
}

/// A bounded FIFO of encoded mirror records.
#[derive(Debug)]
pub struct PolicyQueue {
    inner: Mutex<QueueInner>,
}

#[derive(Debug)]
struct QueueInner {
    records: VecDeque<Arc<MirrorRecord>>,
    bytes: u64,
    max_records: u32,
    max_bytes: u64,
    closed: bool,
}

impl PolicyQueue {
    pub fn new(max_records: u32, max_bytes: u64) -> Self {
        Self {
            inner: Mutex::new(QueueInner {
                records: VecDeque::new(),
                bytes: 0,
                max_records,
                max_bytes,
                closed: false,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, QueueInner> {
        self.inner.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub fn try_push(&self, record: Arc<MirrorRecord>) -> Result<(), PushError> {
        let mut inner = self.lock();
        if inner.closed {
            return Err(PushError::Closed);
        }
        // Charge the retained heap weight, not only the encoded wire length, so a metadata-only
        // record does not understate its queue cost.
        let record_bytes = record.retained_len() as u64;
        if inner.records.len() >= inner.max_records as usize {
            return Err(PushError::RecordLimit);
        }
        if inner.bytes.saturating_add(record_bytes) > inner.max_bytes {
            return Err(PushError::ByteLimit);
        }
        inner.bytes += record_bytes;
        inner.records.push_back(record);
        Ok(())
    }

    pub fn pop(&self) -> Option<Arc<MirrorRecord>> {
        let mut inner = self.lock();
        let record = inner.records.pop_front()?;
        inner.bytes = inner.bytes.saturating_sub(record.retained_len() as u64);
        Some(record)
    }

    /// Current `(records, retained bytes)`. Retained bytes include the fixed per-record overhead.
    pub fn depth(&self) -> (u64, u64) {
        let inner = self.lock();
        (inner.records.len() as u64, inner.bytes)
    }

    /// Stop accepting and discard queued records.
    ///
    /// Returns `(records, retained_bytes, wire_bytes)`: `retained_bytes` is the queue memory gauge
    /// to release; `wire_bytes` is the sum of encoded record bytes lost, for the drop metric.
    pub fn close_and_clear(&self) -> (u64, u64, u64) {
        let mut inner = self.lock();
        inner.closed = true;
        let records = inner.records.len() as u64;
        let retained = inner.bytes;
        let wire = inner
            .records
            .iter()
            .map(|record| record.encoded_len() as u64)
            .sum();
        inner.records.clear();
        inner.bytes = 0;
        (records, retained, wire)
    }

    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_domain::Transport;
    use hydra_domain::capture::CaptureDirection;
    use hydra_domain::mirroring::{MirrorCompleteness, MirrorRedaction};

    fn record_with_payload(id: u64) -> Arc<MirrorRecord> {
        Arc::new(MirrorRecord {
            policy_id: "p1".into(),
            service_id: "svc".into(),
            instance_id: "guard-1".into(),
            source_epoch: 1,
            observation_id: id,
            direction: CaptureDirection::ClientToServer,
            transport: Transport::Tcp,
            local: "127.0.0.1:1".parse().unwrap(),
            remote: "127.0.0.1:2".parse().unwrap(),
            completeness: MirrorCompleteness::Complete,
            original_len: 0,
            captured_len: 0,
            payload_included: false,
            truncated: false,
            redaction: MirrorRedaction::MetadataOnly,
            payload: Arc::from(&[][..]),
            timestamp_ms: 0,
        })
    }

    #[test]
    fn record_limit_is_enforced_without_blocking() {
        let queue = PolicyQueue::new(2, 1024 * 1024);
        assert!(queue.try_push(record_with_payload(1)).is_ok());
        assert!(queue.try_push(record_with_payload(2)).is_ok());
        assert_eq!(
            queue.try_push(record_with_payload(3)).unwrap_err(),
            PushError::RecordLimit
        );
        assert_eq!(queue.depth().0, 2);
    }

    #[test]
    fn byte_limit_is_enforced() {
        let sample = record_with_payload(16);
        let one = sample.retained_len() as u64;
        let queue = PolicyQueue::new(100, one);
        assert!(queue.try_push(sample.clone()).is_ok());
        assert_eq!(queue.try_push(sample).unwrap_err(), PushError::ByteLimit);
        assert_eq!(queue.depth().1, one);
    }

    #[test]
    fn queue_charges_retained_weight_not_encoded_length() {
        // A metadata-only record encodes zero payload bytes but still has fixed overhead; the
        // budget must charge the retained weight.
        let sample = record_with_payload(1);
        assert!(sample.retained_len() > sample.encoded_len());
        let queue = PolicyQueue::new(100, sample.encoded_len() as u64);
        assert_eq!(queue.try_push(sample).unwrap_err(), PushError::ByteLimit);
    }

    #[test]
    fn pop_returns_fifo_and_releases_bytes() {
        let queue = PolicyQueue::new(10, 1024 * 1024);
        queue.try_push(record_with_payload(1)).unwrap();
        queue.try_push(record_with_payload(2)).unwrap();
        let first = queue.pop().unwrap();
        assert_eq!(first.observation_id, 1);
        assert_eq!(queue.depth().0, 1);
        let second = queue.pop().unwrap();
        assert_eq!(second.observation_id, 2);
        assert_eq!(queue.depth(), (0, 0));
        assert!(queue.pop().is_none());
    }

    #[test]
    fn close_and_clear_reports_exact_loss_and_refuses_new_records() {
        let queue = PolicyQueue::new(10, 1024 * 1024);
        let first = record_with_payload(1);
        let second = record_with_payload(2);
        let wire: u64 = first.encoded_len() as u64 + second.encoded_len() as u64;
        queue.try_push(first).unwrap();
        queue.try_push(second).unwrap();
        let before = queue.depth();
        let (records, retained, dropped_wire) = queue.close_and_clear();
        assert_eq!((records, retained), before);
        assert_eq!(dropped_wire, wire);
        assert!(queue.is_closed());
        assert_eq!(
            queue.try_push(record_with_payload(3)).unwrap_err(),
            PushError::Closed
        );
        assert_eq!(queue.depth(), (0, 0));
    }
}
