//! Bounded accumulator for the durable capture consumer's live-only lane.
//!
//! A live-only event (`capture_sequence == 0`) is visible but not replayable: it
//! never advances the cursor and is never ACKed. Ingesting one event per call
//! therefore opens one FULL-sync transaction per event. This buffer groups a
//! contiguous live run inside **one delivered batch** and hands it to the
//! existing production [`Traffic::ingest`](crate::modules::traffic::Traffic::ingest)
//! batch path, so the transaction count is one per run instead of one per event.
//!
//! Bounds are the ones the existing path already supports:
//!
//! * at most `MAX_EVENTS_PER_COMMIT` events, the cap `ingest` itself enforces;
//! * at most [`MAX_LIVE_BATCH_BYTES`] of input-source weight, mirroring the
//!   repository's `MAX_BATCH_BYTES` (256 KiB) slack for one retention pass.
//!
//! No timer, channel, worker or queue is added. The buffer is drained inside the
//! delivered batch that carried the events, so it adds no waiting.

use hydra_wire::v1;

/// Input-source byte bound for one live flush.
///
/// This mirrors `repository::MAX_BATCH_BYTES` (256 KiB), the slack the single
/// retention pass in `ingest` already assumes. It is deliberately duplicated as a
/// private constant instead of widening the repository's API: the two bounds must
/// move together, and the implementation report records that coupling.
pub(super) const MAX_LIVE_BATCH_BYTES: usize = 256 * 1024;

/// A bounded, non-cloning accumulator of live-only events.
pub(super) struct LiveBatch {
    events: Vec<v1::Event>,
    /// Conservative input-source weight of `events`, using the same estimator as
    /// the reorder window. It is not an encoded-row size.
    bytes: usize,
    cap: usize,
    max_bytes: usize,
}

impl LiveBatch {
    /// `cap` is the existing event cap, never a new budget.
    pub(super) fn new(cap: usize) -> Self {
        Self {
            events: Vec::new(),
            bytes: 0,
            cap,
            max_bytes: MAX_LIVE_BATCH_BYTES,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Full when the event cap is reached or the byte bound is already met.
    ///
    /// A single event whose own weight exceeds the byte bound is still accepted
    /// into an empty buffer; `is_full` then reports true so it is flushed alone.
    /// That preserves today's per-event behaviour instead of dropping it.
    pub(super) fn is_full(&self) -> bool {
        self.events.len() >= self.cap || self.bytes >= self.max_bytes
    }

    /// Accept the event held in `slot`, or leave it there when the buffer must be
    /// flushed first.
    ///
    /// Returning `false` **without consuming** the event is what makes the
    /// oversize/single-event policy safe: the caller flushes and retries the same
    /// event. An empty slot is a no-op success. The event travels through a slot
    /// rather than a `Result` because `v1::Event` is a large value and a large
    /// `Err` variant is a clippy error.
    pub(super) fn try_push(&mut self, slot: &mut Option<v1::Event>) -> bool {
        let Some(event) = slot.as_ref() else {
            return true;
        };
        let cost = super::weight(event);
        if !self.events.is_empty()
            && (self.events.len() >= self.cap || self.bytes.saturating_add(cost) > self.max_bytes)
        {
            return false;
        }
        if let Some(event) = slot.take() {
            self.bytes = self.bytes.saturating_add(cost);
            self.events.push(event);
        }
        true
    }

    /// Move the accumulated events into the ingest call. No clone: the `Vec` is
    /// handed over and a fresh one is allocated lazily by the next push.
    pub(super) fn take(&mut self) -> Vec<v1::Event> {
        self.bytes = 0;
        std::mem::take(&mut self.events)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.events.len()
    }

    #[cfg(test)]
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }
}
