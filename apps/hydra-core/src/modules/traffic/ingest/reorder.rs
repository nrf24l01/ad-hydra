//! Bounded reorder window for the durable capture stream.
//!
//! The spool assigns contiguous sequences, but replay/tail handoff can deliver
//! them out of order. Core holds a bounded window and releases only the
//! contiguous run above the committed cursor. A gap is **never** inferred from
//! a higher sequence arriving: it is committed only when the spool proves the
//! range is absent (an explicit `EventLoss` with a sequence range, or an epoch
//! change).

use hydra_wire::v1;
use std::collections::BTreeMap;

/// Default window bounds (design §9.10: 256 events / 512 KiB).
pub const DEFAULT_MAX_EVENTS: usize = 256;
pub const DEFAULT_MAX_BYTES: usize = 512 * 1024;

/// What happened to one pushed event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReorderOutcome {
    /// The event is the next expected sequence: it is now the head of the run.
    Contiguous,
    /// The event is ahead of the cursor and was buffered.
    Held,
    /// The sequence was already released or is already buffered.
    Duplicate,
    /// The window is full; the caller must drop held events and count the loss.
    /// This is **not** evidence of a gap.
    Overflow,
}

/// One buffered event with its accounting weight.
struct Held {
    event: v1::Event,
    bytes: usize,
}

/// Bounded, order-preserving window of not-yet-committed events.
pub struct ReorderWindow {
    /// Next sequence the window considers "next"; only a drain moves it forward.
    floor: u64,
    max_events: usize,
    max_bytes: usize,
    bytes: usize,
    held: BTreeMap<u64, Held>,
}

impl ReorderWindow {
    /// `after_sequence` is the last committed sequence for the current epoch.
    pub fn new(after_sequence: u64, max_events: usize, max_bytes: usize) -> Self {
        Self {
            floor: after_sequence.saturating_add(1),
            max_events: max_events.max(1),
            max_bytes: max_bytes.max(1),
            bytes: 0,
            held: BTreeMap::new(),
        }
    }

    /// Buffer one event and classify it against the current floor.
    ///
    /// A non-duplicate event is always buffered, including the contiguous head,
    /// so [`Self::drain_contiguous`] can return the whole run in one ordered
    /// vector.
    pub fn push(&mut self, seq: u64, event: v1::Event) -> ReorderOutcome {
        if seq < self.floor || self.held.contains_key(&seq) {
            return ReorderOutcome::Duplicate;
        }
        let bytes = event_weight(&event);
        if self.held.len() >= self.max_events || self.bytes + bytes > self.max_bytes {
            return ReorderOutcome::Overflow;
        }
        self.bytes += bytes;
        self.held.insert(seq, Held { event, bytes });
        if seq == self.floor {
            ReorderOutcome::Contiguous
        } else {
            ReorderOutcome::Held
        }
    }

    /// Release every buffered event below `next_expected`, in sequence order, and
    /// advance the floor to it. `next_expected` is the caller's authoritative
    /// cursor, so the floor never moves backwards.
    pub fn drain_contiguous(&mut self, next_expected: u64) -> Vec<v1::Event> {
        let mut released = Vec::new();
        while let Some(seq) = self.held.keys().next().copied() {
            if seq >= next_expected {
                break;
            }
            if let Some(held) = self.held.remove(&seq) {
                self.bytes = self.bytes.saturating_sub(held.bytes);
                released.push(held.event);
            }
        }
        self.floor = self.floor.max(next_expected);
        released
    }

    /// Remove one buffered sequence, if present. Used to walk the contiguous run.
    pub fn take(&mut self, seq: u64) -> Option<v1::Event> {
        if seq < self.floor {
            return None;
        }
        let held = self.held.remove(&seq)?;
        self.bytes = self.bytes.saturating_sub(held.bytes);
        Some(held.event)
    }

    /// Take everything buffered so the caller can drop it and count the loss.
    /// The floor does not move: an overflow is not a gap.
    pub fn overflow(&mut self) -> Vec<v1::Event> {
        self.bytes = 0;
        std::mem::take(&mut self.held)
            .into_values()
            .map(|held| held.event)
            .collect()
    }

    /// Reset to a new epoch. Held events belong to the old epoch and are returned
    /// so the caller drops them explicitly instead of silently.
    pub fn reset(&mut self, after_sequence: u64) -> Vec<v1::Event> {
        self.floor = after_sequence.saturating_add(1);
        self.overflow()
    }

    pub fn held(&self) -> usize {
        self.held.len()
    }

    /// Events this window can still buffer before it would report `Overflow`.
    ///
    /// Callers that merge several ready batches into one commit use this so the
    /// merged batch fits the window instead of overflowing it on the first push.
    pub fn free_events(&self) -> usize {
        self.max_events.saturating_sub(self.held.len())
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn floor(&self) -> u64 {
        self.floor
    }
}

/// Conservative memory weight for one event. An upper bound on the bytes the
/// spool can carry, so the window's byte budget cannot be under-counted.
fn event_weight(event: &v1::Event) -> usize {
    use v1::event::Payload;
    let mut weight = 128
        + event.event_id.len()
        + event.service_id.len()
        + event.flow_id.len()
        + event.spool_epoch_id.len();
    match &event.payload {
        Some(Payload::Capture(capture)) => {
            weight += capture.preview.len() + capture.reason.len();
            weight += capture
                .headers
                .iter()
                .chain(capture.trailers.iter())
                .map(|header| header.name.len() + header.value.len() + 8)
                .sum::<usize>();
            if let Some(fields) = &capture.fields {
                weight += fields
                    .fields
                    .iter()
                    .map(|(name, value)| name.len() + 16 + value_weight(value))
                    .sum::<usize>();
            }
        }
        Some(Payload::Message(message)) => {
            weight += message.message_id.len()
                + message.protocol_id.len()
                + message.message_type.len()
                + message.sample_id.len();
            if let Some(fields) = &message.fields {
                weight += fields
                    .fields
                    .iter()
                    .map(|(name, value)| name.len() + 16 + value_weight(value))
                    .sum::<usize>();
            }
        }
        _ => {}
    }
    weight
}

fn value_weight(value: &v1::FieldValue) -> usize {
    use v1::field_value::Value as Wire;
    match &value.value {
        Some(Wire::StringValue(text)) => text.len(),
        Some(Wire::BytesValue(bytes)) => bytes.len(),
        Some(Wire::ObjectValue(object)) => object
            .fields
            .iter()
            .map(|(name, value)| name.len() + 16 + value_weight(value))
            .sum(),
        Some(Wire::ListValue(list)) => list.values.iter().map(value_weight).sum(),
        _ => 8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_wire::v1::event::Payload;

    fn event(seq: u64) -> v1::Event {
        v1::Event {
            event_id: format!("event-{seq}"),
            service_id: "svc".into(),
            flow_id: "flow".into(),
            capture_sequence: seq,
            spool_epoch_id: "epoch".into(),
            payload: Some(Payload::FlowClosed(v1::FlowClosed {
                reason: "eof".into(),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    fn sequences(events: &[v1::Event]) -> Vec<u64> {
        events.iter().map(|e| e.capture_sequence).collect()
    }

    #[test]
    fn out_of_order_is_held_and_a_gap_requires_spool_proof() {
        let mut window = ReorderWindow::new(0, DEFAULT_MAX_EVENTS, DEFAULT_MAX_BYTES);
        assert_eq!(window.push(2, event(2)), ReorderOutcome::Held);
        assert_eq!(window.push(1, event(1)), ReorderOutcome::Contiguous);
        // Nothing is released until the caller commits the contiguous run.
        assert_eq!(window.held(), 2);
        assert_eq!(sequences(&window.drain_contiguous(3)), vec![1, 2]);
        assert_eq!(window.floor(), 3);
        assert_eq!(window.held(), 0);
        // Sequence 3 was never observed, and the window never invents it.
        assert_eq!(window.take(3), None);
    }

    #[test]
    fn drain_releases_the_whole_run_in_order_whatever_the_arrival_order() {
        let mut window = ReorderWindow::new(0, DEFAULT_MAX_EVENTS, DEFAULT_MAX_BYTES);
        for seq in [4, 2, 3] {
            assert_eq!(window.push(seq, event(seq)), ReorderOutcome::Held);
        }
        assert_eq!(window.push(1, event(1)), ReorderOutcome::Contiguous);
        assert_eq!(sequences(&window.drain_contiguous(5)), vec![1, 2, 3, 4]);
        assert_eq!(window.floor(), 5);
        assert_eq!(window.held(), 0);
        assert_eq!(window.bytes(), 0);
    }

    #[test]
    fn take_walks_exactly_the_contiguous_run() {
        let mut window = ReorderWindow::new(7, DEFAULT_MAX_EVENTS, DEFAULT_MAX_BYTES);
        for seq in [8, 9, 11] {
            window.push(seq, event(seq));
        }
        // 10 is missing, so the walk stops at 9 and 11 stays held.
        assert_eq!(window.take(8).map(|e| e.capture_sequence), Some(8));
        assert_eq!(window.take(9).map(|e| e.capture_sequence), Some(9));
        assert_eq!(window.take(10), None);
        assert_eq!(window.held(), 1);
    }

    #[test]
    fn duplicates_and_old_sequences_are_not_buffered() {
        let mut window = ReorderWindow::new(5, DEFAULT_MAX_EVENTS, DEFAULT_MAX_BYTES);
        assert_eq!(window.push(3, event(3)), ReorderOutcome::Duplicate);
        assert_eq!(window.push(9, event(9)), ReorderOutcome::Held);
        assert_eq!(window.push(9, event(9)), ReorderOutcome::Duplicate);
        assert_eq!(window.held(), 1);
        // Draining below the floor never moves it backwards.
        assert!(window.drain_contiguous(1).is_empty());
        assert_eq!(window.floor(), 6);
        assert_eq!(window.take(3), None);
    }

    #[test]
    fn overflow_drops_held_events_without_moving_the_floor() {
        let mut window = ReorderWindow::new(0, 2, DEFAULT_MAX_BYTES);
        assert_eq!(window.push(2, event(2)), ReorderOutcome::Held);
        assert_eq!(window.push(3, event(3)), ReorderOutcome::Held);
        assert_eq!(window.push(4, event(4)), ReorderOutcome::Overflow);
        assert_eq!(sequences(&window.overflow()), vec![2, 3]);
        assert_eq!(window.held(), 0);
        // Overflow is not a gap: the floor still expects sequence 1.
        assert_eq!(window.floor(), 1);
    }

    #[test]
    fn byte_bound_is_enforced_independently_of_the_event_count() {
        // One event weighs more than 200 bytes, so two cannot both be held.
        let mut window = ReorderWindow::new(0, DEFAULT_MAX_EVENTS, 200);
        assert_eq!(window.push(2, event(2)), ReorderOutcome::Held);
        assert_eq!(window.push(3, event(3)), ReorderOutcome::Overflow);
        assert!(window.bytes() <= 200);
    }

    #[test]
    fn reset_returns_the_old_epochs_events() {
        let mut window = ReorderWindow::new(0, DEFAULT_MAX_EVENTS, DEFAULT_MAX_BYTES);
        assert_eq!(window.push(2, event(2)), ReorderOutcome::Held);
        assert_eq!(window.reset(100).len(), 1);
        assert_eq!(window.floor(), 101);
        assert_eq!(window.held(), 0);
    }

    #[test]
    fn capture_preview_and_fields_count_toward_the_weight() {
        let mut small = event(2);
        let mut large = event(3);
        for event in [&mut small, &mut large] {
            event.payload = Some(Payload::Capture(v1::CaptureMessage {
                message_id: "flow:2:1".into(),
                flow_id: "flow".into(),
                state: 3,
                ..Default::default()
            }));
        }
        if let Some(Payload::Capture(capture)) = &mut large.payload {
            capture.preview = vec![b'x'; 4096];
        }
        assert_eq!(event_weight(&large) - event_weight(&small), 4096);
    }
}
