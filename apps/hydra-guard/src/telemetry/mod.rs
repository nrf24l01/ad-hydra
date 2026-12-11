//! Bounded telemetry publication.
//!
//! The capture task hands ordered flow events to [`CapturePipeline`]. For each
//! event it builds the canonical wire envelope, admits it to the durable spool
//! **without awaiting**, keeps the bounded raw preview in Guard-owned history and
//! performs a best-effort nonblocking mirror enqueue. A full/slow/failed sink
//! can only drop that copy; it never blocks the capture path and never changes
//! the service response.

pub mod encode;
pub mod spool;

use crate::flows::{Coverage, Direction, FlowEvent, MessageEvent, Observation};
use crate::history::{HistoryStore, ReadOutcome, StoredPreview};
use crate::state::ids::DeterministicIdentity;
use crate::telemetry::encode::{ClockAnchor, event_for};
use hydra_capture::{AdmissionOutcome, CaptureSpool};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Why the mirror copy of one observation did not reach the mirror engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MirrorEnqueue {
    /// Mirror engine disabled (the default).
    Disabled,
    Filtered,
    Queued,
    Dropped,
}

/// Nonblocking mirror seam. The production adapter delegates to the Guard mirror
/// engine; tests use a recorder. The pipeline only ever calls this after the
/// event was **admitted** to the spool queue (`try_admit` returned `Admitted`),
/// which is queue admission, not an fsync. A refused admission is never mirrored
/// or stored as history, so a copy is never presented as a durable event Core did
/// not receive.
pub trait MirrorSink: Send + Sync {
    fn enqueue(&self, observation: Observation, message: &MessageEvent) -> MirrorEnqueue;
}

#[derive(Default)]
pub struct NullMirror;

impl MirrorSink for NullMirror {
    fn enqueue(&self, _observation: Observation, _message: &MessageEvent) -> MirrorEnqueue {
        MirrorEnqueue::Disabled
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PipelineStats {
    pub admitted: u64,
    pub dropped_admission: u64,
    pub oversize: u64,
    pub queued_full: u64,
    /// Refusals caused by account-lock contention (`AdmissionOutcome::Busy`).
    /// A distinct reason: it is a lost event, not a queue overflow.
    pub admission_busy: u64,
    pub quota_full: u64,
    pub history_stored: u64,
    pub history_rejected: u64,
    pub mirror_queued: u64,
    pub mirror_dropped: u64,
    pub events_without_payload: u64,
    pub dropped_flow_events: u64,
}

/// Result of publishing one ordered batch of flow events.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PublishReport {
    pub events: usize,
    pub admitted: usize,
    pub loss_events: usize,
}

pub struct CapturePipeline {
    identity: Arc<DeterministicIdentity>,
    anchor: ClockAnchor,
    spool: Arc<CaptureSpool>,
    history: Mutex<HistoryStore>,
    mirror: Arc<dyn MirrorSink>,
    producer_ordinal: AtomicU64,
    stats: Mutex<PipelineStats>,
    /// Maximum bytes of a retained/served prefix. The kernel ABI preview is
    /// fixed at 128; this bounds what Guard keeps and advertises to Core.
    preview_cap: usize,
    /// Optional rule evaluator. Set once Core applies a rule snapshot; when
    /// absent, publishing behaves exactly as before. Evaluation never blocks
    /// or drops publishing: it is diagnostic under OBSERVE.
    inspector: std::sync::Mutex<Option<Arc<crate::inspection::rules::RuleCoordinator>>>,
}

impl CapturePipeline {
    pub fn new(
        identity: Arc<DeterministicIdentity>,
        anchor: ClockAnchor,
        spool: Arc<CaptureSpool>,
        history: HistoryStore,
        mirror: Arc<dyn MirrorSink>,
        preview_cap: usize,
    ) -> Self {
        Self {
            identity,
            anchor,
            spool,
            history: Mutex::new(history),
            mirror,
            producer_ordinal: AtomicU64::new(0),
            stats: Mutex::new(PipelineStats::default()),
            preview_cap: preview_cap.clamp(1, crate::capture::MAX_PREVIEW_BYTES),
            inspector: std::sync::Mutex::new(None),
        }
    }

    /// Attach the rule coordinator once a rule snapshot is applied. Idempotent.
    pub fn set_inspector(&self, coordinator: Arc<crate::inspection::rules::RuleCoordinator>) {
        *self.inspector.lock().unwrap_or_else(|e| e.into_inner()) = Some(coordinator);
    }

    /// Diagnostic evaluation of one flow event. Only message events carry
    /// payload; everything else is skipped. Evaluation failure must never
    /// affect publishing, so all errors are swallowed into counters.
    fn inspect(&self, event: &FlowEvent, now_ms: u64) -> Vec<crate::inspection::rules::HitRecord> {
        let FlowEvent::Message(message) = event else {
            return Vec::new();
        };
        let inspector = self
            .inspector
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(coordinator) = inspector else {
            return Vec::new();
        };
        let mut fields = std::collections::BTreeMap::new();
        fields.insert(
            "raw.bytes".to_owned(),
            hydra_domain::FieldValue::Bytes(message.payload.to_vec()),
        );
        fields.insert(
            "raw.truncated".to_owned(),
            hydra_domain::FieldValue::Bool(message.truncated_bytes > 0),
        );
        fields.insert(
            "direction".to_owned(),
            hydra_domain::FieldValue::String(message.direction.as_str().to_owned()),
        );
        let context = hydra_domain::EvaluationContext {
            service_id: &message.service_id,
            transport: match message.key.transport {
                crate::flows::Transport::Tcp => hydra_domain::Transport::Tcp,
                crate::flows::Transport::Udp => hydra_domain::Transport::Udp,
            },
            fields: &fields,
            now_ms,
            safe_http: false,
        };
        coordinator.evaluate_message(&context)
    }

    pub fn spool(&self) -> &Arc<CaptureSpool> {
        &self.spool
    }

    /// The identity provider this pipeline was built with. The capture task must
    /// use the same provider so flow/message ids match the durable events.
    pub fn identity(&self) -> Arc<DeterministicIdentity> {
        self.identity.clone()
    }

    pub fn stats(&self) -> PipelineStats {
        *self.stats.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn history_stats(&self) -> crate::history::HistoryStats {
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stats()
    }

    /// Publish one flow event batch in stream order. The caller is the single
    /// capture task; this function never awaits and never performs I/O itself
    /// (the spool's writer thread does the fsync).
    pub fn publish(&self, events: &[FlowEvent], now_ms: u64) -> PublishReport {
        let mut report = PublishReport {
            events: events.len(),
            ..PublishReport::default()
        };
        // Per-message diagnostic records from evaluation, keyed by message id
        // and consumed by the encoder in the same pass.
        let mut message_hits: HashMap<String, Vec<crate::inspection::rules::HitRecord>> =
            HashMap::new();
        for event in events {
            let records = self.inspect(event, now_ms);
            if let FlowEvent::Message(message) = event
                && !records.is_empty()
            {
                message_hits.insert(message.message_id.clone(), records);
            }
        }
        for event in events {
            let ordinal = self.producer_ordinal.fetch_add(1, Ordering::Relaxed);
            let event_id = self.identity.source().event_id("flow", ordinal);
            let sequence = 0;
            let epoch = self.spool.epoch();
            let Some(wire) = event_for(
                event,
                &self.anchor,
                &event_id,
                epoch,
                sequence,
                self.preview_cap,
                &message_hits,
            ) else {
                let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
                stats.dropped_flow_events = stats.dropped_flow_events.saturating_add(1);
                continue;
            };
            let admitted = match self.spool.try_admit(wire) {
                AdmissionOutcome::Admitted => {
                    report.admitted += 1;
                    let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
                    stats.admitted = stats.admitted.saturating_add(1);
                    true
                }
                AdmissionOutcome::Oversize => {
                    let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
                    stats.oversize = stats.oversize.saturating_add(1);
                    stats.dropped_admission = stats.dropped_admission.saturating_add(1);
                    false
                }
                AdmissionOutcome::QueueFull => {
                    let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
                    stats.queued_full = stats.queued_full.saturating_add(1);
                    stats.dropped_admission = stats.dropped_admission.saturating_add(1);
                    false
                }
                AdmissionOutcome::Busy => {
                    // Account-lock contention: the event is lost exactly like a
                    // queue overflow, so it stays in `dropped_admission` and in
                    // the status loss map — under its own reason, never as a
                    // queue overflow.
                    let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
                    stats.admission_busy = stats.admission_busy.saturating_add(1);
                    stats.dropped_admission = stats.dropped_admission.saturating_add(1);
                    false
                }
                AdmissionOutcome::QuotaFull => {
                    let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
                    stats.quota_full = stats.quota_full.saturating_add(1);
                    stats.dropped_admission = stats.dropped_admission.saturating_add(1);
                    false
                }
            };
            if let FlowEvent::Loss(_) = event {
                report.loss_events += 1;
            }
            let FlowEvent::Message(message) = event else {
                self.stats
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .events_without_payload += 1;
                continue;
            };
            // History and mirror are copies of a *durable* event. A full spool
            // or an oversize event must not be served as a body or mirrored as
            // if Core had received it.
            if !admitted {
                continue;
            }
            self.store_history(message, now_ms);
            match self.mirror.enqueue(observation_for(message), message) {
                MirrorEnqueue::Queued => {
                    self.stats
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .mirror_queued += 1;
                }
                MirrorEnqueue::Dropped => {
                    self.stats
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .mirror_dropped += 1;
                }
                MirrorEnqueue::Disabled | MirrorEnqueue::Filtered => {}
            }
        }
        report
    }

    fn store_history(&self, message: &MessageEvent, now_ms: u64) {
        let retained: Arc<[u8]> =
            Arc::from(&message.payload[..message.payload.len().min(self.preview_cap)]);
        let preview = StoredPreview {
            message_id: message.message_id.clone(),
            flow_id: message.flow_id.clone(),
            service_id: message.service_id.clone(),
            direction: message.direction,
            ordinal: message.ordinal,
            // The retained/served prefix, not the original transport length.
            prefix_len: retained.len() as u64,
            truncated_bytes: message.truncated_bytes,
            coverage: message.coverage,
            occurred_at_ms: now_ms,
            preview: retained,
        };
        let mut history = self.history.lock().unwrap_or_else(|e| e.into_inner());
        match history.insert(preview, now_ms) {
            ReadOutcome::Found { .. } => {
                self.stats
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .history_stored += 1;
            }
            ReadOutcome::Unavailable(_) => {
                self.stats
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .history_rejected += 1;
            }
        }
    }

    pub fn acknowledge(&self, through_sequence: u64) {
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .acknowledge(through_sequence);
    }

    pub fn read_sample(&self, message_id: &str, max_bytes: usize, now_ms: u64) -> ReadOutcome {
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .read(message_id, max_bytes, now_ms)
    }

    pub fn evict_expired(&self, now_ms: u64) {
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evict_expired(now_ms);
    }
}

/// Build the normalized mirror observation. The pipeline performs this once;
/// the mirror engine never re-reads kernel data.
pub fn observation_for(message: &MessageEvent) -> Observation {
    let direction = match message.direction {
        Direction::ClientToServer => hydra_domain::capture::CaptureDirection::ClientToServer,
        Direction::ServerToClient => hydra_domain::capture::CaptureDirection::ServerToClient,
    };
    let _ = direction;
    Observation {
        key: message.key.clone(),
        direction: message.direction,
        service_id: message.service_id.clone(),
        tcp_flags: 0,
        seq: 0,
        payload: message.payload.clone(),
        payload_len: message.payload_len,
        truncated_bytes: message.truncated_bytes,
        timestamp_ns: message.occurred_at_ns,
        opaque: message.state == crate::flows::MessageState::Opaque,
    }
}

/// Aggregate coverage across both directions of one flow for status reporting.
pub fn flow_coverage(directions: impl IntoIterator<Item = Coverage>) -> Coverage {
    directions
        .into_iter()
        .fold(Coverage::CompleteForScope, Coverage::worst)
}

#[cfg(test)]
mod tests;
