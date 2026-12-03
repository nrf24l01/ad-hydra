//! Capture-aware traffic ingestion.
//!
//! Every telemetry event is validated and projected **independently** before the
//! batch transaction opens: one malformed event is counted as poison and can
//! never discard its healthy neighbours. Capture messages project into a single
//! latest-revision message row ([`projection`]) and are upserted with a producer
//! revision guard ([`super::repository::upsert_capture`]).

mod committed_ids;
pub(crate) mod consumer_probe;
pub(crate) mod probe_trace;
pub mod projection;
pub mod reorder;

pub(super) use committed_ids::CommittedLiveIds;

pub use super::repository::{DurableBatch, DurableOutcome, LossRow, UpsertOutcome, upsert_capture};
pub use projection::{ProjectedCapture, ProjectionError, TruncationFlags, project_capture, refit};
pub use reorder::{DEFAULT_MAX_BYTES, DEFAULT_MAX_EVENTS, ReorderOutcome, ReorderWindow};

use super::repository::{Row, convert};
use hydra_wire::v1::{self, event::Payload};

/// One event that passed per-event validation and is ready to be written.
pub(super) enum Prepared {
    /// A lifecycle, rule, loss or legacy parsed-message event.
    Legacy(Row),
    /// A capture message projected into a bounded latest-revision row.
    Capture(ProjectedCapture),
}

impl Prepared {
    /// Durable spool position, or 0 for a live-only event.
    pub(super) fn sequence(&self) -> u64 {
        match self {
            Self::Legacy(row) => row.sequence_ref().map_or(0, |(sequence, _)| sequence),
            Self::Capture(capture) => capture
                .row
                .get("capture_sequence")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
        }
    }

    /// Reject a replay of already-evicted data before it is written.
    pub(super) fn resurrects(
        &self,
        tx: &rusqlite::Transaction<'_>,
        epoch: &str,
    ) -> anyhow::Result<Option<super::repository::Resurrection>> {
        let (flow_id, service_id) = match self {
            Self::Legacy(row) => (row.flow_ref(), row.service_ref()),
            Self::Capture(capture) => (
                capture
                    .row
                    .get("flow_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default(),
                capture
                    .row
                    .get("service_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default(),
            ),
        };
        // Only a capture message carries a producer ordinal; a legacy parsed
        // message has none, so it is guarded by the sequence floor alone.
        let ordinal = match self {
            Self::Capture(capture) => capture
                .row
                .get("direction")
                .and_then(serde_json::Value::as_i64)
                .zip(
                    capture
                        .row
                        .get("ordinal")
                        .and_then(serde_json::Value::as_u64),
                ),
            Self::Legacy(_) => None,
        };
        super::repository::resurrects(tx, flow_id, service_id, self.sequence(), epoch, ordinal)
    }
}

/// Validate and project one event without touching the database.
///
/// `sequence` is the durable spool position for a durable-path event. The live
/// path passes `None`, and the row then carries no capture cursor at all — a
/// live-only event must never look replayable.
pub(super) fn prepare(event: v1::Event, sequence: Option<(u64, &str)>) -> anyhow::Result<Prepared> {
    match &event.payload {
        Some(Payload::Capture(message)) => {
            let mut projected = projection::project_capture(&event, message)?;
            if let Some((sequence, epoch)) = sequence {
                // The spool stamp is stored metadata, so it must be part of the
                // single measured budget. Stamping a row that `project_capture`
                // already filled to the cap would exceed the encoder's input cap
                // and fail the commit, wedging replay for every service.
                if let Some(row) = projected.row.as_object_mut() {
                    row.insert("capture_sequence".into(), sequence.into());
                    row.insert("spool_epoch_id".into(), epoch.into());
                }
                projection::refit(&mut projected.row, &mut projected.truncation)
                    .map_err(|error| anyhow::anyhow!("capture row cannot be stored: {error}"))?;
            }
            Ok(Prepared::Capture(projected))
        }
        _ => {
            let mut row = convert(event)?;
            row.set_sequence(sequence.map(|(sequence, epoch)| (sequence, epoch.to_owned())));
            Ok(Prepared::Legacy(row))
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
