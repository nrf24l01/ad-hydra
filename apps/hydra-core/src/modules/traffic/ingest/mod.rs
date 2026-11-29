//! Capture-aware traffic ingestion.
//!
//! Every telemetry event is validated and projected **independently** before the
//! batch transaction opens: one malformed event is counted as poison and can
//! never discard its healthy neighbours. Capture messages project into a single
//! latest-revision message row ([`projection`]) and are upserted with a producer
//! revision guard ([`super::repository::upsert_capture`]).

pub mod projection;
pub mod reorder;

pub use super::repository::{DurableBatch, DurableOutcome, LossRow, UpsertOutcome, upsert_capture};
pub use projection::{ProjectedCapture, ProjectionError, TruncationFlags, project_capture};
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

/// Validate and project one event without touching the database.
///
/// `sequence` is the durable spool position for a durable-path event. The live
/// path passes `None`, and the row then carries no capture cursor at all — a
/// live-only event must never look replayable.
pub(super) fn prepare(event: v1::Event, sequence: Option<(u64, &str)>) -> anyhow::Result<Prepared> {
    match &event.payload {
        Some(Payload::Capture(message)) => {
            let mut projected = projection::project_capture(&event, message)?;
            if let Some((sequence, epoch)) = sequence
                && let Some(row) = projected.row.as_object_mut()
            {
                row.insert("capture_sequence".into(), sequence.into());
                row.insert("spool_epoch_id".into(), epoch.into());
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
mod tests;
