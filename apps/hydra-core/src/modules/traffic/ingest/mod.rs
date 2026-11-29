//! Capture-aware traffic ingestion.
//!
//! Every telemetry event is validated and projected **independently** before the
//! batch transaction opens: one malformed event is counted as poison and can
//! never discard its healthy neighbours. Capture messages project into a single
//! latest-revision message row ([`projection`]) and are upserted with a producer
//! revision guard ([`super::repository::upsert_capture`]).

pub mod projection;

pub use super::repository::{UpsertOutcome, upsert_capture};
pub use projection::{ProjectedCapture, ProjectionError, TruncationFlags, project_capture};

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
pub(super) fn prepare(event: v1::Event) -> anyhow::Result<Prepared> {
    match &event.payload {
        Some(Payload::Capture(message)) => {
            let projected = projection::project_capture(&event, message)?;
            Ok(Prepared::Capture(projected))
        }
        _ => Ok(Prepared::Legacy(convert(event)?)),
    }
}

#[cfg(test)]
mod tests;
