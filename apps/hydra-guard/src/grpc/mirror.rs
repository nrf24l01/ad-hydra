//! Mirror control: snapshot apply and status over the real engine.
//!
//! The engine is owned by the mirror peer and is the **only** mirror
//! implementation in Guard. This module keeps the RPC surface small and honest:
//!
//! * a Core snapshot is converted by the shared `hydra_wire::mirror` functions,
//!   revalidated by the domain model and re-checked against Guard's local
//!   allowlist before it reaches the engine;
//! * the reported applied revision is the engine's, never the request's;
//! * a rejected snapshot keeps the previous applied policy and returns the typed
//!   error code, so Core can show `pending`/`error` rather than a fake success.

use crate::capture::mirroring::engine::{ApplyOutcome, MirrorEngine};
use crate::capture::mirroring::stats::MirrorHealth;
use hydra_wire::guard::{
    MirrorDestinationStatus, MirrorPolicyStatus, MirrorSnapshot, MirrorStatus,
};
use std::sync::Arc;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MirrorApplyError {
    pub code: &'static str,
    pub message: String,
}

impl MirrorApplyError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MirrorApply {
    Applied {
        revision: u64,
    },
    Unchanged {
        revision: u64,
    },
    Stale {
        revision: u64,
        applied_revision: u64,
    },
    Rejected(MirrorApplyError),
}

impl MirrorApply {
    pub fn applied(&self) -> bool {
        matches!(self, Self::Applied { .. } | Self::Unchanged { .. })
    }

    pub fn applied_revision(&self, current: u64) -> u64 {
        match self {
            Self::Applied { revision } | Self::Unchanged { revision } => *revision,
            Self::Stale { .. } | Self::Rejected(_) => current,
        }
    }
}

/// Apply one wire snapshot to the engine. The request revision must equal the
/// snapshot revision, so a client cannot label one snapshot with another
/// revision.
pub fn apply(
    engine: &MirrorEngine,
    request_revision: u64,
    snapshot: &MirrorSnapshot,
) -> MirrorApply {
    if request_revision == 0 || request_revision != snapshot.revision {
        return MirrorApply::Rejected(MirrorApplyError::new(
            "invalid_revision",
            "request revision must be at least 1 and equal the snapshot revision",
        ));
    }
    let domain = match hydra_wire::mirror::snapshot_from_wire(snapshot) {
        Ok(domain) => domain,
        Err(error) => {
            return MirrorApply::Rejected(MirrorApplyError::new(
                "invalid_snapshot",
                error.to_string(),
            ));
        }
    };
    // Revalidation against Guard's own trusted allowlist happens inside
    // `MirrorEngine::apply` with the engine's configured allowlist; a Core
    // snapshot can narrow approval but never widen it. This module never
    // bypasses that check.
    match engine.apply(Arc::new(domain)) {
        ApplyOutcome::Applied { revision, .. } => MirrorApply::Applied { revision },
        ApplyOutcome::Unchanged { revision } => MirrorApply::Unchanged { revision },
        ApplyOutcome::Stale {
            revision,
            applied_revision,
        } => MirrorApply::Stale {
            revision,
            applied_revision,
        },
        ApplyOutcome::Rejected { error, .. } => MirrorApply::Rejected(MirrorApplyError::new(
            error.code.as_str(),
            error.to_string(),
        )),
        ApplyOutcome::ShuttingDown => MirrorApply::Rejected(MirrorApplyError::new(
            "shutting_down",
            "guard is shutting down",
        )),
    }
}

/// Convert the engine's bounded status into the Guard wire status.
pub fn status(engine: &MirrorEngine) -> MirrorStatus {
    let status = engine.status();
    let policies = status
        .policies
        .iter()
        .map(|policy| MirrorPolicyStatus {
            id: policy.policy_id.clone(),
            enabled: policy.enabled,
            applied_revision: policy.applied_revision.unwrap_or(0),
            state: if policy.enabled {
                "applied".into()
            } else {
                "disabled".into()
            },
            queue_bytes: policy.queued_bytes,
            queue_records: policy.queued_records,
            emitted_records: policy.forwarded_records,
            emitted_bytes: policy.forwarded_bytes,
            dropped_records: policy.dropped_records,
            filtered_records: policy.filtered_records,
            last_error: policy.last_error.clone().unwrap_or_default(),
        })
        .collect();
    MirrorStatus {
        applied_revision: status.applied_revision,
        enabled: status.health != MirrorHealth::Disabled,
        policies,
        // Destination health is engine-internal and not exposed as fabricated
        // per-destination rows; the aggregate error below covers failure.
        destinations: Vec::<MirrorDestinationStatus>::new(),
        queue_bytes: status.queued_bytes,
        queue_records: status.queued_records,
        dropped_records: status.dropped_records,
        last_error: status
            .last_error
            .or(status.health_detail)
            .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests;
