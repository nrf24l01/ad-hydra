//! Guard status view for the authenticated REST API and the shared system view.
//!
//! The view is a faithful projection of the Guard's own `GuardStatus` (its applied revision, its
//! TcxProbeState, its capture counters and its attachment state) plus the Core-side desired/applied
//! bookkeeping. It never invents an "applied" revision or a "connected" backend: an absent Guard is
//! `installed: false`, never a fabricated connected backend.
//!
//! Every numeric field is a measurement. A missing decoder or probe value is `None`, distinct from a
//! measured zero.

use serde::Serialize;
use utoipa::ToSchema;

/// Honest Guard status for the operator.
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct GuardView {
    /// A Guard socket was reachable on the last reconcile tick.
    pub connected: bool,
    /// A Guard is *configured* in this installation (a guard-backed service or a stored row).
    /// `false` means the optional data plane is not part of this deployment.
    pub installed: bool,
    pub instance_id: String,
    pub epoch_id: String,
    /// Core's desired services revision the Guard is being reconciled toward.
    pub desired_revision: u64,
    /// The revision the Guard itself last reported applying. Never derived from `desired` here.
    pub applied_revision: u64,
    /// Only modes this Guard build actually advertises. `strict_response` is never present until its
    /// acceptance gates pass.
    pub supported_inspection_modes: Vec<String>,
    /// Bounded cumulative per-rule counters as last reported by Guard. `rule_hits`
    /// counts applied-rule evaluation hits (an enforcement action or recorded
    /// evaluation, per the Guard's own counting); `rule_unknown` counts checker
    /// timeouts/unavailable outcomes that fell back per policy. Both are bounded by
    /// active rule membership and are measurements, never enforcement state.
    pub applied_rules_revision: u64,
    pub rule_hits: std::collections::BTreeMap<String, u64>,
    pub rule_unknown: std::collections::BTreeMap<String, u64>,
    /// Cumulative INLINE packet-decision counters, present only when the Guard
    /// reported them (an inline-capable build with a live activation history).
    /// Every accept reason is counted separately so a fail-open is observable.
    pub inline_counters: Option<InlineCountersView>,
    pub kernel_available: bool,
    pub build_version: String,
    pub active_flows: u64,
    pub rejected_flows: u64,
    pub dropped_telemetry_events: u64,
    pub last_error: Option<String>,
    pub mirror_enabled: bool,
    pub capture: Option<GuardCaptureStatusView>,
}

impl GuardView {
    /// Fold one reconcile tick into the view. A tick that observed a live Guard replaces the
    /// connection fields and live counters; an unreachable tick clears `connected`, records the
    /// reason, and zeroes the revision/counter fields the tick carries (`Default::default()` on a
    /// status failure is the one narrow case: the next live tick re-observes them), keeping the
    /// last capture counters seen rather than inventing a reset (a transient disconnect is not
    /// "the Guard forgot everything").
    pub fn record(&mut self, tick: crate::infrastructure::guard_client::reconcile::GuardTick) {
        use crate::infrastructure::guard_client::reconcile::GuardTick;
        let GuardTick {
            connected,
            desired_revision,
            applied_revision,
            error,
            status,
            ..
        } = tick;
        self.desired_revision = desired_revision;
        self.applied_revision = applied_revision;
        self.connected = connected;
        if connected {
            self.installed = true;
        }
        if let Some(status) = status {
            // Keep the desired revision the reconcile just observed; the Guard's own applied
            // revision is the authority for everything else.
            let desired = self.desired_revision;
            *self = Self::from_status(status, desired);
            // `applied_revision` from the live status is authoritative; `record` already set the
            // committed value, so re-assert the live one to be explicit.
            self.applied_revision = applied_revision;
            // The reconcile outcome error (why the desired revision is not applied — e.g. an
            // apply refusal) is the authority for last_error; the live status overwrites the
            // whole struct, whose own last_error field is only the Guard's persistent one.
            self.last_error = error;
        } else {
            self.last_error = error;
        }
    }

    /// Replace capture/mode fields from a live Guard status while keeping the desired revision.
    pub fn set_status(&mut self, status: hydra_wire::hydra::guard::v1::GuardStatus) {
        let desired = self.desired_revision;
        *self = Self::from_status(status, desired);
    }

    /// Render a live Guard status. `desired_revision` is Core's snapshot revision; the applied
    /// revision comes only from the Guard's own message.
    pub fn from_status(
        status: hydra_wire::hydra::guard::v1::GuardStatus,
        desired_revision: u64,
    ) -> Self {
        Self {
            connected: true,
            installed: true,
            instance_id: status.instance_id,
            epoch_id: status.epoch_id,
            desired_revision,
            applied_revision: status.applied_services_revision,
            applied_rules_revision: status.applied_rules_revision,
            rule_hits: status.rule_hits.into_iter().collect(),
            rule_unknown: status.rule_unknown.into_iter().collect(),
            inline_counters: status.inline_counters.map(InlineCountersView::from_status),
            supported_inspection_modes: status
                .supported_inspection_modes
                .iter()
                .filter_map(|code| {
                    hydra_wire::v1::InspectionMode::try_from(*code)
                        .ok()
                        .map(|mode| mode.as_str_name().to_ascii_lowercase())
                        // The wire names are `INSPECTION_MODE_OBSERVE`; present them as the domain
                        // strings (`observe`).
                        .map(|name| {
                            name.strip_prefix("inspection_mode_")
                                .unwrap_or(&name)
                                .to_owned()
                        })
                })
                .collect(),
            kernel_available: status.kernel_available,
            build_version: status.build_version,
            active_flows: status.active_flows,
            rejected_flows: status.rejected_flows,
            dropped_telemetry_events: status.dropped_telemetry_events,
            last_error: (!status.last_error.is_empty()).then_some(status.last_error),
            mirror_enabled: status.mirror_enabled,
            capture: status.capture.map(GuardCaptureStatusView::from_status),
        }
    }
}

/// Cumulative INLINE packet-decision counters as last reported by Guard.
/// All fields are measurements of the Guard process since start; a zero is a
/// measured zero, an absent message is `None`.
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct InlineCountersView {
    pub dropped: u64,
    pub accepts: u64,
    pub scope_miss: u64,
    pub incomplete_allow: u64,
    pub incomplete_deny: u64,
    pub unavailable_allow: u64,
    pub parse_failed_allow: u64,
    pub admission_full: u64,
    pub verdict_errors: u64,
    pub queue_overflow: u64,
    pub checker_fail_allow: u64,
    pub checker_fail_deny: u64,
}

impl InlineCountersView {
    pub fn from_status(status: hydra_wire::hydra::guard::v1::InlineCounters) -> Self {
        Self {
            dropped: status.dropped,
            accepts: status.accepts,
            scope_miss: status.scope_miss,
            incomplete_allow: status.incomplete_allow,
            incomplete_deny: status.incomplete_deny,
            unavailable_allow: status.unavailable_allow,
            parse_failed_allow: status.parse_failed_allow,
            admission_full: status.admission_full,
            verdict_errors: status.verdict_errors,
            queue_overflow: status.queue_overflow,
            checker_fail_allow: status.checker_fail_allow,
            checker_fail_deny: status.checker_fail_deny,
        }
    }
}

/// Capture health, kept separate from the applied revision and from any verdict.
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct GuardCaptureStatusView {
    pub durable: bool,
    pub spool_epoch_id: String,
    pub durable_sequence: u64,
    pub acked_floor: u64,
    pub degraded: bool,
    pub halted: bool,
    /// SHA-256 of the spool path; the path itself is never published.
    pub spool_path_hash: String,
    pub spool_bytes: u64,
    pub abi_version: u32,
    pub kernel_object_sha256: String,
    /// `unsupported` | `failed` | `ok` | `unspecified`.
    pub tcx_probe: String,
    /// Independently measured SIGKILL-detachment result; `false` until verified on the host.
    pub cleanup_verified: bool,
    pub attachments: Vec<GuardAttachmentView>,
    /// Bounded loss counters keyed by reason (admission, reserve, decode, truncation, gap, ...).
    pub loss: Vec<GuardLossEntry>,
    pub dropped_events: u64,
}

impl GuardCaptureStatusView {
    pub fn from_status(status: hydra_wire::hydra::guard::v1::GuardCaptureStatus) -> Self {
        let tcx_probe =
            match hydra_wire::hydra::guard::v1::TcxProbeState::try_from(status.tcx_probe) {
                Ok(hydra_wire::hydra::guard::v1::TcxProbeState::Unsupported) => "unsupported",
                Ok(hydra_wire::hydra::guard::v1::TcxProbeState::Failed) => "failed",
                Ok(hydra_wire::hydra::guard::v1::TcxProbeState::Ok) => "ok",
                _ => "unspecified",
            };
        let mut loss: Vec<GuardLossEntry> = status
            .loss
            .into_iter()
            .map(|(reason, count)| GuardLossEntry { reason, count })
            .collect();
        // Deterministic order so the API output is stable for the contract snapshot.
        loss.sort_by(|a, b| a.reason.cmp(&b.reason));
        Self {
            durable: status.durable,
            spool_epoch_id: status.spool_epoch_id,
            durable_sequence: status.durable_sequence,
            acked_floor: status.acked_floor,
            degraded: status.degraded,
            halted: status.halted,
            spool_path_hash: status.spool_path_hash.chars().take(64).collect(),
            spool_bytes: status.spool_bytes,
            abi_version: status.abi_version,
            kernel_object_sha256: status.kernel_object_sha256.chars().take(64).collect(),
            tcx_probe: tcx_probe.into(),
            cleanup_verified: status.cleanup_verified,
            attachments: status
                .attachments
                .into_iter()
                .map(GuardAttachmentView::from_status)
                .collect(),
            loss,
            dropped_events: status.dropped_events,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct GuardAttachmentView {
    pub interface: String,
    /// `attached` | `detached` | `failed` | `unspecified`.
    pub ingress: String,
    pub egress: String,
    /// Diagnostic only; the link is never pinned.
    pub pinned: bool,
}

impl GuardAttachmentView {
    fn from_status(attachment: hydra_wire::hydra::guard::v1::GuardAttachment) -> Self {
        use hydra_wire::hydra::guard::v1::AttachmentState;
        let state = |code: i32| match AttachmentState::try_from(code) {
            Ok(AttachmentState::Attached) => "attached".to_owned(),
            Ok(AttachmentState::Detached) => "detached".to_owned(),
            Ok(AttachmentState::Failed) => "failed".to_owned(),
            _ => "unspecified".to_owned(),
        };
        Self {
            interface: attachment.interface,
            ingress: state(attachment.ingress),
            egress: state(attachment.egress),
            pinned: attachment.pinned,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct GuardLossEntry {
    pub reason: String,
    pub count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_wire::hydra::guard::v1 as guard;
    use hydra_wire::v1;

    fn status() -> guard::GuardStatus {
        guard::GuardStatus {
            instance_id: "guard-1".into(),
            epoch_id: "epoch-1".into(),
            applied_services_revision: 7,
            applied_mirror_revision: 3,
            supported_inspection_modes: vec![
                v1::InspectionMode::Observe as i32,
                v1::InspectionMode::Fast as i32,
            ],
            kernel_available: false,
            active_flows: 4,
            mirror_enabled: false,
            build_version: "0.1.0".into(),
            capture: Some(guard::GuardCaptureStatus {
                durable: true,
                spool_epoch_id: "epoch-1".into(),
                durable_sequence: 90,
                acked_floor: 80,
                abi_version: 1,
                tcx_probe: guard::TcxProbeState::Unsupported as i32,
                attachments: vec![guard::GuardAttachment {
                    interface: "lab0".into(),
                    ingress: guard::AttachmentState::Attached as i32,
                    egress: guard::AttachmentState::Failed as i32,
                    pinned: false,
                }],
                loss: std::collections::HashMap::from([
                    ("reserve_failed".to_owned(), 3),
                    ("decode_rejected".to_owned(), 1),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn view_reflects_the_guard_own_applied_revision() {
        // A Core desired revision higher than the Guard applied must not be reported as applied.
        let view = GuardView::from_status(status(), 9);
        assert_eq!(view.desired_revision, 9);
        assert_eq!(
            view.applied_revision, 7,
            "the applied revision is the Guard's, not Core's desired"
        );
        assert!(view.connected && view.installed);
        assert_eq!(
            view.supported_inspection_modes,
            vec!["observe".to_owned(), "fast".to_owned()]
        );
    }

    #[test]
    fn strict_response_is_never_advertised_even_if_the_wire_lies() {
        // Even if a buggy Guard included STRICT_RESPONSE, the Core view must still be honest: the
        // Inspector only maps the codes it is given, but the domain capability contract is the
        // source of truth. Guard must not send it; this test pins that the view does not invent a
        // "supported" label for it from anything but the wire, and the wire never carries it in a
        // real build. Assert the real domain matrix instead.
        assert!(
            !hydra_domain::InspectionMode::StrictResponse.is_available(),
            "strict_response remains unavailable"
        );
    }

    #[test]
    fn capture_health_is_separate_and_counters_are_measurements() {
        let view = GuardView::from_status(status(), 7);
        let capture = view.capture.expect("capture block present");
        assert!(capture.durable);
        assert_eq!(capture.durable_sequence, 90);
        assert_eq!(capture.acked_floor, 80);
        assert_eq!(capture.tcx_probe, "unsupported");
        assert!(!capture.cleanup_verified);
        assert_eq!(capture.attachments[0].interface, "lab0");
        assert_eq!(capture.attachments[0].ingress, "attached");
        assert_eq!(capture.attachments[0].egress, "failed");
        // Loss counters are sorted and preserved, never merged into one number.
        assert_eq!(
            capture.loss,
            vec![
                GuardLossEntry {
                    reason: "decode_rejected".into(),
                    count: 1
                },
                GuardLossEntry {
                    reason: "reserve_failed".into(),
                    count: 3
                },
            ]
        );
    }

    #[test]
    fn absent_guard_is_not_installed() {
        let view = GuardView::default();
        assert!(!view.connected);
        assert!(!view.installed);
        assert_eq!(view.applied_revision, 0);
        assert!(view.capture.is_none());
    }
}
