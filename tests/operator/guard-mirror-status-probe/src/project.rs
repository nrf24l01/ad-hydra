//! Project the three canonical Guard responses onto the small, sanitized
//! measurement schema.
//!
//! The projection is deliberately narrower than the wire messages:
//!
//! * it never emits a Guard `last_error` string, a spool path hash value, an
//!   attachment interface name or any free-form server text; a `last_error`
//!   becomes `present` + a fixed class + an optional OS errno + SHA-256 + length;
//! * it refuses a malformed, oversized or unexpected status instead of
//!   producing a made-up zero, a truncated list or a partial policy set;
//! * it brackets the `GetMirrorStatus` call with two `GetStatus` calls and fails
//!   closed if the Guard *identity* changed between them. The three RPCs are not
//!   an atomic snapshot; the bracket is a consistency label, not a transaction.
//!
//! # `success` is not a health verdict
//!
//! `success: true` means "the three read-only RPCs returned well-formed data and
//! the identity bracket was consistent". Capture health is reported separately:
//!
//! * a **halted** capture is a non-zero exit (`capture_halted`);
//! * a **degraded** capture, or a capture with recorded/incomplete loss, is a
//!   *valid counter measurement* with `capture_health.healthy = false`,
//!   `status = "unhealthy"` and `m3_gate.eligible_for_baseline = false`. It is
//!   never hidden and never silently labelled healthy, and it stays observable
//!   so an operator can measure an *expected* failure.
//!
//! Counter units are the product's own: `queue_bytes` is the retained queue
//! weight (`encoded wire bytes + 512` per queued record) and `emitted_bytes` is
//! wire bytes.

use crate::error::Category;
use hydra_wire::guard::{GuardCaptureStatus, GuardStatus, MirrorStatus, TcxProbeState};
use hydra_wire::v1::InspectionMode;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// One `last_error` reduced to non-secret metadata. The raw string is dropped.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LastError {
    pub present: bool,
    pub class: &'static str,
    pub os_error: Option<u32>,
    pub sha256: Option<String>,
    pub len: usize,
}

/// One bounded capture loss entry.
///
/// A recognised reason carries the fixed product code. An unrecognised reason
/// keeps its count but publishes only an opaque digest, so a hostile or broken
/// Guard cannot inject arbitrary text (or a secret) into the evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LossEntry {
    pub code: Option<&'static str>,
    pub code_sha256: Option<String>,
    pub count: u64,
    pub recognized: bool,
}

/// Context the projection needs from the transport/CLI.
pub struct Meta<'a> {
    pub socket_path: &'a str,
    pub sequence: u64,
    pub expect_instance: Option<&'a str>,
    pub expect_applied_revision: Option<u64>,
    pub expect_policy_ids: &'a [String],
    pub observed_at: String,
    pub timing: Timing,
    pub caller_euid: u32,
    pub probe_binary_sha256: Option<String>,
}

/// Monotonic timings of the three calls and the whole sample.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Timing {
    pub status_before_ms: u64,
    pub mirror_status_ms: u64,
    pub status_after_ms: u64,
    pub total_ms: u64,
}

/// The three responses, in call order.
#[derive(Clone, Debug)]
pub struct Sample {
    pub status_before: GuardStatus,
    pub mirror: MirrorStatus,
    pub status_after: GuardStatus,
}

/// The sanitized measurement. Field order is the documented JSON order.
#[derive(Debug, PartialEq, Serialize)]
pub struct Measurement {
    pub probe_protocol_version: &'static str,
    pub schema: &'static str,
    pub success: bool,
    /// `healthy` or `unhealthy`. Independent of `success`: an unhealthy sample
    /// is still a valid counter measurement.
    pub status: &'static str,
    pub sequence: u64,
    pub observed_at: String,
    pub caller_euid: u32,
    pub peer_euid: u32,
    pub peer_euid_source: &'static str,
    pub allowed_core_uid: u32,
    pub least_privilege_claim: bool,
    pub request_socket_path: String,
    pub rpc: RpcReport,
    pub timing: TimingReport,
    pub provenance: Provenance,
    pub expect: ExpectReport,
    pub bracket: Bracket,
    pub capture_health: CaptureHealth,
    pub m3_gate: M3Gate,
    pub mirror: MirrorReport,
    pub interpretation: Interpretation,
    pub units: Units,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct RpcReport {
    pub calls: Vec<&'static str>,
    pub status: &'static str,
    pub code: i32,
    pub category: &'static str,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct TimingReport {
    pub status_before_ms: u64,
    pub mirror_status_ms: u64,
    pub status_after_ms: u64,
    pub total_ms: u64,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Provenance {
    pub job: &'static str,
    pub source: &'static str,
    pub probe_binary_sha256: Option<String>,
    pub guard_build_version: String,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct ExpectReport {
    pub instance: Option<String>,
    pub instance_match: Option<bool>,
    pub applied_revision: Option<u64>,
    pub applied_revision_match: Option<bool>,
    pub policy_ids: Vec<String>,
    pub policy_ids_match: Option<bool>,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Bracket {
    pub consistent: bool,
    pub before: Identity,
    pub after: Identity,
    pub capture_advanced: CaptureAdvanced,
}

/// The identity bracket. The leading fields are *identity*: a change fails the
/// sample. The capture counters legitimately advance during a live sample and
/// are recorded, not treated as instability.
#[derive(Debug, PartialEq, Serialize)]
pub struct Identity {
    pub instance_id: String,
    pub epoch_id: String,
    pub epoch_present: bool,
    pub spool_epoch_id: String,
    pub kernel_object_sha256: String,
    pub kernel_available: bool,
    pub mode: &'static str,
    pub supported_inspection_modes: Vec<&'static str>,
    pub applied_services_revision: u64,
    pub applied_mirror_revision: u64,
    pub mirror_enabled: bool,
    pub capture_durable: bool,
    pub build_version: String,
    pub spool_bytes: u64,
    pub dropped_events: u64,
    pub durable_sequence: u64,
    /// The remaining `GuardCaptureStatus` fields: health, ACK watermark,
    /// ABI/kernel detail and the bounded loss map.
    pub capture: CaptureSnapshot,
}

/// The capture fields that are not already carried at identity level. Together
/// the two objects project every `GuardCaptureStatus` field (see README §5.5).
#[derive(Debug, PartialEq, Serialize)]
pub struct CaptureSnapshot {
    pub halted: bool,
    pub degraded: bool,
    pub acked_floor: u64,
    /// `acked_floor <= durable_sequence` as read. The Guard reads the two from
    /// separate `spool.status()` calls, so a false value is an observed
    /// non-atomic read, not a client error; it is recorded, never "corrected".
    pub ack_within_durable: bool,
    pub abi_version: u32,
    pub tcx_probe: &'static str,
    pub cleanup_verified: bool,
    pub spool_path_hash_present: bool,
    pub attachment_count: usize,
    pub loss: Vec<LossEntry>,
    pub loss_count: usize,
    pub loss_truncated: bool,
    pub loss_omitted_count: usize,
    pub loss_recognized_count: usize,
    pub loss_unrecognized_count: usize,
    pub completeness: &'static str,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct CaptureAdvanced {
    pub spool_bytes_before: u64,
    pub spool_bytes_after: u64,
    pub spool_bytes_increased: bool,
    pub dropped_events_before: u64,
    pub dropped_events_after: u64,
    pub dropped_events_increased: bool,
    pub durable_sequence_before: u64,
    pub durable_sequence_after: u64,
    pub durable_sequence_increased: bool,
    /// Number of loss *reasons* present on each side. Counts are never summed:
    /// the two maps are separate observations and `dropped_events` is a
    /// different aggregate.
    pub loss_entries_before: usize,
    pub loss_entries_after: usize,
    pub loss_entries_increased: bool,
}

/// The explicit capture-health verdict. `healthy` is a derived classification,
/// not a measurement: it is `!halted && !degraded && no recorded loss && the
/// loss map is complete`.
#[derive(Debug, PartialEq, Serialize)]
pub struct CaptureHealth {
    pub healthy: bool,
    /// `healthy` | `degraded` | `incomplete` | `halted`.
    pub health: &'static str,
    /// Loss-map completeness: `complete_for_scope` | `partial`.
    pub completeness: &'static str,
    /// Fixed reason codes for an unhealthy classification, sorted.
    pub reasons: Vec<&'static str>,
    pub halted: bool,
    pub degraded: bool,
    pub loss_entries: usize,
    pub loss_truncated: bool,
    pub loss_omitted_count: usize,
    pub loss_unrecognized_count: usize,
    pub ack_within_durable_before: bool,
    pub ack_within_durable_after: bool,
}

/// The future M3 gate contract. This probe never decides a saturation verdict;
/// it states whether a sample is eligible as a *baseline* input.
#[derive(Debug, PartialEq, Serialize)]
pub struct M3Gate {
    pub eligible_for_baseline: bool,
    pub reasons: Vec<&'static str>,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct MirrorReport {
    pub applied_revision: u64,
    pub enabled: bool,
    pub no_engine: bool,
    pub queue_bytes: u64,
    pub queue_records: u64,
    pub dropped_records: u64,
    pub policy_count: usize,
    pub policies: Vec<PolicyReport>,
    pub destinations: Vec<DestinationReport>,
    pub destinations_note: &'static str,
    pub reason_counts_unavailable: bool,
    pub consistency: Consistency,
    pub last_error_present: bool,
    pub last_error_class: &'static str,
    pub last_error_os_error: Option<u32>,
    pub last_error_sha256: Option<String>,
    pub last_error_len: usize,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct PolicyReport {
    pub id: String,
    pub enabled: bool,
    pub applied_revision: u64,
    pub state: String,
    pub queue_bytes: u64,
    pub queue_records: u64,
    pub emitted_records: u64,
    pub emitted_bytes: u64,
    pub dropped_records: u64,
    pub filtered_records: u64,
    pub last_error_present: bool,
    pub last_error_class: &'static str,
    pub last_error_os_error: Option<u32>,
    pub last_error_sha256: Option<String>,
    pub last_error_len: usize,
}

/// Guard never publishes per-destination health; the vector is always empty and
/// this type is never instantiated.
#[derive(Debug, PartialEq, Serialize)]
pub struct DestinationReport {}

#[derive(Debug, PartialEq, Serialize)]
pub struct Consistency {
    pub mirror_revision_matches_status_before: bool,
    pub mirror_revision_matches_status_after: bool,
    pub mirror_enabled_matches_status: bool,
    pub atomic_snapshot: bool,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Interpretation {
    pub snapshot: &'static str,
    pub policy_counters: &'static str,
    pub global_dropped_records: &'static str,
    pub destinations: &'static str,
    pub reason_counts: &'static str,
    pub capture_loss_aggregation: &'static str,
    pub success_semantics: &'static str,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Units {
    pub timing: &'static str,
    pub mirror: MirrorUnits,
    pub capture: CaptureUnits,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct MirrorUnits {
    pub applied_revision: &'static str,
    pub queue_bytes: &'static str,
    pub queue_records: &'static str,
    pub emitted_records: &'static str,
    pub emitted_bytes: &'static str,
    pub dropped_records: &'static str,
    pub filtered_records: &'static str,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct CaptureUnits {
    pub spool_bytes: &'static str,
    pub dropped_events: &'static str,
    pub durable_sequence: &'static str,
    pub acked_floor: &'static str,
    pub loss: &'static str,
}

/// A projection refusal. The category decides whether it is a malformed status,
/// an unsupported capability advertisement, a capture-health failure, a
/// target-pin mismatch or an unstable identity bracket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectError {
    MissingCapture,
    MissingInstance,
    OversizedInstance,
    BadInstance,
    EpochNotUuid,
    EpochDisagreement,
    UnknownMode,
    UnsupportedMode,
    CapabilityAdvertisementInvalid,
    MissingKernelDigest,
    BadKernelDigest,
    KernelRejected,
    KernelLoadFailed,
    TooManyPolicies,
    DuplicatePolicyId,
    BadPolicyId,
    UnknownPolicyState,
    UnexpectedDestinations,
    BadBuildVersion,
    BadProbeDigest,
    LastErrorOversized,
    TooManyAttachments,
    ExpectedInstanceMismatch,
    ExpectedRevisionMismatch,
    ExpectedPolicyMissing,
    ExpectedPolicyUnexpected,
    IdentityInstanceChanged,
    IdentityEpochChanged,
    IdentityKernelDigestChanged,
    IdentityKernelAvailabilityChanged,
    IdentityModeChanged,
    IdentityServicesRevisionChanged,
    IdentityMirrorRevisionChanged,
    IdentityMirrorEnabledChanged,
    IdentityBuildVersionChanged,
    IdentityCaptureDurabilityChanged,
    IdentityCaptureHealthChanged,
    CaptureHalted,
}

impl ProjectError {
    pub fn code(self) -> &'static str {
        match self {
            Self::MissingCapture => "status_missing_capture",
            Self::MissingInstance => "status_missing_instance",
            Self::OversizedInstance => "status_instance_oversized",
            Self::BadInstance => "status_bad_instance",
            Self::EpochNotUuid => "status_epoch_not_uuid",
            Self::EpochDisagreement => "status_epoch_disagreement",
            Self::UnknownMode => "status_unknown_mode",
            Self::UnsupportedMode => "status_unsupported_mode",
            Self::CapabilityAdvertisementInvalid => "status_capability_advertisement_invalid",
            Self::MissingKernelDigest => "status_missing_kernel_digest",
            Self::BadKernelDigest => "status_bad_kernel_digest",
            Self::KernelRejected => "status_kernel_rejected",
            Self::KernelLoadFailed => "status_kernel_load_failed",
            Self::TooManyPolicies => "status_too_many_policies",
            Self::DuplicatePolicyId => "status_duplicate_policy_id",
            Self::BadPolicyId => "status_bad_policy_id",
            Self::UnknownPolicyState => "status_unknown_policy_state",
            Self::UnexpectedDestinations => "status_unexpected_destinations",
            Self::BadBuildVersion => "status_bad_build_version",
            Self::BadProbeDigest => "probe_digest_invalid",
            Self::LastErrorOversized => "status_last_error_oversized",
            Self::TooManyAttachments => "status_too_many_attachments",
            Self::ExpectedInstanceMismatch => "expected_instance_mismatch",
            Self::ExpectedRevisionMismatch => "expected_revision_mismatch",
            Self::ExpectedPolicyMissing => "expected_policy_missing",
            Self::ExpectedPolicyUnexpected => "expected_policy_unexpected",
            Self::IdentityInstanceChanged => "identity_instance_changed",
            Self::IdentityEpochChanged => "identity_epoch_changed",
            Self::IdentityKernelDigestChanged => "identity_kernel_digest_changed",
            Self::IdentityKernelAvailabilityChanged => "identity_kernel_availability_changed",
            Self::IdentityModeChanged => "identity_mode_changed",
            Self::IdentityServicesRevisionChanged => "identity_services_revision_changed",
            Self::IdentityMirrorRevisionChanged => "identity_mirror_revision_changed",
            Self::IdentityMirrorEnabledChanged => "identity_mirror_enabled_changed",
            Self::IdentityBuildVersionChanged => "identity_build_version_changed",
            Self::IdentityCaptureDurabilityChanged => "identity_capture_durability_changed",
            Self::IdentityCaptureHealthChanged => "identity_capture_health_changed",
            Self::CaptureHalted => "capture_halted",
        }
    }

    pub fn category(self) -> Category {
        match self {
            Self::ExpectedInstanceMismatch
            | Self::ExpectedRevisionMismatch
            | Self::ExpectedPolicyMissing
            | Self::ExpectedPolicyUnexpected => Category::Expectation,
            Self::CaptureHalted => Category::Capture,
            Self::IdentityInstanceChanged
            | Self::IdentityEpochChanged
            | Self::IdentityKernelDigestChanged
            | Self::IdentityKernelAvailabilityChanged
            | Self::IdentityModeChanged
            | Self::IdentityServicesRevisionChanged
            | Self::IdentityMirrorRevisionChanged
            | Self::IdentityMirrorEnabledChanged
            | Self::IdentityBuildVersionChanged
            | Self::IdentityCaptureDurabilityChanged
            | Self::IdentityCaptureHealthChanged => Category::Bracket,
            Self::BadProbeDigest => Category::Internal,
            _ => Category::Status,
        }
    }
}

/// Project and validate the three responses.
pub fn project(sample: &Sample, meta: Meta<'_>) -> Result<Measurement, ProjectError> {
    let before = identity(&sample.status_before)?;
    let after = identity(&sample.status_after)?;

    // A halted capture is never a usable measurement. Checked before the
    // bracket so the operator gets the specific code, not a drift code.
    if before.capture.halted || after.capture.halted {
        return Err(ProjectError::CaptureHalted);
    }
    if let Some(error) = bracket_error(&before, &after) {
        return Err(error);
    }

    let capture_advanced = CaptureAdvanced {
        spool_bytes_before: before.spool_bytes,
        spool_bytes_after: after.spool_bytes,
        spool_bytes_increased: after.spool_bytes > before.spool_bytes,
        dropped_events_before: before.dropped_events,
        dropped_events_after: after.dropped_events,
        dropped_events_increased: after.dropped_events > before.dropped_events,
        durable_sequence_before: before.durable_sequence,
        durable_sequence_after: after.durable_sequence,
        durable_sequence_increased: after.durable_sequence > before.durable_sequence,
        loss_entries_before: before.capture.loss_count,
        loss_entries_after: after.capture.loss_count,
        loss_entries_increased: after.capture.loss_count > before.capture.loss_count,
    };

    let capture_health = capture_health(&before, &after);
    let m3_gate = M3Gate {
        // A clean baseline needs a healthy capture *and* no observed
        // inconsistency, so the full reason list gates it.
        eligible_for_baseline: capture_health.reasons.is_empty(),
        reasons: capture_health.reasons.clone(),
    };
    let status = if capture_health.healthy {
        "healthy"
    } else {
        "unhealthy"
    };

    if let Some(digest) = &meta.probe_binary_sha256
        && !is_sha256_hex(digest)
    {
        return Err(ProjectError::BadProbeDigest);
    }

    // Mirror policies. The list is refused at the product maximum, never
    // truncated.
    if sample.mirror.policies.len() > crate::MAX_POLICIES {
        return Err(ProjectError::TooManyPolicies);
    }
    if !sample.mirror.destinations.is_empty() {
        // Per-destination health is engine-internal and is not part of this
        // probe's honest surface; an unexpected row is a failed measurement.
        return Err(ProjectError::UnexpectedDestinations);
    }
    let mut policies = Vec::with_capacity(sample.mirror.policies.len());
    let mut seen: Vec<&str> = Vec::with_capacity(sample.mirror.policies.len());
    for policy in &sample.mirror.policies {
        if policy.id.is_empty()
            || policy.id.len() > crate::MAX_POLICY_ID_BYTES
            || !policy.id.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
            })
        {
            return Err(ProjectError::BadPolicyId);
        }
        if seen.contains(&policy.id.as_str()) {
            return Err(ProjectError::DuplicatePolicyId);
        }
        seen.push(policy.id.as_str());
        let state = match policy.state.as_str() {
            "applied" | "pending" | "error" | "disabled" => policy.state.clone(),
            _ => return Err(ProjectError::UnknownPolicyState),
        };
        let last_error = classify_last_error(&policy.last_error)?;
        policies.push(PolicyReport {
            id: policy.id.clone(),
            enabled: policy.enabled,
            applied_revision: policy.applied_revision,
            state,
            queue_bytes: policy.queue_bytes,
            queue_records: policy.queue_records,
            emitted_records: policy.emitted_records,
            emitted_bytes: policy.emitted_bytes,
            dropped_records: policy.dropped_records,
            filtered_records: policy.filtered_records,
            last_error_present: last_error.present,
            last_error_class: last_error.class,
            last_error_os_error: last_error.os_error,
            last_error_sha256: last_error.sha256,
            last_error_len: last_error.len,
        });
    }

    // Expectations are checked against the *before* status / mirror status. A
    // mismatch is a refusal, never a measurement with a false zero.
    let expect_instance = meta.expect_instance.map(str::to_string);
    let instance_match = match meta.expect_instance {
        Some(expected) => {
            if expected != sample.status_before.instance_id {
                return Err(ProjectError::ExpectedInstanceMismatch);
            }
            Some(true)
        }
        None => None,
    };
    let applied_revision_match = match meta.expect_applied_revision {
        Some(expected) => {
            if expected != sample.mirror.applied_revision {
                return Err(ProjectError::ExpectedRevisionMismatch);
            }
            Some(true)
        }
        None => None,
    };
    let policy_ids_match = if meta.expect_policy_ids.is_empty() {
        None
    } else {
        for expected in meta.expect_policy_ids {
            if !seen.contains(&expected.as_str()) {
                return Err(ProjectError::ExpectedPolicyMissing);
            }
        }
        for observed in &seen {
            if !meta.expect_policy_ids.iter().any(|id| id == observed) {
                return Err(ProjectError::ExpectedPolicyUnexpected);
            }
        }
        Some(true)
    };

    let last_error = classify_last_error(&sample.mirror.last_error)?;
    let enabled = sample.mirror.enabled;
    let no_engine =
        sample.mirror.applied_revision == 0 && !enabled && sample.mirror.policies.is_empty();
    // Computed before `before`/`after` move into the bracket.
    let consistency = Consistency {
        mirror_revision_matches_status_before: sample.mirror.applied_revision
            == before.applied_mirror_revision,
        mirror_revision_matches_status_after: sample.mirror.applied_revision
            == after.applied_mirror_revision,
        mirror_enabled_matches_status: enabled == before.mirror_enabled
            && enabled == after.mirror_enabled,
        atomic_snapshot: false,
    };

    Ok(Measurement {
        probe_protocol_version: crate::PROTOCOL_VERSION,
        schema: crate::SCHEMA_ID,
        success: true,
        status,
        sequence: meta.sequence,
        observed_at: meta.observed_at,
        caller_euid: meta.caller_euid,
        // This is the probe's own effective uid, i.e. the identity the Guard's
        // SO_PEERCRED check compares against `allowed_core_uid`. It is NOT an
        // independent SO_PEERCRED measurement and not a server-side value.
        peer_euid: meta.caller_euid,
        peer_euid_source: "caller_euid_not_so_peercred",
        allowed_core_uid: crate::ALLOWED_CORE_UID,
        least_privilege_claim: false,
        request_socket_path: meta.socket_path.to_string(),
        rpc: RpcReport {
            calls: vec![
                "GuardControl/GetStatus",
                "GuardControl/GetMirrorStatus",
                "GuardControl/GetStatus",
            ],
            status: "ok",
            code: 0,
            category: "ok",
        },
        timing: TimingReport {
            status_before_ms: meta.timing.status_before_ms,
            mirror_status_ms: meta.timing.mirror_status_ms,
            status_after_ms: meta.timing.status_after_ms,
            total_ms: meta.timing.total_ms,
        },
        provenance: Provenance {
            job: crate::JOB,
            source: crate::SOURCE,
            probe_binary_sha256: meta.probe_binary_sha256,
            guard_build_version: before.build_version.clone(),
        },
        expect: ExpectReport {
            instance: expect_instance,
            instance_match,
            applied_revision: meta.expect_applied_revision,
            applied_revision_match,
            policy_ids: meta.expect_policy_ids.to_vec(),
            policy_ids_match,
        },
        bracket: Bracket {
            consistent: true,
            before,
            after,
            capture_advanced,
        },
        capture_health,
        m3_gate,
        mirror: MirrorReport {
            applied_revision: sample.mirror.applied_revision,
            enabled,
            no_engine,
            queue_bytes: sample.mirror.queue_bytes,
            queue_records: sample.mirror.queue_records,
            dropped_records: sample.mirror.dropped_records,
            policy_count: policies.len(),
            policies,
            destinations: Vec::new(),
            destinations_note: "guard_exposes_no_per_destination_status",
            reason_counts_unavailable: true,
            consistency,
            last_error_present: last_error.present,
            last_error_class: last_error.class,
            last_error_os_error: last_error.os_error,
            last_error_sha256: last_error.sha256,
            last_error_len: last_error.len,
        },
        interpretation: Interpretation {
            snapshot: "not_atomic_three_separate_rpcs",
            policy_counters: "reset_on_each_accepted_apply_revision",
            global_dropped_records: "per_guard_process_not_monotonic_across_restart",
            destinations: "not_exposed_by_guard",
            reason_counts: "not_exposed_by_mirror_status",
            capture_loss_aggregation: "dropped_events_is_not_sum_of_loss_map",
            success_semantics: "valid_readonly_sample_not_a_healthy_verdict",
        },
        units: Units {
            timing: "milliseconds",
            mirror: MirrorUnits {
                applied_revision: "guard_applied_mirror_revision",
                queue_bytes: "retained_queue_bytes_encoded_wire_plus_512_per_record",
                queue_records: "records",
                emitted_records: "records",
                emitted_bytes: "wire_bytes",
                dropped_records: "records",
                filtered_records: "records",
            },
            capture: CaptureUnits {
                spool_bytes: "bytes",
                dropped_events: "events",
                durable_sequence: "records",
                acked_floor: "records",
                loss: "events",
            },
        },
    })
}

/// Cheap validation of the *first* `GetStatus`, run before the mirror RPC.
///
/// A Guard that advertises an unauthorised mode, omits its capture status or
/// reports a halted capture cannot produce a usable sample, so there is no
/// reason to read its mirror surface. The fixed three-call order therefore
/// applies only when this precheck passes.
pub fn precheck(status: &GuardStatus) -> Result<(), ProjectError> {
    let identity = identity(status)?;
    if identity.capture.halted {
        return Err(ProjectError::CaptureHalted);
    }
    Ok(())
}

/// Build and validate the identity half of the bracket from one `GuardStatus`.
fn identity(status: &GuardStatus) -> Result<Identity, ProjectError> {
    let capture = status
        .capture
        .as_ref()
        .ok_or(ProjectError::MissingCapture)?;

    if status.instance_id.is_empty() {
        return Err(ProjectError::MissingInstance);
    }
    if status.instance_id.len() > crate::MAX_INSTANCE_ID_BYTES {
        return Err(ProjectError::OversizedInstance);
    }
    if !status
        .instance_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(ProjectError::BadInstance);
    }

    // The spool epoch may be absent in an observation-only Guard, but if either
    // copy is present it must be a UUID and both must agree.
    let epoch_present = !status.epoch_id.is_empty() || !capture.spool_epoch_id.is_empty();
    if epoch_present {
        if !is_uuid(&status.epoch_id) || !is_uuid(&capture.spool_epoch_id) {
            return Err(ProjectError::EpochNotUuid);
        }
        if status.epoch_id != capture.spool_epoch_id {
            return Err(ProjectError::EpochDisagreement);
        }
    }

    // Advertised inspection modes. The current product advertises exactly
    // `[OBSERVE]`. Anything else is refused: STRICT_RESPONSE must never be
    // published as supported, and SHADOW/FAST/UNSPECIFIED are not authorised
    // for this delivery. There is no flag to relax this and no silent filtering
    // of a bad list down to `observe`.
    let mut modes: Vec<&'static str> = Vec::new();
    for raw in &status.supported_inspection_modes {
        match InspectionMode::try_from(*raw) {
            Ok(InspectionMode::Observe) => modes.push("observe"),
            Ok(
                InspectionMode::Shadow
                | InspectionMode::Fast
                | InspectionMode::StrictResponse
                | InspectionMode::Unspecified,
            ) => return Err(ProjectError::UnsupportedMode),
            Err(_) => return Err(ProjectError::UnknownMode),
        }
    }
    if modes.len() > crate::MAX_MODES {
        return Err(ProjectError::CapabilityAdvertisementInvalid);
    }
    if modes.is_empty() || modes.len() > 1 {
        // Empty means "advertises nothing"; more than one means a duplicate
        // (only `observe` survives the loop above).
        return Err(ProjectError::CapabilityAdvertisementInvalid);
    }

    let digest = capture.kernel_object_sha256.as_str();
    if digest.is_empty() {
        if status.kernel_available {
            return Err(ProjectError::MissingKernelDigest);
        }
    } else if is_sha256_hex(digest) {
        // A real object digest.
    } else if digest.starts_with("rejected:") {
        return Err(ProjectError::KernelRejected);
    } else if digest.starts_with("load_failed:") {
        return Err(ProjectError::KernelLoadFailed);
    } else {
        return Err(ProjectError::BadKernelDigest);
    }

    let build_version = status.build_version.clone();
    if build_version.len() > 64
        || !build_version.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_' | b'+' | b':')
        })
    {
        return Err(ProjectError::BadBuildVersion);
    }

    let capture_snapshot = capture_snapshot(capture)?;

    Ok(Identity {
        instance_id: status.instance_id.clone(),
        epoch_id: status.epoch_id.clone(),
        epoch_present,
        spool_epoch_id: capture.spool_epoch_id.clone(),
        kernel_object_sha256: capture.kernel_object_sha256.clone(),
        kernel_available: status.kernel_available,
        mode: crate::AUTHORIZED_MODE,
        supported_inspection_modes: modes,
        applied_services_revision: status.applied_services_revision,
        applied_mirror_revision: status.applied_mirror_revision,
        mirror_enabled: status.mirror_enabled,
        capture_durable: capture.durable,
        build_version,
        spool_bytes: capture.spool_bytes,
        dropped_events: capture.dropped_events,
        durable_sequence: capture.durable_sequence,
        capture: capture_snapshot,
    })
}

/// Project the health/ACK/ABI/loss half of `GuardCaptureStatus`.
fn capture_snapshot(capture: &GuardCaptureStatus) -> Result<CaptureSnapshot, ProjectError> {
    let tcx_probe = match TcxProbeState::try_from(capture.tcx_probe) {
        Ok(TcxProbeState::Unspecified) => "unspecified",
        Ok(TcxProbeState::Unsupported) => "unsupported",
        Ok(TcxProbeState::Failed) => "failed",
        Ok(TcxProbeState::Ok) => "ok",
        Err(_) => "unknown",
    };
    if capture.attachments.len() > crate::MAX_ATTACHMENTS {
        return Err(ProjectError::TooManyAttachments);
    }

    // Deterministic, bounded loss projection. A reason outside the fixed product
    // set keeps its count but publishes only a digest of the reason text.
    let mut entries: Vec<(Option<&'static str>, String, u64, bool)> = Vec::new();
    for (reason, count) in &capture.loss {
        match known_loss_code(reason) {
            Some(code) => entries.push((Some(code), String::new(), *count, true)),
            None => entries.push((None, sha256_hex(reason.as_bytes()), *count, false)),
        }
    }
    // Recognised codes first (sorted by code), then unrecognised by digest.
    entries.sort_by(|left, right| {
        right
            .3
            .cmp(&left.3)
            .then_with(|| left.0.unwrap_or("").cmp(right.0.unwrap_or("")))
            .then_with(|| left.1.cmp(&right.1))
    });
    let total = entries.len();
    let truncated = total > crate::MAX_LOSS_ENTRIES;
    let omitted = total.saturating_sub(crate::MAX_LOSS_ENTRIES);
    entries.truncate(crate::MAX_LOSS_ENTRIES);
    let recognized_count = entries.iter().filter(|entry| entry.3).count();
    let unrecognized_count = entries.len().saturating_sub(recognized_count);
    let loss: Vec<LossEntry> = entries
        .into_iter()
        .map(|(code, digest, count, recognized)| LossEntry {
            code,
            code_sha256: if recognized { None } else { Some(digest) },
            count,
            recognized,
        })
        .collect();

    let completeness = if truncated || unrecognized_count > 0 {
        "partial"
    } else {
        "complete_for_scope"
    };

    Ok(CaptureSnapshot {
        halted: capture.halted,
        degraded: capture.degraded,
        acked_floor: capture.acked_floor,
        ack_within_durable: capture.acked_floor <= capture.durable_sequence,
        abi_version: capture.abi_version,
        tcx_probe,
        cleanup_verified: capture.cleanup_verified,
        spool_path_hash_present: !capture.spool_path_hash.is_empty(),
        attachment_count: capture.attachments.len(),
        loss_count: loss.len(),
        loss_truncated: truncated,
        loss_omitted_count: omitted,
        loss_recognized_count: recognized_count,
        loss_unrecognized_count: unrecognized_count,
        completeness,
        loss,
    })
}

/// Derive the explicit health verdict from the two bracket snapshots.
fn capture_health(before: &Identity, after: &Identity) -> CaptureHealth {
    let mut reasons: Vec<&'static str> = Vec::new();
    if before.capture.degraded || after.capture.degraded {
        reasons.push("capture_degraded");
    }
    if before.capture.loss_count > 0 || after.capture.loss_count > 0 {
        reasons.push("capture_loss_recorded");
    }
    if before.capture.loss_truncated || after.capture.loss_truncated {
        reasons.push("loss_map_truncated");
    }
    if before.capture.loss_unrecognized_count > 0 || after.capture.loss_unrecognized_count > 0 {
        reasons.push("loss_reason_unrecognized");
    }
    if before.capture.acked_floor > before.durable_sequence
        || after.capture.acked_floor > after.durable_sequence
    {
        // Not a client error: the Guard reads the two figures from separate
        // spool snapshots. Recorded so the future harness can see it.
        reasons.push("ack_ahead_of_durable_observed");
    }
    reasons.sort_unstable();
    reasons.dedup();

    let completeness =
        if before.capture.completeness == "partial" || after.capture.completeness == "partial" {
            "partial"
        } else {
            "complete_for_scope"
        };
    // `healthy` is the strict classification the parent asked for: not halted,
    // not degraded, no recorded loss, and a complete loss map. An
    // `ack_ahead_of_durable_observed` note alone does not make the counters
    // unusable, so it is reported but not treated as unhealthy.
    let counter_reasons: Vec<&'static str> = reasons
        .iter()
        .copied()
        .filter(|reason| *reason != "ack_ahead_of_durable_observed")
        .collect();
    let healthy = counter_reasons.is_empty();
    let health = if !healthy {
        if before.capture.degraded || after.capture.degraded {
            "degraded"
        } else {
            "incomplete"
        }
    } else {
        "healthy"
    };

    CaptureHealth {
        healthy,
        health,
        completeness,
        reasons,
        halted: before.capture.halted || after.capture.halted,
        degraded: before.capture.degraded || after.capture.degraded,
        loss_entries: before.capture.loss_count.max(after.capture.loss_count),
        loss_truncated: before.capture.loss_truncated || after.capture.loss_truncated,
        loss_omitted_count: before
            .capture
            .loss_omitted_count
            .max(after.capture.loss_omitted_count),
        loss_unrecognized_count: before
            .capture
            .loss_unrecognized_count
            .max(after.capture.loss_unrecognized_count),
        ack_within_durable_before: before.capture.ack_within_durable,
        ack_within_durable_after: after.capture.ack_within_durable,
    }
}

/// Any *identity* change between the two `GetStatus` calls fails the sample.
/// Capture health (`halted`/`degraded`) is part of identity: a change mid-sample
/// means the two halves describe different states. Counter growth is not.
fn bracket_error(before: &Identity, after: &Identity) -> Option<ProjectError> {
    if before.instance_id != after.instance_id {
        return Some(ProjectError::IdentityInstanceChanged);
    }
    if before.epoch_id != after.epoch_id || before.spool_epoch_id != after.spool_epoch_id {
        return Some(ProjectError::IdentityEpochChanged);
    }
    if before.kernel_object_sha256 != after.kernel_object_sha256 {
        return Some(ProjectError::IdentityKernelDigestChanged);
    }
    if before.kernel_available != after.kernel_available {
        return Some(ProjectError::IdentityKernelAvailabilityChanged);
    }
    if before.mode != after.mode
        || before.supported_inspection_modes != after.supported_inspection_modes
    {
        return Some(ProjectError::IdentityModeChanged);
    }
    if before.applied_services_revision != after.applied_services_revision {
        return Some(ProjectError::IdentityServicesRevisionChanged);
    }
    if before.applied_mirror_revision != after.applied_mirror_revision {
        return Some(ProjectError::IdentityMirrorRevisionChanged);
    }
    if before.mirror_enabled != after.mirror_enabled {
        return Some(ProjectError::IdentityMirrorEnabledChanged);
    }
    if before.build_version != after.build_version {
        return Some(ProjectError::IdentityBuildVersionChanged);
    }
    if before.capture_durable != after.capture_durable {
        return Some(ProjectError::IdentityCaptureDurabilityChanged);
    }
    if before.capture.halted != after.capture.halted
        || before.capture.degraded != after.capture.degraded
    {
        return Some(ProjectError::IdentityCaptureHealthChanged);
    }
    None
}

/// The fixed product loss reason set.
fn known_loss_code(reason: &str) -> Option<&'static str> {
    crate::KNOWN_LOSS_CODES
        .iter()
        .copied()
        .find(|code| *code == reason)
}

/// Reduce a Guard `last_error` to a fixed class, an optional OS errno, a
/// SHA-256 and a byte length. The raw string is never emitted.
pub fn classify_last_error(raw: &str) -> Result<LastError, ProjectError> {
    if raw.is_empty() {
        return Ok(LastError {
            present: false,
            class: "none",
            os_error: None,
            sha256: None,
            len: 0,
        });
    }
    // Refused, not truncated: a bound that silently shortens a diagnostic is
    // worse than a stable refusal.
    if raw.len() > crate::MAX_LAST_ERROR_BYTES {
        return Err(ProjectError::LastErrorOversized);
    }
    let mut os_error = None;
    let class = if raw == "collector connect/write deadline exceeded" {
        "collector_deadline"
    } else if let Some(rest) = raw.strip_prefix("collector I/O error (os error ") {
        match rest
            .strip_suffix(')')
            .and_then(|code| code.parse::<u32>().ok())
        {
            Some(code) => {
                os_error = Some(code);
                "collector_io_os_error"
            }
            None => "collector_other",
        }
    } else if raw.starts_with("collector I/O error (") {
        "collector_other"
    } else if raw.starts_with("collector address failed")
        || raw.starts_with("collector socket failed")
        || raw.starts_with("collector connect failed")
        || raw.starts_with("collector poll failed")
        || raw.starts_with("collector socket error failed")
        || raw.starts_with("collector peer credentials failed")
        || raw.starts_with("collector peer uid does not match")
        || raw.starts_with("a Unix collector requires")
        || raw.starts_with("unauthenticated collector must be loopback")
        || raw.starts_with("HMAC collector transport")
        || raw.starts_with("HMAC collector authentication")
        || raw.starts_with("collector socket must not be")
        || raw.starts_with("collector path")
        || raw.starts_with("collector is not connected")
        || raw.starts_with("collector reconnect")
    {
        "collector_unavailable"
    } else if raw.starts_with("collector ") {
        "collector_other"
    } else if raw.starts_with("mirror ") || raw.starts_with("requested ") {
        "engine_other"
    } else {
        "unrecognized"
    };
    Ok(LastError {
        present: true,
        class,
        os_error,
        sha256: Some(sha256_hex(raw.as_bytes())),
        len: raw.len(),
    })
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// A canonical UUID string (`8-4-4-4-12` hex). The Guard spool epoch is a UUID.
pub fn is_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if *byte != b'-' {
                    return false;
                }
            }
            _ => {
                if !byte.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// RFC 3339 UTC with millisecond precision, e.g. `2026-12-05T12:34:56.789Z`.
pub fn format_rfc3339_utc(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let seconds = duration.as_secs() as i64;
    let millis = duration.subsec_millis();
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = second_of_day / 3_600;
    let minute = (second_of_day % 3_600) / 60;
    let second = second_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's `civil_from_days` (proleptic Gregorian, days since epoch).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}
