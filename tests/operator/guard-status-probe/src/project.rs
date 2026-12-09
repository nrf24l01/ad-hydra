//! Project a canonical `hydra.guard.v1.GuardStatus` onto the small, sanitized
//! measurement schema.
//!
//! The projection is deliberately narrower than the wire message: it never
//! includes `last_error`, `spool_path_hash`, attachments, mirror policy or any
//! free-form server text. It validates every field it *does* include, so a
//! malformed or hostile status fails closed instead of producing a measurement
//! with a made-up zero or a truncated string.

use crate::cli::{Point, is_uuid};
use crate::error::Category;
use hydra_wire::guard::{GuardStatus, TcxProbeState};
use hydra_wire::v1::InspectionMode;
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Hard cap on the retained loss map. A larger map is explicitly flagged, never
/// silently truncated.
pub const MAX_LOSS_ENTRIES: usize = 64;
/// Hard cap on the advertised inspection-mode list (the enum has five values).
pub const MAX_MODES: usize = 16;

/// Context the projection needs from the transport/CLI.
pub struct Meta<'a> {
    pub socket_path: &'a str,
    pub point: Point,
    pub expected_instance: Option<&'a str>,
    pub expected_epoch: Option<&'a str>,
    pub observed_at: String,
    pub monotonic_elapsed_ms: u64,
    pub peer_euid: u32,
    pub probe_binary_sha256: Option<String>,
}

/// The sanitized measurement. Field order is the documented JSON order.
#[derive(Debug, PartialEq, Serialize)]
pub struct Measurement {
    pub probe_protocol_version: &'static str,
    pub observed_at: String,
    pub monotonic_elapsed_ms: u64,
    pub request_socket_path: String,
    pub peer_euid: u32,
    pub point: &'static str,
    pub success: bool,
    pub rpc: RpcReport,
    pub provenance: Provenance,
    pub instance_id: String,
    pub expected_instance_id: Option<String>,
    pub instance_match: Option<bool>,
    pub epoch_id: String,
    pub expected_epoch_id: Option<String>,
    pub epoch_match: Option<bool>,
    pub mode: String,
    pub supported_inspection_modes: Vec<String>,
    pub capability: Capability,
    pub capture: Capture,
    pub units: Units,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct RpcReport {
    pub status: &'static str,
    pub code: i32,
    pub category: &'static str,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Provenance {
    pub job: &'static str,
    pub source: &'static str,
    pub probe_binary_sha256: Option<String>,
    pub guard_build_version: String,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Capability {
    pub kernel_available: bool,
    pub kernel_object_sha256: String,
    pub abi_version: u32,
    pub tcx_probe: String,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Capture {
    pub spool_epoch_id: String,
    pub durable: bool,
    pub durable_sequence: u64,
    pub acked_floor: u64,
    pub spool_bytes: u64,
    pub halted: bool,
    pub degraded: bool,
    pub dropped_events: u64,
    pub loss: BTreeMap<String, u64>,
    pub loss_truncated: bool,
    pub loss_omitted_count: usize,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Units {
    pub monotonic_elapsed_ms: &'static str,
    pub capture: CaptureUnits,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct CaptureUnits {
    pub durable_sequence: &'static str,
    pub acked_floor: &'static str,
    pub spool_bytes: &'static str,
    pub dropped_events: &'static str,
    pub loss: &'static str,
}

/// A projection refusal. The category decides whether it is a malformed status
/// (`status`) or a target-pin mismatch (`expectation`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectError {
    MissingCapture,
    MissingInstance,
    OversizedInstance,
    BadInstance,
    MissingEpoch,
    BadEpoch,
    EpochDisagreement,
    UnknownMode,
    TooManyModes,
    MissingDigest,
    BadDigest,
    KernelRejected,
    KernelLoadFailed,
    UnknownTcx,
    BadLossKey,
    BadBuildVersion,
    BadProbeDigest,
    MissingExpectedInstance,
    MissingExpectedEpoch,
    InstanceMismatch,
    EpochMismatch,
}

impl ProjectError {
    pub fn code(self) -> &'static str {
        match self {
            Self::MissingCapture => "status_missing_capture",
            Self::MissingInstance => "status_missing_instance",
            Self::OversizedInstance => "status_instance_oversized",
            Self::BadInstance => "status_bad_instance",
            Self::MissingEpoch => "status_missing_epoch",
            Self::BadEpoch => "status_epoch_not_uuid",
            Self::EpochDisagreement => "status_epoch_disagreement",
            Self::UnknownMode => "status_unknown_mode",
            Self::TooManyModes => "status_too_many_modes",
            Self::MissingDigest => "status_missing_kernel_digest",
            Self::BadDigest => "status_bad_kernel_digest",
            Self::KernelRejected => "status_kernel_rejected",
            Self::KernelLoadFailed => "status_kernel_load_failed",
            Self::UnknownTcx => "status_unknown_tcx_probe",
            Self::BadLossKey => "status_bad_loss_key",
            Self::BadBuildVersion => "status_bad_build_version",
            Self::BadProbeDigest => "probe_digest_invalid",
            Self::MissingExpectedInstance => "expected_instance_required",
            Self::MissingExpectedEpoch => "expected_epoch_required",
            Self::InstanceMismatch => "expected_instance_mismatch",
            Self::EpochMismatch => "expected_epoch_mismatch",
        }
    }

    pub fn category(self) -> Category {
        match self {
            Self::MissingExpectedInstance
            | Self::MissingExpectedEpoch
            | Self::InstanceMismatch
            | Self::EpochMismatch => Category::Expectation,
            Self::BadProbeDigest => Category::Internal,
            _ => Category::Status,
        }
    }
}

/// Project and validate a live Guard status.
pub fn project(status: &GuardStatus, meta: Meta<'_>) -> Result<Measurement, ProjectError> {
    if meta.point.requires_expected() {
        if meta.expected_instance.is_none() {
            return Err(ProjectError::MissingExpectedInstance);
        }
        if meta.expected_epoch.is_none() {
            return Err(ProjectError::MissingExpectedEpoch);
        }
    }

    let capture = status
        .capture
        .as_ref()
        .ok_or(ProjectError::MissingCapture)?;

    // Instance identity: non-empty, bounded, no control characters.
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

    // Epoch identity: a UUID, identical at the top level and in capture. A
    // missing or disagreeing epoch is a failed measurement, never a zero.
    if status.epoch_id.is_empty() || capture.spool_epoch_id.is_empty() {
        return Err(ProjectError::MissingEpoch);
    }
    if !is_uuid(&status.epoch_id) || !is_uuid(&capture.spool_epoch_id) {
        return Err(ProjectError::BadEpoch);
    }
    if status.epoch_id != capture.spool_epoch_id {
        return Err(ProjectError::EpochDisagreement);
    }

    // Advertised modes: every value must be known; the list is bounded.
    if status.supported_inspection_modes.len() > MAX_MODES {
        return Err(ProjectError::TooManyModes);
    }
    let mut modes = Vec::with_capacity(status.supported_inspection_modes.len());
    for raw in &status.supported_inspection_modes {
        let name = match InspectionMode::try_from(*raw) {
            Ok(InspectionMode::Observe) => "observe",
            Ok(InspectionMode::Shadow) => "shadow",
            Ok(InspectionMode::Fast) => "fast",
            Ok(InspectionMode::StrictResponse) => "strict_response",
            Ok(InspectionMode::Unspecified) => "unspecified",
            Err(_) => return Err(ProjectError::UnknownMode),
        };
        modes.push(name.to_string());
    }
    let mode = match modes.as_slice() {
        [] => "none".to_string(),
        [only] => only.clone(),
        _ => "multiple".to_string(),
    };

    // Kernel capability. A non-empty digest is either a real SHA-256 or a
    // bounded Guard state prefix. The `rejected:`/`load_failed:` prefixes are
    // classified into stable codes and never echoed. An available kernel with no
    // digest is an incomplete status.
    let digest = capture.kernel_object_sha256.as_str();
    if digest.is_empty() {
        if status.kernel_available {
            return Err(ProjectError::MissingDigest);
        }
    } else if is_sha256_hex(digest) {
        // A real object digest.
    } else if digest.starts_with("rejected:") {
        return Err(ProjectError::KernelRejected);
    } else if digest.starts_with("load_failed:") {
        return Err(ProjectError::KernelLoadFailed);
    } else {
        return Err(ProjectError::BadDigest);
    }
    let tcx_probe = match TcxProbeState::try_from(capture.tcx_probe) {
        Ok(TcxProbeState::Unspecified) => "unspecified",
        Ok(TcxProbeState::Unsupported) => "unsupported",
        Ok(TcxProbeState::Failed) => "failed",
        Ok(TcxProbeState::Ok) => "ok",
        Err(_) => return Err(ProjectError::UnknownTcx),
    };

    // Bounded, sorted loss map. Keys are reason identifiers; anything outside
    // the identifier alphabet is refused rather than echoed.
    let mut loss = BTreeMap::new();
    for (reason, count) in &capture.loss {
        if !is_loss_key(reason) {
            return Err(ProjectError::BadLossKey);
        }
        loss.insert(reason.clone(), *count);
    }
    let total_loss_entries = loss.len();
    let loss_truncated = total_loss_entries > MAX_LOSS_ENTRIES;
    if loss_truncated {
        loss = loss.into_iter().take(MAX_LOSS_ENTRIES).collect();
    }
    let loss_omitted_count = total_loss_entries.saturating_sub(loss.len());

    // Build version is provenance metadata, not a credential. It is still
    // restricted to a version-like alphabet so a hostile status cannot inject
    // arbitrary text into the evidence. An empty value means "unknown".
    let guard_build_version = status.build_version.clone();
    if guard_build_version.len() > 64
        || !guard_build_version.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_' | b'+' | b':')
        })
    {
        return Err(ProjectError::BadBuildVersion);
    }
    if let Some(digest) = &meta.probe_binary_sha256
        && !is_sha256_hex(digest)
    {
        return Err(ProjectError::BadProbeDigest);
    }

    // Expected pins. T0 may omit them (the epoch is learned); T1/T2 must match.
    let expected_instance_id = meta.expected_instance.map(str::to_string);
    let instance_match = match meta.expected_instance {
        Some(expected) => {
            if expected != status.instance_id {
                return Err(ProjectError::InstanceMismatch);
            }
            Some(true)
        }
        None => None,
    };
    let expected_epoch_id = meta.expected_epoch.map(str::to_string);
    let epoch_match = match meta.expected_epoch {
        Some(expected) => {
            if expected != status.epoch_id {
                return Err(ProjectError::EpochMismatch);
            }
            Some(true)
        }
        None => None,
    };

    Ok(Measurement {
        probe_protocol_version: crate::PROTOCOL_VERSION,
        observed_at: meta.observed_at,
        monotonic_elapsed_ms: meta.monotonic_elapsed_ms,
        request_socket_path: meta.socket_path.to_string(),
        peer_euid: meta.peer_euid,
        point: meta.point.as_str(),
        success: true,
        rpc: RpcReport {
            status: "ok",
            code: 0,
            category: "ok",
        },
        provenance: Provenance {
            job: crate::JOB,
            source: crate::SOURCE,
            probe_binary_sha256: meta.probe_binary_sha256,
            guard_build_version,
        },
        instance_id: status.instance_id.clone(),
        expected_instance_id,
        instance_match,
        epoch_id: status.epoch_id.clone(),
        expected_epoch_id,
        epoch_match,
        mode,
        supported_inspection_modes: modes,
        capability: Capability {
            kernel_available: status.kernel_available,
            kernel_object_sha256: capture.kernel_object_sha256.clone(),
            abi_version: capture.abi_version,
            tcx_probe: tcx_probe.to_string(),
        },
        capture: Capture {
            spool_epoch_id: capture.spool_epoch_id.clone(),
            durable: capture.durable,
            durable_sequence: capture.durable_sequence,
            acked_floor: capture.acked_floor,
            spool_bytes: capture.spool_bytes,
            halted: capture.halted,
            degraded: capture.degraded,
            dropped_events: capture.dropped_events,
            loss,
            loss_truncated,
            loss_omitted_count,
        },
        units: Units {
            monotonic_elapsed_ms: "milliseconds",
            capture: CaptureUnits {
                durable_sequence: "records",
                acked_floor: "records",
                spool_bytes: "bytes",
                dropped_events: "events",
                loss: "events",
            },
        },
    })
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_loss_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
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
