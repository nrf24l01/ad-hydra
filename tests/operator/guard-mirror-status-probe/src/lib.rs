//! Transient READ-ONLY Hydra Guard mirror-status probe (test tool).
//!
//! This crate implements exactly three canonical calls, in this fixed order,
//! over one approved Unix socket:
//!
//! ```text
//! hydra.guard.v1.GuardControl/GetStatus
//! hydra.guard.v1.GuardControl/GetMirrorStatus   (empty MirrorStatusRequest)
//! hydra.guard.v1.GuardControl/GetStatus
//! ```
//!
//! `success: true` means *a valid read-only RPC sample with a consistent
//! identity bracket*. It is **not** a healthy verdict: capture health is
//! reported separately in `capture_health` / `m3_gate`, and a halted capture is
//! a non-zero exit.
//!
//! It is not a product command and is not a member of the root workspace. See
//! `README.md` for the exact JSON schema, the counter semantics, the future M3
//! gate contract and the remaining VM-only smoke prerequisites.

#![forbid(unsafe_code)]

/// The JSON protocol version. Bump only with a schema change.
pub const PROTOCOL_VERSION: &str = "guard-mirror-status-probe/1";
/// The stable schema identifier written into every measurement.
pub const SCHEMA_ID: &str = "guard-mirror-status-probe/1/measurement";
/// Job attribution recorded in every measurement (no user-supplied author).
pub const JOB: &str = "guard-mirror-status-probe/1";
/// Source attribution recorded in every measurement.
pub const SOURCE: &str = "guard-mirror-status-readonly";
/// The only accepted root. There is no CLI flag to change it.
pub const ROOT_PREFIX: &str = "/root";
/// The owned mirror-saturation lab directory prefix.
pub const LAB_DIR_PREFIX: &str = "hydra-mirror-saturation-";
/// The owned mirror-saturation evidence directory prefix.
pub const EVIDENCE_DIR_PREFIX: &str = "hydra-mirror-saturation-evidence-";
/// The only accepted socket directory inside the lab.
pub const SOCKET_DIRNAME: &str = "run";
/// The only accepted socket filename.
pub const SOCKET_FILENAME: &str = "guard.sock";
/// The only accepted output directory name.
pub const ARTIFACTS_DIRNAME: &str = "artifacts";
/// The only accepted measurement subdirectory inside `artifacts`.
pub const MIRROR_STATUS_DIRNAME: &str = "mirror-status";
/// Connect/RPC deadline bounds (milliseconds).
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 2_000;
pub const DEFAULT_TIMEOUT_MS: u64 = 1_000;
/// Hard overall deadline for one sample (all three RPCs), in milliseconds.
pub const MAX_SAMPLE_DEADLINE_MS: u64 = 5_000;
/// Hard bound on any decoded Guard message.
pub const MAX_DECODE_BYTES: usize = 256 * 1024;
/// Hard bound on the serialized measurement object.
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// The product maximum for mirror policies
/// (`hydra_domain::mirroring::MAX_MIRROR_POLICIES`). Pinned here as a constant
/// and asserted by a test that reads the domain crate's value, so a drift in
/// either direction is caught instead of silently widening the probe.
pub const MAX_POLICIES: usize = 32;
/// Bound on a policy id retained in the output.
pub const MAX_POLICY_ID_BYTES: usize = 128;
/// Bound on the Guard instance id retained in the output.
pub const MAX_INSTANCE_ID_BYTES: usize = 128;
/// Bound on `--expect-policy-id` occurrences.
pub const MAX_EXPECTED_POLICY_IDS: usize = 4;
/// Bound on `--sequence`.
pub const MAX_SEQUENCE: u64 = 999;

/// Bound on the retained capture loss map. The product's `loss_map` emits at
/// most 15 fixed reasons today; 64 leaves headroom. A larger map is **not**
/// truncated to zero and **not** silently filtered: it is capped with explicit
/// `loss_truncated` / `loss_omitted_count` fields and marks the capture
/// incomplete, which is never reported as healthy.
pub const MAX_LOSS_ENTRIES: usize = 64;
/// Bound on a recognised loss reason identifier.
pub const MAX_LOSS_CODE_BYTES: usize = 64;
/// Bound on a Guard `last_error` string. It is never emitted; only its length,
/// class and digest are. An oversized value is refused, not truncated.
pub const MAX_LAST_ERROR_BYTES: usize = 512;
/// Bound on the retained capture attachment count.
pub const MAX_ATTACHMENTS: usize = 64;
/// Bound on the advertised inspection-mode list (the enum has five values).
pub const MAX_MODES: usize = 16;

/// The only inspection mode this probe is authorised to accept. The current
/// product advertises exactly `[OBSERVE]`; `SHADOW`, `FAST`, `STRICT_RESPONSE`
/// and `UNSPECIFIED` are refused, never recorded as "supported".
pub const AUTHORIZED_MODE: &str = "observe";

/// The Guard's configured `allowed_core_uid` in the documented same-uid root
/// lab. This is not a least-privilege claim.
pub const ALLOWED_CORE_UID: u32 = 0;

/// The fixed `loss` reason codes the product can emit
/// (`apps/hydra-guard/src/grpc/control.rs::loss_map`). A code outside this set
/// is treated as unrecognised: its count is preserved, its text is replaced by
/// an opaque digest, and the capture is reported incomplete.
pub const KNOWN_LOSS_CODES: [&str; 17] = [
    "admission_oversize",
    "admission_queue_full",
    "admission_busy",
    "admission_quota_full",
    "history_rejected",
    "mirror_dropped",
    "dropped_flow_events",
    "userspace_stale_scope",
    "userspace_decode_rejected",
    "userspace_unsupported_shape",
    "kernel_scope_miss",
    "kernel_unsupported_shape",
    "kernel_config_invalid",
    "kernel_reserve_failed",
    "kernel_preview_truncated",
    "kernel_payload_read_failed",
    "kernel_ambient_non_ip",
];

pub mod cli;
pub mod error;
pub mod output;
pub mod path;
pub mod project;
pub mod transport;

#[cfg(test)]
mod tests;
