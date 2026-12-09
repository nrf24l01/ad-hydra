//! Strict CLI parsing. No free-form mode, endpoint or root is accepted.
//!
//! The only endpoint is an approved Unix socket inside the owned
//! mirror-saturation lab; the only output is the same-token evidence directory.
//! Optional pins let an operator refuse a sample that describes a different
//! Guard instance, a different applied mirror revision or a different policy
//! set than the one the run intended to measure.

use crate::{
    DEFAULT_TIMEOUT_MS, MAX_EXPECTED_POLICY_IDS, MAX_INSTANCE_ID_BYTES, MAX_POLICY_ID_BYTES,
    MAX_SEQUENCE, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS,
};

/// Parsed CLI. The socket/output strings are validated by the path module; the
/// CLI validates the pins, timeout, sequence and their bounds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Args {
    pub socket: String,
    pub output: String,
    pub timeout_ms: u64,
    pub expect_instance: Option<String>,
    pub expect_applied_revision: Option<u64>,
    pub expect_policy_ids: Vec<String>,
    pub sequence: u64,
}

/// A usage error. The `code` values are stable and sanitized.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArgError {
    MissingSocket,
    MissingOutput,
    MissingValue(&'static str),
    UnknownArg,
    Duplicate(&'static str),
    BadTimeout,
    BadInstance,
    BadRevision,
    BadPolicyId,
    TooManyPolicyIds,
    DuplicatePolicyId,
    BadSequence,
}

impl ArgError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingSocket => "missing_socket",
            Self::MissingOutput => "missing_output",
            Self::MissingValue(_) => "missing_value",
            Self::UnknownArg => "unknown_arg",
            Self::Duplicate(_) => "duplicate_flag",
            Self::BadTimeout => "bad_timeout",
            Self::BadInstance => "bad_instance",
            Self::BadRevision => "bad_revision",
            Self::BadPolicyId => "bad_policy_id",
            Self::TooManyPolicyIds => "too_many_policy_ids",
            Self::DuplicatePolicyId => "duplicate_policy_id",
            Self::BadSequence => "bad_sequence",
        }
    }
}

/// Parse the arguments after the program name.
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Args, ArgError> {
    let mut socket = None;
    let mut output = None;
    let mut timeout_ms = None;
    let mut expect_instance: Option<String> = None;
    let mut expect_applied_revision = None;
    let mut expect_policy_ids: Vec<String> = Vec::new();
    let mut sequence = None;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--socket" => {
                if socket.is_some() {
                    return Err(ArgError::Duplicate("--socket"));
                }
                socket = Some(iter.next().ok_or(ArgError::MissingValue("--socket"))?);
            }
            "--output" => {
                if output.is_some() {
                    return Err(ArgError::Duplicate("--output"));
                }
                output = Some(iter.next().ok_or(ArgError::MissingValue("--output"))?);
            }
            "--timeout-ms" => {
                if timeout_ms.is_some() {
                    return Err(ArgError::Duplicate("--timeout-ms"));
                }
                let value = iter.next().ok_or(ArgError::MissingValue("--timeout-ms"))?;
                let parsed = value.parse::<u64>().map_err(|_| ArgError::BadTimeout)?;
                if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&parsed) {
                    // Out-of-range is refused, never silently clamped.
                    return Err(ArgError::BadTimeout);
                }
                timeout_ms = Some(parsed);
            }
            "--expect-instance" => {
                if expect_instance.is_some() {
                    return Err(ArgError::Duplicate("--expect-instance"));
                }
                let value = iter
                    .next()
                    .ok_or(ArgError::MissingValue("--expect-instance"))?;
                expect_instance = Some(validate_instance(&value)?);
            }
            "--expect-applied-revision" => {
                if expect_applied_revision.is_some() {
                    return Err(ArgError::Duplicate("--expect-applied-revision"));
                }
                let value = iter
                    .next()
                    .ok_or(ArgError::MissingValue("--expect-applied-revision"))?;
                let parsed = value.parse::<u64>().map_err(|_| ArgError::BadRevision)?;
                if parsed == 0 {
                    // Revision 0 means "never applied"; pinning it is a mistake.
                    return Err(ArgError::BadRevision);
                }
                expect_applied_revision = Some(parsed);
            }
            "--expect-policy-id" => {
                let value = iter
                    .next()
                    .ok_or(ArgError::MissingValue("--expect-policy-id"))?;
                if expect_policy_ids.len() >= MAX_EXPECTED_POLICY_IDS {
                    return Err(ArgError::TooManyPolicyIds);
                }
                let value = validate_policy_id(&value)?;
                if expect_policy_ids.contains(&value) {
                    return Err(ArgError::DuplicatePolicyId);
                }
                expect_policy_ids.push(value);
            }
            "--sequence" => {
                if sequence.is_some() {
                    return Err(ArgError::Duplicate("--sequence"));
                }
                let value = iter.next().ok_or(ArgError::MissingValue("--sequence"))?;
                let parsed = value.parse::<u64>().map_err(|_| ArgError::BadSequence)?;
                if parsed > MAX_SEQUENCE {
                    return Err(ArgError::BadSequence);
                }
                sequence = Some(parsed);
            }
            _ => return Err(ArgError::UnknownArg),
        }
    }

    let socket = socket.ok_or(ArgError::MissingSocket)?;
    let output = output.ok_or(ArgError::MissingOutput)?;
    let sequence = sequence.ok_or(ArgError::MissingValue("--sequence"))?;

    Ok(Args {
        socket,
        output,
        timeout_ms: timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS),
        expect_instance,
        expect_applied_revision,
        expect_policy_ids,
        sequence,
    })
}

fn validate_instance(value: &str) -> Result<String, ArgError> {
    if value.is_empty()
        || value.len() > MAX_INSTANCE_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(ArgError::BadInstance);
    }
    Ok(value.to_string())
}

/// A policy id uses the product's own id alphabet (`hydra-domain`
/// `check_id`: ASCII alphanumeric plus `-`, `_`, `.` and `:`), bounded by
/// `MAX_MIRROR_ID_BYTES`.
fn validate_policy_id(value: &str) -> Result<String, ArgError> {
    if value.is_empty()
        || value.len() > MAX_POLICY_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(ArgError::BadPolicyId);
    }
    Ok(value.to_string())
}

pub const USAGE: &str = "Usage: guard-mirror-status-probe --socket <approved-uds> --output <approved-json> --sequence <N> [options]\n\n  --socket PATH                  /root/hydra-mirror-saturation-<token>/run/guard.sock\n  --output PATH                  /root/hydra-mirror-saturation-evidence-<token>/artifacts/mirror-status/sample-<seq>.json\n  --sequence N                   sample sequence 0..=999; must match the output filename\n  --timeout-ms N                 per-RPC deadline 100..=2000 (default 1000; out of range is refused)\n  --expect-instance ID           optional: refuse if the Guard instance id differs\n  --expect-applied-revision N    optional: refuse if the applied mirror revision differs\n  --expect-policy-id ID          optional (max 4): refuse unless the policy id set matches\n  -h, --help                     print this help\n  --version                      print the probe protocol version\n\nCalls exactly GuardControl/GetStatus, GuardControl/GetMirrorStatus and\nGuardControl/GetStatus on one socket, within a hard 5000 ms sample deadline.\nNo telemetry, ACK, apply, filter or enforcement RPC. No product state is mutated.\n";
