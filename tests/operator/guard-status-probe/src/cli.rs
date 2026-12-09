//! Strict CLI parsing. No free-form mode, endpoint or root is accepted.
//!
//! The only endpoint is an approved Unix socket under the owned Team1 lab
//! prefix; the only modes are `t0`, `t1` and `t2`. `t1`/`t2` require the
//! instance and epoch pins learned from `t0`, so a later sample cannot silently
//! describe a different Guard or a different spool epoch.

use crate::{DEFAULT_TIMEOUT_MS, MAX_INSTANCE_ID_BYTES, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS};

/// Measurement point. `T0` may omit the expected pins (the epoch is not yet
/// known); `T1` and `T2` require them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Point {
    T0,
    T1,
    T2,
}

impl Point {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::T0 => "t0",
            Self::T1 => "t1",
            Self::T2 => "t2",
        }
    }

    pub fn requires_expected(self) -> bool {
        matches!(self, Self::T1 | Self::T2)
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "t0" => Some(Self::T0),
            "t1" => Some(Self::T1),
            "t2" => Some(Self::T2),
            _ => None,
        }
    }
}

/// Parsed CLI. The socket/output strings are validated by the path module; the
/// CLI only validates the point, pins and timeout.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Args {
    pub point: Point,
    pub socket: String,
    pub expect_instance: Option<String>,
    pub expect_epoch: Option<String>,
    pub timeout_ms: u64,
    pub output: Option<String>,
}

/// A usage error. The `code` values are stable and sanitized.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArgError {
    MissingPoint,
    UnknownPoint,
    MissingSocket,
    MissingValue(&'static str),
    UnknownArg,
    Duplicate(&'static str),
    BadTimeout,
    MissingExpectedInstance,
    MissingExpectedEpoch,
    BadInstance,
    BadEpoch,
}

impl ArgError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingPoint => "missing_point",
            Self::UnknownPoint => "unknown_point",
            Self::MissingSocket => "missing_socket",
            Self::MissingValue(_) => "missing_value",
            Self::UnknownArg => "unknown_arg",
            Self::Duplicate(_) => "duplicate_flag",
            Self::BadTimeout => "bad_timeout",
            Self::MissingExpectedInstance => "expected_instance_required",
            Self::MissingExpectedEpoch => "expected_epoch_required",
            Self::BadInstance => "bad_instance",
            Self::BadEpoch => "bad_epoch",
        }
    }
}

/// Parse the arguments after the program name.
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Args, ArgError> {
    let mut point = None;
    let mut socket = None;
    let mut expect_instance: Option<String> = None;
    let mut expect_epoch: Option<String> = None;
    let mut timeout_ms: Option<u64> = None;
    let mut output = None;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--point" => {
                if point.is_some() {
                    return Err(ArgError::Duplicate("--point"));
                }
                let value = iter.next().ok_or(ArgError::MissingValue("--point"))?;
                point = Some(Point::parse(&value).ok_or(ArgError::UnknownPoint)?);
            }
            "--socket" => {
                if socket.is_some() {
                    return Err(ArgError::Duplicate("--socket"));
                }
                socket = Some(iter.next().ok_or(ArgError::MissingValue("--socket"))?);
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
            "--expect-epoch" => {
                if expect_epoch.is_some() {
                    return Err(ArgError::Duplicate("--expect-epoch"));
                }
                let value = iter
                    .next()
                    .ok_or(ArgError::MissingValue("--expect-epoch"))?;
                if !is_uuid(&value) {
                    return Err(ArgError::BadEpoch);
                }
                expect_epoch = Some(value);
            }
            "--timeout-ms" => {
                if timeout_ms.is_some() {
                    return Err(ArgError::Duplicate("--timeout-ms"));
                }
                let value = iter.next().ok_or(ArgError::MissingValue("--timeout-ms"))?;
                timeout_ms = Some(value.parse::<u64>().map_err(|_| ArgError::BadTimeout)?);
            }
            "--output" => {
                if output.is_some() {
                    return Err(ArgError::Duplicate("--output"));
                }
                output = Some(iter.next().ok_or(ArgError::MissingValue("--output"))?);
            }
            _ => return Err(ArgError::UnknownArg),
        }
    }

    let point = point.ok_or(ArgError::MissingPoint)?;
    let socket = socket.ok_or(ArgError::MissingSocket)?;
    if point.requires_expected() {
        if expect_instance.is_none() {
            return Err(ArgError::MissingExpectedInstance);
        }
        if expect_epoch.is_none() {
            return Err(ArgError::MissingExpectedEpoch);
        }
    }
    let timeout_ms = timeout_ms
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);

    Ok(Args {
        point,
        socket,
        expect_instance,
        expect_epoch,
        timeout_ms,
        output,
    })
}

fn validate_instance(value: &str) -> Result<String, ArgError> {
    if value.is_empty()
        || value.len() > MAX_INSTANCE_ID_BYTES
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(ArgError::BadInstance);
    }
    Ok(value.to_string())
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

pub const USAGE: &str = "Usage: guard-status-probe --point <t0|t1|t2> --socket <approved-uds> [options]\n\n  --point t0|t1|t2        measurement point (t0 learns instance/epoch; t1/t2 require pins)\n  --socket PATH           /root/hydra-guard-resilience-<id>/{run,guard}/guard.sock\n  --expect-instance ID    required for t1/t2; optional for t0\n  --expect-epoch UUID     required for t1/t2; optional for t0\n  --timeout-ms N          connect/RPC deadline, clamped 100..5000 (default 2000)\n  --output PATH           write JSON under /root/hydra-guard-resilience-<id>/... (0600)\n  -h, --help              print this help\n  --version               print the probe protocol version\n\nOnly GuardControl/GetStatus is called. No telemetry, ACK, apply, mirror,\ndiagnostics, filter or enforcement RPC. No product state is mutated.\n";
