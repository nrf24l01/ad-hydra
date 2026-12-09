//! Transient READ-ONLY Hydra Guard `GetStatus` probe (test tool).
//!
//! This crate intentionally implements only the canonical
//! `hydra.guard.v1.GuardControl/GetStatus` RPC. It is not a product command and
//! is not a member of the root workspace. See `README.md` for the exact JSON
//! schema and the Team1 measurement procedure.

#![forbid(unsafe_code)]

/// The JSON protocol version. Bump only with a schema change.
pub const PROTOCOL_VERSION: &str = "guard-status-probe/1";
/// Job attribution recorded in every measurement (no user-supplied author).
pub const JOB: &str = "guard-status-probe/1";
/// Source attribution recorded in every measurement.
pub const SOURCE: &str = "sat1-guard-status-readonly";
/// The only accepted root. There is no CLI flag to change it.
pub const ROOT_PREFIX: &str = "/root";
/// The owned Team1 lab directory prefix.
pub const LAB_DIR_PREFIX: &str = "hydra-guard-resilience-";
/// The only accepted socket filename.
pub const SOCKET_FILENAME: &str = "guard.sock";
/// The only accepted directory for a measurement output.
pub const ARTIFACTS_DIRNAME: &str = "artifacts";
/// Connect/RPC deadline bounds (milliseconds).
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_TIMEOUT_MS: u64 = 2_000;
/// Hard bound on a decoded `GuardStatus` message.
pub const MAX_DECODE_BYTES: usize = 256 * 1024;
/// Hard bound on the serialized measurement object.
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
/// Bound on the Guard instance id retained in the output.
pub const MAX_INSTANCE_ID_BYTES: usize = 128;

pub mod cli;
pub mod error;
pub mod output;
pub mod path;
pub mod project;
pub mod transport;

#[cfg(test)]
mod tests;
