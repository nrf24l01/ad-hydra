//! Bounded mirror engine configuration and startup errors.

use hydra_domain::mirroring::{
    ApprovedCollectorAllowlist, MAX_MIRROR_POLICIES, MAX_MIRROR_QUEUE_BYTES,
    MAX_MIRROR_QUEUE_RECORDS, MAX_MIRROR_RECORD_BYTES, MirrorValidationError,
};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

/// Deployed Guard managed archive root (REPOSITORY_STRUCTURE §7).
pub const DEFAULT_ARCHIVE_ROOT: &str = "/var/lib/hydra/guard/mirror";

/// Per-file archive rotation limits. Total retention is bounded by the policy's
/// `MirrorPolicyLimits`; these only bound one file and the number of files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveLimits {
    pub max_file_bytes: u64,
    pub max_files: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 16 * 1024 * 1024,
            max_files: 8,
        }
    }
}

/// Everything the Guard mirror engine needs that is not policy data.
///
/// `local_allowlist` and `opposing_addresses` come from Guard's trusted local configuration.
/// A Core snapshot is revalidated against them; it can narrow but never widen approval.
#[derive(Clone, Debug)]
pub struct MirrorEngineConfig {
    /// Fixed worker-thread cap. Bounded so a policy explosion cannot create unbounded threads.
    pub max_workers: usize,
    /// Policy cap enforced before applying a snapshot.
    pub max_policies: usize,
    /// Hard per-record payload cap (also bounded by the domain constant).
    pub max_record_bytes: u32,
    /// Global in-memory queue byte budget (all policies together).
    pub global_queue_bytes: u64,
    /// Global in-memory queue record budget (all policies together).
    pub global_queue_records: u32,
    /// Managed private archive root, for example `/var/lib/hydra/guard/mirror`.
    pub archive_root: PathBuf,
    /// Locally trusted collector allowlist.
    pub local_allowlist: ApprovedCollectorAllowlist,
    /// Source service endpoints the collector must not be.
    pub opposing_addresses: Vec<SocketAddr>,
    pub archive: ArchiveLimits,
    /// Bounded duplicate-observation window per policy.
    pub dedupe_capacity: usize,
    /// Duplicate-observation expiry.
    pub dedupe_ttl_ms: u64,
}

impl MirrorEngineConfig {
    pub fn new(archive_root: impl Into<PathBuf>) -> Self {
        Self {
            max_workers: 2,
            max_policies: MAX_MIRROR_POLICIES,
            max_record_bytes: MAX_MIRROR_RECORD_BYTES,
            global_queue_bytes: MAX_MIRROR_QUEUE_BYTES,
            global_queue_records: MAX_MIRROR_QUEUE_RECORDS as u32,
            archive_root: archive_root.into(),
            local_allowlist: ApprovedCollectorAllowlist::default(),
            opposing_addresses: Vec::new(),
            archive: ArchiveLimits::default(),
            dedupe_capacity: 4096,
            dedupe_ttl_ms: 30_000,
        }
    }

    pub fn validate(&self) -> Result<(), MirrorValidationError> {
        if self.max_workers == 0 || self.max_workers > 8 {
            return Err(MirrorValidationError::new(
                hydra_domain::mirroring::MirrorErrorCode::InvalidBudget,
                "max_workers must be 1..=8",
            ));
        }
        if self.max_policies == 0 || self.max_policies > MAX_MIRROR_POLICIES {
            return Err(MirrorValidationError::new(
                hydra_domain::mirroring::MirrorErrorCode::TooManyPolicies,
                format!("max_policies must be 1..={MAX_MIRROR_POLICIES}"),
            ));
        }
        if self.max_record_bytes == 0 || self.max_record_bytes > MAX_MIRROR_RECORD_BYTES {
            return Err(MirrorValidationError::new(
                hydra_domain::mirroring::MirrorErrorCode::InvalidBudget,
                format!("max_record_bytes must be 1..={MAX_MIRROR_RECORD_BYTES}"),
            ));
        }
        if !(64 * 1024..=MAX_MIRROR_QUEUE_BYTES).contains(&self.global_queue_bytes) {
            return Err(MirrorValidationError::new(
                hydra_domain::mirroring::MirrorErrorCode::InvalidBudget,
                format!("global_queue_bytes must be 65536..={MAX_MIRROR_QUEUE_BYTES}"),
            ));
        }
        if self.global_queue_records < 16
            || u64::from(self.global_queue_records) > MAX_MIRROR_QUEUE_RECORDS
        {
            return Err(MirrorValidationError::new(
                hydra_domain::mirroring::MirrorErrorCode::InvalidBudget,
                format!("global_queue_records must be 16..={MAX_MIRROR_QUEUE_RECORDS}"),
            ));
        }
        if self.dedupe_capacity < 16 || self.dedupe_capacity > 65_536 {
            return Err(MirrorValidationError::new(
                hydra_domain::mirroring::MirrorErrorCode::InvalidBudget,
                "dedupe_capacity must be 16..=65536",
            ));
        }
        if !(1000..=600_000).contains(&self.dedupe_ttl_ms) {
            return Err(MirrorValidationError::new(
                hydra_domain::mirroring::MirrorErrorCode::InvalidBudget,
                "dedupe_ttl_ms must be 1000..=600000",
            ));
        }
        if !(1024 * 1024..=1024 * 1024 * 1024).contains(&self.archive.max_file_bytes) {
            return Err(MirrorValidationError::new(
                hydra_domain::mirroring::MirrorErrorCode::InvalidBudget,
                "archive.max_file_bytes must be 1 MiB..=1 GiB",
            ));
        }
        if self.archive.max_files == 0 || self.archive.max_files > 64 {
            return Err(MirrorValidationError::new(
                hydra_domain::mirroring::MirrorErrorCode::InvalidBudget,
                "archive.max_files must be 1..=64",
            ));
        }
        validate_managed_root(&self.archive_root)?;
        self.local_allowlist.validate()?;
        Ok(())
    }
}

fn validate_managed_root(root: &Path) -> Result<(), MirrorValidationError> {
    if root.as_os_str().is_empty() || !root.is_absolute() {
        return Err(MirrorValidationError::new(
            hydra_domain::mirroring::MirrorErrorCode::InvalidArchiveId,
            "archive_root must be an absolute managed path",
        ));
    }
    if root
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(MirrorValidationError::new(
            hydra_domain::mirroring::MirrorErrorCode::InvalidArchiveId,
            "archive_root must not contain '..'",
        ));
    }
    Ok(())
}

/// Engine startup/apply failure. Validation failures keep their stable code.
#[derive(Debug)]
pub enum MirrorEngineError {
    Config(MirrorValidationError),
    Io(String),
    Worker(String),
}

impl From<MirrorValidationError> for MirrorEngineError {
    fn from(value: MirrorValidationError) -> Self {
        Self::Config(value)
    }
}

impl fmt::Display for MirrorEngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(f, "mirror configuration: {error}"),
            Self::Io(message) => write!(f, "mirror I/O: {message}"),
            Self::Worker(message) => write!(f, "mirror worker: {message}"),
        }
    }
}

impl std::error::Error for MirrorEngineError {}
