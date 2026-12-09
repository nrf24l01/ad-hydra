//! Durable-spool access for Guard.
//!
//! Thin typed wrapper over the shared `hydra-capture` spool so Guard modules do
//! not reach into the crate's internals. The spool extraction is owned by the
//! integration peer; this module only uses its public API, and tests that need
//! the spool use a temporary directory.

use hydra_capture::{CaptureSpool, CaptureSpoolConfig};
use std::path::Path;

/// Default Guard spool root; matches the systemd unit's writable path.
pub const DEFAULT_SPOOL_PATH: &str = "/var/lib/hydra/guard/spool";
pub const MIN_QUOTA: u64 = 8 * 1024 * 1024;
pub const MAX_QUOTA: u64 = 512 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpoolConfig {
    pub path: std::path::PathBuf,
    pub quota_bytes: u64,
}

impl SpoolConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.path.as_os_str().is_empty(),
            "guard spool path must not be empty"
        );
        anyhow::ensure!(
            (MIN_QUOTA..=MAX_QUOTA).contains(&self.quota_bytes),
            "guard spool quota must be 8 MiB..512 MiB"
        );
        Ok(())
    }

    fn into_capture(self) -> CaptureSpoolConfig {
        CaptureSpoolConfig {
            path: self.path,
            quota_bytes: self.quota_bytes,
        }
    }
}

/// Open the Guard durable spool. The caller owns the returned `Arc`.
pub fn open(config: &SpoolConfig) -> anyhow::Result<std::sync::Arc<CaptureSpool>> {
    config.validate()?;
    CaptureSpool::open(&config.clone().into_capture())
}

/// Path hash used in status reporting: the raw path never leaves the process.
pub fn path_hash(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(path.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_bounds_are_enforced_before_open() {
        let mut config = SpoolConfig {
            path: "/tmp/unused".into(),
            quota_bytes: 1024,
        };
        assert!(config.validate().is_err());
        config.quota_bytes = 8 * 1024 * 1024;
        assert!(config.validate().is_ok());
        config.quota_bytes = 1024 * 1024 * 1024;
        assert!(config.validate().is_err());
        config.quota_bytes = 64 * 1024 * 1024;
        config.path = std::path::PathBuf::new();
        assert!(config.validate().is_err());
    }

    #[test]
    fn path_hash_is_stable_and_hides_the_path() {
        let hash = path_hash(Path::new("/var/lib/hydra/guard/spool"));
        assert_eq!(hash.len(), 64);
        assert_eq!(hash, path_hash(Path::new("/var/lib/hydra/guard/spool")));
        assert_ne!(hash, path_hash(Path::new("/var/lib/hydra/guard/other")));
        assert!(!hash.contains('/'));
    }

    #[test]
    fn open_and_reopen_preserves_the_epoch_in_a_temp_directory() {
        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-spool-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let config = SpoolConfig {
            path: directory.join("spool"),
            quota_bytes: 8 * 1024 * 1024,
        };
        let first = open(&config).expect("first open");
        let epoch = first.epoch().to_owned();
        drop(first);
        let second = open(&config).expect("reopen");
        assert_eq!(second.epoch(), epoch);
        std::fs::remove_dir_all(&directory).ok();
    }
}
