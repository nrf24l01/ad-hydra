use anyhow::{Context, ensure};
use hydra_domain::ServiceSnapshot;
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_flows: usize,
    pub udp_idle_ms: u64,
    pub tcp_idle_ms: u64,
    pub connect_timeout_ms: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_flows: 1024,
            udp_idle_ms: 30_000,
            tcp_idle_ms: 300_000,
            connect_timeout_ms: 3000,
        }
    }
}
impl Limits {
    pub fn udp_idle(&self) -> Duration {
        Duration::from_millis(self.udp_idle_ms)
    }
}
/// Installed capture-store root; matches the systemd unit's writable path.
pub const DEFAULT_CAPTURE_PATH: &str = "/var/lib/hydra-proxy/capture-store";
/// Installed durable capture-event spool root.
pub const DEFAULT_CAPTURE_SPOOL_PATH: &str = "/var/lib/hydra-proxy/capture-spool";

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CaptureConfig {
    /// Capture switch.
    ///
    /// The **compiled default stays `false`** so an existing config that predates
    /// capture keeps its behaviour and an unprivileged instance never tries to
    /// create `/var/lib/hydra-proxy`. A fresh install ships an explicit
    /// `capture.enabled = true` block (installer-owned, validated here), so the
    /// feature is usable on deployment without a manual edit. An upgrade keeps
    /// the operator's config: enabling capture is one documented edit.
    pub enabled: bool,
    /// Capture store root. `None` uses the installed default
    /// (`/var/lib/hydra-proxy/capture-store`); a config value overrides it.
    pub path: Option<PathBuf>,
    /// Durable capture-event spool root. `None` uses the installed default
    /// (`/var/lib/hydra-proxy/capture-spool`).
    pub spool_path: Option<PathBuf>,
    pub spool_quota_bytes: u64,
    pub quota_bytes: u64,
    pub ttl_ms: u64,
    pub ram_bytes: u64,
    pub ram_threshold: u64,
    pub append_chunks: usize,
    pub append_bytes: u64,
    pub workers: usize,
    pub jobs: usize,
    pub metadata_bytes: u64,
    pub gate_ms: u64,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            // Must match the systemd unit's `ReadWritePaths=/var/lib/hydra-proxy`.
            path: Some(PathBuf::from(DEFAULT_CAPTURE_PATH)),
            spool_path: Some(PathBuf::from(DEFAULT_CAPTURE_SPOOL_PATH)),
            spool_quota_bytes: 64 * 1024 * 1024,
            quota_bytes: 256 * 1024 * 1024,
            ttl_ms: 3_600_000,
            ram_bytes: 64 * 1024 * 1024,
            ram_threshold: hydra_domain::capture::RAM_MESSAGE_THRESHOLD,
            append_chunks: 256,
            append_bytes: 8 * 1024 * 1024,
            workers: 2,
            jobs: 64,
            metadata_bytes: 8 * 1024 * 1024,
            gate_ms: 250,
        }
    }
}

impl CaptureConfig {
    /// The capture store root: the configured path, else the installed default.
    pub fn store_path(&self) -> PathBuf {
        self.path
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CAPTURE_PATH))
    }

    /// The durable spool root: the configured path, else the installed default.
    pub fn spool_path(&self) -> PathBuf {
        self.spool_path
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CAPTURE_SPOOL_PATH))
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(path) = self.path.as_ref() {
            ensure!(
                !path.as_os_str().is_empty(),
                "capture_store.path must not be empty"
            );
        }
        if let Some(path) = self.spool_path.as_ref() {
            ensure!(
                !path.as_os_str().is_empty(),
                "capture_spool.path must not be empty"
            );
        }
        ensure!(
            (8 * 1024 * 1024..=512 * 1024 * 1024).contains(&self.spool_quota_bytes),
            "capture_spool.quota_bytes must be 8 MiB..512 MiB"
        );
        ensure!(
            (32 * 1024 * 1024..=2 * 1024 * 1024 * 1024).contains(&self.quota_bytes),
            "capture_store.quota_bytes must be 32 MiB..2 GiB"
        );
        ensure!(
            (1000..=24 * 60 * 60 * 1000).contains(&self.ttl_ms),
            "capture_store.ttl_ms must be 1 s..24 h"
        );
        ensure!(
            (1024 * 1024..=1024 * 1024 * 1024).contains(&self.ram_bytes),
            "capture_store.ram_bytes must be 1 MiB..1 GiB"
        );
        ensure!(
            (4 * 1024..=hydra_domain::capture::MAX_MESSAGE_BYTES).contains(&self.ram_threshold),
            "capture_store.ram_threshold must be 4 KiB..8 MiB"
        );
        ensure!(
            (1..=4096).contains(&self.append_chunks),
            "capture_store.append_chunks must be 1..4096"
        );
        ensure!(
            (64 * 1024..=64 * 1024 * 1024).contains(&self.append_bytes),
            "capture_store.append_bytes must be 64 KiB..64 MiB"
        );
        ensure!(
            (1..=4).contains(&self.workers),
            "capture_store.workers must be 1..4"
        );
        ensure!(
            (1..=1024).contains(&self.jobs),
            "capture_store.jobs must be 1..1024"
        );
        ensure!(
            (64 * 1024..=64 * 1024 * 1024).contains(&self.metadata_bytes),
            "capture_store.metadata_bytes must be 64 KiB..64 MiB"
        );
        ensure!(
            self.gate_ms <= 5_000,
            "capture_store.gate_ms must be 0..5000"
        );
        Ok(())
    }

    /// Durable spool config for the given root.
    pub fn spool_config_at(
        &self,
        path: PathBuf,
    ) -> crate::telemetry::capture_spool::CaptureSpoolConfig {
        crate::telemetry::capture_spool::CaptureSpoolConfig {
            path,
            quota_bytes: self.spool_quota_bytes,
        }
    }

    pub fn workers_config(&self) -> crate::inspection::capture::workers::WorkersConfig {
        crate::inspection::capture::workers::WorkersConfig {
            workers: self.workers,
            jobs: self.jobs,
            metadata_bytes: self.metadata_bytes,
            gate_ms: self.gate_ms,
        }
    }

    /// Store config for the given root (the caller resolves the default and any
    /// writability fallback, so the store never guesses a path).
    pub fn store_config_at(
        &self,
        path: PathBuf,
    ) -> crate::inspection::capture::store::CaptureStoreConfig {
        crate::inspection::capture::store::CaptureStoreConfig {
            path,
            quota_bytes: self.quota_bytes,
            ttl_ms: self.ttl_ms,
            ram_bytes: self.ram_bytes,
            ram_threshold: self.ram_threshold,
            append_chunks: self.append_chunks,
            append_bytes: self.append_bytes,
            #[cfg(test)]
            retained_cap: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_flag_pattern")]
    pub flag_pattern: Option<String>,
    #[serde(default)]
    pub(crate) request_checkers: Vec<crate::request_checks::Config>,
    #[serde(default = "socket_mode")]
    pub socket_mode: u32,
    pub socket: PathBuf,
    pub state_file: PathBuf,
    #[serde(default)]
    pub allowed_core_uid: Option<u32>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub capture: CaptureConfig,
    #[serde(default)]
    pub snapshot: ServiceSnapshot,
}

fn default_flag_pattern() -> Option<String> {
    Some("[A-Z0-9]{31}=".into())
}
fn socket_mode() -> u32 {
    0o600
}
impl Config {
    pub async fn load(path: &Path) -> anyhow::Result<Self> {
        ensure!(
            tokio::fs::metadata(path).await?.len() <= 256 * 1024,
            "config exceeds 256 KiB"
        );
        let cfg: Self = serde_json::from_slice(&tokio::fs::read(path).await?)
            .context("invalid proxy config")?;
        cfg.snapshot.validate().map_err(anyhow::Error::msg)?;
        cfg.capture.validate()?;
        ensure!(
            matches!(cfg.socket_mode, 0o600 | 0o660),
            "socket_mode must be 384 (0600) or 432 (0660)"
        );
        ensure!(
            (1..=8192).contains(&cfg.limits.max_flows),
            "max_flows must be 1..8192"
        );
        for v in [
            cfg.limits.udp_idle_ms,
            cfg.limits.tcp_idle_ms,
            cfg.limits.connect_timeout_ms,
        ] {
            ensure!(
                (50..=3_600_000).contains(&v),
                "timeouts must be 50..3600000 ms"
            );
        }
        ensure!(
            cfg.socket != cfg.state_file,
            "socket and state path must differ"
        );
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::{CaptureConfig, DEFAULT_CAPTURE_PATH, DEFAULT_CAPTURE_SPOOL_PATH};
    use std::path::PathBuf;

    #[test]
    fn capture_defaults_match_the_approved_bounds() {
        let capture = CaptureConfig::default();
        assert!(
            !capture.enabled,
            "the compiled default stays off; a fresh install enables it explicitly"
        );
        assert_eq!(capture.store_path().to_string_lossy(), DEFAULT_CAPTURE_PATH);
        assert_eq!(
            capture.spool_path().to_string_lossy(),
            DEFAULT_CAPTURE_SPOOL_PATH
        );
        assert_eq!(capture.spool_quota_bytes, 64 * 1024 * 1024);
        assert_eq!(capture.quota_bytes, 256 * 1024 * 1024);
        assert_eq!(capture.ttl_ms, 3_600_000);
        assert_eq!(capture.ram_bytes, 64 * 1024 * 1024);
        assert_eq!(
            capture.ram_threshold,
            hydra_domain::capture::RAM_MESSAGE_THRESHOLD
        );
        assert_eq!(capture.append_chunks, 256);
        assert_eq!(capture.append_bytes, 8 * 1024 * 1024);
        assert_eq!(capture.workers, 2);
        assert_eq!(capture.jobs, 64);
        assert_eq!(capture.metadata_bytes, 8 * 1024 * 1024);
        assert_eq!(capture.gate_ms, 250);
        capture.validate().unwrap();
    }

    #[test]
    fn capture_rejects_out_of_range_bounds() {
        type Case = (&'static str, fn(&mut CaptureConfig));
        let cases: [Case; 14] = [
            ("quota below 32 MiB", |c| c.quota_bytes = 8 * 1024 * 1024),
            ("quota above 2 GiB", |c| {
                c.quota_bytes = 4 * 1024 * 1024 * 1024
            }),
            ("ttl must be positive", |c| c.ttl_ms = 0),
            ("threshold above the cap", |c| {
                c.ram_threshold = hydra_domain::capture::MAX_MESSAGE_BYTES + 1;
            }),
            ("append chunk bound", |c| c.append_chunks = 0),
            ("append byte bound", |c| c.append_bytes = 0),
            ("worker count", |c| c.workers = 5),
            ("job count", |c| c.jobs = 0),
            ("metadata byte bound", |c| c.metadata_bytes = 0),
            ("gate bound", |c| c.gate_ms = 5_001),
            ("spool quota floor", |c| c.spool_quota_bytes = 1024),
            ("spool quota ceiling", |c| {
                c.spool_quota_bytes = 1024 * 1024 * 1024;
            }),
            ("empty store path", |c| c.path = Some(PathBuf::new())),
            ("empty spool path", |c| c.spool_path = Some(PathBuf::new())),
        ];
        for (label, mutate) in cases {
            let mut capture = CaptureConfig::default();
            mutate(&mut capture);
            assert!(capture.validate().is_err(), "{label}");
        }
    }

    #[test]
    fn every_valid_config_can_open_the_store() {
        // M1 regression: the config must never accept a value the store rejects.
        type Case = (&'static str, fn(&mut CaptureConfig));
        let edge: [Case; 8] = [
            ("quota floor", |c| c.quota_bytes = 32 * 1024 * 1024),
            ("quota ceiling", |c| c.quota_bytes = 2 * 1024 * 1024 * 1024),
            ("ttl floor", |c| c.ttl_ms = 1000),
            ("ttl ceiling", |c| c.ttl_ms = 24 * 60 * 60 * 1000),
            ("ram floor", |c| c.ram_bytes = 1024 * 1024),
            ("ram ceiling", |c| c.ram_bytes = 1024 * 1024 * 1024),
            ("threshold ceiling", |c| {
                c.ram_threshold = hydra_domain::capture::MAX_MESSAGE_BYTES;
            }),
            ("append ceiling", |c| c.append_bytes = 64 * 1024 * 1024),
        ];
        for (label, mutate) in edge {
            let mut capture = CaptureConfig::default();
            mutate(&mut capture);
            assert!(capture.validate().is_ok(), "{label}: config rejected");
            assert!(
                capture
                    .store_config_at(capture.store_path())
                    .validate()
                    .is_ok(),
                "{label}: store rejected a valid config"
            );
        }
    }

    #[test]
    fn capture_maps_to_the_store_config() {
        let capture = CaptureConfig {
            path: Some("/tmp/hydra-capture-config".into()),
            ..CaptureConfig::default()
        };
        let store = capture.store_config_at(capture.store_path());
        assert_eq!(store.path, capture.store_path());
        assert_eq!(store.quota_bytes, capture.quota_bytes);
        assert_eq!(store.ttl_ms, capture.ttl_ms);
        assert_eq!(store.ram_bytes, capture.ram_bytes);
        assert_eq!(store.ram_threshold, capture.ram_threshold);
        assert_eq!(store.append_chunks, capture.append_chunks);
        assert_eq!(store.append_bytes, capture.append_bytes);
    }

    #[test]
    fn capture_maps_to_the_worker_config() {
        let capture = CaptureConfig {
            workers: 3,
            jobs: 32,
            metadata_bytes: 4 * 1024 * 1024,
            gate_ms: 100,
            ..CaptureConfig::default()
        };
        let workers = capture.workers_config();
        assert_eq!(workers.workers, 3);
        assert_eq!(workers.jobs, 32);
        assert_eq!(workers.metadata_bytes, 4 * 1024 * 1024);
        assert_eq!(workers.gate_ms, 100);
    }
}
