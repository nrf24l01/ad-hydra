//! Bounded last-known-good state and applied revision.
//!
//! Guard persists only what it needs to restart into the same observation state:
//! the Guard instance identity, the desired/applied snapshot revision and the
//! last-known-good validated scope plan. It never persists Core state and never
//! claims an apply happened when it did not.

use crate::config::scope::ScopePlan;
use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub mod ids;
pub mod runtime;

pub use runtime::State;

pub const STATE_VERSION: u32 = 1;
const MAX_STATE_BYTES: u64 = 256 * 1024;

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PersistedScopeService {
    pub service_id: String,
    pub transport: String,
    pub interface: String,
    pub local_address: String,
    pub ports: Vec<u16>,
    /// Requested inspection mode, so a restored last-known-good plan
    /// recompiles rules against the same capability as the original apply.
    /// Absent in pre-inline state files; those were all observe.
    #[serde(default)]
    pub inspection_mode: String,
}

/// Snapshot of what Guard believes it last applied. `applied_revision = 0`
/// means nothing has been applied yet.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Persisted {
    pub version: u32,
    pub instance_id: String,
    pub desired_revision: u64,
    pub applied_revision: u64,
    pub last_good: Vec<PersistedScopeService>,
    pub kernel_available: bool,
    pub cleanup_verified: bool,
    /// Last mirror snapshot Core accepted and Guard applied. `None` means no
    /// mirror snapshot has been applied on this Guard yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror: Option<PersistedMirror>,
}

/// Last-known-good mirror state. Guard persists only what it needs to report the
/// applied revision honestly after a restart; Core remains the policy of record.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PersistedMirror {
    pub applied_revision: u64,
    pub desired_revision: u64,
    pub enabled: bool,
}

impl Persisted {
    pub fn new(instance_id: impl Into<String>) -> Self {
        Self {
            version: STATE_VERSION,
            instance_id: instance_id.into(),
            ..Self::default()
        }
    }

    fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.version == STATE_VERSION,
            "unsupported guard state version {}",
            self.version
        );
        ensure!(
            !self.instance_id.is_empty() && self.instance_id.len() <= 128,
            "invalid persisted instance id"
        );
        ensure!(
            self.last_good.len() <= 128,
            "persisted scope exceeds 128 services"
        );
        for service in &self.last_good {
            ensure!(
                !service.service_id.is_empty()
                    && service.service_id.len() <= 128
                    && !service.interface.is_empty()
                    && service.interface.len() <= 15
                    && !service.local_address.is_empty(),
                "invalid persisted scope service"
            );
        }
        Ok(())
    }

    pub fn from_plan(instance_id: &str, plan: &ScopePlan, applied_revision: u64) -> Self {
        Self {
            version: STATE_VERSION,
            instance_id: instance_id.into(),
            desired_revision: applied_revision,
            applied_revision,
            last_good: plan
                .services
                .iter()
                .map(|service| PersistedScopeService {
                    service_id: service.service_id.clone(),
                    transport: service.transport.as_str().into(),
                    interface: service.interface.clone(),
                    local_address: service.local_address.to_string(),
                    ports: service.ports.clone(),
                    inspection_mode: service.inspection_mode.as_str().into(),
                })
                .collect(),
            kernel_available: false,
            cleanup_verified: false,
            mirror: None,
        }
    }

    /// Rebuild a validated plan from persisted state. A malformed entry is an
    /// error, never silently skipped.
    pub fn to_plan(&self) -> Result<ScopePlan, String> {
        let mut services = Vec::with_capacity(self.last_good.len());
        for service in &self.last_good {
            let transport = match service.transport.as_str() {
                "tcp" => crate::flows::Transport::Tcp,
                "udp" => crate::flows::Transport::Udp,
                other => return Err(format!("unknown persisted transport {other:?}")),
            };
            let address = service
                .local_address
                .parse()
                .map_err(|_| format!("invalid persisted address {:?}", service.local_address))?;
            services.push(crate::config::scope::ScopeService {
                service_id: service.service_id.clone(),
                transport,
                interface: service.interface.clone(),
                local_address: address,
                ports: service.ports.clone(),
                inspection_mode: parse_persisted_mode(&service.inspection_mode)?,
            });
        }
        Ok(ScopePlan { services })
    }
}

/// Parse a persisted inspection mode. Empty (pre-inline state files) means
/// observe; anything unknown is an error, never a silent downgrade.
fn parse_persisted_mode(mode: &str) -> Result<hydra_domain::InspectionMode, String> {
    match mode {
        "" | "observe" => Ok(hydra_domain::InspectionMode::Observe),
        "inline" => Ok(hydra_domain::InspectionMode::Inline),
        other => Err(format!("unknown persisted inspection mode {other:?}")),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LoadOutcome {
    Fresh(Persisted),
    Restored(Persisted),
}

pub struct StateStore {
    path: PathBuf,
}

impl StateStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load the persisted state if present. A missing file is a fresh start; a
    /// corrupt file is an error so the operator sees it instead of silently
    /// losing the last-known-good plan.
    pub async fn load(&self) -> anyhow::Result<Option<Persisted>> {
        let bytes = match tokio::fs::read(&self.path).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("read {}", self.path.display()));
            }
        };
        ensure!(
            bytes.len() as u64 <= MAX_STATE_BYTES,
            "guard state exceeds 256 KiB"
        );
        let persisted: Persisted = serde_json::from_slice(&bytes)
            .with_context(|| format!("parse {}", self.path.display()))?;
        persisted.validate()?;
        Ok(Some(persisted))
    }

    /// Write state atomically: a private sibling temp file is fsynced and
    /// renamed, so a crash never leaves a half-written last-known-good file.
    pub async fn save(&self, persisted: &Persisted) -> anyhow::Result<()> {
        persisted.validate()?;
        let bytes = serde_json::to_vec(persisted).context("encode guard state")?;
        ensure!(
            bytes.len() as u64 <= MAX_STATE_BYTES,
            "guard state exceeds 256 KiB"
        );
        let parent = self
            .path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("state path has no parent"))?;
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("create {}", parent.display()))?;
        let temporary = self.path.with_extension("json.tmp");
        {
            use tokio::io::AsyncWriteExt;
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temporary)
                .await
                .with_context(|| format!("open {}", temporary.display()))?;
            file.write_all(&bytes)
                .await
                .with_context(|| format!("write {}", temporary.display()))?;
            // Durability: the data must reach disk before the rename is visible,
            // or a crash could leave a renamed-but-empty file.
            file.sync_all()
                .await
                .with_context(|| format!("fsync {}", temporary.display()))?;
        }
        tokio::fs::rename(&temporary, &self.path)
            .await
            .with_context(|| format!("publish {}", self.path.display()))?;
        // Fsync the parent directory so the rename itself is durable.
        if let Ok(dir) = tokio::fs::File::open(parent).await {
            let _ = dir.sync_all().await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::Transport;

    fn plan() -> ScopePlan {
        ScopePlan {
            services: vec![crate::config::scope::ScopeService {
                service_id: "svc".into(),
                transport: Transport::Tcp,
                interface: "lab0".into(),
                local_address: "10.213.77.1".parse().unwrap(),
                ports: vec![21080],
                inspection_mode: hydra_domain::InspectionMode::Observe,
            }],
        }
    }

    #[test]
    fn plan_round_trips_through_persisted_state() {
        let persisted = Persisted::from_plan("instance-a", &plan(), 7);
        assert_eq!(persisted.applied_revision, 7);
        assert_eq!(persisted.to_plan().unwrap(), plan());
        assert!(!persisted.cleanup_verified);
    }

    #[test]
    fn corrupt_state_is_an_error_not_a_silent_reset() {
        let mut persisted = Persisted::new("instance-a");
        persisted.version = 99;
        let encoded = serde_json::to_vec(&persisted).unwrap();
        let decoded: Persisted = serde_json::from_slice(&encoded).unwrap();
        assert!(decoded.validate().is_err());
        persisted.version = 1;
        persisted.last_good = vec![PersistedScopeService {
            service_id: "svc".into(),
            transport: "sctp".into(),
            interface: "lab0".into(),
            local_address: "10.213.77.1".into(),
            ports: vec![1],
            inspection_mode: String::new(),
        }];
        assert!(persisted.validate().is_ok());
        assert!(persisted.to_plan().is_err());
    }

    #[test]
    fn applied_and_desired_stay_separate() {
        let mut persisted = Persisted::from_plan("instance-a", &plan(), 3);
        persisted.desired_revision = 4;
        assert_eq!(persisted.applied_revision, 3);
        assert_ne!(persisted.desired_revision, persisted.applied_revision);
    }
}
