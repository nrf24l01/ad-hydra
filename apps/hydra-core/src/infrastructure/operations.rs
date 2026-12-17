//! Validated execution and checker configuration, loaded at startup from the operator file.
use crate::{
    infrastructure::db::Database,
    modules::{farm, flags},
};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio_util::sync::CancellationToken;

/// The only limit on saved traffic is the total stored size (operator ruling,
/// 2026-12-13): default 1 GiB, valid range 64..65536 MiB.
pub const DEFAULT_TRAFFIC_STORAGE_MIB: u32 = 1024;
pub const MIN_TRAFFIC_STORAGE_MIB: u32 = 64;
pub const MAX_TRAFFIC_STORAGE_MIB: u32 = 65536;

#[derive(Clone, Deserialize, Serialize)]
pub struct Settings {
    /// The maximum total compressed size of stored traffic rows across all
    /// services, in MiB. This is the only limit on saved traffic; it applies
    /// live (retention re-reads it per maintenance pass).
    #[serde(default = "default_traffic_storage_mib")]
    pub traffic_storage_mib: u32,
    #[serde(default = "hydra_compression::default_level")]
    pub traffic_history_compression_level: i32,
    #[serde(default = "default_flag_pattern")]
    pub flag_pattern: Option<String>,
    #[serde(default)]
    pub auto_submit_captured: bool,
    pub checker: Option<Checker>,
    #[serde(default)]
    pub host_runtime: Option<HostRuntimeSettings>,
    /// Operator-approved mirror collector allowlist (never from HTTP). Empty approves no collector;
    /// managed-archive destinations remain usable. A policy or request body can never widen it.
    #[serde(default)]
    pub mirror_allowlist: hydra_domain::mirroring::ApprovedCollectorAllowlist,
    // The retired `traffic_history_per_service_mib` key is deliberately absent:
    // `Settings` does not deny unknown fields, so existing operations files
    // that carry it still load, and the next save drops the ignored key.
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            traffic_storage_mib: DEFAULT_TRAFFIC_STORAGE_MIB,
            traffic_history_compression_level: hydra_compression::DEFAULT_LEVEL,
            flag_pattern: default_flag_pattern(),
            auto_submit_captured: false,
            checker: None,
            host_runtime: None,
            mirror_allowlist: hydra_domain::mirroring::ApprovedCollectorAllowlist::default(),
        }
    }
}
pub fn default_traffic_storage_mib() -> u32 {
    DEFAULT_TRAFFIC_STORAGE_MIB
}
impl Settings {
    /// The valid operator range for the total stored-traffic limit in MiB.
    pub fn validate_storage_mib(mib: u32) -> anyhow::Result<()> {
        anyhow::ensure!(
            (MIN_TRAFFIC_STORAGE_MIB..=MAX_TRAFFIC_STORAGE_MIB).contains(&mib),
            "traffic storage must be 64..65536 MiB in total"
        );
        Ok(())
    }
}
fn default_flag_pattern() -> Option<String> {
    Some("[A-Z0-9]{31}=".into())
}
#[cfg(test)]
mod flag_pattern_defaults {
    use super::Settings;

    #[test]
    fn omitted_pattern_uses_forcad_but_explicit_null_disables_it() {
        let omitted: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(omitted.flag_pattern.as_deref(), Some("[A-Z0-9]{31}="));
        let disabled: Settings = serde_json::from_str(r#"{"flag_pattern":null}"#).unwrap();
        assert_eq!(disabled.flag_pattern, None);
        let custom: Settings = serde_json::from_str(r#"{"flag_pattern":"CUSTOM_[0-9]+"}"#).unwrap();
        assert_eq!(custom.flag_pattern.as_deref(), Some("CUSTOM_[0-9]+"));
    }
}
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PythonRuntime {
    #[default]
    Uv,
    System,
}
fn default_system_python() -> PathBuf {
    PathBuf::from("/usr/bin/python3")
}
#[derive(Clone, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HostRuntimeSettings {
    #[serde(default = "default_uv")]
    #[schema(value_type = String)]
    pub uv: PathBuf,
    #[serde(default)]
    pub python_runtime: PythonRuntime,
    #[serde(default = "default_system_python")]
    #[schema(value_type = String)]
    pub system_python: PathBuf,
    #[schema(value_type = String)]
    pub work_dir: PathBuf,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Checker {
    Https {
        address: SocketAddr,
        host: String,
        path: String,
        bearer: Option<String>,
        #[serde(default)]
        ca_certificate_der: Vec<u8>,
        ca_certificate_path: Option<PathBuf>,
    },
    CustomTcp {
        address: SocketAddr,
        request_template: String,
        accepted_prefix: String,
        secret: Option<String>,
        batch_size: usize,
    },
    Http {
        address: SocketAddr,
        host: String,
        path: String,
        bearer: Option<String>,
    },
    Tcp {
        address: SocketAddr,
        secret: Option<String>,
    },
}
fn default_uv() -> PathBuf {
    "/usr/bin/uv".into()
}
impl Settings {
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(path)?;
        anyhow::ensure!(
            metadata.is_file()
                && metadata.mode() & 0o077 == 0
                && metadata.nlink() == 1
                && metadata.len() <= 65536,
            "operations config must be a private regular file <=64 KiB"
        );
        use std::io::Read;
        let file = std::fs::File::open(path)?;
        let opened = file.metadata()?;
        anyhow::ensure!(
            opened.ino() == metadata.ino() && opened.dev() == metadata.dev(),
            "operations config changed while opening"
        );
        let mut bytes = Vec::new();
        file.take(65537).read_to_end(&mut bytes)?;
        anyhow::ensure!(bytes.len() <= 65536, "operations config exceeds 64 KiB");
        let mut settings: Self = serde_json::from_slice(&bytes)?;
        Self::validate_storage_mib(settings.traffic_storage_mib)?;
        anyhow::ensure!(
            (hydra_compression::MIN_LEVEL..=hydra_compression::MAX_LEVEL)
                .contains(&settings.traffic_history_compression_level),
            "traffic compression level must be 1..=19"
        );
        if let Some(Checker::Https {
            ca_certificate_der,
            ca_certificate_path: Some(certificate),
            ..
        }) = &mut settings.checker
        {
            anyhow::ensure!(
                ca_certificate_der.is_empty(),
                "choose one checker CA source"
            );
            let metadata = std::fs::symlink_metadata(&certificate)?;
            anyhow::ensure!(
                metadata.is_file() && metadata.len() <= 65536,
                "checker CA must be a regular DER file <=64KiB"
            );
            let file = std::fs::File::open(certificate)?;
            file.take(65537).read_to_end(ca_certificate_der)?;
            anyhow::ensure!(
                ca_certificate_der.len() <= 65536,
                "checker CA exceeds 64 KiB"
            );
        }
        Ok(settings)
    }
    pub fn flags(&self) -> flags::Settings {
        flags::Settings {
            pattern: self.flag_pattern.clone(),
            script_runtime: self.host_runtime.clone(),
            auto_submit_captured: self.auto_submit_captured,
            checker: self.checker.as_ref().map(|c| match c {
                Checker::Https {
                    address,
                    host,
                    path,
                    bearer,
                    ca_certificate_der,
                    ..
                } => flags::Checker::Https {
                    address: *address,
                    host: host.clone(),
                    path: path.clone(),
                    bearer: bearer.clone(),
                    ca_certificate_der: ca_certificate_der.clone(),
                },
                Checker::CustomTcp {
                    address,
                    request_template,
                    accepted_prefix,
                    secret,
                    batch_size,
                } => flags::Checker::CustomTcp {
                    address: *address,
                    request_template: request_template.clone(),
                    accepted_prefix: accepted_prefix.clone(),
                    secret: secret.clone(),
                    batch_size: *batch_size,
                },
                Checker::Http {
                    address,
                    host,
                    path,
                    bearer,
                } => flags::Checker::Http {
                    address: *address,
                    host: host.clone(),
                    path: path.clone(),
                    bearer: bearer.clone(),
                },
                Checker::Tcp { address, secret } => flags::Checker::Tcp {
                    address: *address,
                    secret: secret.clone(),
                },
            }),
        }
    }
}
pub struct Runner {
    pub flags: flags::Flags,
    pub host_runtime: Option<HostRuntimeSettings>,
    pub db: Database,
}
impl farm::Runner for Runner {
    fn run(
        &self,
        job: farm::Job,
        cancel: CancellationToken,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<farm::RunOutput>> + Send>>
    {
        let settings = self.host_runtime.clone();
        let flags = self.flags.clone();
        let db = self.db.clone();
        Box::pin(async move {
            let settings =
                settings.ok_or_else(|| anyhow::anyhow!("host runtime not configured"))?;
            crate::infrastructure::host_process::run(settings, job, cancel, flags, db).await
        })
    }
}
pub(crate) fn append_bounded(to: &mut Vec<u8>, bytes: &[u8]) {
    let limit = farm::runtimes::chunks::PREVIEW_BYTES;
    let n = limit.saturating_sub(to.len()).min(bytes.len());
    to.extend_from_slice(&bytes[..n]);
}
pub fn runner(
    host_runtime: Option<HostRuntimeSettings>,
    flags: flags::Flags,
    db: Database,
) -> Arc<dyn farm::Runner> {
    Arc::new(Runner {
        host_runtime,
        flags,
        db,
    })
}

/// Batch attribution is explicit and restricted to this immutable job's targets.
pub(crate) fn batch_captures(
    flags: &flags::Flags,
    bytes: &[u8],
    targets: &[farm::Target],
) -> anyhow::Result<Vec<(String, String)>> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Capture {
        target_id: String,
        flag: String,
    }
    let mut captures = Vec::new();
    for line in bytes.split(|b| *b == b'\n') {
        let Ok(capture) = serde_json::from_slice::<Capture>(line) else {
            continue;
        };
        if capture.flag.len() > 256 || !targets.iter().any(|t| t.id == capture.target_id) {
            continue;
        }
        if flags
            .extract(capture.flag.as_bytes())?
            .iter()
            .any(|value| value == &capture.flag)
        {
            captures.push((capture.target_id, capture.flag));
        }
    }
    Ok(captures)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn batch_flags_require_full_match_and_selected_target() {
        use crate::{
            infrastructure::{crypto::Crypto, db::Database},
            modules::auth::AuthState,
        };
        use std::os::unix::fs::DirBuilderExt;
        let directory = std::env::temp_dir().join(format!("hydra-batch-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let auth = AuthState::new(
            Database::open(directory.join("db")).await.unwrap(),
            Crypto::load(&directory.join("key")).unwrap(),
        );
        let flags = flags::Flags::open(
            auth,
            flags::Settings {
                pattern: Some("FLAG_[A-Z]+".into()),
                auto_submit_captured: false,
                checker: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let target = farm::Target {
            id: "selected".into(),
            name: "selected".into(),
            host: "192.0.2.1".into(),
            port: 9000,
            transport: "udp".into(),
            enabled: true,
            revision: 1,
        };
        let lines = br#"{"target_id":"selected","flag":"FLAG_GOOD"}
{"target_id":"unselected","flag":"FLAG_BAD"}
{"target_id":"selected","flag":"prefix FLAG_BAD"}
FLAG_UNATTRIBUTED
"#;
        assert_eq!(
            batch_captures(&flags, lines, &[target]).unwrap(),
            vec![("selected".into(), "FLAG_GOOD".into())]
        );
        drop(flags);
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn aggregate_output_loss_is_explicit_and_bounded() {
        let mut output = Vec::new();
        append_bounded(&mut output, &vec![b'x'; 1024 * 1024]);
        append_bounded(&mut output, b"extra");
        assert_eq!(output.len(), farm::runtimes::chunks::PREVIEW_BYTES);
        assert!(output.iter().all(|b| *b == b'x'));
    }

    #[test]
    fn legacy_config_with_deprecated_fields_still_parses() {
        // The retired per-service key is accepted (ignored) so existing
        // operations files load; it no longer governs anything.
        let json = r#"{"traffic_history_per_service_mib":64,"execution_mode":"sandbox","sandbox":{"delegated_cgroup":"/x","runtime_dir":"/y","bwrap":"/b","ip":"/i","uv":"/u"},"flag_pattern":"[A-Z0-9]{31}=","auto_submit_captured":false}"#;
        let settings: Settings = serde_json::from_str(json).unwrap();
        assert_eq!(settings.flag_pattern.as_deref(), Some("[A-Z0-9]{31}="));
        assert!(!settings.auto_submit_captured);
    }

    #[test]
    fn default_traffic_storage_mib_is_1024() {
        let settings: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(settings.traffic_storage_mib, 1024);
        assert_eq!(Settings::default().traffic_storage_mib, 1024);
    }

    #[test]
    fn a_legacy_operations_file_with_only_the_per_service_key_loads() {
        let json = r#"{"traffic_history_per_service_mib":128,"flag_pattern":"[A-Z0-9]{31}=","auto_submit_captured":false}"#;
        let settings: Settings = serde_json::from_str(json).unwrap();
        assert_eq!(settings.traffic_storage_mib, 1024);
    }

    #[test]
    fn invalid_traffic_storage_values_are_rejected() {
        let settings = Settings {
            traffic_storage_mib: 63,
            ..Settings::default()
        };
        assert!(Settings::validate_storage_mib(settings.traffic_storage_mib).is_err());
        let settings = Settings {
            traffic_storage_mib: 65537,
            ..Settings::default()
        };
        assert!(Settings::validate_storage_mib(settings.traffic_storage_mib).is_err());
        assert!(Settings::validate_storage_mib(64).is_ok());
        assert!(Settings::validate_storage_mib(65536).is_ok());
    }

    #[test]
    fn host_runtime_defaults_to_uv_launcher() {
        let json =
            r#"{"host_runtime":{"uv":"/usr/bin/uv","work_dir":"/var/lib/hydra-core/farm-host"}}"#;
        let settings: Settings = serde_json::from_str(json).unwrap();
        let host = settings.host_runtime.unwrap();
        assert_eq!(host.python_runtime, PythonRuntime::Uv);
        assert_eq!(host.system_python, PathBuf::from("/usr/bin/python3"));
        assert_eq!(host.uv, PathBuf::from("/usr/bin/uv"));
    }

    #[test]
    fn system_launcher_round_trips() {
        let json = r#"{"host_runtime":{"uv":"/usr/bin/uv","work_dir":"/w","python_runtime":"system","system_python":"/opt/py/bin/python3"}}"#;
        let settings: Settings = serde_json::from_str(json).unwrap();
        let host = settings.host_runtime.unwrap();
        assert_eq!(host.python_runtime, PythonRuntime::System);
        assert_eq!(host.system_python, PathBuf::from("/opt/py/bin/python3"));
        let rendered = serde_json::to_value(&host).unwrap();
        assert_eq!(rendered["python_runtime"], "system");
        assert_eq!(rendered["system_python"], "/opt/py/bin/python3");
    }
}
