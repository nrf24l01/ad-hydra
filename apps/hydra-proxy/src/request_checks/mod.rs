//! Optional, networkless checks on requests to locally defended services.
use anyhow::{Context, ensure};
use hydra_domain::Service;
use serde::{Deserialize, Serialize};
mod settings;
use settings::ManagedManifest;
pub(crate) use settings::{Policy, Settings, StaleRevision};
use std::{
    collections::HashSet,
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{Mutex, RwLock},
    time::{Duration, Instant},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub(super) id: String,
    pub(super) services: Vec<String>,
    pub(super) script: PathBuf,
    pub(super) timeout_ms: u64,
    pub(super) on_error: Fallback,
    #[serde(default)]
    pub(super) runtime: Runtime,
    #[serde(skip)]
    pub(super) managed: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Fallback {
    Allow,
    Block,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Runtime {
    #[default]
    Python,
    Wasm,
}

impl Runtime {
    fn spawn_runtime(self) -> hydra_request_checkers::Runtime {
        match self {
            Self::Python => hydra_request_checkers::Runtime::Python,
            Self::Wasm => hydra_request_checkers::Runtime::Wasm,
        }
    }
}

#[derive(Default)]
pub(crate) struct Checks {
    current: RwLock<settings::Applied>,
    path: Option<PathBuf>,
    root: Option<PathBuf>,
    update: Mutex<()>,
    checkers: RwLock<Vec<std::sync::Arc<Checker>>>,
    status: Mutex<Status>,
}

#[derive(Default)]
struct Status {
    errors: u64,
    last_error: String,
    last_logged: Option<Instant>,
}

pub(super) struct Checker {
    policy: Config,
    state: PathBuf,
    pub(super) managed: bool,
    retired: std::sync::atomic::AtomicBool,
    worker: hydra_request_checkers::CheckerSupervisor,
}

impl Checks {
    pub(crate) fn open(root: &Path, configs: Vec<Config>) -> anyhow::Result<Self> {
        let mut configs = configs;
        let root = if root.is_absolute() {
            root.to_path_buf()
        } else {
            std::env::current_dir()?.join(root)
        };
        private_directory(&root)?;
        let managed_dir = root.join("managed");
        private_directory(&managed_dir)?;
        let manifest = root.join("managed.json");
        let mut active = HashSet::new();
        if manifest.exists() {
            let meta = manifest.symlink_metadata()?;
            ensure!(
                meta.is_file()
                    && meta.len() <= 2 * 1024 * 1024
                    && meta.mode() & 0o077 == 0
                    && meta.uid() == nix::unistd::geteuid().as_raw(),
                "invalid managed checker manifest"
            );
            let saved: ManagedManifest = serde_json::from_slice(&std::fs::read(&manifest)?)?;
            ensure!(
                saved.programs.len() <= 4,
                "managed checker manifest exceeds checker limit"
            );
            active = saved
                .programs
                .iter()
                .map(|entry| entry.file.clone())
                .collect();
            for entry in saved.programs {
                let id = entry.id;
                validate_id(&id)?;
                ensure!(
                    Path::new(&entry.file)
                        .file_name()
                        .is_some_and(|n| n == std::ffi::OsStr::new(&entry.file))
                        && !entry.file.contains(".."),
                    "invalid managed checker filename"
                );
                let path = managed_dir.join(entry.file);
                let meta = path.symlink_metadata()?;
                ensure!(
                    meta.is_file()
                        && meta.len() <= 256 * 1024
                        && meta.mode() & 0o077 == 0
                        && meta.uid() == nix::unistd::geteuid().as_raw(),
                    "invalid managed checker source"
                );
                configs.push(Config {
                    id,
                    services: vec![],
                    script: path,
                    timeout_ms: 250,
                    on_error: Fallback::Block,
                    runtime: Runtime::Python,
                    managed: true,
                });
            }
        }
        for entry in std::fs::read_dir(&managed_dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|ext| ext == "py")
                && !path
                    .file_name()
                    .is_some_and(|name| active.contains(&name.to_string_lossy().to_string()))
            {
                let _ = std::fs::remove_file(path);
            }
        }
        ensure!(configs.len() <= 4, "at most four request checkers");
        private_directory(&root)?;
        let root = root.canonicalize()?;
        let mut ids = HashSet::new();
        let mut checks = Self {
            root: Some(root.clone()),
            ..Self::default()
        };
        for mut policy in configs {
            validate_id(&policy.id)?;
            ensure!(
                !policy.id.is_empty()
                    && policy.id.len() <= 32
                    && policy
                        .id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    && ids.insert(policy.id.clone()),
                "invalid or duplicate request checker ID"
            );
            ensure!(
                policy.script.is_absolute(),
                "request checker script must use an absolute path"
            );
            let meta = policy
                .script
                .symlink_metadata()
                .context("inspect request checker script")?;
            ensure!(
                meta.is_file() && meta.len() <= 256 * 1024 && meta.mode() & 0o022 == 0,
                "request checker script must be a regular file under 256 KiB without group or world write access"
            );
            let script = policy.script.canonicalize()?;
            ensure!(
                policy.managed || !script.starts_with(&root),
                "request checker script must be outside writable checker state"
            );
            policy.script = script;
            let state = root.join(&policy.id);
            private_directory(&state)?;
            let managed = policy.managed;
            checks
                .checkers
                .get_mut()
                .unwrap()
                .push(std::sync::Arc::new(Checker {
                    policy,
                    state,
                    managed,
                    retired: std::sync::atomic::AtomicBool::new(false),
                    worker: Default::default(),
                }));
        }
        checks.path = Some(root.join("settings.json"));
        checks.load_settings()?;
        Ok(checks)
    }

    pub(crate) async fn allow(&self, service: &Service, bytes: &[u8]) -> bool {
        let Some((checker, timeout_ms, on_error)) = self.checker(service) else {
            return true;
        };
        if service.forwarding.is_some() {
            self.failure(&checker, service, "incompatible forwarding destination");
            return false;
        }
        match checker.check(bytes, timeout_ms).await {
            Ok(allow) => allow,
            Err(reason) => {
                self.failure(&checker, service, reason);
                matches!(on_error, Fallback::Allow)
            }
        }
    }

    pub(crate) fn framing_failure(&self, service: &Service) -> bool {
        self.checker(service).is_none_or(|(checker, _, on_error)| {
            self.failure(&checker, service, "HTTP request framing failed");
            service.forwarding.is_none() && matches!(on_error, Fallback::Allow)
        })
    }

    fn checker(&self, service: &Service) -> Option<(std::sync::Arc<Checker>, u64, Fallback)> {
        let current = self.current.read().unwrap_or_else(|e| e.into_inner());
        let (checker, timeout_ms, on_error) = current.services.get(&service.id)?;
        Some((checker.clone(), *timeout_ms, *on_error))
    }

    fn failure(&self, checker: &Checker, service: &Service, reason: &'static str) {
        let mut status = self.status.lock().unwrap_or_else(|e| e.into_inner());
        status.errors = status.errors.saturating_add(1);
        status.last_error = format!("{}: {reason}", checker.policy.id);
        let now = Instant::now();
        if status
            .last_logged
            .is_none_or(|previous| now.duration_since(previous) >= Duration::from_secs(1))
        {
            tracing::warn!(checker = %checker.policy.id, service = %service.id, reason, "request checker error");
            status.last_logged = Some(now);
        }
    }

    pub(crate) fn status(&self) -> (u64, String) {
        let status = self.status.lock().unwrap_or_else(|e| e.into_inner());
        (status.errors, status.last_error.clone())
    }
}

impl Drop for Checker {
    fn drop(&mut self) {
        if self.managed && self.retired.load(std::sync::atomic::Ordering::Acquire) {
            let path = self.policy.script.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    let _ = std::fs::remove_file(path);
                });
            } else {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

fn private_directory(path: &Path) -> anyhow::Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).context("create request checker state"),
    }
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_dir() && meta.uid() == nix::unistd::geteuid().as_raw() && meta.mode() & 0o077 == 0,
        "request checker state must be a private directory owned by Proxy"
    );
    Ok(())
}

pub(crate) fn validate_id(id: &str) -> anyhow::Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 32
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && id != "managed",
        "invalid request checker ID"
    );
    Ok(())
}

impl Checker {
    async fn check(&self, bytes: &[u8], timeout_ms: u64) -> Result<bool, &'static str> {
        let options = hydra_request_checkers::SpawnOptions {
            script: self.policy.script.clone(),
            state: self.state.clone(),
            runtime: self.policy.runtime.spawn_runtime(),
        };
        self.worker
            .decide(&options, bytes, Duration::from_millis(timeout_ms))
            .await
            .map_err(|error| match error {
                hydra_request_checkers::SupervisorError::Oversize => "request exceeds input limit",
                hydra_request_checkers::SupervisorError::Busy => "worker busy",
                hydra_request_checkers::SupervisorError::Restarting => "worker restarting",
                hydra_request_checkers::SupervisorError::SpawnFailed => {
                    "could not start isolated worker"
                }
                hydra_request_checkers::SupervisorError::WorkerExited => {
                    "worker exited or returned an invalid decision"
                }
                hydra_request_checkers::SupervisorError::TimedOut => "worker timed out",
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;
    use tokio::process::Command;

    #[test]
    fn managed_python_programs_commit_revision_and_survive_restart() {
        let root = std::env::temp_dir().join(format!("hydra-managed-{}", uuid::Uuid::new_v4()));
        let checks = Checks::open(&root, vec![]).unwrap();
        let settings = checks
            .put_program(
                0,
                "managed-one".into(),
                "def check(request):\n    return True\n".into(),
            )
            .unwrap();
        assert_eq!(settings.revision, 1);
        assert_eq!(checks.programs_snapshot().unwrap().programs.len(), 1);
        assert!(
            checks
                .put_program(0, "managed-one".into(), "bad".into())
                .is_err()
        );
        drop(checks);

        let restored = Checks::open(&root, vec![]).unwrap();
        let snapshot = restored.programs_snapshot().unwrap();
        let revision = snapshot.revision;
        let programs = snapshot.programs;
        assert_eq!(revision, 1);
        assert_eq!(programs[0].id, "managed-one");
        assert!(programs[0].source.contains("return True"));
        let settings = restored.delete_program(revision, "managed-one").unwrap();
        assert_eq!(settings.revision, 2);
        drop(restored);

        let empty = Checks::open(&root, vec![]).unwrap();
        assert!(empty.programs_snapshot().unwrap().programs.is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_manifest_commit_keeps_previous_program_and_cleans_candidate() {
        let root =
            std::env::temp_dir().join(format!("hydra-managed-rollback-{}", uuid::Uuid::new_v4()));
        let checks = Checks::open(&root, vec![]).unwrap();
        let created = checks
            .put_program(
                0,
                "checker1".into(),
                "def check(request):\n return True\n".into(),
            )
            .unwrap();
        let old_source = checks.programs_snapshot().unwrap().programs[0]
            .source
            .clone();
        let old_manifest = std::fs::read(root.join("managed.json")).unwrap();
        std::fs::remove_file(root.join("managed.json")).unwrap();
        std::fs::create_dir(root.join("managed.json")).unwrap();
        assert!(
            checks
                .put_program(
                    created.revision,
                    "checker1".into(),
                    "def check(request):\n return False\n".into()
                )
                .is_err()
        );
        assert_eq!(
            checks.programs_snapshot().unwrap().programs[0].source,
            old_source
        );
        std::fs::remove_dir(root.join("managed.json")).unwrap();
        std::fs::write(root.join("managed.json"), old_manifest).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            root.join("managed.json"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        drop(checks);
        let reopened = Checks::open(&root, vec![]).unwrap();
        assert_eq!(
            reopened.programs_snapshot().unwrap().programs[0].source,
            old_source
        );
        drop(reopened);
        std::fs::remove_dir_all(root).unwrap();
    }
    use hydra_domain::Transport;

    fn local_service() -> Service {
        Service {
            backend: hydra_domain::Backend::default(),
            id: "local".into(),
            transport: Transport::Tcp,
            listen_address: Some("127.0.0.1:1234".parse().unwrap()),
            upstream_address: Some("127.0.0.1:2345".parse().unwrap()),
            protocol_id: "raw".into(),
            enabled: true,
            retain_history: false,
            protection: None,
            tls: None,
            forwarding: None,
        }
    }

    #[tokio::test]
    async fn sandbox_uses_persistent_files_and_reports_failures() {
        let Ok(probe) = Command::new("/usr/bin/bwrap")
            .args([
                "--unshare-all",
                "--unshare-user",
                "--disable-userns",
                "--ro-bind",
                "/usr",
                "/usr",
                "--ro-bind-try",
                "/lib",
                "/lib",
                "--ro-bind-try",
                "/lib64",
                "/lib64",
                "/usr/bin/python3",
                "-c",
                "pass",
            ])
            .stderr(Stdio::null())
            .status()
            .await
        else {
            eprintln!("Skipping isolated checker test: bubblewrap unavailable.");
            return;
        };
        if !probe.success() {
            eprintln!("Skipping isolated checker test: user namespaces unavailable.");
            return;
        }

        let root = std::env::temp_dir().join(format!("hydra-checker-{}", uuid::Uuid::new_v4()));
        private_directory(&root).unwrap();
        let script = root.join("check.py");
        std::fs::write(
            &script,
            r#"
from pathlib import Path
import time

def check(request):
    if request == b'timeout':
        time.sleep(3)
    if request == b'exception':
        raise ValueError()
    if request == b'read':
        return Path('/state/marker').read_bytes() == b'written' and not Path('/etc/passwd').exists()
    if request == b'deny':
        return False
    if request == b'write':
        Path('marker').write_bytes(b'written')
        return True
    return False
"#,
        )
        .unwrap();
        let settings = |on_error| {
            vec![Config {
                id: "example".into(),
                services: vec!["local".into()],
                script: script.clone(),
                timeout_ms: 500,
                on_error,
                runtime: Runtime::Python,
                managed: false,
            }]
        };
        let service = local_service();
        let directories = root.join("workers");
        let checks = Checks::open(&directories, settings(Fallback::Block)).unwrap();
        assert!(checks.allow(&service, b"write").await);
        assert!(!checks.allow(&service, b"deny").await);
        assert_eq!(checks.status().0, 0);
        assert_eq!(
            std::fs::read(directories.join("example/marker")).unwrap(),
            b"written"
        );

        drop(checks);
        let checks = Checks::open(&directories, settings(Fallback::Block)).unwrap();
        assert!(checks.allow(&service, b"read").await);
        assert!(!checks.allow(&service, b"timeout").await);
        assert_eq!(checks.status(), (1, "example: worker timed out".into()));
        drop(checks);

        let checks = Checks::open(&directories, settings(Fallback::Allow)).unwrap();
        assert!(checks.allow(&service, b"exception").await);
        assert_eq!(
            checks.status(),
            (
                1,
                "example: worker exited or returned an invalid decision".into()
            )
        );
        drop(checks);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn wasi_checker_persists_files_and_reports_traps() {
        if std::env::var_os("HYDRA_WASMTIME").is_none()
            && !Path::new("/usr/bin/wasmtime").is_file()
            && !Path::new("/usr/local/bin/wasmtime").is_file()
        {
            eprintln!("Skipping WASI checker test: Wasmtime is unavailable.");
            return;
        }
        let root =
            std::env::temp_dir().join(format!("hydra-wasi-checker-{}", uuid::Uuid::new_v4()));
        private_directory(&root).unwrap();
        let script = root.join("check.wasm");
        std::fs::write(
            &script,
            wat::parse_str(include_str!("fixtures/storage.wat")).unwrap(),
        )
        .unwrap();
        let settings = || {
            vec![Config {
                id: "example".into(),
                services: vec!["local".into()],
                script: script.clone(),
                timeout_ms: 1000,
                on_error: Fallback::Block,
                runtime: Runtime::Wasm,
                managed: false,
            }]
        };
        let directory = root.join("workers");
        let service = local_service();
        let checks = Checks::open(&directory, settings()).unwrap();
        assert!(checks.allow(&service, b"w").await, "{:?}", checks.status());
        assert_eq!(
            std::fs::read(directory.join("example/marker")).unwrap(),
            b"x"
        );
        drop(checks);

        let checks = Checks::open(&directory, settings()).unwrap();
        assert!(checks.allow(&service, b"r").await, "{:?}", checks.status());
        assert!(!checks.allow(&service, b"t").await);
        assert_eq!(checks.status().0, 1);
        drop(checks);
        std::fs::remove_dir_all(root).unwrap();
    }
}
