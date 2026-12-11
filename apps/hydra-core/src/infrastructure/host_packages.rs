//! System-python dependency preparation: a persistent pip `--target` directory
//! installed by a bounded Core child, so bare-python runs start without network
//! resolution. The uv launcher does its own resolution and never calls this.
use super::operations::{HostRuntimeSettings, PythonRuntime};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tokio::process::Command;

const MARKER_FILE: &str = ".hydra-packages";

fn package_digest(packages: &[String]) -> String {
    let mut joined = packages.to_vec();
    joined.sort();
    joined.join("\n");
    let mut hasher = Sha256::new();
    hasher.update(joined.join("\n").as_bytes());
    format!("{:x}", hasher.finalize())
}

pub fn pylibs_directory(work_dir: &Path) -> PathBuf {
    work_dir.join("pylibs")
}

/// Ensure the persistent pip `--target` tree matches `packages`, installing
/// through `<system_python> -m pip` when the marker does not match. Empty
/// packages never spawn pip. Returns the directory to expose as PYTHONPATH.
pub(crate) async fn ensure_installed(
    settings: &HostRuntimeSettings,
    packages: &[String],
    deadline: tokio::time::Instant,
) -> anyhow::Result<PathBuf> {
    let pylibs = pylibs_directory(&settings.work_dir);
    if packages.is_empty() {
        return Ok(pylibs);
    }
    anyhow::ensure!(
        settings.system_python.is_absolute(),
        "system_python path must be absolute"
    );
    let marker = package_digest(packages);
    if std::fs::read_to_string(pylibs.join(MARKER_FILE)).is_ok_and(|saved| saved == marker) {
        return Ok(pylibs);
    }
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&pylibs)?;
    std::fs::set_permissions(&pylibs, std::fs::Permissions::from_mode(0o700))?;
    let cache = settings.work_dir.join("pip-cache");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&cache)?;
    let mut command = Command::new(&settings.system_python);
    command
        .arg("-m")
        .arg("pip")
        .arg("--disable-pip-version-check")
        .arg("--no-cache-dir")
        .arg("install")
        .arg("--target")
        .arg(&pylibs)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", settings.work_dir.join("home"))
        .env("PIP_CACHE_DIR", &cache)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .process_group(0);
    let mut child = command
        .spawn()
        .map_err(|e| anyhow::anyhow!("pip install failed to start via {}: {e}", settings.system_python.display()))?;
    let mut out_pipe = child.stdout.take().unwrap();
    let mut err_pipe = child.stderr.take().unwrap();
    let reader = tokio::spawn(async move {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut out_pipe, &mut stdout).await;
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut err_pipe, &mut stderr).await;
        (stdout, stderr)
    });
    let status = match tokio::time::timeout_at(deadline, child.wait()).await {
        Ok(status) => status?,
        Err(_) => anyhow::bail!("pip install timed out"),
    };
    let (_, stderr) = reader.await.unwrap_or_default();
    anyhow::ensure!(
        status.success(),
        "pip install failed ({}): {}",
        status,
        String::from_utf8_lossy(&stderr).chars().rev().take(1024).collect::<String>().chars().rev().collect::<String>()
    );
    std::fs::write(pylibs.join(MARKER_FILE), &marker)?;
    Ok(pylibs)
}

/// Build the exploit command for the configured Python launcher. Returns the
/// command and whether PYTHONPATH injection into the run environment is needed.
pub(crate) fn python_command(
    settings: &HostRuntimeSettings,
    entrypoint: &Path,
    packages: &[String],
) -> anyhow::Result<(Command, bool)> {
    match settings.python_runtime {
        PythonRuntime::Uv => {
            anyhow::ensure!(
                settings.uv.is_absolute(),
                "uv path must be absolute"
            );
            let mut command = Command::new(&settings.uv);
            command.arg("run").arg("--no-project");
            for package in packages {
                command.arg("--with").arg(package);
            }
            command.arg("python").arg("-u").arg(entrypoint);
            Ok((command, false))
        }
        PythonRuntime::System => {
            anyhow::ensure!(
                settings.system_python.is_absolute(),
                "system_python path must be absolute"
            );
            let mut command = Command::new(&settings.system_python);
            command.arg("-u").arg(entrypoint);
            Ok((command, true))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    fn settings_with(work_dir: &Path, system_python: &Path) -> HostRuntimeSettings {
        HostRuntimeSettings {
            uv: "/usr/bin/uv".into(),
            python_runtime: PythonRuntime::System,
            system_python: system_python.to_path_buf(),
            work_dir: work_dir.to_path_buf(),
        }
    }

    #[test]
    fn uv_launcher_argv_is_unchanged_and_needs_no_pythonpath() {
        let settings = HostRuntimeSettings {
            uv: "/usr/bin/uv".into(),
            python_runtime: PythonRuntime::Uv,
            system_python: "/usr/bin/python3".into(),
            work_dir: "/w".into(),
        };
        let entrypoint = Path::new("/w/run/exploit.py");
        let (command, pythonpath) =
            python_command(&settings, entrypoint, &["requests".into()]).unwrap();
        let std = command.as_std();
        assert_eq!(std.get_program(), Path::new("/usr/bin/uv"));
        let argv: Vec<String> = std
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            argv,
            vec!["run", "--no-project", "--with", "requests", "python", "-u", "/w/run/exploit.py"]
        );
        assert!(!pythonpath);
    }

    #[test]
    fn system_launcher_runs_bare_python_with_pythonpath() {
        let settings = HostRuntimeSettings {
            uv: "/usr/bin/uv".into(),
            python_runtime: PythonRuntime::System,
            system_python: "/opt/py/bin/python3".into(),
            work_dir: "/w".into(),
        };
        let entrypoint = Path::new("/w/run/exploit.py");
        let (command, pythonpath) = python_command(&settings, entrypoint, &[]).unwrap();
        let std = command.as_std();
        assert_eq!(std.get_program(), Path::new("/opt/py/bin/python3"));
        let argv: Vec<String> = std
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(argv, vec!["-u", "/w/run/exploit.py"]);
        assert!(pythonpath);
    }

    #[test]
    fn system_launcher_rejects_packages_without_uv() {
        // System launcher serves packages from the persistent tree; the argv
        // itself must never carry --with flags (no uv involved).
        let settings = HostRuntimeSettings {
            uv: "/usr/bin/uv".into(),
            python_runtime: PythonRuntime::System,
            system_python: "/usr/bin/python3".into(),
            work_dir: "/w".into(),
        };
        let entrypoint = Path::new("/w/run/exploit.py");
        let (command, _) =
            python_command(&settings, entrypoint, &["pwntools==4.15.0".into()]).unwrap();
        let argv: Vec<String> = command
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!argv.iter().any(|a| a.contains("pwntools")));
    }

    #[tokio::test]
    async fn empty_packages_never_spawn_pip_or_write_marker() {
        let directory =
            std::env::temp_dir().join(format!("hydra-pkgs-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let settings = settings_with(&directory, Path::new("/nonexistent/python"));
        let pylibs = ensure_installed(&settings, &[], tokio::time::Instant::now() + std::time::Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(pylibs, pylibs_directory(&directory));
        assert!(!pylibs.join(MARKER_FILE).exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn packages_install_once_then_skip_until_the_list_changes() {
        let directory =
            std::env::temp_dir().join(format!("hydra-pkgs-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        // Fake python that counts pip invocations and pretends to install.
        let python = directory.join("python");
        std::fs::write(
            &python,
            format!(
                "#!/bin/bash\necho invoked >> {0}/pip-invocations\nexec true\n",
                directory.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o700)).unwrap();
        let settings = settings_with(&directory, &python);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let packages = vec!["requests".to_string(), "idna==3.10".to_string()];
        let pylibs = ensure_installed(&settings, &packages, deadline).await.unwrap();
        assert_eq!(pylibs, pylibs_directory(&directory));
        assert!(pylibs.join(MARKER_FILE).is_file());
        assert_eq!(
            std::fs::read_to_string(directory.join("pip-invocations")).unwrap(),
            "invoked\n"
        );
        // Same list: marker matches, pip is not invoked again.
        ensure_installed(&settings, &packages, deadline).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(directory.join("pip-invocations")).unwrap(),
            "invoked\n"
        );
        // Changed list reinstalls.
        let changed = vec!["requests".to_string()];
        ensure_installed(&settings, &changed, deadline).await.unwrap();
        let invocations = std::fs::read_to_string(directory.join("pip-invocations")).unwrap();
        assert_eq!(invocations.lines().count(), 2);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn digest_is_order_independent() {
        let a = package_digest(&["requests".into(), "idna==3.10".into()]);
        let b = package_digest(&["idna==3.10".into(), "requests".into()]);
        let c = package_digest(&["requests".into()]);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
