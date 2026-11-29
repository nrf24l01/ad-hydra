//! Host runtime layout for the dynamic ELF loader.
//!
//! Every dynamically linked payload asks the kernel for `/lib64/ld-linux-x86-64.so.2`.
//! Distributions expose that path differently:
//!
//! * merged-`/usr` hosts (Arch, merged Debian/Ubuntu) have `/lib` and `/lib64` as
//!   symlinks into `/usr`; the loader can live in `/usr/lib` (Arch) or `/usr/lib64`
//!   (Debian/Ubuntu).
//! * split-`/usr` hosts have real `/lib` and `/lib64` directories.
//!
//! Hardcoding one layout breaks the other, and a wrong guess makes `execvp` fail with
//! `ENOENT` before the payload starts. The decision below is a pure function over a
//! filesystem probe so both layouts can be tested without mounts or host mutation.
use super::{Result, SandboxError};
use std::{
    ffi::OsString,
    path::{Component, Path, PathBuf},
};

/// x86-64 glibc loader requested by every dynamically linked binary.
pub const LOADER: &str = "ld-linux-x86-64.so.2";

/// One mount the sandbox needs so `/lib` and `/lib64` behave like the host.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RuntimeMount {
    /// Recreate a host symlink inside the namespace, e.g. `/lib64 -> usr/lib64`.
    Symlink { link: String, target: String },
    /// Bind an existing host directory read-only, e.g. split-`/usr` `/lib64`.
    ReadOnlyBind { host: String, guest: String },
}

/// Resolved `/lib` and `/lib64` mappings for one host.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RuntimeLayout {
    pub mounts: Vec<RuntimeMount>,
}

impl RuntimeLayout {
    /// Append the bubblewrap arguments that reproduce this layout.
    pub(super) fn append_args(&self, output: &mut Vec<OsString>) {
        for mount in &self.mounts {
            match mount {
                RuntimeMount::Symlink { link, target } => output.extend([
                    OsString::from("--symlink"),
                    OsString::from(target),
                    OsString::from(link),
                ]),
                RuntimeMount::ReadOnlyBind { host, guest } => output.extend([
                    OsString::from("--ro-bind"),
                    OsString::from(host),
                    OsString::from(guest),
                ]),
            }
        }
    }

    /// Reject a layout that `resolve` would never produce.
    ///
    /// The bridge helper receives this layout as JSON from trusted Core, but validating
    /// it again keeps a malformed value from widening the namespace mounts.
    pub fn validate(&self) -> Result<()> {
        if self.mounts.len() != 2 {
            return Err(SandboxError::Invalid(
                "sandbox runtime layout must map exactly /lib and /lib64".into(),
            ));
        }
        let mut lib = false;
        let mut lib64 = false;
        for mount in &self.mounts {
            let link = match mount {
                RuntimeMount::Symlink { link, target } => {
                    let target = Path::new(target);
                    if !target.is_absolute() || !exposed(target) {
                        return Err(SandboxError::Invalid(format!(
                            "sandbox runtime layout target {target:?} is outside /usr, /lib and /lib64"
                        )));
                    }
                    link.as_str()
                }
                RuntimeMount::ReadOnlyBind { host, guest } => {
                    if host != guest {
                        return Err(SandboxError::Invalid(
                            "sandbox runtime read-only bind must keep its host path".into(),
                        ));
                    }
                    host.as_str()
                }
            };
            let slot = match link {
                "/lib" => &mut lib,
                "/lib64" => &mut lib64,
                other => {
                    return Err(SandboxError::Invalid(format!(
                        "unsupported sandbox runtime mount {other}"
                    )));
                }
            };
            if std::mem::replace(slot, true) {
                return Err(SandboxError::Invalid(format!(
                    "duplicate sandbox runtime mount {link}"
                )));
            }
        }
        if !lib || !lib64 {
            return Err(SandboxError::Invalid(
                "sandbox runtime layout must map both /lib and /lib64".into(),
            ));
        }
        Ok(())
    }
}

/// Filesystem operations the layout decision needs. Implemented by the host and by tests.
pub(super) trait LayoutProbe {
    fn read_link(&self, path: &Path) -> std::io::Result<PathBuf>;
    fn is_dir(&self, path: &Path) -> bool;
    fn is_file(&self, path: &Path) -> bool;
}

/// Real host probe. `is_dir`/`is_file` follow symlinks like path lookup does.
pub(super) struct HostProbe;

impl LayoutProbe for HostProbe {
    fn read_link(&self, path: &Path) -> std::io::Result<PathBuf> {
        std::fs::read_link(path)
    }
    fn is_dir(&self, path: &Path) -> bool {
        std::fs::metadata(path).is_ok_and(|metadata| metadata.is_dir())
    }
    fn is_file(&self, path: &Path) -> bool {
        std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
    }
}

/// Resolve `/lib` and `/lib64` from the host. Fails closed when the loader is absent.
pub(super) fn resolve(probe: &impl LayoutProbe) -> Result<RuntimeLayout> {
    Ok(RuntimeLayout {
        mounts: vec![resolve_lib(probe)?, resolve_lib64(probe)?],
    })
}

fn resolve_lib(probe: &impl LayoutProbe) -> Result<RuntimeMount> {
    let link = Path::new("/lib");
    match probe.read_link(link) {
        Ok(target) => {
            let guest = guest_target(link, &target)?;
            if !exposed(&guest) {
                return Err(unsupported(link, &target));
            }
            if !probe.is_dir(&guest) {
                return Err(library_missing(format!(
                    "/lib -> {} is not a directory",
                    target.display()
                )));
            }
            Ok(RuntimeMount::Symlink {
                link: "/lib".into(),
                target: utf8(&guest)?,
            })
        }
        Err(_) if probe.is_dir(link) => Ok(RuntimeMount::ReadOnlyBind {
            host: "/lib".into(),
            guest: "/lib".into(),
        }),
        Err(_) => Err(library_missing("/lib is absent")),
    }
}

fn resolve_lib64(probe: &impl LayoutProbe) -> Result<RuntimeMount> {
    let link = Path::new("/lib64");
    match probe.read_link(link) {
        Ok(target) => {
            let guest = guest_target(link, &target)?;
            if !exposed(&guest) {
                return Err(unsupported(link, &target));
            }
            // The namespace symlink resolves to this guest path, so the loader must be
            // there. `is_file` follows any further host symlink hop (e.g. /usr/lib64 -> lib).
            if !probe.is_file(&guest.join(LOADER)) {
                return Err(loader_missing(format!(
                    "/lib64 -> {} does not contain {LOADER}",
                    target.display()
                )));
            }
            Ok(RuntimeMount::Symlink {
                link: "/lib64".into(),
                target: utf8(&guest)?,
            })
        }
        Err(_) if probe.is_dir(link) => {
            if !probe.is_file(&link.join(LOADER)) {
                return Err(loader_missing(format!(
                    "/lib64 is a directory without {LOADER}"
                )));
            }
            Ok(RuntimeMount::ReadOnlyBind {
                host: "/lib64".into(),
                guest: "/lib64".into(),
            })
        }
        Err(_) => Err(loader_missing("/lib64 is absent")),
    }
}

/// Normalize a host symlink target to an absolute guest path, rejecting escapes.
fn guest_target(link: &Path, target: &Path) -> Result<PathBuf> {
    let mut parts = Vec::new();
    for component in target.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => parts.push(part.to_owned()),
            Component::ParentDir | Component::Prefix(_) => return Err(unsupported(link, target)),
        }
    }
    let mut guest = PathBuf::from("/");
    for part in parts {
        guest.push(part);
    }
    if guest == Path::new("/") || guest == link {
        return Err(unsupported(link, target));
    }
    Ok(guest)
}

/// Only `/usr`, `/lib` and `/lib64` exist inside the sandbox root.
fn exposed(path: &Path) -> bool {
    path.starts_with("/usr") || path.starts_with("/lib")
}

fn utf8(path: &Path) -> Result<String> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        SandboxError::Unavailable(format!(
            "sandbox runtime layout path {path:?} is not valid UTF-8"
        ))
    })
}

fn unsupported(link: &Path, target: &Path) -> SandboxError {
    SandboxError::Unavailable(format!(
        "unsupported host runtime layout: {} -> {} escapes the sandbox /usr, /lib and /lib64 mounts",
        link.display(),
        target.display()
    ))
}

fn loader_missing(detail: impl std::fmt::Display) -> SandboxError {
    SandboxError::Unavailable(format!(
        "sandbox ELF loader /lib64/{LOADER} is not resolvable ({detail}); refusing to start a namespace where every dynamically linked payload would fail with ENOENT"
    ))
}

fn library_missing(detail: impl std::fmt::Display) -> SandboxError {
    SandboxError::Unavailable(format!(
        "sandbox runtime library directory /lib is not resolvable ({detail}); refusing to start a namespace without shared libraries"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    #[derive(Default)]
    struct FakeProbe {
        links: HashMap<PathBuf, PathBuf>,
        dirs: HashSet<PathBuf>,
        files: HashSet<PathBuf>,
    }

    impl FakeProbe {
        fn link(mut self, link: &str, target: &str) -> Self {
            self.links
                .insert(PathBuf::from(link), PathBuf::from(target));
            self
        }
        fn dir(mut self, path: &str) -> Self {
            self.dirs.insert(PathBuf::from(path));
            self
        }
        fn file(mut self, path: &str) -> Self {
            self.files.insert(PathBuf::from(path));
            self
        }
    }

    impl LayoutProbe for FakeProbe {
        fn read_link(&self, path: &Path) -> std::io::Result<PathBuf> {
            // EINVAL is what `read_link` reports for a real directory, which selects the
            // "not a symlink" branch; any error does, so the exact code is not important.
            self.links
                .get(path)
                .cloned()
                .ok_or_else(|| std::io::Error::from_raw_os_error(22))
        }
        fn is_dir(&self, path: &Path) -> bool {
            self.dirs.contains(path)
        }
        fn is_file(&self, path: &Path) -> bool {
            self.files.contains(path)
        }
    }

    fn symlink(link: &str, target: &str) -> RuntimeMount {
        RuntimeMount::Symlink {
            link: link.into(),
            target: target.into(),
        }
    }

    fn bind(path: &str) -> RuntimeMount {
        RuntimeMount::ReadOnlyBind {
            host: path.into(),
            guest: path.into(),
        }
    }

    #[test]
    fn merged_usr_with_loader_in_usr_lib64_mirrors_both_symlinks() {
        // Debian/Ubuntu merged-usr: /lib64 -> usr/lib64 and the loader lives there.
        let probe = FakeProbe::default()
            .link("/lib", "usr/lib")
            .link("/lib64", "usr/lib64")
            .dir("/usr/lib")
            .dir("/usr/lib64")
            .file("/usr/lib64/ld-linux-x86-64.so.2");
        let layout = resolve(&probe).unwrap();
        layout.validate().unwrap();
        assert_eq!(
            layout.mounts,
            vec![symlink("/lib", "/usr/lib"), symlink("/lib64", "/usr/lib64")]
        );
    }

    #[test]
    fn merged_usr_with_loader_in_usr_lib_mirrors_the_host_target() {
        // Arch merged-usr: /lib64 -> usr/lib, loader in /usr/lib.
        let probe = FakeProbe::default()
            .link("/lib", "usr/lib")
            .link("/lib64", "usr/lib")
            .dir("/usr/lib")
            .file("/usr/lib/ld-linux-x86-64.so.2");
        let layout = resolve(&probe).unwrap();
        layout.validate().unwrap();
        assert_eq!(
            layout.mounts,
            vec![symlink("/lib", "/usr/lib"), symlink("/lib64", "/usr/lib")]
        );
    }

    #[test]
    fn split_usr_binds_real_directories_read_only() {
        let probe = FakeProbe::default()
            .dir("/lib")
            .dir("/lib64")
            .file("/lib64/ld-linux-x86-64.so.2")
            .file("/lib/libc.so.6");
        let layout = resolve(&probe).unwrap();
        layout.validate().unwrap();
        assert_eq!(layout.mounts, vec![bind("/lib"), bind("/lib64")]);
    }

    #[test]
    fn missing_loader_fails_closed_with_a_clear_error() {
        // Merged-usr host whose symlink target does not carry the loader.
        let probe = FakeProbe::default()
            .link("/lib", "usr/lib")
            .link("/lib64", "usr/lib64")
            .dir("/usr/lib")
            .dir("/usr/lib64")
            .file("/usr/lib/libc.so.6");
        let error = resolve(&probe).unwrap_err();
        let message = error.to_string();
        assert!(matches!(error, SandboxError::Unavailable(_)), "{message}");
        assert!(message.contains("ld-linux-x86-64.so.2"), "{message}");
        assert!(message.contains("refusing to start"), "{message}");
    }

    #[test]
    fn absent_lib64_fails_closed() {
        let probe = FakeProbe::default().link("/lib", "usr/lib").dir("/usr/lib");
        let error = resolve(&probe).unwrap_err();
        assert!(matches!(error, SandboxError::Unavailable(_)));
        assert!(error.to_string().contains("/lib64 is absent"));
    }

    #[test]
    fn loader_symlink_escaping_the_namespace_is_rejected() {
        let probe = FakeProbe::default()
            .link("/lib", "usr/lib")
            .link("/lib64", "/opt/glibc/lib64")
            .dir("/usr/lib")
            .file("/opt/glibc/lib64/ld-linux-x86-64.so.2");
        let error = resolve(&probe).unwrap_err();
        assert!(matches!(error, SandboxError::Unavailable(_)));
        assert!(error.to_string().contains("escapes the sandbox"));
    }

    #[test]
    fn parent_directory_targets_are_rejected() {
        let probe = FakeProbe::default()
            .link("/lib", "../usr/lib")
            .link("/lib64", "usr/lib64")
            .dir("/usr/lib")
            .dir("/usr/lib64")
            .file("/usr/lib64/ld-linux-x86-64.so.2");
        assert!(resolve(&probe).is_err());
    }

    #[test]
    fn validate_rejects_foreign_or_incomplete_layouts() {
        let foreign = RuntimeLayout {
            mounts: vec![symlink("/lib", "/usr/lib"), symlink("/lib64", "/etc/lib64")],
        };
        assert!(foreign.validate().is_err());
        let incomplete = RuntimeLayout {
            mounts: vec![symlink("/lib", "/usr/lib")],
        };
        assert!(incomplete.validate().is_err());
        let duplicate = RuntimeLayout {
            mounts: vec![symlink("/lib", "/usr/lib"), bind("/lib")],
        };
        assert!(duplicate.validate().is_err());
        let rebound = RuntimeLayout {
            mounts: vec![
                bind("/lib"),
                RuntimeMount::ReadOnlyBind {
                    host: "/lib64".into(),
                    guest: "/usr/lib64".into(),
                },
            ],
        };
        assert!(rebound.validate().is_err());
    }

    /// Runs the real probe on the host executing the tests; skipped on hosts that do not
    /// expose the x86-64 glibc loader at all (the product requires it).
    #[test]
    fn host_probe_resolves_a_usable_layout() {
        if !Path::new("/lib64/ld-linux-x86-64.so.2").exists() {
            return;
        }
        let layout = resolve(&HostProbe).expect("host must expose a resolvable loader");
        layout.validate().unwrap();
        assert!(layout.mounts.iter().any(|mount| match mount {
            RuntimeMount::Symlink { link, .. } | RuntimeMount::ReadOnlyBind { host: link, .. } =>
                link == "/lib64",
        }));
    }
}
