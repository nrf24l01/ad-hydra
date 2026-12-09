//! Approved-path validation.
//!
//! Two layers for the Guard socket, and the same two layers for the
//! measurement output:
//!
//! 1. **Pure string validation** (`validate_socket_under`,
//!    `validate_output_under`): absolute, normalized, no `.`/`..`, exactly one
//!    of the documented socket layouts, and a bounded lab-directory id. The
//!    output must be `<socket-lab>/artifacts/<bounded>.json`; a sibling lab, a
//!    `bin`/`guard`/`run`/`config`/`spool` directory and an arbitrary filename
//!    are refused.
//! 2. **Filesystem refusal** (`check_socket_filesystem`,
//!    `check_output_filesystem`): every ancestor is a real directory (no
//!    symlink), the socket parent is owned by the expected uid with mode `0700`,
//!    and the socket itself is a socket (not a regular file, not a symlink) with
//!    mode `0600`/`0660`. The output `artifacts` directory is owned by the
//!    expected uid with mode exactly `0700`, and the target must not exist in any
//!    form.
//!
//! The parameterized `*_under` functions exist so the pure validation can be
//! unit-tested with a fixture prefix. The production entry points always pass
//! [`crate::ROOT_PREFIX`]; there is no CLI flag that can change the root.

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

/// Pure path refusal. Every variant is a stable, sanitized code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PathError {
    Empty,
    NotAbsolute,
    Url,
    Traversal,
    NotNormalized,
    WrongRoot,
    BadLabDir,
    BadLayout,
    WrongLab,
    BadArtifactsLayout,
    BadOutputName,
}

impl PathError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::NotAbsolute => "not_absolute",
            Self::Url => "url_not_uds",
            Self::Traversal => "traversal",
            Self::NotNormalized => "not_normalized",
            Self::WrongRoot => "wrong_root",
            Self::BadLabDir => "bad_lab_dir",
            Self::BadLayout => "bad_layout",
            Self::WrongLab => "wrong_lab",
            Self::BadArtifactsLayout => "bad_artifacts_layout",
            Self::BadOutputName => "bad_output_name",
        }
    }
}

/// A socket path that passed pure validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovedSocket {
    pub path: PathBuf,
    pub lab_root: PathBuf,
}

/// Validate an approved Guard socket path under the production root.
pub fn validate_socket(raw: &str) -> Result<ApprovedSocket, PathError> {
    validate_socket_under(raw, crate::ROOT_PREFIX)
}

/// Pure socket-path validation under an explicit root prefix.
///
/// Only two layouts are accepted:
/// * `<root>/hydra-guard-resilience-<id>/run/guard.sock` (the actual SAT-1
///   driver layout: the Guard config binds `<lab_root>/run/guard.sock`);
/// * `<root>/hydra-guard-resilience-<id>/guard/guard.sock` (the documented
///   measurement template).
pub fn validate_socket_under(raw: &str, root_prefix: &str) -> Result<ApprovedSocket, PathError> {
    if raw.is_empty() {
        return Err(PathError::Empty);
    }
    if raw.contains("://") {
        return Err(PathError::Url);
    }
    if !raw.starts_with('/') {
        return Err(PathError::NotAbsolute);
    }
    let names = normalized_components(raw)?;
    let root = normalized_components(root_prefix)?;
    if names.len() <= root.len() {
        return Err(PathError::WrongRoot);
    }
    if names[..root.len()] != root[..] {
        return Err(PathError::WrongRoot);
    }
    let lab_dir = names[root.len()];
    let id = lab_dir
        .strip_prefix(crate::LAB_DIR_PREFIX)
        .ok_or(PathError::BadLabDir)?;
    if !valid_lab_id(id) {
        return Err(PathError::BadLabDir);
    }
    let rest = &names[root.len() + 1..];
    let layout_ok = rest.len() == 2
        && rest[1] == crate::SOCKET_FILENAME
        && (rest[0] == "run" || rest[0] == "guard");
    if !layout_ok {
        return Err(PathError::BadLayout);
    }
    let lab_root = PathBuf::from(format!("{root_prefix}/{lab_dir}"));
    Ok(ApprovedSocket {
        path: PathBuf::from(raw),
        lab_root,
    })
}

/// A measurement output that passed pure validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovedOutput {
    pub path: PathBuf,
    pub lab_root: PathBuf,
    pub artifacts_root: PathBuf,
    pub file_name: String,
}

/// Validate an output file path against the socket's lab, under the production
/// root. The lab root is derived once from the validated socket, so the output
/// can never name a different lab.
pub fn validate_output(raw: &str, socket: &ApprovedSocket) -> Result<ApprovedOutput, PathError> {
    validate_output_under(raw, crate::ROOT_PREFIX, &socket.lab_root)
}

/// Pure output-path validation under an explicit root prefix and the socket's
/// already-validated lab root.
///
/// The only accepted shape is `<lab_root>/artifacts/<bounded>.json`. A path in a
/// different lab is `WrongLab`; a path in this lab that is not directly
/// `artifacts/<file>` is `BadArtifactsLayout`; a bad filename is
/// `BadOutputName`. This is what makes `--output <lab>/bin/...`,
/// `<lab>/guard/...` and a sibling lab impossible before any filesystem access.
pub fn validate_output_under(
    raw: &str,
    root_prefix: &str,
    lab_root: &Path,
) -> Result<ApprovedOutput, PathError> {
    if raw.is_empty() {
        return Err(PathError::Empty);
    }
    if raw.contains("://") {
        return Err(PathError::Url);
    }
    if !raw.starts_with('/') {
        return Err(PathError::NotAbsolute);
    }
    let names = normalized_components(raw)?;
    let root = normalized_components(root_prefix)?;
    let lab_text = lab_root.to_str().ok_or(PathError::NotNormalized)?;
    let lab_names = normalized_components(lab_text)?;

    // The passed lab root must itself be exactly one approved lab directory
    // below the root prefix. A library caller cannot redirect the output by
    // supplying a lab root elsewhere.
    if lab_names.len() != root.len() + 1 || lab_names[..root.len()] != root[..] {
        return Err(PathError::WrongRoot);
    }
    let lab_dir = lab_names[root.len()];
    let id = lab_dir
        .strip_prefix(crate::LAB_DIR_PREFIX)
        .ok_or(PathError::BadLabDir)?;
    if !valid_lab_id(id) {
        return Err(PathError::BadLabDir);
    }

    // The output must be inside this exact lab. Anything under another lab id
    // is `WrongLab`; anything outside the root prefix is `WrongRoot`.
    if names.len() < root.len() || names[..root.len()] != root[..] {
        return Err(PathError::WrongRoot);
    }
    if names.len() < lab_names.len() || names[..lab_names.len()] != lab_names[..] {
        return Err(PathError::WrongLab);
    }
    let rest = &names[lab_names.len()..];
    if rest.len() != 2 || rest[0] != crate::ARTIFACTS_DIRNAME {
        return Err(PathError::BadArtifactsLayout);
    }
    let file_name = rest[1];
    if !valid_output_name(file_name) {
        return Err(PathError::BadOutputName);
    }
    Ok(ApprovedOutput {
        path: PathBuf::from(raw),
        lab_root: PathBuf::from(lab_text),
        artifacts_root: lab_root.join(crate::ARTIFACTS_DIRNAME),
        file_name: file_name.to_string(),
    })
}

/// A bounded, lowercase, JSON measurement filename such as `status-t0.json`.
///
/// Rejects `.`/`..`, a leading dot (hidden), any `/` or control character,
/// uppercase (so `.JSON` cannot masquerade), a non-`.json` extension, a name
/// shorter than 5 or longer than 64 bytes, and any embedded `..`.
fn valid_output_name(name: &str) -> bool {
    if name.len() < 5 || name.len() > 64 {
        return false;
    }
    if name == "." || name == ".." || name.starts_with('.') {
        return false;
    }
    if name.contains("..") || !name.ends_with(".json") {
        return false;
    }
    name.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
    })
}

/// Filesystem check for the measurement output.
///
/// * Every ancestor of the `artifacts` directory, and the directory itself, is
///   a real directory (no symlink anywhere).
/// * The `artifacts` directory is owned by `expected_owner` with mode exactly
///   `0700`.
/// * The target does not exist in any form (regular file, directory or
///   symlink), so a measurement can never replace another file.
pub fn check_output_filesystem(
    output: &ApprovedOutput,
    expected_owner: u32,
) -> Result<(), FsError> {
    for dir in ancestor_chain(&output.artifacts_root) {
        let meta = match std::fs::symlink_metadata(dir) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(FsError::NotFound);
            }
            Err(_) => return Err(FsError::Io),
        };
        if meta.file_type().is_symlink() {
            return Err(FsError::Symlink);
        }
        if !meta.file_type().is_dir() {
            return Err(FsError::NotDirectory);
        }
    }
    let artifacts =
        std::fs::symlink_metadata(&output.artifacts_root).map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => FsError::NotFound,
            _ => FsError::Io,
        })?;
    if artifacts.file_type().is_symlink() {
        return Err(FsError::Symlink);
    }
    if !artifacts.file_type().is_dir() {
        return Err(FsError::NotDirectory);
    }
    if artifacts.uid() != expected_owner {
        return Err(FsError::WrongOwner);
    }
    if artifacts.mode() & 0o777 != 0o700 {
        return Err(FsError::ArtifactsMode);
    }
    match std::fs::symlink_metadata(&output.path) {
        Ok(_) => Err(FsError::OutputExists),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(FsError::Io),
    }
}

/// Every ancestor of `path`, from `/` down to `path` itself.
fn ancestor_chain(path: &Path) -> Vec<&Path> {
    let mut chain: Vec<&Path> = Vec::new();
    let mut current = Some(path);
    while let Some(dir) = current {
        chain.push(dir);
        current = dir.parent();
    }
    chain.reverse();
    chain
}

/// Split an absolute path into its non-empty components, rejecting `.`, `..`,
/// empty components (a double slash or trailing slash) and control characters.
fn normalized_components(raw: &str) -> Result<Vec<&str>, PathError> {
    if raw.is_empty() {
        return Err(PathError::Empty);
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(PathError::NotNormalized);
    }
    let mut out = Vec::new();
    for (index, component) in raw.split('/').enumerate() {
        if index == 0 {
            continue;
        }
        match component {
            "" => return Err(PathError::NotNormalized),
            "." => return Err(PathError::NotNormalized),
            ".." => return Err(PathError::Traversal),
            other => out.push(other),
        }
    }
    Ok(out)
}

fn valid_lab_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Filesystem refusal. Every variant is a stable, sanitized code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsError {
    NotFound,
    NotDirectory,
    Symlink,
    WrongOwner,
    ParentMode,
    NotSocket,
    SocketMode,
    LabRootMode,
    ArtifactsMode,
    OutputExists,
    Io,
}

impl FsError {
    pub fn code(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::NotDirectory => "not_directory",
            Self::Symlink => "symlink",
            Self::WrongOwner => "wrong_owner",
            Self::ParentMode => "parent_mode_not_0700",
            Self::NotSocket => "not_socket",
            Self::SocketMode => "socket_mode_unsafe",
            Self::LabRootMode => "lab_root_not_private",
            Self::ArtifactsMode => "artifacts_mode_not_0700",
            Self::OutputExists => "output_exists",
            Self::Io => "io_error",
        }
    }
}

/// The lab root itself must be a real directory owned by the expected uid and
/// not group/world writable. This is defense-in-depth on top of the immediate
/// socket-parent check: a world-writable lab root would let a local user rename
/// the socket directory between validation and connect.
pub fn check_lab_root_filesystem(lab_root: &Path, expected_owner: u32) -> Result<(), FsError> {
    let meta = std::fs::symlink_metadata(lab_root).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => FsError::NotFound,
        _ => FsError::Io,
    })?;
    if meta.file_type().is_symlink() {
        return Err(FsError::Symlink);
    }
    if !meta.file_type().is_dir() {
        return Err(FsError::NotDirectory);
    }
    if meta.uid() != expected_owner {
        return Err(FsError::WrongOwner);
    }
    if meta.mode() & 0o022 != 0 {
        return Err(FsError::LabRootMode);
    }
    Ok(())
}

/// Production check: socket parent owned by `expected_owner` with mode `0700`,
/// every ancestor a real directory, and the socket a socket with mode
/// `0600`/`0660`.
///
/// The validated inode is deliberately not returned or reused: the control is
/// the pre-connect check plus the root-owned `0700` parent. This probe does not
/// claim inode-pinned TOCTOU immunity, so there is no unused identity struct.
pub fn check_socket_filesystem(path: &Path, expected_owner: u32) -> Result<(), FsError> {
    check_socket_filesystem_with_parent_mode(path, expected_owner, 0o700)
}

/// Parameterized filesystem check (the parent mode is explicit so the pure unit
/// tests can exercise the refusal paths on an owned temporary directory).
pub fn check_socket_filesystem_with_parent_mode(
    path: &Path,
    expected_owner: u32,
    parent_mode: u32,
) -> Result<(), FsError> {
    let parent = path.parent().ok_or(FsError::NotFound)?;
    // A parent chain with a symlink anywhere is refused: a symlinked lab would
    // let a local user redirect the connection to a different socket.
    let mut chain: Vec<&Path> = Vec::new();
    let mut current = Some(parent);
    while let Some(dir) = current {
        chain.push(dir);
        current = dir.parent();
    }
    chain.reverse();
    for dir in &chain {
        let meta = match std::fs::symlink_metadata(dir) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(FsError::NotFound);
            }
            Err(_) => return Err(FsError::Io),
        };
        if meta.file_type().is_symlink() {
            return Err(FsError::Symlink);
        }
        if !meta.file_type().is_dir() {
            return Err(FsError::NotDirectory);
        }
    }
    let parent_meta = std::fs::symlink_metadata(parent).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => FsError::NotFound,
        _ => FsError::Io,
    })?;
    if parent_meta.uid() != expected_owner {
        return Err(FsError::WrongOwner);
    }
    if parent_meta.mode() & 0o777 != parent_mode {
        return Err(FsError::ParentMode);
    }
    let socket_meta = std::fs::symlink_metadata(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => FsError::NotFound,
        _ => FsError::Io,
    })?;
    if socket_meta.file_type().is_symlink() {
        return Err(FsError::Symlink);
    }
    if !socket_meta.file_type().is_socket() {
        return Err(FsError::NotSocket);
    }
    if socket_meta.uid() != expected_owner {
        return Err(FsError::WrongOwner);
    }
    let mode = socket_meta.mode() & 0o777;
    if mode != 0o600 && mode != 0o660 {
        return Err(FsError::SocketMode);
    }
    Ok(())
}

/// The probe process's effective uid. Read from `/proc/self/status` so the crate
/// needs no `unsafe` and no extra syscall wrapper.
///
/// This is the *caller* identity the Guard's own SO_PEERCRED authorization
/// compares against `allowed_core_uid`; it is not an independent SO_PEERCRED
/// read performed by this probe, and it is not a server-side peer value.
pub fn current_euid() -> u32 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return u32::MAX;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:")
            && let Some(effective) = rest.split_whitespace().nth(1)
            && let Ok(uid) = effective.parse::<u32>()
        {
            return uid;
        }
    }
    u32::MAX
}
