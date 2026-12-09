//! Approved-path validation and the immutable socket authority.
//!
//! Two layers for the Guard socket, and the same two layers for the measurement
//! output:
//!
//! 1. **Pure string validation**: absolute, normalized, no `.`/`..`, no
//!    control character, no URL, exactly the documented layout, a bounded
//!    `[A-Za-z0-9._-]{1,64}` token (never `.`/`..`), and for the output the
//!    *same* token as the socket plus a filename that matches the requested
//!    sequence.
//! 2. **Filesystem refusal**: every ancestor is a real directory (no symlink
//!    anywhere), the root prefix is not group/world writable, the lab root and
//!    the socket parent are owned by the expected uid with mode exactly `0700`,
//!    the socket is a socket (not a regular file, not a symlink) owned by the
//!    expected uid with mode `0600`/`0660`, and the evidence root, `artifacts`
//!    and `artifacts/mirror-status` are owned by the expected uid with mode
//!    exactly `0700`. The output target must not exist in any form.
//!
//! # Authority model
//!
//! The socket token is the single authority for the output location. It lives
//! in [`Authority`], whose fields are **private** and whose only constructors
//! are [`authorize_socket`] / [`authorize_socket_under`]. [`ApprovedOutput`]
//! also has private fields and records the socket token it was derived from, so
//! the writer can prove the output and the socket name the same lab. A forged
//! output that is internally consistent for a *different* token is refused,
//! because the writer compares against the socket authority, not against the
//! output's own metadata.
//!
//! These are point-in-time checks in a root-controlled `0700` lab. They are not
//! an adversarial race proof; see `README.md` §3a.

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
    BadToken,
    BadLayout,
    WrongEvidenceDir,
    BadEvidenceToken,
    BadOutputLayout,
    BadOutputName,
    SequenceMismatch,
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
            Self::BadToken => "bad_token",
            Self::BadLayout => "bad_layout",
            Self::WrongEvidenceDir => "wrong_evidence_dir",
            Self::BadEvidenceToken => "bad_evidence_token",
            Self::BadOutputLayout => "bad_output_layout",
            Self::BadOutputName => "bad_output_name",
            Self::SequenceMismatch => "sequence_mismatch",
        }
    }
}

/// The immutable socket-derived authority for one sample.
///
/// The fields are private on purpose: the only way to obtain an `Authority` is
/// to validate a socket path, so a library caller cannot invent a token. The
/// writer re-checks the token against this value, which is what makes the
/// "same token" guarantee hold even for a forged [`ApprovedOutput`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Authority {
    token: String,
    lab_root: PathBuf,
    socket_path: PathBuf,
}

impl Authority {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn lab_root(&self) -> &Path {
        &self.lab_root
    }

    /// A digest of the token, for provenance/error reporting. The token itself
    /// is a lab name, not a credential, but there is no reason to publish it in
    /// an error path.
    pub fn token_sha256(&self) -> String {
        crate::project::sha256_hex(self.token.as_bytes())
    }

    /// Crate-internal token accessor, used by the writer to prove the output
    /// was derived from this socket. Not `pub`, so an external caller cannot
    /// read or construct a token.
    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    /// Test-only accessor. There is no CLI flag or public runtime function that
    /// exposes the token.
    #[cfg(test)]
    pub(crate) fn token_for_test(&self) -> &str {
        &self.token
    }
}

/// A measurement output that passed pure validation and is bound to the socket
/// token it was derived from.
///
/// The fields are private: the only constructors are [`validate_output`] /
/// [`validate_output_under`] (which take an [`Authority`]) and the
/// `#[cfg(test)]` forge helper used to prove that a forged value is refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovedOutput {
    path: PathBuf,
    evidence_root: PathBuf,
    artifacts_root: PathBuf,
    mirror_status_root: PathBuf,
    file_name: String,
    sequence: u64,
    socket_token: String,
}

impl ApprovedOutput {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn evidence_root(&self) -> &Path {
        &self.evidence_root
    }

    pub fn artifacts_root(&self) -> &Path {
        &self.artifacts_root
    }

    pub fn mirror_status_root(&self) -> &Path {
        &self.mirror_status_root
    }

    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Crate-internal: the socket token this output was derived from. Used by
    /// the writer for the independent binding check; never public.
    pub(crate) fn socket_token(&self) -> &str {
        &self.socket_token
    }
}

/// Authorize an approved Guard socket path under the production root.
pub fn authorize_socket(raw: &str) -> Result<Authority, PathError> {
    authorize_socket_under(raw, crate::ROOT_PREFIX)
}

/// Pure socket-path validation under an explicit root prefix.
///
/// The only accepted shape is
/// `<root>/hydra-mirror-saturation-<token>/run/guard.sock`. A sibling lab
/// prefix (`hydra-mirror-`, `hydra-guard-`), a `guard/` or nested layout, an
/// arbitrary socket filename or an unbounded token is refused.
pub fn authorize_socket_under(raw: &str, root_prefix: &str) -> Result<Authority, PathError> {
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
    if names.len() <= root.len() || names[..root.len()] != root[..] {
        return Err(PathError::WrongRoot);
    }
    let lab_dir = names[root.len()];
    let token = lab_dir
        .strip_prefix(crate::LAB_DIR_PREFIX)
        .ok_or(PathError::BadLabDir)?;
    if !valid_token(token) {
        return Err(PathError::BadToken);
    }
    let rest = &names[root.len() + 1..];
    if rest.len() != 2 || rest[0] != crate::SOCKET_DIRNAME || rest[1] != crate::SOCKET_FILENAME {
        return Err(PathError::BadLayout);
    }
    Ok(Authority {
        token: token.to_string(),
        lab_root: PathBuf::from(format!("{root_prefix}/{lab_dir}")),
        socket_path: PathBuf::from(raw),
    })
}

/// Validate an output file path against the socket authority, under the
/// production root.
pub fn validate_output(
    raw: &str,
    authority: &Authority,
    sequence: u64,
) -> Result<ApprovedOutput, PathError> {
    validate_output_under(raw, crate::ROOT_PREFIX, authority, sequence)
}

/// Pure output-path validation under an explicit root prefix and the socket
/// authority.
///
/// The only accepted shape is
/// `<root>/hydra-mirror-saturation-evidence-<same token>/artifacts/mirror-status/sample-<seq>.json`.
/// A different evidence token, a `bin`/`config`/`spool`/`run` directory, extra
/// nesting, a different filename or a filename for another sequence is refused
/// before any filesystem access. The resulting value records the socket token
/// so the writer can prove the binding again.
pub fn validate_output_under(
    raw: &str,
    root_prefix: &str,
    authority: &Authority,
    sequence: u64,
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
    let token = authority.token.as_str();
    if !valid_token(token) {
        return Err(PathError::BadToken);
    }
    let names = normalized_components(raw)?;
    let root = normalized_components(root_prefix)?;
    if names.len() <= root.len() || names[..root.len()] != root[..] {
        return Err(PathError::WrongRoot);
    }
    let evidence_dir = names[root.len()];
    let evidence_token = evidence_dir
        .strip_prefix(crate::EVIDENCE_DIR_PREFIX)
        .ok_or(PathError::WrongEvidenceDir)?;
    if !valid_token(evidence_token) {
        return Err(PathError::BadEvidenceToken);
    }
    if evidence_token != token {
        return Err(PathError::WrongEvidenceDir);
    }
    let rest = &names[root.len() + 1..];
    if rest.len() != 3
        || rest[0] != crate::ARTIFACTS_DIRNAME
        || rest[1] != crate::MIRROR_STATUS_DIRNAME
    {
        return Err(PathError::BadOutputLayout);
    }
    let file_name = rest[2];
    let expected = format!("sample-{sequence}.json");
    if file_name != expected {
        // Distinguish a wrong name shape from a right shape with another
        // sequence: both are refusals, the codes are stable.
        if valid_sample_name(file_name) {
            return Err(PathError::SequenceMismatch);
        }
        return Err(PathError::BadOutputName);
    }
    let evidence_root = PathBuf::from(format!("{root_prefix}/{evidence_dir}"));
    let artifacts_root = evidence_root.join(crate::ARTIFACTS_DIRNAME);
    Ok(ApprovedOutput {
        path: PathBuf::from(raw),
        mirror_status_root: artifacts_root.join(crate::MIRROR_STATUS_DIRNAME),
        artifacts_root,
        evidence_root,
        file_name: file_name.to_string(),
        sequence,
        socket_token: token.to_string(),
    })
}

/// Test-only forge helper.
///
/// Builds an [`ApprovedOutput`] whose *path and evidence root* name
/// `path_token` while its recorded `socket_token` is `socket_token`. Two
/// forgeries matter:
///
/// * `path_token == socket_token` — internally consistent for a different lab
///   than the `Authority` the writer is given;
/// * `path_token != socket_token` — inconsistent, which the path validation
///   itself must reject.
///
/// Compiled only for unit tests; not reachable from the binary.
#[cfg(test)]
pub(crate) fn forge_output_for_test(
    root_prefix: &str,
    path_token: &str,
    socket_token: &str,
    sequence: u64,
) -> ApprovedOutput {
    let evidence_root = PathBuf::from(format!(
        "{root_prefix}/{}{path_token}",
        crate::EVIDENCE_DIR_PREFIX
    ));
    let artifacts_root = evidence_root.join(crate::ARTIFACTS_DIRNAME);
    let mirror_status_root = artifacts_root.join(crate::MIRROR_STATUS_DIRNAME);
    let file_name = format!("sample-{sequence}.json");
    ApprovedOutput {
        path: mirror_status_root.join(&file_name),
        evidence_root,
        artifacts_root,
        mirror_status_root,
        file_name,
        sequence,
        socket_token: socket_token.to_string(),
    }
}

/// A canonical `sample-<decimal>.json` name with no leading zero, no uppercase,
/// no path separator and no control character.
fn valid_sample_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("sample-") else {
        return false;
    };
    let Some(digits) = rest.strip_suffix(".json") else {
        return false;
    };
    !digits.is_empty()
        && digits.len() <= 3
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
}

/// `[A-Za-z0-9._-]{1,64}`, and never `.` or `..`.
fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 64
        && token != "."
        && token != ".."
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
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

/// Filesystem refusal. Every variant is a stable, sanitized code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsError {
    NotFound,
    NotDirectory,
    Symlink,
    WrongOwner,
    RootPrefixMode,
    LabRootMode,
    ParentMode,
    NotSocket,
    SocketMode,
    EvidenceRootMode,
    ArtifactsMode,
    MirrorStatusMode,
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
            Self::RootPrefixMode => "root_prefix_group_or_world_writable",
            Self::LabRootMode => "lab_root_not_0700",
            Self::ParentMode => "socket_parent_not_0700",
            Self::NotSocket => "not_socket",
            Self::SocketMode => "socket_mode_unsafe",
            Self::EvidenceRootMode => "evidence_root_not_0700",
            Self::ArtifactsMode => "artifacts_not_0700",
            Self::MirrorStatusMode => "mirror_status_dir_not_0700",
            Self::OutputExists => "output_exists",
            Self::Io => "io_error",
        }
    }
}

fn dir_metadata(path: &Path) -> Result<std::fs::Metadata, FsError> {
    let meta = std::fs::symlink_metadata(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => FsError::NotFound,
        _ => FsError::Io,
    })?;
    if meta.file_type().is_symlink() {
        return Err(FsError::Symlink);
    }
    if !meta.file_type().is_dir() {
        return Err(FsError::NotDirectory);
    }
    Ok(meta)
}

fn require_private_dir(path: &Path, owner: u32, mode_code: FsError) -> Result<(), FsError> {
    let meta = dir_metadata(path)?;
    if meta.uid() != owner {
        return Err(FsError::WrongOwner);
    }
    if meta.mode() & 0o777 != 0o700 {
        return Err(mode_code);
    }
    Ok(())
}

/// Refuse a symlink anywhere from `/` down to `path` (inclusive).
fn require_real_chain(path: &Path) -> Result<(), FsError> {
    for dir in ancestor_chain(path) {
        dir_metadata(dir)?;
    }
    Ok(())
}

/// The root prefix (`/root` in production) must be a real directory owned by the
/// expected uid and not group/world writable. Everything the probe trusts lives
/// below it, so a world-writable root prefix would let a local user swap a lab.
pub fn check_root_prefix_filesystem(
    root_prefix: &Path,
    expected_owner: u32,
) -> Result<(), FsError> {
    let meta = dir_metadata(root_prefix)?;
    if meta.uid() != expected_owner {
        return Err(FsError::WrongOwner);
    }
    if meta.mode() & 0o022 != 0 {
        return Err(FsError::RootPrefixMode);
    }
    Ok(())
}

/// The lab root must be a real root-owned `0700` directory. This blocks a local
/// user from renaming the socket directory between validation and connect.
pub fn check_lab_root_filesystem(lab_root: &Path, expected_owner: u32) -> Result<(), FsError> {
    require_private_dir(lab_root, expected_owner, FsError::LabRootMode)
}

/// Production socket check: `run/` is root-owned `0700`, the socket is a
/// root-owned socket with mode `0600`/`0660`, and no ancestor is a symlink.
pub fn check_socket_filesystem(path: &Path, expected_owner: u32) -> Result<(), FsError> {
    check_socket_filesystem_with_parent_mode(path, expected_owner, 0o700)
}

/// Parameterized socket check (the parent mode is explicit so pure tests can
/// exercise the refusal paths on an owned temporary directory).
pub fn check_socket_filesystem_with_parent_mode(
    path: &Path,
    expected_owner: u32,
    parent_mode: u32,
) -> Result<(), FsError> {
    let parent = path.parent().ok_or(FsError::NotFound)?;
    require_real_chain(parent)?;
    let parent_meta = dir_metadata(parent)?;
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

/// Output check: evidence root, `artifacts` and `artifacts/mirror-status` are
/// root-owned `0700`, no ancestor is a symlink, and the target does not exist.
pub fn check_output_filesystem(
    output: &ApprovedOutput,
    expected_owner: u32,
) -> Result<(), FsError> {
    require_real_chain(&output.mirror_status_root)?;
    require_private_dir(
        &output.evidence_root,
        expected_owner,
        FsError::EvidenceRootMode,
    )?;
    require_private_dir(
        &output.artifacts_root,
        expected_owner,
        FsError::ArtifactsMode,
    )?;
    require_private_dir(
        &output.mirror_status_root,
        expected_owner,
        FsError::MirrorStatusMode,
    )?;
    match std::fs::symlink_metadata(&output.path) {
        Ok(_) => Err(FsError::OutputExists),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(FsError::Io),
    }
}

/// The probe process's effective uid. Read from `/proc/self/status` so the
/// crate needs no `unsafe` and no extra syscall wrapper.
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
