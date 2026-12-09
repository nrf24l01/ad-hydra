//! Measurement output publishing.
//!
//! The output is restricted to the socket's own token
//! (`hydra-mirror-saturation-evidence-<token>/artifacts/mirror-status/sample-<seq>.json`)
//! and is published with a no-clobber atomic link: a temp file in the same
//! directory is written and `fsync`ed at `0600`, then `hard_link`ed to the final
//! name. `hard_link` fails with `EEXIST` if the final name already exists, so an
//! existing measurement (or any other file) is never replaced. The temp file is
//! always removed and the directory is `fsync`ed after a successful publish.
//!
//! # Independent authority
//!
//! The writer never trusts the `ApprovedOutput` it is handed. It re-authorizes
//! the *socket* it was given, then requires the output's recorded socket token
//! to equal the socket authority's token, then re-derives the approved output
//! from the actual path with that authority's token. A forged output that is
//! internally consistent for a different token therefore fails even when its own
//! metadata agrees with itself.
//!
//! Failure codes are static strings; no path, server text or exception is
//! printed.

use crate::path::{self, ApprovedOutput, Authority};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Bound on temp-name collisions in the same directory.
pub const MAX_TEMP_ATTEMPTS: u32 = 8;

/// Write the measurement to the approved output. Root-only in production.
pub fn write_measurement(
    authority: &Authority,
    output: &ApprovedOutput,
    json: &[u8],
) -> Result<(), &'static str> {
    write_impl(
        authority,
        output,
        json,
        crate::ROOT_PREFIX,
        crate::ALLOWED_CORE_UID,
        true,
    )
}

/// Test-context entry point. Compiled only for the crate's own unit tests; it is
/// not part of the released binary and there is no CLI flag that reaches it.
/// The root prefix is the fixture root (the parent of the fixture evidence
/// directory), so the same layout, token and ownership rules still apply.
#[cfg(test)]
pub(crate) fn write_measurement_for_test(
    authority: &Authority,
    output: &ApprovedOutput,
    json: &[u8],
) -> Result<(), &'static str> {
    let root = output
        .evidence_root()
        .parent()
        .and_then(|parent| parent.to_str())
        .unwrap_or(crate::ROOT_PREFIX);
    write_impl(authority, output, json, root, path::current_euid(), false)
}

fn write_impl(
    authority: &Authority,
    output: &ApprovedOutput,
    json: &[u8],
    root_prefix: &str,
    expected_owner: u32,
    require_root: bool,
) -> Result<(), &'static str> {
    if require_root && path::current_euid() != 0 {
        return Err("requires_root");
    }
    // 1. Re-authorize the socket from its actual path. A forged `Authority`
    //    cannot survive this, because the token is re-derived from the path and
    //    never read from the output.
    let socket_raw = authority
        .socket_path()
        .to_str()
        .ok_or("output_revalidation_failed")?;
    let socket = path::authorize_socket_under(socket_raw, root_prefix)
        .map_err(|_| "output_revalidation_failed")?;
    path::check_root_prefix_filesystem(std::path::Path::new(root_prefix), expected_owner)
        .map_err(path::FsError::code)?;
    // 2. The output must have been derived from THIS socket token. This is the
    //    independent binding: it does not read the output's own evidence root.
    if output.socket_token() != socket.token() {
        return Err("output_token_mismatch");
    }
    // 3. Re-derive the approved output from its actual path with the socket
    //    token, so a forged `evidence_root`/`path` pair is caught here too.
    let raw = output.path().to_str().ok_or("not_utf8")?;
    let approved = path::validate_output_under(raw, root_prefix, &socket, output.sequence())
        .map_err(|_| "output_revalidation_failed")?;
    if approved != *output {
        return Err("output_revalidation_failed");
    }
    path::check_output_filesystem(&approved, expected_owner).map_err(path::FsError::code)?;
    publish(&approved, json)
}

/// Write a `0600` temp file in the `mirror-status` directory and publish it with
/// a no-clobber `hard_link`. The temp file is always removed, including on every
/// error path.
fn publish(output: &ApprovedOutput, json: &[u8]) -> Result<(), &'static str> {
    let mut opened = None;
    for attempt in 0..MAX_TEMP_ATTEMPTS {
        let temp = output.mirror_status_root().join(format!(
            ".{}.tmp.{}.{attempt}",
            output.file_name(),
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
        {
            Ok(file) => {
                opened = Some((temp, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("output_temp_failed"),
        }
    }
    let Some((temp, mut file)) = opened else {
        return Err("output_temp_attempts_exhausted");
    };
    let result = (|| {
        file.write_all(json).map_err(|_| "output_write_failed")?;
        // `sync_all` (fsync) is stronger than `fdatasync`; it also persists the
        // mode change below. Deliberate, documented in README §3.
        file.sync_all().map_err(|_| "output_sync_failed")?;
        std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| "output_mode_failed")?;
        // `hard_link` never replaces an existing name: it fails with `EEXIST`.
        match std::fs::hard_link(&temp, output.path()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err("output_exists"),
            Err(_) => Err("output_publish_failed"),
        }
    })();
    let _ = std::fs::remove_file(&temp);
    if result.is_ok()
        && let Ok(dir) = std::fs::File::open(output.mirror_status_root())
    {
        let _ = dir.sync_all();
    }
    result
}
