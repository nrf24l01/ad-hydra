//! Measurement output publishing.
//!
//! The output is restricted to the socket's own lab (`<lab>/artifacts/<name>.json`)
//! and is published with a no-clobber atomic link: a temp file in the same
//! `artifacts` directory is written and `fsync`ed at `0600`, then `hard_link`ed
//! to the final name. `hard_link` fails with `EEXIST` if the final name already
//! exists, so an existing measurement (or any other file) is never replaced.
//!
//! The write path re-derives the approved output from its actual path and
//! re-checks the lab root and `artifacts` directory (root-owned, `0700`, no
//! symlink ancestor) with root authority. A `Plan`/`ApprovedOutput` built by a
//! library caller therefore cannot bypass the CLI checks.
//!
//! Failure codes are static strings; no path, server text or exception is
//! printed.

use crate::path::{self, ApprovedOutput};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Bound on temp-name collision retries in the same directory.
pub const MAX_TEMP_ATTEMPTS: u32 = 8;

/// Write the measurement to the approved output. Root-only in production.
pub fn write_measurement(output: &ApprovedOutput, json: &[u8]) -> Result<(), &'static str> {
    write_impl(output, json, crate::ROOT_PREFIX, 0, true)
}

/// Test-context entry point. Compiled only for the crate's own unit tests; it is
/// not part of the released binary and there is no CLI flag that reaches it.
/// The root prefix is the fixture root (the parent of the fixture lab), so the
/// same path/lab/ancestor rules are still enforced.
#[cfg(test)]
pub(crate) fn write_measurement_for_test(
    output: &ApprovedOutput,
    json: &[u8],
) -> Result<(), &'static str> {
    let root = output
        .lab_root
        .parent()
        .and_then(|parent| parent.to_str())
        .unwrap_or(crate::ROOT_PREFIX);
    write_impl(output, json, root, path::current_euid(), false)
}

fn write_impl(
    output: &ApprovedOutput,
    json: &[u8],
    root_prefix: &str,
    expected_owner: u32,
    require_root: bool,
) -> Result<(), &'static str> {
    if require_root && path::current_euid() != 0 {
        return Err("requires_root");
    }
    // Re-derive the approved output from the actual path: do not trust the
    // caller's `lab_root`, `artifacts_root` or `file_name`.
    let raw = output.path.to_str().ok_or("not_utf8")?;
    let approved = path::validate_output_under(raw, root_prefix, &output.lab_root)
        .map_err(|_| "output_revalidation_failed")?;
    path::check_lab_root_filesystem(&approved.lab_root, expected_owner)
        .map_err(path::FsError::code)?;
    path::check_output_filesystem(&approved, expected_owner).map_err(path::FsError::code)?;
    publish(&approved, json)
}

/// Write a `0600` temp file in the `artifacts` directory and publish it with a
/// no-clobber `hard_link`. The temp file is always removed, including on every
/// error path.
fn publish(output: &ApprovedOutput, json: &[u8]) -> Result<(), &'static str> {
    let mut opened = None;
    for attempt in 0..MAX_TEMP_ATTEMPTS {
        let temp = output.artifacts_root.join(format!(
            ".{}.tmp.{}.{attempt}",
            output.file_name,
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
        file.sync_all().map_err(|_| "output_sync_failed")?;
        std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| "output_mode_failed")?;
        // `hard_link` never replaces an existing name: it fails with `EEXIST`.
        match std::fs::hard_link(&temp, &output.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err("output_exists"),
            Err(_) => Err("output_publish_failed"),
        }
    })();
    let _ = std::fs::remove_file(&temp);
    if result.is_ok()
        && let Ok(dir) = std::fs::File::open(&output.artifacts_root)
    {
        let _ = dir.sync_all();
    }
    result
}
