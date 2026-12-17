//! Cascading deletes for Farm exploits and single runs.
//!
//! Two invariants drive the ordering here:
//!
//! * A `farm_versions` row is the only reference to an uploaded artifact blob.
//!   Rows are deleted and committed **before** the blob is unlinked, so a crash
//!   or I/O error can leave an unreferenced file, but never a row pointing at a
//!   missing blob. Unlinking is idempotent: a missing file is not an error.
//! * Runs are self-contained history (`manifest`, `version`, `target_snapshot`)
//!   and are rendered with an `exploit_id` fallback when the catalog entry is
//!   gone, so deleting an exploit keeps its runs instead of destroying them.
//!   The retained count is returned and audited rather than dropped silently.
use super::Farm;
use crate::modules::{
    audit::{self, Actor},
    auth::now,
};
use rusqlite::{OptionalExtension, params};
use std::path::{Path, PathBuf};

/// A request that is well-formed but conflicts with current state (HTTP 409).
#[derive(Debug)]
pub struct Conflict(pub String);

impl std::fmt::Display for Conflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Conflict {}

/// What a cascading exploit delete removed, and what it deliberately kept.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExploitDeletion {
    pub versions: usize,
    pub blobs: usize,
    pub runs_retained: i64,
}

impl Farm {
    /// Delete one exploit, its versions and their artifact blobs in one pass.
    ///
    /// Runs that reference the exploit are retained: the schema stores a full
    /// snapshot per run and `run_labels`/effectiveness fall back to the
    /// `exploit_id` when the catalog row is gone, so history stays readable.
    pub async fn delete_exploit(
        &self,
        actor: Actor,
        id: String,
        revision: i64,
    ) -> anyhow::Result<ExploitDeletion> {
        let directory = self.directory.clone();
        let id_prefix = format!("{id}-");
        let (outcome, paths) = self
            .auth
            .db
            .run(move |db| {
                let tx = db.transaction()?;
                anyhow::ensure!(
                    tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM farm_exploits WHERE id=?1 AND revision=?2)",
                        params![id, revision],
                        |r| r.get::<_, bool>(0)
                    )?,
                    "revision conflict or missing resource"
                );
                // Collect blob paths before the rows disappear.
                let paths = tx
                    .prepare("SELECT path FROM farm_versions WHERE exploit_id=?1")?
                    .query_map([&id], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                let runs_retained = tx.query_row(
                    "SELECT count(*) FROM farm_runs WHERE exploit_id=?1",
                    [&id],
                    |r| r.get::<_, i64>(0),
                )?;
                let versions =
                    tx.execute("DELETE FROM farm_versions WHERE exploit_id=?1", [&id])?;
                anyhow::ensure!(
                    tx.execute("DELETE FROM farm_exploits WHERE id=?1", [&id])? == 1,
                    "revision conflict or missing resource"
                );
                let outcome = ExploitDeletion {
                    versions,
                    blobs: 0,
                    runs_retained,
                };
                audit::append_change(
                    &tx,
                    &actor,
                    "farm.delete",
                    &id,
                    "farm",
                    true,
                    now(),
                    &serde_json::json!({
                        "resource": "exploit",
                        "versions_removed": outcome.versions,
                        "runs_retained": outcome.runs_retained,
                    }),
                )?;
                tx.commit()?;
                Ok((outcome, paths))
            })
            .await?;
        // Only after the rows are durable: an unreferenced file is harmless,
        // a dangling row is not. Missing files are tolerated (idempotent).
        let mut blobs = 0;
        for path in paths {
            if unlink_owned(&directory, &path)? {
                blobs += 1;
            }
        }
        // The generated exploit's library (from `upload_library`) is not a
        // farm_versions row; it lives beside the blobs under the shared name
        // and must go with the exploit, or it eats the upload-file quota.
        let mut removed = 0usize;
        for entry in std::fs::read_dir(&directory)
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = entry.file_name();
            let candidate = name.to_string_lossy();
            if candidate.starts_with(&id_prefix) && candidate.ends_with("-adkit.py") {
                let stored = directory.join(&*name).to_string_lossy().into_owned();
                if unlink_owned(&directory, &stored)? {
                    removed += 1;
                }
            }
        }
        Ok(ExploitDeletion {
            blobs: blobs + removed,
            ..outcome
        })
    }

    /// Delete exactly one finished run with its log chunks and process results.
    ///
    /// `farm_log_chunks`, `farm_process_results`, `farm_flag_observations` and
    /// `farm_flag_stats_legacy_runs` cascade from `farm_runs`, and the log
    /// budget triggers adjust themselves. Captured flag findings live in the
    /// separate `flags` table and are never removed here.
    pub async fn delete_run(&self, actor: Actor, id: String) -> anyhow::Result<()> {
        let active = self
            .active
            .lock()
            .await
            .as_ref()
            .map(|(id, _)| id.clone())
            .unwrap_or_default();
        self.auth
            .db
            .run(move |db| {
                let tx = db.transaction()?;
                let status: Option<String> = tx
                    .query_row("SELECT status FROM farm_runs WHERE id=?1", [&id], |r| {
                        r.get(0)
                    })
                    .optional()?;
                let Some(status) = status else {
                    anyhow::bail!("run not found");
                };
                anyhow::ensure!(
                    status != "running" && id != active,
                    Conflict(format!(
                        "run {id} is still running; cancel it before deleting it"
                    ))
                );
                let retries: i64 = tx.query_row(
                    "SELECT count(*) FROM farm_runs WHERE origin_run_id=?1",
                    [&id],
                    |r| r.get::<_, i64>(0),
                )?;
                anyhow::ensure!(
                    retries == 0,
                    Conflict(format!(
                        "run {id} is the origin of {retries} retry run(s); delete those first"
                    ))
                );
                // flags.run_id has no FK (0007); deleting the run would
                // leave a dangling reference the UI cannot resolve.
                tx.execute("UPDATE flags SET run_id=NULL WHERE run_id=?1", [&id])?;
                anyhow::ensure!(
                    tx.execute("DELETE FROM farm_runs WHERE id=?1", [&id])? == 1,
                    "run not found"
                );
                audit::append_change(
                    &tx,
                    &actor,
                    "farm.run.delete",
                    &id,
                    "farm",
                    true,
                    now(),
                    &serde_json::json!({"resource": "run", "status": status}),
                )?;
                tx.commit()?;
                Ok(())
            })
            .await
    }
}

/// Remove one stored artifact, refusing paths outside the upload directory.
/// Returns `false` when the file was already gone.
fn unlink_owned(directory: &Path, stored: &str) -> anyhow::Result<bool> {
    let path = PathBuf::from(stored);
    let inside = path.parent().is_some_and(|parent| {
        std::fs::canonicalize(parent)
            .is_ok_and(|parent| std::fs::canonicalize(directory).is_ok_and(|root| parent == root))
    });
    anyhow::ensure!(
        inside,
        "refusing to remove a file outside the upload directory"
    );
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}
