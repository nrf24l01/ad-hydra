mod compression;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::sync::Semaphore;

/// Hard bound of the `CHECK(length(data)<=...)` constraint on the zstd traffic
/// tables (DECISIONS066). One row holds the compressed JSON of a whole packet:
/// the original payload as `preview_hex` (2 chars per byte, ~131 KiB for the
/// largest datagram) plus the lossy text preview and metadata, with headroom
/// over [`MAX_ROW_BYTES`](crate::modules::traffic::ingest::projection) for the
/// zstd frame overhead of an incompressible row.
pub const ROW_CHECK_BYTES: usize = 524_288 + 512;

/// One SQLite owner; at most 32 pending operations and one blocking writer.
#[derive(Clone)]
pub struct Database {
    connection: Arc<Mutex<Connection>>,
    slots: Arc<Semaphore>,
    /// Test-only: successful [`Database::run`] calls on this instance.
    ///
    /// Incremented **after** the operation closure returns `Ok`, so a refused
    /// `try_acquire_owned` ("database busy") or a rolled-back transaction is
    /// never counted. It counts successful `run` invocations, not proven SQLite
    /// `COMMIT`s; the T1 window contains only `ingest` transactions.
    #[cfg(test)]
    commits: Arc<std::sync::atomic::AtomicU64>,
}
impl Database {
    pub async fn open(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref().to_owned();
        tokio::task::spawn_blocking(move || {
            protect_storage(&path)?;
            let mut connection = Connection::open(&path)?;
            compression::register(&connection)?;
            connection.busy_timeout(std::time::Duration::from_secs(3))?;
            connection.pragma_update(None,"journal_mode","WAL")?;
            // A capture ACK is only meaningful if the commit it covers is
            // crash-durable, so ask for FULL explicitly instead of trusting the
            // build default (WAL does not imply it), then read it back.
            connection.pragma_update(None,"synchronous","FULL")?;
            let synchronous: i32 =
                connection.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
            anyhow::ensure!(
                synchronous == 2,
                "SQLite refused synchronous=FULL (effective {synchronous})"
            );
            connection.pragma_update(None,"foreign_keys",true)?;
            // Do not impose an application-wide page ceiling: retained audit
            // records must not prevent authentication from writing sessions.
            // Explicitly clear ceilings persisted by an older installation.
            connection.pragma_update(None,"max_page_count",4_294_967_294_i64)?;
            connection.pragma_update(None,"wal_autocheckpoint",1000)?;
            connection.pragma_update(None,"journal_size_limit",16*1024*1024)?;
            let tx=connection.transaction()?;
            tx.execute_batch("CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, checksum TEXT NOT NULL);")?;
            for (version,migration) in [
                (1,include_str!("../../../../../migrations/0001_identity.sql")),
                (2,include_str!("../../../../../migrations/0002_services_filters.sql")),
                (3,include_str!("../../../../../migrations/0003_traffic.sql")),
                (4,include_str!("../../../../../migrations/0004_protocols.sql")),
                (5,include_str!("../../../../../migrations/0005_rule_counters.sql")),
                (6,include_str!("../../../../../migrations/0006_traffic_budget.sql")),
                (7,include_str!("../../../../../migrations/0007_flags.sql")),
                (8,include_str!("../../../../../migrations/0008_farm.sql")),
                (9,include_str!("../../../../../migrations/0009_critical_receipts.sql")),
                (10,include_str!("../../../../../migrations/0010_protocol_profiles.sql")),
                (11,include_str!("../../../../../migrations/0011_flag_triage.sql")),
                (12,include_str!("../../../../../migrations/0012_traffic_search.sql")),
                (13,include_str!("../../../../../migrations/0013_farm_retry.sql")),
                (14,include_str!("../../../../../migrations/0014_account_management.sql")),
                // Task 14: flagged-stream marks (display and retention only, never a finding).
                (37,include_str!("../../../../../migrations/0037_traffic_flag_marks.sql")),

            ] {
                let checksum=format!("{:x}",Sha256::digest(migration.as_bytes()));
                let existing=tx.query_row("SELECT checksum FROM schema_migrations WHERE version=?1",[version],|r|r.get::<_,String>(0));
                match existing {
                    Ok(value)=>anyhow::ensure!(value==checksum,"migration checksum mismatch"),
                    Err(rusqlite::Error::QueryReturnedNoRows)=>{tx.execute_batch(migration)?;tx.execute("INSERT INTO schema_migrations VALUES(?1,?2)",rusqlite::params![version,checksum])?;},
                    Err(e)=>return Err(e.into()),
                }
            }
            tx.commit()?;
            Ok(Self {
                connection: Arc::new(Mutex::new(connection)),
                slots: Arc::new(Semaphore::new(32)),
                #[cfg(test)]
                commits: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            })
        }).await?
    }
    pub async fn run<T, F>(&self, operation: F) -> anyhow::Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> anyhow::Result<T> + Send + 'static,
    {
        // A caller that races with a saturated pool waits briefly for a slot
        // instead of failing immediately: a refused `run` looks like a failed
        // operation to callers and may kill work that merely overlapped
        // transient load. The wait stays bounded so latency cannot grow.
        let permit = match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            self.slots.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            _ => return Err(anyhow::anyhow!("database busy")),
        };
        let connection = self.connection.clone();
        #[cfg(test)]
        let commits = self.commits.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut guard = connection
                .lock()
                .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
            let result = operation(&mut guard);
            // Only a successful operation is a completed `run`. A busy refusal
            // never reaches this closure; a rollback returns `Err` and is not
            // counted. This is a successful-call count, not a COMMIT counter.
            #[cfg(test)]
            if result.is_ok() {
                commits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            result
        })
        .await?
    }
    /// Test-only: take every operation permit so the next [`Database::run`]
    /// fails exactly like a saturated pool ("database busy"). The returned
    /// permits release the pool again when dropped.
    #[cfg(test)]
    pub(crate) fn exhaust_for_test(&self) -> Vec<tokio::sync::OwnedSemaphorePermit> {
        (0..self.slots.available_permits())
            .filter_map(|_| self.slots.clone().try_acquire_owned().ok())
            .collect()
    }

    /// Test-only: successful [`Database::run`] calls on this instance.
    ///
    /// This is deliberately a successful-call count, not a claim about SQLite
    /// `COMMIT`s: it increments only after the operation closure returned `Ok`.
    #[cfg(test)]
    pub(crate) fn commits_for_test(&self) -> u64 {
        self.commits.load(std::sync::atomic::Ordering::Relaxed)
    }
}
impl Database {
    pub async fn migrate(&self, version: i64, sql: &'static str) -> anyhow::Result<()> {
        self.run(move |db| {
            let tx = db.transaction()?;
            let checksum = format!("{:x}", Sha256::digest(sql.as_bytes()));
            let existing = tx.query_row(
                "SELECT checksum FROM schema_migrations WHERE version=?1",
                [version],
                |r| r.get::<_, String>(0),
            );
            match existing {
                Ok(value) => anyhow::ensure!(value == checksum, "migration checksum mismatch"),
                Err(rusqlite::Error::QueryReturnedNoRows) => {
                    tx.execute_batch(sql)?;
                    tx.execute(
                        "INSERT INTO schema_migrations VALUES(?1,?2)",
                        rusqlite::params![version, checksum],
                    )?;
                }
                Err(e) => return Err(e.into()),
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Effective `PRAGMA synchronous` of the writer connection. `2` is FULL, the
    /// value a durable capture ACK depends on. Read back rather than assumed.
    pub async fn synchronous(&self) -> anyhow::Result<i32> {
        self.run(|db| Ok(db.query_row("PRAGMA synchronous", [], |row| row.get(0))?))
            .await
    }
}
/// SQLite also creates WAL/SHM files beside the database. Require an owned,
/// private directory, and reject unsafe existing files rather than chmod user data.
fn protect_storage(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let uid = std::fs::metadata("/proc/self")?.uid();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    for component in parent.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        anyhow::ensure!(
            !std::fs::symlink_metadata(component)?
                .file_type()
                .is_symlink(),
            "database directory must not contain symlinks"
        );
    }
    let directory = std::fs::symlink_metadata(parent)?;
    anyhow::ensure!(
        directory.is_dir() && directory.uid() == uid && directory.permissions().mode() & 0o077 == 0,
        "database parent must be an owned private directory (0700)"
    );
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        let file = std::path::PathBuf::from(name);
        match std::fs::symlink_metadata(&file) {
            Ok(metadata) => anyhow::ensure!(
                metadata.is_file()
                    && metadata.uid() == uid
                    && metadata.nlink() == 1
                    && metadata.permissions().mode() & 0o077 == 0,
                "database files must be owned private regular files without hard links"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    if !path.exists() {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
            .sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    async fn open_test_db() -> (Database, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("hydra-db-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        (Database::open(path.join("db")).await.unwrap(), path)
    }

    /// A transient permit shortage must wait for a slot instead of instantly
    /// failing the caller: callers treat a `run` error as a failed operation
    /// and may kill work that merely raced with a busy pool.
    #[tokio::test]
    async fn saturated_pool_waits_instead_of_failing_fast() {
        let (db, path) = open_test_db().await;
        let held = db.exhaust_for_test();
        assert!(!held.is_empty());
        let release = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            drop(held);
        });
        let result = db.run(|_| Ok(7)).await.unwrap();
        release.await.unwrap();
        assert_eq!(result, 7);
        drop(db);
        std::fs::remove_dir_all(path).unwrap();
    }
}
