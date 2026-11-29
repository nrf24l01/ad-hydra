//! Bounded read-only SQLite pool (design §10.6).
//!
//! List/detail reads take a WAL snapshot on their own connection so they never
//! queue behind the single writer. Connections are `query_only`, so a bug here
//! cannot mutate retained traffic. SQLite stays Core-only.

use rusqlite::Connection;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tokio::sync::Semaphore;

/// A small pool of read-only connections over one database file.
#[derive(Clone)]
pub struct ReadPool {
    path: PathBuf,
    idle: Arc<Mutex<Vec<Connection>>>,
    permits: Arc<Semaphore>,
}

impl ReadPool {
    /// Open `connections` read-only connections. `1..=8`; each costs one file
    /// handle and a WAL read snapshot at a time.
    pub async fn open(path: &Path, connections: usize) -> anyhow::Result<Self> {
        anyhow::ensure!(
            (1..=8).contains(&connections),
            "read pool size must be 1..=8"
        );
        let path = path.to_owned();
        let opened = tokio::task::spawn_blocking({
            let path = path.clone();
            move || {
                let mut idle = Vec::with_capacity(connections);
                for _ in 0..connections {
                    idle.push(open_reader(&path)?);
                }
                Ok::<_, anyhow::Error>(idle)
            }
        })
        .await??;
        Ok(Self {
            path,
            idle: Arc::new(Mutex::new(opened)),
            permits: Arc::new(Semaphore::new(connections)),
        })
    }

    /// Run one read on a pooled connection. `query_only` means a write attempt
    /// fails here instead of corrupting retained data.
    pub async fn run<T, F>(&self, operation: F) -> anyhow::Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> anyhow::Result<T> + Send + 'static,
    {
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow::anyhow!("read pool closed"))?;
        let idle = self.idle.clone();
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let connection = idle
                .lock()
                .map_err(|_| anyhow::anyhow!("read pool poisoned"))?
                .pop();
            // A connection that was evicted (for example after an error) is
            // reopened rather than failing the request forever.
            let owned = match connection {
                Some(connection) => connection,
                None => open_reader(&path)?,
            };
            // Drop a possibly broken connection; the pool refills lazily.
            let outcome = match operation(&owned) {
                Ok(value) => Ok(value),
                // Drop a possibly broken connection; the pool refills lazily.
                Err(error) => return Err(error),
            };
            // `query_only` forbids `PRAGMA` writes, so the handle stays reusable.
            owned.pragma_update(None, "query_only", true).ok();
            if let Ok(mut idle) = idle.lock() {
                idle.push(owned);
            }
            outcome
        })
        .await?
    }

    /// Number of connections currently available without waiting.
    pub fn available(&self) -> usize {
        self.permits.available_permits()
    }
}

fn open_reader(path: &Path) -> anyhow::Result<Connection> {
    let connection = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(std::time::Duration::from_secs(3))?;
    connection.pragma_update(None, "query_only", true)?;
    Ok(connection)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!("hydra-read-pool-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[tokio::test]
    async fn reads_see_committed_rows_and_refuse_writes() {
        let dir = temp_dir();
        let db = crate::infrastructure::db::Database::open(dir.join("db"))
            .await
            .unwrap();
        db.run(|db| {
            db.execute_batch("CREATE TABLE t(v INTEGER NOT NULL); INSERT INTO t VALUES(7);")?;
            Ok(())
        })
        .await
        .unwrap();
        let pool = db.read_pool(2).await.unwrap();
        assert_eq!(pool.available(), 2);
        let value = pool
            .run(|db| Ok(db.query_row("SELECT v FROM t", [], |row| row.get::<_, i64>(0))?))
            .await
            .unwrap();
        assert_eq!(value, 7);
        // A write through a reader is refused, not silently applied.
        let write = pool
            .run(|db| {
                db.execute("INSERT INTO t VALUES(8)", [])?;
                Ok(())
            })
            .await;
        assert!(write.is_err());
        // The pool is still usable afterwards.
        assert_eq!(
            pool.run(|db| Ok(
                db.query_row("SELECT count(*) FROM t", [], |row| row.get::<_, i64>(0))?
            ))
            .await
            .unwrap(),
            1
        );
        // Permits are returned on every path.
        assert_eq!(pool.available(), 2);
        drop(pool);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn pool_size_is_bounded_and_contention_is_bounded() {
        let dir = temp_dir();
        let db = crate::infrastructure::db::Database::open(dir.join("db"))
            .await
            .unwrap();
        assert!(ReadPool::open(&dir.join("db"), 0).await.is_err());
        assert!(ReadPool::open(&dir.join("db"), 9).await.is_err());
        let pool = db.read_pool(1).await.unwrap();
        // A second concurrent read waits for the single permit instead of
        // opening an unbounded connection.
        let (first, second) = tokio::join!(
            pool.run(|db| Ok(db.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))?)),
            pool.run(|db| Ok(db.query_row("SELECT 2", [], |row| row.get::<_, i64>(0))?))
        );
        assert_eq!(first.unwrap(), 1);
        assert_eq!(second.unwrap(), 2);
        assert_eq!(pool.available(), 1);
        drop(pool);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
