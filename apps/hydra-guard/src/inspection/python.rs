//! Bounded Python checker pool for `filter_type: python` rules.
//!
//! Python rules are never evaluated by the pure filter engine (their content
//! predicate is not regex-decidable). The coordinator hands their captured
//! payload bytes to one of at most [`MAX_PYTHON_WORKERS`] confined workers —
//! the same bubblewrap/seccomp sandbox and IPC protocol the proxy uses, from
//! the shared `hydra-request-checkers` crate.
//!
//! Bounds, stated as budgets rather than measured claims:
//! * at most two workers process python-rule checks concurrently;
//! * each worker runs `check()` under the runner's 64 MiB `RLIMIT_AS`; the
//!   two-worker pool envelope is therefore 128 MiB of process address space
//!   plus interpreter overhead, budgeted here at 192 MiB total;
//! * the per-check deadline defaults to [`DEFAULT_DEADLINE_MS`] (20 ms) and is
//!   operator-configurable within validated bounds.
//!
//! A timeout or worker failure is a typed [`PythonOutcome::Unknown`] that the
//! coordinator maps onto the rule's `on_error` disposition — never a silent
//! skip and never a silent deny.
//!
//! Program resolution: a rule resolves to `program_root/<rule_id>.py` inside
//! the Guard's private checker root. A rule without a provisioned program is
//! Unknown (counted per rule), never silently skipped. This Guard-local store
//! is a documented deviation: no RPC distribution path exists yet (recorded in
//! DECISIONS.md at Task 11).

use hydra_request_checkers::{CheckerSupervisor, Runtime, SpawnOptions, SupervisorError};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Maximum concurrently processed python-rule checks.
pub const MAX_PYTHON_WORKERS: usize = 2;

/// Default per-check deadline.
pub const DEFAULT_DEADLINE_MS: u64 = 20;

/// Pool envelope budget (2 × 64 MiB address-space cap + overhead).
pub const POOL_ENVELOPE_BYTES: u64 = 192 * 1024 * 1024;

/// Outcome of one python-rule check. `Unknown` covers every failure mode:
/// missing program, oversize payload, busy pool, spawn failure, worker exit,
/// timeout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PythonOutcome {
    Match,
    NoMatch,
    Unknown(&'static str),
}

impl PythonOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::NoMatch => "no_match",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// Validated pool configuration.
#[derive(Clone, Debug)]
pub struct PythonPoolConfig {
    pub program_root: PathBuf,
    pub deadline_ms: u64,
}

impl PythonPoolConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        use anyhow::ensure;
        ensure!(
            (1..=1000).contains(&self.deadline_ms),
            "inspection.python.deadline_ms must be 1..=1000"
        );
        ensure!(
            self.program_root.is_absolute(),
            "inspection.python.program_root must be absolute"
        );
        Ok(())
    }
}

/// The bounded python-rule checker pool. Calls are synchronous and short
/// (deadline-bounded); the diagnostic evaluator awaits them off the capture
/// hot path.
pub struct PythonPool {
    config: PythonPoolConfig,
    workers: Vec<Arc<CheckerSupervisor>>,
}

impl PythonPool {
    pub fn new(config: PythonPoolConfig) -> anyhow::Result<Self> {
        config.validate()?;
        let workers = (0..MAX_PYTHON_WORKERS)
            .map(|_| Arc::new(CheckerSupervisor::new()))
            .collect();
        Ok(Self { config, workers })
    }

    /// The program path a rule resolves to. Rules are ids validated at compile
    /// time (1..32 bytes of `[A-Za-z0-9_-]`), so the join cannot traverse.
    pub fn program_path(&self, rule_id: &str) -> PathBuf {
        self.config.program_root.join(format!("{rule_id}.py"))
    }

    /// Check one rule's payload. `payload` is the captured bytes of the
    /// message/packet the rule governs.
    pub async fn check(&self, rule_id: &str, payload: &[u8]) -> PythonOutcome {
        if rule_id.is_empty()
            || rule_id.contains(['/', '\\', '\0'])
            || rule_id == "."
            || rule_id == ".."
        {
            return PythonOutcome::Unknown("invalid_rule_id");
        }
        let script = self.program_path(rule_id);
        if !script.is_file() {
            return PythonOutcome::Unknown("no_program");
        }
        // The checker state directory is per rule: persistent files the
        // program writes stay inside the private root. The sandbox bind
        // requires it to exist.
        let state = self.config.program_root.join(rule_id);
        use std::os::unix::fs::DirBuilderExt as _;
        if let Err(_error) = std::fs::DirBuilder::new().mode(0o700).create(&state) {
            // Already-existing is fine; anything else fails the bind below
            // into a typed unknown.
            if !state.is_dir() {
                return PythonOutcome::Unknown("state_dir");
            }
        }
        let options = SpawnOptions {
            script,
            state,
            runtime: Runtime::Python,
        };
        // Round-robin across the bounded pool: the first worker whose slot is
        // free takes the check; a fully busy pool is Unknown("busy") — the
        // honest backpressure answer, never queueing unbounded work.
        for worker in &self.workers {
            match worker
                .decide(
                    &options,
                    payload,
                    Duration::from_millis(self.config.deadline_ms),
                )
                .await
            {
                Ok(true) => return PythonOutcome::Match,
                Ok(false) => return PythonOutcome::NoMatch,
                Err(SupervisorError::Busy) => continue,
                Err(SupervisorError::Oversize) => return PythonOutcome::Unknown("oversize"),
                Err(SupervisorError::Restarting) => continue,
                Err(SupervisorError::SpawnFailed) => return PythonOutcome::Unknown("spawn_failed"),
                Err(SupervisorError::WorkerExited) => return PythonOutcome::Unknown("worker_exit"),
                Err(SupervisorError::TimedOut) => return PythonOutcome::Unknown("timeout"),
            }
        }
        PythonOutcome::Unknown("busy")
    }

    /// Whether the pool has a provisioned program for a rule.
    pub fn has_program(&self, rule_id: &str) -> bool {
        self.program_path(rule_id).is_file()
    }
}

/// A pool handle plus the runtime handle needed to run its async `check`
/// from a plain (non-runtime) thread. The INLINE worker is a std thread, so
/// the blocking call needs the runtime captured where the pool is attached.
///
/// Caller contract: `check_blocking` must never be called from a thread that
/// is *inside* the captured runtime (it would panic, not deadlock); the
/// inline worker thread and sync tests are plain threads, which is the
/// intended call site.
#[derive(Clone)]
pub struct PythonChecker {
    pub pool: Arc<PythonPool>,
    pub handle: Option<tokio::runtime::Handle>,
}

impl PythonChecker {
    /// Run one check to completion, bounded by the pool's per-check deadline.
    /// A missing runtime handle means the pool cannot be reached for blocking
    /// calls at all — a typed `Unknown("no_pool")`, never a silent skip.
    pub fn check_blocking(&self, rule_id: &str, payload: &[u8]) -> PythonOutcome {
        match &self.handle {
            Some(handle) => handle.block_on(self.pool.check(rule_id, payload)),
            None => PythonOutcome::Unknown("no_pool"),
        }
    }
}

/// Ensure the program root is a private directory owned by this process.
pub fn prepare_program_root(root: &Path) -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match std::fs::DirBuilder::new().mode(0o700).create(root) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).context("create guard python program root"),
    }
    let meta = root.symlink_metadata()?;
    anyhow::ensure!(
        meta.is_dir() && meta.uid() == nix::unistd::geteuid().as_raw() && meta.mode() & 0o077 == 0,
        "guard python program root must be a private directory owned by Guard"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(root: &Path) -> PythonPool {
        PythonPool::new(PythonPoolConfig {
            program_root: root.to_path_buf(),
            deadline_ms: 500,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn missing_program_is_unknown_not_a_silent_skip() {
        let root = std::env::temp_dir().join(format!("hydra-py-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let pool = pool(&root);
        assert_eq!(
            pool.check("absent-rule", b"x").await,
            PythonOutcome::Unknown("no_program")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn provisioned_program_decides_match_and_no_match() {
        if !Path::new("/usr/bin/bwrap").is_file() || !Path::new("/usr/bin/python3").is_file() {
            eprintln!("Skipping: sandbox unavailable.");
            return;
        }
        let root = std::env::temp_dir().join(format!("hydra-py-run-{}", uuid::Uuid::new_v4()));
        prepare_program_root(&root).unwrap();
        std::fs::write(
            root.join("flag-rule.py"),
            "def check(request):\n    return b'FLAGAB12CD99' in request\n",
        )
        .unwrap();
        let pool = pool(&root);
        assert!(pool.has_program("flag-rule"));
        assert_eq!(
            pool.check("flag-rule", b"prefix FLAGAB12CD99 suffix").await,
            PythonOutcome::Match
        );
        assert_eq!(
            pool.check("flag-rule", b"nothing here").await,
            PythonOutcome::NoMatch
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn timeout_maps_to_typed_unknown() {
        if !Path::new("/usr/bin/bwrap").is_file() || !Path::new("/usr/bin/python3").is_file() {
            eprintln!("Skipping: sandbox unavailable.");
            return;
        }
        let root = std::env::temp_dir().join(format!("hydra-py-slow-{}", uuid::Uuid::new_v4()));
        prepare_program_root(&root).unwrap();
        std::fs::write(
            root.join("slow-rule.py"),
            "import time\ndef check(request):\n    time.sleep(2)\n    return True\n",
        )
        .unwrap();
        let pool = PythonPool::new(PythonPoolConfig {
            program_root: root.clone(),
            deadline_ms: 50,
        })
        .unwrap();
        assert_eq!(
            pool.check("slow-rule", b"x").await,
            PythonOutcome::Unknown("timeout")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn config_validation_bounds_the_deadline() {
        let base = |deadline: u64| PythonPoolConfig {
            program_root: "/tmp/x".into(),
            deadline_ms: deadline,
        };
        assert!(base(0).validate().is_err());
        assert!(base(1001).validate().is_err());
        assert!(base(20).validate().is_ok());
    }

    #[test]
    fn check_blocking_without_a_runtime_handle_is_unknown_no_pool() {
        let root = std::env::temp_dir().join(format!("hydra-py-nb-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let checker = PythonChecker {
            pool: Arc::new(pool(&root)),
            handle: None,
        };
        // The caller contract is "never call from a runtime worker thread";
        // a missing handle means the pool is unreachable for blocking calls,
        // which is a typed unknown, not a silent skip.
        assert_eq!(
            checker.check_blocking("absent-rule", b"x"),
            PythonOutcome::Unknown("no_pool")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn check_blocking_runs_the_program_off_the_calling_thread() {
        if !Path::new("/usr/bin/bwrap").is_file() || !Path::new("/usr/bin/python3").is_file() {
            eprintln!("Skipping: sandbox unavailable.");
            return;
        }
        let root = std::env::temp_dir().join(format!("hydra-py-blk-{}", uuid::Uuid::new_v4()));
        prepare_program_root(&root).unwrap();
        std::fs::write(
            root.join("flag-rule.py"),
            "def check(request):\n    return b'FLAGAB12CD99' in request\n",
        )
        .unwrap();
        // Production shape: the guard runs a multi-thread runtime for the
        // whole process lifetime; the pool's worker tasks are driven there
        // while the inline worker thread blocks on the handle.
        let runtime = std::sync::Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap(),
        );
        let handle = runtime.handle().clone();
        let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel::<()>();
        let keeper = std::thread::spawn({
            let handle = handle.clone();
            move || {
                handle.block_on(async move {
                    tokio::task::spawn_blocking(move || {
                        let _ = shutdown_rx.recv();
                    })
                    .await
                    .ok();
                });
            }
        });
        let checker = PythonChecker {
            pool: Arc::new(pool(&root)),
            handle: Some(handle),
        };
        // The inline worker is a plain std thread; mirror that here.
        let results = std::thread::spawn(move || {
            [
                checker.check_blocking("flag-rule", b"prefix FLAGAB12CD99 suffix"),
                checker.check_blocking("flag-rule", b"nothing here"),
                checker.check_blocking("absent-rule", b"x"),
            ]
        })
        .join()
        .unwrap();
        // Release the keeper, let it exit block_on, then retire the runtime.
        drop(shutdown_tx);
        keeper.join().unwrap();
        assert_eq!(results[0], PythonOutcome::Match);
        assert_eq!(results[1], PythonOutcome::NoMatch);
        assert_eq!(results[2], PythonOutcome::Unknown("no_program"));
        std::fs::remove_dir_all(root).unwrap();
        drop(runtime);
    }
}
