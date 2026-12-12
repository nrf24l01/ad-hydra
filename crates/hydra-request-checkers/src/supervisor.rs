//! Persistent checker-worker supervision: sandbox spawn, slot reuse, timeout
//! kill and the restart-delay gate.
//!
//! One worker per slot. A decision failure or timeout removes the worker from
//! the slot (cancellation drops the `kill_on_drop` child) and blocks reuse for
//! [`RESTART_DELAY`], so a broken checker cannot spin-restart or consume an
//! abandoned decision.

use crate::ipc::{Decision, MAX_PAYLOAD, Request, read_decision, write_request};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::{
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::Mutex,
};

/// Delay before a failed slot may spawn a fresh worker.
pub const RESTART_DELAY: Duration = Duration::from_secs(2);

/// Checker program runtime. 2026-12-12: `Wasm` was removed with the proxy
/// (its only consumer); Guard uses `Python` exclusively.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Runtime {
    /// Env-clear, seccomp-confined Python 3 (`/usr/bin/python3`).
    #[default]
    Python,
}

/// Only the private program directory is visible to the worker, read-only.
#[derive(Clone, Debug)]
pub struct SpawnOptions {
    pub program_root: PathBuf,
    pub runtime: Runtime,
}

/// Typed supervision outcome. Every variant is a bounded, logged failure;
/// callers map them onto their own fallback policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SupervisorError {
    /// Request above [`MAX_PAYLOAD`]: rejected before any IPC.
    Oversize,
    /// Another decision is already in flight on this slot.
    Busy,
    /// The slot failed recently and is serving its restart delay.
    Restarting,
    /// The sandbox interpreter could not be spawned.
    SpawnFailed,
    /// The worker exited or returned a byte outside the protocol.
    WorkerExited,
    /// No decision inside the deadline; the child is killed on drop.
    TimedOut,
}

impl SupervisorError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oversize => "oversize",
            Self::Busy => "busy",
            Self::Restarting => "restarting",
            Self::SpawnFailed => "spawn_failed",
            Self::WorkerExited => "worker_exited",
            Self::TimedOut => "timeout",
        }
    }
}

impl std::fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::Oversize => "request exceeds input limit",
            Self::Busy => "worker busy with another decision",
            Self::Restarting => "worker restarting",
            Self::SpawnFailed => "could not start isolated worker",
            Self::WorkerExited => "worker exited or returned an invalid decision",
            Self::TimedOut => "worker timed out",
        };
        f.write_str(text)
    }
}

/// One sandboxed worker process.
pub struct Worker {
    program_directory: (u64, u64),
    process: Child,
    input: ChildStdin,
    output: ChildStdout,
}

impl Worker {
    /// Spawn a sandboxed worker. The confinement flags are load-bearing and
    /// identical to the proxy's original invocation; do not relax them here.
    pub fn start(options: &SpawnOptions) -> io::Result<Self> {
        let program_directory = directory_identity(options)?;
        let mut command = Command::new("/usr/bin/bwrap");
        command
            .env_clear()
            .args([
                "--unshare-all",
                "--unshare-user",
                "--disable-userns",
                "--cap-drop",
                "ALL",
                "--die-with-parent",
                "--new-session",
            ])
            .args(["--dev", "/dev", "--dir", "/usr/bin"])
            .args(["--ro-bind", "/usr/lib", "/usr/lib"])
            .args(["--ro-bind-try", "/usr/lib64", "/usr/lib64"])
            .args(["--ro-bind-try", "/lib", "/lib"])
            .args(["--ro-bind-try", "/lib64", "/lib64"])
            .arg("--ro-bind")
            .arg(&options.program_root)
            .arg("/programs");
        match options.runtime {
            Runtime::Python => {
                command.args([
                    "--ro-bind",
                    "/usr/bin/python3",
                    "/usr/bin/python3",
                    "--remount-ro",
                    "/",
                    "--chdir",
                    "/",
                    "--",
                    "/usr/bin/python3",
                    "-I",
                    "-S",
                    "-B",
                    "-u",
                    "-c",
                    include_str!("worker.py"),
                ]);
            }
        }
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let mut process = command.spawn()?;
        let input = process
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing checker stdin"))?;
        let output = process
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing checker stdout"))?;
        Ok(Self {
            program_directory,
            process,
            input,
            output,
        })
    }

    /// Send one request frame and read one decision.
    pub async fn decide(&mut self, request: &Request) -> io::Result<Decision> {
        write_request(&mut self.input, request).await?;
        read_decision(&mut self.output).await
    }

    /// Whether the child has exited (used to prune dead slots).
    pub fn has_exited(&mut self) -> bool {
        matches!(self.process.try_wait(), Ok(Some(_)))
    }
}

// A read-only directory bind survives removal of the host path. Reusing that
// worker after a restore would evaluate a stale tree, even at the same path.
fn directory_identity(options: &SpawnOptions) -> io::Result<(u64, u64)> {
    let meta = options.program_root.symlink_metadata()?;
    if !meta.is_dir() {
        return Err(io::Error::other("invalid program directory"));
    }
    Ok((meta.dev(), meta.ino()))
}

/// One reusable worker slot with the restart-delay gate.
#[derive(Default)]
pub struct WorkerSlot {
    process: Option<Worker>,
    retry_after: Option<Instant>,
}

impl WorkerSlot {
    /// Take the slot's worker, or spawn a fresh one. On any failure the slot
    /// enters the restart delay and the error is returned.
    pub async fn take_or_spawn(
        &mut self,
        options: &SpawnOptions,
    ) -> Result<Worker, SupervisorError> {
        if self.retry_after.is_some_and(|retry| Instant::now() < retry) {
            return Err(SupervisorError::Restarting);
        }
        // Removing the worker from the slot ensures cancellation drops the
        // child instead of allowing the next request to consume an abandoned
        // decision. A worker that already exited is dropped the same way and
        // replaced.
        self.retry_after = Some(Instant::now() + RESTART_DELAY);
        if let Some(mut worker) = self.process.take()
            && !worker.has_exited()
            && directory_identity(options).is_ok_and(|id| id == worker.program_directory)
        {
            return Ok(worker);
        }
        Worker::start(options).map_err(|_| SupervisorError::SpawnFailed)
    }

    /// Restore a healthy worker and clear the restart gate.
    pub fn restore(&mut self, worker: Worker) {
        self.retry_after = None;
        self.process = Some(worker);
    }
}

/// A supervised checker: one bounded slot behind a mutex.
#[derive(Default)]
pub struct CheckerSupervisor {
    slot: Mutex<WorkerSlot>,
}

impl CheckerSupervisor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate in a fresh sandbox, never reusing a traffic interpreter or
    /// returning candidate code to the pool. Charges one existing worker slot.
    pub async fn validate_once(
        &self,
        options: &SpawnOptions,
        request: &Request,
    ) -> Result<Decision, SupervisorError> {
        let mut slot = self.slot.try_lock().map_err(|_| SupervisorError::Busy)?;
        slot.process.take();
        let mut worker = Worker::start(options).map_err(|_| SupervisorError::SpawnFailed)?;
        tokio::time::timeout(Duration::from_secs(1), worker.decide(request))
            .await
            .map_err(|_| SupervisorError::TimedOut)?
            .map_err(|_| SupervisorError::WorkerExited)
    }

    /// Decide one request. `deadline` bounds the whole decision; on timeout
    /// the worker is dropped (killed) and the slot gates restarts.
    pub async fn decide(
        &self,
        options: &SpawnOptions,
        request: &Request,
        deadline: Duration,
    ) -> Result<Decision, SupervisorError> {
        if request.payload.len() > MAX_PAYLOAD {
            return Err(SupervisorError::Oversize);
        }
        let mut slot = self.slot.try_lock().map_err(|_| SupervisorError::Busy)?;
        let mut worker = slot.take_or_spawn(options).await?;
        match tokio::time::timeout(deadline, worker.decide(request)).await {
            Ok(Ok(allow)) => {
                slot.restore(worker);
                Ok(allow)
            }
            Ok(Err(_)) => Err(SupervisorError::WorkerExited),
            Err(_) => Err(SupervisorError::TimedOut),
        }
    }
}
