//! Persistent checker-worker supervision: sandbox spawn, slot reuse, timeout
//! kill and the restart-delay gate.
//!
//! One worker per slot. A decision failure or timeout removes the worker from
//! the slot (cancellation drops the `kill_on_drop` child) and blocks reuse for
//! [`RESTART_DELAY`], so a broken checker cannot spin-restart or consume an
//! abandoned decision.

use crate::ipc::{MAX_REQUEST, read_decision, write_request};
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::{
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::Mutex,
};

/// Delay before a failed slot may spawn a fresh worker.
pub const RESTART_DELAY: Duration = Duration::from_secs(2);

/// Checker program runtime.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Runtime {
    /// Env-clear, seccomp-confined Python 3 (`/usr/bin/python3`).
    #[default]
    Python,
    /// WASI checker under Wasmtime (`HYDRA_WASMTIME` or standard paths).
    Wasm,
}

/// What to spawn: the user's checker file (bound read-only at `/checker`) and
/// the checker's private state directory (bound at `/state`).
#[derive(Clone, Debug)]
pub struct SpawnOptions {
    pub script: PathBuf,
    pub state: PathBuf,
    pub runtime: Runtime,
}

/// Typed supervision outcome. Every variant is a bounded, logged failure;
/// callers map them onto their own fallback policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SupervisorError {
    /// Request above [`MAX_REQUEST`]: rejected before any IPC.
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
    process: Child,
    input: ChildStdin,
    output: ChildStdout,
}

impl Worker {
    /// Spawn a sandboxed worker. The confinement flags are load-bearing and
    /// identical to the proxy's original invocation; do not relax them here.
    pub fn start(options: &SpawnOptions) -> io::Result<Self> {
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
            .arg(&options.script)
            .arg("/checker")
            .arg("--bind")
            .arg(&options.state)
            .arg("/state");
        match options.runtime {
            Runtime::Python => {
                command.args([
                    "--ro-bind",
                    "/usr/bin/python3",
                    "/usr/bin/python3",
                    "--remount-ro",
                    "/",
                    "--chdir",
                    "/state",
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
            Runtime::Wasm => add_wasm_command(&mut command)?,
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
            process,
            input,
            output,
        })
    }

    /// Send one request frame and read one decision.
    pub async fn decide(&mut self, bytes: &[u8]) -> io::Result<bool> {
        write_request(&mut self.input, bytes).await?;
        read_decision(&mut self.output).await
    }

    /// Whether the child has exited (used to prune dead slots).
    pub fn has_exited(&mut self) -> bool {
        matches!(self.process.try_wait(), Ok(Some(_)))
    }
}

fn add_wasm_command(command: &mut Command) -> io::Result<()> {
    let runtime = std::env::var_os("HYDRA_WASMTIME")
        .map(PathBuf::from)
        .or_else(|| {
            ["/usr/bin/wasmtime", "/usr/local/bin/wasmtime"]
                .into_iter()
                .map(PathBuf::from)
                .find(|path| path.is_file())
        })
        .filter(|path| path.is_absolute() && path.is_file())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Wasmtime runtime unavailable"))?;
    command
        .arg("--ro-bind")
        .arg(runtime)
        .arg("/usr/bin/wasmtime")
        .args([
            "--ro-bind",
            "/usr/bin/prlimit",
            "/usr/bin/prlimit",
            "--remount-ro",
            "/",
            "--chdir",
            "/state",
            "--",
            "/usr/bin/prlimit",
            "--fsize=4194304:4194304",
            "--nofile=128:128",
            "--",
            "/usr/bin/wasmtime",
            "run",
            "-C",
            "cache=n",
            "-C",
            "parallel-compilation=n",
            "-S",
            "inherit-network=n",
            "-W",
            "max-memory-size=67108864",
            "-W",
            "max-memories=1",
            "-W",
            "max-tables=4",
            "-W",
            "fuel=500000000",
            "--dir",
            "/state",
            "/checker",
        ]);
    Ok(())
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

    /// Decide one request. `deadline` bounds the whole decision; on timeout
    /// the worker is dropped (killed) and the slot gates restarts.
    pub async fn decide(
        &self,
        options: &SpawnOptions,
        bytes: &[u8],
        deadline: Duration,
    ) -> Result<bool, SupervisorError> {
        if bytes.len() > MAX_REQUEST {
            return Err(SupervisorError::Oversize);
        }
        let mut slot = self.slot.try_lock().map_err(|_| SupervisorError::Busy)?;
        let mut worker = slot.take_or_spawn(options).await?;
        match tokio::time::timeout(deadline, worker.decide(bytes)).await {
            Ok(Ok(allow)) => {
                slot.restore(worker);
                Ok(allow)
            }
            Ok(Err(_)) => Err(SupervisorError::WorkerExited),
            Err(_) => Err(SupervisorError::TimedOut),
        }
    }
}
