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
/// The restart gate after a worker was killed BY US (timeout) is short: the
/// kill was deliberate, not a crash, and a fresh spawn should start at once
/// so the packet path does not spend its budget on back-to-back timeouts
/// (audit #33). A crashed worker keeps the longer gate.
pub const RESTART_DELAY: Duration = Duration::from_millis(50);

/// Maximum fresh worker spawns per [`SPAWN_WINDOW`], charged on every
/// spawn attempt regardless of outcome, so a broken sandbox or a failing
/// program cannot be spammed into an unbounded spawn storm.
pub const MAX_SPAWNS_PER_WINDOW: u32 = 8;

/// Length of one spawn budget window.
pub const SPAWN_WINDOW: Duration = Duration::from_secs(10);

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
    /// The spawn budget for the current window is exhausted.
    SpawnBudgetExhausted,
    /// Writing the request frame to the worker failed.
    IpcWriteFailed,
    /// Reading the decision frame from the worker failed.
    IpcReadFailed,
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
            Self::SpawnBudgetExhausted => "spawn_budget_exhausted",
            Self::IpcWriteFailed => "ipc_write_failed",
            Self::IpcReadFailed => "ipc_read_failed",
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
            Self::SpawnBudgetExhausted => "worker spawn budget exhausted",
            Self::IpcWriteFailed => "could not send the request to the worker",
            Self::IpcReadFailed => "could not read the decision from the worker",
        };
        f.write_str(text)
    }
}

/// Which half of the worker pipe failed.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum IpcHalf {
    Write,
    Read,
}

/// Map one IPC failure onto a typed error. End-of-file on the read half means
/// the worker is gone; every other failure is a distinct I/O category. The
/// error text is static — program content, payload bytes and secrets are
/// never carried into diagnostics.
pub fn categorize_io(error: &io::Error, half: IpcHalf) -> SupervisorError {
    if half == IpcHalf::Read && error.kind() == io::ErrorKind::UnexpectedEof {
        return SupervisorError::WorkerExited;
    }
    match half {
        IpcHalf::Write => SupervisorError::IpcWriteFailed,
        IpcHalf::Read => SupervisorError::IpcReadFailed,
    }
}

/// Bounded spawn budget: at most [`MAX_SPAWNS_PER_WINDOW`] fresh spawn
/// attempts per [`SPAWN_WINDOW`], regardless of success.
#[derive(Default)]
pub struct SpawnBudget {
    window_start: Option<Instant>,
    charged: u32,
    /// Workers killed by timeout or exit, for diagnostics only.
    killed: u64,
}

impl SpawnBudget {
    /// Charge one spawn attempt. Refused once the current window's budget is
    /// exhausted; a new window resets the charge.
    pub fn try_charge(&mut self) -> bool {
        if let Some(start) = self.window_start
            && Instant::now().duration_since(start) >= SPAWN_WINDOW
        {
            self.window_start = None;
            self.charged = 0;
        }
        if self.charged >= MAX_SPAWNS_PER_WINDOW {
            return false;
        }
        if self.window_start.is_none() {
            self.window_start = Some(Instant::now());
        }
        self.charged = self.charged.saturating_add(1);
        true
    }

    /// Force the current window to be seen as expired (test and supervision
    /// hooks): the next charge starts a fresh window.
    pub fn expire_window(&mut self, _now: Instant) {
        self.window_start = None;
        self.charged = 0;
    }

    /// Account one killed worker (timeout or exit).
    pub fn note_killed(&mut self) {
        self.killed = self.killed.saturating_add(1);
    }

    /// Workers killed by timeout or exit since the supervisor was created.
    pub fn killed_workers(&self) -> u64 {
        self.killed
    }
}

/// Categorize one decision IPC, distinguishing write, read and worker-death
/// failures instead of collapsing everything into `WorkerExited`.
async fn decide_categorized(
    worker: &mut Worker,
    request: &Request,
) -> Result<Decision, SupervisorError> {
    write_request(&mut worker.input, request)
        .await
        .map_err(|e| categorize_io(&e, IpcHalf::Write))?;
    read_decision(&mut worker.output)
        .await
        .map_err(|e| categorize_io(&e, IpcHalf::Read))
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
                // A private root instead of a read-only host root: the whole
                // filesystem was visible before (audit #25), which leaked far
                // more than the interpreter needs. The tmpfs root comes FIRST,
                // then only the trees the runtime requires are bound on top.
                "--tmpfs",
                "/",
                "--dev",
                "/dev",
                "--dir",
                "/usr/bin",
            ])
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
                    // The symlink /usr/bin/python3 -> python3.14 resolves
                    // inside the sandbox, so the real binary is bound too.
                    "--ro-bind",
                    "/usr/bin/python3",
                    "/usr/bin/python3",
                    "--ro-bind-try",
                    "/usr/bin/python3.14",
                    "/usr/bin/python3.14",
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
    /// enters the restart delay and the error is returned. Every fresh spawn
    /// attempt charges the budget, so a broken sandbox cannot spin-restart.
    pub async fn take_or_spawn(
        &mut self,
        options: &SpawnOptions,
        budget: &mut SpawnBudget,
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
        if !budget.try_charge() {
            return Err(SupervisorError::SpawnBudgetExhausted);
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
    budget: Mutex<SpawnBudget>,
}

impl CheckerSupervisor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fresh spawn attempts served so far in the current window, plus the
    /// count of workers killed by timeout or exit (diagnostics only).
    pub async fn spawn_diagnostics(&self) -> (u32, u64) {
        let budget = self.budget.lock().await;
        (budget.charged, budget.killed)
    }

    /// Validate in a fresh sandbox, never reusing a traffic interpreter or
    /// returning candidate code to the pool. Charges one existing worker slot
    /// and one spawn-budget slot: a broken sandbox cannot be spammed.
    pub async fn validate_once(
        &self,
        options: &SpawnOptions,
        request: &Request,
    ) -> Result<Decision, SupervisorError> {
        let mut slot = self.slot.try_lock().map_err(|_| SupervisorError::Busy)?;
        let mut budget = self.budget.lock().await;
        // take_or_spawn reuses a live worker when there is one; a healthy
        // validation returns it to the slot, so repeated validations do not
        // burn a spawn per call (audit #34).
        let mut worker = slot.take_or_spawn(options, &mut budget).await?;
        let outcome = tokio::time::timeout(
            Duration::from_secs(1),
            decide_categorized(&mut worker, request),
        )
        .await;
        match outcome {
            // NoMatch = a healthy raw-check worker; Match = a healthy
            // validation ("validate" always answers Match). Both prove the
            // worker is alive: return it to the slot, or every validation
            // would burn a fresh spawn (audit #34).
            Ok(Ok(decision @ (Decision::NoMatch | Decision::Match))) => {
                slot.restore(worker);
                Ok(decision)
            }
            Ok(Ok(decision)) => Ok(decision),
            Ok(Err(SupervisorError::WorkerExited)) => {
                budget.note_killed();
                Err(SupervisorError::WorkerExited)
            }
            Ok(Err(err)) => Err(err),
            Err(_) => {
                budget.note_killed();
                Err(SupervisorError::TimedOut)
            }
        }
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
        // The budget is charged per fresh spawn inside `take_or_spawn`; a
        // reused worker charges nothing, so a healthy pool serves decisions
        // without spending budget.
        let mut slot = self.slot.try_lock().map_err(|_| SupervisorError::Busy)?;
        let mut budget = self.budget.lock().await;
        let mut worker = slot.take_or_spawn(options, &mut budget).await?;
        match tokio::time::timeout(deadline, decide_categorized(&mut worker, request)).await {
            Ok(Ok(allow)) => {
                slot.restore(worker);
                Ok(allow)
            }
            Ok(Err(SupervisorError::WorkerExited)) => {
                budget.note_killed();
                Err(SupervisorError::WorkerExited)
            }
            Ok(Err(err)) => Err(err),
            Err(_) => {
                budget.note_killed();
                Err(SupervisorError::TimedOut)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R21: spawn budget is bounded per window and rotates; a broken or
    /// absent sandbox cannot be spammed into unbounded spawn attempts.
    #[test]
    fn spawn_budget_is_bounded_and_rotates() {
        let mut budget = SpawnBudget::default();
        for _ in 0..MAX_SPAWNS_PER_WINDOW {
            assert!(budget.try_charge());
        }
        assert!(
            !budget.try_charge(),
            "charging past the budget within one window must be refused"
        );
        budget.expire_window(Instant::now() + SPAWN_WINDOW);
        assert!(budget.try_charge(), "a new window must allow spawns again");
        assert_eq!(budget.killed, 0);
        budget.note_killed();
        assert_eq!(budget.killed, 1);
    }

    /// IPC failures are categorized: a closed worker pipe is a worker death,
    /// any other I/O failure on the write or read half is a distinct IPC
    /// error — never everything collapsed into `WorkerExited`.
    #[test]
    fn ipc_errors_are_categorized() {
        let eof = io::Error::from(io::ErrorKind::UnexpectedEof);
        assert_eq!(
            categorize_io(&eof, IpcHalf::Read),
            SupervisorError::WorkerExited,
            "EOF on the read half means the worker is gone"
        );
        let reset = io::Error::from(io::ErrorKind::ConnectionReset);
        assert_eq!(
            categorize_io(&reset, IpcHalf::Read),
            SupervisorError::IpcReadFailed
        );
        assert_eq!(
            categorize_io(&reset, IpcHalf::Write),
            SupervisorError::IpcWriteFailed
        );
    }
}
