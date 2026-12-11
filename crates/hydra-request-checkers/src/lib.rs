//! Confined request-checker workers, shared by the proxy and the guard.
//!
//! A checker is a small user-supplied program (`check(request: bytes) -> bool`)
//! executed in a bubblewrap sandbox with an env-clear, network-less,
//! syscall-filtered Python or WASI runtime. The sandbox invocation, the
//! persistent-worker slot (one process per checker, restarted after failure
//! with a fixed delay) and the length-prefixed IPC framing live here so both
//! data planes reuse exactly the same confinement and protocol.
//!
//! The runner (`worker.py`) is compiled into this crate verbatim and passed to
//! the sandbox interpreter; the *user's* checker script is a separate file
//! bound read-only at `/checker`, with a private per-checker state directory
//! bound at `/state`.

pub mod ipc;
pub mod supervisor;

pub use ipc::{MAX_REQUEST, read_decision, write_request};
pub use supervisor::{
    CheckerSupervisor, RESTART_DELAY, Runtime, SpawnOptions, SupervisorError, Worker, WorkerSlot,
};
