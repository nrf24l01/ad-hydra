//! Guard's confined Python filters. Persistent workers read programs from a
//! read-only mount and return typed verdicts over a bounded pipe.

pub mod ipc;
pub mod supervisor;

pub use ipc::{Decision, MAX_PAYLOAD, Metadata, Request};
pub use supervisor::{
    CheckerSupervisor, RESTART_DELAY, Runtime, SpawnOptions, SupervisorError, Worker, WorkerSlot,
};
