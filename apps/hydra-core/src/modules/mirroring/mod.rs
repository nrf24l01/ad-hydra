//! Diagnostic mirroring feature: policy/destination API and business logic.
//!
//! Core owns `MirrorPolicy`, destinations, desired/applied revisions, actor attribution and audit.
//! It consumes no packet-rate stream and stores no mirror payload; the Guard data plane owns the
//! queue, workers, collector connections and bounded archive. See `SPEC.md` §15 and
//! `docs/HYDRA_MULTI_BACKEND_SPEC.md` §7.

mod dto;
pub mod http;
pub mod repository;
pub mod service;

pub use http::{MirroringApi, router};
pub use service::{Error, Mirroring};
