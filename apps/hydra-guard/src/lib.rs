//! `hydra-guard` — optional Linux observation policy point.
//!
//! The testable composition lives here; `main.rs` only parses arguments, sets
//! up logging, calls [`app::run`] and reports the exit status. Guard never imports `hydra-core` or
//! `hydra-proxy`, never owns SQLite, and never runs an application parser in the
//! kernel.

#![forbid(unsafe_code)]

pub mod app;
pub mod capture;
pub mod config;
pub mod enforcement;
pub mod flows;
pub mod grpc;
pub mod history;
pub mod inspection;
pub mod security;
pub mod state;
pub mod telemetry;

/// Version reported in `GuardStatus.build_version`. Compiled from the crate
/// version; no build metadata is invented at runtime.
pub const BUILD_VERSION: &str = concat!("hydra-guard/", env!("CARGO_PKG_VERSION"));

/// Capture protocol version advertised to Core. Matches the shared capture
/// contract so a mismatch is visible rather than negotiated silently.
pub const CAPTURE_PROTOCOL_VERSION: u32 = 1;
