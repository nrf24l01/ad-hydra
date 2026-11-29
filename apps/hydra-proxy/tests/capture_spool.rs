//! Runs the capture-spool suite without requiring the integration owner's
//! `telemetry/mod.rs` export. The module is self-contained; `#[path]` compiles
//! the same files the library will compile once `pub mod capture_spool;` lands.
#[path = "../src/telemetry/capture_spool/mod.rs"]
mod capture_spool;
