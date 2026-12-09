//! Compiles the exact kernel classifier and observation-action sources
//! (`../src/classify.rs`, `../src/action.rs`) with std so their RED/GREEN tests
//! run without nightly, bpf-linker, root or an interface.
//!
//! Run with:
//!
//! ```text
//! cargo test --manifest-path ebpf/hydra-ebpf/host-tests/Cargo.toml
//! ```

#[path = "../../src/action.rs"]
pub mod action;

#[path = "../../src/classify.rs"]
pub mod classify;
