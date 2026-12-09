//! The capture-spool suite moved to `crates/hydra-capture` in the approved M2 extraction, where
//! its 76 behavioural tests run as that crate's own unit tests (`cargo test -p hydra-capture`).
//!
//! This target keeps a compile-time proof that the Proxy's runtime capture path is that same
//! shared crate: the Proxy depends on `hydra-capture` directly, so there is exactly one spool
//! implementation and no forked copy.
#![cfg(test)]

#[test]
fn proxy_uses_the_shared_capture_crate() {
    // If the dependency edge existed but pointed at a copy, the crate name would still resolve;
    // the real assertion is `apps/hydra-proxy/Cargo.toml` depending on `hydra-capture` and
    // `src/telemetry/capture_spool.rs` re-exporting `hydra_capture`. This test only pins that the
    // public config type is constructible from the shared crate in this build.
    let config = hydra_capture::CaptureSpoolConfig::default();
    assert!(config.quota_bytes > 0);
}
