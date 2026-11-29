//! Shutdown ownership tests for the capture graph.
//!
//! The store worker, the reparse workers and the spool writer each join a
//! thread in `Drop`. `app.rs` must therefore move **every** owning handle out
//! of shared state and drop them on a blocking thread. These tests pin that the
//! shared state really releases its handles, so no root `Arc` is left behind
//! for the runtime to drop.

use crate::inspection::capture::store::{CaptureStore, CaptureStoreConfig};
use crate::inspection::capture::workers::{CaptureWorkers, WorkersConfig};
use crate::telemetry::CaptureRuntime;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

fn runtime(
    telemetry: &Arc<crate::telemetry::Telemetry>,
    shutdown: &CancellationToken,
) -> Arc<CaptureRuntime> {
    let directory =
        std::env::temp_dir().join(format!("hydra-capture-shutdown-{}", uuid::Uuid::new_v4()));
    let store = CaptureStore::open(&CaptureStoreConfig::new(&directory)).unwrap();
    let workers = CaptureWorkers::start(
        store.clone(),
        telemetry.capture_sink(),
        WorkersConfig {
            workers: 1,
            jobs: 8,
            metadata_bytes: 64 * 1024,
            gate_ms: 0,
        },
        shutdown.clone(),
    );
    Arc::new(CaptureRuntime { store, workers })
}

#[test]
fn every_owning_handle_is_taken_out_of_shared_state() {
    let telemetry = crate::telemetry::Telemetry::new(4);
    let shutdown = CancellationToken::new();
    telemetry.install_capture(runtime(&telemetry, &shutdown));

    // The shared state owns exactly one strong reference.
    let taken = telemetry.take_capture().expect("the runtime is installed");
    assert!(
        telemetry.take_capture().is_none(),
        "a second take must not hand out a duplicate handle"
    );
    assert!(
        telemetry.capture_store().is_none(),
        "no capture store may remain reachable after the take"
    );
    assert!(
        telemetry.capture_runtime().is_none(),
        "no runtime may remain reachable after the take"
    );
    shutdown.cancel();
    drop(taken);
}

#[test]
fn the_spool_handle_is_taken_out_of_shared_state() {
    use crate::telemetry::capture_spool::{CaptureSpool, CaptureSpoolConfig};
    let telemetry = crate::telemetry::Telemetry::new(4);
    let directory =
        std::env::temp_dir().join(format!("hydra-spool-shutdown-{}", uuid::Uuid::new_v4()));
    let spool = CaptureSpool::open(&CaptureSpoolConfig {
        path: directory.clone(),
        quota_bytes: 8 * 1024 * 1024,
    })
    .unwrap();
    telemetry.install_capture_spool(spool);
    assert!(telemetry.capture_spool().is_some());
    let taken = telemetry
        .take_capture_spool()
        .expect("the spool is installed");
    assert!(
        telemetry.take_capture_spool().is_none(),
        "a second take must not hand out a duplicate handle"
    );
    assert!(
        telemetry.capture_spool().is_none(),
        "no spool may remain reachable after the take"
    );
    drop(taken);
    let _ = std::fs::remove_dir_all(directory);
}
