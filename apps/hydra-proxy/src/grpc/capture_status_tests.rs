//! `GetStatus` capture/spool counters must be the real runtime values.
//!
//! A silent zero is the failure mode this file exists to prevent. The build
//! always advertises `capture_protocol_version = 1` (it implements v1), while
//! the store/spool counters carry live numbers only when capture is enabled at
//! runtime. A consumer must never see a capable Proxy that looks like an old
//! build, and must never see invented capture metrics either.

use super::Rpc;
use crate::inspection::capture::store::{CaptureStore, CaptureStoreConfig};
use crate::inspection::capture::workers::{CapturePublisher, CaptureWorkers, WorkersConfig};
use crate::telemetry::{CaptureRuntime, Telemetry};
use hydra_domain::capture::{CaptureDirection, CaptureMessageId};
use hydra_wire::v1::{self, proxy_control_server::ProxyControl};
use std::sync::Arc;
use tonic::Request;

/// A publisher that drops every event: status must not depend on publication.
struct NullPublisher;

impl CapturePublisher for NullPublisher {
    fn publish(&self, _event: crate::inspection::capture::workers::CaptureEvent) {}
}

struct Fixture {
    directory: std::path::PathBuf,
    shutdown: tokio_util::sync::CancellationToken,
    rpc: Rpc,
    store: Option<Arc<CaptureStore>>,
    workers: Option<Arc<CaptureWorkers>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

impl Fixture {
    async fn status(&self) -> v1::ProxyStatus {
        self.rpc
            .get_status(Request::new(v1::GetStatusRequest {}))
            .await
            .unwrap()
            .into_inner()
    }

    fn store(&self) -> &Arc<CaptureStore> {
        self.store.as_ref().expect("capture fixture")
    }

    fn workers(&self) -> &Arc<CaptureWorkers> {
        self.workers.as_ref().expect("capture fixture")
    }
}

async fn fixture(capture: bool) -> Fixture {
    use std::os::unix::fs::PermissionsExt;
    let directory =
        std::env::temp_dir().join(format!("hydra-capture-status-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let telemetry = Telemetry::new(4);
    let shutdown = tokio_util::sync::CancellationToken::new();

    let runtime = if capture {
        let store = CaptureStore::open(&CaptureStoreConfig::new(directory.join("store"))).unwrap();
        let workers = CaptureWorkers::start(
            store.clone(),
            Arc::new(NullPublisher),
            WorkersConfig {
                workers: 1,
                jobs: 8,
                metadata_bytes: 256 * 1024,
                gate_ms: 0,
            },
            shutdown.clone(),
        );
        telemetry.install_capture(Arc::new(CaptureRuntime {
            store: store.clone(),
            workers: workers.clone(),
        }));
        Some((store, workers))
    } else {
        None
    };

    let manager = crate::transport::Manager::new(
        crate::config::Limits::default(),
        telemetry.clone(),
        shutdown.clone(),
    );
    let state = crate::state::State::start(
        directory.join("state"),
        hydra_domain::ServiceSnapshot::default(),
        manager,
        telemetry,
    )
    .await
    .unwrap();
    let rpc = Rpc {
        diagnostics: Arc::new(tokio::sync::Semaphore::new(1)),
        protocols: crate::inspection::protocols::Protocols::open(directory.join("plugins"))
            .await
            .unwrap(),
        state,
        shutdown: shutdown.clone(),
    };
    Fixture {
        directory,
        shutdown,
        rpc,
        store: runtime.as_ref().map(|(store, _)| store.clone()),
        workers: runtime.map(|(_, workers)| workers),
    }
}

#[tokio::test]
async fn disabled_capture_advertises_protocol_but_reports_no_runtime_state() {
    let fixture = fixture(false).await;
    let status = fixture.status().await;
    // The build implements capture protocol v1, so a consumer can attempt a
    // replay/body read and get a typed refusal. Runtime capture is off, so
    // every live counter is honestly zero.
    assert_eq!(status.capture_protocol_version, 1);
    assert_eq!(status.capture_store_bytes, 0);
    assert_eq!(status.capture_store_messages, 0);
    assert_eq!(status.capture_store_evicted, 0);
    assert_eq!(status.capture_worker_queue_depth, 0);
    assert_eq!(status.capture_reparse_lag, 0);
    assert_eq!(status.capture_spool_path_hash, "");
    assert_eq!(status.capture_spool_durable_sequence, 0);
    assert_eq!(status.capture_spool_acked_floor, 0);
    assert!(!status.capture_spool_degraded);
    fixture.shutdown.cancel();
    drop(fixture);
}

#[tokio::test]
async fn enabled_capture_reports_real_store_and_worker_counters() {
    let fixture = fixture(true).await;
    // Idle capture is enabled but empty: capability must already be advertised.
    let idle = fixture.status().await;
    assert_eq!(idle.capture_protocol_version, 1);
    assert_eq!(idle.capture_store_bytes, 0);
    assert_eq!(idle.capture_store_messages, 0);
    assert_eq!(idle.capture_worker_queue_depth, 0);

    // Admit and durably seal one 8 KiB message so disk accounting is real.
    let payload: Vec<u8> = (0..8192).map(|index| (index % 251) as u8).collect();
    let handle = fixture
        .store()
        .begin(
            CaptureMessageId::new("status-flow", CaptureDirection::ClientToServer, 0),
            "svc",
            &payload,
        )
        .unwrap();
    fixture
        .store()
        .seal_durable(&handle, payload.len() as u64)
        .unwrap();

    let status = fixture.status().await;
    assert_eq!(status.capture_protocol_version, 1);
    assert_eq!(status.capture_store_messages, 1);
    assert!(
        status.capture_store_bytes >= payload.len() as u64,
        "store bytes were {} for an 8 KiB message",
        status.capture_store_bytes
    );
    // No reparse job was submitted, so lag is honestly zero, not invented.
    assert_eq!(status.capture_reparse_lag, 0);
    assert!(status.capture_worker_queue_depth <= 8);
    assert_eq!(fixture.store().counters().messages, 1);
    assert_eq!(fixture.workers().queue_depth(), 0);

    fixture.shutdown.cancel();
    drop(fixture);
}

#[tokio::test]
async fn installed_spool_reports_its_durable_state() {
    use crate::telemetry::capture_spool::{CaptureSpool, CaptureSpoolConfig};
    let fixture = fixture(true).await;
    let spool = CaptureSpool::open(&CaptureSpoolConfig {
        path: fixture.directory.join("spool"),
        quota_bytes: 8 * 1024 * 1024,
    })
    .unwrap();
    fixture
        .rpc
        .state
        .telemetry
        .install_capture_spool(spool.clone());

    let status = fixture.status().await;
    assert_eq!(status.capture_protocol_version, 1);
    assert_eq!(status.capture_spool_path_hash, spool.status().path_hash);
    assert!(!status.capture_spool_path_hash.is_empty());
    assert_eq!(
        status.capture_spool_durable_sequence,
        spool.status().durable_seq
    );
    assert_eq!(status.capture_spool_acked_floor, spool.status().acked_floor);
    assert_eq!(status.capture_spool_degraded, spool.status().degraded);

    fixture.shutdown.cancel();
    drop(spool);
    drop(fixture);
}

/// The real `ProxyDiagnostics::get_capture_body` handler on the real `Rpc`
/// (real diagnostics permit, real `spawn_blocking`, real store) must return the
/// exact committed bytes and honour the generation guard.
#[tokio::test]
async fn real_rpc_handler_serves_exact_bytes_from_the_real_store() {
    use hydra_wire::v1::proxy_diagnostics_server::ProxyDiagnostics;

    let fixture = fixture(true).await;
    let bytes: Vec<u8> = (0..200_000).map(|index| (index % 251) as u8).collect();
    let handle = fixture
        .store()
        .begin(
            CaptureMessageId::new("rpc-flow", CaptureDirection::ServerToClient, 0),
            "svc",
            &bytes,
        )
        .unwrap();
    fixture
        .store()
        .seal_durable(&handle, bytes.len() as u64)
        .unwrap();

    let request = |offset: u64, limit: u32, generation: Option<u64>| v1::GetCaptureBodyRequest {
        flow_id: "rpc-flow".into(),
        message_id: "rpc-flow:2:0".into(),
        generation,
        offset,
        limit,
        actor: Some(v1::Actor {
            r#type: 1,
            user_id: "operator".into(),
            ..Default::default()
        }),
        request_id: "body-1".into(),
    };

    let first = fixture
        .rpc
        .get_capture_body(Request::new(request(0, 65_536, Some(200_000))))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(first.data, bytes[..65_536]);
    assert_eq!(first.total_len, 200_000);
    assert_eq!(first.generation, 200_000);
    assert!(!first.eof);
    assert_eq!(first.placement, "disk");
    assert_eq!(first.state, "final");

    let tail = fixture
        .rpc
        .get_capture_body(Request::new(request(196_608, 65_536, Some(200_000))))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(tail.data, bytes[196_608..]);
    assert!(tail.eof);
    assert!(tail.data.len() <= 65_536);

    // Generation guard: an older generation is a legal immutable snapshot,
    // while a generation the store never admitted must be refused.
    let older = fixture
        .rpc
        .get_capture_body(Request::new(request(0, 4096, Some(199_999))))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(older.data, bytes[..4096]);
    assert_eq!(older.generation, 199_999);
    assert_eq!(older.total_len, 199_999);
    assert!(!older.eof);

    let future = fixture
        .rpc
        .get_capture_body(Request::new(request(0, 4096, Some(200_001))))
        .await
        .unwrap_err();
    assert_eq!(future.code(), tonic::Code::FailedPrecondition);
    assert_eq!(future.message(), "generation_mismatch");

    // Bounds and identity are refused before any read.
    assert_eq!(
        fixture
            .rpc
            .get_capture_body(Request::new(request(0, 262_145, None)))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    let mut foreign = request(0, 4096, None);
    foreign.flow_id = "other-flow".into();
    assert_eq!(
        fixture
            .rpc
            .get_capture_body(Request::new(foreign))
            .await
            .unwrap_err()
            .message(),
        "message does not belong to flow"
    );

    fixture.shutdown.cancel();
    drop(fixture);
}
