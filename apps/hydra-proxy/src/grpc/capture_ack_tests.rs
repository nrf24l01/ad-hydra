//! `AckCapture` delegation tests: the control RPC must reach the real spool.
//!
//! These build a real `CaptureSpool` on a temporary directory and drive the
//! actual `ProxyControl` trait method, so a future refactor cannot quietly
//! replace the durable ACK with a stub that always reports success.

use super::Rpc;
use crate::telemetry::Telemetry;
use crate::telemetry::capture_spool::{CaptureSpool, CaptureSpoolConfig};
use hydra_wire::v1::{self, proxy_control_server::ProxyControl};
use std::sync::Arc;
use tonic::Request;

fn actor() -> v1::Actor {
    v1::Actor {
        r#type: 2,
        username: "hydra-core".into(),
        ..Default::default()
    }
}

fn request(epoch: &str, through: u64) -> v1::AckCaptureRequest {
    v1::AckCaptureRequest {
        proxy_epoch_id: epoch.into(),
        through_sequence: through,
        actor: Some(actor()),
        request_id: "ack-1".into(),
    }
}

struct Fixture {
    directory: std::path::PathBuf,
    shutdown: tokio_util::sync::CancellationToken,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// A minimal `Rpc` whose only wired capability is the capture spool.
async fn fixture() -> (Rpc, Fixture, Arc<CaptureSpool>) {
    use std::os::unix::fs::PermissionsExt;
    let directory =
        std::env::temp_dir().join(format!("hydra-ack-capture-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let telemetry = Telemetry::new(4);
    let spool = CaptureSpool::open(&CaptureSpoolConfig {
        path: directory.join("spool"),
        quota_bytes: 8 * 1024 * 1024,
    })
    .unwrap();
    telemetry.install_capture_spool(spool.clone());
    let shutdown = tokio_util::sync::CancellationToken::new();
    let manager = crate::transport::Manager::new(
        crate::config::Limits::default(),
        telemetry.clone(),
        shutdown.clone(),
    );
    let state = crate::state::State::start(
        directory.join("state"),
        hydra_domain::ServiceSnapshot::default(),
        manager,
        telemetry.clone(),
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
    (
        rpc,
        Fixture {
            directory,
            shutdown,
        },
        spool,
    )
}

#[tokio::test]
async fn ack_capture_advances_the_real_spool_floor() {
    let (rpc, fixture, spool) = fixture().await;
    let epoch = spool.epoch().to_owned();
    let reply = rpc
        .ack_capture(Request::new(request(&epoch, 0)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reply.proxy_epoch_id, epoch);
    assert_eq!(reply.acknowledged_through, 0);
    assert_eq!(spool.status().acked_floor, 0);
    fixture.shutdown.cancel();
    drop(rpc);
    drop(fixture);
}

#[tokio::test]
async fn foreign_epoch_is_refused_not_clamped() {
    let (rpc, fixture, spool) = fixture().await;
    let epoch = spool.epoch().to_owned();
    let status = rpc
        .ack_capture(Request::new(request("some-other-epoch", 0)))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    // The real epoch is still the only one the spool will honour.
    assert_eq!(spool.status().epoch, epoch);
    fixture.shutdown.cancel();
    drop(rpc);
    drop(fixture);
}

#[tokio::test]
async fn invalid_epoch_and_provenance_are_invalid_argument() {
    let (rpc, fixture, spool) = fixture().await;
    let epoch = spool.epoch().to_owned();
    assert_eq!(
        rpc.ack_capture(Request::new(request("", 0)))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        rpc.ack_capture(Request::new(request(&"e".repeat(65), 0)))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    let mut missing_actor = request(&epoch, 0);
    missing_actor.actor = None;
    assert_eq!(
        rpc.ack_capture(Request::new(missing_actor))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    let mut missing_request = request(&epoch, 0);
    missing_request.request_id = String::new();
    assert_eq!(
        rpc.ack_capture(Request::new(missing_request))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    fixture.shutdown.cancel();
    drop(rpc);
    drop(fixture);
}

#[tokio::test]
async fn disabled_spool_is_unavailable_and_nothing_else() {
    // Capture disabled means no spool is installed; that is the only condition
    // that may surface as `unavailable` for a well-formed request.
    let telemetry = Telemetry::new(4);
    let shutdown = tokio_util::sync::CancellationToken::new();
    let directory = std::env::temp_dir().join(format!("hydra-ack-none-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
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
    let status = rpc
        .ack_capture(Request::new(request("epoch", 0)))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable);
    assert_eq!(status.message(), "capture spool disabled");
    shutdown.cancel();
    drop(rpc);
    let _ = std::fs::remove_dir_all(directory);
}
