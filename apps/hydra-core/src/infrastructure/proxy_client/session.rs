//! Proxy-backed capture session: the original `hydra.proxy.v1` durable transport.
//!
//! Behavior is the pre-seam behavior, unchanged: connect to the Proxy UDS, require
//! `capture_protocol_version >= CAPTURE_PROTOCOL_VERSION` before consuming, then open
//! `ProxyTelemetry.StreamTelemetry` with Core's committed epoch/cursor.

use super::{connect, request};
use crate::infrastructure::capture_session::{
    CAPTURE_PROTOCOL_VERSION, CaptureReadiness, CaptureSession, CaptureStream, SessionFuture,
};
use crate::modules::traffic::CaptureSource;
use hydra_wire::v1;
use std::path::PathBuf;

/// Proxy readiness: only the Proxy's own capture-protocol advertisement counts.
///
/// The Proxy source identity is unchanged by the Guard fix: `CaptureSource::proxy()` with an empty
/// instance id, exactly as before the seam. The Proxy does not currently advertise a distinct
/// stable process identity (`proxy_instance_id` is an epoch alias), so none is invented here.
pub fn readiness(status: &v1::ProxyStatus) -> CaptureReadiness {
    if status.capture_protocol_version >= CAPTURE_PROTOCOL_VERSION {
        CaptureReadiness::ready(CaptureSource::proxy())
    } else {
        CaptureReadiness::not_ready()
    }
}

/// Durable capture transport for `hydra-proxy`.
pub struct ProxyCaptureSession {
    socket: PathBuf,
}

impl ProxyCaptureSession {
    pub fn new(socket: PathBuf) -> Self {
        Self { socket }
    }
}

impl CaptureSession for ProxyCaptureSession {
    fn readiness(&self) -> SessionFuture<'_, CaptureReadiness> {
        Box::pin(async move {
            let channel = connect(&self.socket).await?;
            let status = super::status(channel).await?;
            Ok(readiness(&status))
        })
    }

    fn open(
        &self,
        epoch: Option<String>,
        after: u64,
        max_batch_events: u32,
    ) -> SessionFuture<'_, CaptureStream> {
        Box::pin(async move {
            let channel = connect(&self.socket).await?;
            let stream = v1::proxy_telemetry_client::ProxyTelemetryClient::new(channel)
                .stream_telemetry(request(v1::StreamTelemetryRequest {
                    max_events_per_batch: max_batch_events,
                    capture_protocol_version: CAPTURE_PROTOCOL_VERSION,
                    spool_epoch_id: epoch.unwrap_or_default(),
                    after_sequence: after,
                }))
                .await?
                .into_inner();
            Ok(Box::pin(stream) as CaptureStream)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_wire::v1::proxy_telemetry_server::{ProxyTelemetry, ProxyTelemetryServer};
    use std::sync::Mutex;
    use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
    use tonic::{Request, Response, Status};

    /// The Proxy gate is unchanged: version 0 (no durable spool) is waited for, version 1 is served.
    #[test]
    fn proxy_readiness_requires_the_durable_protocol_version() {
        assert!(!readiness(&v1::ProxyStatus::default()).ready);
        assert_eq!(readiness(&v1::ProxyStatus::default()).source, None);
        assert!(
            readiness(&v1::ProxyStatus {
                capture_protocol_version: 1,
                ..Default::default()
            })
            .ready
        );
    }

    /// Proxy source identity is preserved exactly: a ready Proxy still stamps the empty-id proxy
    /// source, never the Guard identity and never an invented instance id.
    #[test]
    fn the_proxy_session_stamps_proxy_source() {
        let readiness = readiness(&v1::ProxyStatus {
            capture_protocol_version: 1,
            proxy_instance_id: "epoch-alias".into(),
            ..Default::default()
        });
        assert_eq!(readiness.source, Some(CaptureSource::proxy()));
        let source = readiness.source.expect("a ready Proxy has a source");
        assert_eq!(source.kind, hydra_domain::BackendKind::Proxy);
        assert!(
            source.instance_id.is_empty(),
            "the Proxy source keeps its unchanged empty instance id"
        );
    }

    /// Runtime wire test (compiled here, executed only on the authorized team1 VM):
    /// the Proxy adapter still opens `hydra.proxy.v1.ProxyTelemetry` with the same
    /// version/epoch/cursor request it sent before the seam.
    #[tokio::test]
    async fn proxy_capture_session_still_streams_proxy_telemetry() {
        #[derive(Clone)]
        struct Stub {
            seen: std::sync::Arc<Mutex<Option<v1::StreamTelemetryRequest>>>,
        }

        #[tonic::async_trait]
        impl ProxyTelemetry for Stub {
            type StreamTelemetryStream = ReceiverStream<Result<v1::EventBatch, Status>>;

            async fn stream_telemetry(
                &self,
                request: Request<v1::StreamTelemetryRequest>,
            ) -> Result<Response<Self::StreamTelemetryStream>, Status> {
                *self.seen.lock().unwrap() = Some(request.into_inner());
                let (sender, receiver) = tokio::sync::mpsc::channel(1);
                tokio::spawn(async move {
                    let _ = sender
                        .send(Ok(v1::EventBatch {
                            proxy_epoch_id: "proxy-epoch".into(),
                            first_sequence: 1,
                            ..Default::default()
                        }))
                        .await;
                });
                Ok(Response::new(ReceiverStream::new(receiver)))
            }

            type StreamCriticalStream = ReceiverStream<Result<v1::EventBatch, Status>>;

            async fn stream_critical(
                &self,
                _: Request<v1::StreamCriticalRequest>,
            ) -> Result<Response<Self::StreamCriticalStream>, Status> {
                Err(Status::unimplemented(
                    "not used by the capture-session test",
                ))
            }

            async fn ack_critical(
                &self,
                _: Request<v1::AckCriticalRequest>,
            ) -> Result<Response<v1::AckCriticalReply>, Status> {
                Err(Status::unimplemented(
                    "not used by the capture-session test",
                ))
            }
        }

        let directory =
            std::env::temp_dir().join(format!("hydra-proxy-session-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = directory.join("proxy.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let seen = std::sync::Arc::new(Mutex::new(None));
        let server = tokio::spawn({
            let seen = seen.clone();
            let incoming = UnixListenerStream::new(listener);
            async move {
                let _ = tonic::transport::Server::builder()
                    .add_service(ProxyTelemetryServer::new(Stub { seen }))
                    .serve_with_incoming(incoming)
                    .await;
            }
        });

        let session = ProxyCaptureSession::new(socket.clone());
        let mut stream = session
            .open(Some("proxy-epoch".into()), 7, 128)
            .await
            .unwrap();
        let first = tokio_stream::StreamExt::next(&mut stream)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.proxy_epoch_id, "proxy-epoch");

        let request = seen.lock().unwrap().clone().expect("a stream request");
        assert_eq!(request.capture_protocol_version, CAPTURE_PROTOCOL_VERSION);
        assert_eq!(request.spool_epoch_id, "proxy-epoch");
        assert_eq!(request.after_sequence, 7);
        assert_eq!(request.max_events_per_batch, 128);

        server.abort();
        let _ = std::fs::remove_dir_all(directory);
    }
}
