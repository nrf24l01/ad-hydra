//! Bounded capture-body reads over the Proxy diagnostics socket.
//!
//! Deliberately a separate module from `proxy_client::mod`: the body fetch is
//! one narrow capability, and the process-wide client wiring is migrated by a
//! different change. `mod.rs` only needs `pub mod body;`.

use hydra_wire::v1;
use std::time::Duration;
use tonic::{Request, transport::Channel};

/// Deadline for one bounded chunk. It is independent of the relay path: a slow
/// local disk read must never be able to hold a request open indefinitely.
const BODY_TIMEOUT: Duration = Duration::from_secs(5);

/// Decode bound for one `GetCaptureBody` reply.
///
/// The Proxy serves at most 256 KiB of raw bytes per call (the user-facing page
/// limit). The protobuf envelope adds a field tag, a 3-byte length prefix and a
/// few small metadata fields, so a full page is slightly larger than 256 KiB.
/// The client must accept that envelope or the exact page size it is told to
/// request would fail to decode. This mirrors the Proxy's
/// `grpc::DIAGNOSTICS_ENCODING_LIMIT`; both sides of the wire must agree.
const REPLY_DECODE_LIMIT: usize = 320 * 1024;

/// Read one bounded chunk of the committed raw prefix.
///
/// The Proxy never returns more than one chunk, so this is a single
/// request/response and never a stream. Errors are returned as `Status` so the
/// caller can map Proxy conditions (pending, generation mismatch, evicted) to
/// its own typed errors without losing the code.
#[allow(clippy::result_large_err)] // tonic client boundary yields Status by value.
pub async fn capture_body(
    channel: Channel,
    body: v1::GetCaptureBodyRequest,
) -> Result<v1::GetCaptureBodyReply, tonic::Status> {
    let mut request = Request::new(body);
    request.set_timeout(BODY_TIMEOUT);
    hydra_wire::v1::proxy_diagnostics_client::ProxyDiagnosticsClient::new(channel)
        .max_decoding_message_size(REPLY_DECODE_LIMIT)
        .get_capture_body(request)
        .await
        .map(|reply| reply.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_wire::v1::proxy_diagnostics_server::{ProxyDiagnostics, ProxyDiagnosticsServer};
    use tokio_stream::wrappers::UnixListenerStream;
    use tonic::{Response as RpcResponse, Status};

    /// The Core client must accept the largest page the Proxy can legally send.
    ///
    /// A full 256 KiB page encodes to slightly more than 256 KiB once the
    /// protobuf envelope is added. This drives the *real* production client
    /// function (`proxy_client::body::capture_body`) over a real Unix socket,
    /// so a decode bound that is too tight is caught here rather than as a
    /// spurious failure on a maximum-size page in production.
    struct FullPage {
        data: Vec<u8>,
    }

    #[tonic::async_trait]
    impl ProxyDiagnostics for FullPage {
        async fn test_protocol(
            &self,
            _: Request<v1::TestProtocolRequest>,
        ) -> Result<RpcResponse<v1::TestProtocolReply>, Status> {
            unimplemented!()
        }
        async fn capture_sample(
            &self,
            _: Request<v1::CaptureSampleRequest>,
        ) -> Result<RpcResponse<v1::CaptureSampleReply>, Status> {
            unimplemented!()
        }
        async fn get_sample(
            &self,
            _: Request<v1::GetSampleRequest>,
        ) -> Result<RpcResponse<v1::GetSampleReply>, Status> {
            unimplemented!()
        }
        async fn get_flow_history(
            &self,
            _: Request<v1::GetFlowHistoryRequest>,
        ) -> Result<RpcResponse<v1::GetFlowHistoryReply>, Status> {
            unimplemented!()
        }
        async fn get_active_flow_history(
            &self,
            _: Request<v1::GetActiveFlowHistoryRequest>,
        ) -> Result<RpcResponse<v1::GetActiveFlowHistoryReply>, Status> {
            unimplemented!()
        }
        async fn set_flow_favorite(
            &self,
            _: Request<v1::SetFlowFavoriteRequest>,
        ) -> Result<RpcResponse<v1::SetFlowFavoriteReply>, Status> {
            unimplemented!()
        }
        async fn preview_filter(
            &self,
            _: Request<v1::PreviewFilterRequest>,
        ) -> Result<RpcResponse<v1::PreviewFilterReply>, Status> {
            unimplemented!()
        }
        async fn probe_service(
            &self,
            _: Request<v1::ProbeServiceRequest>,
        ) -> Result<RpcResponse<v1::ProbeServiceReply>, Status> {
            unimplemented!()
        }
        async fn get_capture_body(
            &self,
            request: Request<v1::GetCaptureBodyRequest>,
        ) -> Result<RpcResponse<v1::GetCaptureBodyReply>, Status> {
            let input = request.into_inner();
            if input.limit > 262_144 {
                return Err(Status::invalid_argument("invalid body chunk limit"));
            }
            let start = (input.offset as usize).min(self.data.len());
            let end = (start + input.limit as usize).min(self.data.len());
            let data = self.data[start..end].to_vec();
            let total_len = self.data.len() as u64;
            let eof = start + data.len() >= self.data.len();
            Ok(RpcResponse::new(v1::GetCaptureBodyReply {
                data,
                total_len,
                generation: total_len,
                eof,
                placement: "disk".into(),
                state: "final".into(),
                reason: String::new(),
            }))
        }
    }

    #[tokio::test]
    async fn real_client_decodes_a_full_256kib_page_byte_exact() {
        let directory =
            std::env::temp_dir().join(format!("hydra-body-wire-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = directory.join("proxy.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let incoming = UnixListenerStream::new(listener);
        let bytes: Vec<u8> = (0..300_000).map(|index| (index % 251) as u8).collect();
        let served = bytes.clone();
        let server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(
                    ProxyDiagnosticsServer::new(FullPage { data: served })
                        .max_decoding_message_size(16384)
                        .max_encoding_message_size(320 * 1024),
                )
                .serve_with_incoming(incoming)
                .await;
        });

        // The real production channel builder, not a test-only connector.
        let channel = crate::infrastructure::proxy_client::connect(&socket)
            .await
            .unwrap();
        let reply = capture_body(
            channel,
            v1::GetCaptureBodyRequest {
                flow_id: "flow".into(),
                message_id: "flow:1:0".into(),
                generation: None,
                offset: 0,
                limit: 262_144,
                actor: Some(v1::Actor {
                    r#type: 1,
                    user_id: "operator".into(),
                    ..Default::default()
                }),
                request_id: "wire-1".into(),
            },
        )
        .await
        .unwrap();

        assert_eq!(reply.data.len(), 262_144);
        assert_eq!(reply.data, bytes[..262_144]);
        assert_eq!(reply.total_len, 300_000);
        assert!(!reply.eof);

        server.abort();
        let _ = std::fs::remove_dir_all(directory);
    }
}
