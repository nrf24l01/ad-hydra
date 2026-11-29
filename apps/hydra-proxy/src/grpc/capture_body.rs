//! Bounded, authenticated reads of the committed raw capture prefix.
//!
//! The RPC never returns a whole message: one request reads at most 256 KiB.
//! It reads the *committed* prefix, not `durable_prefix`, because an opaque,
//! incomplete or not-yet-fsynced message still has truthful bytes to show.
//! Blocking store I/O runs on `spawn_blocking` after a bounded diagnostics
//! permit is acquired, so a disk read can never occupy a relay or Tokio worker.

use super::{Rpc, control::check_provenance};
use crate::inspection::capture::store::{CaptureStore, StoreError, StoreErrorKind};
use hydra_domain::capture::{CaptureMessageId, CaptureState, MAX_MESSAGE_BYTES};
use hydra_protocol_runtime::http_stream::MessageReader as _;
use hydra_wire::v1::{self};
use std::time::Duration;
use tonic::{Request, Response, Status};

/// One response is never larger than this, independent of `MAX_MESSAGE_BYTES`.
pub(crate) const MAX_BODY_CHUNK: u32 = 262_144;
/// Bound for the blocking read; Core also applies a socket deadline.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

fn invalid(message: &'static str) -> Status {
    Status::invalid_argument(message)
}

fn store_status(error: StoreError) -> Status {
    match error.kind {
        StoreErrorKind::Evicted => Status::failed_precondition("store_evicted"),
        StoreErrorKind::Stale => Status::failed_precondition("stale"),
        StoreErrorKind::Incomplete => Status::failed_precondition("capture_incomplete"),
        StoreErrorKind::Invalid => invalid("invalid capture reference"),
        StoreErrorKind::Quota => Status::resource_exhausted("capture store quota"),
        StoreErrorKind::Io
        | StoreErrorKind::FsyncFailed
        | StoreErrorKind::Unavailable
        | StoreErrorKind::Closed => Status::unavailable("store_unavailable"),
    }
}

/// Validate the request and read one bounded committed-prefix range.
///
/// Synchronous by design: the caller moves this onto a blocking thread. The
/// only identity accepted is `flow_id` + `message_id`; the store is resolved
/// from the process runtime, never from a request-supplied path or store id.
#[allow(clippy::result_large_err)] // tonic boundary returns Status by value.
pub(crate) fn read_body(
    store: &CaptureStore,
    request: &v1::GetCaptureBodyRequest,
) -> Result<v1::GetCaptureBodyReply, Status> {
    if request.flow_id.is_empty() || request.flow_id.len() > 128 {
        return Err(invalid("invalid flow identifier"));
    }
    if request.message_id.is_empty() || request.message_id.len() > 128 {
        return Err(invalid("invalid message identifier"));
    }
    if request.limit == 0 || request.limit > MAX_BODY_CHUNK {
        return Err(invalid("invalid body chunk limit"));
    }
    if request.offset > MAX_MESSAGE_BYTES {
        return Err(invalid("invalid body offset"));
    }
    let id = CaptureMessageId::parse(&request.message_id)
        .ok_or_else(|| invalid("invalid message identifier"))?;
    if id.flow_id != request.flow_id {
        return Err(invalid("message does not belong to flow"));
    }

    let handle = store.handle(&id).map_err(store_status)?;
    let status = store.status(&handle).map_err(store_status)?;
    if let Some(generation) = request.generation
        && generation != status.prefix_len
    {
        // A row from another generation must be reloaded, never silently
        // served a different prefix.
        return Err(Status::failed_precondition("generation_mismatch"));
    }

    // The committed prefix is the readable truth. `durable_prefix` is only the
    // crash fence and stays 0 for RAM-placed partials.
    let before = handle.len().min(status.prefix_len);
    if before == 0
        && request.offset == 0
        && matches!(status.state, CaptureState::Started | CaptureState::Pending)
    {
        return Err(Status::failed_precondition("capture_pending"));
    }
    let want = before
        .saturating_sub(request.offset)
        .min(request.limit as u64) as usize;
    let mut data = vec![0u8; want];
    let read = if want == 0 {
        0
    } else {
        store
            .read_at(&handle, request.offset, &mut data)
            .map_err(store_status)?
    };
    data.truncate(read);
    // Appends may have extended the prefix while this read ran; report the
    // fresher length so the client pages forward instead of believing EOF.
    let total_len = handle.len().min(status.prefix_len).max(before);
    let eof = request.offset.saturating_add(data.len() as u64) >= total_len;
    Ok(v1::GetCaptureBodyReply {
        data,
        total_len,
        generation: status.prefix_len,
        eof,
        placement: status.placement.as_str().into(),
        state: status.state.as_str().into(),
        reason: status.reason.into(),
    })
}

/// Shared implementation called from the single `ProxyDiagnostics` trait impl
/// in `grpc::diagnostics`; a trait can only be implemented once per type.
#[allow(clippy::result_large_err)] // tonic boundary returns Status by value.
pub(super) async fn handle_get_capture_body(
    rpc: &Rpc,
    request: Request<v1::GetCaptureBodyRequest>,
) -> Result<Response<v1::GetCaptureBodyReply>, Status> {
    let input = request.into_inner();
    check_provenance(input.actor.as_ref(), &input.request_id)?;
    let store = rpc
        .state
        .telemetry
        .capture_store()
        .ok_or_else(|| Status::failed_precondition("capture_disabled"))?;
    // Bounded before spawning: at most the existing diagnostics permit can
    // have a blocking body read in flight.
    let permit = rpc
        .diagnostics
        .clone()
        .try_acquire_owned()
        .map_err(|_| Status::resource_exhausted("capture body busy"))?;
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        read_body(&store, &input)
    });
    let reply = tokio::time::timeout(READ_TIMEOUT, task)
        .await
        .map_err(|_| Status::deadline_exceeded("capture body timeout"))?
        .map_err(|_| Status::internal("capture body task failed"))??;
    Ok(Response::new(reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspection::capture::store::{CaptureStoreConfig, MessageHandle};
    use hydra_domain::capture::{CaptureDirection, CapturePlacement};
    use std::{os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc};

    struct Fixture {
        store: Arc<CaptureStore>,
        handle: MessageHandle,
        directory: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    fn fixture(bytes: &[u8], seal: bool) -> Fixture {
        let directory =
            std::env::temp_dir().join(format!("hydra-capture-body-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = CaptureStore::open(&CaptureStoreConfig::new(&directory)).unwrap();
        let handle = store
            .begin(
                CaptureMessageId::new("flow", CaptureDirection::ClientToServer, 0),
                "svc",
                bytes,
            )
            .unwrap();
        if seal {
            store.seal(&handle, bytes.len() as u64).unwrap();
        }
        Fixture {
            store,
            handle,
            directory,
        }
    }

    fn request(offset: u64, limit: u32, generation: Option<u64>) -> v1::GetCaptureBodyRequest {
        v1::GetCaptureBodyRequest {
            flow_id: "flow".into(),
            message_id: "flow:1:0".into(),
            generation,
            offset,
            limit,
            actor: Some(v1::Actor {
                r#type: 1,
                user_id: "user".into(),
                ..Default::default()
            }),
            request_id: "request".into(),
        }
    }

    fn wait_committed(fixture: &Fixture, length: u64) {
        for _ in 0..2_000 {
            if fixture.handle.len() >= length {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("capture store did not commit the test prefix");
    }

    #[test]
    fn reads_only_the_requested_bounded_range_and_reports_eof() {
        let bytes: Vec<u8> = (0..200_000).map(|index| (index % 251) as u8).collect();
        let fixture = fixture(&bytes, true);
        let first = read_body(&fixture.store, &request(0, 65_536, Some(200_000))).unwrap();
        assert_eq!(first.data, bytes[..65_536]);
        assert_eq!(first.total_len, 200_000);
        assert_eq!(first.generation, 200_000);
        assert!(!first.eof);
        assert_eq!(first.placement, "ram");

        let second = read_body(&fixture.store, &request(65_536, 65_536, Some(200_000))).unwrap();
        assert_eq!(second.data, bytes[65_536..131_072]);
        assert!(!second.eof);

        let tail = read_body(&fixture.store, &request(196_608, 65_536, Some(200_000))).unwrap();
        assert_eq!(tail.data, bytes[196_608..]);
        assert!(tail.eof);
        assert!(tail.data.len() <= MAX_BODY_CHUNK as usize);
    }

    #[test]
    fn generation_mismatch_is_refused_instead_of_serving_another_prefix() {
        let fixture = fixture(b"0123456789", true);
        assert_eq!(
            read_body(&fixture.store, &request(0, 8, Some(9)))
                .unwrap_err()
                .message(),
            "generation_mismatch"
        );
        let reply = read_body(&fixture.store, &request(0, 8, Some(10))).unwrap();
        assert_eq!(reply.generation, 10);
        assert_eq!(reply.data, b"01234567");
    }

    #[test]
    fn flow_and_message_identity_are_owned_not_arbitrary() {
        let fixture = fixture(b"abc", true);
        let mut wrong_flow = request(0, 8, Some(3));
        wrong_flow.flow_id = "other".into();
        assert_eq!(
            read_body(&fixture.store, &wrong_flow)
                .unwrap_err()
                .message(),
            "message does not belong to flow"
        );
        let mut wrong_id = request(0, 8, Some(3));
        wrong_id.message_id = "flow:2:9".into();
        assert_eq!(
            read_body(&fixture.store, &wrong_id).unwrap_err().code(),
            tonic::Code::FailedPrecondition
        );
    }

    #[test]
    fn invalid_bounds_and_unknown_messages_are_typed() {
        let fixture = fixture(b"abc", true);
        assert_eq!(
            read_body(&fixture.store, &request(0, 0, None))
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            read_body(&fixture.store, &request(0, MAX_BODY_CHUNK + 1, None))
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            read_body(&fixture.store, &request(MAX_MESSAGE_BYTES + 1, 1, None))
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        let mut unknown = request(0, 8, None);
        unknown.message_id = "flow:1:7".into();
        assert_eq!(
            read_body(&fixture.store, &unknown).unwrap_err().message(),
            "store_evicted"
        );
    }

    #[test]
    fn started_message_without_committed_bytes_is_pending_not_empty() {
        let fixture = fixture(b"", false);
        assert_eq!(
            read_body(&fixture.store, &request(0, 8, Some(0)))
                .unwrap_err()
                .message(),
            "capture_pending"
        );
    }

    #[test]
    fn sealed_zero_byte_message_is_a_valid_empty_read() {
        // A genuinely empty capture is complete, not missing: it must not be
        // reported as pending, evicted or not-found.
        let fixture = fixture(b"", true);
        let reply = read_body(&fixture.store, &request(0, 8, Some(0))).unwrap();
        assert!(reply.data.is_empty());
        assert_eq!(reply.total_len, 0);
        assert_eq!(reply.generation, 0);
        assert!(reply.eof);
        assert_eq!(reply.state, "final");
    }

    #[test]
    fn offset_past_the_committed_prefix_is_an_honest_empty_tail() {
        let fixture = fixture(b"abc", true);
        let reply = read_body(&fixture.store, &request(100, 8, Some(3))).unwrap();
        assert!(reply.data.is_empty());
        assert_eq!(reply.total_len, 3);
        assert!(reply.eof);
        assert_eq!(reply.state, "final");
        assert_eq!(reply.placement, "ram");
        assert_eq!(reply.reason, "");
    }

    #[test]
    fn opaque_and_incomplete_prefixes_remain_readable() {
        let fixture = fixture(b"HTTP/1.1 200 OK\r\n\r\nraw", false);
        wait_committed(&fixture, 22);
        // A broken message is still observable; the reader never invents bytes
        // and never requires a `final` state.
        let status = fixture.store.status(&fixture.handle).unwrap();
        assert_ne!(status.state, CaptureState::Final);
        let reply = read_body(&fixture.store, &request(0, 8, None)).unwrap();
        assert_eq!(reply.data, b"HTTP/1.1");
        assert_eq!(reply.state, status.state.as_str());
    }

    #[test]
    fn disk_placement_reads_the_committed_prefix_after_a_durable_seal() {
        let bytes: Vec<u8> = (0..300_000).map(|index| (index % 239) as u8).collect();
        let fixture = fixture(&bytes, false);
        fixture
            .store
            .seal_durable(&fixture.handle, bytes.len() as u64)
            .unwrap();
        let reply = read_body(&fixture.store, &request(131_072, 65_536, Some(300_000))).unwrap();
        assert_eq!(reply.data, bytes[131_072..196_608]);
        assert_eq!(reply.placement, "disk");
        assert_eq!(reply.generation, 300_000);
        assert_eq!(reply.total_len, 300_000);
    }

    #[test]
    fn placement_is_never_reported_from_the_request() {
        let fixture = fixture(b"abc", true);
        let reply = read_body(&fixture.store, &request(0, 3, None)).unwrap();
        assert_eq!(
            CapturePlacement::parse(&reply.placement),
            Some(CapturePlacement::Ram)
        );
    }

    /// The `ProxyDiagnostics::get_capture_body` trait method the generated
    /// server calls, driven against a real `CaptureStore`.
    ///
    /// Wire framing is covered end-to-end by Core's route test (real tonic
    /// client + server over a Unix socket) and by `scripts/smoke-capture-body.sh`
    /// across two real processes; this pins the Proxy-side behaviour.
    #[tokio::test]
    #[allow(clippy::result_large_err)] // mirrors the tonic boundary signature
    async fn trait_method_reads_the_real_store_and_refuses_bad_requests() {
        use hydra_wire::v1::proxy_diagnostics_server::ProxyDiagnostics;
        use std::sync::Arc;

        #[derive(Clone)]
        struct BodyOnly {
            store: Arc<CaptureStore>,
        }

        #[tonic::async_trait]
        impl ProxyDiagnostics for BodyOnly {
            async fn test_protocol(
                &self,
                _: Request<v1::TestProtocolRequest>,
            ) -> Result<Response<v1::TestProtocolReply>, Status> {
                unimplemented!()
            }
            async fn capture_sample(
                &self,
                _: Request<v1::CaptureSampleRequest>,
            ) -> Result<Response<v1::CaptureSampleReply>, Status> {
                unimplemented!()
            }
            async fn get_sample(
                &self,
                _: Request<v1::GetSampleRequest>,
            ) -> Result<Response<v1::GetSampleReply>, Status> {
                unimplemented!()
            }
            async fn get_flow_history(
                &self,
                _: Request<v1::GetFlowHistoryRequest>,
            ) -> Result<Response<v1::GetFlowHistoryReply>, Status> {
                unimplemented!()
            }
            async fn get_active_flow_history(
                &self,
                _: Request<v1::GetActiveFlowHistoryRequest>,
            ) -> Result<Response<v1::GetActiveFlowHistoryReply>, Status> {
                unimplemented!()
            }
            async fn set_flow_favorite(
                &self,
                _: Request<v1::SetFlowFavoriteRequest>,
            ) -> Result<Response<v1::SetFlowFavoriteReply>, Status> {
                unimplemented!()
            }
            async fn preview_filter(
                &self,
                _: Request<v1::PreviewFilterRequest>,
            ) -> Result<Response<v1::PreviewFilterReply>, Status> {
                unimplemented!()
            }
            async fn probe_service(
                &self,
                _: Request<v1::ProbeServiceRequest>,
            ) -> Result<Response<v1::ProbeServiceReply>, Status> {
                unimplemented!()
            }
            async fn get_capture_body(
                &self,
                request: Request<v1::GetCaptureBodyRequest>,
            ) -> Result<Response<v1::GetCaptureBodyReply>, Status> {
                let input = request.into_inner();
                let store = self.store.clone();
                let reply = tokio::task::spawn_blocking(move || read_body(&store, &input))
                    .await
                    .map_err(|_| Status::internal("capture body task failed"))??;
                Ok(Response::new(reply))
            }
        }

        let bytes: Vec<u8> = (0..300_000).map(|index| (index % 241) as u8).collect();
        let fixture = fixture(&bytes, true);
        let server = BodyOnly {
            store: fixture.store.clone(),
        };

        let first = server
            .get_capture_body(Request::new(request(131_072, 65_536, Some(300_000))))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first.data, bytes[131_072..196_608]);
        assert_eq!(first.total_len, 300_000);
        assert_eq!(first.generation, 300_000);
        assert!(!first.eof);
        assert_eq!(first.state, "final");

        let status = server
            .get_capture_body(Request::new(request(0, 65_536, Some(299_999))))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert_eq!(status.message(), "generation_mismatch");

        let status = server
            .get_capture_body(Request::new(request(0, MAX_BODY_CHUNK + 1, None)))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }
}
