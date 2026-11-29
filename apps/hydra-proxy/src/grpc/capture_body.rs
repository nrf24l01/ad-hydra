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

    // `admitted` is the highest prefix the store ever accepted. Nothing above it
    // can exist, so a caller naming a newer generation is refused outright: that
    // is a real mismatch (or a lost tail), never an older snapshot.
    let admitted = status.prefix_len;
    if let Some(generation) = request.generation
        && generation > admitted
    {
        return Err(Status::failed_precondition("generation_mismatch"));
    }

    // `committed` is the readable truth. `durable_prefix` is only the crash
    // fence and stays 0 for RAM-placed partials, so it must never gate a read.
    let committed = handle.len().min(admitted);
    let terminal = matches!(
        status.state,
        CaptureState::Final
            | CaptureState::Aborted
            | CaptureState::Incomplete
            | CaptureState::Opaque
    );

    // An explicit generation names an immutable snapshot of the prefix, not "the
    // current length". Appends only extend the prefix, so every byte below a
    // published generation is stable forever. A milestone publishes a geometric
    // threshold (4 KiB, 8 KiB, …) that is normally *older* than the live admitted
    // prefix, so requiring exact equality would refuse every in-progress message
    // until its final publish — exactly the visible-while-parsing case this
    // endpoint exists for.
    let snapshot = request.generation.unwrap_or(committed);
    if snapshot > committed {
        // The named snapshot is admitted but its bytes are not readable yet. A
        // live message is still being written (retry); a terminal one lost its
        // tail and must be reported as such, not as "still pending".
        return Err(Status::failed_precondition(if terminal {
            "store_tail_lost"
        } else {
            "capture_pending"
        }));
    }

    if snapshot == 0
        && request.offset == 0
        && matches!(status.state, CaptureState::Started | CaptureState::Pending)
    {
        return Err(Status::failed_precondition("capture_pending"));
    }
    // Never read past the requested snapshot, whatever the offset or limit.
    let want = snapshot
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
    // Both lengths describe the same immutable snapshot, so the reply is stable
    // even if appends land while this read runs.
    let total_len = snapshot;
    let eof = request.offset.saturating_add(data.len() as u64) >= total_len;
    Ok(v1::GetCaptureBodyReply {
        data,
        total_len,
        generation: snapshot,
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

    fn wait_committed_store(store: &CaptureStore, handle: &MessageHandle, length: u64) {
        for _ in 0..2_000 {
            if store
                .read_at(handle, length.saturating_sub(1), &mut [0u8; 1])
                .unwrap_or(0)
                == 1
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("capture store did not commit the test prefix");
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
    fn older_generation_serves_an_immutable_prefix_snapshot() {
        // A milestone publishes a geometric threshold (here 4 KiB) while the
        // store keeps admitting bytes (8 KiB). The published generation is a
        // *prefix snapshot*, not "the current length": bytes below it are
        // append-only and never change, so serving it must be legal.
        let bytes: Vec<u8> = (0..8192).map(|index| (index % 251) as u8).collect();
        let fixture = fixture(&bytes, true);

        let snapshot = read_body(&fixture.store, &request(0, 65_536, Some(4096))).unwrap();
        assert_eq!(snapshot.data, bytes[..4096]);
        assert_eq!(snapshot.generation, 4096, "echo the requested snapshot");
        assert_eq!(snapshot.total_len, 4096, "clamp the total to the snapshot");
        assert!(snapshot.eof);

        // The next page is empty and still EOF *within the snapshot*, not
        // silently extended to the newer admitted prefix.
        let second = read_body(&fixture.store, &request(4096, 65_536, Some(4096))).unwrap();
        assert!(second.data.is_empty());
        assert_eq!(second.total_len, 4096);
        assert!(second.eof);

        // A mid-snapshot page never reads past the snapshot, whatever the limit.
        let page = read_body(&fixture.store, &request(2048, 1024, Some(4096))).unwrap();
        assert_eq!(page.data, bytes[2048..3072]);
        assert!(!page.eof);
        assert_eq!(page.total_len, 4096);

        // The newer generation is a different, larger snapshot and is valid too.
        let newer = read_body(&fixture.store, &request(0, 65_536, Some(8192))).unwrap();
        assert_eq!(newer.data, bytes);
        assert_eq!(newer.generation, 8192);
        assert_eq!(newer.total_len, 8192);
        assert!(newer.eof);
    }

    #[test]
    fn generation_beyond_the_admitted_prefix_is_refused() {
        // A generation the store never admitted can never be served: that is a
        // real mismatch (or a lost tail), not an older snapshot.
        let fixture = fixture(b"0123456789", true);
        assert_eq!(
            read_body(&fixture.store, &request(0, 8, Some(11)))
                .unwrap_err()
                .message(),
            "generation_mismatch"
        );
        // Exactly the admitted length is the current snapshot and is served.
        let reply = read_body(&fixture.store, &request(0, 8, Some(10))).unwrap();
        assert_eq!(reply.generation, 10);
        assert_eq!(reply.data, b"01234567");
    }

    /// Open a store with no message yet, for tests that admit their own.
    fn open_store() -> (Arc<CaptureStore>, PathBuf) {
        let directory =
            std::env::temp_dir().join(format!("hydra-capture-body-open-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = CaptureStore::open(&CaptureStoreConfig::new(&directory)).unwrap();
        (store, directory)
    }

    #[test]
    fn admitted_but_uncommitted_snapshot_is_pending_not_truncated() {
        // A generation may be admitted while its bytes are still queued. Serving
        // a shorter snapshot would silently contradict `total_len`, so the read
        // reports pending until those bytes commit.
        let bytes: Vec<u8> = (0..8192).map(|index| (index % 251) as u8).collect();
        let (store, directory) = open_store();
        store.pause_worker(true);
        let handle = store
            .begin(
                CaptureMessageId::new("flow", CaptureDirection::ClientToServer, 0),
                "svc",
                &bytes,
            )
            .unwrap();
        // Admitted, but the worker is parked so nothing is committed yet.
        assert_eq!(store.status(&handle).unwrap().prefix_len, 8192);
        assert_eq!(store.read_at(&handle, 0, &mut [0u8; 1]).unwrap(), 0);
        assert_eq!(
            read_body(&store, &request(0, 4096, Some(4096)))
                .unwrap_err()
                .message(),
            "capture_pending"
        );
        store.pause_worker(false);
        wait_committed_store(&store, &handle, 8192);
        let reply = read_body(&store, &request(0, 4096, Some(4096))).unwrap();
        assert_eq!(reply.data, bytes[..4096]);
        assert_eq!(reply.generation, 4096);
        assert_eq!(reply.total_len, 4096);
        assert!(reply.eof);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn older_snapshot_bytes_are_immutable_while_appends_continue() {
        // Bytes below a published generation never change: an append that lands
        // between two reads must not alter the earlier snapshot.
        let (store, directory) = open_store();
        let handle = store
            .begin(
                CaptureMessageId::new("flow", CaptureDirection::ClientToServer, 0),
                "svc",
                b"0123456789",
            )
            .unwrap();
        wait_committed_store(&store, &handle, 10);
        let before = read_body(&store, &request(0, 10, Some(10))).unwrap();
        assert_eq!(before.data, b"0123456789");
        assert!(before.eof);

        store.append(&handle, b"abcdefghij").unwrap();
        wait_committed_store(&store, &handle, 20);

        let after = read_body(&store, &request(0, 10, Some(10))).unwrap();
        assert_eq!(
            after.data, before.data,
            "the 10-byte snapshot must not move"
        );
        assert_eq!(after.total_len, 10);
        assert_eq!(after.generation, 10);
        assert!(after.eof);

        // The newer snapshot sees the appended bytes.
        let newest = read_body(&store, &request(0, 20, None)).unwrap();
        assert_eq!(newest.data, b"0123456789abcdefghij");
        assert_eq!(newest.total_len, 20);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A terminal message whose admitted prefix never became readable must be
    /// reported as a lost tail, never as "still pending".
    ///
    /// Deterministic path: a 64-byte RAM prefix spills, the spill's fsync fails,
    /// so the store keeps the frozen 64 bytes readable and stops the message as
    /// `Incomplete` with `admitted = 192` but `committed = 64`. Core maps
    /// `store_tail_lost` to 410 and the UI allowlists it.
    #[test]
    fn terminal_uncommitted_tail_is_store_tail_lost_not_pending() {
        let directory =
            std::env::temp_dir().join(format!("hydra-capture-tail-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut config = CaptureStoreConfig::new(&directory);
        // A tiny arena and threshold force the 128-byte append to spill.
        config.ram_bytes = 64;
        config.ram_threshold = 64;
        let store = CaptureStore::open(&config).unwrap();

        let handle = store
            .begin(
                CaptureMessageId::new("flow", CaptureDirection::ClientToServer, 0),
                "svc",
                &[b'a'; 64],
            )
            .unwrap();
        wait_committed_store(&store, &handle, 64);
        store.fail_next_fsync(true);
        assert!(store.append(&handle, &[b'b'; 128]).is_ok());
        // The worker owns the failure; wait for it to publish the terminal state.
        for _ in 0..2_000 {
            if store.status(&handle).unwrap().state == CaptureState::Incomplete {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }

        let status = store.status(&handle).unwrap();
        assert_eq!(status.state, CaptureState::Incomplete);
        assert_eq!(status.prefix_len, 192, "admitted prefix");
        assert_eq!(handle.len(), 64, "committed prefix");

        // Anything above the committed prefix is a lost tail, not pending.
        for generation in [128u64, 192] {
            let error = read_body(&store, &request(0, 64, Some(generation))).unwrap_err();
            assert_eq!(
                error.code(),
                tonic::Code::FailedPrecondition,
                "{generation}"
            );
            assert_eq!(error.message(), "store_tail_lost", "{generation}");
        }

        // The prefix that did become durable stays readable and honest.
        let readable = read_body(&store, &request(0, 64, Some(64))).unwrap();
        assert_eq!(readable.data, vec![b'a'; 64]);
        assert_eq!(readable.generation, 64);
        assert_eq!(readable.total_len, 64);
        assert!(readable.eof);
        assert_eq!(readable.state, "incomplete");

        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn no_generation_serves_the_current_committed_snapshot() {
        let fixture = fixture(b"0123456789", true);
        let reply = read_body(&fixture.store, &request(0, 8, None)).unwrap();
        assert_eq!(reply.data, b"01234567");
        assert_eq!(reply.generation, 10);
        assert_eq!(reply.total_len, 10);
        assert!(!reply.eof);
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

        // An older generation is a legal immutable snapshot of the same message.
        let older = server
            .get_capture_body(Request::new(request(0, 65_536, Some(299_999))))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(older.data, bytes[..65_536]);
        assert_eq!(older.generation, 299_999);
        assert_eq!(older.total_len, 299_999);
        assert!(!older.eof);

        // A generation the store never admitted is still refused.
        let status = server
            .get_capture_body(Request::new(request(0, 65_536, Some(300_001))))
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
    /// The transport bound must fit a full 256 KiB page, not just the raw bytes.
    ///
    /// A `GetCaptureBodyReply` carrying 262,144 raw bytes is larger than 262,144
    /// on the wire once the protobuf tag, the length prefix and the small
    /// metadata fields are added. With a 256 KiB encoding cap the server refuses
    /// to encode the exact page size the client is told to request, so a real
    /// maximum page fails for a reason that has nothing to do with the data.
    ///
    /// This is a real tonic round trip over a TCP socket (the encode/decode path
    /// is identical to the Unix socket; only the transport differs), so it would
    /// catch the failure that a direct `read_body` unit test cannot.
    #[tokio::test]
    #[allow(clippy::result_large_err)] // mirrors the tonic boundary signature
    async fn wire_round_trip_serves_a_full_256kib_page_byte_exact() {
        use hydra_wire::v1::proxy_diagnostics_client::ProxyDiagnosticsClient;
        use hydra_wire::v1::proxy_diagnostics_server::{ProxyDiagnostics, ProxyDiagnosticsServer};
        use prost::Message as _;
        use std::sync::Arc;
        use tokio_stream::wrappers::TcpListenerStream;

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

        let bytes: Vec<u8> = (0..300_000).map(|index| (index % 251) as u8).collect();
        let fixture = fixture(&bytes, true);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let incoming = TcpListenerStream::new(listener);
        let served = fixture.store.clone();
        let server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(
                    // Exactly the production limits.
                    ProxyDiagnosticsServer::new(BodyOnly { store: served })
                        .max_decoding_message_size(16384)
                        .max_encoding_message_size(crate::grpc::DIAGNOSTICS_ENCODING_LIMIT),
                )
                .serve_with_incoming(incoming)
                .await;
        });

        let channel = tonic::transport::Channel::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = ProxyDiagnosticsClient::new(channel).max_decoding_message_size(320 * 1024);

        // The exact maximum page must succeed and be byte-exact.
        let full = client
            .get_capture_body(request(0, MAX_BODY_CHUNK, None))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(full.data.len(), MAX_BODY_CHUNK as usize);
        assert_eq!(full.data, bytes[..MAX_BODY_CHUNK as usize]);
        assert_eq!(full.total_len, 300_000);
        assert!(!full.eof);

        // The envelope really is larger than a 256 KiB transport cap: that is
        // the bug this bound exists to prevent, proven rather than assumed.
        assert!(
            full.encoded_len() > 256 * 1024,
            "a full page encoded to {} bytes, which a 256 KiB cap would reject",
            full.encoded_len()
        );
        assert!(full.encoded_len() <= crate::grpc::DIAGNOSTICS_ENCODING_LIMIT);

        // One byte over the documented page limit is still rejected up front.
        let over = client
            .get_capture_body(request(0, MAX_BODY_CHUNK + 1, None))
            .await
            .unwrap_err();
        assert_eq!(over.code(), tonic::Code::InvalidArgument);

        server.abort();
    }
}
