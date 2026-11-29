//! Relay capture pipeline tests.
//!
//! These drive the real bounded store and the real reparse workers through a
//! recording publisher. They never open a socket: the transport-level
//! end-to-end tests live in `transport/tcp_tests.rs` and `tests/`.

use super::*;
use crate::inspection::capture::store::CaptureStoreConfig;
use crate::inspection::capture::workers::WorkersConfig;
use hydra_domain::Transport;
use hydra_protocol_runtime::http_stream::FramingState;
use std::{
    path::{Path, PathBuf},
    sync::Condvar,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

struct RecordingPublisher {
    state: Mutex<Vec<CaptureEvent>>,
    wake: Condvar,
}

impl RecordingPublisher {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(Vec::new()),
            wake: Condvar::new(),
        })
    }

    fn events(&self) -> Vec<CaptureEvent> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn wait_for(&self, count: usize, timeout: Duration) -> Vec<CaptureEvent> {
        let deadline = Instant::now() + timeout;
        let mut events = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while events.len() < count {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .wake
                .wait_timeout(events, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            events = guard;
        }
        events.clone()
    }

    /// Wait until both directions published a terminal event (or the timeout).
    fn wait_terminal(&self, timeout: Duration) -> Vec<CaptureEvent> {
        let deadline = Instant::now() + timeout;
        let mut events = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let up = terminal_in(&events, CaptureDirection::ClientToServer, 0).is_some();
            let down = terminal_in(&events, CaptureDirection::ServerToClient, 0).is_some();
            if (up && down) || Instant::now() >= deadline {
                return events.clone();
            }
            let now = Instant::now();
            if now >= deadline {
                return events.clone();
            }
            let (guard, _) = self
                .wake
                .wait_timeout(events, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            events = guard;
        }
    }
}

impl CapturePublisher for RecordingPublisher {
    fn publish(&self, event: CaptureEvent) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
        self.wake.notify_all();
    }
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hydra-capture-relay-{name}-{}",
        uuid::Uuid::new_v4()
    ))
}

fn store_config(directory: &Path) -> CaptureStoreConfig {
    let mut config = CaptureStoreConfig::new(directory);
    config.quota_bytes = 64 * 1024 * 1024;
    config.ttl_ms = 60_000;
    config.ram_bytes = 16 * 1024 * 1024;
    config.ram_threshold = 256 * 1024;
    config.append_chunks = 128;
    config.append_bytes = 4 * 1024 * 1024;
    config
}

fn service(protocol_id: &str) -> hydra_domain::Service {
    hydra_domain::Service {
        forwarding: None,
        id: "svc".into(),
        transport: Transport::Tcp,
        listen_address: "127.0.0.1:9000".parse().unwrap(),
        upstream_address: "127.0.0.1:19000".parse().unwrap(),
        protocol_id: protocol_id.into(),
        enabled: true,
        retain_history: false,
        protection: None,
        tls: None,
    }
}

struct Harness {
    store: Arc<CaptureStore>,
    workers: Arc<CaptureWorkers>,
    publisher: Arc<RecordingPublisher>,
    shutdown: CancellationToken,
    directory: PathBuf,
}

impl Harness {
    fn new(name: &str) -> Self {
        let directory = temp_dir(name);
        let store = CaptureStore::open(&store_config(&directory)).unwrap();
        let publisher = RecordingPublisher::new();
        let shutdown = CancellationToken::new();
        let workers = CaptureWorkers::start(
            store.clone(),
            publisher.clone(),
            WorkersConfig {
                workers: 1,
                jobs: 64,
                metadata_bytes: 8 * 1024 * 1024,
                gate_ms: 0,
            },
            shutdown.clone(),
        );
        Self {
            store,
            workers,
            publisher,
            shutdown,
            directory,
        }
    }

    /// One pipeline, as the relay builds it per direction.
    fn pipeline(
        &self,
        service: &hydra_domain::Service,
        direction: CaptureDirection,
        enabled: bool,
    ) -> CapturePipeline {
        CapturePipeline::new(
            self.store.clone(),
            self.workers.clone(),
            service,
            "flow-1",
            direction,
            enabled,
        )
        .with_sink(self.publisher.clone())
    }

    /// Both directions with the shared bounded method/tunnel link.
    fn flow(&self, service: &hydra_domain::Service) -> FlowCapture {
        let link = CaptureLink::new();
        let sink = self.publisher.clone();
        let up = CapturePipeline::new(
            self.store.clone(),
            self.workers.clone(),
            service,
            "flow-1",
            CaptureDirection::ClientToServer,
            true,
        )
        .with_sink(sink.clone())
        .with_link(link.clone());
        let down = CapturePipeline::new(
            self.store.clone(),
            self.workers.clone(),
            service,
            "flow-1",
            CaptureDirection::ServerToClient,
            true,
        )
        .with_sink(sink)
        .with_link(link);
        FlowCapture {
            up: Mutex::new(up),
            down: Mutex::new(down),
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.shutdown.cancel();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";

fn terminal_in(
    events: &[CaptureEvent],
    direction: CaptureDirection,
    ordinal: u32,
) -> Option<&CaptureEvent> {
    events.iter().find(|event| {
        event.terminal && event.message.ordinal == ordinal && event.message.direction == direction
    })
}

/// Read the committed prefix, waiting (bounded) for the store worker.
///
/// `MessageStatus::prefix_len` is the admitted length, not the committed one, so
/// the only honest readiness signal for a reader is a successful read.
fn read_all(store: &CaptureStore, id: CaptureMessageId, expected: u64) -> Vec<u8> {
    let handle = store.handle(&id).unwrap();
    let mut all = Vec::new();
    for _ in 0..2000 {
        while (all.len() as u64) < expected {
            let mut window = vec![0u8; 64 * 1024];
            let read = store
                .read_at(&handle, all.len() as u64, &mut window)
                .unwrap();
            if read == 0 {
                break;
            }
            all.extend_from_slice(&window[..read]);
        }
        if (all.len() as u64) >= expected {
            return all;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!(
        "capture store did not commit {expected} bytes (got {})",
        all.len()
    );
}

#[test]
fn a_request_only_flow_never_touches_the_response_direction() {
    let harness = Harness::new("request-only");
    let service = service("http");
    let flow = harness.flow(&service);
    flow.on_bytes(CaptureDirection::ClientToServer, REQUEST);
    flow.finish(CaptureDirection::ClientToServer, "eof");
    let events = harness.publisher.wait_for(1, Duration::from_secs(5));
    let request = terminal_in(&events, CaptureDirection::ClientToServer, 0).expect("request final");
    assert_eq!(request.message.state, CaptureState::Final);
    assert_eq!(request.message.prefix_len, REQUEST.len() as u64);
    assert_eq!(
        flow.counters(CaptureDirection::ClientToServer)
            .observed_bytes,
        REQUEST.len() as u64
    );
    // The response direction saw no bytes and stored nothing.
    assert_eq!(
        flow.counters(CaptureDirection::ServerToClient).stored_bytes,
        0
    );
    assert_eq!(
        flow.counters(CaptureDirection::ServerToClient)
            .observed_bytes,
        0
    );
    assert!(
        harness
            .publisher
            .events()
            .iter()
            .all(|event| event.message.direction == CaptureDirection::ClientToServer)
    );
}

#[test]
fn a_body_level_failure_keeps_every_observed_byte_visible() {
    let harness = Harness::new("opaque-body");
    let service = service("http");
    let mut up = harness.pipeline(&service, CaptureDirection::ClientToServer, true);
    let mut request = Vec::new();
    request.extend_from_slice(b"POST /u HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n");
    request.extend_from_slice(b"zz\r\ntrailing bytes stay visible\r\n");
    up.on_bytes(&request);
    up.finish("eof");
    let events = harness.publisher.wait_for(1, Duration::from_secs(5));
    let opaque = terminal_in(&events, CaptureDirection::ClientToServer, 0).expect("opaque");
    assert_eq!(opaque.message.state, CaptureState::Opaque);
    assert_eq!(opaque.message.reason, "chunk_size");
    // The header block was framed, so the method is known and the message is
    // still a request; only its framing failed.
    assert_eq!(opaque.message.message_type, "request");
    assert_eq!(opaque.message.prefix_len, request.len() as u64);
    let body = opaque.message.body_ref.clone().expect("body ref");
    assert_eq!(body.prefix_len, request.len() as u64);
    assert_eq!(
        read_all(
            &harness.store,
            CaptureMessageId::new("flow-1", CaptureDirection::ClientToServer, 0),
            request.len() as u64
        ),
        request
    );
}

#[test]
fn an_unframed_protocol_captures_the_whole_observed_prefix() {
    let harness = Harness::new("raw");
    let service = service("raw");
    let mut up = harness.pipeline(&service, CaptureDirection::ClientToServer, true);
    let bytes = b"\x00\x01binary payload\xff\xfe";
    up.on_bytes(bytes);
    up.finish("eof");
    let events = harness.publisher.wait_for(1, Duration::from_secs(5));
    let opaque = terminal_in(&events, CaptureDirection::ClientToServer, 0).expect("raw terminal");
    assert_eq!(opaque.message.state, CaptureState::Opaque);
    assert_eq!(opaque.message.reason, "unsupported_protocol");
    assert!(!opaque.message.entire_parse_supported);
    assert_eq!(opaque.message.prefix_len, bytes.len() as u64);
    let body = opaque.message.body_ref.clone().expect("body ref");
    assert_eq!(
        read_all(
            &harness.store,
            CaptureMessageId::new("flow-1", CaptureDirection::ClientToServer, 0),
            body.prefix_len
        ),
        bytes
    );
}

#[test]
fn a_request_method_reaches_the_response_direction_before_its_bytes() {
    let harness = Harness::new("method-order");
    let service = service("http");
    let flow = harness.flow(&service);
    // The request header block is framed and the method recorded before the
    // response bytes are ever fed.
    flow.on_bytes(CaptureDirection::ClientToServer, REQUEST);
    let response: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    flow.on_bytes(CaptureDirection::ServerToClient, response);
    flow.finish(CaptureDirection::ClientToServer, "eof");
    flow.finish(CaptureDirection::ServerToClient, "eof");
    let events = harness.publisher.wait_terminal(Duration::from_secs(5));
    let down = terminal_in(&events, CaptureDirection::ServerToClient, 0).expect("response final");
    assert_eq!(down.message.state, CaptureState::Final);
    assert_eq!(down.message.reason, "");
    assert_eq!(down.message.prefix_len, response.len() as u64);
    assert!(down.message.entire_parse);
}

#[test]
fn a_response_without_a_known_method_is_opaque_not_guessed() {
    let harness = Harness::new("method-unknown");
    let service = service("http");
    let mut down = harness
        .pipeline(&service, CaptureDirection::ServerToClient, true)
        .with_link(CaptureLink::new());
    down.on_bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    down.finish("eof");
    let events = harness.publisher.wait_for(1, Duration::from_secs(5));
    let opaque = terminal_in(&events, CaptureDirection::ServerToClient, 0).expect("opaque");
    assert_eq!(opaque.message.state, CaptureState::Opaque);
    assert_eq!(opaque.message.reason, "method_unknown");
}

#[test]
fn a_head_response_is_framed_from_the_request_method_not_guessed() {
    let harness = Harness::new("head");
    let service = service("http");
    let flow = harness.flow(&service);
    flow.on_bytes(
        CaptureDirection::ClientToServer,
        b"HEAD /x HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    // A HEAD response advertises a length but has no body.
    flow.on_bytes(
        CaptureDirection::ServerToClient,
        b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n",
    );
    flow.finish(CaptureDirection::ClientToServer, "eof");
    flow.finish(CaptureDirection::ServerToClient, "eof");
    let events = harness.publisher.wait_terminal(Duration::from_secs(5));
    let down = terminal_in(&events, CaptureDirection::ServerToClient, 0).expect("response final");
    assert_eq!(down.message.state, CaptureState::Final);
}

#[test]
fn a_half_close_finalizes_only_its_own_direction() {
    let harness = Harness::new("half-close");
    let service = service("http");
    let flow = harness.flow(&service);
    flow.on_bytes(CaptureDirection::ClientToServer, REQUEST);
    flow.finish(CaptureDirection::ClientToServer, "eof");
    // The response direction is still open and can capture afterwards.
    flow.on_bytes(
        CaptureDirection::ServerToClient,
        b"HTTP/1.1 204 No Content\r\n\r\n",
    );
    flow.finish(CaptureDirection::ServerToClient, "eof");
    let events = harness.publisher.wait_terminal(Duration::from_secs(5));
    let request = terminal_in(&events, CaptureDirection::ClientToServer, 0).expect("request");
    let response = terminal_in(&events, CaptureDirection::ServerToClient, 0).expect("response");
    assert_eq!(request.message.state, CaptureState::Final);
    assert_eq!(response.message.state, CaptureState::Final);
}

#[test]
fn a_100kib_body_is_captured_exactly_once() {
    let harness = Harness::new("large");
    let service = service("http");
    let flow = harness.flow(&service);
    flow.on_bytes(CaptureDirection::ClientToServer, REQUEST);
    let mut response = Vec::new();
    response.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 102400\r\n\r\n");
    response.extend(std::iter::repeat_n(b'a', 102_400));
    flow.on_bytes(CaptureDirection::ServerToClient, &response);
    flow.finish(CaptureDirection::ClientToServer, "eof");
    flow.finish(CaptureDirection::ServerToClient, "eof");
    let events = harness.publisher.wait_terminal(Duration::from_secs(10));
    let down = terminal_in(&events, CaptureDirection::ServerToClient, 0).expect("final event");
    assert_eq!(down.message.state, CaptureState::Final);
    assert_eq!(down.message.prefix_len, response.len() as u64);
    assert!(down.message.entire_parse);
    let body = down.message.body_ref.clone().expect("body ref");
    assert_eq!(body.prefix_len, response.len() as u64);
    assert_eq!(
        read_all(
            &harness.store,
            CaptureMessageId::new("flow-1", CaptureDirection::ServerToClient, 0),
            body.prefix_len
        ),
        response
    );
}

#[test]
fn a_disabled_pipeline_stores_nothing() {
    let harness = Harness::new("disabled");
    let service = service("http");
    let mut up = harness.pipeline(&service, CaptureDirection::ClientToServer, false);
    up.on_bytes(REQUEST);
    up.finish("eof");
    assert_eq!(up.counters().observed_bytes, 0);
    assert!(harness.publisher.events().is_empty());
    assert_eq!(harness.store.counters().messages, 0);
}

#[test]
fn a_second_request_in_the_same_read_gets_its_own_ordinal() {
    let harness = Harness::new("pipeline");
    let service = service("http");
    let flow = harness.flow(&service);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(REQUEST);
    bytes.extend_from_slice(b"GET /two HTTP/1.1\r\nHost: x\r\n\r\n");
    flow.on_bytes(CaptureDirection::ClientToServer, &bytes);
    flow.finish(CaptureDirection::ClientToServer, "eof");
    let events = harness.publisher.wait_for(2, Duration::from_secs(5));
    assert!(
        terminal_in(&events, CaptureDirection::ClientToServer, 0).is_some(),
        "first request"
    );
    assert!(
        terminal_in(&events, CaptureDirection::ClientToServer, 1).is_some(),
        "second request"
    );
}

#[test]
fn a_datagram_is_one_message_and_never_concatenated() {
    let harness = Harness::new("datagram");
    let service = service("raw");
    let flow = harness.flow(&service);
    flow.on_datagram(CaptureDirection::ClientToServer, b"first");
    flow.on_datagram(CaptureDirection::ClientToServer, b"second");
    let events = harness.publisher.wait_for(2, Duration::from_secs(5));
    let first = terminal_in(&events, CaptureDirection::ClientToServer, 0).expect("first datagram");
    let second =
        terminal_in(&events, CaptureDirection::ClientToServer, 1).expect("second datagram");
    assert_eq!(first.message.prefix_len, 5);
    assert_eq!(second.message.prefix_len, 6);
    assert_eq!(
        read_all(
            &harness.store,
            CaptureMessageId::new("flow-1", CaptureDirection::ClientToServer, 0),
            5
        ),
        b"first"
    );
    assert_eq!(
        read_all(
            &harness.store,
            CaptureMessageId::new("flow-1", CaptureDirection::ClientToServer, 1),
            6
        ),
        b"second"
    );
}

#[test]
fn a_dropped_pipeline_still_closes_its_open_message() {
    let harness = Harness::new("drop");
    let service = service("http");
    {
        let mut up = harness.pipeline(&service, CaptureDirection::ClientToServer, true);
        up.on_bytes(REQUEST);
    }
    let events = harness.publisher.wait_for(1, Duration::from_secs(5));
    assert!(terminal_in(&events, CaptureDirection::ClientToServer, 0).is_some());
}

#[test]
fn an_8mib_message_is_capped_and_never_claims_a_final() {
    let harness = Harness::new("cap");
    let service = service("http");
    let mut up = harness.pipeline(&service, CaptureDirection::ClientToServer, true);
    let total = hydra_domain::capture::MAX_MESSAGE_BYTES as usize + 4096;
    let mut request = Vec::with_capacity(total + 128);
    request.extend_from_slice(b"POST /big HTTP/1.1\r\nHost: x\r\nContent-Length: ");
    request.extend_from_slice(total.to_string().as_bytes());
    request.extend_from_slice(b"\r\n\r\n");
    request.extend(std::iter::repeat_n(b'b', total));
    // Feed in bounded relay-sized reads, waiting for each to commit so the
    // 8 MiB message cap is what stops admission (not queue backpressure).
    let id = CaptureMessageId::new("flow-1", CaptureDirection::ClientToServer, 0);
    let mut fed = 0u64;
    let mut capped = false;
    for chunk in request.chunks(16 * 1024) {
        up.on_bytes(chunk);
        fed = fed.saturating_add(chunk.len() as u64);
        if !capped {
            // Wait until the store committed what was fed, so the 8 MiB message
            // cap (not queue backpressure) is what stops admission.
            let expected = fed.min(hydra_domain::capture::MAX_MESSAGE_BYTES);
            let _ = read_all(&harness.store, id.clone(), expected);
            capped = harness
                .store
                .handle(&id)
                .is_ok_and(|handle| handle.generation >= hydra_domain::capture::MAX_MESSAGE_BYTES);
        }
    }
    assert!(capped, "the message reached the 8 MiB cap");
    up.finish("eof");
    let events = harness.publisher.wait_for(1, Duration::from_secs(30));
    let terminal = terminal_in(&events, CaptureDirection::ClientToServer, 0).expect("terminal");
    assert_ne!(terminal.message.state, CaptureState::Final);
    assert!(!terminal.message.entire_parse);
    assert_eq!(
        terminal.message.prefix_len,
        hydra_domain::capture::MAX_MESSAGE_BYTES
    );
    // Relay bytes are never truncated by capture: the pipeline observed all.
    assert_eq!(up.counters().observed_bytes, request.len() as u64);
    assert!(up.counters().unstored_bytes > 0);
}

#[test]
fn the_tunnel_marker_stops_http_framing_without_dropping_bytes() {
    let harness = Harness::new("tunnel");
    let service = service("http");
    let flow = harness.flow(&service);
    flow.on_bytes(
        CaptureDirection::ClientToServer,
        b"CONNECT example:443 HTTP/1.1\r\nHost: example:443\r\n\r\n",
    );
    // Post-request tunnel bytes are never reparsed as a second request.
    let head: &[u8] = b"CONNECT example:443 HTTP/1.1\r\nHost: example:443\r\n\r\n";
    let payload: &[u8] = b"\x16\x03\x01binary";
    flow.on_bytes(CaptureDirection::ClientToServer, payload);
    let events = harness.publisher.wait_for(1, Duration::from_secs(5));
    assert!(
        terminal_in(&events, CaptureDirection::ClientToServer, 0).is_some(),
        "connect request terminal"
    );
    assert_eq!(
        flow.counters(CaptureDirection::ClientToServer).tunnel_bytes,
        payload.len() as u64
    );
    assert_eq!(
        flow.counters(CaptureDirection::ClientToServer)
            .observed_bytes,
        (head.len() + payload.len()) as u64
    );
    let _ = FramingState::Tunnel;
}
