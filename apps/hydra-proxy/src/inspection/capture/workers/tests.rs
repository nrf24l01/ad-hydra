//! Worker/publication integration tests.
//!
//! These tests use the real bounded store and a recording publisher. They
//! never call a network path: Task 5 is deliberately not wired to the relay.

use super::*;
use crate::inspection::capture::store::{CaptureStore, CaptureStoreConfig, FinalParseContext};
use hydra_domain::capture::{CaptureDirection, CaptureMessageId, CapturePlacement, CaptureState};
use hydra_protocol_runtime::http_stream::{BodyFraming, ParseCompletion, StartLine};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, mpsc},
    time::{Duration, Instant},
};

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";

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

/// Publisher that parks inside `publish` until released.
struct GatePublisher {
    state: Mutex<GateState>,
    wake: Condvar,
}

#[derive(Default)]
struct GateState {
    entered: bool,
    release: bool,
    events: Vec<CaptureEvent>,
}

impl GatePublisher {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(GateState::default()),
            wake: Condvar::new(),
        })
    }

    fn wait_entered(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while !state.entered {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self
                .wake
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
        }
        true
    }

    fn release(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).release = true;
        self.wake.notify_all();
    }

    /// Release on drop, so a panicking assertion cannot leave a worker parked
    /// inside `publish` and hang the pool join.
    fn arm(&self) -> ReleaseGuard<'_> {
        ReleaseGuard { publisher: self }
    }
}

struct ReleaseGuard<'a> {
    publisher: &'a GatePublisher,
}

impl Drop for ReleaseGuard<'_> {
    fn drop(&mut self) {
        self.publisher.release();
    }
}

impl CapturePublisher for GatePublisher {
    fn publish(&self, event: CaptureEvent) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.entered = true;
        state.events.push(event);
        self.wake.notify_all();
        while !state.release {
            state = self.wake.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

fn temp_dir(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hydra-capture-workers-{name}-{}",
        uuid::Uuid::new_v4()
    ))
}

fn config(directory: &Path) -> CaptureStoreConfig {
    let mut config = CaptureStoreConfig::new(directory);
    config.quota_bytes = 8 * 1024 * 1024;
    config.ttl_ms = 60_000;
    config.ram_bytes = 4 * 1024 * 1024;
    config.ram_threshold = 256 * 1024;
    config.append_chunks = 64;
    config.append_bytes = 1024 * 1024;
    config
}

fn id(flow: &str, direction: CaptureDirection, ordinal: u32) -> CaptureMessageId {
    CaptureMessageId::new(flow, direction, ordinal)
}

fn wait_committed(handle: &MessageHandle, expected: u64) {
    for _ in 0..400 {
        if handle.len() >= expected {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("capture worker did not commit the expected bytes");
}

fn begin(
    store: &CaptureStore,
    flow: &str,
    direction: CaptureDirection,
    ordinal: u32,
    bytes: &[u8],
) -> MessageHandle {
    let handle = store
        .begin(id(flow, direction, ordinal), "svc", bytes)
        .unwrap();
    wait_committed(&handle, bytes.len() as u64);
    handle
}

fn start(
    store: Arc<CaptureStore>,
    publisher: Arc<dyn CapturePublisher>,
    jobs: usize,
) -> Arc<CaptureWorkers> {
    CaptureWorkers::start(
        store,
        publisher,
        WorkersConfig {
            workers: 1,
            jobs,
            metadata_bytes: 8 * 1024 * 1024,
            gate_ms: 0,
        },
        CancellationToken::new(),
    )
}

fn find_meta_file(directory: &Path) -> PathBuf {
    let mut stack = vec![directory.to_owned()];
    while let Some(directory) = stack.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|value| value.to_str()) == Some("meta") {
                return path;
            }
        }
    }
    panic!("metadata file not found");
}

fn find_message_file(directory: &Path) -> PathBuf {
    let mut stack = vec![directory.to_owned()];
    while let Some(directory) = stack.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|value| value.to_str()) == Some("msg") {
                return path;
            }
        }
    }
    panic!("message file not found");
}

fn request_start() -> StartLine {
    StartLine {
        method: Some("GET".to_owned()),
        target: Some("/".to_owned()),
        version: "HTTP/1.1".to_owned(),
        message_type: "request",
        ..StartLine::default()
    }
}

fn final_job(handle: &MessageHandle, len: u64, completion: ParseCompletion) -> ReparseJob {
    ReparseJob::final_pass(
        handle.id.clone(),
        "svc",
        len,
        request_start(),
        BodyFraming::None,
        CapturePlacement::Ram,
        completion,
    )
}

#[test]
fn milestone_parses_exactly_its_generation_and_publishes_partial() {
    let directory = temp_dir("milestone");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    // Two pipelined requests: a pass that reads past generation 27 would see
    // the second request and fail with `body_overrun`.
    let bytes = b"GET / HTTP/1.1\r\nHost: x\r\n\r\nGET /next HTTP/1.1\r\n\r\n";
    let handle = begin(
        &store,
        "milestone",
        CaptureDirection::ClientToServer,
        1,
        bytes,
    );
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    let job = ReparseJob::milestone(
        handle.id.clone(),
        "svc",
        27,
        request_start(),
        BodyFraming::None,
        CapturePlacement::Ram,
    );
    assert_eq!(workers.submit(job), SubmitOutcome::Queued);
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let message = &events[0].message;
    assert_eq!(message.state, CaptureState::Partial);
    assert!(!events[0].terminal);
    assert!(!message.entire_parse);
    assert_eq!(message.prefix_len, 27);
    assert_eq!(message.revision, 1);
    assert_eq!(message.counters.parsed_through, 27);
    assert_eq!(message.counters.reparse_count, 1);
    assert_eq!(
        message.fields.get("http.method"),
        Some(&hydra_domain::FieldValue::String("GET".to_owned()))
    );
    let body = message.body_ref.as_ref().expect("raw prefix reference");
    assert_eq!(body.generation, 27);
    assert_eq!(body.prefix_len, 27);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn final_requires_the_durable_fence_and_checkpoints_before_publishing() {
    let directory = temp_dir("final");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "final",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    assert_eq!(
        workers.submit(final_job(&handle, 27, ParseCompletion::CleanEof)),
        SubmitOutcome::Queued
    );
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert!(event.terminal);
    assert_eq!(event.message.state, CaptureState::Final);
    assert!(event.message.entire_parse);
    assert_eq!(event.message.prefix_len, 27);
    assert_eq!(event.message.counters.durable_prefix, 27);
    assert_eq!(event.message.revision, 1);
    assert!(event.message.body_ref.is_some());
    let event_id = event.event_id.clone();
    drop(workers);
    drop(store);

    // The final checkpoint was persisted before publication: recovery knows the
    // exact event identity and can republish it idempotently.
    let reopened = CaptureStore::open(&config(&directory)).unwrap();
    let report = reopened.recovery();
    assert_eq!(report.finals.len(), 1, "{report:?}");
    assert_eq!(report.finals[0].event_id, event_id);
    assert_eq!(report.finals[0].revision, 1);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn stale_generation_is_discarded_without_publication() {
    let directory = temp_dir("stale");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let bytes = b"GET / HTTP/1.1\r\nHost: x\r\n\r\nGET /next HTTP/1.1\r\n\r\n";
    let handle = begin(&store, "stale", CaptureDirection::ClientToServer, 1, bytes);
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    let key = handle.id.as_string();
    workers
        .shared
        .index
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .ensure(&key, bytes.len() as u64)
        .unwrap();
    // Process an older generation directly: a newer one is already known.
    let job = ReparseJob::milestone(
        handle.id.clone(),
        "svc",
        27,
        request_start(),
        BodyFraming::None,
        CapturePlacement::Ram,
    );
    process_job(&workers.shared, job);
    assert!(publisher.events().is_empty());
    assert_eq!(workers.counters().stale, 1);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn final_job_not_admitted_marks_incomplete() {
    let directory = temp_dir("queue-full");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "queue-full",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = RecordingPublisher::new();
    let shared = Arc::new(Shared {
        store: store.clone(),
        publisher: publisher.clone(),
        queue: Mutex::new(JobQueue::new(1, 8 * 1024 * 1024, 250)),
        recovery: Mutex::new(VecDeque::new()),
        rejections: Mutex::new(VecDeque::new()),
        wake: Condvar::new(),
        index: Mutex::new(ActiveIndex::new(256)),
        stop: AtomicBool::new(false),
        shutdown: CancellationToken::new(),
        stale: AtomicU64::new(0),
        rejection_dropped: AtomicU64::new(0),
        final_rejected: AtomicU64::new(0),
        alive: AtomicUsize::new(1),
    });
    let filler = ReparseJob::milestone(
        id("filler", CaptureDirection::ClientToServer, 2),
        "svc",
        27,
        request_start(),
        BodyFraming::None,
        CapturePlacement::Ram,
    );
    assert_eq!(submit_shared(&shared, filler), SubmitOutcome::Queued);
    assert_eq!(
        submit_shared(&shared, final_job(&handle, 27, ParseCompletion::CleanEof)),
        SubmitOutcome::FinalRejected
    );
    // `submit` must not call the publisher: the rejection waits in the bounded
    // lane and a worker publishes it.
    assert!(publisher.events().is_empty());
    let rejection = shared
        .rejections
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pop_front()
        .expect("queued rejection");
    publish_rejected(&shared, &rejection.job, rejection.reason);
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert!(event.terminal);
    assert_eq!(event.message.state, CaptureState::Incomplete);
    assert_eq!(event.message.reason, "worker_queue_full");
    assert!(event.message.body_ref.is_some());
    assert_eq!(
        shared
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stats()
            .final_rejected,
        1
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn final_fence_refuses_a_short_prefix_and_never_claims_final() {
    let directory = temp_dir("short");
    let mut config = config(&directory);
    config.append_chunks = 2;
    config.append_bytes = 64;
    let store = CaptureStore::open(&config).unwrap();
    store.pause_worker(true);
    let handle = store
        .begin(
            id("short", CaptureDirection::ClientToServer, 1),
            "svc",
            b"0123456789",
        )
        .unwrap();
    assert_eq!(
        store.append(&handle, &[b'x'; 100]).unwrap(),
        crate::inspection::capture::store::AppendOutcome::Backpressured
    );
    store.pause_worker(false);
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    assert_eq!(
        workers.submit(final_job(&handle, 110, ParseCompletion::CleanEof)),
        SubmitOutcome::Queued
    );
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert!(event.terminal);
    assert_ne!(event.message.state, CaptureState::Final);
    assert!(!event.message.entire_parse);
    assert!(event.message.body_ref.is_some());
    assert_eq!(event.message.prefix_len, 10);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn parse_failure_preserves_the_raw_body_reference() {
    let directory = temp_dir("parse-fail");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let bytes = b"GET / HTTP/1.1\r\nBad Header\r\n\r\n";
    let handle = begin(
        &store,
        "parse-fail",
        CaptureDirection::ClientToServer,
        1,
        bytes,
    );
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    assert_eq!(
        workers.submit(final_job(
            &handle,
            bytes.len() as u64,
            ParseCompletion::CleanEof
        )),
        SubmitOutcome::Queued
    );
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert!(event.terminal);
    assert_eq!(event.message.state, CaptureState::Opaque);
    assert!(!event.message.entire_parse);
    assert!(event.message.headers.is_empty());
    let body = event.message.body_ref.as_ref().expect("raw bytes visible");
    assert_eq!(body.prefix_len, bytes.len() as u64);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn aborted_final_is_never_final() {
    let directory = temp_dir("aborted");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "aborted",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    assert_eq!(
        workers.submit(final_job(&handle, 27, ParseCompletion::Aborted)),
        SubmitOutcome::Queued
    );
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert!(event.terminal);
    assert_eq!(event.message.state, CaptureState::Aborted);
    assert!(!event.message.entire_parse);
    assert!(event.message.body_ref.is_some());
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn close_delimited_final_uses_clean_eof() {
    let directory = temp_dir("close");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let bytes = b"HTTP/1.1 200 OK\r\n\r\nhello";
    let clean = begin(&store, "close", CaptureDirection::ServerToClient, 1, bytes);
    let open = begin(&store, "close", CaptureDirection::ServerToClient, 2, bytes);
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    let response_start = StartLine {
        status: Some(200),
        version: "HTTP/1.1".to_owned(),
        reason: Some("OK".to_owned()),
        message_type: "response",
        ..StartLine::default()
    };
    assert_eq!(
        workers.submit(ReparseJob::final_pass(
            clean.id.clone(),
            "svc",
            bytes.len() as u64,
            response_start.clone(),
            BodyFraming::CloseDelimited,
            CapturePlacement::Ram,
            ParseCompletion::CleanEof,
        )),
        SubmitOutcome::Queued
    );
    assert_eq!(
        workers.submit(ReparseJob::final_pass(
            open.id.clone(),
            "svc",
            bytes.len() as u64,
            response_start,
            BodyFraming::CloseDelimited,
            CapturePlacement::Ram,
            ParseCompletion::Open,
        )),
        SubmitOutcome::Queued
    );
    let events = publisher.wait_for(2, Duration::from_secs(2));
    assert_eq!(events.len(), 2, "{events:?}");
    let clean_event = events
        .iter()
        .find(|event| event.message.ordinal == 1)
        .expect("clean eof event");
    let open_event = events
        .iter()
        .find(|event| event.message.ordinal == 2)
        .expect("open event");
    assert_eq!(clean_event.message.state, CaptureState::Final);
    assert!(clean_event.message.entire_parse);
    assert_eq!(open_event.message.state, CaptureState::Incomplete);
    assert!(!open_event.message.entire_parse);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn recovery_republishes_the_exact_final_event_id_and_revision() {
    let directory = temp_dir("recover-final");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "recover-final",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let sealed = store.seal_durable(&handle, 27).unwrap();
    assert_eq!(sealed.durable_prefix, 27);
    store
        .record_final_checkpoint(
            &handle,
            "recovered-event",
            7,
            &FinalParseContext {
                start: request_start(),
                framing: BodyFraming::None,
                completion: ParseCompletion::CleanEof,
            },
        )
        .unwrap();
    drop(store);

    let reopened = CaptureStore::open(&config(&directory)).unwrap();
    let report = reopened.recovery();
    assert_eq!(report.finals.len(), 1, "{report:?}");
    let publisher = RecordingPublisher::new();
    let workers = start(reopened.clone(), publisher.clone(), 64);
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.event_id, "recovered-event");
    assert_eq!(event.message.revision, 7);
    assert_eq!(event.message.state, CaptureState::Final);
    assert!(event.terminal);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn recovery_reparses_a_durable_partial() {
    let directory = temp_dir("recover-partial");
    let mut config = config(&directory);
    config.ram_threshold = 4;
    let store = CaptureStore::open(&config).unwrap();
    let handle = store
        .begin(
            id("recover-partial", CaptureDirection::ClientToServer, 1),
            "svc",
            REQUEST,
        )
        .unwrap();
    wait_committed(&handle, 27);
    drop(store);

    let reopened = CaptureStore::open(&config).unwrap();
    let report = reopened.recovery();
    assert_eq!(report.messages.len(), 1, "{report:?}");
    assert!(report.finals.is_empty());
    let publisher = RecordingPublisher::new();
    let workers = start(reopened.clone(), publisher.clone(), 64);
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.message.state, CaptureState::Final);
    assert!(event.message.entire_parse);
    assert_eq!(event.message.prefix_len, 27);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn a_torn_recovery_tail_is_incomplete_not_final() {
    let directory = temp_dir("recover-torn");
    let mut config = config(&directory);
    config.ram_threshold = 4;
    let store = CaptureStore::open(&config).unwrap();
    let handle = store
        .begin(
            id("recover-torn", CaptureDirection::ClientToServer, 1),
            "svc",
            b"GET / HTTP/1.1\r\n",
        )
        .unwrap();
    store.append(&handle, b"Host: x\r\n\r\n").unwrap();
    wait_committed(&handle, 27);
    drop(store);
    let path = find_message_file(&directory);
    let bytes = std::fs::read(&path).unwrap();
    // Drop the last chunk record's data. The first chunk stays valid, so
    // recovery reports a shortened durable prefix plus a lost tail.
    std::fs::write(&path, &bytes[..bytes.len() - 4]).unwrap();

    let reopened = CaptureStore::open(&config).unwrap();
    let report = reopened.recovery();
    assert_eq!(report.messages.len(), 1, "{report:?}");
    assert_eq!(report.messages[0].reason, Some("store_tail_lost"));
    assert!(report.messages[0].durable_prefix < 27);
    let publisher = RecordingPublisher::new();
    let workers = start(reopened.clone(), publisher.clone(), 64);
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.message.state, CaptureState::Incomplete);
    assert_eq!(event.message.reason, "store_tail_lost");
    assert!(!event.message.entire_parse);
    assert!(event.message.body_ref.is_some());
    assert!(event.message.prefix_len < 27);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn a_failed_milestone_does_not_bump_the_revision() {
    let directory = temp_dir("milestone-fail");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "milestone-fail",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    let partial = ReparseJob::milestone(
        handle.id.clone(),
        "svc",
        10,
        request_start(),
        BodyFraming::None,
        CapturePlacement::Ram,
    );
    process_job(&workers.shared, partial);
    assert!(publisher.events().is_empty());
    assert_eq!(
        workers.submit(final_job(&handle, 27, ParseCompletion::CleanEof)),
        SubmitOutcome::Queued
    );
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].message.revision, 1);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn aborted_final_with_a_malformed_prefix_stays_aborted() {
    let directory = temp_dir("aborted-malformed");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let bytes = b"GET / HTTP/1.1\r\nBad Header\r\n\r\n";
    let handle = begin(
        &store,
        "aborted-malformed",
        CaptureDirection::ClientToServer,
        1,
        bytes,
    );
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    assert_eq!(
        workers.submit(final_job(
            &handle,
            bytes.len() as u64,
            ParseCompletion::Aborted
        )),
        SubmitOutcome::Queued
    );
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].message.state, CaptureState::Aborted);
    assert_eq!(events[0].message.reason, "aborted");
    assert!(events[0].message.body_ref.is_some());
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn a_later_publication_retains_prior_parsed_through() {
    let directory = temp_dir("counters");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "counters",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    assert_eq!(
        workers.submit(ReparseJob::milestone(
            handle.id.clone(),
            "svc",
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
        )),
        SubmitOutcome::Queued
    );
    let first = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(first[0].message.counters.parsed_through, 27);
    assert_eq!(first[0].message.counters.reparse_count, 1);
    assert_eq!(
        workers.submit(final_job(&handle, 27, ParseCompletion::CleanEof)),
        SubmitOutcome::Queued
    );
    let events = publisher.wait_for(2, Duration::from_secs(2));
    assert_eq!(events.len(), 2, "{events:?}");
    let final_event = events
        .iter()
        .find(|event| event.message.state == CaptureState::Final)
        .expect("final event");
    assert_eq!(final_event.message.counters.parsed_through, 27);
    assert_eq!(final_event.message.counters.reparse_count, 2);
    assert!(final_event.message.counters.bytes_reparsed >= 54);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn a_milestone_on_a_broken_store_is_terminal_not_partial() {
    let directory = temp_dir("milestone-broken");
    let mut config = config(&directory);
    config.append_chunks = 2;
    config.append_bytes = 64;
    let store = CaptureStore::open(&config).unwrap();
    store.pause_worker(true);
    let handle = store
        .begin(
            id("milestone-broken", CaptureDirection::ClientToServer, 1),
            "svc",
            REQUEST,
        )
        .unwrap();
    // Overrun the bounded append queue: the message is now terminal
    // (`append_queue_full`) even though the first 27 bytes are valid.
    assert_eq!(
        store.append(&handle, &[b'x'; 100]).unwrap(),
        crate::inspection::capture::store::AppendOutcome::Backpressured
    );
    store.pause_worker(false);
    wait_committed(&handle, 27);
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    assert_eq!(
        workers.submit(ReparseJob::milestone(
            handle.id.clone(),
            "svc",
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
        )),
        SubmitOutcome::Queued
    );
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert!(event.terminal);
    assert_eq!(event.message.state, CaptureState::Incomplete);
    assert_eq!(event.message.reason, "append_queue_full");
    assert!(event.message.body_ref.is_some());
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn worker_config_clamps_to_the_approved_bounds() {
    let directory = temp_dir("clamp");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let publisher = RecordingPublisher::new();
    let workers = CaptureWorkers::start(
        store,
        publisher,
        WorkersConfig {
            workers: 99,
            jobs: 0,
            metadata_bytes: 0,
            gate_ms: 0,
        },
        CancellationToken::new(),
    );
    assert_eq!(
        workers
            .threads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len(),
        4
    );
    assert_eq!(workers.counters(), WorkerCounters::default());
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn shutdown_drops_queued_jobs_and_joins_bounded() {
    struct SlowPublisher;
    impl CapturePublisher for SlowPublisher {
        fn publish(&self, _event: CaptureEvent) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let directory = temp_dir("shutdown");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "shutdown",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let workers = CaptureWorkers::start(
        store.clone(),
        Arc::new(SlowPublisher),
        WorkersConfig {
            workers: 1,
            jobs: 64,
            metadata_bytes: 8 * 1024 * 1024,
            gate_ms: 0,
        },
        CancellationToken::new(),
    );
    for ordinal in 0..32 {
        let mut job = ReparseJob::milestone(
            handle.id.clone(),
            "svc",
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
        );
        job.message_id.ordinal = ordinal;
        let _ = workers.submit(job);
    }
    let started = Instant::now();
    drop(workers);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "shutdown took {:?}",
        started.elapsed()
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn publication_does_not_hold_a_store_lock() {
    let directory = temp_dir("publish-lock");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "publish-lock",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let other = begin(
        &store,
        "publish-lock",
        CaptureDirection::ClientToServer,
        2,
        REQUEST,
    );
    let publisher = GatePublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    let guard = publisher.arm();
    assert_eq!(
        workers.submit(final_job(&handle, 27, ParseCompletion::CleanEof)),
        SubmitOutcome::Queued
    );
    assert!(publisher.wait_entered(Duration::from_secs(2)));
    // While the publisher is parked, the store must still be usable from
    // another thread: no store lock may be held across emit.
    let (sender, receiver) = mpsc::channel();
    let probe_store = store.clone();
    let probe_handle = other.clone();
    std::thread::spawn(move || {
        let status = probe_store.status(&probe_handle);
        let read = probe_store.append(&probe_handle, b"");
        let _ = sender.send((status.is_ok(), read.is_ok()));
    });
    let result = receiver.recv_timeout(Duration::from_secs(2));
    drop(guard);
    assert_eq!(result, Ok((true, true)));
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

// ---------------------------------------------------------------------------
// Fix round 1 regressions
// ---------------------------------------------------------------------------

fn response_start(status: u16, reason: &str) -> StartLine {
    StartLine {
        status: Some(status),
        version: "HTTP/1.1".to_owned(),
        reason: Some(reason.to_owned()),
        message_type: "response",
        ..StartLine::default()
    }
}

/// Critical 1: a persisted close-delimited final must be republished as
/// `Final` under its own `event_id`/`revision` after a restart.
#[test]
fn recovered_close_delimited_final_stays_final_with_its_identity() {
    let directory = temp_dir("recover-close");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let bytes = b"HTTP/1.1 200 OK\r\n\r\nhello";
    let handle = begin(
        &store,
        "recover-close",
        CaptureDirection::ServerToClient,
        1,
        bytes,
    );
    let context = FinalParseContext {
        start: response_start(200, "OK"),
        framing: BodyFraming::CloseDelimited,
        completion: ParseCompletion::CleanEof,
    };
    assert_eq!(
        store
            .seal_durable(&handle, bytes.len() as u64)
            .unwrap()
            .durable_prefix,
        bytes.len() as u64
    );
    store
        .record_final_checkpoint(&handle, "close-final", 5, &context)
        .unwrap();
    drop(store);

    let reopened = CaptureStore::open(&config(&directory)).unwrap();
    let report = reopened.recovery();
    assert_eq!(report.finals.len(), 1, "{report:?}");
    assert_eq!(report.finals[0].context.as_ref(), Some(&context));
    let publisher = RecordingPublisher::new();
    let workers = start(reopened.clone(), publisher.clone(), 64);
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.event_id, "close-final");
    assert_eq!(event.message.revision, 5);
    assert_eq!(event.message.state, CaptureState::Final);
    assert!(event.message.entire_parse);
    assert_eq!(event.message.counters.entity_bytes, 5);
    assert_eq!(event.message.counters.wire_bytes, bytes.len() as u64);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// Critical 1: a recovered bodyless-`HEAD` final needs the L1 `None` hint, which
/// bytes alone cannot reproduce. It must stay `Final` with its identity.
#[test]
fn recovered_head_final_stays_final_with_its_identity() {
    let directory = temp_dir("recover-head");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\n\r\n";
    let handle = begin(
        &store,
        "recover-head",
        CaptureDirection::ServerToClient,
        1,
        bytes,
    );
    let context = FinalParseContext {
        start: response_start(200, "OK"),
        framing: BodyFraming::None,
        completion: ParseCompletion::CleanEof,
    };
    store.seal_durable(&handle, bytes.len() as u64).unwrap();
    store
        .record_final_checkpoint(&handle, "head-final", 3, &context)
        .unwrap();
    drop(store);

    let reopened = CaptureStore::open(&config(&directory)).unwrap();
    let publisher = RecordingPublisher::new();
    let workers = start(reopened.clone(), publisher.clone(), 64);
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.event_id, "head-final");
    assert_eq!(event.message.revision, 3);
    assert_eq!(event.message.state, CaptureState::Final);
    assert!(event.message.entire_parse);
    assert_eq!(event.message.counters.entity_bytes, 0);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// A persisted final without a context (older sidecar) must not reuse the final
/// identity for a downgraded state.
#[test]
fn recovered_final_without_context_never_reuses_the_final_identity() {
    let directory = temp_dir("recover-no-context");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let bytes = b"HTTP/1.1 200 OK\r\n\r\nhello";
    let handle = begin(
        &store,
        "recover-no-context",
        CaptureDirection::ServerToClient,
        1,
        bytes,
    );
    store
        .record_final_checkpoint(
            &handle,
            "legacy-final",
            9,
            &FinalParseContext {
                start: response_start(200, "OK"),
                framing: BodyFraming::CloseDelimited,
                completion: ParseCompletion::CleanEof,
            },
        )
        .unwrap();
    store.seal_durable(&handle, bytes.len() as u64).unwrap();
    drop(store);

    // Simulate an older sidecar: the checkpoint exists but carries no context,
    // so the final cannot be reproduced.
    let meta_path = find_meta_file(&directory);
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    meta.as_object_mut()
        .expect("meta object")
        .remove("final_context");
    std::fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();

    let reopened = CaptureStore::open(&config(&directory)).unwrap();
    let report = reopened.recovery();
    assert_eq!(report.finals.len(), 1, "{report:?}");
    assert!(report.finals[0].context.is_none());
    let publisher = RecordingPublisher::new();
    let workers = start(reopened.clone(), publisher.clone(), 64);
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_ne!(event.event_id, "legacy-final");
    assert_ne!(event.message.state, CaptureState::Final);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// Important 1: `submit` must never call the publisher, even when a worker is
/// parked inside `publish`.
#[test]
fn submit_does_not_block_on_a_parked_publisher() {
    let directory = temp_dir("submit-nonblocking");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "submit-nonblocking",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = GatePublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    let guard = publisher.arm();
    assert_eq!(
        workers.submit(final_job(&handle, 27, ParseCompletion::CleanEof)),
        SubmitOutcome::Queued
    );
    assert!(publisher.wait_entered(Duration::from_secs(2)));
    // A worker is parked inside `publish`; submits from another thread must
    // still return promptly.
    let (sender, receiver) = mpsc::channel();
    let probe = workers.clone();
    let probe_handle = handle.clone();
    std::thread::spawn(move || {
        let started = Instant::now();
        let outcome = probe.submit(final_job(&probe_handle, 27, ParseCompletion::CleanEof));
        let _ = sender.send((outcome, started.elapsed()));
    });
    let (outcome, elapsed) = receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("submit returned while the publisher was parked");
    assert!(
        elapsed < Duration::from_millis(500),
        "submit blocked for {elapsed:?}"
    );
    assert!(matches!(
        outcome,
        SubmitOutcome::Queued
            | SubmitOutcome::Coalesced
            | SubmitOutcome::Dropped
            | SubmitOutcome::FinalRejected
    ));
    drop(guard);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// Important 4: coalescing (stale suppression) is not loss.
#[test]
fn stale_suppression_does_not_set_capture_lag() {
    let directory = temp_dir("lag-semantics");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "lag-semantics",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    let key = handle.id.as_string();
    workers
        .shared
        .index
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .ensure(&key, 4096)
        .unwrap();
    process_job(
        &workers.shared,
        ReparseJob::milestone(
            handle.id.clone(),
            "svc",
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
        ),
    );
    let counters = workers.counters();
    assert_eq!(counters.stale, 1);
    assert!(!counters.lag, "stale coalescing must not latch capture lag");
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// Important 5: a panicking publisher must not let a later milestone publish a
/// `partial` after the terminal event.
#[test]
fn panicking_publisher_cannot_be_followed_by_a_partial() {
    struct PanicOnce {
        state: Mutex<usize>,
        events: Mutex<Vec<CaptureEvent>>,
        wake: Condvar,
    }
    impl CapturePublisher for PanicOnce {
        fn publish(&self, event: CaptureEvent) {
            let mut count = self.state.lock().unwrap_or_else(|e| e.into_inner());
            *count += 1;
            if *count == 1 {
                panic!("sink failure");
            }
            self.events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(event);
            self.wake.notify_all();
        }
    }
    let publisher = Arc::new(PanicOnce {
        state: Mutex::new(0),
        events: Mutex::new(Vec::new()),
        wake: Condvar::new(),
    });
    let directory = temp_dir("panic-publisher");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "panic-publisher",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let workers = start(store.clone(), publisher.clone(), 64);
    // First publication (the final) panics inside the sink.
    assert_eq!(
        workers.submit(final_job(&handle, 27, ParseCompletion::CleanEof)),
        SubmitOutcome::Queued
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if *publisher.state.lock().unwrap_or_else(|e| e.into_inner()) >= 1 {
            break;
        }
        assert!(Instant::now() < deadline, "publisher never called");
        std::thread::sleep(Duration::from_millis(5));
    }
    // A later milestone for the same message must be suppressed as stale.
    let key = handle.id.as_string();
    workers
        .shared
        .index
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .ensure(&key, 27)
        .unwrap();
    process_job(
        &workers.shared,
        ReparseJob::milestone(
            handle.id.clone(),
            "svc",
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
        ),
    );
    let events = publisher.events.lock().unwrap_or_else(|e| e.into_inner());
    assert!(
        events
            .iter()
            .all(|event| event.message.state != CaptureState::Partial),
        "a partial published after a terminal: {events:?}"
    );
    drop(events);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// Important 3: production milestones go through the geometric schedule; a
/// caller that submits per chunk cannot create a pass per chunk.
#[test]
fn observe_creates_only_geometric_passes() {
    let directory = temp_dir("observe-schedule");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let publisher = RecordingPublisher::new();
    let workers = CaptureWorkers::start(
        store.clone(),
        publisher,
        WorkersConfig {
            workers: 1,
            jobs: 64,
            metadata_bytes: 8 * 1024 * 1024,
            gate_ms: 0,
        },
        CancellationToken::new(),
    );
    let id = id("observe", CaptureDirection::ClientToServer, 1);
    // Per-chunk observations below B0 create nothing.
    for len in (1..4096).step_by(512) {
        assert_eq!(
            workers.observe(
                id.clone(),
                "svc",
                len,
                request_start(),
                BodyFraming::None,
                CapturePlacement::Ram,
            ),
            SubmitOutcome::Coalesced
        );
    }
    // Crossing B0 creates exactly one pass, at the threshold (not per chunk).
    assert_eq!(
        workers.observe(
            id.clone(),
            "svc",
            4096,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
        ),
        SubmitOutcome::Queued
    );
    // A later observation that crosses no new threshold creates nothing.
    assert_eq!(
        workers.observe(
            id.clone(),
            "svc",
            5000,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
        ),
        SubmitOutcome::Coalesced
    );
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// Minor 2/3: `wire_bytes` is the observed L1 total and an `opaque` event
/// reports an offset presence.
#[test]
fn opaque_event_reports_wire_bytes_and_offset_presence() {
    let directory = temp_dir("opaque-fields");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let bytes = b"GET / HTTP/1.1\r\nBad Header\r\n\r\n";
    let handle = begin(
        &store,
        "opaque-fields",
        CaptureDirection::ClientToServer,
        1,
        bytes,
    );
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    let job = final_job(&handle, bytes.len() as u64, ParseCompletion::CleanEof)
        .with_observed_len(bytes.len() as u64 + 500);
    assert_eq!(workers.submit(job), SubmitOutcome::Queued);
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.message.state, CaptureState::Opaque);
    assert_eq!(
        event.message.counters.wire_bytes,
        bytes.len() as u64 + 500,
        "wire_bytes is the observed L1 total"
    );
    assert_eq!(event.message.prefix_len, bytes.len() as u64);
    assert_eq!(event.message.opaque_offset, Some(0));
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

// ---------------------------------------------------------------------------
// Fix round 2 regressions: lock order (ABBA) and per-message emit ordering
// ---------------------------------------------------------------------------

/// Build a `CaptureWorkers` facade over a `Shared` without spawning threads, so
/// a test can drive the admission API directly.
fn facade(shared: Arc<Shared>) -> CaptureWorkers {
    CaptureWorkers {
        shared,
        threads: Mutex::new(Vec::new()),
    }
}

/// Critical: while a worker is emitting a rejection, it must hold neither the
/// rejection lane nor the index. Holding the lane across `publish_rejected`
/// (which takes the index) inverted lock order against `observe_final`'s
/// `index -> rejections` path and could deadlock the relay.
#[test]
fn publishing_a_rejection_holds_neither_lane_nor_index() {
    let directory = temp_dir("abba");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(&store, "abba", CaptureDirection::ClientToServer, 1, REQUEST);
    let publisher = GatePublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    let _guard = publisher.arm();
    // Queue a rejection; the single worker pops it and parks inside the sink.
    enqueue_rejection(
        &workers.shared,
        &final_job(&handle, 27, ParseCompletion::CleanEof),
        "worker_queue_full",
        true,
    );
    assert!(
        publisher.wait_entered(Duration::from_secs(2)),
        "worker never reached the publisher"
    );
    // Both locks must be free while the sink is parked.
    assert!(
        workers.shared.rejections.try_lock().is_ok(),
        "rejection lane held across publish"
    );
    assert!(
        workers.shared.index.try_lock().is_ok(),
        "index held across publish"
    );
    drop(_guard);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// Critical: `observe_final` must return promptly when the index is full, and
/// the rejection must be counted as real loss.
#[test]
fn observe_final_with_a_full_index_returns_and_counts_the_rejection() {
    let directory = temp_dir("index-full");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let publisher = RecordingPublisher::new();
    let shared = Arc::new(Shared {
        store: store.clone(),
        publisher,
        queue: Mutex::new(JobQueue::new(64, 8 * 1024 * 1024, 250)),
        recovery: Mutex::new(VecDeque::new()),
        rejections: Mutex::new(VecDeque::new()),
        wake: Condvar::new(),
        // Capacity 1 with a live (non-terminal) entry: no eviction candidate.
        index: Mutex::new(ActiveIndex::new(1)),
        stop: AtomicBool::new(false),
        shutdown: CancellationToken::new(),
        stale: AtomicU64::new(0),
        rejection_dropped: AtomicU64::new(0),
        final_rejected: AtomicU64::new(0),
        alive: AtomicUsize::new(1),
    });
    {
        let mut index = shared.index.lock().unwrap_or_else(|e| e.into_inner());
        index
            .ensure(
                &id("resident", CaptureDirection::ClientToServer, 1).as_string(),
                1,
            )
            .unwrap();
    }
    let (sender, receiver) = mpsc::channel();
    let probe_shared = shared.clone();
    std::thread::spawn(move || {
        let started = Instant::now();
        let outcome = facade(probe_shared).observe_final(
            id("overflow", CaptureDirection::ClientToServer, 1),
            "svc",
            27,
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
            ParseCompletion::CleanEof,
        );
        let _ = sender.send((outcome, started.elapsed()));
    });
    let (outcome, elapsed) = receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("observe_final must not block on a full index");
    assert_eq!(outcome, SubmitOutcome::FinalRejected);
    assert!(elapsed < Duration::from_millis(500), "blocked {elapsed:?}");
    let counters = facade(shared.clone()).counters();
    assert_eq!(counters.final_rejected, 1);
    assert!(counters.lag, "a rejected final is real loss");
    assert_eq!(
        shared
            .rejections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len(),
        1
    );
    let _ = std::fs::remove_dir_all(&directory);
}

/// Publisher that parks **before** recording its first event, so a competing
/// emission that overtakes it is visible in the recorded order.
struct ParkFirstPublisher {
    state: Mutex<ParkState>,
    wake: Condvar,
}

#[derive(Default)]
struct ParkState {
    calls: usize,
    entered: bool,
    released: bool,
    events: Vec<CaptureEvent>,
}

impl ParkFirstPublisher {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ParkState::default()),
            wake: Condvar::new(),
        })
    }

    fn wait_entered(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while !state.entered {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, _) = self
                .wake
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
        }
        true
    }

    fn release(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .released = true;
        self.wake.notify_all();
    }

    /// Release on drop so a failing assertion cannot wedge the pool join.
    fn arm(&self) -> ParkReleaseGuard<'_> {
        ParkReleaseGuard { publisher: self }
    }

    fn wait_events(&self, count: usize, timeout: Duration) -> Vec<CaptureEvent> {
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while state.events.len() < count {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .wake
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
        }
        state.events.clone()
    }
}

struct ParkReleaseGuard<'a> {
    publisher: &'a ParkFirstPublisher,
}

impl Drop for ParkReleaseGuard<'_> {
    fn drop(&mut self) {
        self.publisher.release();
    }
}

impl CapturePublisher for ParkFirstPublisher {
    fn publish(&self, event: CaptureEvent) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.calls += 1;
        if state.calls == 1 {
            state.entered = true;
            self.wake.notify_all();
            while !state.released {
                state = self.wake.wait(state).unwrap_or_else(|e| e.into_inner());
            }
        }
        state.events.push(event);
        self.wake.notify_all();
    }
}

/// Important: emission order must match revision order. An in-flight milestone
/// must finish emitting before a later final, so no `partial` is delivered
/// after the `final` and the final carries the highest revision.
#[test]
fn final_is_emitted_after_the_partial_it_supersedes() {
    let directory = temp_dir("emit-order");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "emit-order",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = ParkFirstPublisher::new();
    let workers = CaptureWorkers::start(
        store.clone(),
        publisher.clone(),
        WorkersConfig {
            workers: 2,
            jobs: 64,
            metadata_bytes: 8 * 1024 * 1024,
            gate_ms: 0,
        },
        CancellationToken::new(),
    );
    let guard = publisher.arm();
    // Worker A: milestone in flight, parked inside the sink after reserving.
    assert_eq!(
        workers.submit(ReparseJob::milestone(
            handle.id.clone(),
            "svc",
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
        )),
        SubmitOutcome::Queued
    );
    assert!(
        publisher.wait_entered(Duration::from_secs(2)),
        "milestone never reached the publisher"
    );
    // Worker B: the final is admitted and must wait for A's emission.
    assert_eq!(
        workers.submit(final_job(&handle, 27, ParseCompletion::CleanEof)),
        SubmitOutcome::Queued
    );
    // Give B a chance to overtake if the serial were missing.
    std::thread::sleep(Duration::from_millis(150));
    drop(guard);
    let events = publisher.wait_events(2, Duration::from_secs(2));
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(
        events[0].message.state,
        CaptureState::Partial,
        "the older partial must be delivered first"
    );
    assert_eq!(events[1].message.state, CaptureState::Final);
    assert!(
        events[1].message.revision > events[0].message.revision,
        "final revision {} must exceed partial revision {}",
        events[1].message.revision,
        events[0].message.revision
    );
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// Round 3: each rejected final is counted exactly once. A queue-full refusal is
/// counted by `JobQueue::submit`, so the rejection lane must not add a second
/// count; index-full and no-worker rejections are counted by the lane.
#[test]
fn each_rejected_final_is_counted_exactly_once() {
    let directory = temp_dir("reject-count");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "reject-count",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = RecordingPublisher::new();

    // Queue full: one non-final job fills the only slot, so the final is refused.
    let shared = Arc::new(Shared {
        store: store.clone(),
        publisher: publisher.clone(),
        queue: Mutex::new(JobQueue::new(1, 8 * 1024 * 1024, 250)),
        recovery: Mutex::new(VecDeque::new()),
        rejections: Mutex::new(VecDeque::new()),
        wake: Condvar::new(),
        index: Mutex::new(ActiveIndex::new(256)),
        stop: AtomicBool::new(false),
        shutdown: CancellationToken::new(),
        stale: AtomicU64::new(0),
        rejection_dropped: AtomicU64::new(0),
        final_rejected: AtomicU64::new(0),
        alive: AtomicUsize::new(1),
    });
    let filler = ReparseJob::milestone(
        id("filler", CaptureDirection::ClientToServer, 2),
        "svc",
        27,
        request_start(),
        BodyFraming::None,
        CapturePlacement::Ram,
    );
    assert_eq!(submit_shared(&shared, filler), SubmitOutcome::Queued);
    assert_eq!(
        submit_shared(&shared, final_job(&handle, 27, ParseCompletion::CleanEof)),
        SubmitOutcome::FinalRejected
    );
    let counters = facade(shared.clone()).counters();
    assert_eq!(
        counters.final_rejected, 1,
        "a queue-full final must be counted once, not by both the queue and the lane"
    );
    assert!(counters.lag);

    // Index full (no eviction candidate): counted once by the lane.
    let index_full = Arc::new(Shared {
        store: store.clone(),
        publisher: publisher.clone(),
        queue: Mutex::new(JobQueue::new(64, 8 * 1024 * 1024, 250)),
        recovery: Mutex::new(VecDeque::new()),
        rejections: Mutex::new(VecDeque::new()),
        wake: Condvar::new(),
        index: Mutex::new(ActiveIndex::new(1)),
        stop: AtomicBool::new(false),
        shutdown: CancellationToken::new(),
        stale: AtomicU64::new(0),
        rejection_dropped: AtomicU64::new(0),
        final_rejected: AtomicU64::new(0),
        alive: AtomicUsize::new(1),
    });
    {
        let mut index = index_full.index.lock().unwrap_or_else(|e| e.into_inner());
        index
            .ensure(
                &id("resident", CaptureDirection::ClientToServer, 1).as_string(),
                1,
            )
            .unwrap();
    }
    assert_eq!(
        facade(index_full.clone()).observe_final(
            id("overflow", CaptureDirection::ClientToServer, 1),
            "svc",
            27,
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
            ParseCompletion::CleanEof,
        ),
        SubmitOutcome::FinalRejected
    );
    assert_eq!(facade(index_full.clone()).counters().final_rejected, 1);
    assert!(facade(index_full.clone()).counters().lag);

    // No workers: counted once by the lane.
    let unavailable = Arc::new(Shared {
        store: store.clone(),
        publisher,
        queue: Mutex::new(JobQueue::new(64, 8 * 1024 * 1024, 250)),
        recovery: Mutex::new(VecDeque::new()),
        rejections: Mutex::new(VecDeque::new()),
        wake: Condvar::new(),
        index: Mutex::new(ActiveIndex::new(256)),
        stop: AtomicBool::new(false),
        shutdown: CancellationToken::new(),
        stale: AtomicU64::new(0),
        rejection_dropped: AtomicU64::new(0),
        final_rejected: AtomicU64::new(0),
        alive: AtomicUsize::new(0),
    });
    assert_eq!(
        submit_shared(
            &unavailable,
            final_job(&handle, 27, ParseCompletion::CleanEof)
        ),
        SubmitOutcome::FinalRejected
    );
    assert_eq!(facade(unavailable.clone()).counters().final_rejected, 1);

    let _ = std::fs::remove_dir_all(&directory);
}

// ---------------------------------------------------------------------------
// Task 7 follow-on: L1 terminal routing through the worker facade (I3)
// ---------------------------------------------------------------------------

/// The relay must not publish a terminal event inline: an L1-decided `opaque`
/// goes through the worker facade and is emitted **after** the in-flight
/// milestone it supersedes, with a higher producer revision, and a later
/// milestone is suppressed instead of overwriting it.
#[test]
fn l1_terminal_is_ordered_after_the_milestone_and_blocks_later_ones() {
    let directory = temp_dir("terminal-order");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "terminal-order",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = ParkFirstPublisher::new();
    let workers = CaptureWorkers::start(
        store.clone(),
        publisher.clone(),
        WorkersConfig {
            workers: 2,
            jobs: 64,
            metadata_bytes: 8 * 1024 * 1024,
            gate_ms: 0,
        },
        CancellationToken::new(),
    );
    let guard = publisher.arm();
    // Worker A: milestone in flight, parked inside the sink after reserving.
    assert_eq!(
        workers.submit(ReparseJob::milestone(
            handle.id.clone(),
            "svc",
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
        )),
        SubmitOutcome::Queued
    );
    assert!(
        publisher.wait_entered(Duration::from_secs(2)),
        "milestone never reached the publisher"
    );
    // Worker B: L1 decides `opaque` for the same message.
    assert_eq!(
        workers.observe_terminal(
            handle.id.clone(),
            "svc",
            27,
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
            TerminalOutcome::new(CaptureState::Opaque, "body_level_failure"),
        ),
        SubmitOutcome::Queued
    );
    std::thread::sleep(Duration::from_millis(150));
    drop(guard);
    let events = publisher.wait_events(2, Duration::from_secs(2));
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(
        events[0].message.state,
        CaptureState::Partial,
        "the in-flight milestone must be delivered first"
    );
    assert_eq!(events[1].message.state, CaptureState::Opaque);
    assert_eq!(events[1].message.reason, "body_level_failure");
    assert!(events[1].terminal);
    assert!(
        events[1].message.revision > events[0].message.revision,
        "terminal revision {} must exceed the milestone revision {}",
        events[1].message.revision,
        events[0].message.revision
    );
    // The terminal event keeps the raw prefix visible and never claims a full parse.
    assert!(!events[1].message.entire_parse);
    let body = events[1].message.body_ref.as_ref().expect("raw prefix");
    assert_eq!(body.prefix_len, 27);
    assert_eq!(events[1].message.counters.wire_bytes, 27);

    // A later milestone for the same message is stale: no overwrite.
    process_job(
        &workers.shared,
        ReparseJob::milestone(
            handle.id.clone(),
            "svc",
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
        ),
    );
    let after = publisher.wait_events(3, Duration::from_millis(300));
    assert_eq!(
        after.len(),
        2,
        "a later milestone overwrote the terminal: {after:?}"
    );
    assert_eq!(after[1].message.state, CaptureState::Opaque);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// The real L1 body-failure offset is preserved, not flattened to 0.
#[test]
fn l1_terminal_retains_the_real_opaque_offset() {
    let directory = temp_dir("terminal-offset");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "terminal-offset",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    assert_eq!(
        workers.observe_terminal(
            handle.id.clone(),
            "svc",
            27,
            31,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
            TerminalOutcome::new(CaptureState::Opaque, "chunk_size").with_opaque_offset(Some(17)),
        ),
        SubmitOutcome::Queued
    );
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.message.state, CaptureState::Opaque);
    assert_eq!(event.message.reason, "chunk_size");
    assert_eq!(
        event.message.opaque_offset,
        Some(17),
        "the L1 failure offset must survive, not be flattened to 0"
    );
    assert_eq!(event.message.counters.wire_bytes, 31);
    assert_eq!(event.message.prefix_len, 27);
    assert!(event.message.body_ref.is_some());
    assert!(!event.message.entire_parse);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// A terminal that cannot be admitted is published as an honest `incomplete`
/// (queue-full), never dropped and never a false `final`.
#[test]
fn l1_terminal_rejected_by_a_full_queue_is_incomplete() {
    let directory = temp_dir("terminal-queue-full");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "terminal-queue-full",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = RecordingPublisher::new();
    let shared = Arc::new(Shared {
        store: store.clone(),
        publisher: publisher.clone(),
        queue: Mutex::new(JobQueue::new(1, 8 * 1024 * 1024, 250)),
        recovery: Mutex::new(VecDeque::new()),
        rejections: Mutex::new(VecDeque::new()),
        wake: Condvar::new(),
        index: Mutex::new(ActiveIndex::new(256)),
        stop: AtomicBool::new(false),
        shutdown: CancellationToken::new(),
        stale: AtomicU64::new(0),
        rejection_dropped: AtomicU64::new(0),
        final_rejected: AtomicU64::new(0),
        alive: AtomicUsize::new(1),
    });
    let filler = ReparseJob::milestone(
        id("filler", CaptureDirection::ClientToServer, 2),
        "svc",
        27,
        request_start(),
        BodyFraming::None,
        CapturePlacement::Ram,
    );
    assert_eq!(submit_shared(&shared, filler), SubmitOutcome::Queued);
    assert_eq!(
        facade(shared.clone()).observe_terminal(
            handle.id.clone(),
            "svc",
            27,
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
            TerminalOutcome::new(CaptureState::Opaque, "body_level_failure"),
        ),
        SubmitOutcome::FinalRejected
    );
    assert!(publisher.events().is_empty(), "submit must not publish");
    let rejection = shared
        .rejections
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pop_front()
        .expect("queued rejection");
    publish_rejected(&shared, &rejection.job, rejection.reason);
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert!(event.terminal);
    assert_eq!(event.message.state, CaptureState::Incomplete);
    assert_eq!(event.message.reason, "worker_queue_full");
    assert!(event.message.body_ref.is_some());
    assert_eq!(facade(shared.clone()).counters().final_rejected, 1);
    let _ = std::fs::remove_dir_all(&directory);
}

// ---------------------------------------------------------------------------
// Task 7 helper fix round 1: terminal prefix reconciliation (I1/I2)
// ---------------------------------------------------------------------------

/// Publisher that records how much of the message was readable **at publish
/// time**, so a terminal that claims uncommitted bytes is caught deterministically.
struct ReadableAtPublish {
    store: Arc<CaptureStore>,
    handle: MessageHandle,
    state: Mutex<Vec<(u64, CaptureEvent)>>,
    wake: Condvar,
}

impl ReadableAtPublish {
    fn new(store: Arc<CaptureStore>, handle: MessageHandle) -> Arc<Self> {
        Arc::new(Self {
            store,
            handle,
            state: Mutex::new(Vec::new()),
            wake: Condvar::new(),
        })
    }

    fn wait(&self, count: usize, timeout: Duration) -> Vec<(u64, CaptureEvent)> {
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while state.len() < count {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .wake
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            state = guard;
        }
        state.clone()
    }
}

impl CapturePublisher for ReadableAtPublish {
    fn publish(&self, event: CaptureEvent) {
        let mut buf = [0u8; 64 * 1024];
        let readable = self.store.read_at(&self.handle, 0, &mut buf).unwrap_or(0) as u64;
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((readable, event));
        self.wake.notify_all();
    }
}

/// I1: a healthy terminal must flush the queued store tail before publishing, so
/// the published prefix is readable and the accepted raw bytes are not lost.
/// Deterministic: the append worker is paused, so `admitted > committed` while
/// the terminal job runs; the publisher records what was readable at publish.
#[test]
fn healthy_terminal_flushes_the_admitted_prefix_before_publishing() {
    let directory = temp_dir("terminal-flush");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    store.pause_worker(true);
    let handle = store
        .begin(
            id("terminal-flush", CaptureDirection::ClientToServer, 1),
            "svc",
            REQUEST,
        )
        .unwrap();
    // Admitted but not committed: the append worker is paused.
    assert_eq!(store.admitted_prefix(&handle).unwrap(), 27);
    assert_eq!(handle.len(), 0, "nothing committed yet");

    let publisher = ReadableAtPublish::new(store.clone(), handle.clone());
    let workers = start(store.clone(), publisher.clone(), 64);
    let accepted = store.admitted_prefix(&handle).unwrap();
    assert_eq!(
        workers.observe_terminal(
            handle.id.clone(),
            "svc",
            accepted,
            accepted,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
            TerminalOutcome::new(CaptureState::Opaque, "body_level_failure"),
        ),
        SubmitOutcome::Queued
    );
    // The terminal job is now waiting for the store tail. Give it a moment to
    // reach the barrier, then release the append worker.
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        publisher
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty(),
        "the terminal published before the queued tail was flushed"
    );
    store.pause_worker(false);
    let published = publisher.wait(1, Duration::from_secs(5));
    assert_eq!(published.len(), 1, "{published:?}");
    let (readable_at_publish, event) = &published[0];
    assert_eq!(
        *readable_at_publish, accepted,
        "the terminal claimed a prefix that was not readable at publish time"
    );
    assert_eq!(
        event.message.prefix_len, accepted,
        "the published prefix must cover every accepted byte, not 0"
    );
    assert_eq!(event.message.counters.wire_bytes, accepted);
    assert_eq!(event.message.state, CaptureState::Opaque);
    assert!(!event.message.entire_parse);
    let body = event.message.body_ref.as_ref().expect("raw prefix");
    assert_eq!(body.prefix_len, accepted);
    // RAM placement makes no durability claim.
    assert_eq!(event.message.counters.durable_prefix, 0);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// I2: when the store already broke (`append_queue_full`), the terminal must
/// report the storage gap, not the L1 semantic reason, and publish only the
/// readable prefix.
#[test]
fn broken_store_reason_wins_over_the_l1_terminal_reason() {
    let directory = temp_dir("terminal-store-gap");
    let mut config = config(&directory);
    config.append_chunks = 2;
    config.append_bytes = 64;
    let store = CaptureStore::open(&config).unwrap();
    store.pause_worker(true);
    let handle = store
        .begin(
            id("terminal-store-gap", CaptureDirection::ClientToServer, 1),
            "svc",
            b"0123456789",
        )
        .unwrap();
    // Overrun the bounded append queue: the store marks the message incomplete.
    assert_eq!(
        store.append(&handle, &[b'x'; 100]).unwrap(),
        crate::inspection::capture::store::AppendOutcome::Backpressured
    );
    store.pause_worker(false);
    // Deterministic: the publisher snapshots what the store reported and what
    // was readable **at publish time**, so the assertion cannot race a later
    // store commit.
    let publisher = ReadableAtPublish::new(store.clone(), handle.clone());
    let workers = start(store.clone(), publisher.clone(), 64);
    let accepted = store.admitted_prefix(&handle).unwrap();
    assert_eq!(
        workers.observe_terminal(
            handle.id.clone(),
            "svc",
            accepted,
            accepted + 100,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
            TerminalOutcome::new(CaptureState::Opaque, "body_level_failure"),
        ),
        SubmitOutcome::Queued
    );
    let published = publisher.wait(1, Duration::from_secs(5));
    assert_eq!(published.len(), 1, "{published:?}");
    let (readable_at_publish, event) = &published[0];
    assert_eq!(
        event.message.state,
        CaptureState::Incomplete,
        "a storage gap must not be published as a parse-only opaque"
    );
    assert_eq!(
        event.message.reason, "append_queue_full",
        "the store's first failure reason must be preserved"
    );
    // The flush barrier must have drained the accepted tail before publishing,
    // so the claimed prefix is the readable prefix and covers every accepted byte.
    assert_eq!(
        *readable_at_publish, accepted,
        "the terminal claimed a prefix that was not readable at publish time"
    );
    assert_eq!(
        event.message.prefix_len, accepted,
        "every accepted byte must be published, not a transient zero"
    );
    assert_eq!(event.message.counters.wire_bytes, accepted + 100);
    assert!(event.message.body_ref.is_some());
    assert!(!event.message.entire_parse);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// Safety: `TerminalOutcome` cannot smuggle a `final` past both fences.
#[test]
fn terminal_outcome_cannot_claim_final() {
    let directory = temp_dir("terminal-no-final");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let handle = begin(
        &store,
        "terminal-no-final",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);
    assert_eq!(
        workers.observe_terminal(
            handle.id.clone(),
            "svc",
            27,
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
            TerminalOutcome::new(CaptureState::Final, "sneaky_final"),
        ),
        SubmitOutcome::Queued
    );
    let events = publisher.wait_for(1, Duration::from_secs(2));
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_ne!(event.message.state, CaptureState::Final);
    assert_eq!(event.message.state, CaptureState::Incomplete);
    assert_eq!(event.message.reason, "invalid_terminal_state");
    assert!(!event.message.entire_parse);
    // No final checkpoint was persisted for a non-final terminal.
    let report = store.recovery();
    assert!(report.finals.is_empty(), "{report:?}");
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// N1: a terminal for a non-HTTP message must not claim HTTP semantics. The
/// protocol id is the real one and no whole-prefix reparse is claimed; native
/// HTTP keeps its capability (while `entire_parse` stays false for a terminal).
#[test]
fn terminal_reports_the_real_protocol_and_never_claims_http_reparse() {
    let directory = temp_dir("terminal-protocol");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);

    // raw, utf8 and a plugin id: real id, no reparse claim.
    for (ordinal, protocol) in [(1u32, "raw"), (2, "utf8"), (3, "crypter-wasm")] {
        let handle = begin(
            &store,
            "terminal-protocol",
            CaptureDirection::ClientToServer,
            ordinal,
            REQUEST,
        );
        assert_eq!(
            workers.observe_terminal(
                handle.id.clone(),
                "svc",
                27,
                27,
                request_start(),
                BodyFraming::None,
                CapturePlacement::Ram,
                TerminalOutcome::new(CaptureState::Opaque, "unsupported_protocol")
                    .with_protocol(protocol, false),
            ),
            SubmitOutcome::Queued
        );
    }
    // Native HTTP terminal: capability true, but the terminal never claims a
    // full parse.
    let http = begin(
        &store,
        "terminal-protocol",
        CaptureDirection::ClientToServer,
        4,
        REQUEST,
    );
    assert_eq!(
        workers.observe_terminal(
            http.id.clone(),
            "svc",
            27,
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
            TerminalOutcome::new(CaptureState::Opaque, "body_level_failure"),
        ),
        SubmitOutcome::Queued
    );

    let events = publisher.wait_for(4, Duration::from_secs(2));
    assert_eq!(events.len(), 4, "{events:?}");
    for (event, expected) in events.iter().zip(["raw", "utf8", "crypter-wasm", "http"]) {
        assert_eq!(
            event.message.protocol_id, expected,
            "a terminal must report the real protocol, not a hardcoded http"
        );
        assert!(!event.message.entire_parse);
        // Raw/UTF-8/WASM cannot be whole-prefix reparsed by the native parser.
        let expected_supported = expected == "http";
        assert_eq!(
            event.message.entire_parse_supported, expected_supported,
            "{expected}: reparse capability must match the protocol"
        );
        // Raw visibility is unaffected by the metadata.
        assert!(event.message.body_ref.is_some());
        assert_eq!(event.message.prefix_len, 27);
    }
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}

/// N1 safety: an untrusted/oversized protocol id is bounded and downgraded, and
/// a plugin can never claim HTTP reparse support.
#[test]
fn terminal_sanitizes_untrusted_protocol_ids() {
    let directory = temp_dir("terminal-protocol-bad");
    let store = CaptureStore::open(&config(&directory)).unwrap();
    let publisher = RecordingPublisher::new();
    let workers = start(store.clone(), publisher.clone(), 64);

    // A plugin that claims reparse support it cannot have.
    let liar = begin(
        &store,
        "terminal-protocol-bad",
        CaptureDirection::ClientToServer,
        1,
        REQUEST,
    );
    assert_eq!(
        workers.observe_terminal(
            liar.id.clone(),
            "svc",
            27,
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
            TerminalOutcome::new(CaptureState::Opaque, "unsupported_protocol")
                .with_protocol("evil-plugin", true),
        ),
        SubmitOutcome::Queued
    );
    // An oversized id collapses to `raw`.
    let huge = begin(
        &store,
        "terminal-protocol-bad",
        CaptureDirection::ClientToServer,
        2,
        REQUEST,
    );
    let oversized = Box::leak("x".repeat(4096).into_boxed_str());
    assert_eq!(
        workers.observe_terminal(
            huge.id.clone(),
            "svc",
            27,
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
            TerminalOutcome::new(CaptureState::Opaque, "unsupported_protocol")
                .with_protocol(oversized, false),
        ),
        SubmitOutcome::Queued
    );
    // An id with control/space bytes collapses to `raw`.
    let hostile = begin(
        &store,
        "terminal-protocol-bad",
        CaptureDirection::ClientToServer,
        3,
        REQUEST,
    );
    assert_eq!(
        workers.observe_terminal(
            hostile.id.clone(),
            "svc",
            27,
            27,
            request_start(),
            BodyFraming::None,
            CapturePlacement::Ram,
            TerminalOutcome::new(CaptureState::Opaque, "unsupported_protocol")
                .with_protocol("bad id\nwith space", true),
        ),
        SubmitOutcome::Queued
    );

    let events = publisher.wait_for(3, Duration::from_secs(2));
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(events[0].message.protocol_id, "evil-plugin");
    assert!(
        !events[0].message.entire_parse_supported,
        "a non-HTTP protocol can never claim whole-prefix reparse"
    );
    assert_eq!(events[1].message.protocol_id, "raw");
    assert!(!events[1].message.entire_parse_supported);
    assert_eq!(events[2].message.protocol_id, "raw");
    assert!(!events[2].message.entire_parse_supported);
    drop(workers);
    let _ = std::fs::remove_dir_all(&directory);
}
