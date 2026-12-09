//! Deterministic contract tests for `ProxyTelemetry::stream_telemetry`
//! (`apps/hydra-proxy/src/grpc/telemetry.rs`).
//!
//! Contract under test (proto `StreamTelemetryRequest.max_events_per_batch`,
//! `contracts/hydra/proxy/v1/proxy.proto:310-312`):
//!   * `> 128` is rejected with `INVALID_ARGUMENT` before any subscriber slot
//!     is taken (`telemetry.rs:15-17`, `:19-23`).
//!   * `1` keeps the one-event-per-batch behaviour.
//!   * `0` (proto3 default; Core never sends it) keeps today's behaviour:
//!     accepted, one event per batch, no loss.
//!   * A queued backlog must be coalesced into batches of at most the
//!     requested cap, with event order and `event_id`s preserved.
//!   * Batches are also bounded by encoded size (the documented 256 KiB cap),
//!     never by count alone: a byte-full batch carries the next event into the
//!     following batch without dropping or reordering it.
//!   * An event whose `encoded_len()` exceeds Core's 49,152-byte per-event
//!     budget travels alone, so one oversized message cannot poison its
//!     healthy neighbours.
//!   * Subscriber lag survives as a `Payload::Loss{reason:"subscriber_lag"}`
//!     marker and is counted in `Telemetry::dropped`, including when the lag
//!     is observed at a batch boundary.
//!   * Shutdown cancels the stream without dropping the connection into a
//!     panic.
//!
//! Determinism premise (no sleeps, no timing guesses):
//! `#[tokio::test]` uses the single-threaded runtime. `Telemetry::emit` is
//! synchronous and never awaits, so a burst of emits issued before the first
//! `next()` on the stream cannot be observed by the spawned sender task:
//! `subscribe()` happens in the handler before the task is spawned
//! (`telemetry.rs:24-27`), so the whole burst is sitting in the broadcast ring
//! (capacity 1024, `telemetry/mod.rs:52`) when the task is first polled.
//! Pre-fix, `events: vec![event]` (`telemetry.rs:51-55`) yields one event per
//! batch, so the backlog test fails on `max batch > 1`; post-fix it must
//! coalesce. Only bounded `tokio::time::timeout` guards are used, never a
//! sleep that a fix could win a race against.

use crate::grpc::Rpc;
use crate::grpc::telemetry::{CORE_EVENT_BUDGET, MAX_BATCH_BYTES, MAX_BATCH_EVENTS};
use hydra_wire::v1::{self, event::Payload, proxy_telemetry_server::ProxyTelemetry};
use prost::Message;
use std::{
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio_stream::StreamExt;
use tonic::{Request, Status};

type Stream = <Rpc as ProxyTelemetry>::StreamTelemetryStream;

const READ_TIMEOUT: Duration = Duration::from_secs(5);

struct Harness {
    rpc: Rpc,
    telemetry: Arc<crate::telemetry::Telemetry>,
    dir: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn harness() -> Harness {
    use hydra_domain::ServiceSnapshot;
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("hydra-batching-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let telemetry = crate::telemetry::Telemetry::new(16);
    let shutdown = tokio_util::sync::CancellationToken::new();
    let manager = crate::transport::Manager::new(
        crate::config::Limits::default(),
        telemetry.clone(),
        shutdown.clone(),
    );
    let state = crate::state::State::start(
        dir.join("state"),
        ServiceSnapshot::default(),
        manager,
        telemetry.clone(),
    )
    .await
    .unwrap();
    let protocols = crate::inspection::protocols::Protocols::open(dir.join("plugins"))
        .await
        .unwrap();
    Harness {
        rpc: Rpc {
            diagnostics: Arc::new(tokio::sync::Semaphore::new(1)),
            protocols,
            state,
            shutdown,
        },
        telemetry,
        dir,
    }
}

/// Emits a decoded-message event, which is exactly the shape the built-in
/// `utf8` decoder produces per text chunk (`protocol_id: "utf8"`), without
/// requiring a live flow. `message_id` is the identity used for order checks.
fn emit_message(telemetry: &crate::telemetry::Telemetry, index: usize) {
    telemetry.emit(
        "svc",
        "flow",
        Payload::Message(v1::ParsedMessage {
            message_id: format!("m{index:05}"),
            protocol_id: "utf8".into(),
            message_type: "text".into(),
            direction: 2,
            fields: None,
            original_size: 4096,
            sample_id: String::new(),
            truncated: false,
        }),
    );
}

#[allow(clippy::result_large_err)] // tonic trait boundary uses Status by value.
async fn open(rpc: &Rpc, max_events_per_batch: u32) -> Result<Stream, Status> {
    let request = Request::new(v1::StreamTelemetryRequest {
        max_events_per_batch,
        ..Default::default()
    });
    rpc.stream_telemetry(request)
        .await
        .map(tonic::Response::into_inner)
}

/// Drains until `want` decoded-message events have been observed (loss markers
/// do not count). Bounded by `READ_TIMEOUT` per frame, so a stream that stops
/// producing fails instead of hanging.
async fn drain_events(stream: &mut Stream, want: usize) -> Vec<v1::EventBatch> {
    let mut batches = Vec::new();
    let mut seen = 0usize;
    while seen < want {
        match tokio::time::timeout(READ_TIMEOUT, stream.next())
            .await
            .expect("timed out waiting for a telemetry batch")
        {
            Some(Ok(batch)) => {
                seen += batch
                    .events
                    .iter()
                    .filter(|event| matches!(event.payload, Some(Payload::Message(_))))
                    .count();
                batches.push(batch);
            }
            Some(Err(status)) => panic!("telemetry stream errored: {status}"),
            None => panic!("telemetry stream ended after {seen}/{want} events"),
        }
    }
    batches
}

fn message_ids(batch: &v1::EventBatch) -> Vec<String> {
    batch
        .events
        .iter()
        .filter_map(|event| match &event.payload {
            Some(Payload::Message(message)) => Some(message.message_id.clone()),
            _ => None,
        })
        .collect()
}

fn flat_message_ids(batches: &[v1::EventBatch]) -> Vec<String> {
    batches.iter().flat_map(message_ids).collect()
}

fn expected_ids(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|i| format!("m{i:05}")).collect()
}

/// A decoded message carrying one `utf8.text` string field of `text_bytes`.
/// Used to construct events of a known encoded size without a live flow.
fn sized_payload(message_id: String, text_bytes: usize) -> Payload {
    let field = v1::FieldValue {
        value: Some(v1::field_value::Value::StringValue("x".repeat(text_bytes))),
    };
    let fields: std::collections::HashMap<String, v1::FieldValue> =
        std::iter::once(("utf8.text".to_string(), field)).collect();
    Payload::Message(v1::ParsedMessage {
        message_id,
        protocol_id: "utf8".into(),
        message_type: "text".into(),
        direction: 2,
        fields: Some(v1::FieldObject { fields }),
        original_size: text_bytes.min(u32::MAX as usize) as u32,
        sample_id: String::new(),
        truncated: false,
    })
}

fn emit_sized(telemetry: &crate::telemetry::Telemetry, message_id: String, text_bytes: usize) {
    telemetry.emit("svc", "flow", sized_payload(message_id, text_bytes));
}

/// Encoded size of the event the proxy will actually send (uuid `event_id`,
/// timestamp and service/flow ids included), so byte-cap expectations are
/// derived from real `prost::Message::encoded_len()` values, not guesses.
fn emitted_event_len(payload: &Payload) -> usize {
    v1::Event {
        event_id: "00000000-0000-0000-0000-000000000000".into(),
        occurred_at: Some(prost_types::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        }),
        service_id: "svc".into(),
        flow_id: "flow".into(),
        payload: Some(payload.clone()),
        ..Default::default()
    }
    .encoded_len()
}

/// Acceptance bound for one batch: a multi-event batch must respect the byte
/// cap. A single-event batch is only allowed past the cap when that lone event
/// itself needs the room (oversized isolation).
fn assert_batch_byte_cap(batches: &[v1::EventBatch], context: &str) {
    for (index, batch) in batches.iter().enumerate() {
        let encoded = batch.encoded_len();
        assert!(
            encoded <= MAX_BATCH_BYTES || batch.events.len() == 1,
            "{context}: batch {index} encodes {encoded} bytes with {} events, \
             above the documented {MAX_BATCH_BYTES}-byte batch cap",
            batch.events.len()
        );
    }
}

#[tokio::test]
async fn queued_backlog_is_coalesced_within_requested_cap_and_keeps_order() {
    const QUEUED: usize = 200;
    const CAP: u32 = 64;
    let h = harness().await;
    let mut stream = open(&h.rpc, CAP).await.unwrap();
    assert_eq!(h.telemetry.events.receiver_count(), 1);

    // No await between emits: the sender task cannot run, so all 200 events
    // are queued in the broadcast ring when it is first polled.
    for index in 0..QUEUED {
        emit_message(&h.telemetry, index);
    }

    let batches = drain_events(&mut stream, QUEUED).await;
    let ids = flat_message_ids(&batches);

    assert_eq!(
        ids,
        expected_ids(0..QUEUED),
        "event order or event identity changed while batching"
    );
    assert_eq!(
        h.telemetry.dropped.load(Ordering::Relaxed),
        0,
        "a 200-event backlog must not be reported as loss"
    );
    assert_eq!(
        batches
            .iter()
            .map(|batch| batch.events.len())
            .sum::<usize>(),
        QUEUED,
        "batched delivery must not duplicate or drop events"
    );

    let largest = batches
        .iter()
        .map(|batch| batch.events.len())
        .max()
        .unwrap_or(0);
    assert!(
        largest > 1,
        "queued events were not combined: {QUEUED} events arrived in {} batches \
         (largest {largest}); stream_telemetry still sends one event per batch",
        batches.len()
    );
    assert!(
        largest <= CAP as usize,
        "batch of {largest} events exceeds requested max_events_per_batch={CAP}"
    );
    assert!(
        batches.len() <= 8,
        "a {QUEUED}-event backlog at cap {CAP} needed {} batches; the sender is \
         not draining the queue into the requested cap",
        batches.len()
    );
    for batch in &batches {
        assert_eq!(batch.proxy_epoch_id, h.telemetry.epoch);
        assert!(!batch.critical);
        assert!(!batch.events.is_empty(), "empty batch emitted");
    }

    let mut event_ids: Vec<&str> = batches
        .iter()
        .flat_map(|batch| batch.events.iter())
        .map(|event| event.event_id.as_str())
        .collect();
    let total = event_ids.len();
    event_ids.sort_unstable();
    event_ids.dedup();
    assert_eq!(
        event_ids.len(),
        total,
        "duplicate event_id in batched stream"
    );
}

#[tokio::test]
async fn cap_of_one_keeps_single_event_batches() {
    const EVENTS: usize = 40;
    let h = harness().await;
    let mut stream = open(&h.rpc, 1).await.unwrap();

    for index in 0..EVENTS {
        emit_message(&h.telemetry, index);
    }

    let batches = drain_events(&mut stream, EVENTS).await;
    assert_eq!(batches.len(), EVENTS, "cap 1 must not coalesce");
    for batch in &batches {
        assert_eq!(batch.events.len(), 1, "cap 1 emitted a multi-event batch");
    }
    assert_eq!(flat_message_ids(&batches), expected_ids(0..EVENTS));
    assert_eq!(h.telemetry.dropped.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn zero_cap_is_accepted_and_preserves_current_single_event_batches() {
    // Proto3 default. The only rejected value is `> 128`, so 0 must be
    // accepted, and today it behaves like 1 (the value is unused). Keeping
    // that is the compatibility baseline: Core sends 64, nobody sends 0, so
    // 0 must not silently change delivery shape or lose events.
    const EVENTS: usize = 20;
    let h = harness().await;
    let mut stream = open(&h.rpc, 0).await.unwrap();

    for index in 0..EVENTS {
        emit_message(&h.telemetry, index);
    }

    let batches = drain_events(&mut stream, EVENTS).await;
    assert_eq!(
        flat_message_ids(&batches),
        expected_ids(0..EVENTS),
        "cap 0 lost or reordered events"
    );
    assert_eq!(
        batches.len(),
        EVENTS,
        "cap 0 delivery shape changed from one event per batch"
    );
    assert!(batches.iter().all(|batch| batch.events.len() == 1));
    assert_eq!(h.telemetry.dropped.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn batch_cap_above_128_is_rejected_without_taking_a_subscriber_slot() {
    let h = harness().await;
    for rejected in [129u32, 4096, u32::MAX] {
        let error = open(&h.rpc, rejected)
            .await
            .expect_err("max_events_per_batch above 128 must be rejected");
        assert_eq!(error.code(), tonic::Code::InvalidArgument, "{rejected}");
        assert!(
            error.message().contains("128"),
            "rejection should name the cap: {error}"
        );
        assert_eq!(
            h.telemetry.subscribers.available_permits(),
            4,
            "a rejected request leaked a telemetry subscriber permit"
        );
    }
    // The boundary value itself is still accepted (cap is `> 128`).
    let stream = open(&h.rpc, 128).await.expect("128 is within the cap");
    drop(stream);
    // The permit lives in the spawned sender task and is released only when
    // that task next polls `sender.closed()`. Dropping the response closes the
    // mpsc receiver synchronously, so give the task bounded scheduler turns
    // instead of reading the semaphore before it can run (no sleeps).
    for _ in 0..256 {
        if h.telemetry.subscribers.available_permits() == 4 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        h.telemetry.subscribers.available_permits(),
        4,
        "subscriber permit was not released after the stream was dropped"
    );
}

#[tokio::test]
async fn subscriber_lag_survives_as_loss_marker_and_is_counted() {
    const BURST: usize = 1500;
    // broadcast::channel(1024) => the ring keeps the newest 1024 and the
    // subscriber is told exactly how many were overwritten.
    const RING: usize = 1024;
    const LOST: usize = BURST - RING;
    let h = harness().await;
    let mut stream = open(&h.rpc, 64).await.unwrap();

    for index in 0..BURST {
        emit_message(&h.telemetry, index);
    }

    let batches = drain_events(&mut stream, RING).await;
    let losses: Vec<&v1::EventLoss> = batches
        .iter()
        .flat_map(|batch| batch.events.iter())
        .filter_map(|event| match &event.payload {
            Some(Payload::Loss(loss)) => Some(loss),
            _ => None,
        })
        .collect();
    assert_eq!(losses.len(), 1, "lag must surface as exactly one marker");
    assert_eq!(losses[0].reason, "subscriber_lag");
    assert_eq!(losses[0].count as usize, LOST);
    assert_eq!(
        h.telemetry.dropped.load(Ordering::Relaxed) as usize,
        LOST,
        "dropped counter must match the lag marker"
    );
    assert_eq!(
        flat_message_ids(&batches),
        expected_ids(LOST..BURST),
        "post-lag events must still arrive complete and in order"
    );
    let largest = batches
        .iter()
        .map(|batch| batch.events.len())
        .max()
        .unwrap_or(0);
    assert!(
        largest <= 64,
        "batch of {largest} exceeds requested cap after a lag marker"
    );
}

#[tokio::test]
async fn shutdown_terminates_the_stream_without_losing_queued_prefix_order() {
    const EVENTS: usize = 5;
    let h = harness().await;
    let mut stream = open(&h.rpc, 8).await.unwrap();
    for index in 0..EVENTS {
        emit_message(&h.telemetry, index);
    }
    h.rpc.shutdown.cancel();

    let mut delivered = Vec::new();
    loop {
        match tokio::time::timeout(READ_TIMEOUT, stream.next()).await {
            Ok(Some(Ok(batch))) => delivered.extend(message_ids(&batch)),
            Ok(Some(Err(status))) => panic!("stream errored during shutdown: {status}"),
            Ok(None) => break,
            Err(_) => panic!("stream did not terminate after shutdown"),
        }
    }
    let expected = expected_ids(0..EVENTS);
    assert_eq!(
        delivered,
        expected[..delivered.len()].to_vec(),
        "events delivered around shutdown must be an ordered prefix"
    );
}

/// Count alone is not a sufficient bound: a queued backlog of events whose
/// combined encoded size exceeds 256 KiB must split on the byte cap, keep FIFO
/// order, and still fill batches close to the cap.
#[tokio::test]
async fn byte_full_batches_carry_the_next_event_without_loss_or_reorder() {
    const CAP: u32 = 64;
    const FIELD_BYTES: usize = 20_000;
    const EVENTS: usize = 30;
    let h = harness().await;
    let mut stream = open(&h.rpc, CAP).await.unwrap();

    let event_bytes = emitted_event_len(&sized_payload(String::new(), FIELD_BYTES));
    assert!(
        event_bytes < CORE_EVENT_BUDGET,
        "fixture event of {event_bytes} bytes must stay below the solo threshold"
    );
    assert!(
        EVENTS * event_bytes > 2 * MAX_BATCH_BYTES,
        "fixture needs more than two byte-capped batches: {EVENTS} x {event_bytes} bytes"
    );
    assert!(
        event_bytes > MAX_BATCH_BYTES / 32,
        "fixture event of {event_bytes} bytes is too small to exercise the byte cap"
    );

    for index in 0..EVENTS {
        emit_sized(&h.telemetry, format!("m{index:05}"), FIELD_BYTES);
    }
    let batches = drain_events(&mut stream, EVENTS).await;

    assert_eq!(
        flat_message_ids(&batches),
        expected_ids(0..EVENTS),
        "byte-capped batching lost or reordered events"
    );
    assert_eq!(
        h.telemetry.dropped.load(Ordering::Relaxed),
        0,
        "byte-cap splitting must carry, not drop"
    );
    assert!(
        batches.iter().any(|batch| batch.events.len() > 1),
        "events were not coalesced at all"
    );
    for batch in &batches {
        assert!(
            batch.events.len() <= CAP as usize,
            "batch of {} events exceeds requested cap {CAP}",
            batch.events.len()
        );
    }
    assert_batch_byte_cap(&batches, "byte-cap splitting");

    let fullest = batches
        .iter()
        .map(|batch| batch.encoded_len())
        .max()
        .unwrap_or(0);
    assert!(
        fullest > MAX_BATCH_BYTES - 2 * event_bytes,
        "largest batch encodes only {fullest} bytes; the sender is splitting well \
         below the documented {MAX_BATCH_BYTES}-byte cap"
    );
}

/// Core converts a batch all-or-nothing, so an event above its 49,152-byte
/// per-event budget must be the only event of its batch; healthy events on
/// both sides still coalesce.
#[tokio::test]
async fn oversized_event_travels_alone_and_healthy_events_still_batch() {
    const CAP: u32 = 64;
    const SMALL_FIELD: usize = 100;
    const BIG_FIELD: usize = 50_000;
    let h = harness().await;
    let mut stream = open(&h.rpc, CAP).await.unwrap();

    let big_len = emitted_event_len(&sized_payload("big".into(), BIG_FIELD));
    let small_len = emitted_event_len(&sized_payload("s0".into(), SMALL_FIELD));
    assert!(
        big_len > CORE_EVENT_BUDGET,
        "fixture oversized event is only {big_len} bytes"
    );
    assert!(small_len <= CORE_EVENT_BUDGET);

    for index in 0..3usize {
        emit_sized(&h.telemetry, format!("s{index}"), SMALL_FIELD);
    }
    emit_sized(&h.telemetry, "big".into(), BIG_FIELD);
    for index in 3..6usize {
        emit_sized(&h.telemetry, format!("s{index}"), SMALL_FIELD);
    }

    let batches = drain_events(&mut stream, 7).await;
    let mut expected: Vec<String> = (0..3).map(|i| format!("s{i}")).collect();
    expected.push("big".into());
    expected.extend((3..6).map(|i| format!("s{i}")));
    assert_eq!(
        flat_message_ids(&batches),
        expected,
        "oversized-event handling lost or reordered events"
    );

    let carrying: Vec<&v1::EventBatch> = batches
        .iter()
        .filter(|batch| message_ids(batch).iter().any(|id| id == "big"))
        .collect();
    assert_eq!(
        carrying.len(),
        1,
        "oversized message id appeared in {} batches",
        carrying.len()
    );
    assert_eq!(
        carrying[0].events.len(),
        1,
        "event encoded at {big_len} bytes shared a batch with healthy neighbours"
    );
    assert!(
        batches.iter().any(|batch| {
            batch.events.len() > 1 && !message_ids(batch).iter().any(|id| id == "big")
        }),
        "healthy events around the oversized one were not coalesced"
    );
    assert_batch_byte_cap(&batches, "oversized isolation");
    assert_eq!(h.telemetry.dropped.load(Ordering::Relaxed), 0);
}

/// Lag observed on the very first receive at the count boundary: with cap 1
/// the marker must be its own first batch, and it must stay global (no
/// service/flow attribution).
#[tokio::test]
async fn lag_marker_at_count_boundary_is_emitted_as_its_own_batch() {
    const BURST: usize = 1500;
    const RING: usize = 1024;
    const LOST: usize = BURST - RING;
    let h = harness().await;
    let mut stream = open(&h.rpc, 1).await.unwrap();
    for index in 0..BURST {
        emit_message(&h.telemetry, index);
    }

    let batches = drain_events(&mut stream, RING).await;
    assert!(!batches.is_empty(), "no batch arrived");
    let first = &batches[0];
    assert_eq!(
        first.events.len(),
        1,
        "cap 1 emitted a multi-event first batch"
    );
    match &first.events[0].payload {
        Some(Payload::Loss(loss)) => {
            assert_eq!(loss.reason, "subscriber_lag");
            assert_eq!(loss.count as usize, LOST);
        }
        _ => panic!("first batch is not the lag marker"),
    }
    assert!(
        first.events[0].flow_id.is_empty() && first.events[0].service_id.is_empty(),
        "lag marker must stay global, not be attributed to a flow/service"
    );

    let markers = batches
        .iter()
        .flat_map(|batch| batch.events.iter())
        .filter(|event| matches!(event.payload, Some(Payload::Loss(_))))
        .count();
    assert_eq!(markers, 1, "lag must surface as exactly one marker");
    assert_eq!(
        h.telemetry.dropped.load(Ordering::Relaxed) as usize,
        LOST,
        "dropped counter must match the lag marker"
    );
    assert_eq!(
        flat_message_ids(&batches),
        expected_ids(LOST..BURST),
        "retained events after a boundary lag must arrive complete and in order"
    );
    assert!(
        batches.iter().all(|batch| batch.events.len() == 1),
        "cap 1 must keep every batch at one event, marker included"
    );
}

/// Lag plus the byte cap: the marker joins the first batch, which fills to the
/// 256 KiB byte bound long before the 64-event count bound, so the count cap
/// cannot be what limits the batch.
#[tokio::test]
async fn lag_marker_shares_a_byte_capped_batch_and_count_cap_is_not_the_limiter() {
    const BURST: usize = 1200;
    const RING: usize = 1024;
    const LOST: usize = BURST - RING;
    const FIELD_BYTES: usize = 8_000;
    const CAP: u32 = 64;
    let h = harness().await;
    let mut stream = open(&h.rpc, CAP).await.unwrap();

    let event_bytes = emitted_event_len(&sized_payload(String::new(), FIELD_BYTES));
    assert!(
        event_bytes < CORE_EVENT_BUDGET,
        "fixture event of {event_bytes} bytes would trigger solo isolation"
    );

    for index in 0..BURST {
        emit_sized(&h.telemetry, format!("m{index:05}"), FIELD_BYTES);
    }
    let batches = drain_events(&mut stream, RING).await;

    match &batches[0].events[0].payload {
        Some(Payload::Loss(loss)) => {
            assert_eq!(loss.reason, "subscriber_lag");
            assert_eq!(loss.count as usize, LOST);
        }
        _ => panic!("first batch does not start with the lag marker"),
    }
    let markers = batches
        .iter()
        .flat_map(|batch| batch.events.iter())
        .filter(|event| matches!(event.payload, Some(Payload::Loss(_))))
        .count();
    assert_eq!(markers, 1, "lag must surface as exactly one marker");
    assert_eq!(h.telemetry.dropped.load(Ordering::Relaxed) as usize, LOST);
    assert_eq!(
        flat_message_ids(&batches),
        expected_ids(LOST..BURST),
        "events around a byte-capped lag batch were lost or reordered"
    );

    let largest = batches
        .iter()
        .map(|batch| batch.events.len())
        .max()
        .unwrap_or(0);
    assert!(
        largest > 1,
        "events were not coalesced after the lag marker"
    );
    assert!(
        largest <= CAP as usize,
        "batch of {largest} events exceeds requested cap {CAP}"
    );
    assert!(
        largest < CAP as usize,
        "batch reached the {CAP}-event count cap; the byte cap was not the limiter"
    );
    assert_batch_byte_cap(&batches, "lag + byte cap");

    let fullest = batches
        .iter()
        .map(|batch| batch.encoded_len())
        .max()
        .unwrap_or(0);
    assert!(
        fullest > MAX_BATCH_BYTES - 2 * event_bytes,
        "largest lag batch encodes only {fullest} bytes, well below the \
         {MAX_BATCH_BYTES}-byte cap"
    );
}

// ---------------------------------------------------------------------------
// Capture protocol v1: durable replay + continuous tail
// ---------------------------------------------------------------------------
//
// Contract under test (`capture_protocol_version >= 1` with a running spool):
//   * durable capture is delivered by spool sequence, replay and tail on one
//     ordered stream, each sequence exactly once;
//   * every durable event carries `capture_sequence > 0` and the spool epoch;
//   * live non-capture telemetry keeps flowing with `capture_sequence = 0` and
//     can never advance the durable cursor or enter gap detection;
//   * a live capture copy is never forwarded, so a capture message is not
//     delivered twice;
//   * a missing range is reported **only** when the spool proves it (trimmed
//     floor or a recovered hole), never because an event was late;
//   * a protocol-0 subscriber keeps the legacy broadcast behaviour and never
//     touches the spool.

use crate::inspection::capture::workers::CaptureEvent;
use crate::telemetry::capture_spool::{CaptureSpool, CaptureSpoolConfig};
use hydra_domain::capture::{
    CaptureCounters, CaptureDirection, CaptureMessage, CapturePlacement, CaptureState, PreviewMode,
};

fn capture_message(message_id: &str, state: CaptureState) -> CaptureMessage {
    CaptureMessage {
        message_id: message_id.into(),
        flow_id: "flow-capture".into(),
        service_id: "svc".into(),
        direction: CaptureDirection::ClientToServer,
        protocol_id: "http".into(),
        message_type: "request".into(),
        state,
        revision: 1,
        generation: 0,
        prefix_len: 0,
        ordinal: 0,
        entire_parse: state == CaptureState::Final,
        entire_parse_supported: true,
        headers: Vec::new(),
        trailers: Vec::new(),
        headers_truncated: false,
        trailers_truncated: false,
        preview_mode: PreviewMode::None,
        preview: Vec::new(),
        preview_offset: 0,
        preview_truncated: false,
        fields: std::collections::BTreeMap::new(),
        fields_truncated: false,
        reason: String::new(),
        opaque_offset: None,
        counters: CaptureCounters::default(),
        placement: CapturePlacement::Ram,
        body_ref: None,
        coverage: None,
    }
}

/// Durable-path event as the relay would hand it to `try_admit`.
fn durable_event(service: &str, message_id: &str) -> v1::Event {
    v1::Event {
        event_id: uuid::Uuid::new_v4().to_string(),
        occurred_at: Some(prost_types::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        }),
        service_id: service.into(),
        flow_id: "flow-capture".into(),
        payload: Some(Payload::Capture(v1::CaptureMessage {
            message_id: message_id.into(),
            flow_id: "flow-capture".into(),
            state: 4,
            revision: 1,
            ..Default::default()
        })),
        ..Default::default()
    }
}

/// Same state as [`harness`], plus a real spool on disk. Returned as separate
/// values (not a `Drop` struct) so a test can drop the spool before the temp
/// directory it lives in.
async fn harness_v1() -> (
    Rpc,
    Arc<crate::telemetry::Telemetry>,
    Arc<CaptureSpool>,
    PathBuf,
) {
    use hydra_domain::ServiceSnapshot;
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("hydra-batching-v1-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let telemetry = crate::telemetry::Telemetry::new(16);
    let shutdown = tokio_util::sync::CancellationToken::new();
    let manager = crate::transport::Manager::new(
        crate::config::Limits::default(),
        telemetry.clone(),
        shutdown.clone(),
    );
    let state = crate::state::State::start(
        dir.join("state"),
        ServiceSnapshot::default(),
        manager,
        telemetry.clone(),
    )
    .await
    .unwrap();
    let protocols = crate::inspection::protocols::Protocols::open(dir.join("plugins"))
        .await
        .unwrap();
    let spool = CaptureSpool::open(&CaptureSpoolConfig {
        path: dir.join("capture-spool"),
        quota_bytes: 1024 * 1024,
    })
    .unwrap();
    telemetry.install_capture_spool(spool.clone());
    let rpc = Rpc {
        diagnostics: Arc::new(tokio::sync::Semaphore::new(1)),
        protocols,
        state,
        shutdown,
    };
    (rpc, telemetry, spool, dir)
}

fn cleanup_v1(
    rpc: Rpc,
    telemetry: Arc<crate::telemetry::Telemetry>,
    spool: Arc<CaptureSpool>,
    dir: PathBuf,
) {
    drop(spool);
    drop(telemetry);
    drop(rpc);
    let _ = std::fs::remove_dir_all(dir);
}

#[allow(clippy::result_large_err)] // tonic trait boundary uses Status by value.
async fn open_v1(
    rpc: &Rpc,
    max_events_per_batch: u32,
    epoch: &str,
    after_sequence: u64,
) -> Result<Stream, Status> {
    rpc.stream_telemetry(Request::new(v1::StreamTelemetryRequest {
        max_events_per_batch,
        capture_protocol_version: 1,
        spool_epoch_id: epoch.into(),
        after_sequence,
    }))
    .await
    .map(tonic::Response::into_inner)
}

fn capture_sequences(batch: &v1::EventBatch) -> Vec<u64> {
    batch
        .events
        .iter()
        .filter(|event| matches!(event.payload, Some(Payload::Capture(_))))
        .map(|event| event.capture_sequence)
        .collect()
}

fn loss_markers(batch: &v1::EventBatch) -> Vec<v1::EventLoss> {
    batch
        .events
        .iter()
        .filter_map(|event| match &event.payload {
            Some(Payload::Loss(loss)) => Some(loss.clone()),
            _ => None,
        })
        .collect()
}

/// Reads frames until `pred` is satisfied; returns every frame read.
async fn drain_until(
    stream: &mut Stream,
    mut pred: impl FnMut(&[v1::EventBatch]) -> bool,
) -> Vec<v1::EventBatch> {
    let mut batches = Vec::new();
    while !pred(&batches) {
        match tokio::time::timeout(READ_TIMEOUT, stream.next())
            .await
            .expect("timed out waiting for a v1 telemetry batch")
        {
            Some(Ok(batch)) => batches.push(batch),
            Some(Err(status)) => panic!("v1 telemetry stream errored: {status}"),
            None => panic!("v1 telemetry stream ended early: {batches:?}"),
        }
    }
    batches
}

#[tokio::test]
async fn v1_stream_replays_durable_capture_in_sequence_then_tails_appends() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    let epoch = spool.epoch().to_owned();
    let mut ids = Vec::new();
    for index in 0..10 {
        let message_id = format!("m{index:03}");
        ids.push(message_id.clone());
        assert_eq!(
            spool.try_admit(durable_event("svc", &message_id)),
            crate::telemetry::capture_spool::AdmissionOutcome::Admitted
        );
    }
    spool.flush_for_test();

    let mut stream = open_v1(&rpc, 128, "", 0).await.unwrap();
    let first = drain_until(&mut stream, |batches| {
        batches
            .iter()
            .map(|b| capture_sequences(b).len())
            .sum::<usize>()
            >= 10
    })
    .await;

    // Replay delivered every durable record exactly once, in sequence order.
    let sequences: Vec<u64> = first.iter().flat_map(capture_sequences).collect();
    assert_eq!(sequences, (1..=10).collect::<Vec<_>>());
    for batch in &first {
        assert_eq!(
            batch.proxy_epoch_id, epoch,
            "durable batch carries the spool epoch"
        );
        assert!(!batch.critical);
        assert!(batch.events.len() <= MAX_BATCH_EVENTS as usize);
        assert!(
            batch.encoded_len() <= MAX_BATCH_BYTES || batch.events.len() == 1,
            "durable batch exceeded the wire byte cap"
        );
        for event in &batch.events {
            assert_eq!(event.spool_epoch_id, epoch);
            assert!(
                event.capture_sequence > 0,
                "durable events are never live-only"
            );
        }
    }
    let delivered: Vec<String> = first
        .iter()
        .flat_map(|batch| batch.events.iter())
        .filter_map(|event| match &event.payload {
            Some(Payload::Capture(message)) => Some(message.message_id.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(delivered, ids);

    // Tail: a record appended after the replay boundary arrives on the same
    // stream, with the next sequence and no repeat of anything already sent.
    assert_eq!(
        spool.try_admit(durable_event("svc", "m010")),
        crate::telemetry::capture_spool::AdmissionOutcome::Admitted
    );
    spool.flush_for_test();
    let tail = drain_until(&mut stream, |batches| {
        batches
            .iter()
            .map(|b| capture_sequences(b).len())
            .sum::<usize>()
            >= 1
    })
    .await;
    let tail_sequences: Vec<u64> = tail.iter().flat_map(capture_sequences).collect();
    assert_eq!(tail_sequences, vec![11]);

    cleanup_v1(rpc, telemetry, spool, dir);
}

#[tokio::test]
async fn v1_stream_reports_a_proven_trimmed_range_before_replaying() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    let epoch = spool.epoch().to_owned();
    for index in 0..8 {
        spool.try_admit(durable_event("svc", &format!("m{index:03}")));
    }
    spool.flush_for_test();
    // Core committed through 5; the spool trims those records.
    assert_eq!(spool.ack(&epoch, 5).await.unwrap(), 5);
    assert_eq!(spool.earliest_seq(), 6);

    let mut stream = open_v1(&rpc, 128, &epoch, 0).await.unwrap();
    let frames = drain_until(&mut stream, |batches| {
        batches
            .iter()
            .map(|b| capture_sequences(b).len())
            .sum::<usize>()
            >= 3
    })
    .await;

    // The first frame is the definitive marker for the trimmed range, with the
    // exact proto fields and a positive sequence so Core treats it as proof.
    let first = &frames[0];
    let losses = loss_markers(first);
    assert_eq!(losses.len(), 1, "expected one gap marker, got {first:?}");
    assert_eq!(losses[0].reason, "spool_trimmed");
    assert_eq!(losses[0].first_sequence, 1);
    assert_eq!(losses[0].last_sequence, 5);
    assert_eq!(losses[0].count, 5);
    assert_eq!(losses[0].spool_epoch_id, epoch);
    assert_eq!(first.proxy_epoch_id, epoch);
    let marker = &first.events[0];
    assert_eq!(marker.spool_epoch_id, epoch);
    assert!(marker.capture_sequence > 0);

    let sequences: Vec<u64> = frames.iter().flat_map(capture_sequences).collect();
    assert_eq!(sequences, vec![6, 7, 8]);

    cleanup_v1(rpc, telemetry, spool, dir);
}

#[tokio::test]
async fn v1_stream_proves_a_recovery_hole_and_keeps_tailing() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    let epoch = spool.epoch().to_owned();
    for index in 0..5 {
        spool.try_admit(durable_event("svc", &format!("m{index:03}")));
    }
    spool.flush_for_test();
    assert_eq!(spool.status().durable_seq, 5);
    drop(spool);

    // A torn tail: the last record is no longer durable. Recovery truncates it
    // and remembers the hole, so the next append is sequence 6.
    let segment = std::fs::read_dir(dir.join("capture-spool").join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let len = std::fs::metadata(&segment).unwrap().len();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&segment)
        .unwrap();
    file.set_len(len - 8).unwrap();
    drop(file);
    let spool = CaptureSpool::open(&CaptureSpoolConfig {
        path: dir.join("capture-spool"),
        quota_bytes: 1024 * 1024,
    })
    .unwrap();
    assert_eq!(spool.epoch(), epoch);
    assert_eq!(spool.status().durable_seq, 4);
    telemetry.install_capture_spool(spool.clone());

    // Core resumes from the last sequence it committed (4).
    let mut stream = open_v1(&rpc, 128, &epoch, 4).await.unwrap();
    // A new append lands; the missing 5 must be proven before 6 is delivered,
    // otherwise Core's reorder window would wait for it forever.
    spool.try_admit(durable_event("svc", "m005"));
    spool.flush_for_test();
    let frames = drain_until(&mut stream, |batches| {
        batches
            .iter()
            .map(|b| capture_sequences(b).len())
            .sum::<usize>()
            >= 1
    })
    .await;

    let losses: Vec<v1::EventLoss> = frames.iter().flat_map(loss_markers).collect();
    assert_eq!(losses.len(), 1, "expected one hole marker: {frames:?}");
    assert_eq!(losses[0].reason, "spool_gap");
    assert_eq!(losses[0].first_sequence, 5);
    assert_eq!(losses[0].last_sequence, 5);
    assert_eq!(losses[0].spool_epoch_id, epoch);
    let sequences: Vec<u64> = frames.iter().flat_map(capture_sequences).collect();
    assert_eq!(
        sequences,
        vec![6],
        "the tail continues past the proven hole"
    );

    cleanup_v1(rpc, telemetry, spool, dir);
}

#[tokio::test]
async fn v1_live_lifecycle_is_delivered_once_with_sequence_zero() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    let epoch = spool.epoch().to_owned();
    let mut stream = open_v1(&rpc, 128, "", 0).await.unwrap();
    assert!(telemetry.capture_capable());

    // A capture event is admitted durably and must arrive exactly once, by
    // sequence, from the spool.
    assert!(telemetry.capture(CaptureEvent {
        event_id: uuid::Uuid::new_v4().to_string(),
        message: capture_message("durable-once", CaptureState::Final),
        terminal: true,
    }));
    // A capture copy placed straight on the live ring must never be forwarded:
    // the durable stream is the only delivery channel, so a stray live copy can
    // never become a duplicate row (or a live-only row that looks replayable).
    telemetry.emit(
        "svc",
        "flow-live",
        Payload::Capture(v1::CaptureMessage {
            message_id: "live-copy".into(),
            state: 4,
            revision: 1,
            ..Default::default()
        }),
    );
    // A lifecycle event travels the live lane and is never durable.
    telemetry.emit(
        "svc",
        "flow-live",
        Payload::FlowClosed(v1::FlowClosed {
            bytes_client_to_server: 10,
            bytes_server_to_client: 20,
            reason: "closed".into(),
            history_truncated: false,
        }),
    );
    spool.flush_for_test();

    let frames = drain_until(&mut stream, |batches| {
        let lifecycle = batches
            .iter()
            .flat_map(|batch| batch.events.iter())
            .any(|event| matches!(event.payload, Some(Payload::FlowClosed(_))));
        let captured = batches
            .iter()
            .map(|batch| capture_sequences(batch).len())
            .sum::<usize>()
            >= 1;
        lifecycle && captured
    })
    .await;

    let mut lifecycle = 0;
    let mut captured = Vec::new();
    for event in frames.iter().flat_map(|batch| batch.events.iter()) {
        match &event.payload {
            Some(Payload::FlowClosed(_)) => {
                lifecycle += 1;
                assert_eq!(event.capture_sequence, 0, "live events are never durable");
                assert!(
                    event.spool_epoch_id.is_empty(),
                    "a live event carries no spool epoch"
                );
            }
            Some(Payload::Capture(message)) => {
                assert!(
                    event.capture_sequence > 0,
                    "a live capture copy must never be forwarded: {message:?}"
                );
                assert_eq!(event.spool_epoch_id, epoch);
                captured.push(message.message_id.clone());
            }
            _ => {}
        }
    }
    assert_eq!(lifecycle, 1, "the lifecycle event must not be lost");
    assert_eq!(
        captured,
        vec!["durable-once".to_string()],
        "only the durable copy is delivered, never a live duplicate"
    );
    for batch in &frames {
        assert_eq!(
            batch.proxy_epoch_id, epoch,
            "live batches must carry the spool epoch so Core never resets its cursor"
        );
    }

    cleanup_v1(rpc, telemetry, spool, dir);
}

#[tokio::test]
async fn v1_batches_respect_the_requested_count_cap_and_wire_byte_cap() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    for index in 0..40 {
        spool.try_admit(durable_event("svc", &format!("m{index:03}")));
    }
    spool.flush_for_test();

    let mut stream = open_v1(&rpc, 8, "", 0).await.unwrap();
    let frames = drain_until(&mut stream, |batches| {
        batches
            .iter()
            .map(|b| capture_sequences(b).len())
            .sum::<usize>()
            >= 40
    })
    .await;
    for batch in &frames {
        assert!(
            batch.events.len() <= 8,
            "requested cap 8 exceeded with {} events",
            batch.events.len()
        );
        assert!(
            batch.encoded_len() <= MAX_BATCH_BYTES || batch.events.len() == 1,
            "batch exceeded the wire byte cap"
        );
    }
    let sequences: Vec<u64> = frames.iter().flat_map(capture_sequences).collect();
    assert_eq!(sequences, (1..=40).collect::<Vec<_>>());

    cleanup_v1(rpc, telemetry, spool, dir);
}

#[tokio::test]
async fn protocol_zero_subscriber_keeps_legacy_behaviour_and_never_touches_the_spool() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    let process_epoch = telemetry.epoch.clone();
    let mut stream = open(&rpc, 64).await.unwrap();
    for index in 0..3 {
        emit_message(&telemetry, index);
    }
    let frames = drain_events(&mut stream, 3).await;
    assert_eq!(flat_message_ids(&frames), expected_ids(0..3));
    for batch in &frames {
        assert_eq!(batch.proxy_epoch_id, process_epoch);
        for event in &batch.events {
            assert_eq!(event.capture_sequence, 0);
            assert!(event.spool_epoch_id.is_empty());
        }
    }
    // The legacy subscriber never admits anything into the durable spool.
    assert_eq!(spool.status().durable_seq, 0);
    assert_eq!(spool.earliest_seq(), 1);
    assert!(spool.replay(spool.epoch(), 0, 16).await.unwrap().is_empty());

    cleanup_v1(rpc, telemetry, spool, dir);
}

#[tokio::test]
async fn v1_disconnect_releases_the_subscriber_slot_and_the_capture_claim() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    let mut streams = Vec::new();
    for _ in 0..4 {
        streams.push(open_v1(&rpc, 16, "", 0).await.unwrap());
    }
    // All four subscriber slots are taken, exactly as for the legacy path.
    assert_eq!(
        open_v1(&rpc, 16, "", 0).await.unwrap_err().code(),
        tonic::Code::ResourceExhausted
    );
    assert!(telemetry.capture_capable());

    // Dropping the client streams must let both lanes exit and release the
    // slot and the capture claim; no leaked permit may survive.
    drop(streams);
    let deadline = tokio::time::Instant::now() + READ_TIMEOUT;
    while telemetry.subscribers.available_permits() < 4 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "subscriber permits were leaked after disconnect"
        );
        tokio::task::yield_now().await;
    }
    while telemetry.capture_capable() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "capture claim was not released after disconnect"
        );
        tokio::task::yield_now().await;
    }
    // The slots are reusable.
    let mut stream = open_v1(&rpc, 16, "", 0).await.unwrap();
    let _ = drain_until(&mut stream, |batches| !batches.is_empty() || true).await;
    drop(stream);

    cleanup_v1(rpc, telemetry, spool, dir);
}

// ---------------------------------------------------------------------------
// Durable stream fix round (task-11-rpc-review.md R1/R1b–R7, M1, M3)
// ---------------------------------------------------------------------------

/// Drain one frame or report that the stream ended / errored.
async fn next_frame(stream: &mut Stream) -> Option<Result<v1::EventBatch, Status>> {
    tokio::time::timeout(READ_TIMEOUT, stream.next())
        .await
        .expect("timed out waiting for a v1 frame")
}

fn flat_losses(batches: &[v1::EventBatch]) -> Vec<v1::EventLoss> {
    batches.iter().flat_map(loss_markers).collect()
}

/// R1b: a recovered hole **inside** the replayed range must be proven before the
/// record that follows it, not silently skipped.
#[tokio::test]
async fn v1_marks_an_interior_hole_before_the_record_that_follows_it() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    let epoch = spool.epoch().to_owned();
    for index in 0..6 {
        spool.try_admit(durable_event("svc", &format!("m{index:03}")));
    }
    spool.flush_for_test();
    assert_eq!(spool.status().durable_seq, 6);
    drop(spool);

    // Corrupt record 3: recovery truncates from there, so records 1..2 survive and
    // 3..6 become a proven hole. Then a *later* append makes the hole interior.
    let segment = std::fs::read_dir(dir.join("capture-spool").join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&segment).unwrap();
    let offsets = crate::telemetry::capture_spool::tests::record_offsets_for_test(&bytes);
    let mut corrupted = bytes.clone();
    let index = offsets[2] + 8;
    corrupted[index] ^= 0xff;
    std::fs::write(&segment, &corrupted).unwrap();

    let spool = CaptureSpool::open(&CaptureSpoolConfig {
        path: dir.join("capture-spool"),
        quota_bytes: 1024 * 1024,
    })
    .unwrap();
    assert_eq!(spool.status().durable_seq, 2);
    assert_eq!(spool.status().resolved_through, 6);
    telemetry.install_capture_spool(spool.clone());

    // A fresh append gives the stream something to deliver *after* the hole, so
    // the hole is interior: events on both sides of it.
    spool.try_admit(durable_event("svc", "m007"));
    spool.flush_for_test();
    assert_eq!(spool.status().durable_seq, 7);

    // Cursor at 0: the replay returns 1,2 then 7. The hole 3..6 must be marked
    // before 7, otherwise Core holds 7 forever.
    let mut stream = open_v1(&rpc, 128, "", 0).await.unwrap();
    let frames = drain_until(&mut stream, |batches| {
        batches
            .iter()
            .map(|b| capture_sequences(b).len())
            .sum::<usize>()
            >= 3
    })
    .await;

    let sequences: Vec<u64> = frames.iter().flat_map(capture_sequences).collect();
    assert_eq!(
        sequences,
        vec![1, 2, 7],
        "present records must all be delivered"
    );
    let losses = flat_losses(&frames);
    assert_eq!(
        losses.len(),
        1,
        "expected one interior hole marker: {frames:?}"
    );
    assert_eq!(losses[0].first_sequence, 3);
    assert_eq!(losses[0].last_sequence, 6);
    assert_eq!(losses[0].reason, "spool_gap");
    assert_eq!(losses[0].spool_epoch_id, epoch);

    // The marker is delivered before the record behind the hole.
    let marker_at = frames
        .iter()
        .position(|batch| !loss_markers(batch).is_empty())
        .expect("marker frame");
    let after_at = frames
        .iter()
        .position(|batch| capture_sequences(batch).contains(&7))
        .expect("sequence 7 frame");
    assert!(marker_at < after_at, "the proof must precede the record");

    cleanup_v1(rpc, telemetry, spool, dir);
}

/// R3: a recovered hole **above** the valid records is reported with no new
/// append, so a torn tail cannot stall the durable stream forever.
#[tokio::test]
async fn v1_reports_a_torn_tail_hole_without_a_new_append() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    let epoch = spool.epoch().to_owned();
    for index in 0..5 {
        spool.try_admit(durable_event("svc", &format!("m{index:03}")));
    }
    spool.flush_for_test();
    assert_eq!(spool.status().durable_seq, 5);
    drop(spool);

    let segment = std::fs::read_dir(dir.join("capture-spool").join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let len = std::fs::metadata(&segment).unwrap().len();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&segment)
        .unwrap();
    file.set_len(len - 8).unwrap();
    drop(file);

    let spool = CaptureSpool::open(&CaptureSpoolConfig {
        path: dir.join("capture-spool"),
        quota_bytes: 1024 * 1024,
    })
    .unwrap();
    assert_eq!(spool.status().durable_seq, 4);
    assert_eq!(spool.status().resolved_through, 5);
    telemetry.install_capture_spool(spool.clone());

    // Core resumes at the last sequence it committed (4). Nothing is appended.
    let mut stream = open_v1(&rpc, 128, &epoch, 4).await.unwrap();
    let frames = drain_until(&mut stream, |batches| !flat_losses(batches).is_empty()).await;
    let losses = flat_losses(&frames);
    assert_eq!(losses.len(), 1, "expected the torn-tail hole: {frames:?}");
    assert_eq!(losses[0].first_sequence, 5);
    assert_eq!(losses[0].last_sequence, 5);
    assert_eq!(losses[0].reason, "spool_gap");

    // Core commits the proof and ACKs the hole above the valid records.
    assert_eq!(spool.ack(&epoch, 5).await.unwrap(), 5);
    assert_eq!(spool.status().acked_floor, 5);

    cleanup_v1(rpc, telemetry, spool, dir);
}

/// R2: `RangeState::Unknown` (incomplete hole index) must never become a marker
/// and must never move the cursor. The stream ends with a typed error instead.
#[tokio::test]
async fn v1_unknown_range_never_marks_a_gap_or_moves_the_cursor() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    for index in 0..6 {
        spool.try_admit(durable_event("svc", &format!("m{index:03}")));
    }
    spool.flush_for_test();
    drop(spool);

    // A real recovered hole at 3..6, then a later append so the hole is interior.
    let segment = std::fs::read_dir(dir.join("capture-spool").join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&segment).unwrap();
    let offsets = crate::telemetry::capture_spool::tests::record_offsets_for_test(&bytes);
    let mut corrupted = bytes.clone();
    corrupted[offsets[2] + 8] ^= 0xff;
    std::fs::write(&segment, &corrupted).unwrap();

    let spool = CaptureSpool::open(&CaptureSpoolConfig {
        path: dir.join("capture-spool"),
        quota_bytes: 1024 * 1024,
    })
    .unwrap();
    spool.try_admit(durable_event("svc", "m007"));
    spool.flush_for_test();
    telemetry.install_capture_spool(spool.clone());
    // Now the spool cannot prove one category for the hole: every ambiguous range
    // answers `Unknown`.
    spool.force_holes_incomplete_for_test();
    assert_eq!(
        spool.range_state(3, 6),
        crate::telemetry::capture_spool::state::RangeState::Unknown
    );

    let mut stream = open_v1(&rpc, 128, "", 0).await.unwrap();
    let mut delivered = Vec::new();
    let mut ended = false;
    for _ in 0..12 {
        match next_frame(&mut stream).await {
            Some(Ok(batch)) => {
                assert!(
                    flat_losses(std::slice::from_ref(&batch)).is_empty(),
                    "an Unknown range must never be marked: {batch:?}"
                );
                delivered.extend(capture_sequences(&batch));
            }
            Some(Err(status)) => {
                assert_eq!(status.code(), tonic::Code::Unavailable);
                ended = true;
                break;
            }
            None => {
                ended = true;
                break;
            }
        }
    }
    assert!(
        ended,
        "an unprovable range must end the stream, not skip it"
    );
    // Only the records before the unprovable hole were delivered: the cursor never
    // jumped over it.
    assert_eq!(
        delivered,
        vec![1, 2],
        "the cursor must not skip an unproven range"
    );

    cleanup_v1(rpc, telemetry, spool, dir);
}

/// R1: when a hole is present but **unprovable**, the cursor must not advance and
/// no marker may be invented. The stream ends with a typed error instead, so Core
/// reconnects and asks again rather than silently skipping the range.
#[tokio::test]
async fn v1_unprovable_hole_above_durable_ends_without_advancing() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    let epoch = spool.epoch().to_owned();
    for index in 0..5 {
        spool.try_admit(durable_event("svc", &format!("m{index:03}")));
    }
    spool.flush_for_test();
    drop(spool);

    // Torn tail: hole at 5 above the valid records, and nothing appended after it.
    let segment = std::fs::read_dir(dir.join("capture-spool").join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let len = std::fs::metadata(&segment).unwrap().len();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&segment)
        .unwrap();
    file.set_len(len - 8).unwrap();
    drop(file);

    let spool = CaptureSpool::open(&CaptureSpoolConfig {
        path: dir.join("capture-spool"),
        quota_bytes: 1024 * 1024,
    })
    .unwrap();
    telemetry.install_capture_spool(spool.clone());
    // The hole index is incomplete, so even the known hole cannot be proven.
    spool.force_holes_incomplete_for_test();
    assert_eq!(
        spool.range_state(5, 5),
        crate::telemetry::capture_spool::state::RangeState::Unknown
    );

    let mut stream = open_v1(&rpc, 128, &epoch, 4).await.unwrap();
    let mut saw_marker = false;
    let mut ended = false;
    for _ in 0..8 {
        match next_frame(&mut stream).await {
            Some(Ok(batch)) => {
                if !loss_markers(&batch).is_empty() {
                    saw_marker = true;
                }
            }
            Some(Err(status)) => {
                assert_eq!(status.code(), tonic::Code::Unavailable);
                ended = true;
                break;
            }
            None => {
                ended = true;
                break;
            }
        }
    }
    assert!(!saw_marker, "an unprovable hole must never be marked");
    assert!(
        ended,
        "an unprovable hole must end the stream, not advance the cursor"
    );

    cleanup_v1(rpc, telemetry, spool, dir);
}

/// R4: a fatal durable-lane failure ends the whole stream and releases the claim
/// and permit, so Core reconnects instead of reading live-only forever.
#[tokio::test]
async fn v1_fatal_durable_error_ends_both_lanes_and_releases_the_claim() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    let epoch = spool.epoch().to_owned();
    spool.try_admit(durable_event("svc", "m000"));
    spool.flush_for_test();

    let mut stream = open_v1(&rpc, 128, &epoch, 0).await.unwrap();
    assert!(telemetry.capture_capable());
    let first = drain_until(&mut stream, |batches| {
        batches
            .iter()
            .map(|b| capture_sequences(b).len())
            .sum::<usize>()
            >= 1
    })
    .await;
    assert_eq!(
        first.iter().flat_map(capture_sequences).collect::<Vec<_>>(),
        vec![1]
    );

    // Poison the spool: the next `tail` fails.
    spool.poison_for_test();
    // Live traffic keeps arriving; the durable half is dead.
    telemetry.emit(
        "svc",
        "flow-live",
        Payload::FlowClosed(v1::FlowClosed {
            reason: "closed".into(),
            ..Default::default()
        }),
    );

    let mut ended = false;
    for _ in 0..12 {
        match next_frame(&mut stream).await {
            Some(Err(status)) => {
                assert_eq!(status.code(), tonic::Code::Unavailable);
                ended = true;
                break;
            }
            Some(Ok(_)) => continue,
            None => {
                ended = true;
                break;
            }
        }
    }
    assert!(ended, "a fatal durable error must terminate the stream");

    // The claim and the permit are released promptly.
    let deadline = tokio::time::Instant::now() + READ_TIMEOUT;
    while telemetry.capture_capable() || telemetry.subscribers.available_permits() < 4 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "claim/permit leaked after a fatal durable error"
        );
        tokio::task::yield_now().await;
    }

    cleanup_v1(rpc, telemetry, spool, dir);
}

/// R5: an event above Core's budget stays alone even when a healthy event
/// follows it.
#[tokio::test]
async fn v1_oversized_event_stays_alone_with_a_healthy_successor() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    // A capture message whose preview pushes the encoded event above 49,152.
    let mut big = durable_event("svc", "m-big");
    if let Some(Payload::Capture(message)) = &mut big.payload {
        message.preview = vec![b'x'; 60_000];
    }
    assert!(big.encoded_len() > CORE_EVENT_BUDGET);
    spool.try_admit(big);
    spool.try_admit(durable_event("svc", "m-small-1"));
    spool.try_admit(durable_event("svc", "m-small-2"));
    spool.flush_for_test();

    let mut stream = open_v1(&rpc, 128, "", 0).await.unwrap();
    let frames = drain_until(&mut stream, |batches| {
        batches
            .iter()
            .map(|b| capture_sequences(b).len())
            .sum::<usize>()
            >= 3
    })
    .await;
    for batch in &frames {
        let has_big = batch
            .events
            .iter()
            .any(|event| event.encoded_len() > CORE_EVENT_BUDGET);
        if has_big {
            assert_eq!(
                batch.events.len(),
                1,
                "an oversized event must travel alone: {} events",
                batch.events.len()
            );
        }
        assert!(
            batch.encoded_len() <= MAX_BATCH_BYTES || batch.events.len() == 1,
            "batch exceeded the wire byte cap"
        );
    }
    let sequences: Vec<u64> = frames.iter().flat_map(capture_sequences).collect();
    assert_eq!(sequences, vec![1, 2, 3]);

    cleanup_v1(rpc, telemetry, spool, dir);
}

/// R6: a cursor at 0 on a fully trimmed spool gets its trim proof immediately.
#[tokio::test]
async fn v1_cursor_zero_on_a_fully_trimmed_spool_is_proven_not_skipped() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    let epoch = spool.epoch().to_owned();
    for index in 0..3 {
        spool.try_admit(durable_event("svc", &format!("m{index:03}")));
    }
    spool.flush_for_test();
    spool.ack(&epoch, 3).await.unwrap();
    assert_eq!(spool.earliest_seq(), 4);
    assert_eq!(spool.status().bytes, 0, "everything is trimmed");

    // A fresh Core with no cursor asks for everything.
    let mut stream = open_v1(&rpc, 128, "", 0).await.unwrap();
    let frames = drain_until(&mut stream, |batches| !flat_losses(batches).is_empty()).await;
    let losses = flat_losses(&frames);
    assert_eq!(losses.len(), 1, "expected the trimmed range: {frames:?}");
    assert_eq!(losses[0].reason, "spool_trimmed");
    assert_eq!(losses[0].first_sequence, 1);
    assert_eq!(losses[0].last_sequence, 3);
    // One accounting record, not one per wait iteration.
    assert_eq!(spool.loss().late_after_floor, 0);

    cleanup_v1(rpc, telemetry, spool, dir);
}

/// R7: shutdown with a full output channel must not pin the permit/claim.
#[tokio::test]
async fn v1_shutdown_releases_the_claim_even_with_a_full_channel() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    let epoch = spool.epoch().to_owned();
    // More frames than the 16-slot channel can hold, so a sender blocks.
    for index in 0..80 {
        spool.try_admit(durable_event("svc", &format!("m{index:03}")));
    }
    spool.flush_for_test();

    let mut stream = open_v1(&rpc, 1, &epoch, 0).await.unwrap();
    // Read a couple of frames, then stop reading and shut down.
    let _ = next_frame(&mut stream).await;
    rpc.shutdown.cancel();

    let deadline = tokio::time::Instant::now() + READ_TIMEOUT;
    while telemetry.capture_capable() || telemetry.subscribers.available_permits() < 4 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "shutdown left the claim/permit held"
        );
        tokio::task::yield_now().await;
    }
    drop(stream);

    cleanup_v1(rpc, telemetry, spool, dir);
}

/// M1: the byte cap counts the sealed `first_sequence` field exactly.
#[tokio::test]
async fn v1_batch_byte_cap_is_exact_for_multi_event_batches() {
    let (rpc, telemetry, spool, dir) = harness_v1().await;
    for index in 0..64 {
        spool.try_admit(durable_event("svc", &format!("m{index:03}")));
    }
    spool.flush_for_test();
    let mut stream = open_v1(&rpc, 128, "", 0).await.unwrap();
    let frames = drain_until(&mut stream, |batches| {
        batches
            .iter()
            .map(|b| capture_sequences(b).len())
            .sum::<usize>()
            >= 64
    })
    .await;
    for batch in &frames {
        let encoded = batch.encoded_len();
        assert!(
            encoded <= MAX_BATCH_BYTES || batch.events.len() == 1,
            "multi-event batch encodes {encoded} > {MAX_BATCH_BYTES}"
        );
    }
    cleanup_v1(rpc, telemetry, spool, dir);
}

/// M3: a v1 subscriber on a Proxy without a spool is refused, not silently
/// downgraded to the lossy live path.
#[tokio::test]
async fn v1_without_a_spool_is_refused_explicitly() {
    let h = harness().await;
    assert!(h.telemetry.capture_spool().is_none());
    let error = open_v1(&h.rpc, 16, "", 0).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::Unavailable);
    // No capture-capability claim was made, so a later v0 Core is not misled.
    assert!(!h.telemetry.capture_capable());
    assert_eq!(h.telemetry.subscribers.available_permits(), 4);
}
