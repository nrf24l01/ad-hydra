use super::*;
use crate::flows::key::CountingIdentity;
use crate::flows::{FlowEvent, FlowKey, Limits, Transport};
use crate::history::HistoryConfig;
use crate::state::ids::{DeterministicIdentity, IdSource};
use crate::telemetry::spool::SpoolConfig;
use hydra_wire::v1;
use std::sync::{Arc, Mutex};

struct Recorder {
    observations: Mutex<Vec<(Observation, MessageEvent)>>,
    outcome: MirrorEnqueue,
}

impl Recorder {
    fn new(outcome: MirrorEnqueue) -> Arc<Self> {
        Arc::new(Self {
            observations: Mutex::new(Vec::new()),
            outcome,
        })
    }

    fn count(&self) -> usize {
        self.observations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

impl MirrorSink for Recorder {
    fn enqueue(&self, observation: Observation, message: &MessageEvent) -> MirrorEnqueue {
        self.observations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((observation, message.clone()));
        self.outcome
    }
}

fn temp_spool(name: &str) -> (std::path::PathBuf, Arc<CaptureSpool>) {
    let directory = std::env::temp_dir().join(format!(
        "hydra-guard-pipeline-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let spool = spool::open(&SpoolConfig {
        path: directory.join("spool"),
        quota_bytes: 8 * 1024 * 1024,
    })
    .unwrap();
    (directory, spool)
}

fn pipeline(_name: &str, mirror: Arc<dyn MirrorSink>, spool: Arc<CaptureSpool>) -> CapturePipeline {
    let identity = DeterministicIdentity::new(IdSource {
        instance_id: "instance-a".into(),
        epoch: spool.epoch().to_owned(),
        run_id: "test-run".into(),
    });
    CapturePipeline::new(
        identity,
        ClockAnchor {
            mono_ns: 1_000_000_000,
            wall_ms: 1_765_000_000_000,
        },
        spool,
        HistoryStore::new(HistoryConfig::default()).unwrap(),
        mirror,
        128,
    )
}

fn key() -> FlowKey {
    FlowKey {
        ifindex: 2,
        transport: Transport::Tcp,
        local: "10.213.77.1:21080".parse().unwrap(),
        remote: "10.213.77.2:40000".parse().unwrap(),
    }
}

fn flow_events() -> Vec<FlowEvent> {
    let mut table =
        crate::flows::FlowTable::new(Arc::new(CountingIdentity::new()), Limits::default()).unwrap();
    let observation = crate::flows::Observation {
        key: key(),
        direction: crate::flows::Direction::ClientToServer,
        service_id: "svc".into(),
        tcp_flags: crate::flows::TCP_FLAG_SYN,
        seq: 1000,
        payload: Arc::from(&[][..]),
        payload_len: 0,
        truncated_bytes: 0,
        timestamp_ns: 1_000_000_000,
        opaque: false,
    };
    let mut events = table.observe(observation);
    events.extend(table.observe(crate::flows::Observation {
        key: key(),
        direction: crate::flows::Direction::ClientToServer,
        service_id: "svc".into(),
        tcp_flags: crate::flows::TCP_FLAG_ACK,
        seq: 1001,
        payload: Arc::from(&b"PING"[..]),
        payload_len: 4,
        truncated_bytes: 0,
        timestamp_ns: 1_001_000_000,
        opaque: false,
    }));
    events
}

async fn wait_durable(spool: &CaptureSpool, at_least: u64) -> Vec<v1::EventBatch> {
    for _ in 0..200 {
        if spool.status().durable_seq >= at_least {
            return spool.replay(spool.epoch(), 0, 16).await.unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!(
        "spool did not become durable at {at_least}; status={:?}",
        spool.status()
    );
}

#[tokio::test]
async fn publish_admits_every_ordered_event_to_the_durable_spool() {
    let (directory, spool) = temp_spool("admit");
    let mirror = Recorder::new(MirrorEnqueue::Queued);
    let pipeline = pipeline("admit", mirror.clone(), spool.clone());
    let events = flow_events();
    let report = pipeline.publish(&events, 1_765_000_000_000);
    assert_eq!(report.events, events.len());
    assert_eq!(report.admitted, events.len());
    let batches = wait_durable(&spool, events.len() as u64).await;
    let delivered: Vec<v1::Event> = batches.into_iter().flat_map(|b| b.events).collect();
    assert!(delivered.len() >= events.len());
    // Durable copies never keep a producer-side sequence; the writer owns it.
    assert!(delivered.iter().all(|event| event.capture_sequence > 0));
    // Every durable event carries the stable source epoch.
    assert!(
        delivered
            .iter()
            .all(|event| event.spool_epoch_id == spool.epoch())
    );
    // FlowOpened is delivered before the message that follows it.
    let opened = delivered
        .iter()
        .position(|event| matches!(event.payload, Some(v1::event::Payload::FlowOpened(_))));
    let message = delivered
        .iter()
        .position(|event| matches!(event.payload, Some(v1::event::Payload::Capture(_))));
    assert!(opened.is_some() && message.is_some());
    assert!(opened.unwrap() < message.unwrap());
    assert_eq!(pipeline.stats().admitted, events.len() as u64);
    assert_eq!(mirror.count(), 1, "only the payload-bearing event mirrors");
    std::fs::remove_dir_all(directory).ok();
}

#[tokio::test]
async fn event_ids_are_stable_across_replay() {
    let (directory, spool) = temp_spool("replay");
    let pipeline = pipeline("replay", Arc::new(NullMirror), spool.clone());
    let events = flow_events();
    pipeline.publish(&events, 1_765_000_000_000);
    let first = wait_durable(&spool, events.len() as u64).await;
    let second = spool.replay(spool.epoch(), 0, 16).await.unwrap();
    let ids: Vec<String> = first
        .iter()
        .flat_map(|batch| batch.events.iter())
        .map(|event| event.event_id.clone())
        .collect();
    let replay: Vec<String> = second
        .into_iter()
        .flat_map(|batch| batch.events)
        .map(|event| event.event_id)
        .collect();
    assert_eq!(ids, replay);
    std::fs::remove_dir_all(directory).ok();
}

#[tokio::test]
async fn mirror_failure_never_blocks_or_changes_durable_capture() {
    let (directory, spool) = temp_spool("mirror-fail");
    let mirror = Recorder::new(MirrorEnqueue::Dropped);
    let pipeline = pipeline("mirror-fail", mirror.clone(), spool.clone());
    let events = flow_events();
    let report = pipeline.publish(&events, 1_765_000_000_000);
    assert_eq!(report.admitted, events.len());
    wait_durable(&spool, events.len() as u64).await;
    assert_eq!(pipeline.stats().mirror_dropped, 1);
    assert_eq!(mirror.count(), 1);
    std::fs::remove_dir_all(directory).ok();
}

#[tokio::test]
async fn history_serves_the_first_small_ping_after_commit() {
    let (directory, spool) = temp_spool("history");
    let pipeline = pipeline("history", Arc::new(NullMirror), spool.clone());
    let events = flow_events();
    pipeline.publish(&events, 1_765_000_000_000);
    wait_durable(&spool, events.len() as u64).await;
    // Read the message id from the durable stream itself, not from a guess.
    let batches = spool.replay(spool.epoch(), 0, 16).await.unwrap();
    let (flow_id, message_id) = batches
        .iter()
        .flat_map(|batch| batch.events.iter())
        .find_map(|event| match &event.payload {
            Some(v1::event::Payload::Capture(capture)) => {
                Some((capture.flow_id.clone(), capture.message_id.clone()))
            }
            _ => None,
        })
        .expect("capture message");
    let outcome = pipeline.read_sample(&message_id, 4096, 1_765_000_000_000);
    match outcome {
        crate::history::ReadOutcome::Found { preview, .. } => {
            assert_eq!(&*preview, b"PING");
        }
        other => panic!("expected found, got {other:?}"),
    }
    // ACK is diagnostic only and never erases the preview Core may still show.
    pipeline.acknowledge(9);
    assert!(matches!(
        pipeline.read_sample(&message_id, 4096, 1_765_000_000_000 + 1),
        crate::history::ReadOutcome::Found { .. }
    ));
    assert_eq!(pipeline.history_stats().acked_through, 9);
    assert!(!flow_id.is_empty());
    std::fs::remove_dir_all(directory).ok();
}

#[tokio::test]
async fn a_full_admission_queue_is_counted_not_hidden() {
    // A tiny test channel is not exposed by the public spool API, so this test
    // proves the observable invariant: repeated publication either becomes
    // durable or is counted in exactly one loss bucket.
    let (directory, spool) = temp_spool("admission-loss");
    let pipeline = pipeline("admission-loss", Arc::new(NullMirror), spool.clone());
    let events = flow_events();
    for _ in 0..16 {
        pipeline.publish(&events, 1_765_000_000_000);
    }
    let stats = pipeline.stats();
    let attempted = 16 * events.len() as u64;
    assert_eq!(
        stats.admitted
            + stats.oversize
            + stats.queued_full
            + stats.admission_busy
            + stats.quota_full
            + stats.dropped_flow_events,
        attempted,
        "every attempt is accounted for"
    );
    std::fs::remove_dir_all(directory).ok();
}

/// Fix (a) at the pipeline seam: account-lock contention is a lost event with
/// its own reason, never a queue overflow.
#[tokio::test]
async fn account_contention_is_counted_as_busy_not_as_a_queue_overflow() {
    let (directory, spool) = temp_spool("admission-busy");
    let pipeline = pipeline("admission-busy", Arc::new(NullMirror), spool.clone());
    let events = flow_events();
    {
        // Hold the byte account for the whole publish pass, so every attempt
        // takes the bounded `try_lock` early return.
        let _held = spool.lock_account_for_test();
        let report = pipeline.publish(&events, 1_765_000_000_000);
        assert_eq!(report.admitted, 0, "no event may be admitted while busy");
    }
    let stats = pipeline.stats();
    assert_eq!(stats.admission_busy, events.len() as u64);
    assert_eq!(stats.queued_full, 0, "contention is not queue overflow");
    assert_eq!(
        stats.dropped_admission,
        events.len() as u64,
        "a busy refusal is still a lost, counted event"
    );
    std::fs::remove_dir_all(directory).ok();
}

#[test]
fn flow_coverage_aggregates_the_worst_direction() {
    assert_eq!(
        flow_coverage([Coverage::CompleteForScope, Coverage::CompleteForScope]),
        Coverage::CompleteForScope
    );
    assert_eq!(
        flow_coverage([Coverage::CompleteForScope, Coverage::Partial]),
        Coverage::Partial
    );
    assert_eq!(
        flow_coverage([Coverage::Partial, Coverage::Gap]),
        Coverage::Gap
    );
}
