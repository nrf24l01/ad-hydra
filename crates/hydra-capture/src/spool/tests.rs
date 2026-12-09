//! Behavioural tests for the durable capture spool.
//!
//! These are written as unit tests inside the module so they also run when the
//! module is included by `tests/capture_spool.rs` (the integration owner adds
//! the one-line `pub mod capture_spool;` export).

use super::{
    CaptureSpool, CaptureSpoolConfig, SpoolObservation, SpoolObserver, SpoolStage,
    admission::QUEUE_BYTES,
    format::SEGMENT_MAX,
    offsets::record_offsets,
    state::{Gate, RangeState},
};
use hydra_wire::v1::{self, event::Payload};
use std::sync::Mutex;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

fn temp_config(quota: u64) -> (PathBuf, CaptureSpoolConfig) {
    let path = std::env::temp_dir().join(format!("hydra-capture-spool-{}", uuid::Uuid::new_v4()));
    (
        path.clone(),
        CaptureSpoolConfig {
            path,
            quota_bytes: quota,
        },
    )
}

fn event(service: &str, state: i32, payload: usize) -> v1::Event {
    v1::Event {
        event_id: uuid::Uuid::new_v4().to_string(),
        occurred_at: Some(prost_types::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        }),
        service_id: service.to_owned(),
        flow_id: "flow-1".to_owned(),
        payload: Some(Payload::Capture(v1::CaptureMessage {
            message_id: uuid::Uuid::new_v4().to_string(),
            state,
            revision: 1,
            preview: vec![b'x'; payload],
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn final_event(service: &str, event_id: &str) -> v1::Event {
    v1::Event {
        event_id: event_id.to_owned(),
        occurred_at: Some(prost_types::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        }),
        service_id: service.to_owned(),
        flow_id: "flow-1".to_owned(),
        payload: Some(Payload::Capture(v1::CaptureMessage {
            message_id: "message-1".to_owned(),
            state: 4,
            revision: 7,
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn cleanup(path: &Path) {
    let _ = std::fs::remove_dir_all(path);
    if let Some(parent) = path.parent() {
        let prefix = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        if let Ok(entries) = std::fs::read_dir(parent) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name
                    .to_string_lossy()
                    .starts_with(&format!("{prefix}.quarantine-"))
                {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
    }
}

/// Releases a paused writer exactly once, including on panic.
///
/// Opening is non-blocking, so a panicking test still unblocks the writer and
/// `CaptureSpool::drop` can join it instead of hanging the suite.
struct Release {
    gate: Arc<Gate>,
    released: bool,
}

impl Release {
    fn release(&mut self) {
        if !self.released {
            self.released = true;
            self.gate.open();
        }
    }
}

impl Drop for Release {
    fn drop(&mut self) {
        self.release();
    }
}

/// Bounded condition wait on observable spool state.
///
/// Replaces timing assumptions (sleeps, "the writer must have finished by now")
/// with a poll of a state the writer publishes. Fails with the supplied message
/// and the observed status on timeout, so a regression is a clear failure rather
/// than a hang or an unexplained flake.
fn wait_until(
    spool: &CaptureSpool,
    what: &str,
    deadline: Duration,
    mut ready: impl FnMut(&CaptureSpool) -> bool,
) {
    let end = std::time::Instant::now() + deadline;
    while !ready(spool) {
        if std::time::Instant::now() >= end {
            let status = spool.status();
            panic!(
                "timed out waiting for {what}: {status:?} loss={:?}",
                spool.loss()
            );
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn replay_sequences(batches: &[v1::EventBatch]) -> Vec<u64> {
    batches
        .iter()
        .flat_map(|batch| batch.events.iter())
        .map(|event| event.capture_sequence)
        .collect()
}

#[test]
fn sequence_is_assigned_only_on_append() {
    let (path, config) = temp_config(1024 * 1024);
    let gate = Arc::new(Gate::new());
    let spool = CaptureSpool::open_paused(&config, gate.clone()).unwrap();
    // Declared after `spool` so the guard drops (and releases the writer) first.
    let mut release = Release {
        gate: gate.clone(),
        released: false,
    };
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    assert_eq!(
        spool.try_admit(event("svc", 3, 70_000)),
        super::AdmissionOutcome::Oversize
    );
    // The writer is paused: admission assigned no sequence.
    assert_eq!(spool.status().durable_seq, 0);
    assert_eq!(spool.loss().admission_oversize, 1);
    release.release();
    spool.flush_for_test();
    // Only the admitted record consumed a sequence.
    assert_eq!(spool.status().durable_seq, 1);
    drop(spool);
    cleanup(&path);
}

/// One recorded observer call: stage, flow id, direction, ordinal, sequence,
/// revision, and the single-clock instant at which it was observed.
type RecordedObservation = (SpoolStage, String, u32, u64, u64, u64, Instant);

/// Captures observer calls so ordering can be asserted without a tracer.
#[derive(Default)]
struct Recorder {
    seen: Mutex<Vec<RecordedObservation>>,
}

impl Recorder {
    fn snapshot(&self) -> Vec<RecordedObservation> {
        self.seen.lock().unwrap().clone()
    }
}

impl SpoolObserver for Recorder {
    fn wants(&self, _flow_id: &str) -> bool {
        true
    }

    fn observe(&self, observation: SpoolObservation<'_>) {
        // One process-wide monotonic clock: the attempt and return brackets are
        // directly comparable, and a writer callback can be interleaved between
        // them without inventing a negative duration.
        let at = Instant::now();
        self.seen.lock().unwrap().push((
            observation.stage,
            observation.flow_id.to_owned(),
            observation.direction as u32,
            observation.ordinal,
            observation.sequence,
            observation.revision,
            at,
        ));
    }
}

#[test]
fn a_default_spool_installs_no_observer() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    // Default-off: nothing is composed, so the durable path has no observer to call.
    assert!(spool.observer.is_none());
    drop(spool);
    cleanup(&path);
}

#[test]
fn an_observer_sees_attempt_then_admission_then_assignment_then_durability() {
    let (path, config) = temp_config(1024 * 1024);
    let recorder = Arc::new(Recorder::default());
    let spool = CaptureSpool::open_with_observer(&config, recorder.clone()).unwrap();

    let mut admitted = event("svc", 4, 32);
    admitted.flow_id = "flow-observed".to_owned();
    if let Some(Payload::Capture(message)) = admitted.payload.as_mut() {
        message.direction = 2;
        message.ordinal = 7;
        message.generation = 4096;
    }
    assert_eq!(spool.try_admit(admitted), super::AdmissionOutcome::Admitted);

    wait_until(&spool, "durable", Duration::from_secs(5), |spool| {
        spool.status().durable_seq >= 1
    });

    let seen = recorder.snapshot();
    let stages: Vec<SpoolStage> = seen.iter().map(|(stage, ..)| *stage).collect();
    // The writer races the relay thread, so `Assigned` (and even `Durable`) can
    // be observed before the post-send `Admitted` callback. The attempt is
    // always first, admission is observed exactly once, and assignment precedes
    // durability. No refused stage is present.
    assert_eq!(
        stages.first(),
        Some(&SpoolStage::AdmitAttempt),
        "{stages:?}"
    );
    for expected in [
        SpoolStage::Admitted,
        SpoolStage::Assigned,
        SpoolStage::Durable,
    ] {
        assert_eq!(
            stages.iter().filter(|stage| **stage == expected).count(),
            1,
            "{expected:?} must be observed exactly once: {stages:?}"
        );
    }
    assert!(
        !stages.contains(&SpoolStage::Dropped),
        "an admitted event must not be reported dropped: {stages:?}"
    );
    let position = |stage: SpoolStage| stages.iter().position(|item| *item == stage).unwrap();
    assert!(
        position(SpoolStage::AdmitAttempt) < position(SpoolStage::Admitted),
        "{stages:?}"
    );
    assert!(
        position(SpoolStage::AdmitAttempt) < position(SpoolStage::Assigned),
        "{stages:?}"
    );
    assert!(
        position(SpoolStage::Assigned) < position(SpoolStage::Durable),
        "{stages:?}"
    );
    // Timestamp bounds on one clock. `AdmitAttempt` is before the send, so it is
    // never later than admission, assignment or durability. Assignment is before
    // durability. `Admitted` is a post-send callback and may legitimately be
    // observed after `Assigned`/`Durable`; that race is accepted, and queue wait
    // must be taken from `AdmitAttempt..Admitted`, never `Assigned - Admitted`.
    let at = |stage: SpoolStage| seen[position(stage)].6;
    assert!(
        at(SpoolStage::AdmitAttempt) <= at(SpoolStage::Admitted),
        "{stages:?}"
    );
    assert!(
        at(SpoolStage::AdmitAttempt) <= at(SpoolStage::Assigned),
        "{stages:?}"
    );
    assert!(
        at(SpoolStage::Assigned) <= at(SpoolStage::Durable),
        "{stages:?}"
    );
    for (stage, flow, direction, ordinal, sequence, _revision, _at) in seen {
        assert_eq!(flow, "flow-observed");
        assert_eq!(direction, 2);
        assert_eq!(ordinal, 7);
        match stage {
            // Attempt and admission are before any sequence exists.
            SpoolStage::AdmitAttempt | SpoolStage::Admitted => assert_eq!(sequence, 0),
            // Assignment and durability label the same durable position.
            SpoolStage::Assigned | SpoolStage::Durable => assert_eq!(sequence, 1),
            SpoolStage::Dropped => panic!("an admitted event must not be reported dropped"),
        }
    }

    drop(spool);
    cleanup(&path);
}

#[test]
fn an_oversized_event_is_attempted_then_dropped_without_a_sequence() {
    let (path, config) = temp_config(1024 * 1024);
    let recorder = Arc::new(Recorder::default());
    let spool = CaptureSpool::open_with_observer(&config, recorder.clone()).unwrap();

    assert_eq!(
        spool.try_admit(event("svc", 3, 70_000)),
        super::AdmissionOutcome::Oversize
    );
    let seen = recorder.snapshot();
    let stages: Vec<SpoolStage> = seen.iter().map(|(stage, ..)| *stage).collect();
    assert_eq!(
        stages,
        vec![SpoolStage::AdmitAttempt, SpoolStage::Dropped],
        "an oversize attempt must never be reported admitted: {seen:?}"
    );
    assert_eq!(seen[1].4, 0, "a refused event consumes no sequence");

    drop(spool);
    cleanup(&path);
}

#[test]
fn a_post_reservation_send_failure_is_attempt_then_drop_never_admitted() {
    let (path, config) = temp_config(1024 * 1024);
    let gate = Arc::new(Gate::new());
    let recorder = Arc::new(Recorder::default());
    // A one-slot channel with a parked writer: the account (4096-event bound)
    // still admits the second event, so its real `try_send` fails `Full` after
    // the reservation, exactly the production race this test must cover.
    let spool = CaptureSpool::open_paused_with_observer(&config, gate.clone(), recorder.clone(), 1)
        .unwrap();
    // Declared after `spool` so the guard drops (and releases the writer) first.
    let mut release = Release {
        gate: gate.clone(),
        released: false,
    };

    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::QueueFull
    );

    let seen = recorder.snapshot();
    let stages: Vec<SpoolStage> = seen.iter().map(|(stage, ..)| *stage).collect();
    assert_eq!(
        stages,
        vec![
            SpoolStage::AdmitAttempt,
            SpoolStage::Admitted,
            SpoolStage::AdmitAttempt,
            SpoolStage::Dropped,
        ],
        "the refused post-reservation send must never be observed as admitted: {seen:?}"
    );
    assert_eq!(
        stages
            .iter()
            .filter(|stage| **stage == SpoolStage::Admitted)
            .count(),
        1,
        "only the successful send may be admitted: {seen:?}"
    );
    // The writer is still parked, so neither event has a sequence yet.
    assert_eq!(spool.status().durable_seq, 0);

    release.release();
    wait_until(&spool, "durable", Duration::from_secs(5), |spool| {
        spool.status().durable_seq >= 1
    });
    let seen = recorder.snapshot();
    assert_eq!(
        seen.iter()
            .filter(|(stage, ..)| *stage == SpoolStage::Assigned)
            .count(),
        1,
        "only the first event may be assigned: {seen:?}"
    );
    assert_eq!(
        seen.iter()
            .filter(|(stage, ..)| *stage == SpoolStage::Durable)
            .count(),
        1,
        "only the first event may become durable: {seen:?}"
    );

    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn replay_then_tail_has_no_handoff_gap() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..10 {
        assert_eq!(
            spool.try_admit(event("svc", 3, 32)),
            super::AdmissionOutcome::Admitted
        );
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    let first = spool.replay(&epoch, 0, 256).await.unwrap();
    assert_eq!(replay_sequences(&first), (1..=10).collect::<Vec<_>>());

    // Tail from the replay boundary sees exactly the new record, not a repeat.
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    spool.flush_for_test();
    let next = spool.tail(&epoch, 10, 256).await.unwrap();
    assert_eq!(replay_sequences(&next), vec![11]);
    let empty = spool.tail(&epoch, 11, 256).await.unwrap();
    assert!(empty.is_empty());

    // Replaying the whole stream again returns each sequence exactly once.
    let all = spool.replay(&epoch, 0, 256).await.unwrap();
    assert_eq!(replay_sequences(&all), (1..=11).collect::<Vec<_>>());
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn spool_full_keeps_unacked_and_counts() {
    let (path, config) = temp_config(16 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    let mut admitted = 0;
    loop {
        match spool.try_admit(event("svc", 3, 512)) {
            super::AdmissionOutcome::Admitted => {
                admitted += 1;
                spool.flush_for_test();
            }
            super::AdmissionOutcome::QuotaFull => break,
            other => panic!("unexpected admission: {other:?}"),
        }
        assert!(admitted < 10_000);
    }
    assert!(admitted > 0);
    assert!(spool.loss().spool_full > 0);
    assert!(spool.status().degraded);
    assert_eq!(spool.status().durable_seq, admitted);
    let epoch = spool.epoch().to_owned();
    let batches = spool.replay(&epoch, 0, 256).await.unwrap();
    assert_eq!(replay_sequences(&batches).len() as u64, admitted);
    // Unacked data is still replayable, and ACK frees the budget.
    spool.ack(&epoch, admitted).await.unwrap();
    assert_eq!(
        spool.try_admit(event("svc", 3, 512)),
        super::AdmissionOutcome::Admitted
    );
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn replayed_final_is_idempotent() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    let event_id = uuid::Uuid::new_v4().to_string();
    assert_eq!(
        spool.try_admit(final_event("svc", &event_id)),
        super::AdmissionOutcome::Admitted
    );
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    let first = spool.replay(&epoch, 0, 16).await.unwrap();
    let second = spool.replay(&epoch, 0, 16).await.unwrap();
    assert_eq!(first, second);
    let event = &first[0].events[0];
    assert_eq!(event.event_id, event_id);
    let Some(Payload::Capture(message)) = &event.payload else {
        panic!("expected a capture payload");
    };
    assert_eq!(message.revision, 7);
    assert_eq!(event.capture_sequence, 1);
    assert_eq!(spool.status().durable_seq, 1);
    drop(spool);
    cleanup(&path);
}

#[test]
fn queue_full_and_priority_reserve() {
    let (path, config) = temp_config(64 * 1024 * 1024);
    let gate = Arc::new(Gate::new());
    let spool = CaptureSpool::open_paused(&config, gate.clone()).unwrap();
    // Declared after `spool` so the guard drops (and releases the writer) first.
    let mut release = Release {
        gate: gate.clone(),
        released: false,
    };
    let low = event("svc", 3, 8 * 1024);
    let mut admitted = 0u32;
    for _ in 0..10_000 {
        match spool.try_admit(low.clone()) {
            super::AdmissionOutcome::Admitted => admitted += 1,
            // Progress is dropped first: either the byte budget or the
            // lifecycle reserve refuses it, and it never waits.
            super::AdmissionOutcome::QueueFull
            | super::AdmissionOutcome::QuotaFull
            | super::AdmissionOutcome::Busy => break,
            other => panic!("unexpected admission: {other:?}"),
        }
    }
    assert!(admitted > 0);
    let loss = spool.loss();
    assert!(
        loss.admission_budget > 0 || loss.admission_queue_full > 0,
        "a rejected progress event must be counted: {loss:?}"
    );
    // The 25 % reserve is still available to terminal events.
    assert_eq!(
        spool.try_admit(final_event("svc", &uuid::Uuid::new_v4().to_string())),
        super::AdmissionOutcome::Admitted
    );
    release.release();
    drop(spool);
    cleanup(&path);
}

/// Fix (a): account-mutex contention and a real bounded-queue overflow are two
/// different losses and must never share one name.
#[test]
fn account_contention_is_busy_while_a_full_queue_is_queue_full() {
    // 1. Contention: the byte account is held for the whole attempt, so
    //    admission takes its bounded `try_lock` early return instead of waiting
    //    for the writer. The event is still lost and still counted.
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    {
        let _held = spool.lock_account_for_test();
        assert_eq!(
            spool.try_admit(event("svc", 3, 32)),
            super::AdmissionOutcome::Busy,
            "a held account is contention, not queue overflow"
        );
    }
    let loss = spool.loss();
    assert_eq!(loss.admission_busy, 1, "{loss:?}");
    assert_eq!(loss.admission_queue_full, 0, "{loss:?}");
    drop(spool);
    cleanup(&path);

    // 2. Real overflow: the bounded in-memory channel is full while the account
    //    still admits, so the reservation is rolled back and counted as a queue
    //    overflow — the only case that may use that name.
    let (path, config) = temp_config(1024 * 1024);
    let gate = Arc::new(Gate::new());
    let recorder = Arc::new(Recorder::default());
    let spool =
        CaptureSpool::open_paused_with_observer(&config, gate.clone(), recorder, 1).unwrap();
    // Declared after `spool` so the guard drops (and releases the writer) first.
    let mut release = Release {
        gate: gate.clone(),
        released: false,
    };
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::QueueFull
    );
    let loss = spool.loss();
    assert_eq!(loss.admission_queue_full, 1, "{loss:?}");
    assert_eq!(loss.admission_busy, 0, "{loss:?}");
    release.release();
    drop(spool);
    cleanup(&path);
}

#[test]
fn one_service_cannot_consume_the_whole_admission_budget() {
    let (path, config) = temp_config(64 * 1024 * 1024);
    let gate = Arc::new(Gate::new());
    let spool = CaptureSpool::open_paused(&config, gate.clone()).unwrap();
    // Declared after `spool` so the guard drops (and releases the writer) first.
    let mut release = Release {
        gate: gate.clone(),
        released: false,
    };
    // Both services are observed, so each gets half the low-priority budget.
    assert_eq!(
        spool.try_admit(event("other", 3, 8 * 1024)),
        super::AdmissionOutcome::Admitted
    );
    let hot = event("hot", 3, 8 * 1024);
    let mut stop = None;
    for _ in 0..10_000 {
        if let super::AdmissionOutcome::QuotaFull = spool.try_admit(hot.clone()) {
            stop = Some(());
            break;
        }
    }
    assert!(stop.is_some(), "the hot service must hit its fair share");
    assert!(spool.loss().admission_budget > 0);
    // The quiet service can still admit while the hot one is throttled.
    assert_eq!(
        spool.try_admit(event("other", 3, 8 * 1024)),
        super::AdmissionOutcome::Admitted
    );
    release.release();
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn ack_trims_and_survives_restart() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..5 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    assert_eq!(spool.ack(&epoch, 3).await.unwrap(), 3);
    assert_eq!(spool.earliest_seq(), 4);
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        vec![4, 5]
    );
    drop(spool);

    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.epoch(), epoch);
    assert_eq!(spool.status().acked_floor, 3);
    assert_eq!(spool.status().durable_seq, 5);
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        vec![4, 5]
    );
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    assert_eq!(spool.status().durable_seq, 6);
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn acking_everything_trims_the_current_segment() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..3 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    spool.ack(&epoch, 3).await.unwrap();
    assert_eq!(spool.status().bytes, 0);
    assert!(spool.replay(&epoch, 0, 256).await.unwrap().is_empty());
    assert_eq!(spool.earliest_seq(), 4);
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    assert_eq!(spool.status().durable_seq, 4);
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn failed_ack_write_preserves_records() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    // A directory at the temporary state path makes the atomic replace fail.
    std::fs::create_dir(path.join("state.json.tmp")).unwrap();
    assert!(spool.ack(&epoch, 1).await.is_err());
    assert_eq!(spool.status().acked_floor, 0);
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        vec![1]
    );
    std::fs::remove_dir(path.join("state.json.tmp")).unwrap();
    assert_eq!(spool.ack(&epoch, 1).await.unwrap(), 1);
    drop(spool);

    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.status().acked_floor, 1);
    assert!(spool.replay(&epoch, 0, 256).await.unwrap().is_empty());
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn torn_tail_truncates_and_never_reuses_sequences() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..5 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    drop(spool);

    // Cut the last record's CRC: the record is no longer durable.
    let segment = std::fs::read_dir(path.join("segments"))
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

    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.epoch(), epoch);
    assert_eq!(spool.status().durable_seq, 4);
    assert!(spool.loss().spool_tail_truncated > 0);
    assert_eq!(spool.range_state(5, 5), RangeState::Lost);
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        vec![1, 2, 3, 4]
    );

    // The lost sequence is never reused; the next record is 6.
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    spool.flush_for_test();
    assert_eq!(spool.status().durable_seq, 6);
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        vec![1, 2, 3, 4, 6]
    );
    drop(spool);

    // The authoritative hole survives a restart.
    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.range_state(5, 5), RangeState::Lost);
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn corrupt_state_keeps_all_records_unacked() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..3 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    drop(spool);

    std::fs::write(path.join("state.json"), b"not json").unwrap();
    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.epoch(), epoch);
    assert_eq!(spool.loss().spool_state_missing, 1);
    assert_eq!(spool.status().acked_floor, 0);
    assert_eq!(spool.status().durable_seq, 3);
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        vec![1, 2, 3]
    );
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn recovery_adopts_records_above_the_state_watermark() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..3 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    drop(spool);

    // Simulate a crash after the segment fsync but before the state rename.
    let state_path = path.join("state.json");
    let mut state = super::format::load_state(&state_path).unwrap().unwrap();
    state.durable_seq = 1;
    state.resolved_through = 1;
    state.next_seq = 2;
    super::format::save_state(&path, &state).unwrap();

    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.epoch(), epoch);
    assert_eq!(spool.status().durable_seq, 3);
    assert_eq!(spool.loss().spool_tail_truncated, 0);
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    assert_eq!(spool.status().durable_seq, 4);
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn path_mismatch_refuses_to_mix_directories() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    drop(spool);

    // Re-save a *trusted* state (valid checksum) that names another directory.
    let state_path = path.join("state.json");
    let mut state = super::format::load_state(&state_path).unwrap().unwrap();
    state.spool_path = "/tmp/another-spool".into();
    super::format::save_state(&path, &state).unwrap();
    assert!(CaptureSpool::open(&config).is_err());
    cleanup(&path);
}

#[tokio::test]
async fn corrupt_epoch_quarantines_and_starts_a_new_epoch() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    let old_epoch = spool.epoch().to_owned();
    drop(spool);

    std::fs::write(path.join("epoch"), b"not-a-uuid").unwrap();
    let spool = CaptureSpool::open(&config).unwrap();
    assert_ne!(spool.epoch(), old_epoch);
    assert_eq!(spool.loss().spool_reset, 1);
    assert_eq!(spool.status().durable_seq, 0);
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn physical_disk_is_bounded_by_quota_plus_one_segment() {
    let (path, config) = temp_config(32 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    let mut admitted = 0;
    loop {
        match spool.try_admit(event("svc", 3, 700)) {
            super::AdmissionOutcome::Admitted => {
                admitted += 1;
                spool.flush_for_test();
            }
            super::AdmissionOutcome::QuotaFull => break,
            other => panic!("unexpected admission: {other:?}"),
        }
        assert!(admitted < 10_000);
    }
    let bytes = directory_bytes(&path);
    let bound = config.quota_bytes
        + SEGMENT_MAX
        + super::format::EVENT_ENCODED_MAX as u64
        + super::format::RECORD_OVERHEAD as u64
        + 4096;
    assert!(bytes <= bound, "spool used {bytes} bytes, bound {bound}");
    drop(spool);
    cleanup(&path);
}

fn directory_bytes(path: &Path) -> u64 {
    let mut total = 0;
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let metadata = entry.metadata().unwrap();
        if metadata.is_dir() {
            total += directory_bytes(&entry.path());
        } else {
            total += metadata.len();
        }
    }
    total
}

#[tokio::test]
async fn wrong_epoch_replays_from_earliest_and_ack_is_strict() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..2 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    assert!(spool.ack("wrong-epoch", 1).await.is_err());
    assert!(spool.ack(&epoch, 3).await.is_err());
    let batches = spool.replay("wrong-epoch", 999, 256).await.unwrap();
    assert_eq!(replay_sequences(&batches), vec![1, 2]);
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn dropping_the_spool_flushes_accepted_events() {
    let (path, config) = temp_config(1024 * 1024);
    let epoch;
    {
        let spool = CaptureSpool::open(&config).unwrap();
        epoch = spool.epoch().to_owned();
        for _ in 0..3 {
            spool.try_admit(event("svc", 3, 32));
        }
        // No flush: Drop must drain the accepted queue and fsync.
    }
    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.epoch(), epoch);
    assert_eq!(spool.status().durable_seq, 3);
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        vec![1, 2, 3]
    );
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn status_path_hash_is_sha256_of_the_canonical_path() {
    use sha2::{Digest, Sha256};
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    let canonical = path.canonicalize().unwrap();
    let digest = Sha256::digest(canonical.as_os_str().as_encoded_bytes());
    let expected: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(spool.status().path_hash, expected);
    assert_eq!(spool.status().path_hash.len(), 64);
    drop(spool);
    cleanup(&path);
}

#[test]
fn queue_byte_bound_is_bounded() {
    // A sanity check on the documented admission bound, not a timing test.
    assert_eq!(QUEUE_BYTES, 4 * 1024 * 1024);
    let _ = Duration::from_millis(1);
}

#[tokio::test]
async fn a_failed_commit_never_advances_the_durable_fence() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    assert_eq!(spool.status().durable_seq, 1);

    // A directory where the state temp file must be created fails the commit
    // after the segment write; nothing may become durable or consume a sequence.
    std::fs::create_dir(path.join("state.json.tmp")).unwrap();
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    spool.wake_for_test();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while spool.loss().spool_write_error == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(spool.loss().spool_write_error, 1);
    assert_eq!(spool.status().durable_seq, 1);
    assert!(spool.status().degraded);
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        vec![1]
    );
    std::fs::remove_dir(path.join("state.json.tmp")).unwrap();

    // The rolled-back sequence is reused, so the stream stays contiguous.
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    spool.flush_for_test();
    assert_eq!(spool.status().durable_seq, 2);
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        vec![1, 2]
    );
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn a_state_write_failure_emits_assigned_but_never_durable() {
    let (path, config) = temp_config(1024 * 1024);
    let recorder = Arc::new(Recorder::default());
    let spool = CaptureSpool::open_with_observer(&config, recorder.clone()).unwrap();
    // Sequence 1 commits normally, so the observer has a real durable baseline.
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    assert_eq!(spool.status().durable_seq, 1);

    // Force `save_state` to fail after the segment append. The batch must be
    // rolled back and must never be labelled `Durable`, even though the writer
    // already observed `Assigned` for it.
    std::fs::create_dir(path.join("state.json.tmp")).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.wake_for_test();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while spool.loss().spool_write_error == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(spool.loss().spool_write_error, 1);
    assert_eq!(spool.status().durable_seq, 1);

    let seen = recorder.snapshot();
    let durable: Vec<u64> = seen
        .iter()
        .filter(|(stage, ..)| *stage == SpoolStage::Durable)
        .map(|(.., sequence, _revision, _at)| *sequence)
        .collect();
    assert_eq!(
        durable,
        vec![1],
        "a failed save_state must never emit Durable: {seen:?}"
    );
    let assigned: Vec<u64> = seen
        .iter()
        .filter(|(stage, ..)| *stage == SpoolStage::Assigned)
        .map(|(.., sequence, _revision, _at)| *sequence)
        .collect();
    assert!(
        assigned.contains(&2),
        "the writer assigned sequence 2 before the state write failed: {seen:?}"
    );

    std::fs::remove_dir(path.join("state.json.tmp")).unwrap();
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn rotation_replays_across_segments_and_trim_deletes_acked_files() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    // SEGMENT_MAX is 64 KiB under test; ~1 KiB records force several segments.
    for _ in 0..200 {
        assert_eq!(
            spool.try_admit(event("svc", 3, 900)),
            super::AdmissionOutcome::Admitted
        );
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    assert_eq!(spool.status().durable_seq, 200);
    let segments = std::fs::read_dir(path.join("segments")).unwrap().count();
    assert!(segments > 1, "expected rotation, saw {segments} segment(s)");
    let all = replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap());
    assert_eq!(all, (1..=200).collect::<Vec<_>>());

    // ACK a middle range: only fully acked files are removed.
    spool.ack(&epoch, 120).await.unwrap();
    let remaining = std::fs::read_dir(path.join("segments")).unwrap().count();
    assert!(remaining < segments);
    assert_eq!(spool.earliest_seq(), 121);
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        (121..=200).collect::<Vec<_>>()
    );
    drop(spool);

    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.earliest_seq(), 121);
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        (121..=200).collect::<Vec<_>>()
    );
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn a_corrupt_middle_record_truncates_the_tail_and_proves_the_gap() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..6 {
        spool.try_admit(event("svc", 3, 200));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    drop(spool);

    let segment = std::fs::read_dir(path.join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&segment).unwrap();
    // Flip a bit inside the fourth record's body, well past the third record.
    let mut corrupted = bytes.clone();
    let third = 3 * (super::format::RECORD_OVERHEAD + 220);
    let index = (third + 8).min(corrupted.len() - 1);
    corrupted[index] ^= 0xff;
    std::fs::write(&segment, &corrupted).unwrap();

    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.epoch(), epoch);
    // A body-level defect is isolated: every record survives, the damaged one is
    // a single proven loss (this used to truncate the whole tail).
    assert_eq!(spool.status().durable_seq, 6);
    assert_eq!(spool.status().corrupt_records, 1);
    assert!(spool.loss().spool_tail_truncated > 0, "the loss is counted");
    let sequences = replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap());
    assert_eq!(
        sequences,
        vec![1, 2, 4, 5, 6],
        "only the damaged record is lost"
    );
    // The lost range is a definitive answer, never inferred from delay.
    assert_eq!(spool.range_state(3, 3), RangeState::Lost);
    assert_eq!(spool.range_state(4, 6), RangeState::Present);
    drop(spool);
    cleanup(&path);
}

#[tokio::test]
async fn replaying_below_the_acked_floor_is_counted_and_clamped() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..4 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    spool.ack(&epoch, 2).await.unwrap();
    let batches = spool.replay(&epoch, 0, 256).await.unwrap();
    assert_eq!(replay_sequences(&batches), vec![3, 4]);
    assert_eq!(spool.loss().late_after_floor, 1);
    assert_eq!(spool.range_state(1, 2), RangeState::Trimmed);
    assert_eq!(spool.range_state(3, 4), RangeState::Present);
    assert_eq!(spool.range_state(5, 6), RangeState::NeverDurable);
    drop(spool);
    cleanup(&path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_producers_never_duplicate_or_gap_a_sequence() {
    let (path, config) = temp_config(8 * 1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    let mut handles = Vec::new();
    for producer in 0..4 {
        let spool = spool.clone();
        handles.push(std::thread::spawn(move || {
            let mut admitted = 0u64;
            for _ in 0..64 {
                if spool.try_admit(event(&format!("svc-{producer}"), 3, 64))
                    == super::AdmissionOutcome::Admitted
                {
                    admitted += 1;
                }
            }
            admitted
        }));
    }
    let mut total = 0u64;
    for handle in handles {
        total += handle.join().unwrap();
    }
    spool.flush_for_test();
    assert_eq!(spool.status().durable_seq, total);
    let epoch = spool.epoch().to_owned();
    let sequences = replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap());
    assert_eq!(sequences.len() as u64, total);
    assert_eq!(sequences, (1..=total).collect::<Vec<_>>());
    drop(spool);
    cleanup(&path);
}

// ---------------------------------------------------------------------------
// Fix round 1 regressions (task-10-review.md C1/I1–I6)
// ---------------------------------------------------------------------------

/// C1: `range_state` must answer a category only for a **uniform** range.
#[tokio::test]
async fn range_state_is_uniform_only_and_never_mixes_categories() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..10 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    assert_eq!(spool.ack(&epoch, 5).await.unwrap(), 5);
    assert_eq!(spool.earliest_seq(), 6);
    assert_eq!(spool.status().durable_seq, 10);

    // Trimmed below the floor, present above it: one category cannot describe it.
    assert_eq!(spool.range_state(3, 8), RangeState::Unknown);
    assert_eq!(spool.range_state(3, 5), RangeState::Trimmed);
    assert_eq!(spool.range_state(6, 8), RangeState::Present);
    // Present up to the watermark, never-durable above it.
    assert_eq!(spool.range_state(9, 12), RangeState::Unknown);
    assert_eq!(spool.range_state(11, 12), RangeState::NeverDurable);
    assert_eq!(spool.range_state(10, 10), RangeState::Present);

    drop(spool);
    cleanup(&path);
}

/// C1: a recovered hole is `Lost` even when it sits below `earliest`, and a range
/// that straddles a hole is `Unknown` rather than `Lost`.
#[tokio::test]
async fn range_state_reports_leading_holes_and_refuses_to_span_them() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..8 {
        spool.try_admit(event("svc", 3, 200));
    }
    spool.flush_for_test();
    drop(spool);

    // Corrupt record 5 so recovery truncates from it: records 1..4 valid,
    // resolved bound 8, hole 5..8.
    let segment = std::fs::read_dir(path.join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&segment).unwrap();
    let mut corrupted = bytes.clone();
    let offsets = record_offsets(&bytes);
    assert_eq!(offsets.len(), 8, "expected 8 valid records");
    let index = offsets[4] + 8;
    corrupted[index] ^= 0xff;
    std::fs::write(&segment, &corrupted).unwrap();

    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.status().durable_seq, 4);
    assert_eq!(spool.status().resolved_through, 8);
    // The hole is above the valid records but below the resolved bound.
    assert_eq!(spool.lost_range_after(0), Some((5, 8)));
    assert_eq!(spool.lost_range_after(4), Some((5, 8)));
    assert_eq!(spool.lost_range_after(8), None);
    assert_eq!(spool.range_state(5, 5), RangeState::Lost);
    assert_eq!(spool.range_state(5, 8), RangeState::Lost);
    // Straddling valid records and the hole is not one category.
    assert_eq!(spool.range_state(3, 6), RangeState::Unknown);
    assert_eq!(spool.range_state(1, 4), RangeState::Present);
    // Above the resolved bound nothing was ever assigned: never "lost".
    assert_eq!(spool.range_state(9, 9), RangeState::NeverDurable);

    drop(spool);
    cleanup(&path);
}

/// I1: re-detecting the same hole on every restart must not consume new slots.
#[tokio::test]
async fn repeated_restarts_do_not_grow_the_hole_list() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..6 {
        spool.try_admit(event("svc", 3, 200));
    }
    spool.flush_for_test();
    drop(spool);

    // Truncate the last record: a permanent hole at 6 that every restart re-finds.
    let segment = std::fs::read_dir(path.join("segments"))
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

    for _ in 0..80 {
        let spool = CaptureSpool::open(&config).unwrap();
        assert_eq!(
            spool.holes_for_test(),
            vec![(6, 6)],
            "holes must not duplicate"
        );
        // A present range still answers Present, i.e. the index did not overflow.
        assert_eq!(spool.range_state(1, 5), RangeState::Present);
        assert_eq!(spool.range_state(6, 6), RangeState::Lost);
        drop(spool);
    }
    cleanup(&path);
}

/// I2: a cursor at 0 on a fully trimmed spool is clamped once, counted once, and
/// does not spin on the writer's control lane.
#[tokio::test]
async fn tail_clamps_a_trimmed_cursor_and_counts_late_once() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..5 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    spool.ack(&epoch, 5).await.unwrap();
    assert_eq!(spool.earliest_seq(), 6);

    let started = std::time::Instant::now();
    let batches = spool.tail(&epoch, 0, 128).await.unwrap();
    let elapsed = started.elapsed();
    assert!(batches.is_empty());
    // One accounting record for the whole call, not one per wait iteration.
    assert_eq!(
        spool.loss().late_after_floor,
        1,
        "late_after_floor must not inflate"
    );
    // It waits (bounded) for new appends instead of returning instantly or spinning.
    assert!(
        elapsed >= Duration::from_millis(150),
        "tail returned after {elapsed:?}; it must wait for a durable append"
    );
    assert!(elapsed < Duration::from_secs(5));

    drop(spool);
    cleanup(&path);
}

/// I3: a brand-new spool is healthy; only a real recovery problem degrades it.
#[tokio::test]
async fn a_fresh_spool_is_not_degraded() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    assert!(!spool.status().degraded, "a fresh spool has nothing wrong");
    assert_eq!(spool.loss().spool_state_missing, 0);
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    assert!(!spool.status().degraded);
    drop(spool);

    // Reopening an intact spool is still healthy.
    let spool = CaptureSpool::open(&config).unwrap();
    assert!(!spool.status().degraded);
    assert_eq!(spool.loss().spool_state_missing, 0);
    drop(spool);
    cleanup(&path);
}

/// I4: an unlink that fails must keep the bytes accounted, so quota cannot be
/// overrun while acked data still occupies the disk.
#[tokio::test]
async fn a_failed_unlink_does_not_free_quota() {
    let (path, config) = temp_config(256 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    // Force several segments (SEGMENT_MAX is 64 KiB under test).
    for _ in 0..200 {
        assert_eq!(
            spool.try_admit(event("svc", 3, 700)),
            super::AdmissionOutcome::Admitted
        );
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    let before = spool.status().bytes;
    assert!(before > 0);

    // Replace the oldest segment with a non-empty directory: unlink now fails
    // with EISDIR regardless of uid, while the file's bytes still occupy disk.
    let mut segments: Vec<std::path::PathBuf> = std::fs::read_dir(path.join("segments"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    segments.sort();
    let victim = segments.first().unwrap().clone();
    let stash = victim.with_extension("stash");
    std::fs::rename(&victim, &stash).unwrap();
    std::fs::create_dir(&victim).unwrap();
    std::fs::write(victim.join("blocker"), b"x").unwrap();

    // ACK everything: the logical floor advances, but the bytes are not freed.
    spool.ack(&epoch, spool.status().durable_seq).await.unwrap();
    assert_eq!(spool.status().acked_floor, spool.status().durable_seq);
    assert!(
        spool.status().bytes > 0,
        "quota was freed for data still on disk ({before} -> 0)"
    );
    // The victim segment's bytes are still accounted, so the bound still holds.
    assert!(spool.status().bytes <= before);
    assert!(spool.status().degraded);

    // Restore the file and drive one more commit: `commit` retries the trim.
    //
    // The retry runs *after* the writer publishes `durable_seq`, so waiting for
    // durability alone is not enough: wait on the observable outcome (the bytes
    // being released), which is exactly what this test asserts. No sleep-based
    // ordering, no weakened assertion.
    std::fs::remove_dir_all(&victim).unwrap();
    std::fs::rename(&stash, &victim).unwrap();
    let stuck = spool.status().bytes;
    let failures_before = spool.status().unlink_failures;
    assert!(
        failures_before >= 1,
        "the failed unlink must be observable (unlink_failures={failures_before})"
    );
    let admit_deadline = std::time::Instant::now() + Duration::from_secs(10);
    while spool.try_admit(event("svc", 3, 32)) != super::AdmissionOutcome::Admitted {
        assert!(
            std::time::Instant::now() < admit_deadline,
            "could not admit after the unlink was restored"
        );
    }
    spool.flush_for_test();
    wait_until(
        &spool,
        "the trim retry to release the segment",
        Duration::from_secs(10),
        |spool| spool.status().bytes <= 1024,
    );
    assert!(
        spool.status().bytes < stuck / 2,
        "retry did not release the segment: {stuck} -> {}",
        spool.status().bytes
    );
    assert!(
        spool.status().bytes <= 1024,
        "only the newly appended record should remain accounted"
    );

    drop(spool);
    cleanup(&path);
}

/// I5: a persistent write failure stops admission instead of churning.
#[tokio::test]
async fn a_persistent_write_failure_stops_admission() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();

    // Every commit now fails: the state temp path is a directory.
    std::fs::create_dir(path.join("state.json.tmp")).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        match spool.try_admit(event("svc", 3, 32)) {
            super::AdmissionOutcome::Admitted => {
                // Give the writer a chance to fail this batch; never wait for a
                // commit that cannot happen.
                spool.wake_for_test();
                let until = std::time::Instant::now() + Duration::from_millis(50);
                while std::time::Instant::now() < until && !spool.halted() {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            // `QuotaFull` is the halted rejection; `QueueFull`/`Busy` are
            // ordinary queue overflow and account-lock contention. All are "not
            // admitted"; the observable counters below are what the assertions
            // use.
            super::AdmissionOutcome::QuotaFull
            | super::AdmissionOutcome::QueueFull
            | super::AdmissionOutcome::Busy => {}
            other => panic!("unexpected admission: {other:?}"),
        }
        if spool.halted() && spool.loss().admission_halted > 0 {
            break;
        }
    }
    assert!(spool.halted(), "a persistent failure must stop admission");
    assert!(spool.status().degraded);
    // Wait on the observable counter rather than sampling it at one instant: the
    // writer publishes the halt and the relay's next admission records the
    // rejection. A halt rejection is guaranteed once halted with data at risk.
    wait_until(
        &spool,
        "a counted halt rejection",
        Duration::from_secs(10),
        |spool| spool.loss().admission_halted > 0,
    );
    // The failure is bounded: a handful of batches, not an unbounded loop.
    assert!(
        spool.loss().spool_write_error <= 8,
        "unbounded retry churn: {} failed batches",
        spool.loss().spool_write_error
    );
    // Existing data is kept and still replayable.
    let epoch = spool.epoch().to_owned();
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        vec![1]
    );

    // Repair the device: the spool must recover, not stay dark. This is the
    // property the release gate asserts ("no path can leave admission
    // permanently halted while records are drainable").
    std::fs::remove_dir(path.join("state.json.tmp")).unwrap();
    let recover_deadline = std::time::Instant::now() + Duration::from_secs(20);
    while spool.halted() && std::time::Instant::now() < recover_deadline {
        spool.try_admit(event("svc", 3, 32));
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        !spool.halted(),
        "a repaired device must re-open admission: {:?}",
        spool.status()
    );
    assert!(spool.status().resumes >= 1, "the resume must be counted");
    // Either recovery route is acceptable here (a queued batch may commit, or the
    // probe may run); the dedicated probe test pins the probe route itself.
    spool.flush_for_test();
    assert!(
        spool.status().durable_seq >= 2,
        "the recovered spool must commit new records: {:?}",
        spool.status()
    );

    drop(spool);
    cleanup(&path);
}

/// I6: a value-corrupt (but still valid JSON) state file must not be trusted, so
/// no unacked record is trimmed.
#[tokio::test]
async fn a_value_corrupt_state_file_never_trims_unacked_records() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..5 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    spool.ack(&epoch, 3).await.unwrap();
    drop(spool);

    // Flip the acked floor 3 -> 4 while keeping the JSON valid.
    let state_path = path.join("state.json");
    let raw = std::fs::read_to_string(&state_path).unwrap();
    assert!(
        raw.contains("\"acked_floor\":3"),
        "fixture must ack 3: {raw}"
    );
    std::fs::write(
        &state_path,
        raw.replace("\"acked_floor\":3", "\"acked_floor\":4"),
    )
    .unwrap();

    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(
        spool.loss().spool_state_missing,
        1,
        "checksum must reject it"
    );
    assert_eq!(
        spool.status().acked_floor,
        0,
        "an unverified floor is not trusted"
    );
    assert_eq!(spool.status().durable_seq, 5);
    // No unacked record was deleted on the strength of the corrupt file.
    assert_eq!(
        replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap()),
        vec![1, 2, 3, 4, 5]
    );
    drop(spool);
    cleanup(&path);
}

// ---------------------------------------------------------------------------
// D7 release blocker: halt must not be a liveness deadlock
// ---------------------------------------------------------------------------
//
// Reproduced by the real load gate at 16+ flows: the spool fills to the quota,
// write failures latch `halted`, ACK/trim drains it back to zero, and every new
// flow still gets nothing because `resume()` was reachable only from a successful
// commit — which a halted spool can never produce.

/// Drives the writer until `halted` is observed, with a bounded wait.
fn drive_until_halted(spool: &CaptureSpool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !spool.halted() && std::time::Instant::now() < deadline {
        spool.try_admit(event("svc", 3, 32));
        spool.wake_for_test();
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        spool.halted(),
        "the spool never halted under a persistent failure"
    );
}

/// D7, deterministic: fill -> real write failures -> halt -> ACK/trim to zero ->
/// a new admission must succeed and be committed.
#[tokio::test]
async fn a_halted_spool_reopens_after_ack_reclaims_space() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    assert!(!spool.halted());

    // A real, persistent commit failure (the atomic state temp path is a dir).
    std::fs::create_dir(path.join("state.json.tmp")).unwrap();
    drive_until_halted(&spool);
    assert!(
        spool.status().degraded,
        "a write failure is a real degradation"
    );

    // While halted, admission is refused and *counted* (not silently dropped).
    let rejections = spool.status().halt_rejections;
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::QuotaFull
    );
    assert!(
        spool.status().halt_rejections > rejections,
        "a halt rejection must be observable"
    );

    // The device recovers and Core ACKs everything: the spool drains to zero.
    std::fs::remove_dir(path.join("state.json.tmp")).unwrap();
    let durable = spool.status().durable_seq;
    assert_eq!(spool.ack(&epoch, durable).await.unwrap(), durable);
    assert_eq!(spool.status().bytes, 0, "ACK must reclaim all space");

    // ACK is a real, observable transition: the halt and the degradation clear.
    assert!(!spool.halted(), "ACK/trim must re-open admission");
    assert!(
        !spool.status().degraded,
        "recovered health must be reported"
    );
    assert!(spool.status().resumes >= 1, "the resume must be counted");

    // The spool is usable again: a new admission commits and replays.
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    spool.flush_for_test();
    assert!(
        spool.status().durable_seq > durable,
        "a resumed spool must commit new records"
    );
    let sequences = replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap());
    assert_eq!(sequences.last().copied(), Some(spool.status().durable_seq));

    drop(spool);
    cleanup(&path);
}

/// D7, concurrent: producers keep admitting while ACK/trim runs, and a halt
/// induced under that load must not latch permanently.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_admission_and_ack_never_latch_permanently() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    let epoch = spool.epoch().to_owned();

    // A producer keeps admitting for the whole run, including across the halt.
    let producer = {
        let spool = spool.clone();
        std::thread::spawn(move || {
            let mut admitted = 0u64;
            let mut rejected = 0u64;
            let deadline = std::time::Instant::now() + Duration::from_secs(4);
            while std::time::Instant::now() < deadline {
                match spool.try_admit(event("svc", 3, 200)) {
                    super::AdmissionOutcome::Admitted => admitted += 1,
                    _ => {
                        rejected += 1;
                        std::thread::yield_now();
                    }
                }
            }
            (admitted, rejected)
        })
    };

    // Force a real halt under load: the atomic state temp path becomes a dir.
    let blocker = path.join("state.json.tmp");
    std::fs::create_dir(&blocker).unwrap();
    let halt_deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !spool.halted() && std::time::Instant::now() < halt_deadline {
        tokio::task::yield_now().await;
    }
    assert!(
        spool.halted(),
        "the spool must halt under a persistent failure"
    );

    // The device recovers; ACK/trim now runs concurrently with the producer.
    // Feed both recovery paths (ACK progress and the single probe slot) until the
    // spool is observably healthy, with a generous bound for a loaded CI box.
    std::fs::remove_dir(&blocker).unwrap();
    let recover_deadline = std::time::Instant::now() + Duration::from_secs(20);
    while spool.halted() && std::time::Instant::now() < recover_deadline {
        let durable = spool.status().durable_seq;
        if durable > spool.status().acked_floor {
            spool.ack(&epoch, durable).await.unwrap();
        } else {
            // Nothing to ACK yet: feed the probe slot so a recovered device is
            // discovered without waiting for an ACK that can never come.
            spool.try_admit(event("svc", 3, 32));
        }
        tokio::task::yield_now().await;
    }
    // The transition is published by the writer thread, so observe it with a
    // bounded wait instead of sampling one instant: `!halted` and the resume
    // counter must both be true together, and feeding both recovery paths above
    // keeps the wait progressing.
    let observe_deadline = std::time::Instant::now() + Duration::from_secs(20);
    while spool.halted() || spool.status().resumes == 0 {
        assert!(
            std::time::Instant::now() < observe_deadline,
            "ACK/probe progress must re-open admission even under concurrent load: {:?}",
            spool.status()
        );
        let durable = spool.status().durable_seq;
        if durable > spool.status().acked_floor {
            spool.ack(&epoch, durable).await.unwrap();
        } else {
            spool.try_admit(event("svc", 3, 32));
        }
        tokio::task::yield_now().await;
    }
    assert!(!spool.halted(), "the spool must be open after recovery");
    assert!(
        spool.status().resumes >= 1,
        "the resume must be counted: {:?}",
        spool.status()
    );

    let (admitted, _rejected) = producer.join().unwrap();
    assert!(admitted > 0, "the producer admitted nothing");
    // A halt always degrades the spool, and that transition is counted. (The
    // number of *rejections* is not asserted here: a device that recovers within
    // one probe cycle legitimately refuses nothing. The deterministic test above
    // pins the rejection counter.)
    assert!(
        spool.status().degraded_events >= 1,
        "the halt must be recorded as a degradation episode"
    );

    // Drain whatever is still unacked, then the spool must be healthy.
    spool.flush_for_test();
    let durable = spool.status().durable_seq;
    spool.ack(&epoch, durable).await.unwrap();
    assert!(!spool.halted(), "the spool must end healthy");
    assert!(
        !spool.status().degraded,
        "recovered health must be reported"
    );

    // Durability: only fsynced records are exposed (never above the durable
    // watermark), the retained window is contiguous with no resurrection, and it
    // starts exactly at the acked floor + 1.
    let sequences = replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap());
    assert!(
        sequences.iter().all(|seq| *seq <= durable),
        "a record above the durable watermark was exposed"
    );
    assert!(
        sequences.windows(2).all(|pair| pair[1] == pair[0] + 1),
        "the retained window must be contiguous with no resurrection"
    );
    let floor = spool.status().acked_floor;
    if let Some(first) = sequences.first() {
        assert_eq!(*first, floor + 1, "replay must start above the acked floor");
    }
    if let Some(last) = sequences.last() {
        assert_eq!(
            *last, durable,
            "the window must reach the durable watermark"
        );
    }

    // And it still accepts new work after the whole episode.
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    spool.flush_for_test();
    assert!(spool.status().durable_seq > durable);

    drop(spool);
    cleanup(&path);
}

// ---------------------------------------------------------------------------
// D7 fix round 2 (release-blockers-review.md C1/C2 + D7-3)
// ---------------------------------------------------------------------------

/// C1: the exact gate terminal state (`acked = durable - 1`) must recover.
///
/// The gate ended at `durable=46478, acked=46477`: one drainable record never
/// ACKed, so the ACK route never fires, and the old "nothing at risk" probe
/// precondition (`acked >= durable`) was false. Admission stayed halted forever.
#[tokio::test]
async fn a_halted_spool_recovers_with_acked_below_durable() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    // Two durable records, only one ACKed: the gate's exact shape.
    for _ in 0..2 {
        assert_eq!(
            spool.try_admit(event("svc", 3, 32)),
            super::AdmissionOutcome::Admitted
        );
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    assert_eq!(spool.status().durable_seq, 2);
    spool.ack(&epoch, 1).await.unwrap();
    assert_eq!(spool.status().acked_floor, 1);
    assert!(spool.status().acked_floor < spool.status().durable_seq);

    // A persistent failure halts the spool in that state.
    std::fs::create_dir(path.join("state.json.tmp")).unwrap();
    drive_until_halted(&spool);
    assert!(spool.status().acked_floor < spool.status().durable_seq);

    // Drain every already-queued admission so a repair cannot be discovered by a
    // pending batch: then the probe is the *only* route back. This isolates the
    // C1 property instead of passing through the commit route.
    wait_until(
        &spool,
        "the admission queue to drain while halted",
        Duration::from_secs(20),
        |spool| spool.pending_for_test().0 == 0,
    );

    // The device recovers. Nothing is left that Core can ACK past, so the only
    // route back is the probe: admission must re-open and commit.
    std::fs::remove_dir(path.join("state.json.tmp")).unwrap();
    let mut admitted = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while std::time::Instant::now() < deadline {
        if spool.try_admit(event("svc", 3, 32)) == super::AdmissionOutcome::Admitted {
            admitted = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(admitted, "admission never re-opened: {:?}", spool.status());
    // Admission only *queues* the probe; the writer publishes the transition when
    // the batch commits. Wait for that observable state rather than sampling it.
    wait_until(
        &spool,
        "the probe to commit and clear the halt",
        Duration::from_secs(20),
        |spool| !spool.halted() && spool.status().resumes >= 1,
    );
    spool.flush_for_test();
    assert!(!spool.halted(), "the spool must leave the halted state");
    assert!(
        spool.status().resumes >= 1,
        "the probe resume must be counted: {:?}",
        spool.status()
    );
    assert!(
        spool.status().durable_seq > 2,
        "a resumed spool must commit new records: {:?}",
        spool.status()
    );
    // The pre-existing record is still intact and replayable (no resurrection of
    // a different value, no loss of sequence 2).
    let sequences = replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap());
    assert!(
        sequences.contains(&2),
        "record 2 must survive: {sequences:?}"
    );

    drop(spool);
    cleanup(&path);
}

/// C2: the probe claim must be released on account-lock contention, so a busy
/// account can never turn into a permanent halt.
#[tokio::test]
async fn probe_claim_is_released_on_account_lock_contention() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();

    std::fs::create_dir(path.join("state.json.tmp")).unwrap();
    drive_until_halted(&spool);
    std::fs::remove_dir(path.join("state.json.tmp")).unwrap();

    // Drain queued admissions so only the probe route can recover the spool.
    wait_until(
        &spool,
        "the admission queue to drain while halted",
        Duration::from_secs(20),
        |spool| spool.pending_for_test().0 == 0,
    );

    // Hold the byte account exactly while a halted admission probes. The probe
    // must release its claim on the early return, or no later admission can ever
    // probe again.
    {
        // Clear the probe backoff so this admission really claims the slot, then
        // hold the account so it takes the `try_lock` early return.
        spool.reset_probe_for_test();
        let _held = spool.lock_account_for_test();
        assert_eq!(
            spool.try_admit(event("svc", 3, 32)),
            super::AdmissionOutcome::Busy,
            "the held account must force the early return"
        );
        assert!(
            !spool.probe_state_for_test(),
            "the probe claim leaked on the account-lock early return"
        );
    }
    // With the lock free the probe can run and the spool recovers.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while spool.halted() && std::time::Instant::now() < deadline {
        spool.try_admit(event("svc", 3, 32));
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        !spool.halted(),
        "a leaked probe claim caused a permanent halt"
    );
    assert!(!spool.probe_state_for_test());

    drop(spool);
    cleanup(&path);
}

/// C2: a panicking probe must not leave the claim set.
#[tokio::test]
async fn probe_claim_is_released_when_the_writer_panics() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();

    std::fs::create_dir(path.join("state.json.tmp")).unwrap();
    drive_until_halted(&spool);
    std::fs::remove_dir(path.join("state.json.tmp")).unwrap();

    // Clear the slot so the claim below is deterministic, then prove that a probe
    // panicking inside the guarded section still releases it.
    spool.reset_probe_for_test();
    let claim = spool.claim_probe_for_test();
    assert!(spool.probe_state_for_test());
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _claim = claim;
        panic!("simulated probe panic");
    }));
    assert!(panicked.is_err());
    assert!(
        !spool.probe_state_for_test(),
        "the probe claim must be released on panic"
    );

    drop(spool);
    cleanup(&path);
}

/// D7-3: `degraded_events` counts real healthy -> degraded transitions, not one
/// per commit while a segment stays unlinkable.
#[tokio::test]
async fn degraded_events_counts_transitions_not_commits() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    // Force several segments: only a non-current segment is unlinked (the current
    // one is truncated), so this must exceed one segment's capacity.
    for _ in 0..200 {
        assert_eq!(
            spool.try_admit(event("svc", 3, 700)),
            super::AdmissionOutcome::Admitted
        );
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    assert_eq!(
        spool.status().degraded_events,
        0,
        "a healthy spool has no episodes"
    );

    // Make one segment permanently unlinkable: every commit's trim retry fails.
    let mut segments: Vec<std::path::PathBuf> = std::fs::read_dir(path.join("segments"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    segments.sort();
    let victim = segments.first().unwrap().clone();
    let stash = victim.with_extension("stash");
    std::fs::rename(&victim, &stash).unwrap();
    std::fs::create_dir(&victim).unwrap();
    std::fs::write(victim.join("blocker"), b"x").unwrap();

    spool.ack(&epoch, spool.status().durable_seq).await.unwrap();
    wait_until(
        &spool,
        "the unlink failure to be observed",
        Duration::from_secs(10),
        |spool| spool.status().unlink_failures >= 1,
    );
    let after_first = spool.status().degraded_events;
    assert_eq!(after_first, 1, "one real transition into degraded");

    // Several more commits, each retrying the same failing unlink.
    for _ in 0..6 {
        assert_eq!(
            spool.try_admit(event("svc", 3, 32)),
            super::AdmissionOutcome::Admitted
        );
        spool.flush_for_test();
    }
    // The same segment keeps failing, so it is counted once (not once per
    // commit) and the spool stays in ONE degraded episode.
    assert_eq!(
        spool.status().unlink_failures,
        1,
        "one un-unlinkable segment is counted once"
    );
    assert_eq!(
        spool.status().degraded_events,
        1,
        "a persistent unlink failure is ONE episode, not one per commit"
    );
    assert!(
        spool.status().degraded,
        "an outstanding unlink failure keeps the spool degraded"
    );

    // Repairing the segment and trimming again returns to healthy; a later new
    // failure is a *second* real transition.
    std::fs::remove_dir_all(&victim).unwrap();
    std::fs::rename(&stash, &victim).unwrap();
    spool.ack(&epoch, spool.status().durable_seq).await.unwrap();
    wait_until(
        &spool,
        "the retry to release the segment",
        Duration::from_secs(10),
        |spool| spool.status().bytes <= 1024,
    );

    drop(spool);
    cleanup(&path);
}

/// D7: repeated halt/resume cycles keep counters monotonic and leak nothing.
#[tokio::test]
async fn repeated_halt_resume_cycles_do_not_leak() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    let blocker = path.join("state.json.tmp");
    let mut previous = spool.status();

    for cycle in 0..3 {
        std::fs::create_dir(&blocker).unwrap();
        drive_until_halted(&spool);
        assert!(spool.status().halted, "cycle {cycle}: must halt");
        std::fs::remove_dir(&blocker).unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while spool.halted() && std::time::Instant::now() < deadline {
            spool.try_admit(event("svc", 3, 32));
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(!spool.halted(), "cycle {cycle}: must resume");
        spool.flush_for_test();

        let now = spool.status();
        assert!(
            now.resumes > previous.resumes,
            "cycle {cycle}: resumes must advance ({} -> {})",
            previous.resumes,
            now.resumes
        );
        assert!(
            now.halted_ms >= previous.halted_ms,
            "cycle {cycle}: halted_ms must be monotonic"
        );
        assert!(
            now.halt_rejections >= previous.halt_rejections,
            "cycle {cycle}: halt_rejections must be monotonic"
        );
        assert!(
            now.degraded_events >= previous.degraded_events,
            "cycle {cycle}: degraded_events must be monotonic"
        );
        assert!(
            !now.halted && !now.degraded,
            "cycle {cycle}: must be healthy"
        );
        assert!(!spool.probe_state_for_test(), "cycle {cycle}: probe leaked");
        previous = now;
    }

    drop(spool);
    cleanup(&path);
}

/// D7 diagnostics: an unreadable segment is quarantined as a *transition*, so
/// repeated replays must not re-count it (and must not replay it forever).
#[tokio::test]
async fn quarantine_is_recorded_once_not_per_failed_replay() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();

    // Remove the segment underneath the spool: replay cannot open it, so the
    // whole segment range is quarantined.
    let segment = std::fs::read_dir(path.join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::remove_file(&segment).unwrap();

    let before = spool.status().quarantined_ranges;
    // The first replay may succeed with nothing (the range is gone) or quarantine;
    // either way it must not poison the spool.
    let _ = spool.replay(&epoch, 0, 16).await;
    for _ in 0..12 {
        let _ = spool.replay(&epoch, 0, 16).await;
    }
    assert!(
        !spool.poisoned_for_test(),
        "an unreadable segment must quarantine, not poison"
    );
    assert_eq!(
        spool.status().quarantined_ranges - before,
        1,
        "quarantine is a transition, not one record per replay attempt"
    );

    drop(spool);
    cleanup(&path);
}

// ---------------------------------------------------------------------------
// D7 fix round 4: a corrupt record must not kill the whole spool
// ---------------------------------------------------------------------------
//
// The gate failure was a single `InvalidData` during replay of the last unacked
// record calling `mark_poisoned`, which stopped admission for the process. A
// decode failure on ONE record must isolate that sequence and keep serving.

/// Overwrite the byte at `offset` in the (single) segment file.
fn corrupt_byte(path: &Path, offset: usize, mask: u8) {
    let segment = std::fs::read_dir(path.join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut bytes = std::fs::read(&segment).unwrap();
    bytes[offset] ^= mask;
    std::fs::write(&segment, &bytes).unwrap();
}

/// D7: one corrupt record mid-range is isolated, counted, and replay continues.
#[tokio::test]
async fn a_single_corrupt_record_is_isolated_and_replay_continues() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..6 {
        spool.try_admit(event("svc", 3, 200));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    drop(spool);

    // Corrupt the *body* of record 3: the framing (magic/len) stays intact, so
    // its boundaries are still known and only that record is unreadable.
    let segment = std::fs::read_dir(path.join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&segment).unwrap();
    let offsets = record_offsets(&bytes);
    assert_eq!(offsets.len(), 6);
    corrupt_byte(&path, offsets[2] + super::format::RECORD_HEADER, 0xff);

    let spool = CaptureSpool::open(&config).unwrap();
    assert!(
        !spool.halted(),
        "a single corrupt record must not halt the spool: {:?}",
        spool.status()
    );
    assert!(
        !spool.poisoned_for_test(),
        "a single corrupt record must not poison the spool"
    );
    assert_eq!(
        spool.status().corrupt_records,
        1,
        "the corrupt record must be counted: {:?}",
        spool.status()
    );

    // Replay continues past the hole: every other sequence is delivered.
    let sequences = replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap());
    assert_eq!(
        sequences,
        vec![1, 2, 4, 5, 6],
        "records after the hole survive"
    );
    // The lost sequence is a precise, proven single-sequence loss.
    assert_eq!(
        spool.range_state(3, 3),
        RangeState::Lost,
        "the corrupt sequence is a proven loss"
    );
    assert_eq!(spool.lost_range_after(2), Some((3, 3)));
    // Not silently skipped: the loss ledger recorded it.
    assert!(
        spool.loss().spool_tail_truncated > 0,
        "the isolated loss must reach the ledger"
    );

    // ACK advances past the gap (it was committed as a loss, not replayed forever).
    assert_eq!(spool.ack(&epoch, 6).await.unwrap(), 6);
    assert_eq!(spool.status().acked_floor, 6);

    // Admission stays open and commits.
    let before = spool.status().durable_seq;
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    spool.flush_for_test();
    assert!(
        spool.status().durable_seq > before,
        "admission must stay open after a record-level loss: {:?}",
        spool.status()
    );

    drop(spool);
    cleanup(&path);
}

/// D7: a record that becomes unreadable *while the spool is running* (the gate's
/// case: the writer's own record failed to decode on replay) must be isolated at
/// replay time, not poison the spool.
#[tokio::test]
async fn a_runtime_corrupt_record_is_isolated_during_replay() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..6 {
        spool.try_admit(event("svc", 3, 200));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    assert_eq!(spool.status().durable_seq, 6);

    // Corrupt record 3's body *after* the index was built, so recovery never sees
    // it: only the runtime replay path can handle it.
    let segment = std::fs::read_dir(path.join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&segment).unwrap();
    let offsets = record_offsets(&bytes);
    corrupt_byte(&path, offsets[2] + super::format::RECORD_HEADER, 0xff);

    let sequences = replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap());
    assert_eq!(
        sequences,
        vec![1, 2, 4, 5, 6],
        "replay continues past the hole"
    );
    assert!(
        !spool.poisoned_for_test(),
        "a runtime corrupt record must not poison the whole spool"
    );
    assert!(!spool.halted(), "admission must stay open");
    assert_eq!(spool.status().corrupt_records, 1);
    assert_eq!(spool.range_state(3, 3), RangeState::Lost);

    // ACK advances past the proven loss, and admission still commits.
    assert_eq!(spool.ack(&epoch, 6).await.unwrap(), 6);
    let before = spool.status().durable_seq;
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    spool.flush_for_test();
    assert!(spool.status().durable_seq > before, "admission stays open");

    drop(spool);
    cleanup(&path);
}

/// D7: unusable segment framing quarantines the range and resumes without restart.
#[tokio::test]
async fn corrupt_framing_quarantines_the_range_and_resumes_admission() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..6 {
        spool.try_admit(event("svc", 3, 200));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    drop(spool);

    // Destroy the magic of record 4: boundaries from there are unknowable.
    let segment = std::fs::read_dir(path.join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&segment).unwrap();
    let offsets = record_offsets(&bytes);
    corrupt_byte(&path, offsets[3], 0xff);

    let spool = CaptureSpool::open(&config).unwrap();
    assert!(
        !spool.poisoned_for_test(),
        "unusable framing must quarantine, not poison the whole spool"
    );
    assert!(
        spool.status().quarantined_ranges >= 1,
        "the quarantine must be counted: {:?}",
        spool.status()
    );
    // Everything before the damage is intact; the damaged tail is a proven loss.
    let sequences = replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap());
    assert_eq!(
        sequences,
        vec![1, 2, 3],
        "records before the damage survive"
    );
    assert_eq!(spool.range_state(4, 6), RangeState::Lost);

    // Admission resumes from the last valid boundary without a restart.
    let before = spool.status().durable_seq;
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    spool.flush_for_test();
    assert!(
        spool.status().durable_seq > before,
        "admission must resume after quarantine: {:?}",
        spool.status()
    );

    drop(spool);
    cleanup(&path);
}

/// D7: record-level corruption is never fatal, even repeated, and never grows
/// the retained state without bound.
#[tokio::test]
async fn repeated_record_corruption_stays_bounded_and_never_poisons() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..12 {
        spool.try_admit(event("svc", 3, 200));
    }
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();
    drop(spool);

    // Corrupt four records' bodies (framing intact).
    let segment = std::fs::read_dir(path.join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&segment).unwrap();
    let offsets = record_offsets(&bytes);
    for index in [1usize, 3, 6, 9] {
        corrupt_byte(&path, offsets[index] + super::format::RECORD_HEADER, 0xff);
    }

    let spool = CaptureSpool::open(&config).unwrap();
    assert!(!spool.poisoned_for_test());
    assert!(!spool.halted());
    assert_eq!(spool.status().corrupt_records, 4);

    let sequences = replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap());
    // Corrupted records are sequences 2, 4, 7 and 10.
    assert_eq!(sequences, vec![1, 3, 5, 6, 8, 9, 11, 12]);

    // Repeated replays must not re-count or grow the hole list.
    let holes_before = spool.holes_for_test();
    let corrupt_before = spool.status().corrupt_records;
    for _ in 0..5 {
        let again = replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap());
        assert_eq!(again, sequences);
    }
    assert_eq!(
        spool.status().corrupt_records,
        corrupt_before,
        "no re-count"
    );
    assert_eq!(spool.holes_for_test(), holes_before, "no growth");

    // Everything is still replayable and admission still works.
    assert_eq!(
        spool.try_admit(event("svc", 3, 32)),
        super::AdmissionOutcome::Admitted
    );
    spool.flush_for_test();

    drop(spool);
    cleanup(&path);
}

/// D7: replaying from a lagging cursor while ACK/trim unlinks segments must never
/// quarantine a live range. This mirrors Core: it replays from its committed
/// cursor, which lags the proxy's ACK floor.
#[tokio::test]
async fn replay_from_a_lagging_cursor_never_quarantines_live_segments() {
    let (path, config) = temp_config(4 * 1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    let epoch = spool.epoch().to_owned();

    let mut committed = 0u64;
    for round in 0..12 {
        for _ in 0..80 {
            assert_eq!(
                spool.try_admit(event("svc", 3, 700)),
                super::AdmissionOutcome::Admitted
            );
        }
        spool.flush_for_test();

        // Core replays from its own (lagging) cursor before committing.
        let batches = spool.replay(&epoch, committed, 256).await.unwrap();
        let delivered: Vec<u64> = batches
            .iter()
            .flat_map(|batch| batch.events.iter())
            .map(|event| event.capture_sequence)
            .collect();
        assert!(
            !delivered.is_empty(),
            "round {round}: nothing delivered from cursor {committed}: {:?}",
            spool.status()
        );

        // Core commits up to the last delivered sequence, then ACKs.
        let through = *delivered.last().unwrap();
        spool.ack(&epoch, through).await.unwrap();
        committed = through;

        assert_eq!(
            spool.status().quarantined_ranges,
            0,
            "round {round}: a live segment was quarantined: {:?}",
            spool.status()
        );
        assert_eq!(
            spool.holes_for_test(),
            Vec::new(),
            "round {round}: replay invented holes: {:?}",
            spool.status()
        );
    }

    drop(spool);
    cleanup(&path);
}
