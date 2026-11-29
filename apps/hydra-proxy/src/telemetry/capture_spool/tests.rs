//! Behavioural tests for the durable capture spool.
//!
//! These are written as unit tests inside the module so they also run when the
//! module is included by `tests/capture_spool.rs` (the integration owner adds
//! the one-line `pub mod capture_spool;` export).

use super::{
    CaptureSpool, CaptureSpoolConfig,
    admission::QUEUE_BYTES,
    format::SEGMENT_MAX,
    state::{Gate, RangeState},
};
use hydra_wire::v1::{self, event::Payload};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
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
            super::AdmissionOutcome::QueueFull | super::AdmissionOutcome::QuotaFull => break,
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
    let mut state: super::format::State =
        serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    state.durable_seq = 1;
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

    let state_path = path.join("state.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    value["spool_path"] = serde_json::Value::String("/tmp/another-spool".into());
    std::fs::write(&state_path, serde_json::to_vec(&value).unwrap()).unwrap();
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
    assert!(spool.status().durable_seq <= 3);
    assert!(spool.loss().spool_tail_truncated > 0);
    let sequences = replay_sequences(&spool.replay(&epoch, 0, 256).await.unwrap());
    assert_eq!(
        sequences,
        (1..=spool.status().durable_seq).collect::<Vec<_>>()
    );
    // The lost range is a definitive answer, never inferred from delay.
    let lost_from = spool.status().durable_seq + 1;
    assert_eq!(spool.range_state(lost_from, 6), RangeState::Lost);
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
