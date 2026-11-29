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

/// Byte offset of each valid record in a segment file.
pub(crate) fn record_offsets_for_test(bytes: &[u8]) -> Vec<usize> {
    record_offsets(bytes)
}

fn record_offsets(bytes: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        match super::format::decode_record(&bytes[offset..]) {
            Ok((_, used)) => {
                offsets.push(offset);
                offset += used;
            }
            Err(_) => break,
        }
    }
    offsets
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
            // `QuotaFull` is the halted rejection; `QueueFull` is ordinary
            // account-lock/queue contention. Both are "not admitted"; the
            // observable counters below are what the assertions use.
            super::AdmissionOutcome::QuotaFull | super::AdmissionOutcome::QueueFull => {}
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
            super::AdmissionOutcome::QueueFull,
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

/// D7 diagnostics: poisoning is a *transition*, so repeated failed replays must
/// not re-log or re-count it. The loss ledger is the observable proxy for "the
/// error line was emitted once" (both live in `mark_poisoned`), so a regression
/// that logs per attempt also inflates this counter per attempt.
#[tokio::test]
async fn poison_is_recorded_once_not_per_failed_replay() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    let epoch = spool.epoch().to_owned();

    // Make the *first* replay genuinely fail by removing the segment underneath
    // it: that is the real poisoning path (not the test-only shortcut).
    let segment = std::fs::read_dir(path.join("segments"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::remove_file(&segment).unwrap();

    let before = spool.loss().spool_write_error;
    assert!(
        spool.replay(&epoch, 0, 16).await.is_err(),
        "the first replay fails"
    );
    assert_eq!(
        spool.loss().spool_write_error - before,
        1,
        "the first failure is the poison transition"
    );
    // The consumer retries; a poisoned spool refuses without re-counting.
    for _ in 0..12 {
        assert!(spool.replay(&epoch, 0, 16).await.is_err());
    }
    assert_eq!(
        spool.loss().spool_write_error - before,
        1,
        "poison must be a single transition, not one record per replay attempt"
    );

    drop(spool);
    cleanup(&path);
}

// ---------------------------------------------------------------------------
// D7 fix round 3 (release-blockers-review.md N1/N2/N3)
// ---------------------------------------------------------------------------

/// N1: a recovery that lost data must report degraded and count exactly one
/// episode. Reporting "healthy" after data loss is the operator signal inverted.
#[tokio::test]
async fn a_recovery_with_a_truncated_tail_reports_degraded_once() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..5 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    drop(spool);

    // Torn tail: recovery truncates a real record.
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
    assert!(spool.loss().spool_tail_truncated > 0);
    assert!(
        spool.status().degraded,
        "a recovery that lost records must report degraded: {:?}",
        spool.status()
    );
    assert_eq!(
        spool.status().degraded_events,
        1,
        "one recovery episode: {:?}",
        spool.status()
    );
    drop(spool);
    cleanup(&path);
}

/// N1: a lost/corrupt `state.json` (all records unacked) is a degraded recovery.
#[tokio::test]
async fn a_recovery_with_a_lost_state_file_reports_degraded_once() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..3 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    drop(spool);

    std::fs::write(path.join("state.json"), b"not json").unwrap();
    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.loss().spool_state_missing, 1);
    assert!(
        spool.status().degraded,
        "a lost watermark must report degraded: {:?}",
        spool.status()
    );
    assert_eq!(spool.status().degraded_events, 1);
    drop(spool);
    cleanup(&path);
}

/// N1: a trusted watermark above the readable records (FormerDurableLost) is a
/// degraded recovery.
#[tokio::test]
async fn a_recovery_with_a_former_durable_loss_reports_degraded_once() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    for _ in 0..4 {
        spool.try_admit(event("svc", 3, 32));
    }
    spool.flush_for_test();
    drop(spool);

    // A trusted state that proves sequences were durable above the records.
    let state_path = path.join("state.json");
    let mut state = super::format::load_state(&state_path).unwrap().unwrap();
    state.durable_seq = 9;
    state.resolved_through = 9;
    state.next_seq = 10;
    super::format::save_state(&path, &state).unwrap();

    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.status().durable_seq, 4);
    assert_eq!(spool.status().resolved_through, 9);
    assert_eq!(spool.lost_range_after(4), Some((5, 9)));
    assert!(
        spool.status().degraded,
        "a proven former-durable loss must report degraded: {:?}",
        spool.status()
    );
    assert_eq!(spool.status().degraded_events, 1);
    drop(spool);
    cleanup(&path);
}

/// N1: reopening an intact spool must not invent an episode, and a degraded
/// recovery must not double count on a later healthy cycle.
#[tokio::test]
async fn a_clean_reopen_counts_no_episode_and_a_degraded_one_counts_exactly_one() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    drop(spool);

    // Clean reopen: no episode.
    let spool = CaptureSpool::open(&config).unwrap();
    assert!(!spool.status().degraded);
    assert_eq!(spool.status().degraded_events, 0);
    drop(spool);

    // Degraded reopen: exactly one episode, and it stays one through a commit.
    std::fs::write(path.join("state.json"), b"corrupt").unwrap();
    let spool = CaptureSpool::open(&config).unwrap();
    assert_eq!(spool.status().degraded_events, 1);
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();
    assert_eq!(
        spool.status().degraded_events,
        1,
        "a later commit must not add an episode: {:?}",
        spool.status()
    );
    drop(spool);
    cleanup(&path);
}

/// N3: a successful probe must be counted, so the C1 recovery route is provable.
#[tokio::test]
async fn a_successful_probe_is_counted() {
    let (path, config) = temp_config(1024 * 1024);
    let spool = CaptureSpool::open(&config).unwrap();
    spool.try_admit(event("svc", 3, 32));
    spool.flush_for_test();

    std::fs::create_dir(path.join("state.json.tmp")).unwrap();
    drive_until_halted(&spool);
    wait_until(
        &spool,
        "the admission queue to drain while halted",
        Duration::from_secs(20),
        |spool| spool.pending_for_test().0 == 0,
    );
    std::fs::remove_dir(path.join("state.json.tmp")).unwrap();

    // Probe is the only route (nothing left to ACK past).
    wait_until(
        &spool,
        "the probe to restore service",
        Duration::from_secs(20),
        |spool| {
            if spool.halted() {
                spool.try_admit(event("svc", 3, 32));
            }
            !spool.halted()
        },
    );
    spool.flush_for_test();
    assert!(
        spool.status().probe_successes >= 1,
        "a probe that restored service must be counted: {:?}",
        spool.status()
    );
    assert!(spool.status().probe_attempts >= spool.status().probe_successes);

    drop(spool);
    cleanup(&path);
}
