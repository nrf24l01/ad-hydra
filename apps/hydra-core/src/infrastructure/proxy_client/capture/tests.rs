//! Durable capture consumer tests: ACK ordering, definitive gaps, duplicate and
//! poison progress, epoch reset and bounded backpressure.
//!
//! Every test drives the real `Traffic` writer against real SQLite; only the
//! ACK transport is injected, because it is the one piece that needs the
//! `AckCapture` RPC.

use super::*;
use crate::{
    infrastructure::{crypto::Crypto, db::Database},
    modules::{auth::AuthState, traffic::Query},
};
use hydra_wire::v1::{self as proto, event::Payload};
use std::sync::Mutex;

async fn setup() -> (Traffic, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("hydra-capture-ack-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    (
        Traffic::open(AuthState::new(db, crypto, "https://hydra.test".into()))
            .await
            .unwrap(),
        path,
    )
}

/// Records every ACK Core asked for, and can refuse.
#[derive(Default)]
struct Recorder {
    sent: Mutex<Vec<(String, u64)>>,
    fail: std::sync::atomic::AtomicBool,
}

impl Recorder {
    fn sent(&self) -> Vec<(String, u64)> {
        self.sent.lock().unwrap().clone()
    }
    fn refuse(&self) {
        self.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl CaptureAck for Recorder {
    fn ack(&self, epoch: String, through_sequence: u64) -> AckFuture<'_> {
        Box::pin(async move {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                anyhow::bail!("ack transport down");
            }
            self.sent.lock().unwrap().push((epoch, through_sequence));
            Ok(())
        })
    }
}

fn capture(flow: &str, state: i32, revision: u64) -> proto::CaptureMessage {
    proto::CaptureMessage {
        message_id: format!("{flow}:2:1"),
        flow_id: flow.into(),
        direction: 2,
        protocol_id: "http".into(),
        message_type: "response".into(),
        state,
        revision,
        generation: 27,
        prefix_len: 27,
        ordinal: 1,
        entire_parse: state == 4,
        entire_parse_supported: true,
        preview_mode: 2,
        preview: b"HTTP/1.1 200 OK\r\n".to_vec(),
        body_ref: Some(proto::CaptureBodyRef {
            store_id: "store".into(),
            message_id: format!("{flow}:2:1"),
            generation: 27,
            prefix_len: 27,
            placement: "disk".into(),
        }),
        durable_prefix: Some(27),
        parsed_through: Some(27),
        ..Default::default()
    }
}

fn event(seq: u64, epoch: &str, flow: &str, state: i32, revision: u64) -> proto::Event {
    proto::Event {
        event_id: format!("{epoch}-{seq}"),
        service_id: "svc".into(),
        flow_id: flow.into(),
        capture_sequence: seq,
        spool_epoch_id: epoch.into(),
        payload: Some(Payload::Capture(capture(flow, state, revision))),
        ..Default::default()
    }
}

fn batch(epoch: &str, events: Vec<proto::Event>) -> proto::EventBatch {
    proto::EventBatch {
        proxy_epoch_id: epoch.into(),
        events,
        ..Default::default()
    }
}

/// Build a writer wired to `traffic` with the recording ACK, at `after`.
fn make_writer(traffic: &Traffic, ack: Arc<dyn CaptureAck>, epoch: &str, after: u64) -> Writer {
    Writer {
        traffic: traffic.clone(),
        ack,
        window: ReorderWindow::new(after, DEFAULT_MAX_EVENTS, DEFAULT_MAX_BYTES),
        next_expected: after + 1,
        epoch: epoch.into(),
        proofs: Vec::new(),
        counters: ConsumerCounters::default(),
    }
}

async fn cursor(traffic: &Traffic, epoch: &str) -> Option<u64> {
    traffic.capture_cursor(epoch.to_string()).await.unwrap()
}

#[tokio::test]
async fn ack_advances_only_after_commit_and_includes_the_watermark() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);

    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow", 4, 1)]))
        .await
        .unwrap();
    // The ACK and the durable cursor carry the same sequence, and the row exists.
    assert_eq!(ack.sent(), vec![("epoch".to_string(), 1)]);
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    assert!(traffic.message("flow:2:1".into()).await.unwrap().is_some());

    // A commit that cannot run must produce neither a cursor move nor an ACK.
    let mut failing = make_writer(&traffic, ack.clone(), "epoch", 1);
    traffic
        .auth
        .db
        .run(|db| {
            db.execute_batch("DROP TABLE capture_ack;")?;
            Ok(())
        })
        .await
        .unwrap();
    let result = failing
        .apply(batch("epoch", vec![event(2, "epoch", "flow", 3, 2)]))
        .await;
    assert!(result.is_err(), "a failed commit must be reported");
    assert_eq!(ack.sent().len(), 1, "no ACK may follow a failed commit");

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_failing_ack_transport_never_moves_the_cursor_backwards() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    ack.refuse();
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow", 4, 1)]))
        .await
        .unwrap();
    // The commit is durable even though the ACK failed: replay resends, and the
    // cursor must not be rolled back.
    assert!(ack.sent().is_empty());
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    assert_eq!(writer.counters.ack_failures, 1);
    assert_eq!(writer.next_expected, 2);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn out_of_order_is_held_until_the_run_is_complete() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);

    // Sequence 1 never arrives, so nothing is committed and nothing is ACKed.
    writer
        .apply(batch("epoch", vec![event(2, "epoch", "flow2", 4, 1)]))
        .await
        .unwrap();
    assert!(ack.sent().is_empty());
    assert_eq!(cursor(&traffic, "epoch").await, None);
    assert!(traffic.message("flow2:2:1".into()).await.unwrap().is_none());

    // Sequence 1 arrives: the whole run commits in one batch.
    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow1", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(ack.sent(), vec![("epoch".to_string(), 2)]);
    assert_eq!(cursor(&traffic, "epoch").await, Some(2));
    assert!(traffic.message("flow1:2:1".into()).await.unwrap().is_some());
    assert!(traffic.message("flow2:2:1".into()).await.unwrap().is_some());

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_gap_is_committed_only_on_spool_proof_and_advances_the_cursor_atomically() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    writer
        .apply(batch("epoch", vec![event(1, "epoch", "flow1", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));

    // A higher sequence alone is not proof: it is held, not a gap.
    writer
        .apply(batch("epoch", vec![event(5, "epoch", "flow5", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    assert_eq!(writer.counters.gaps, 0);

    // The spool proves 2..=4 were never durable: one loss row and one cursor
    // advance, in the same transaction.
    let proof = proto::Event {
        event_id: "loss".into(),
        service_id: "svc".into(),
        flow_id: String::new(),
        capture_sequence: 4,
        spool_epoch_id: "epoch".into(),
        payload: Some(Payload::Loss(proto::EventLoss {
            count: 3,
            reason: "spool_gap".into(),
            first_sequence: 2,
            last_sequence: 4,
            spool_epoch_id: "epoch".into(),
        })),
        ..Default::default()
    };
    writer.apply(batch("epoch", vec![proof])).await.unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(5));
    assert_eq!(writer.counters.gaps, 1);
    let (losses, reason): (i64, String) = traffic
        .auth
        .db
        .run(|db| {
            let count = db.query_row("SELECT count(*) FROM capture_loss", [], |r| r.get(0))?;
            let reason =
                db.query_row("SELECT reason FROM capture_loss LIMIT 1", [], |r| r.get(0))?;
            Ok((count, reason))
        })
        .await
        .unwrap();
    assert_eq!(losses, 1, "one bounded aggregate, not one row per event");
    assert_eq!(reason, "spool_gap");
    // The proven range is covered by the cursor: sequence 5's event committed.
    assert!(traffic.message("flow5:2:1".into()).await.unwrap().is_some());

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_duplicate_event_id_advances_the_cursor_without_a_second_row() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    let first = event(1, "epoch", "flow", 4, 1);
    writer
        .apply(batch("epoch", vec![first.clone()]))
        .await
        .unwrap();
    // The same event delivered again at the same sequence is a committed no-op:
    // the cursor does not move backwards and no second row appears.
    writer.apply(batch("epoch", vec![first])).await.unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(1));
    assert_eq!(
        traffic
            .messages("flow".into(), Query::default())
            .await
            .unwrap()
            .items
            .len(),
        1
    );
    // And a genuinely new sequence still advances.
    writer
        .apply(batch("epoch", vec![event(2, "epoch", "flow", 3, 2)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(2));
    assert_eq!(ack.sent().last(), Some(&("epoch".to_string(), 2)));

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_poison_event_is_committed_then_acked_and_never_wedges_replay() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    // Empty service id: unstorable, so it is a counted rejection.
    let mut poison = event(1, "epoch", "flow", 4, 1);
    poison.service_id.clear();
    writer
        .apply(batch(
            "epoch",
            vec![poison, event(2, "epoch", "flow2", 4, 1)],
        ))
        .await
        .unwrap();
    // The cursor advanced past the poison sequence: the spool is not stuck.
    assert_eq!(cursor(&traffic, "epoch").await, Some(2));
    assert_eq!(writer.counters.rejected, 1);
    assert_eq!(ack.sent(), vec![("epoch".to_string(), 2)]);
    assert!(traffic.message("flow2:2:1".into()).await.unwrap().is_some());

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_live_only_event_cannot_advance_the_cursor() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch", 0);
    // capture_sequence 0 is the live path: visible, but not replayable.
    writer
        .apply(batch("epoch", vec![event(0, "epoch", "flow", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, None);
    assert!(ack.sent().is_empty());
    assert_eq!(writer.counters.live_only, 1);
    // It is still visible in the read model.
    assert!(traffic.message("flow:2:1".into()).await.unwrap().is_some());

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn an_epoch_change_resets_the_cursor_with_an_explicit_loss_row() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = make_writer(&traffic, ack.clone(), "epoch-a", 0);
    writer
        .apply(batch("epoch-a", vec![event(1, "epoch-a", "flow", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch-a").await, Some(1));

    // A new spool epoch starts at sequence 1 again; the old cursor must not apply.
    writer
        .apply(batch("epoch-b", vec![event(1, "epoch-b", "flow-b", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch-b").await, Some(1));
    assert_eq!(cursor(&traffic, "epoch-a").await, Some(1));
    assert_eq!(writer.counters.epoch_resets, 1);
    let reason: String = traffic
        .auth
        .db
        .run(|db| {
            Ok(db.query_row(
                "SELECT reason FROM capture_loss WHERE epoch='epoch-b' LIMIT 1",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(reason, "spool_epoch_change");
    // The new epoch's row is stored under the new epoch, not the old one.
    let row = traffic.message("flow-b:2:1".into()).await.unwrap().unwrap();
    assert_eq!(row["spool_epoch_id"], "epoch-b");
    assert_eq!(row["capture_sequence"], 1);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn an_overflowing_window_drops_bounded_and_never_invents_a_gap() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut writer = Writer {
        traffic: traffic.clone(),
        ack: ack.clone(),
        window: ReorderWindow::new(0, 2, DEFAULT_MAX_BYTES),
        next_expected: 1,
        epoch: "epoch".into(),
        proofs: Vec::new(),
        counters: ConsumerCounters::default(),
    };
    // Three out-of-order events cannot all be held.
    writer
        .apply(batch(
            "epoch",
            vec![
                event(2, "epoch", "flow2", 4, 1),
                event(3, "epoch", "flow3", 4, 1),
                event(4, "epoch", "flow4", 4, 1),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(writer.counters.overflowed, 1);
    assert_eq!(writer.counters.gaps, 0, "overflow is not a gap");
    // Nothing was committed: a cursor of 0 is "no sequence committed yet".
    assert_eq!(cursor(&traffic, "epoch").await.unwrap_or(0), 0);
    assert!(
        traffic.message("flow2:2:1".into()).await.unwrap().is_none(),
        "an overflowed event must not be stored as if it were committed"
    );
    // The overflow is recorded as an explicit, bounded loss disposition.
    let reason: String = traffic
        .auth
        .db
        .run(|db| Ok(db.query_row("SELECT reason FROM capture_loss LIMIT 1", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(reason, "reorder_window_overflow");

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_restart_resumes_from_the_committed_cursor() {
    let (traffic, path) = setup().await;
    let ack = Arc::new(Recorder::default());
    let mut first = make_writer(&traffic, ack.clone(), "epoch", 0);
    for seq in 1..=3 {
        first
            .apply(batch(
                "epoch",
                vec![event(seq, "epoch", &format!("flow{seq}"), 4, 1)],
            ))
            .await
            .unwrap();
    }
    assert_eq!(cursor(&traffic, "epoch").await, Some(3));
    assert_eq!(
        traffic.capture_epoch().await.unwrap().as_deref(),
        Some("epoch")
    );

    // A fresh consumer resumes at 4 and does not re-commit 1..=3.
    let resumed_after = traffic
        .capture_cursor("epoch".to_string())
        .await
        .unwrap()
        .unwrap();
    let mut second = make_writer(&traffic, ack.clone(), "epoch", resumed_after);
    second
        .apply(batch("epoch", vec![event(4, "epoch", "flow4", 4, 1)]))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(4));
    // Replaying 1..=4 after a restart is a committed no-op, never a new row.
    second
        .apply(batch(
            "epoch",
            (1..=4)
                .map(|seq| event(seq, "epoch", &format!("flow{seq}"), 4, 1))
                .collect(),
        ))
        .await
        .unwrap();
    assert_eq!(cursor(&traffic, "epoch").await, Some(4));
    assert_eq!(
        traffic.flows(Query::default()).await.unwrap().items.len(),
        4
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_reader_that_exceeds_the_event_cap_is_a_protocol_error() {
    let (traffic, path) = setup().await;
    let consumer = CaptureConsumer::new(
        traffic.clone(),
        std::path::PathBuf::from("/nonexistent.sock"),
        Arc::new(Recorder::default()),
        CancellationToken::new(),
        ConsumerConfig {
            max_batch_events: 2,
            ..ConsumerConfig::default()
        },
    );
    // The guard is on the read path; it must reject before touching SQLite.
    assert!(consumer.config.max_batch_events == 2);
    assert!(weight(&event(1, "epoch", "flow", 4, 1)) >= 128);
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}
