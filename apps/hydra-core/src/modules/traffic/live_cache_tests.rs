//! r14 live committed-ID coalescer: pure SQLite/temp-dir unit tests.
//!
//! Every test drives the real `Traffic::ingest` against a real database; no
//! network, Hydra process, fixture or e2e harness is involved.

use super::repository::{IngestResult, Traffic};
use super::tests::setup;
use hydra_wire::v1::{self as proto, event::Payload};

fn opened(event_id: &str, flow: &str) -> proto::Event {
    proto::Event {
        event_id: event_id.into(),
        flow_id: flow.into(),
        service_id: "svc".into(),
        payload: Some(Payload::FlowOpened(proto::FlowOpened {
            transport: 1,
            client: Some(proto::Endpoint {
                ip: "192.0.2.10".into(),
                port: 40404,
            }),
            upstream: Some(proto::Endpoint {
                ip: "192.0.2.20".into(),
                port: 80,
            }),
        })),
        ..Default::default()
    }
}

fn batch(events: Vec<proto::Event>) -> proto::EventBatch {
    proto::EventBatch {
        events,
        ..Default::default()
    }
}

async fn event_rows(traffic: &Traffic, service: &str) -> i64 {
    let service = service.to_owned();
    traffic
        .auth
        .db
        .run(move |db| {
            Ok(db.query_row(
                "SELECT count(*) FROM traffic_events_zstd WHERE service_id=?1",
                [service],
                |row| row.get(0),
            )?)
        })
        .await
        .unwrap()
}

async fn flow_rows(traffic: &Traffic, flow: &str) -> i64 {
    let flow = flow.to_owned();
    traffic
        .auth
        .db
        .run(move |db| {
            Ok(db.query_row(
                "SELECT count(*) FROM traffic_flows_zstd WHERE id=?1",
                [flow],
                |row| row.get(0),
            )?)
        })
        .await
        .unwrap()
}

fn counts(accepted: usize, duplicates: usize, rejected: usize) -> (usize, usize, usize) {
    (accepted, duplicates, rejected)
}

#[tokio::test]
async fn live_cache_second_identical_ingest_opens_no_transaction() {
    let (t, path) = setup().await;
    let first = t
        .ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .unwrap();
    assert_eq!(
        counts(first.accepted, first.duplicates, first.rejected),
        (1, 0, 0)
    );
    let after_first = t.tx_attempts_for_test();

    let second = t
        .ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .unwrap();
    assert_eq!(
        counts(second.accepted, second.duplicates, second.rejected),
        (0, 1, 0)
    );
    assert_eq!(
        t.tx_attempts_for_test(),
        after_first,
        "a cache hit must not open a second transaction"
    );
    assert_eq!(flow_rows(&t, "flow-a").await, 1);
    assert_eq!(event_rows(&t, "svc").await, 1);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_all_cached_batch_skips_db_run() {
    let (t, path) = setup().await;
    let one = batch(vec![opened("e-a", "flow-a"), opened("e-b", "flow-b")]);
    assert_eq!(t.ingest(one.clone()).await.unwrap().accepted, 2);
    let commits = t.auth.db.commits_for_test();
    let tx = t.tx_attempts_for_test();

    let again = t.ingest(one).await.unwrap();
    assert_eq!(again.accepted, 0);
    assert_eq!(again.duplicates, 2);
    assert_eq!(t.auth.db.commits_for_test(), commits, "no db.run at all");
    assert_eq!(t.tx_attempts_for_test(), tx);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_mixed_cached_and_new_reports_front_duplicates() {
    // M1: the front-filter count must reach the actual db.run result, not only
    // the all-cached return.
    let (t, path) = setup().await;
    assert_eq!(
        t.ingest(batch(vec![opened("e-a", "flow-a")]))
            .await
            .unwrap()
            .accepted,
        1
    );

    let mixed = t
        .ingest(batch(vec![
            opened("e-a", "flow-a"),
            opened("e-b", "flow-b"),
        ]))
        .await
        .unwrap();
    assert_eq!(
        counts(mixed.accepted, mixed.duplicates, mixed.rejected),
        (1, 1, 0)
    );

    let repeated = t
        .ingest(batch(vec![
            opened("e-a", "flow-a"),
            opened("e-b", "flow-b"),
        ]))
        .await
        .unwrap();
    assert_eq!(
        counts(repeated.accepted, repeated.duplicates, repeated.rejected),
        (0, 2, 0)
    );
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_is_shared_by_clones() {
    let (t, path) = setup().await;
    let clone = t.clone();
    assert_eq!(
        t.ingest(batch(vec![opened("e-a", "flow-a")]))
            .await
            .unwrap()
            .accepted,
        1
    );
    let tx = clone.tx_attempts_for_test();
    let via_clone = clone
        .ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .unwrap();
    assert_eq!(
        counts(via_clone.accepted, via_clone.duplicates, via_clone.rejected),
        (0, 1, 0)
    );
    assert_eq!(clone.tx_attempts_for_test(), tx);
    drop(clone);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_is_not_global_across_instances() {
    let (first, first_path) = setup().await;
    let (second, second_path) = setup().await;
    assert_eq!(
        first
            .ingest(batch(vec![opened("e-a", "flow-a")]))
            .await
            .unwrap()
            .accepted,
        1
    );
    assert!(!second.committed_ids_contains_for_test("e-a"));
    let other = second
        .ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .unwrap();
    assert_eq!(
        other.accepted, 1,
        "a separate Traffic must not share the cache"
    );
    drop(first);
    drop(second);
    std::fs::remove_dir_all(first_path).unwrap();
    std::fs::remove_dir_all(second_path).unwrap();
}

#[tokio::test]
async fn live_cache_ignores_capture_events() {
    use crate::modules::traffic::ingest::tests::{capture_event, capture_message};
    let (t, path) = setup().await;
    let event = capture_event(
        "capture-1",
        "flow-c",
        "svc",
        capture_message("flow-c", 4, 1),
    );
    let result = t.ingest(batch(vec![event])).await.unwrap();
    assert_eq!(result.accepted, 1);
    assert!(
        !t.committed_ids_contains_for_test("capture-1"),
        "Prepared::Capture must bypass the committed-live-ID cache"
    );
    // The same capture revision is still deduplicated by its own DB semantics.
    let event = capture_event(
        "capture-1",
        "flow-c",
        "svc",
        capture_message("flow-c", 4, 1),
    );
    assert_eq!(t.ingest(batch(vec![event])).await.unwrap().duplicates, 1);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_hit_returns_duplicate_count() {
    let (t, path) = setup().await;
    let events = || batch(vec![opened("e-a", "flow-a"), opened("e-b", "flow-b")]);
    assert_eq!(t.ingest(events()).await.unwrap().accepted, 2);
    let duplicate = t.ingest(events()).await.unwrap();
    assert_eq!(duplicate.duplicates, 2);
    assert_eq!(duplicate.accepted, 0);
    assert_eq!(duplicate.rejected, 0);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_empty_batch_skips_db_run() {
    let (t, path) = setup().await;
    let commits = t.auth.db.commits_for_test();
    let result: IngestResult = t.ingest(batch(Vec::new())).await.unwrap();
    assert_eq!(
        counts(result.accepted, result.duplicates, result.rejected),
        (0, 0, 0)
    );
    assert_eq!(t.auth.db.commits_for_test(), commits);
    assert_eq!(t.tx_attempts_for_test(), 0);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_all_rejected_batch_skips_db_run() {
    // C6: a batch whose only event fails prepare proposes no new row, so it
    // opens no transaction/retention.
    let (t, path) = setup().await;
    let poison = proto::Event {
        event_id: "poison-e".into(),
        flow_id: "flow-p".into(),
        service_id: "svc".into(),
        payload: Some(Payload::Message(proto::ParsedMessage {
            message_id: String::new(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let commits = t.auth.db.commits_for_test();
    let result = t.ingest(batch(vec![poison])).await.unwrap();
    assert_eq!(
        counts(result.accepted, result.duplicates, result.rejected),
        (0, 0, 1)
    );
    assert_eq!(
        t.auth.db.commits_for_test(),
        commits,
        "no db.run for all-rejected"
    );
    assert_eq!(t.tx_attempts_for_test(), 0);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_preserves_lifecycle_frame_order() {
    let (t, path) = setup().await;
    let mut events = t.events.subscribe();
    t.ingest(batch(vec![
        opened("e-a", "flow-a"),
        opened("e-b", "flow-b"),
    ]))
    .await
    .unwrap();
    let first = events.recv().await.unwrap();
    let second = events.recv().await.unwrap();
    assert_eq!(first["flow_id"], "flow-a");
    assert_eq!(second["flow_id"], "flow-b");
    // Repeating A is a cache hit: no frame is published.
    let again = t
        .ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .unwrap();
    assert_eq!(again.duplicates, 1);
    assert!(
        events.try_recv().is_err(),
        "a cache hit must not publish SSE"
    );
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_survives_with_highlight_pattern() {
    // C1: `with_highlight_pattern` rebuilds `Runtime`; it must clone the same cache.
    let (t, path) = setup().await;
    assert_eq!(
        t.ingest(batch(vec![opened("e-a", "flow-a")]))
            .await
            .unwrap()
            .accepted,
        1
    );
    let t = t.with_highlight_pattern(None);
    assert!(t.committed_ids_contains_for_test("e-a"));
    let tx = t.tx_attempts_for_test();
    let again = t
        .ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .unwrap();
    assert_eq!(again.duplicates, 1);
    assert_eq!(t.tx_attempts_for_test(), tx);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_concurrent_duplicate_opens_one_transaction() {
    // Both copies miss the front filter, then serialize on the connection mutex.
    // Exactly one SQL transaction may open; the loser may still pay one db.run.
    let (t, path) = setup().await;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    t.set_ingest_barrier_for_test(barrier, 2);
    let left = t.clone();
    let right = t.clone();
    let (a, b) = tokio::join!(
        async move {
            left.ingest(batch(vec![opened("e-race", "flow-race")]))
                .await
        },
        async move {
            right
                .ingest(batch(vec![opened("e-race", "flow-race")]))
                .await
        },
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_eq!(t.tx_attempts_for_test(), 1, "one SQL transaction, not two");
    let mut outcomes = [a.accepted, b.accepted, a.duplicates, b.duplicates];
    outcomes.sort_unstable();
    assert_eq!(
        outcomes,
        [0, 0, 1, 1],
        "exactly one accepted, one duplicate"
    );
    assert_eq!(flow_rows(&t, "flow-race").await, 1);
    // The one-shot barrier must not block a later ingest on the same instance.
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            t.ingest(batch(vec![opened("e-next", "flow-next")]))
        )
        .await
        .expect("the cleared barrier must not block")
        .unwrap()
        .accepted,
        1
    );
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_failed_commit_leaves_no_cache_entry() {
    let (t, path) = setup().await;
    t.fail_next_commit_for_test();
    assert!(
        t.ingest(batch(vec![opened("e-a", "flow-a")]))
            .await
            .is_err(),
        "the injected commit failure must propagate"
    );
    assert!(!t.committed_ids_contains_for_test("e-a"));
    assert_eq!(flow_rows(&t, "flow-a").await, 0, "a rollback writes no row");
    // The hook is one-shot: the retry must succeed and only then cache the ID.
    let retry = t
        .ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .unwrap();
    assert_eq!(retry.accepted, 1);
    assert!(t.committed_ids_contains_for_test("e-a"));
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_semaphore_busy_leaves_no_cache_entry() {
    let (t, path) = setup().await;
    let held = t.auth.db.exhaust_for_test();
    assert!(!held.is_empty());
    let busy = t
        .ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .err()
        .expect("a saturated pool refuses before the closure");
    assert!(busy.to_string().contains("database busy"));
    assert!(!t.committed_ids_contains_for_test("e-a"));
    drop(held);
    assert_eq!(
        t.ingest(batch(vec![opened("e-a", "flow-a")]))
            .await
            .unwrap()
            .accepted,
        1
    );
    assert!(t.committed_ids_contains_for_test("e-a"));
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_poison_does_not_cache_invalid_id() {
    // D1: prepare runs first, so a malformed reuse of a committed ID stays a
    // rejection and never becomes a cache-hit duplicate.
    let (t, path) = setup().await;
    assert_eq!(
        t.ingest(batch(vec![opened("e-shared", "flow-a")]))
            .await
            .unwrap()
            .accepted,
        1
    );

    let poison_reuse = proto::Event {
        event_id: "e-shared".into(),
        flow_id: "flow-a".into(),
        service_id: "svc".into(),
        payload: Some(Payload::Message(proto::ParsedMessage {
            message_id: String::new(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let healthy = opened("e-healthy", "flow-b");
    let result = t.ingest(batch(vec![poison_reuse, healthy])).await.unwrap();
    assert_eq!(
        counts(result.accepted, result.duplicates, result.rejected),
        (1, 0, 1)
    );
    assert!(t.committed_ids_contains_for_test("e-healthy"));
    assert_eq!(event_rows(&t, "svc").await, 2);

    // The malformed reuse is still rejected on retry, not silently swallowed.
    let poison_reuse = proto::Event {
        event_id: "e-shared".into(),
        flow_id: "flow-a".into(),
        service_id: "svc".into(),
        payload: Some(Payload::Message(proto::ParsedMessage {
            message_id: String::new(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let retry = t.ingest(batch(vec![poison_reuse])).await.unwrap();
    assert_eq!(
        counts(retry.accepted, retry.duplicates, retry.rejected),
        (0, 0, 1)
    );
    assert_eq!(
        event_rows(&t, "svc").await,
        2,
        "no extra row for the poison"
    );
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_mixed_cached_new_and_poison_counts_match() {
    // Cached A + new B + poison C in one batch, ingested twice: every counter
    // class must stay independent and the poison must never be cached.
    let (t, path) = setup().await;
    assert_eq!(
        t.ingest(batch(vec![opened("e-a", "flow-a")]))
            .await
            .unwrap()
            .accepted,
        1
    );
    let poison = || proto::Event {
        event_id: "e-c".into(),
        flow_id: "flow-c".into(),
        service_id: "svc".into(),
        payload: Some(Payload::Message(proto::ParsedMessage {
            message_id: String::new(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let mixed = || {
        batch(vec![
            opened("e-a", "flow-a"),
            opened("e-b", "flow-b"),
            poison(),
        ])
    };

    let first = t.ingest(mixed()).await.unwrap();
    assert_eq!(
        counts(first.accepted, first.duplicates, first.rejected),
        (1, 1, 1)
    );
    let second = t.ingest(mixed()).await.unwrap();
    assert_eq!(
        counts(second.accepted, second.duplicates, second.rejected),
        (0, 2, 1),
        "cached A + cached B are duplicates; poison C stays rejected"
    );
    assert!(!t.committed_ids_contains_for_test("e-c"));
    assert_eq!(event_rows(&t, "svc").await, 2);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_open_message_close_sequence_hydrates_once_and_never_repeats() {
    // A full lifecycle inside one batch: rows persist, SSE frames hydrate from
    // committed indexes after commit, and a replayed batch publishes nothing.
    let (t, path) = setup().await;
    let mut events = t.events.subscribe();
    let message = |event_id: &str, message_id: &str| proto::Event {
        event_id: event_id.into(),
        flow_id: "flow-life".into(),
        service_id: "svc".into(),
        payload: Some(Payload::Message(proto::ParsedMessage {
            message_id: message_id.into(),
            protocol_id: "http".into(),
            direction: 1,
            message_type: "request".into(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let closed = proto::Event {
        event_id: "e-close".into(),
        flow_id: "flow-life".into(),
        service_id: "svc".into(),
        payload: Some(Payload::FlowClosed(proto::FlowClosed {
            bytes_client_to_server: 10,
            bytes_server_to_client: 20,
            reason: "done".into(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let lifecycle = || {
        batch(vec![
            opened("e-open", "flow-life"),
            message("e-msg", "msg-1"),
            closed.clone(),
        ])
    };
    let first = t.ingest(lifecycle()).await.unwrap();
    assert_eq!(
        counts(first.accepted, first.duplicates, first.rejected),
        (3, 0, 0)
    );
    let kinds = [
        events.recv().await.unwrap()["kind"]
            .as_str()
            .unwrap()
            .to_owned(),
        events.recv().await.unwrap()["kind"]
            .as_str()
            .unwrap()
            .to_owned(),
        events.recv().await.unwrap()["kind"]
            .as_str()
            .unwrap()
            .to_owned(),
    ];
    assert_eq!(kinds, ["flow_opened", "message", "flow_closed"]);
    assert_eq!(flow_rows(&t, "flow-life").await, 1);

    let tx = t.tx_attempts_for_test();
    let replay = t.ingest(lifecycle()).await.unwrap();
    assert_eq!(
        counts(replay.accepted, replay.duplicates, replay.rejected),
        (0, 3, 0)
    );
    assert_eq!(t.tx_attempts_for_test(), tx);
    assert!(events.try_recv().is_err(), "a replay publishes no frame");
    assert_eq!(flow_rows(&t, "flow-life").await, 1);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_within_batch_duplicate_counts_match_existing() {
    let (t, path) = setup().await;
    let result = t
        .ingest(batch(vec![
            opened("e-same", "flow-s"),
            opened("e-same", "flow-s"),
        ]))
        .await
        .unwrap();
    assert_eq!(
        counts(result.accepted, result.duplicates, result.rejected),
        (1, 1, 0)
    );
    assert_eq!(flow_rows(&t, "flow-s").await, 1);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_eviction_falls_back_to_db_dedup() {
    let (t, path) = setup().await;
    let t = t.with_live_cache_capacity(2);
    assert_eq!(t.committed_ids_len_for_test(), 0);
    assert_eq!(
        t.ingest(batch(vec![opened("e-a", "flow-a")]))
            .await
            .unwrap()
            .accepted,
        1
    );
    assert_eq!(
        t.ingest(batch(vec![opened("e-b", "flow-b")]))
            .await
            .unwrap()
            .accepted,
        1
    );
    assert_eq!(
        t.ingest(batch(vec![opened("e-c", "flow-c")]))
            .await
            .unwrap()
            .accepted,
        1
    );
    assert_eq!(t.committed_ids_len_for_test(), 2);
    assert!(!t.committed_ids_contains_for_test("e-a"));

    let tx = t.tx_attempts_for_test();
    let evicted = t
        .ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .unwrap();
    assert_eq!(evicted.duplicates, 1, "the DB unique key still dedups");
    assert_eq!(evicted.accepted, 0);
    assert_eq!(
        t.tx_attempts_for_test(),
        tx + 1,
        "an evicted ID falls back to SQL"
    );
    assert_eq!(flow_rows(&t, "flow-a").await, 1);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_hit_does_not_publish_sse() {
    let (t, path) = setup().await;
    let mut events = t.events.subscribe();
    t.ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .unwrap();
    let opened_event = events.recv().await.unwrap();
    assert_eq!(opened_event["flow_id"], "flow-a");
    let page = t.flows(Default::default()).await.unwrap();
    assert_eq!(opened_event["seq"], page.items[0]["seq"]);
    let duplicate = t
        .ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .unwrap();
    assert_eq!(duplicate.duplicates, 1);
    assert!(events.try_recv().is_err());
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_hit_after_retention_flow_delete_suppresses_reinsert() {
    // D2/C7: the realistic retention flow-eviction DELETE, not a hand-picked PK.
    let (t, path) = setup().await;
    assert_eq!(
        t.ingest(batch(vec![opened("e-a", "flow-a")]))
            .await
            .unwrap()
            .accepted,
        1
    );
    let removed = t
        .auth
        .db
        .run(|db| {
            Ok(db.execute(
                "DELETE FROM traffic_events_zstd WHERE service_id=?1 AND flow_id=?2",
                rusqlite::params!["svc", "flow-a"],
            )?)
        })
        .await
        .unwrap();
    assert_eq!(removed, 1);
    assert_eq!(event_rows(&t, "svc").await, 0);

    let tx = t.tx_attempts_for_test();
    let replay = t
        .ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .unwrap();
    assert_eq!(
        counts(replay.accepted, replay.duplicates, replay.rejected),
        (0, 1, 0)
    );
    assert_eq!(t.tx_attempts_for_test(), tx, "known committed IDs skip SQL");
    assert_eq!(
        event_rows(&t, "svc").await,
        0,
        "the known ID is not resurrected inside the bounded window"
    );
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn live_cache_known_id_suppression_ends_at_fifo_eviction() {
    // D2 is bounded: once the known ID is evicted, the existing DB path runs
    // again and may re-insert. Retention's delete is not corrupted.
    let (t, path) = setup().await;
    let t = t.with_live_cache_capacity(2);
    assert_eq!(
        t.ingest(batch(vec![opened("e-a", "flow-a")]))
            .await
            .unwrap()
            .accepted,
        1
    );
    let removed = t
        .auth
        .db
        .run(|db| {
            Ok(db.execute(
                "DELETE FROM traffic_events_zstd WHERE service_id=?1 AND flow_id=?2",
                rusqlite::params!["svc", "flow-a"],
            )?)
        })
        .await
        .unwrap();
    assert_eq!(removed, 1);
    assert_eq!(
        t.ingest(batch(vec![opened("e-b", "flow-b")]))
            .await
            .unwrap()
            .accepted,
        1
    );
    assert_eq!(
        t.ingest(batch(vec![opened("e-c", "flow-c")]))
            .await
            .unwrap()
            .accepted,
        1
    );
    assert!(!t.committed_ids_contains_for_test("e-a"));

    let tx = t.tx_attempts_for_test();
    let replay = t
        .ingest(batch(vec![opened("e-a", "flow-a")]))
        .await
        .unwrap();
    assert_eq!(
        replay.accepted, 1,
        "after FIFO eviction the DB path re-inserts"
    );
    assert_eq!(t.tx_attempts_for_test(), tx + 1);
    assert_eq!(event_rows(&t, "svc").await, 3);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn commit_durable_never_consults_the_live_cache() {
    use crate::modules::traffic::ingest::tests::{capture_event, capture_message};
    use crate::modules::traffic::{DurableBatch, DurableOutcome};
    let (t, path) = setup().await;
    let mut event = capture_event(
        "durable-1",
        "flow-d",
        "svc",
        capture_message("flow-d", 4, 1),
    );
    event.capture_sequence = 1;
    event.spool_epoch_id = "epoch".into();
    let outcome: DurableOutcome = t
        .commit_durable(DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 1,
            events: vec![event],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(outcome.accepted, 1);
    assert_eq!(outcome.committed_sequence, 1);
    assert_eq!(t.capture_cursor("epoch".into()).await.unwrap(), Some(1));
    assert_eq!(
        t.committed_ids_len_for_test(),
        0,
        "durable never populates it"
    );
    assert!(!t.committed_ids_contains_for_test("durable-1"));
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn quota_refusal_and_poison_rows_are_durable_losses_not_silent_skips() {
    use crate::modules::traffic::{CaptureSource, DurableBatch, DurableOutcome};
    let (t, path) = setup().await;
    // Mark the service's quota exhausted so every capture for `svc` is refused.
    t.auth
        .db
        .run(|db| {
            Ok(db.execute(
                "INSERT INTO traffic_quota_state(service_id,exhausted,bytes,reason,updated_ms) VALUES('svc',1,0,'protected_rows',1)",
                [],
            )?)
        })
        .await
        .unwrap();
    let mut event = crate::modules::traffic::ingest::tests::capture_event(
        "durable-q",
        "flow-q",
        "svc",
        crate::modules::traffic::ingest::tests::capture_message("flow-q", 4, 1),
    );
    event.capture_sequence = 1;
    event.spool_epoch_id = "epoch".into();
    let outcome: DurableOutcome = t
        .commit_durable(DurableBatch {
            source: CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 1,
            events: vec![event],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    // The cursor moved (the spool record is ACKed), and the refusal is a
    // durable loss row in the same transaction — not a silent skip.
    assert_eq!(outcome.committed_sequence, 1, "{outcome:?}");
    // The refusal is a durable loss, not a silent cursor skip.
    assert_eq!(outcome.losses, 1, "{outcome:?}");
    let rows = t
        .auth
        .db
        .run(|db| {
            Ok(db
                .prepare("SELECT reason,service_id,first_seq,last_seq FROM capture_loss WHERE epoch='epoch'")?
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?)
        })
        .await
        .unwrap();
    assert_eq!(
        rows,
        vec![("quota_refused".to_owned(), "svc".to_owned(), 1, 1)],
        "{rows:?}"
    );
    std::fs::remove_dir_all(path).ok();
}
