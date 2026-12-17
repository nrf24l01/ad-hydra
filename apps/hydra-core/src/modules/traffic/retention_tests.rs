use super::repository::Traffic;
use hydra_wire::v1::{self as p, event::Payload};

use super::tests::setup;
fn opening(id: &str, service: &str) -> p::Event {
    p::Event {
        event_id: format!("open-{id}"),
        flow_id: id.into(),
        service_id: service.into(),
        payload: Some(Payload::FlowOpened(p::FlowOpened {
            transport: 1,
            ..Default::default()
        })),
        ..Default::default()
    }
}
fn message(id: &str, service: &str) -> p::Event {
    p::Event {
        event_id: format!("event-{id}"),
        flow_id: id.into(),
        service_id: service.into(),
        payload: Some(Payload::Message(p::ParsedMessage {
            message_id: format!("message-{id}"),
            fields: Some(p::FieldObject {
                fields: std::collections::HashMap::from([(
                    "utf8.text".into(),
                    p::FieldValue {
                        value: Some(p::field_value::Value::StringValue(
                            "Hello world\n".repeat(2000),
                        )),
                    },
                )]),
            }),
            ..Default::default()
        })),
        ..Default::default()
    }
}
#[tokio::test]
async fn decoded_rows_are_compressed_at_three_and_api_fields_roundtrip() {
    let (traffic, path) = setup().await;
    traffic
        .ingest(p::EventBatch {
            events: vec![opening("a", "aquarius"), message("a", "aquarius")],
            ..Default::default()
        })
        .await
        .unwrap();
    traffic
        .auth
        .db
        .run(|db| {
            let blob: Vec<u8> = db.query_row(
                "SELECT data FROM traffic_messages_zstd WHERE id='message-a'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(&blob[..4], &[0x28, 0xb5, 0x2f, 0xfd]);
            assert!(blob.len() < 1000);
            let text: String = db.query_row(
                "SELECT data FROM traffic_messages WHERE id='message-a'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(
                blob,
                hydra_compression::encode_at_level(text.as_bytes(), 3)?
            );
            let used: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='aquarius'",
                [],
                |r| r.get(0),
            )?;
            assert!(used < 3000);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        traffic.message("message-a".into()).await.unwrap().unwrap()["fields"]["utf8.text"]["value"],
        "Hello world\n".repeat(2000)
    );
    let reopened = Traffic::open(traffic.auth.clone()).await.unwrap();
    assert!(
        reopened
            .message("message-a".into())
            .await
            .unwrap()
            .is_some()
    );
    drop(reopened);
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

fn closing(id: &str, service: &str) -> p::Event {
    p::Event {
        event_id: format!("close-{id}"),
        flow_id: id.into(),
        service_id: service.into(),
        payload: Some(Payload::FlowClosed(p::FlowClosed {
            reason: "eof".into(),
            ..Default::default()
        })),
        ..Default::default()
    }
}
#[tokio::test]
async fn service_rotation_preserves_other_services_and_favorites_and_removes_whole_sessions() {
    let (traffic, path) = setup().await;
    for (id, service) in [
        ("a1", "aquarius"),
        ("a2", "aquarius"),
        ("a3", "aquarius"),
        ("b1", "ark"),
    ] {
        traffic
            .ingest(p::EventBatch {
                events: vec![
                    opening(id, service),
                    message(id, service),
                    closing(id, service),
                ],
                ..Default::default()
            })
            .await
            .unwrap();
    }
    traffic.auth.db.run(|db|{
        db.execute("INSERT INTO traffic_favorites(flow_id,raw_history_state) VALUES('a1','saved')",[])?;
        let before:i64=db.query_row("SELECT bytes FROM traffic_budget WHERE id=1",[],|r|r.get(0))?;
        let ark:i64=db.query_row("SELECT bytes FROM traffic_service_budget WHERE service_id='ark'",[],|r|r.get(0))?;
        // One byte of total pressure: the oldest evictable session (a2; a1 is
        // pinned) is removed whole, across the store, nothing else.
        let tx=db.transaction()?;super::retention::enforce(&tx,before-1)?;tx.commit()?;
        assert_eq!(db.query_row("SELECT count(*) FROM traffic_flows WHERE id IN ('a1','a3','b1')",[],|r|r.get::<_,i64>(0))?,3);
        assert_eq!(db.query_row("SELECT count(*) FROM traffic_flows WHERE id='a2'",[],|r|r.get::<_,i64>(0))?,0);
        assert_eq!(db.query_row("SELECT count(*) FROM traffic_messages WHERE flow_id='a2'",[],|r|r.get::<_,i64>(0))?,0);
        assert_eq!(db.query_row("SELECT count(*) FROM traffic_events WHERE flow_id='a2'",[],|r|r.get::<_,i64>(0))?,0);
        assert_eq!(db.query_row("SELECT bytes FROM traffic_service_budget WHERE service_id='ark'",[],|r|r.get::<_,i64>(0))?,ark);
        let counted:i64=db.query_row("SELECT sum(bytes) FROM traffic_service_budget",[],|r|r.get(0))?;
        let actual:i64=db.query_row("SELECT (SELECT COALESCE(sum(length(data)),0) FROM traffic_events_zstd)+(SELECT COALESCE(sum(length(data)),0) FROM traffic_messages_zstd)+(SELECT COALESCE(sum(length(data)),0) FROM traffic_flows_zstd)",[],|r|r.get(0))?;
        assert_eq!(actual,counted);
        assert_eq!(actual,db.query_row("SELECT bytes FROM traffic_budget",[],|r|r.get::<_,i64>(0))?);
        Ok(())
    }).await.unwrap();
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn active_tail_rotation_keeps_the_session_card_and_reports_incomplete_history() {
    let (traffic, path) = setup().await;
    let mut events = vec![opening("active", "aquarius")];
    for i in 0..100 {
        let mut event = message("active", "aquarius");
        event.event_id = format!("event-{i}");
        if let Some(Payload::Message(m)) = &mut event.payload {
            m.message_id = format!("message-{i}")
        }
        events.push(event);
    }
    traffic
        .ingest(p::EventBatch {
            events,
            ..Default::default()
        })
        .await
        .unwrap();
    traffic
        .auth
        .db
        .run(|db| {
            let before: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='aquarius'",
                [],
                |r| r.get(0),
            )?;
            let tx = db.transaction()?;
            super::retention::enforce(&tx, before / 2)?;
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap();
    let flow = traffic.flow("active".into()).await.unwrap().unwrap();
    assert_eq!(flow["decoded_incomplete"], true);
    assert!(
        !traffic
            .messages("active".into(), Default::default())
            .await
            .unwrap()
            .items
            .is_empty()
    );
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn legacy_json_migrates_and_recovers_cards_for_retained_orphan_messages() {
    use crate::{
        infrastructure::{crypto::Crypto, db::Database},
        modules::auth::AuthState,
    };
    let path = std::env::temp_dir().join(format!("hydra-decoded-legacy-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = Database::open(path.join("db")).await.unwrap();
    db.run(|db|{
  let open=serde_json::json!({"kind":"flow_opened","flow_id":"legacy","service_id":"aquarius","occurred_ms":123,"client":{"ip":"127.0.0.1","port":1234},"transport":1});
  let message=serde_json::json!({"kind":"message","flow_id":"legacy","service_id":"aquarius","event_id":"legacy-message-event","message_id":"legacy-message","direction":2,"fields":{"utf8.text":{"type":"string","value":"saved answer"}}});
  let mut missing=message.clone();missing["message_id"]="legacy-second".into();missing["event_id"]="legacy-second-event".into();missing["fields"]["utf8.text"]["value"]="recovered second answer".into();
  let closed=serde_json::json!({"kind":"flow_closed","flow_id":"legacy","service_id":"aquarius","reason":"eof"});
  for (id,kind,data) in [("legacy-open","flow_opened",open),("legacy-message-event","message",message.clone()),("legacy-second-event","message",missing),("legacy-close","flow_closed",closed)] {db.execute("INSERT INTO traffic_events(event_id,flow_id,kind,data) VALUES(?1,'legacy',?2,?3)",rusqlite::params![id,kind,data.to_string()])?;}
  db.execute("INSERT INTO traffic_messages(id,flow_id,service_id,occurred_ms,data) VALUES('legacy-message','legacy','aquarius',123,?1)",[message.to_string()])?;
  Ok(())
 }).await.unwrap();
    let traffic = Traffic::open(AuthState::new(db, Crypto::load(&path.join("key")).unwrap()))
        .await
        .unwrap();
    let recovered = traffic
        .messages("legacy".into(), Default::default())
        .await
        .unwrap();
    assert_eq!(
        recovered
            .items
            .iter()
            .map(|m| m["message_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["legacy-message", "legacy-second"]
    );
    assert_eq!(
        recovered.items[1]["fields"]["utf8.text"]["value"],
        "recovered second answer"
    );
    let flow = traffic.flow("legacy".into()).await.unwrap().unwrap();
    assert_eq!(flow["closed"]["reason"], "eof");
    assert_eq!(
        traffic
            .message("legacy-message".into())
            .await
            .unwrap()
            .unwrap()["fields"]["utf8.text"]["value"],
        "saved answer"
    );
    traffic
        .auth
        .db
        .run(|db| {
            let storage: String = db.query_row(
                "SELECT typeof(data) FROM traffic_messages_zstd WHERE id='legacy-message'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(storage, "blob");
            Ok(())
        })
        .await
        .unwrap();
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn event_only_active_raw_sessions_can_rotate_without_stalling_ingest() {
    let (traffic, path) = setup().await;
    let mut events = vec![opening("active-raw", "aquarius")];
    for i in 0..100 {
        events.push(p::Event {
            event_id: format!("raw-hit-{i}"),
            flow_id: "active-raw".into(),
            service_id: "aquarius".into(),
            payload: Some(Payload::RuleHit(p::RuleHit {
                rule_id: "raw-alert".into(),
                mode: 1,
                action: 2,
                ..Default::default()
            })),
            ..Default::default()
        });
    }
    traffic
        .ingest(p::EventBatch {
            events,
            ..Default::default()
        })
        .await
        .unwrap();
    traffic
        .auth
        .db
        .run(|db| {
            let before: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='aquarius'",
                [],
                |r| r.get(0),
            )?;
            let tx = db.transaction()?;
            super::retention::enforce(&tx, before / 2)?;
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        traffic.flow("active-raw".into()).await.unwrap().unwrap()["decoded_incomplete"],
        true
    );
    traffic
        .ingest(p::EventBatch {
            events: vec![closing("active-raw", "aquarius")],
            ..Default::default()
        })
        .await
        .unwrap();
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A bounded pass never loops until the budget is met, and a service whose rows
/// are all protected reports exhaustion instead of failing the transaction.
#[tokio::test]
async fn a_protected_service_reports_exhaustion_instead_of_failing_the_batch() {
    let (traffic, path) = setup().await;
    // One pinned flow holds every byte of the service budget.
    traffic
        .ingest(p::EventBatch {
            events: vec![
                opening("pinned", "aquarius"),
                message("pinned", "aquarius"),
                closing("pinned", "aquarius"),
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    traffic
        .auth
        .db
        .run(|db| {
            db.execute(
                "INSERT INTO traffic_favorites(flow_id,raw_history_state) VALUES('pinned','saved')",
                [],
            )?;
            let used: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='aquarius'",
                [],
                |r| r.get(0),
            )?;
            // Demand less than what is stored: only the pinned row can be freed,
            // and it must not be evicted.
            let tx = db.transaction()?;
            let disposition = super::retention::enforce_bounded(&tx, used - 1, "epoch")?;
            tx.commit()?;
            assert_eq!(
                disposition,
                super::retention::QuotaDisposition::QuotaExhausted {
                    service_id: "aquarius".into(),
                    blocking_reason: "protected_rows",
                }
            );
            // The pinned session is untouched.
            assert_eq!(
                db.query_row("SELECT count(*) FROM traffic_flows WHERE id='pinned'", [], |r| r
                    .get::<_, i64>(0))?,
                1
            );
            // One explicit, bounded disposition and a visible service flag.
            assert_eq!(
                db.query_row(
                    "SELECT count(*) FROM capture_loss WHERE service_id='aquarius' AND reason='quota_exhausted'",
                    [],
                    |r| r.get::<_, i64>(0)
                )?,
                1
            );
            assert_eq!(
                db.query_row(
                    "SELECT exhausted FROM traffic_quota_state WHERE service_id='aquarius'",
                    [],
                    |r| r.get::<_, i64>(0)
                )?,
                1
            );
            Ok(())
        })
        .await
        .unwrap();
    // A healthy, unpinned service still ingests: no global rollback.
    traffic
        .ingest(p::EventBatch {
            events: vec![
                opening("healthy", "ark"),
                message("healthy", "ark"),
                closing("healthy", "ark"),
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        traffic.flow("healthy".into()).await.unwrap().is_some(),
        "another service is unaffected by the exhausted one"
    );
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// The maintenance pass is bounded: one call removes at most `VICTIMS_PER_PASS`
/// rows even when the service stays over budget.
#[tokio::test]
async fn a_maintenance_pass_is_bounded_in_victims() {
    let (traffic, path) = setup().await;
    let mut events = vec![opening("big", "aquarius")];
    for i in 0..(super::retention::VICTIMS_PER_PASS + 20) {
        let mut event = message("big", "aquarius");
        event.event_id = format!("bounded-{i}");
        if let Some(Payload::Message(m)) = &mut event.payload {
            m.message_id = format!("bounded-{i}");
        }
        events.push(event);
    }
    // The flow stays active, so the pass can only use the individual-message
    // branch: the victim bound is then exact rather than one whole session.
    traffic
        .ingest(p::EventBatch {
            events,
            ..Default::default()
        })
        .await
        .unwrap();
    let removed = traffic
        .auth
        .db
        .run(|db| {
            let before: i64 =
                db.query_row("SELECT count(*) FROM traffic_messages", [], |r| r.get(0))?;
            let tx = db.transaction()?;
            super::retention::enforce_bounded(&tx, 1, "epoch")?;
            tx.commit()?;
            let after: i64 =
                db.query_row("SELECT count(*) FROM traffic_messages", [], |r| r.get(0))?;
            Ok(before - after)
        })
        .await
        .unwrap();
    assert!(
        removed <= super::retention::VICTIMS_PER_PASS as i64,
        "one pass removed {removed} rows"
    );
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Eviction records the trusted extent in the same transaction as the delete, so
/// a replay cannot resurrect what retention removed.
#[tokio::test]
async fn eviction_raises_the_floor_and_watermark_in_the_same_transaction() {
    let (traffic, path) = setup().await;
    // A durable capture message at sequence 7, ordinal 4, direction 2.
    let mut message = crate::modules::traffic::ingest::tests::capture_message("flow", 4, 1);
    message.ordinal = 4;
    message.message_id = "flow:2:4".into();
    message.body_ref.as_mut().unwrap().message_id = "flow:2:4".into();
    let event = crate::modules::traffic::ingest::tests::capture_event("e1", "flow", "svc", message);
    let mut event = event;
    event.capture_sequence = 7;
    event.spool_epoch_id = "epoch".into();
    traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 7,
            events: vec![event],
            losses: Vec::new(),
        })
        .await
        .unwrap();

    let (floor, watermark, tombstoned) = traffic
        .auth
        .db
        .run(|db| {
            let used: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='svc'",
                [],
                |r| r.get(0),
            )?;
            let tx = db.transaction()?;
            super::retention::enforce_bounded(&tx, used - 1, "epoch")?;
            tx.commit()?;
            let floor: i64 = db.query_row(
                "SELECT evicted_through_seq FROM capture_floor WHERE service_id='svc' AND epoch='epoch'",
                [],
                |r| r.get(0),
            )?;
            let watermark: i64 = db.query_row(
                "SELECT max_ordinal FROM flow_message_watermark WHERE flow_id='flow' AND direction=2",
                [],
                |r| r.get(0),
            )?;
            let tombstoned: i64 = db.query_row(
                "SELECT count(*) FROM traffic_message_tombstones WHERE message_id='flow:2:4'",
                [],
                |r| r.get(0),
            )?;
            Ok((floor, watermark, tombstoned))
        })
        .await
        .unwrap();
    assert_eq!(floor, 7, "the floor is the evicted row's durable sequence");
    assert_eq!(
        watermark, 4,
        "the ordinal watermark follows the evicted row"
    );
    assert_eq!(tombstoned, 1, "a bounded tombstone answers late replays");

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A flow eviction records a flow tombstone and the highest sequence it held.
#[tokio::test]
async fn a_flow_eviction_records_a_bounded_flow_tombstone() {
    let (traffic, path) = setup().await;
    let mut message = crate::modules::traffic::ingest::tests::capture_message("gone", 4, 1);
    message.message_id = "gone:2:1".into();
    message.body_ref.as_mut().unwrap().message_id = "gone:2:1".into();
    let mut event =
        crate::modules::traffic::ingest::tests::capture_event("e1", "gone", "svc", message);
    event.capture_sequence = 3;
    event.spool_epoch_id = "epoch".into();
    traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 3,
            events: vec![event],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    // A closed session is the flow-victim branch.
    traffic
        .auth
        .db
        .run(|db| {
            db.execute(
                "UPDATE traffic_flows SET data=json_set(data,'$.closed',json('{\"reason\":\"eof\"}')) WHERE id='gone'",
                [],
            )?;
            // The real flow_closed ingest also stamps the indexed column; do
            // both here, as ingest would.
            db.execute(
                "UPDATE traffic_flows_zstd SET closed_ms=occurred_ms WHERE id='gone'",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let (floor, tombstoned) = traffic
        .auth
        .db
        .run(|db| {
            let used: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='svc'",
                [],
                |r| r.get(0),
            )?;
            let tx = db.transaction()?;
            super::retention::enforce_bounded(&tx, used - 1, "epoch")?;
            tx.commit()?;
            let floor: i64 = db.query_row(
                "SELECT evicted_through_seq FROM capture_floor WHERE service_id='svc' AND epoch='epoch'",
                [],
                |r| r.get(0),
            )?;
            let tombstoned: i64 = db.query_row(
                "SELECT count(*) FROM traffic_flow_tombstones WHERE flow_id='gone'",
                [],
                |r| r.get(0),
            )?;
            Ok((floor, tombstoned))
        })
        .await
        .unwrap();
    assert_eq!(floor, 3);
    assert_eq!(tombstoned, 1);
    assert!(
        traffic.flow("gone".into()).await.unwrap().is_none(),
        "the evicted flow is gone"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A durable capture event at `seq` for `flow`.
fn durable_event(seq: u64, epoch: &str, flow: &str) -> p::Event {
    let mut message = crate::modules::traffic::ingest::tests::capture_message(flow, 4, 1);
    message.message_id = format!("{flow}:2:1");
    message.body_ref.as_mut().unwrap().message_id = message.message_id.clone();
    let mut event = crate::modules::traffic::ingest::tests::capture_event(
        &format!("e{seq}"),
        flow,
        "svc",
        message,
    );
    event.capture_sequence = seq;
    event.spool_epoch_id = epoch.into();
    event
}

/// A live ingest batch has no spool epoch, but it can still evict a row the
/// durable consumer wrote. The floor must use the evicted row's own epoch, or a
/// later durable replay would resurrect it.
#[tokio::test]
async fn a_live_eviction_raises_the_floor_under_the_rows_own_epoch() {
    let (traffic, path) = setup().await;
    // A durable capture row at sequence 5 under epoch "spool-1".
    let mut message = crate::modules::traffic::ingest::tests::capture_message("flow", 4, 1);
    message.message_id = "flow:2:1".into();
    message.body_ref.as_mut().unwrap().message_id = "flow:2:1".into();
    let mut event =
        crate::modules::traffic::ingest::tests::capture_event("e1", "flow", "svc", message);
    event.capture_sequence = 5;
    event.spool_epoch_id = "spool-1".into();
    traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "spool-1".into(),
            through_sequence: 5,
            events: vec![event],
            losses: Vec::new(),
        })
        .await
        .unwrap();

    // Evict it from a *live* pass, which has no epoch of its own.
    let (floor_epoch, floor) = traffic
        .auth
        .db
        .run(|db| {
            let used: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='svc'",
                [],
                |r| r.get(0),
            )?;
            let tx = db.transaction()?;
            super::retention::enforce_bounded(&tx, used - 1, "")?;
            tx.commit()?;
            let row = db.query_row(
                "SELECT epoch,evicted_through_seq FROM capture_floor WHERE service_id='svc'",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            );
            match row {
                Ok(found) => Ok(found),
                Err(rusqlite::Error::QueryReturnedNoRows) => Ok((String::new(), 0)),
                Err(error) => Err(error.into()),
            }
        })
        .await
        .unwrap();
    assert_eq!(
        floor_epoch, "spool-1",
        "the floor is scoped to the evicted row's epoch, not the live batch"
    );
    assert_eq!(floor, 5);

    // A durable replay of that sequence is now dropped instead of resurrected.
    // Sequence 5 is at the floor, and the same message also sits at the ordinal
    // watermark raised by the trim; either proof is enough.
    let mut replay = crate::modules::traffic::ingest::tests::capture_message("flow", 4, 1);
    replay.message_id = "flow:2:1".into();
    replay.body_ref.as_mut().unwrap().message_id = "flow:2:1".into();
    let mut event =
        crate::modules::traffic::ingest::tests::capture_event("e1", "flow", "svc", replay);
    event.capture_sequence = 5;
    event.spool_epoch_id = "spool-1".into();
    let outcome = traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "spool-1".into(),
            through_sequence: 5,
            events: vec![event],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(outcome.late_after_floor, 1);
    assert!(
        traffic.message("flow:2:1".into()).await.unwrap().is_none(),
        "a replay below the floor is not resurrected"
    );

    // A different flow at the same evicted sequence is refused by the floor too,
    // and never creates a stub.
    let mut other = crate::modules::traffic::ingest::tests::capture_message("fresh", 4, 1);
    other.message_id = "fresh:2:1".into();
    other.body_ref.as_mut().unwrap().message_id = "fresh:2:1".into();
    let mut event =
        crate::modules::traffic::ingest::tests::capture_event("e9", "fresh", "svc", other);
    event.capture_sequence = 5;
    event.spool_epoch_id = "spool-1".into();
    let outcome = traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "spool-1".into(),
            through_sequence: 5,
            events: vec![event],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(outcome.late_after_floor, 1);
    assert!(
        traffic
            .flows(super::Query::default())
            .await
            .unwrap()
            .items
            .iter()
            .all(|flow| flow["flow_id"] != "fresh"),
        "a replay below the floor does not recreate a flow stub"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Flow-eviction metadata is bounded: the flow's own ordinal watermarks are
/// dropped with it, and the table has a hard cap.
#[tokio::test]
async fn flow_eviction_removes_its_watermarks_and_the_table_is_capped() {
    let (traffic, path) = setup().await;
    let mut message = crate::modules::traffic::ingest::tests::capture_message("gone", 4, 1);
    message.message_id = "gone:2:1".into();
    message.body_ref.as_mut().unwrap().message_id = "gone:2:1".into();
    let mut event =
        crate::modules::traffic::ingest::tests::capture_event("e1", "gone", "svc", message);
    event.capture_sequence = 3;
    event.spool_epoch_id = "epoch".into();
    traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 3,
            events: vec![event],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    traffic
        .auth
        .db
        .run(|db| {
            db.execute(
                "UPDATE traffic_flows SET data=json_set(data,'$.closed',json('{\"reason\":\"eof\"}')) WHERE id='gone'",
                [],
            )?;
            // The real flow_closed ingest also stamps the indexed column; do
            // both here, as ingest would.
            db.execute(
                "UPDATE traffic_flows_zstd SET closed_ms=occurred_ms WHERE id='gone'",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let watermarks = traffic
        .auth
        .db
        .run(|db| {
            let used: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='svc'",
                [],
                |r| r.get(0),
            )?;
            let tx = db.transaction()?;
            super::retention::enforce_bounded(&tx, used - 1, "epoch")?;
            tx.commit()?;
            Ok(db.query_row(
                "SELECT count(*) FROM flow_message_watermark WHERE flow_id='gone'",
                [],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        watermarks, 0,
        "an evicted flow leaves no ordinal watermark behind"
    );
    // The tombstone carries the authoritative epoch/sequence proof.
    let (epoch, through): (String, i64) = traffic
        .auth
        .db
        .run(|db| {
            Ok(db.query_row(
                "SELECT spool_epoch_id,evicted_through_seq FROM traffic_flow_tombstones WHERE flow_id='gone'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(epoch, "epoch");
    assert_eq!(through, 3);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A flow tombstone is epoch/sequence proof, so it never drops a new flow whose
/// sequence is above the evicted watermark.
#[tokio::test]
async fn a_flow_tombstone_does_not_drop_a_newer_flow_sequence() {
    let (traffic, path) = setup().await;
    traffic
        .auth
        .db
        .run(|db| {
            db.execute(
                "INSERT INTO traffic_flow_tombstones(flow_id,service_id,evicted_ms,reason,spool_epoch_id,evicted_through_seq) VALUES('reused','svc',0,'quota','epoch',4)",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    // A genuinely new sequence above the evicted watermark is retained.
    let outcome = traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 9,
            events: vec![durable_event(9, "epoch", "reused")],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(outcome.late_after_floor, 0);
    assert_eq!(outcome.accepted, 1);
    assert!(
        traffic
            .message("reused:2:1".into())
            .await
            .unwrap()
            .is_some()
    );
    // A replay at or below the watermark in the same epoch is refused.
    let outcome = traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 9,
            events: vec![durable_event(4, "epoch", "reused")],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(outcome.late_after_floor, 1);
    // The SAME flow id in a new epoch never applies this tombstone: the proof is
    // (epoch, sequence), so an epoch change starts clean rather than dropping a
    // legitimate new row. A distinct ordinal keeps this an insert, so the
    // assertion actually exercises the guard instead of a revision duplicate.
    let mut next_epoch = crate::modules::traffic::ingest::tests::capture_message("reused", 4, 1);
    next_epoch.ordinal = 2;
    next_epoch.message_id = "reused:2:2".into();
    next_epoch.body_ref.as_mut().unwrap().message_id = "reused:2:2".into();
    let mut event =
        crate::modules::traffic::ingest::tests::capture_event("e2", "reused", "svc", next_epoch);
    event.capture_sequence = 2;
    event.spool_epoch_id = "epoch-2".into();
    let outcome = traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch-2".into(),
            through_sequence: 2,
            events: vec![event],
            losses: Vec::new(),
        })
        .await
        .unwrap();
    assert_eq!(outcome.late_after_floor, 0);
    assert_eq!(outcome.accepted, 1, "the new epoch's row is stored");
    assert!(
        traffic
            .message("reused:2:2".into())
            .await
            .unwrap()
            .is_some()
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// One trimmed message removes only its own capture_terminal marker; the other
/// markers of the same flow must survive for their still-retained messages
/// (Task 8 / finding "flow-wide capture_terminal cascade").
#[tokio::test]
async fn evict_one_message_keeps_other_markers() {
    let (traffic, path) = setup().await;
    let mut events = Vec::new();
    for ordinal in 1..=3u64 {
        let mut message = crate::modules::traffic::ingest::tests::capture_message("tri", 4, 1);
        message.ordinal = ordinal;
        message.message_id = format!("tri:2:{ordinal}");
        message.body_ref.as_mut().unwrap().message_id = message.message_id.clone();
        let mut event = crate::modules::traffic::ingest::tests::capture_event(
            &format!("e{ordinal}"),
            "tri",
            "svc",
            message,
        );
        event.capture_sequence = ordinal;
        event.spool_epoch_id = "epoch".into();
        events.push(event);
    }
    traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "epoch".into(),
            through_sequence: 3,
            events,
            losses: Vec::new(),
        })
        .await
        .unwrap();

    let (before, remaining_markers, remaining_messages) = traffic
        .auth
        .db
        .run(|db| {
            let before: i64 = db.query_row(
                "SELECT count(*) FROM traffic_events WHERE flow_id='tri' AND kind='capture_terminal'",
                [],
                |r| r.get(0),
            )?;
            let used: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='svc'",
                [],
                |r| r.get(0),
            )?;
            // The flow stays active, so the pass trims one individual message.
            let tx = db.transaction()?;
            super::retention::enforce_bounded(&tx, used - 1, "epoch")?;
            tx.commit()?;
            let markers: i64 = db.query_row(
                "SELECT count(*) FROM traffic_events WHERE flow_id='tri' AND kind='capture_terminal'",
                [],
                |r| r.get(0),
            )?;
            let messages: i64 = db.query_row(
                "SELECT count(*) FROM traffic_messages WHERE flow_id='tri'",
                [],
                |r| r.get(0),
            )?;
            Ok((before, markers, messages))
        })
        .await
        .unwrap();
    assert_eq!(before, 3, "the fixture starts with one marker per message");
    assert_eq!(remaining_messages, 2, "exactly one message was trimmed");
    assert_eq!(
        remaining_markers, 2,
        "each surviving message keeps its own terminal marker"
    );
    traffic
        .auth
        .db
        .run(|db| {
            let evicted_marker: i64 = db.query_row(
                "SELECT count(*) FROM traffic_events WHERE event_id='capture_terminal:tri:2:1'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(evicted_marker, 0, "the trimmed message's marker is gone");
            for ordinal in [2u64, 3] {
                let marker: i64 = db.query_row(
                    "SELECT count(*) FROM traffic_events WHERE event_id=?1",
                    [format!("capture_terminal:tri:2:{ordinal}")],
                    |r| r.get(0),
                )?;
                assert_eq!(marker, 1, "marker for ordinal {ordinal} survives");
            }
            Ok(())
        })
        .await
        .unwrap();

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Quota-state timestamps are wall-clock milliseconds (never bytes), and the
/// loss ledger saturates instead of wrapping when a u64 disposition is written.
#[tokio::test]
async fn quota_state_updated_ms_is_milliseconds_and_the_loss_ledger_saturates() {
    let (traffic, path) = setup().await;
    traffic
        .ingest(p::EventBatch {
            events: vec![
                opening("pinned", "aquarius"),
                message("pinned", "aquarius"),
                closing("pinned", "aquarius"),
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    traffic
        .auth
        .db
        .run(|db| {
            db.execute(
                "INSERT INTO traffic_favorites(flow_id,raw_history_state) VALUES('pinned','saved')",
                [],
            )?;
            let used: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='aquarius'",
                [],
                |r| r.get(0),
            )?;
            let tx = db.transaction()?;
            super::retention::enforce_bounded(&tx, used - 1, "epoch")?;
            // V9: updated_ms must carry a millisecond epoch, never a byte count.
            let updated_ms: i64 = tx.query_row(
                "SELECT updated_ms FROM traffic_quota_state WHERE service_id='aquarius'",
                [],
                |r| r.get(0),
            )?;
            assert!(
                updated_ms > 1_000_000_000_000,
                "updated_ms={updated_ms} is not a millisecond timestamp"
            );
            // R37: a u64 disposition saturates instead of wrapping negative.
            let huge = super::repository::LossRow {
                service_id: "aquarius".into(),
                epoch: "epoch".into(),
                reason: "quota_exhausted".into(),
                first_seq: 0,
                last_seq: u64::MAX,
                count: u64::MAX,
                bytes_rejected: u64::MAX,
            };
            super::repository::write_loss(&tx, &huge)?;
            tx.commit()?;
            let (count, bytes): (i64, i64) = db.query_row(
                "SELECT count,bytes_rejected FROM capture_loss WHERE service_id='aquarius' AND epoch='epoch' AND reason='quota_exhausted'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            assert_eq!(count, i64::MAX, "count saturates, never wraps negative");
            assert_eq!(
                bytes, i64::MAX,
                "bytes_rejected saturates, never wraps negative"
            );
            Ok(())
        })
        .await
        .unwrap();
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Operator ruling (docs/OPERATOR_GOAL.md, 2026-12-13): the only limit on
/// saved traffic is the total stored size across all services, so when the
/// store is over the limit the OLDEST traffic is evicted first across
/// services — here the older session of another service goes before the
/// newer sessions of the first one.
#[tokio::test]
async fn total_over_the_limit_evicts_oldest_first_across_services() {
    let (traffic, path) = setup().await;
    // Ingest order is the arrival order: `old` (ark) is older than everything
    // in aquarius, even though the limit is a single store-wide budget.
    for (id, service) in [("old", "ark"), ("new", "aquarius"), ("newer", "aquarius")] {
        traffic
            .ingest(p::EventBatch {
                events: vec![
                    opening(id, service),
                    message(id, service),
                    closing(id, service),
                ],
                ..Default::default()
            })
            .await
            .unwrap();
    }
    traffic
        .auth
        .db
        .run(|db| {
            let total: i64 =
                db.query_row("SELECT bytes FROM traffic_budget WHERE id=1", [], |r| {
                    r.get(0)
                })?;
            let tx = db.transaction()?;
            let disposition = super::retention::enforce_bounded(&tx, total - 1, "")?;
            tx.commit()?;
            assert_eq!(disposition, super::retention::QuotaDisposition::Freed);
            // One byte of pressure frees exactly the oldest victim: the whole
            // closed `old` session of the other service. Nothing newer goes.
            assert_eq!(
                db.query_row(
                    "SELECT count(*) FROM traffic_flows WHERE id='old'",
                    [],
                    |r| r.get::<_, i64>(0)
                )?,
                0
            );
            assert_eq!(
                db.query_row(
                    "SELECT count(*) FROM traffic_flows WHERE id IN ('new','newer')",
                    [],
                    |r| r.get::<_, i64>(0)
                )?,
                2
            );
            assert_eq!(
                db.query_row(
                    "SELECT bytes FROM traffic_service_budget WHERE service_id='ark'",
                    [],
                    |r| r.get::<_, i64>(0)
                )?,
                0
            );
            Ok(())
        })
        .await
        .unwrap();
    // Continued pressure evicts the next-oldest session next, still across
    // services and still in arrival order.
    traffic
        .auth
        .db
        .run(|db| {
            let total: i64 =
                db.query_row("SELECT bytes FROM traffic_budget WHERE id=1", [], |r| r.get(0))?;
            let tx = db.transaction()?;
            super::retention::enforce_bounded(&tx, total - 1, "")?;
            tx.commit()?;
            assert_eq!(
                db.query_row("SELECT count(*) FROM traffic_flows WHERE id='new'", [], |r| r
                    .get::<_, i64>(0))?,
                0
            );
            assert_eq!(
                db.query_row("SELECT count(*) FROM traffic_flows WHERE id='newer'", [], |r| r
                    .get::<_, i64>(0))?,
                1
            );
            // The global accounting stays exact: it measures the compressed
            // bytes the database actually holds.
            let counted: i64 =
                db.query_row("SELECT bytes FROM traffic_budget WHERE id=1", [], |r| r.get(0))?;
            let actual: i64 = db.query_row(
                "SELECT (SELECT COALESCE(sum(length(data)),0) FROM traffic_events_zstd)+(SELECT COALESCE(sum(length(data)),0) FROM traffic_messages_zstd)+(SELECT COALESCE(sum(length(data)),0) FROM traffic_flows_zstd)",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(counted, actual);
            Ok(())
        })
        .await
        .unwrap();
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A service that alone sits far below the old 256 MiB per-service cap still
/// evicts when the TOTAL store is over its limit: the per-service cap is no
/// longer a governing limit anywhere.
#[tokio::test]
async fn a_service_alone_under_the_old_per_service_limit_still_evicts_when_the_total_is_over() {
    let (traffic, path) = setup().await;
    traffic
        .ingest(p::EventBatch {
            events: vec![
                opening("solo", "aquarius"),
                message("solo", "aquarius"),
                closing("solo", "aquarius"),
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    traffic
        .auth
        .db
        .run(|db| {
            // Far below the old per-service cap (retention::SERVICE_BYTES was
            // 256 MiB), yet a total limit below the store evicts it anyway.
            let service_bytes: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='aquarius'",
                [],
                |r| r.get(0),
            )?;
            assert!(service_bytes < 256 * 1024 * 1024);
            let tx = db.transaction()?;
            let disposition = super::retention::enforce_bounded(&tx, service_bytes - 1, "")?;
            tx.commit()?;
            assert_eq!(disposition, super::retention::QuotaDisposition::Freed);
            assert_eq!(
                db.query_row(
                    "SELECT count(*) FROM traffic_flows WHERE id='solo'",
                    [],
                    |r| r.get::<_, i64>(0)
                )?,
                0
            );
            Ok(())
        })
        .await
        .unwrap();
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Under total-limit pressure the flagged stream's middle is evicted before
/// anything of the flagged head/tail, and an older unflagged session of
/// another service goes first entirely; the head and the 512 KiB tail and
/// the badge survive.
#[tokio::test]
async fn flagged_head_and_tail_are_evicted_last_under_the_total_limit() {
    let (traffic, path) = setup().await;
    let traffic = traffic.with_highlight_pattern(Some(r"FLAG\{[a-z]+\}".into()));
    const HALF: i64 = 512 * 1024;
    let mut events = vec![
        opening("older-plain", "ark"),
        opening("flagged", "svc"),
        flagged_message("flagged", "svc", 0, HALF, true),
        flagged_message("flagged", "svc", 1, HALF, false),
        flagged_message("flagged", "svc", 2, HALF, false),
    ];
    events.push(closing("older-plain", "ark"));
    traffic
        .ingest(p::EventBatch {
            events,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(flow_field(&traffic, "flagged", "has_flag").await, true);

    // First pressure: the oldest traffic in the store — the closed unflagged
    // session of the other service — is evicted whole; the flagged stream,
    // middle included, is untouched.
    traffic
        .auth
        .db
        .run(|db| {
            let total: i64 =
                db.query_row("SELECT bytes FROM traffic_budget WHERE id=1", [], |r| {
                    r.get(0)
                })?;
            let tx = db.transaction()?;
            super::retention::enforce_bounded(&tx, total - 1, "")?;
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        db_count(
            &traffic,
            "SELECT count(*) FROM traffic_flows WHERE id='older-plain'"
        )
        .await,
        0
    );
    assert_eq!(
        retained_ids(&traffic, "flagged").await,
        vec![
            "flagged:0".to_owned(),
            "flagged:1".to_owned(),
            "flagged:2".to_owned()
        ],
    );
    assert_ne!(
        flow_field(&traffic, "flagged", "flag_context_evicted").await,
        true,
        "the first eviction takes the older unflagged session, not the flagged stream"
    );

    // Second pressure: the flagged middle goes; head and tail stay.
    traffic
        .auth
        .db
        .run(|db| {
            let total: i64 =
                db.query_row("SELECT bytes FROM traffic_budget WHERE id=1", [], |r| {
                    r.get(0)
                })?;
            let tx = db.transaction()?;
            super::retention::enforce_bounded(&tx, total - 1, "")?;
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        retained_ids(&traffic, "flagged").await,
        vec!["flagged:0".to_owned(), "flagged:2".to_owned()],
        "the flagged stream keeps its 512 KiB head and 512 KiB tail"
    );
    assert_eq!(
        flow_field(&traffic, "flagged", "flag_context_evicted").await,
        true
    );
    assert_eq!(flow_field(&traffic, "flagged", "has_flag").await, true);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

async fn db_count(traffic: &Traffic, sql: &'static str) -> i64 {
    traffic
        .auth
        .db
        .run(|db| Ok(db.query_row(sql, [], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

/// The default limit for all saved traffic is 1 GiB (operator ruling), and the
/// runtime limit atom starts at it before any configuration is applied. Other
/// tests in this file apply their own limit, so the default is asserted by
/// constructing the configured value rather than reading the shared atom, which
/// tests running in parallel may already have changed.
#[test]
fn default_total_storage_limit_is_1024_mib() {
    let settings = crate::infrastructure::operations::Settings::default();
    assert_eq!(settings.traffic_storage_mib, 1024);
    assert_eq!(
        u64::from(settings.traffic_storage_mib) * 1024 * 1024,
        1024 * 1024 * 1024,
        "the total storage limit default is 1024 MiB"
    );
}

/// A flagged legacy message of `bytes` payload bytes for `flow`.
fn flagged_message(flow: &str, service: &str, index: usize, bytes: i64, marked: bool) -> p::Event {
    p::Event {
        event_id: format!("ev-{flow}-{index}"),
        flow_id: flow.into(),
        service_id: service.into(),
        payload: Some(Payload::Message(p::ParsedMessage {
            message_id: format!("{flow}:{index}"),
            direction: 1,
            original_size: bytes.max(0) as u32,
            fields: Some(p::FieldObject {
                fields: std::collections::HashMap::from([(
                    "utf8.text".into(),
                    p::FieldValue {
                        value: Some(p::field_value::Value::StringValue(
                            if marked { "FLAG{abc}" } else { "filler" }.into(),
                        )),
                    },
                )]),
            }),
            ..Default::default()
        })),
        ..Default::default()
    }
}

async fn retained_ids(traffic: &Traffic, flow: &str) -> Vec<String> {
    traffic
        .messages(flow.into(), super::Query::default())
        .await
        .unwrap()
        .items
        .iter()
        .filter_map(|m| m["message_id"].as_str().map(str::to_owned))
        .collect()
}

async fn flow_field(traffic: &Traffic, flow: &str, key: &str) -> serde_json::Value {
    traffic.flow(flow.into()).await.unwrap().unwrap()[key].clone()
}

/// Task 14: under quota pressure a flagged flow keeps its FIRST 512 KiB and
/// LAST 512 KiB in arrival order; its middle is evicted first and the flow row
/// says so explicitly. A budget smaller than the protected context keeps as
/// much head and tail as fits, evicting head/tail only as a last resort.
#[tokio::test]
async fn flagged_stream_keeps_head_and_tail() {
    let (traffic, path) = setup().await;
    let traffic = traffic.with_highlight_pattern(Some(r"FLAG\{[a-z]+\}".into()));
    const HALF: i64 = 512 * 1024;
    // `flagged-edge` sits in its own service so its budget is independent:
    // 512 KiB + 512 KiB + 1 byte (1 MiB + 1) — no middle at all; head {0},
    // tail {1, 2}, overlap counted once.
    let mut events = vec![
        opening("flagged", "svc"),
        opening("flagged-edge", "ark"),
        flagged_message("flagged-edge", "ark", 0, HALF, true),
    ];
    for i in 0..3usize {
        events.push(flagged_message("flagged", "svc", i, HALF, i == 0));
    }
    events.push(flagged_message("flagged-edge", "ark", 1, HALF, false));
    events.push(flagged_message("flagged-edge", "ark", 2, 1, false));
    traffic
        .ingest(p::EventBatch {
            events,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(flow_field(&traffic, "flagged", "has_flag").await, true);

    // One byte of total pressure per pass: each pass frees exactly one victim,
    // in the documented order (middle first, head/tail as a last resort).
    for _ in 0..2 {
        traffic
            .auth
            .db
            .run(|db| {
                let used: i64 =
                    db.query_row("SELECT bytes FROM traffic_budget WHERE id=1", [], |r| {
                        r.get(0)
                    })?;
                let tx = db.transaction()?;
                super::retention::enforce_bounded(&tx, used - 1, "epoch")?;
                tx.commit()?;
                Ok(())
            })
            .await
            .unwrap();
    }

    // Head (exactly 512 KiB) and tail (exactly 512 KiB) kept; middle evicted.
    assert_eq!(
        retained_ids(&traffic, "flagged").await,
        vec!["flagged:0".to_owned(), "flagged:2".to_owned()],
        "the flagged stream keeps its 512 KiB head and 512 KiB tail"
    );
    // The flow row says the middle was evicted, with the evicted payload bytes.
    assert_eq!(
        flow_field(&traffic, "flagged", "flag_context_evicted").await,
        true
    );
    assert_eq!(
        flow_field(&traffic, "flagged", "flag_context_evicted_bytes").await,
        HALF
    );
    // The mark and the badge survive the eviction.
    assert_eq!(flow_field(&traffic, "flagged", "has_flag").await, true);

    // Under the same one-byte pressure `ark` must evict something too, and
    // `flagged-edge` has no middle: its protected head/tail are released only
    // as a last resort, in arrival order, keeping as much head-and-tail as
    // fits. The 512 KiB + 1 byte tail survives; only the head was released.
    assert_eq!(
        retained_ids(&traffic, "flagged-edge").await,
        vec!["flagged-edge:1".to_owned(), "flagged-edge:2".to_owned()],
        "the tail is kept; only the head was released as a last resort"
    );
    assert_eq!(
        flow_field(&traffic, "flagged-edge", "flag_context_evicted").await,
        true
    );
    assert_eq!(
        flow_field(&traffic, "flagged-edge", "flag_context_evicted_bytes").await,
        HALF
    );

    // Flagged rows count against the same per-service budget: the budget
    // reflects exactly the rows that remain and there is no separate budget.
    traffic
        .auth
        .db
        .run(|db| {
            let counted: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='svc'",
                [],
                |r| r.get(0),
            )?;
            let actual: i64 = db.query_row(
                "SELECT (SELECT COALESCE(sum(length(data)),0) FROM traffic_events_zstd WHERE service_id='svc')+(SELECT COALESCE(sum(length(data)),0) FROM traffic_messages_zstd WHERE service_id='svc')+(SELECT COALESCE(sum(length(data)),0) FROM traffic_flows_zstd WHERE service_id='svc')",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(counted, actual, "no separate budget for flagged rows");
            Ok(())
        })
        .await
        .unwrap();

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Task 14: without a mark, eviction behaves exactly as before — messages of
/// unflagged flows are evicted in arrival order and no flag metadata appears.
#[tokio::test]
async fn unflagged_stream_evicts_as_before() {
    let (traffic, path) = setup().await;
    let traffic = traffic.with_highlight_pattern(Some(r"FLAG\{[a-z]+\}".into()));
    let mut events = vec![opening("plain", "svc")];
    for i in 0..3usize {
        events.push(flagged_message("plain", "svc", i, 512 * 1024, false));
    }
    traffic
        .ingest(p::EventBatch {
            events,
            ..Default::default()
        })
        .await
        .unwrap();

    traffic
        .auth
        .db
        .run(|db| {
            let used: i64 = db.query_row(
                "SELECT bytes FROM traffic_service_budget WHERE service_id='svc'",
                [],
                |r| r.get(0),
            )?;
            let tx = db.transaction()?;
            super::retention::enforce_bounded(&tx, used - 1, "epoch")?;
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap();

    // Arrival order eviction: the oldest message goes first, the rest stay.
    assert_eq!(
        retained_ids(&traffic, "plain").await,
        vec!["plain:1".to_owned(), "plain:2".to_owned()]
    );
    // No mark and no flag metadata for an unflagged flow.
    assert_eq!(flow_field(&traffic, "plain", "has_flag").await, false);
    assert_ne!(
        flow_field(&traffic, "plain", "flag_context_evicted").await,
        true
    );
    traffic
        .auth
        .db
        .run(|db| {
            assert_eq!(
                db.query_row("SELECT count(*) FROM traffic_flag_marks", [], |r| r
                    .get::<_, i64>(0))?,
                0
            );
            Ok(())
        })
        .await
        .unwrap();

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}
