//! Core-side capture ingestion: latest-revision rows, poison isolation and
//! raw-reference preservation, exercised against a real SQLite database.

use super::*;
use crate::{
    infrastructure::{crypto::Crypto, db::Database},
    modules::{
        auth::AuthState,
        traffic::{
            Query,
            repository::{SQLITE_CONSTRAINT_CHECK, is_constraint_check},
        },
    },
};
use hydra_wire::v1::{self as proto, event::Payload};
use serde_json::json;
use std::collections::HashMap;

async fn setup() -> (super::super::Traffic, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("hydra-capture-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    (
        super::super::Traffic::open(AuthState::new(db, crypto, "https://hydra.test".into()))
            .await
            .unwrap(),
        path,
    )
}

fn typed_uint(value: u64) -> proto::FieldValue {
    proto::FieldValue {
        value: Some(proto::field_value::Value::UintValue(value)),
    }
}

fn capture_message(flow: &str, state: i32, revision: u64) -> proto::CaptureMessage {
    let message_id = format!("{flow}:2:1");
    proto::CaptureMessage {
        message_id: message_id.clone(),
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
        headers: vec![proto::HeaderField {
            name: "content-length".into(),
            value: "0".into(),
        }],
        preview_mode: 2,
        preview: b"HTTP/1.1 200 OK\r\n".to_vec(),
        fields: Some(proto::FieldObject {
            fields: HashMap::from([("http.status".into(), typed_uint(200))]),
        }),
        body_ref: Some(proto::CaptureBodyRef {
            store_id: "store".into(),
            message_id,
            generation: 27,
            prefix_len: 27,
            placement: "disk".into(),
        }),
        durable_prefix: Some(27),
        parsed_through: Some(27),
        ..Default::default()
    }
}

fn capture_event(
    event_id: &str,
    flow: &str,
    service: &str,
    message: proto::CaptureMessage,
) -> proto::Event {
    proto::Event {
        event_id: event_id.into(),
        flow_id: flow.into(),
        service_id: service.into(),
        occurred_at: Some({
            let mut stamp = proto::Event::default().occurred_at.unwrap_or_default();
            stamp.seconds = 1_700_000_000;
            stamp
        }),
        payload: Some(Payload::Capture(message)),
        ..Default::default()
    }
}

fn batch(events: Vec<proto::Event>) -> proto::EventBatch {
    proto::EventBatch {
        events,
        ..Default::default()
    }
}

#[tokio::test]
async fn capture_progress_updates_one_row_and_writes_one_terminal_event() {
    let (traffic, path) = setup().await;
    let started = traffic
        .ingest(batch(vec![capture_event(
            "e1",
            "flow",
            "svc",
            capture_message("flow", 1, 1),
        )]))
        .await
        .unwrap();
    assert_eq!(
        (started.accepted, started.duplicates, started.rejected),
        (1, 0, 0)
    );
    let row = traffic.message("flow:2:1".into()).await.unwrap().unwrap();
    assert_eq!(row["parse_state"], "started");
    assert_eq!(row["producer_state"], "started");
    assert_eq!(row["producer_revision"], 1);
    assert_eq!(row["revision"], 1);
    assert_eq!(row["retention_state"], "retained");

    // The same event id and revision is an idempotent no-op.
    let repeated = traffic
        .ingest(batch(vec![capture_event(
            "e1",
            "flow",
            "svc",
            capture_message("flow", 1, 1),
        )]))
        .await
        .unwrap();
    assert_eq!(repeated.duplicates, 1);
    assert_eq!(repeated.accepted, 0);

    for (event, state, revision) in [("e2", 3, 2), ("e3", 4, 3)] {
        traffic
            .ingest(batch(vec![capture_event(
                event,
                "flow",
                "svc",
                capture_message("flow", state, revision),
            )]))
            .await
            .unwrap();
    }
    let row = traffic.message("flow:2:1".into()).await.unwrap().unwrap();
    assert_eq!(row["parse_state"], "final");
    assert_eq!(row["producer_revision"], 3);
    assert_eq!(row["entire_parse"], true);
    // Milestones replace the row: never one row (or one event) per update.
    assert_eq!(
        traffic
            .messages("flow".into(), Query::default())
            .await
            .unwrap()
            .items
            .len(),
        1
    );
    let (events, kind): (i64, String) = traffic
        .auth
        .db
        .run(|db| {
            let events = db.query_row(
                "SELECT count(*) FROM traffic_events WHERE flow_id='flow'",
                [],
                |r| r.get(0),
            )?;
            let kind = db.query_row(
                "SELECT kind FROM traffic_events WHERE flow_id='flow'",
                [],
                |r| r.get::<_, String>(0),
            )?;
            Ok((events, kind))
        })
        .await
        .unwrap();
    assert_eq!(events, 1, "one lifecycle row, not one per milestone");
    assert_eq!(kind, "capture_terminal");

    // An older revision arriving late never rewrites a newer row.
    let stale = traffic
        .ingest(batch(vec![capture_event(
            "e4",
            "flow",
            "svc",
            capture_message("flow", 3, 1),
        )]))
        .await
        .unwrap();
    assert_eq!(stale.stale, 1);
    let row = traffic.message("flow:2:1".into()).await.unwrap().unwrap();
    assert_eq!(row["producer_revision"], 3);
    assert_eq!(row["parse_state"], "final");

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn capture_before_flow_open_creates_an_endpoint_free_stub_and_merges() {
    let (traffic, path) = setup().await;
    traffic
        .ingest(batch(vec![capture_event(
            "e1",
            "flow",
            "svc",
            capture_message("flow", 4, 1),
        )]))
        .await
        .unwrap();
    let flows = traffic.flows(Query::default()).await.unwrap().items;
    assert_eq!(flows.len(), 1, "a captured message is never invisible");
    assert_eq!(flows[0]["flow_id"], "flow");
    assert_eq!(flows[0]["service_id"], "svc");
    assert_eq!(flows[0]["metadata_missing"], true);
    assert_eq!(flows[0]["synthetic"], true);
    // No endpoint is invented for a flow Core never saw open.
    assert!(flows[0]["client"].is_null());
    assert!(flows[0]["upstream"].is_null());

    traffic
        .ingest(batch(vec![proto::Event {
            event_id: "open".into(),
            flow_id: "flow".into(),
            service_id: "svc".into(),
            payload: Some(Payload::FlowOpened(proto::FlowOpened {
                transport: 1,
                client: Some(proto::Endpoint {
                    ip: "192.0.2.1".into(),
                    port: 1234,
                }),
                upstream: Some(proto::Endpoint {
                    ip: "192.0.2.2".into(),
                    port: 80,
                }),
            })),
            ..Default::default()
        }]))
        .await
        .unwrap();
    let flows = traffic.flows(Query::default()).await.unwrap().items;
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0]["client"]["ip"], "192.0.2.1");
    assert_eq!(flows[0]["upstream"]["port"], 80);
    assert_eq!(flows[0]["transport"], 1);
    assert!(flows[0]["metadata_missing"].is_null());
    assert!(flows[0]["synthetic"].is_null());

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_poison_event_is_counted_and_never_discards_healthy_neighbours() {
    let (traffic, path) = setup().await;
    let good = capture_event("good", "flow", "svc", capture_message("flow", 4, 1));
    // Empty service id: unattributable, so this event must be rejected.
    let bad = capture_event("bad", "flow2", "", capture_message("flow2", 4, 1));
    let result = traffic.ingest(batch(vec![good, bad])).await.unwrap();
    assert_eq!(result.accepted, 1);
    assert_eq!(result.rejected, 1);
    assert!(traffic.message("flow:2:1".into()).await.unwrap().is_some());
    assert!(traffic.message("flow2:2:1".into()).await.unwrap().is_none());

    // The same isolation holds for a legacy row that cannot be stored.
    let oversized = proto::Event {
        event_id: "oversized".into(),
        service_id: "svc".into(),
        payload: Some(Payload::Message(proto::ParsedMessage {
            message_id: "m".into(),
            protocol_id: "x".repeat(70_000),
            ..Default::default()
        })),
        ..Default::default()
    };
    let result = traffic.ingest(batch(vec![oversized])).await.unwrap();
    assert_eq!(result.rejected, 1);
    assert!(traffic.message("m".into()).await.unwrap().is_none());

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_poison_row_is_an_error_and_never_a_duplicate() {
    let (traffic, path) = setup().await;
    // The classifier is what separates a rejected row from an idempotent one.
    let check = rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error {
            code: rusqlite::ffi::ErrorCode::ConstraintViolation,
            extended_code: SQLITE_CONSTRAINT_CHECK,
        },
        Some("CHECK constraint failed".into()),
    );
    assert!(is_constraint_check(&check));
    let unique = rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error {
            code: rusqlite::ffi::ErrorCode::ConstraintViolation,
            extended_code: 1555,
        },
        Some("UNIQUE constraint failed".into()),
    );
    assert!(!is_constraint_check(&unique));

    // A row the encoder refuses is an error, never `Duplicate`.
    let oversized = ProjectedCapture {
        row: json!({
            "event_id": "e",
            "flow_id": "flow",
            "service_id": "svc",
            "message_id": "flow:2:1",
            "parse_state": "final",
            "revision": 1,
            "occurred_ms": 0,
            "preview": "x".repeat(70_000),
        }),
        truncation: TruncationFlags::default(),
    };
    let outcome = traffic
        .auth
        .db
        .run(move |db| {
            let tx = db.transaction()?;
            let result = upsert_capture(&tx, &oversized, 1);
            if result.is_err() {
                return Ok(result);
            }
            tx.commit()?;
            Ok(result)
        })
        .await
        .unwrap();
    assert!(
        !matches!(outcome, Ok(UpsertOutcome::Duplicate)),
        "a rejected row must never be reported as a duplicate"
    );
    assert!(outcome.is_err());

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn opaque_capture_keeps_the_raw_reference_and_its_reason() {
    let (traffic, path) = setup().await;
    let mut message = capture_message("flow", 6, 2);
    message.entire_parse = false;
    message.preview.clear();
    message.headers.clear();
    message.fields = None;
    message.reason = "bad_chunk".into();
    message.opaque_offset = Some(0);
    traffic
        .ingest(batch(vec![capture_event("e1", "flow", "svc", message)]))
        .await
        .unwrap();
    let row = traffic.message("flow:2:1".into()).await.unwrap().unwrap();
    assert_eq!(row["parse_state"], "opaque");
    assert_eq!(row["reason"], "bad_chunk");
    assert_eq!(row["opaque_offset"], 0);
    assert_eq!(row["entire_parse"], false);
    assert_eq!(row["capture_incomplete"], false);
    // The raw bytes stay fetchable even though parsing produced nothing.
    assert_eq!(row["body_ref"]["store_id"], "store");
    assert_eq!(row["body_ref"]["generation"], 27);
    assert_eq!(row["body_ref"]["placement"], "disk");
    assert!(row["fields"].as_object().unwrap().is_empty());
    assert_eq!(
        traffic.message("flow:2:1".into()).await.unwrap().unwrap()["parse_state"],
        "opaque"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn capture_field_labels_are_queryable_like_decoded_fields() {
    let (traffic, path) = setup().await;
    let mut message = capture_message("flow", 4, 1);
    message.headers = vec![proto::HeaderField {
        name: "Content-Encoding".into(),
        value: "gzip".into(),
    }];
    traffic
        .ingest(batch(vec![capture_event("e1", "flow", "svc", message)]))
        .await
        .unwrap();
    let page = traffic
        .messages(
            "flow".into(),
            Query {
                field_path: Some("http.content_encoding".into()),
                field_value: Some("gzip".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(
        page.items[0]["fields"]["http.content_encoding"]["value"],
        "gzip"
    );
    assert_eq!(page.items[0]["content_decoded"], false);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn capture_row_exposes_every_field_the_raw_view_reads() {
    let (traffic, path) = setup().await;
    let mut message = capture_message("flow", 4, 4);
    message.entity_bytes = 512;
    message.body_bytes_seen = 512;
    message.bytes_reparsed = 81;
    message.reparse_count = 3;
    message.has_body_length = true;
    message.body_length = 512;
    traffic
        .ingest(batch(vec![capture_event("e1", "flow", "svc", message)]))
        .await
        .unwrap();
    let row = traffic.message("flow:2:1".into()).await.unwrap().unwrap();
    // The exact top-level keys the raw-first view reads (task-9-report.md).
    for key in [
        "message_id",
        "flow_id",
        "direction",
        "occurred_ms",
        "revision",
        "producer_state",
        "parse_state",
        "generation",
        "prefix_len",
        "durable_prefix",
        "wire_bytes",
        "entity_bytes",
        "parsed_through",
        "reparse_count",
        "bytes_reparsed",
        "amplification",
        "body_bytes_seen",
        "has_body_length",
        "body_length",
        "entire_parse",
        "entire_parse_supported",
        "content_decoded",
        "capture_incomplete",
        "retention_state",
        "reason",
        "opaque_offset",
        "preview_mode",
        "preview",
        "preview_offset",
        "preview_truncated",
        "fields",
        "body_ref",
    ] {
        assert!(row.get(key).is_some(), "row is missing {key}");
    }
    // A preview is display text, never a byte array.
    assert!(row["preview"].is_string());
    // Availability is answered at fetch time, so no promise is stored.
    assert!(row.get("body_availability").is_none());
    // The body reference is what the fetch route needs to name a generation.
    assert_eq!(row["body_ref"]["message_id"], row["message_id"]);
    assert_eq!(row["body_ref"]["generation"], row["generation"]);
    assert_eq!(row["body_ref"]["prefix_len"], row["prefix_len"]);
    assert_eq!(row["body_ref"]["placement"], "disk");
    assert_eq!(row["retention_state"], "retained");
    assert_eq!(row["capture_incomplete"], false);
    assert_eq!(row["amplification"], 3.0);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn legacy_parsed_message_stays_a_final_revision_one_row() {
    let (traffic, path) = setup().await;
    traffic
        .ingest(batch(vec![proto::Event {
            event_id: "m1".into(),
            flow_id: "flow".into(),
            service_id: "svc".into(),
            payload: Some(Payload::Message(proto::ParsedMessage {
                message_id: "legacy".into(),
                direction: 1,
                fields: Some(proto::FieldObject {
                    fields: HashMap::from([("http.path".into(), typed_uint(1))]),
                }),
                ..Default::default()
            })),
            ..Default::default()
        }]))
        .await
        .unwrap();
    let row = traffic.message("legacy".into()).await.unwrap().unwrap();
    assert_eq!(row["revision"], 1);
    assert_eq!(row["producer_revision"], 1);
    assert_eq!(row["producer_state"], "final");
    assert_eq!(row["parse_state"], "final");
    // Legacy rows keep the established readback shape.
    assert_eq!(row["direction"], 1);
    assert_eq!(row["fields"]["http.path"]["value"], "1");

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}
