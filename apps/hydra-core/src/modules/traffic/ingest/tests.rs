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
        super::super::Traffic::open(AuthState::new(db, crypto))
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

pub(crate) fn capture_message(flow: &str, state: i32, revision: u64) -> proto::CaptureMessage {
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

pub(crate) fn capture_event(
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

#[tokio::test]
async fn stream_card_uses_the_retained_request_without_query_parameters() {
    let (traffic, path) = setup().await;
    let mut m = capture_message("shop", 4, 1);
    m.direction = 1;
    m.message_type = "request".into();
    let string = |s: &str| proto::FieldValue {
        value: Some(proto::field_value::Value::StringValue(s.into())),
    };
    m.fields = Some(proto::FieldObject {
        fields: HashMap::from([
            ("http.method".into(), string("GET")),
            ("http.path".into(), string("/cart?session=private")),
        ]),
    });
    traffic
        .ingest(batch(vec![capture_event("cart", "shop", "service", m)]))
        .await
        .unwrap();
    let rows = traffic.flows(Query::default()).await.unwrap();
    assert_eq!(rows.items[0]["request_summary"], "GET /cart");
    let detail = traffic.flow("shop".into()).await.unwrap().unwrap();
    assert_eq!(detail["request_summary"], "GET /cart");
    std::fs::remove_dir_all(path).unwrap();
}

fn batch(events: Vec<proto::Event>) -> proto::EventBatch {
    proto::EventBatch {
        events,
        ..Default::default()
    }
}

/// Whole-packet capture (DECISIONS066): a 60 KiB payload must be stored in one
/// row with its full `preview_hex` and no truncation, under the widened row cap.
#[tokio::test]
async fn a_whole_60kib_packet_is_stored_without_truncation_under_the_new_row_cap() {
    use crate::modules::traffic::ingest::projection::MAX_ROW_BYTES;
    let (traffic, path) = setup().await;
    let payload_len = 60 * 1024usize;
    let preview: Vec<u8> = (0..payload_len).map(|index| (index % 251) as u8).collect();
    let message_id = "flow:2:1";
    let message = proto::CaptureMessage {
        message_id: message_id.into(),
        flow_id: "flow".into(),
        direction: 2,
        // Exactly the shape Guard's telemetry encoder produces for a raw
        // tcp_segment observation: the whole packet is the retained prefix.
        protocol_id: "raw".into(),
        message_type: "tcp_segment".into(),
        state: 1,
        revision: 1,
        generation: payload_len as u64,
        prefix_len: payload_len as u64,
        ordinal: 1,
        preview_mode: 2,
        preview: preview.clone(),
        body_ref: Some(proto::CaptureBodyRef {
            store_id: "guard-capture".into(),
            message_id: message_id.into(),
            generation: payload_len as u64,
            prefix_len: payload_len as u64,
            placement: "ram".into(),
        }),
        body_bytes_seen: payload_len as u64,
        body_length: payload_len as u64,
        coverage: Some(proto::CaptureCoverage {
            state: proto::CaptureCoverageState::CompleteForScope as i32,
            truncated_bytes: 0,
            records_truncated: 0,
            ..Default::default()
        }),
        ..Default::default()
    };
    let started = traffic
        .ingest(batch(vec![capture_event("e1", "flow", "svc", message)]))
        .await
        .unwrap();
    assert_eq!((started.accepted, started.rejected), (1, 0));

    let row = traffic.message(message_id.into()).await.unwrap().unwrap();
    assert_eq!(row["preview_truncated"], false, "no truncation at all");
    assert_eq!(row["coverage_state"], "complete_for_scope");
    assert_eq!(row["packet_size"], payload_len as i64);
    let hex = row["preview_hex"].as_str().expect("preview_hex stored");
    assert_eq!(hex.len(), 2 * payload_len, "the whole payload is stored");
    assert!(hex.starts_with("000102"), "prefix bytes match");
    assert!(
        hex.ends_with(&format!(
            "{:02x}{:02x}{:02x}",
            (payload_len - 3) % 251,
            (payload_len - 2) % 251,
            (payload_len - 1) % 251
        )),
        "tail bytes match"
    );

    // The stored row is under the widened cap and above the old one: the cap
    // actually moved.
    let stored = serde_json::to_vec(&row).unwrap();
    assert!(stored.len() <= MAX_ROW_BYTES, "row fits the new cap");
    assert!(
        stored.len() > 65_536,
        "a 60 KiB packet row cannot exist under the old 64 KiB cap"
    );
    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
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
            protocol_id: "x".repeat(530_000),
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

    // An over-cap row reaching the write is truncated by the single final encode
    // step, never handed to the encoder: supplemental content is dropped, the row
    // is stored, and it is never misreported as a duplicate.
    let oversized = ProjectedCapture {
        row: json!({
            "event_id": "e",
            "flow_id": "flow",
            "service_id": "svc",
            "message_id": "flow:2:1",
            "parse_state": "final",
            "revision": 1,
            "occurred_ms": 0,
            "preview": "x".repeat(530_000),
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
        "a refused row must never be reported as a duplicate"
    );
    assert!(matches!(outcome.unwrap(), UpsertOutcome::Inserted(_)));
    let stored = traffic.message("flow:2:1".into()).await.unwrap().unwrap();
    assert_eq!(stored["preview"], "", "the oversized preview was dropped");
    assert_eq!(stored["preview_truncated"], true, "and reported as dropped");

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

/// `convert` measures the *complete* stored text, including `occurred_at`.
///
/// The earlier bug added `occurred_at` after the cap check, so a borderline row
/// passed `convert` and then tripped `hydra_zstd`'s input cap inside the
/// transaction, aborting the whole batch. This pins the invariant directly.
#[test]
fn the_measured_legacy_text_already_contains_occurred_at() {
    let event = proto::Event {
        event_id: "e".into(),
        flow_id: "flow".into(),
        service_id: "svc".into(),
        occurred_at: Some({
            let mut stamp = proto::Event::default().occurred_at.unwrap_or_default();
            stamp.seconds = 1_700_000_000;
            stamp
        }),
        payload: Some(Payload::RuleHit(proto::RuleHit {
            rule_id: "r".into(),
            ..Default::default()
        })),
        ..Default::default()
    };
    let row = crate::modules::traffic::repository::convert(event).unwrap();
    let stored: serde_json::Value = serde_json::from_str(row.stored_text()).unwrap();
    assert_eq!(stored["occurred_at"], "2023-11-14T22:13:20.000Z");
    // The stored text is what the encoder will see: it is already complete.
    assert!(row.stored_text().len() <= crate::modules::traffic::ingest::projection::MAX_ROW_BYTES);
}

/// A row that cannot fit is poison for itself on the live path: the batch still
/// commits its healthy neighbour and never returns an error.
#[tokio::test]
async fn an_unfittable_legacy_row_is_poison_and_never_aborts_the_batch() {
    let (traffic, path) = setup().await;
    let oversized = proto::Event {
        event_id: "poison".into(),
        flow_id: "flow-bad".into(),
        service_id: "svc".into(),
        payload: Some(Payload::RuleHit(proto::RuleHit {
            rule_id: "r".repeat(530_000),
            ..Default::default()
        })),
        ..Default::default()
    };
    let healthy = capture_event("good", "flow", "svc", capture_message("flow", 4, 1));
    let result = traffic
        .ingest(batch(vec![oversized, healthy]))
        .await
        .expect("a poison row must never fail the batch");
    assert_eq!(result.accepted, 1, "the healthy neighbour is stored");
    assert_eq!(
        result.rejected, 1,
        "the oversized row is counted, not retried"
    );
    assert!(traffic.message("flow:2:1".into()).await.unwrap().is_some());
    assert!(
        traffic
            .flows(Query::default())
            .await
            .unwrap()
            .items
            .iter()
            .all(|flow| flow["flow_id"] != "flow-bad")
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// On the durable path the spool stamp is added after conversion, so a row that
/// only just fits can still overflow. It must be poison, never a batch abort, and
/// the cursor must still advance past it.
#[tokio::test]
async fn a_row_that_only_overflows_after_the_spool_stamp_is_poison() {
    let (traffic, path) = setup().await;
    // Find the largest rule id `convert` still accepts.
    let mut fits = None;
    for extra in (0..4096).rev() {
        let event = proto::Event {
            event_id: "durable-poison".into(),
            flow_id: "flow-bad".into(),
            service_id: "svc".into(),
            payload: Some(Payload::RuleHit(proto::RuleHit {
                rule_id: "r".repeat(520_000 + extra),
                ..Default::default()
            })),
            ..Default::default()
        };
        if crate::modules::traffic::repository::convert(event).is_ok() {
            fits = Some(520_000 + extra);
            break;
        }
    }
    let rule_id_len = fits.expect("a near-cap rule id must exist");
    // A long epoch pushes the re-measured row over the cap.
    let epoch = "e".repeat(128);
    let oversized = proto::Event {
        event_id: "durable-poison".into(),
        flow_id: "flow-bad".into(),
        service_id: "svc".into(),
        capture_sequence: 1,
        spool_epoch_id: epoch.clone(),
        payload: Some(Payload::RuleHit(proto::RuleHit {
            rule_id: "r".repeat(rule_id_len),
            ..Default::default()
        })),
        ..Default::default()
    };
    let mut healthy = capture_event("good", "flow", "svc", capture_message("flow", 4, 1));
    healthy.capture_sequence = 2;
    healthy.spool_epoch_id = epoch.clone();
    let outcome = traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: epoch.clone(),
            through_sequence: 2,
            events: vec![oversized, healthy],
            losses: Vec::new(),
        })
        .await
        .expect("a poison row must never fail the durable commit");
    assert_eq!(outcome.accepted, 1);
    assert_eq!(outcome.rejected, 1);
    // The poison is committed as a rejection, so the spool is not wedged behind it.
    assert_eq!(outcome.committed_sequence, 2);
    assert_eq!(
        traffic.capture_cursor(epoch.clone()).await.unwrap(),
        Some(2)
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// The live channel carries a `message_update` per committed milestone and one
/// authoritative `message` on the terminal revision — and nothing for a
/// duplicate or stale revision.
#[tokio::test]
async fn committed_capture_revisions_are_published_live() {
    let (traffic, path) = setup().await;
    let mut live = traffic.events.subscribe();
    let mut take = || {
        let mut frames = Vec::new();
        while let Ok(frame) = live.try_recv() {
            frames.push(frame);
        }
        frames
    };

    traffic
        .ingest(batch(vec![capture_event(
            "e1",
            "flow",
            "svc",
            capture_message("flow", 1, 1),
        )]))
        .await
        .unwrap();
    let frames = take();
    assert_eq!(frames.len(), 1, "one frame per committed revision");
    // The FIRST revision is a complete row, not an update: a client that has
    // never seen this message_id has no row to merge an update into, and the raw
    // bytes must be reachable while the parser is still working.
    assert_eq!(frames[0]["kind"], "message");
    assert_eq!(frames[0]["message_id"], "flow:2:1");
    let seq = traffic.message("flow:2:1".into()).await.unwrap().unwrap()["stream_sequence"].clone();
    assert!(seq.is_i64());
    assert_eq!(frames[0]["stream_sequence"], seq);
    assert_eq!(frames[0]["parse_state"], "started");
    assert_eq!(frames[0]["revision"], 1);
    assert_eq!(frames[0]["prefix_len"], 27);
    assert_eq!(frames[0]["body_ref"]["store_id"], "store");
    assert_eq!(frames[0]["retention_state"], "retained");

    // The same revision again is a duplicate: no frame at all.
    traffic
        .ingest(batch(vec![capture_event(
            "e1",
            "flow",
            "svc",
            capture_message("flow", 1, 1),
        )]))
        .await
        .unwrap();
    assert!(take().is_empty(), "a duplicate publishes nothing");

    traffic
        .ingest(batch(vec![capture_event(
            "e2",
            "flow",
            "svc",
            capture_message("flow", 3, 2),
        )]))
        .await
        .unwrap();
    let frames = take();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["kind"], "message_update");
    assert_eq!(frames[0]["stream_sequence"], seq);
    assert_eq!(frames[0]["state"], "partial");
    assert_eq!(frames[0]["revision"], 2);

    // The terminal revision is the authoritative row, exactly like a decoded
    // message, so the conversation replaces the in-progress entry.
    traffic
        .ingest(batch(vec![capture_event(
            "e3",
            "flow",
            "svc",
            capture_message("flow", 4, 3),
        )]))
        .await
        .unwrap();
    let frames = take();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0]["kind"], "message");
    assert_eq!(frames[0]["parse_state"], "final");
    assert_eq!(frames[0]["revision"], 3);
    assert_eq!(frames[0]["entire_parse"], true);
    // The frame matches the committed readback, so a client merge cannot diverge.
    let stored = traffic.message("flow:2:1".into()).await.unwrap().unwrap();
    for key in [
        "revision",
        "parse_state",
        "prefix_len",
        "entire_parse",
        "stream_sequence",
    ] {
        assert_eq!(frames[0][key], stored[key], "frame/stored {key}");
    }

    // An older revision is stale: no frame.
    traffic
        .ingest(batch(vec![capture_event(
            "e4",
            "flow",
            "svc",
            capture_message("flow", 3, 2),
        )]))
        .await
        .unwrap();
    assert!(take().is_empty(), "a stale revision publishes nothing");

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// One stable lifecycle row per message that follows the authoritative terminal.
#[tokio::test]
async fn the_terminal_marker_is_stable_and_follows_a_later_terminal() {
    let (traffic, path) = setup().await;
    traffic
        .ingest(batch(vec![capture_event(
            "e1",
            "flow",
            "svc",
            capture_message("flow", 5, 1),
        )]))
        .await
        .unwrap();
    // A second, higher-revision terminal supersedes the first.
    let mut late = capture_message("flow", 4, 2);
    late.reason = "final_after_abort".into();
    traffic
        .ingest(batch(vec![capture_event("e2", "flow", "svc", late)]))
        .await
        .unwrap();

    let markers = traffic
        .auth
        .db
        .run(|db| {
            // `traffic_events` is the decoding view: `data` is already text.
            let mut statement = db.prepare(
                "SELECT event_id,data FROM traffic_events WHERE flow_id='flow' AND kind='capture_terminal' ORDER BY seq",
            )?;
            let rows = statement
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
        .unwrap();
    assert_eq!(markers.len(), 1, "one marker per message, never two");
    assert_eq!(markers[0].0, "capture_terminal:flow:2:1");
    let data: serde_json::Value = serde_json::from_str(&markers[0].1).unwrap();
    assert_eq!(data["parse_state"], "final", "marker follows the terminal");
    assert_eq!(data["revision"], 2);
    assert_eq!(data["reason"], "final_after_abort");
    // The row names its own marker, so retention can delete it coherently.
    let row = traffic.message("flow:2:1".into()).await.unwrap().unwrap();
    assert_eq!(row["terminal_event_id"], "capture_terminal:flow:2:1");

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A terminal at the same revision still clears an inferred overlay.
#[tokio::test]
async fn an_equal_revision_terminal_clears_an_inferred_overlay() {
    let (traffic, path) = setup().await;
    traffic
        .ingest(batch(vec![capture_event(
            "e1",
            "flow",
            "svc",
            capture_message("flow", 3, 5),
        )]))
        .await
        .unwrap();
    // Task 12 will write this overlay; simulate it at the storage layer.
    traffic
        .auth
        .db
        .run(|db| {
            db.execute(
                "UPDATE traffic_messages SET data=json_set(data,'$.inferred_state','incomplete','$.inferred_reason','flow_closed_before_final') WHERE id='flow:2:1'",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    // An authoritative terminal at the same producer revision wins.
    traffic
        .ingest(batch(vec![capture_event(
            "e2",
            "flow",
            "svc",
            capture_message("flow", 4, 5),
        )]))
        .await
        .unwrap();
    let row = traffic.message("flow:2:1".into()).await.unwrap().unwrap();
    assert!(row["inferred_state"].is_null(), "overlay is cleared");
    assert!(row["inferred_reason"].is_null());
    assert_eq!(
        row["producer_revision"], 5,
        "producer revision is unchanged"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A capture row that projects to within a few bytes of the encoder cap must not
/// wedge replay once the spool stamp is added: it either fits after truncation or
/// is counted and the cursor still advances.
#[tokio::test]
async fn a_near_cap_capture_row_never_wedges_the_durable_cursor() {
    use crate::modules::traffic::ingest::project_capture;
    let (traffic, path) = setup().await;
    let cap = crate::modules::traffic::ingest::projection::MAX_ROW_BYTES;

    // A preview of 0x01 bytes grows the projected row by exactly 8 bytes per
    // payload byte (a 6-char `"\u0001"` in the text preview plus 2 hex chars in
    // `preview_hex`), so the maximal fitting row is within 8 bytes of the cap —
    // smaller than the spool stamp, which is the whole point of the regression.
    let build = |preview_len: usize| {
        let mut message = capture_message("flow", 4, 1);
        message.preview = vec![0x01u8; preview_len];
        message
    };
    // `(serialized length, truncated?)`: truncation is the signal that the row no
    // longer fits, because a truncated row is small again.
    let measure = |preview_len: usize| -> (usize, bool) {
        let message = build(preview_len);
        let event = capture_event("e", "flow", "svc", message.clone());
        match project_capture(&event, &message) {
            Ok(projected) => (
                serde_json::to_vec(&projected.row).unwrap().len(),
                projected.truncation != crate::modules::traffic::ingest::TruncationFlags::default(),
            ),
            Err(_) => (usize::MAX, true),
        }
    };
    // Binary search the first truncating size; one below is maximal.
    let mut lo = 0usize;
    let mut hi = 65_537; // one above the ABI v3 capture window
    while lo < hi {
        let mid = (lo + hi) / 2;
        if measure(mid).1 {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    let preview_len = lo - 1;
    let (projected_len, truncated) = measure(preview_len);
    assert!(!truncated, "the maximal fitting row must not be truncated");
    assert!(
        projected_len + 64 > cap,
        "the fixture must land within 64 bytes of the cap (was {projected_len} of {cap})"
    );

    let mut event = capture_event("near", "flow", "svc", build(preview_len));
    event.capture_sequence = 1;
    event.spool_epoch_id = "e".repeat(128);
    let mut healthy = capture_event("good", "flow2", "svc", capture_message("flow2", 4, 1));
    healthy.capture_sequence = 2;
    healthy.spool_epoch_id = "e".repeat(128);

    let outcome = traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "e".repeat(128),
            through_sequence: 2,
            events: vec![event, healthy],
            losses: Vec::new(),
        })
        .await
        .expect("a near-cap capture row must never fail the commit");

    // The cursor reaches the batch end regardless of which branch applied, so the
    // spool is never stuck behind one message.
    assert_eq!(outcome.committed_sequence, 2);
    assert_eq!(
        traffic.capture_cursor("e".repeat(128)).await.unwrap(),
        Some(2)
    );
    assert!(
        traffic.message("flow2:2:1".into()).await.unwrap().is_some(),
        "the healthy neighbour is stored"
    );
    // Whatever was stored for the near-cap row fits the encoder cap, and the
    // spool stamp is present (so it is genuinely the durable row).
    let stored = traffic.message("flow:2:1".into()).await.unwrap();
    if let Some(stored) = stored {
        assert!(serde_json::to_vec(&stored).unwrap().len() <= cap);
        assert_eq!(stored["capture_sequence"], 1);
    }

    // The update path must also survive: a higher revision of the same row.
    let mut event = capture_event("near-2", "flow", "svc", build(preview_len));
    event.capture_sequence = 3;
    event.spool_epoch_id = "e".repeat(128);
    let outcome = traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "e".repeat(128),
            through_sequence: 3,
            events: vec![event],
            losses: Vec::new(),
        })
        .await
        .expect("a near-cap capture update must never fail the commit");
    assert_eq!(outcome.committed_sequence, 3);
    assert_eq!(
        traffic.capture_cursor("e".repeat(128)).await.unwrap(),
        Some(3)
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// An equal-revision terminal must apply the producer state, not just clear the
/// overlay: `parse_state`, `producer_state`, `entire_parse` and `reason` all move.
#[tokio::test]
async fn an_equal_revision_terminal_applies_the_producer_state() {
    let (traffic, path) = setup().await;
    traffic
        .ingest(batch(vec![capture_event(
            "e1",
            "flow",
            "svc",
            capture_message("flow", 3, 5),
        )]))
        .await
        .unwrap();
    // Task 12 will write this overlay; simulate it at the storage layer.
    traffic
        .auth
        .db
        .run(|db| {
            db.execute(
                "UPDATE traffic_messages SET data=json_set(data,'$.inferred_state','incomplete','$.inferred_reason','flow_closed_before_final') WHERE id='flow:2:1'",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    // A terminal at the SAME producer revision, with a reason.
    let mut terminal = capture_message("flow", 4, 5);
    terminal.reason = "final_after_partial".into();
    traffic
        .ingest(batch(vec![capture_event("e2", "flow", "svc", terminal)]))
        .await
        .unwrap();

    let row = traffic.message("flow:2:1".into()).await.unwrap().unwrap();
    assert_eq!(
        row["parse_state"], "final",
        "producer terminal state applies"
    );
    assert_eq!(row["producer_state"], "final");
    assert_eq!(row["entire_parse"], true);
    assert_eq!(row["reason"], "final_after_partial");
    assert_eq!(row["producer_revision"], 5, "the revision is not bumped");
    assert!(row["inferred_state"].is_null(), "overlay is cleared");
    // The lifecycle marker records the terminal, not the superseded milestone.
    let marker: String = traffic
        .auth
        .db
        .run(|db| {
            Ok(db.query_row(
                "SELECT data FROM traffic_events WHERE kind='capture_terminal'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let marker: serde_json::Value = serde_json::from_str(&marker).unwrap();
    assert_eq!(marker["parse_state"], "final");

    // A terminal at the same revision with NO overlay must also apply: the
    // producer state is authoritative, not only the overlay clear.
    traffic
        .ingest(batch(vec![capture_event(
            "e1b",
            "flow3",
            "svc",
            capture_message("flow3", 3, 7),
        )]))
        .await
        .unwrap();
    let mut terminal = capture_message("flow3", 4, 7);
    terminal.reason = "final".into();
    traffic
        .ingest(batch(vec![capture_event("e2b", "flow3", "svc", terminal)]))
        .await
        .unwrap();
    let row = traffic.message("flow3:2:1".into()).await.unwrap().unwrap();
    assert_eq!(row["parse_state"], "final");
    assert_eq!(row["producer_state"], "final");
    assert_eq!(row["entire_parse"], true);
    assert_eq!(row["reason"], "final");
    assert_eq!(row["producer_revision"], 7);

    // Re-delivering the identical terminal is a no-op, not a repeated rewrite.
    let mut again = capture_message("flow", 4, 5);
    again.reason = "final_after_partial".into();
    let result = traffic
        .ingest(batch(vec![capture_event("e3", "flow", "svc", again)]))
        .await
        .unwrap();
    assert_eq!(result.duplicates, 1);
    assert_eq!(
        traffic.message("flow:2:1".into()).await.unwrap().unwrap()["reason"],
        "final_after_partial"
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// A store whose rows are all protected refuses new capture at admission while
/// it is over its limit, and automatically resumes once a pass fits again: the
/// exhaustion flag is store-wide (the total stored size is the only limit) and
/// never wedges the ingest path permanently.
#[tokio::test]
async fn a_protected_service_refuses_new_capture_while_over_its_limit_then_resumes() {
    let (traffic, path) = setup().await;
    // Pin one flow so its bytes can never be freed.
    traffic
        .ingest(batch(vec![
            proto::Event {
                event_id: "open".into(),
                flow_id: "pinned".into(),
                service_id: "svc".into(),
                payload: Some(Payload::FlowOpened(proto::FlowOpened {
                    transport: 1,
                    ..Default::default()
                })),
                ..Default::default()
            },
            capture_event("e1", "pinned", "svc", capture_message("pinned", 4, 1)),
        ]))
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
            let total: i64 =
                db.query_row("SELECT bytes FROM traffic_budget WHERE id=1", [], |r| {
                    r.get(0)
                })?;
            // A pass below the current usage can only free the pinned row, which
            // is refused, so the whole store is marked exhausted.
            let tx = db.transaction()?;
            super::super::retention::enforce_bounded(&tx, total - 1, "epoch")?;
            tx.commit()?;
            Ok(())
        })
        .await
        .unwrap();

    // The first batch of new capture is refused, not written.
    let refused_batch = traffic
        .ingest(batch(vec![capture_event(
            "r2",
            "pinned",
            "svc",
            capture_message("pinned", 4, 2),
        )]))
        .await
        .unwrap();
    assert_eq!(
        refused_batch.refused, 1,
        "new capture for an exhausted store is refused"
    );
    // That batch's own pass fits the configured limit again (the fixture store
    // is far below the 1 GiB default), so the exhaustion flag clears and the
    // next batch is accepted: refusal is bounded, never a wedge. The resumed
    // batch writes a distinct ordinal, so the pinned row itself is never
    // overwritten by accepted data either.
    let mut resumed_message = capture_message("pinned", 4, 3);
    resumed_message.ordinal = 5;
    resumed_message.message_id = "pinned:2:5".into();
    resumed_message.body_ref.as_mut().unwrap().message_id = "pinned:2:5".into();
    let resumed = traffic
        .ingest(batch(vec![capture_event(
            "r3",
            "pinned",
            "svc",
            resumed_message,
        )]))
        .await
        .unwrap();
    assert_eq!(resumed.accepted, 1);
    assert_eq!(resumed.refused, 0);
    traffic
        .auth
        .db
        .run(|db| {
            assert_eq!(
                db.query_row("SELECT count(*) FROM traffic_quota_state", [], |r| r
                    .get::<_, i64>(0))?,
                0,
                "the exhaustion flag clears once a pass fits"
            );
            Ok(())
        })
        .await
        .unwrap();
    // The pinned row was never overwritten by refused or later data.
    assert_eq!(
        traffic.message("pinned:2:1".into()).await.unwrap().unwrap()["revision"],
        1,
        "the pinned row keeps its original revision"
    );
    // Another service is unaffected once the store fits again.
    let healthy = traffic
        .ingest(batch(vec![capture_event(
            "ok",
            "other",
            "other-svc",
            capture_message("other", 4, 1),
        )]))
        .await
        .unwrap();
    assert_eq!(healthy.accepted, 1);
    assert_eq!(healthy.refused, 0);

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// The insert path adds `terminal_event_id` **after** the projection fit. A
/// terminal row whose projected size leaves less slack than the marker is the
/// exact shape that used to exceed the encoder cap and wedge replay, so the
/// single final encode step must absorb it — on insert, on update, with a healthy
/// neighbour, and with the cursor still advancing.
#[tokio::test]
async fn a_near_cap_terminal_marker_never_wedges_replay() {
    use crate::modules::traffic::ingest::project_capture;
    let (traffic, path) = setup().await;
    let cap = crate::modules::traffic::ingest::projection::MAX_ROW_BYTES;

    // A preview of 0x01 bytes grows the projected row by exactly 8 bytes per
    // payload byte (6-char `"\u0001"` text + 2 hex chars), so the maximal
    // fitting size leaves < 8 bytes of slack — smaller than `terminal_event_id`
    // (~"capture_terminal:" + message_id + JSON key ≈ 46 B), which is what the
    // insert path adds after the projection fit.
    let build = |preview_len: usize| {
        let mut message = capture_message("flow", 4, 1);
        message.preview = vec![0x01u8; preview_len];
        message
    };
    // Measure the row the insert path actually receives: after the projection,
    // the durable stamp and `prepare`'s refit. That is where the marker is added.
    let measure = |preview_len: usize| -> (usize, bool) {
        let mut event = capture_event("near-terminal", "flow", "svc", build(preview_len));
        event.capture_sequence = 1;
        event.spool_epoch_id = "e".repeat(128);
        let prepared = super::prepare(event, Some((1, "e".repeat(128).as_str())));
        match prepared {
            Ok(Prepared::Capture(projected)) => (
                serde_json::to_vec(&projected.row).unwrap().len(),
                projected.truncation != TruncationFlags::default(),
            ),
            _ => (usize::MAX, true),
        }
    };
    // Binary search the first truncating size; one below is maximal.
    let mut lo = 0usize;
    let mut hi = 65_537; // one above the ABI v3 capture window
    while lo < hi {
        let mid = (lo + hi) / 2;
        if measure(mid).1 {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    let preview_len = lo - 1;
    let (projected_len, truncated) = measure(preview_len);
    assert!(!truncated, "the maximal fitting row must not be truncated");
    let _ = project_capture;
    // Genuinely near the cap: strictly less slack than the marker adds, so the old
    // "add the marker after the last fit" behaviour cannot pass this test.
    let marker_len = "terminal_event_id".len()
        + 4
        + crate::modules::traffic::repository::terminal_event_id("flow:2:1").len();
    assert!(
        cap - projected_len < marker_len,
        "fixture slack {} must be smaller than the marker ({marker_len}) for the cap {cap}",
        cap - projected_len
    );

    // INSERT: terminal state, durable stamp, then the marker is added.
    let mut terminal = build(preview_len);
    terminal.reason = "final".into();
    let mut event = capture_event("near-terminal", "flow", "svc", terminal);
    event.capture_sequence = 1;
    event.spool_epoch_id = "e".repeat(128);
    let mut healthy = capture_event("good", "flow2", "svc", capture_message("flow2", 4, 1));
    healthy.capture_sequence = 2;
    healthy.spool_epoch_id = "e".repeat(128);
    let outcome = traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "e".repeat(128),
            through_sequence: 2,
            events: vec![event, healthy],
            losses: Vec::new(),
        })
        .await
        .expect("a near-cap terminal capture must never fail the commit");
    assert_eq!(outcome.committed_sequence, 2);
    assert_eq!(
        traffic.capture_cursor("e".repeat(128)).await.unwrap(),
        Some(2),
        "the cursor must advance past the near-cap terminal"
    );
    assert!(
        traffic.message("flow2:2:1".into()).await.unwrap().is_some(),
        "the healthy neighbour is stored"
    );
    let stored = traffic.message("flow:2:1".into()).await.unwrap().unwrap();
    assert_eq!(stored["parse_state"], "final");
    assert_eq!(
        stored["terminal_event_id"], "capture_terminal:flow:2:1",
        "the marker id is stored even though it was added after the fit"
    );
    assert!(serde_json::to_vec(&stored).unwrap().len() <= cap);

    // UPDATE: a higher-revision terminal on the same near-cap row.
    let mut update = build(preview_len);
    update.reason = "final-again".into();
    let mut event = capture_event("near-terminal-2", "flow", "svc", update);
    event.capture_sequence = 3;
    event.spool_epoch_id = "e".repeat(128);
    let outcome = traffic
        .commit_durable(crate::modules::traffic::DurableBatch {
            source: crate::modules::traffic::CaptureSource::proxy(),
            epoch: "e".repeat(128),
            through_sequence: 3,
            events: vec![event],
            losses: Vec::new(),
        })
        .await
        .expect("a near-cap terminal update must never fail the commit");
    assert_eq!(outcome.committed_sequence, 3);
    assert_eq!(
        traffic.capture_cursor("e".repeat(128)).await.unwrap(),
        Some(3)
    );

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Task 14: a stored message whose bytes match the configured flag pattern
/// marks the flow for display and retention. The mark is never a finding: no
/// row in `flags`, `flag_events` or `submissions`, and no auto-submission.
#[tokio::test]
async fn flag_pattern_marks_a_stream_without_a_submission() {
    let (traffic, path) = setup().await;
    let traffic = traffic.with_highlight_pattern(Some(r"FLAG\{[a-z]+\}".into()));
    // Both flows need opening rows so they appear in the flow list.
    traffic
        .ingest(batch(vec![
            proto::Event {
                event_id: "open-marked".into(),
                flow_id: "marked".into(),
                service_id: "svc".into(),
                payload: Some(Payload::FlowOpened(proto::FlowOpened {
                    transport: 1,
                    ..Default::default()
                })),
                ..Default::default()
            },
            proto::Event {
                event_id: "open-capflow".into(),
                flow_id: "capflow".into(),
                service_id: "svc".into(),
                payload: Some(Payload::FlowOpened(proto::FlowOpened {
                    transport: 1,
                    ..Default::default()
                })),
                ..Default::default()
            },
        ]))
        .await
        .unwrap();
    // Legacy parsed message whose stored text matches the configured pattern.
    traffic
        .ingest(batch(vec![proto::Event {
            event_id: "e1".into(),
            flow_id: "marked".into(),
            service_id: "svc".into(),
            payload: Some(Payload::Message(proto::ParsedMessage {
                message_id: "marked:2:1".into(),
                direction: 2,
                fields: Some(proto::FieldObject {
                    fields: HashMap::from([(
                        "utf8.text".into(),
                        proto::FieldValue {
                            value: Some(proto::field_value::Value::StringValue(
                                "hello FLAG{abc} world".into(),
                            )),
                        },
                    )]),
                }),
                ..Default::default()
            })),
            ..Default::default()
        }]))
        .await
        .unwrap();
    // Capture message whose original bytes (preview_hex) match the pattern.
    let mut capture = capture_message("capflow", 4, 1);
    capture.preview = b"report FLAG{xyz} end".to_vec();
    traffic
        .ingest(batch(vec![capture_event("e2", "capflow", "svc", capture)]))
        .await
        .unwrap();

    let page = traffic.flows(Query::default()).await.unwrap();
    let marked = page
        .items
        .iter()
        .find(|flow| flow["flow_id"] == "marked")
        .expect("marked flow listed");
    assert_eq!(marked["has_flag"], true, "marked stream shows the badge");
    let capflow = page
        .items
        .iter()
        .find(|flow| flow["flow_id"] == "capflow")
        .expect("capture-marked flow listed");
    assert_eq!(
        capflow["has_flag"], true,
        "a preview_hex byte match also marks the flow"
    );
    assert_eq!(
        traffic.flow("marked".into()).await.unwrap().unwrap()["has_flag"],
        true
    );
    traffic
        .auth
        .db
        .run(|db| {
            assert_eq!(
                db.query_row("SELECT count(*) FROM traffic_flag_marks", [], |r| r
                    .get::<_, i64>(0))?,
                2,
                "both matched flows carry a persisted mark"
            );
            // The mark never creates a finding or a submission.
            for table in ["flags", "flag_events", "submissions"] {
                assert_eq!(
                    db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                        .get::<_, i64>(0))?,
                    0,
                    "{table} must stay untouched by the mark"
                );
            }
            Ok(())
        })
        .await
        .unwrap();

    drop(traffic);
    std::fs::remove_dir_all(path).unwrap();
}

/// Task 14: the persisted mark survives a Core restart, so a flagged stream
/// keeps its badge and retention protection without re-matching.
#[tokio::test]
async fn mark_survives_restart() {
    let (traffic, path) = setup().await;
    let traffic = traffic.with_highlight_pattern(Some(r"FLAG\{[a-z]+\}".into()));
    traffic
        .ingest(batch(vec![
            proto::Event {
                event_id: "open-restart".into(),
                flow_id: "restart".into(),
                service_id: "svc".into(),
                payload: Some(Payload::FlowOpened(proto::FlowOpened {
                    transport: 1,
                    ..Default::default()
                })),
                ..Default::default()
            },
            proto::Event {
                event_id: "e1".into(),
                flow_id: "restart".into(),
                service_id: "svc".into(),
                payload: Some(Payload::Message(proto::ParsedMessage {
                    message_id: "restart:2:1".into(),
                    direction: 2,
                    fields: Some(proto::FieldObject {
                        fields: HashMap::from([(
                            "utf8.text".into(),
                            proto::FieldValue {
                                value: Some(proto::field_value::Value::StringValue(
                                    "token FLAG{abc} here".into(),
                                )),
                            },
                        )]),
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            },
        ]))
        .await
        .unwrap();
    let auth = traffic.auth.clone();
    drop(traffic);
    let reopened = super::super::Traffic::open(auth)
        .await
        .unwrap()
        .with_highlight_pattern(Some(r"FLAG\{[a-z]+\}".into()));
    assert_eq!(
        reopened.flow("restart".into()).await.unwrap().unwrap()["has_flag"],
        true,
        "the mark is still visible after a restart"
    );
    reopened
        .auth
        .db
        .run(|db| {
            assert_eq!(
                db.query_row(
                    "SELECT count(*) FROM traffic_flag_marks WHERE flow_id='restart'",
                    [],
                    |r| r.get::<_, i64>(0)
                )?,
                1,
                "the persisted mark survives the restart"
            );
            Ok(())
        })
        .await
        .unwrap();

    drop(reopened);
    std::fs::remove_dir_all(path).unwrap();
}
