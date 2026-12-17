//! Unit regressions for Task 8 (traffic integrity): missing-selection errors,
//! missing-time fail-closed live filtering. Pure in-process cases — no server,
//! no sockets, no capture.

use super::super::Traffic;
use super::{frames::LiveQuery, outbound::Outbound, session, subscribe::emit_selected};
use crate::{
    infrastructure::{crypto::Crypto, db::Database},
    modules::auth::AuthState,
};
use axum::extract::ws::Message;
use serde_json::Value;

async fn setup() -> (Traffic, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("hydra-ws-task8-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    let traffic = Traffic::open(AuthState::new(db, crypto)).await.unwrap();
    (traffic, path)
}

async fn ingest_opening(t: &Traffic) {
    t.ingest(hydra_wire::v1::EventBatch {
        events: vec![hydra_wire::v1::Event {
            event_id: "open".into(),
            flow_id: "here".into(),
            service_id: "svc".into(),
            payload: Some(hydra_wire::v1::event::Payload::FlowOpened(
                hydra_wire::v1::FlowOpened {
                    transport: 1,
                    ..Default::default()
                },
            )),
            ..Default::default()
        }],
        ..Default::default()
    })
    .await
    .unwrap();
}

async fn next_frame(rx: &mut tokio::sync::mpsc::Receiver<(Message, usize)>) -> Value {
    let (message, bytes) = rx.recv().await.expect("a frame is emitted");
    let _ = bytes;
    let text = match message {
        Message::Text(text) => text,
        other => panic!("unexpected frame {other:?}"),
    };
    serde_json::from_str(&text).expect("frames are JSON")
}

#[tokio::test]
async fn missing_selection_emits_flow_unavailable() {
    let (t, path) = setup().await;
    ingest_opening(&t).await;
    let (out, mut rx) = Outbound::new();
    let session = session::Session::new();

    // A missing flow must answer `flow_unavailable`, never `selected` with
    // `flow: null`.
    emit_selected(&t, &session, &out, "r1", "gone").await;
    let frame = next_frame(&mut rx).await;
    assert_eq!(frame["type"], "error");
    assert_eq!(frame["code"], "flow_unavailable");
    assert_eq!(frame["retryable"], true);

    // A present flow still emits the real record.
    emit_selected(&t, &session, &out, "r2", "here").await;
    let frame = next_frame(&mut rx).await;
    assert_eq!(frame["type"], "selected");
    assert!(
        frame["flow"].is_object(),
        "the selected frame carries the real flow record"
    );
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}

/// A live event without `occurred_ms` must not bypass `since_ms`/`until_ms`
/// filters: fail closed (do not forward) instead of forwarding unfiltered.
#[tokio::test]
async fn missing_occurred_ms_does_not_bypass_the_time_filter() {
    let (t, path) = setup().await;
    let query = LiveQuery {
        since_ms: Some(1_000),
        until_ms: Some(9_000),
        ..Default::default()
    };
    let mut event = serde_json::json!({
        "kind": "flow_opened",
        "flow_id": "flow",
        "service_id": "svc",
    });
    assert!(
        !session::event_matches(&t, Some(&query), &event).await,
        "an event without occurred_ms must not pass a time-filtered subscription"
    );
    // With the timestamp present, an in-range event still matches.
    event["occurred_ms"] = 2_000.into();
    assert!(session::event_matches(&t, Some(&query), &event).await);
    event["occurred_ms"] = 20_000.into();
    assert!(!session::event_matches(&t, Some(&query), &event).await);
    drop(t);
    std::fs::remove_dir_all(path).unwrap();
}
