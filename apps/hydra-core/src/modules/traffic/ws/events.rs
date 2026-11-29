//! Live event forwarding with subscription-scope filtering and counters.
use super::super::Traffic;
use super::{
    POLL_EVERY,
    outbound::Outbound,
    session::{Session, annotate_message, event_matches},
};
use serde_json::{Value, json};
use std::time::Instant;

pub(super) async fn handle_event(t: &Traffic, session: &mut Session, out: &Outbound, event: Value) {
    if session.paused {
        t.live.record_dropped();
        return;
    }
    let flow_id = event
        .get("flow_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let generation = session.generation;
    match event
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default()
    {
        "message" => {
            if session.selected.as_deref() != Some(flow_id.as_str()) {
                return;
            }
            if !event_matches(t, session.query.as_ref(), &event).await {
                return;
            }
            session.counters.messages_seen += 1;
            out.emit(
                generation,
                json!({
                    "type": "message",
                    "generation": generation,
                    "flow_id": flow_id,
                    "event": annotate_message(t, event),
                }),
            );
        }
        "message_update" => {
            // A committed capture milestone. It replaces the in-progress entry by
            // `message_id` + `revision`; it is never a new conversation row and it
            // carries no raw bytes. Filtered by the same subscription scope as a
            // final `message` so a milestone cannot leak an out-of-scope flow.
            if session.selected.as_deref() != Some(flow_id.as_str()) {
                return;
            }
            if !event_matches(t, session.query.as_ref(), &event).await {
                return;
            }
            session.counters.messages_seen += 1;
            out.emit(
                generation,
                message_update_frame(generation, &flow_id, event),
            );
        }
        "flag_detected" => {
            // Updates `has_flag` in place; never inserted as a flow. Filtered by
            // the same subscription scope as every other event.
            if !event_matches(t, session.query.as_ref(), &event).await {
                return;
            }
            out.emit(
                generation,
                json!({
                    "type": "flow",
                    "generation": generation,
                    "event": event,
                }),
            );
        }
        kind @ ("flow_opened" | "flow_closed" | "favorite_changed") => {
            if !event_matches(t, session.query.as_ref(), &event).await {
                return;
            }
            match kind {
                "flow_opened" => {
                    session.counters.flows_open += 1;
                    session.counters.flows_seen += 1;
                }
                "flow_closed" => {
                    session.counters.flows_open = session.counters.flows_open.saturating_sub(1);
                    session.counters.flows_seen += 1;
                    if let Some(bytes) = event
                        .get("bytes_client_to_server")
                        .and_then(Value::as_str)
                        .and_then(|v| v.parse::<u64>().ok())
                    {
                        session.counters.bytes_c2s =
                            session.counters.bytes_c2s.saturating_add(bytes);
                    }
                    if let Some(bytes) = event
                        .get("bytes_server_to_client")
                        .and_then(Value::as_str)
                        .and_then(|v| v.parse::<u64>().ok())
                    {
                        session.counters.bytes_s2c =
                            session.counters.bytes_s2c.saturating_add(bytes);
                    }
                    if session.selected.as_deref() == Some(flow_id.as_str()) && session.active_bytes
                    {
                        // Stop live polling; the next read returns persisted history.
                        session.cursor = None;
                        session.closed_poll = true;
                        session.history_done = false;
                        session.history_retries = 0;
                        session.last_poll = Instant::now()
                            .checked_sub(POLL_EVERY)
                            .unwrap_or_else(Instant::now);
                    }
                }
                _ => {}
            }
            out.emit(
                generation,
                json!({
                    "type": "flow",
                    "generation": generation,
                    "event": event,
                }),
            );
        }
        _ => {}
    }
}

/// The additive `message_update` frame (design §11.3).
///
/// Only merge inputs are copied: the client keys on `message_id` + `revision` and
/// keeps its own decoded fields, so this frame never re-sends the whole row and
/// never carries raw bytes.
fn message_update_frame(generation: u64, flow_id: &str, event: Value) -> Value {
    let mut frame = serde_json::Map::new();
    frame.insert("type".into(), "message_update".into());
    frame.insert("generation".into(), generation.into());
    frame.insert("flow_id".into(), flow_id.into());
    for key in [
        "message_id",
        "revision",
        "direction",
        "state",
        // Producer capture generation (the body-route guard). Never the WS
        // envelope `generation`, which is the session counter.
        "capture_generation",
        "prefix_len",
        "body_bytes_seen",
        "has_body_length",
        "body_length",
        "preview_mode",
        "preview",
        "preview_offset",
        "preview_truncated",
        "entire_parse",
    ] {
        if let Some(value) = event.get(key) {
            frame.insert(key.to_owned(), value.clone());
        }
    }
    Value::Object(frame)
}
