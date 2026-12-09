//! Capture event assembly and the publication boundary.
//!
//! A publisher is deliberately infallible and synchronous: the concrete
//! implementation is a bounded telemetry/spool enqueue (Task 7/10). Workers
//! never hold a store lock across `publish`.

use super::ReparseJob;
use crate::inspection::domain_value;
use hydra_domain::capture::{
    CaptureBodyRef, CaptureCounters, CaptureMessage, CaptureState, PreviewMode,
};
use hydra_protocol_runtime::http_stream::FullParse;

/// One published capture revision.
#[derive(Clone, Debug)]
pub struct CaptureEvent {
    /// Stable per-publication event identity (UUIDv4, or a recovered checkpoint).
    pub event_id: String,
    pub message: CaptureMessage,
    /// True for `final`/`opaque`/`incomplete`/`aborted`.
    ///
    /// Kept on the publication boundary as an explicit marker even though the
    /// live telemetry path derives terminality from `message.state`.
    #[allow(dead_code)] // No live reader yet: consumers read `message.state`.
    pub terminal: bool,
}

/// Bounded, synchronous capture event sink.
pub trait CapturePublisher: Send + Sync {
    fn publish(&self, event: CaptureEvent);
}

pub(crate) struct EventParts<'a> {
    pub(crate) job: &'a ReparseJob,
    pub(crate) generation: u64,
    pub(crate) status: crate::inspection::capture::store::MessageStatus,
    pub(crate) store_id: Option<&'a str>,
    pub(crate) state: CaptureState,
    pub(crate) reason: &'static str,
    pub(crate) entire_parse: bool,
    pub(crate) parse: Option<&'a FullParse>,
    pub(crate) counters: CaptureCounters,
    pub(crate) event_id: String,
    pub(crate) revision: u64,
    pub(crate) terminal: bool,
    /// Explicit L1 opaque failure offset. When absent, an `opaque` event still
    /// reports presence (`Some(0)`) rather than silently dropping the axis.
    pub(crate) opaque_offset: Option<u64>,
    /// Protocol identity for a **terminal** job (L1 knows whether the message
    /// was HTTP, raw, UTF-8 or a plugin). `None` keeps the native-HTTP default
    /// used by milestone/final passes.
    pub(crate) protocol_id: Option<&'a str>,
    /// Whole-prefix reparse capability. A terminal for a raw/UTF-8/WASM message
    /// must report `false`: the worker did not reparse the whole message.
    pub(crate) entire_parse_supported: Option<bool>,
}

/// Assemble one `CaptureMessage` from a successful or failed pass.
///
/// Raw bytes are always the primary artifact: whenever the store still holds
/// the message, `body_ref` is present, including for `opaque`/`incomplete`
/// results. Parsed headers, trailers, fields and the preview are supplemental.
pub(crate) fn assemble(parts: EventParts<'_>) -> CaptureEvent {
    let parse = parts.parse;
    let message_id = parts.job.message_id.as_string();
    let preview = parse
        .map(|parsed| parsed.preview.clone())
        .unwrap_or_default();
    let preview_mode = if parse.is_some() && !preview.is_empty() {
        PreviewMode::Snapshot
    } else {
        PreviewMode::None
    };
    let headers = parse
        .map(|parsed| parsed.headers.clone())
        .unwrap_or_default();
    let trailers = parse
        .map(|parsed| parsed.trailers.clone())
        .unwrap_or_default();
    let fields = parse
        .map(|parsed| {
            parsed
                .fields
                .iter()
                .map(|(key, value)| (key.clone(), domain_value(value)))
                .collect()
        })
        .unwrap_or_default();
    let body_ref = parts.store_id.map(|store_id| CaptureBodyRef {
        store_id: store_id.to_owned(),
        message_id: message_id.clone(),
        generation: parts.generation,
        prefix_len: parts.generation,
        placement: parts.status.placement,
    });
    let message = CaptureMessage {
        message_id,
        flow_id: parts.job.message_id.flow_id.clone(),
        service_id: parts.job.service_id.clone(),
        direction: parts.job.direction,
        protocol_id: parts
            .protocol_id
            .map(str::to_owned)
            .unwrap_or_else(|| "http".to_owned()),
        message_type: parts.job.start.message_type.to_owned(),
        state: parts.state,
        revision: parts.revision,
        generation: parts.generation,
        prefix_len: parts.generation,
        ordinal: parts.job.message_id.ordinal,
        entire_parse: parts.entire_parse,
        entire_parse_supported: parts.entire_parse_supported.unwrap_or(true),
        headers,
        trailers,
        headers_truncated: false,
        trailers_truncated: false,
        preview_mode,
        preview_truncated: parse
            .is_some_and(|parsed| parts.generation > parsed.preview.len() as u64),
        preview,
        preview_offset: 0,
        fields,
        fields_truncated: false,
        reason: parts.reason.to_owned(),
        // Presence, not absence: an `opaque` message always reports an offset.
        // L1 supplies the real failure offset when it knows one; an L2 parse
        // failure has no byte offset, so it reports 0 (opaque from the start).
        // The offset axis is opaque-only: an `incomplete`/`aborted` event never
        // carries it, even if the caller supplied one.
        opaque_offset: (parts.state == CaptureState::Opaque)
            .then(|| parts.opaque_offset.unwrap_or(0)),
        counters: parts.counters,
        placement: parts.status.placement,
        body_ref,
        // The Proxy is not a Guard capture producer: it never measures scope coverage, so it
        // leaves coverage absent (unspecified) rather than inventing a completeness claim.
        coverage: None,
    };
    CaptureEvent {
        event_id: parts.event_id,
        message,
        terminal: parts.terminal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_domain::capture::{
        CaptureDirection, CaptureMessageId, CapturePlacement, HeaderField,
    };
    use hydra_protocol_runtime::http_stream::{BodyFraming, ParseCompletion, StartLine};

    fn job() -> ReparseJob {
        ReparseJob {
            message_id: CaptureMessageId::new("flow", CaptureDirection::ServerToClient, 3),
            service_id: "svc".to_owned(),
            direction: CaptureDirection::ServerToClient,
            generation: 27,
            final_len: Some(27),
            start: StartLine {
                status: Some(200),
                version: "HTTP/1.1".to_owned(),
                reason: Some("OK".to_owned()),
                message_type: "response",
                ..StartLine::default()
            },
            framing: BodyFraming::None,
            placement: CapturePlacement::Disk,
            completion: ParseCompletion::CleanEof,
            observed_len: 27,
            recovered: false,
            checkpoint: None,
            recovery_reason: None,
            terminal: None,
        }
    }

    fn status() -> crate::inspection::capture::store::MessageStatus {
        crate::inspection::capture::store::MessageStatus {
            state: CaptureState::Final,
            reason: "",
            prefix_len: 27,
            durable_prefix: 27,
            placement: CapturePlacement::Disk,
        }
    }

    #[test]
    fn a_failed_pass_still_carries_the_raw_body_reference() {
        let job = job();
        let event = assemble(EventParts {
            job: &job,
            generation: 27,
            status: status(),
            store_id: Some("store"),
            state: CaptureState::Opaque,
            reason: "bad_chunk",
            entire_parse: false,
            parse: None,
            counters: CaptureCounters {
                wire_bytes: 27,
                durable_prefix: 27,
                ..CaptureCounters::default()
            },
            event_id: "event".to_owned(),
            revision: 4,
            terminal: true,
            opaque_offset: None,
            protocol_id: None,
            entire_parse_supported: None,
        });
        assert!(event.terminal);
        assert_eq!(event.message.state, CaptureState::Opaque);
        assert_eq!(event.message.reason, "bad_chunk");
        assert_eq!(event.message.revision, 4);
        assert_eq!(event.message.prefix_len, 27);
        assert_eq!(event.message.preview_mode, PreviewMode::None);
        assert!(event.message.headers.is_empty());
        let body = event.message.body_ref.expect("raw bytes stay visible");
        assert_eq!(body.store_id, "store");
        assert_eq!(body.message_id, "flow:2:3");
        assert_eq!(body.generation, 27);
        assert_eq!(body.prefix_len, 27);
        assert_eq!(body.placement, CapturePlacement::Disk);
    }

    #[test]
    fn an_unavailable_store_has_no_body_reference() {
        let job = job();
        let event = assemble(EventParts {
            job: &job,
            generation: 27,
            status: crate::inspection::capture::store::MessageStatus {
                state: CaptureState::Incomplete,
                reason: "store_evicted",
                prefix_len: 27,
                durable_prefix: 0,
                placement: CapturePlacement::Disk,
            },
            store_id: None,
            state: CaptureState::Incomplete,
            reason: "store_evicted",
            entire_parse: false,
            parse: None,
            counters: CaptureCounters::default(),
            event_id: "event".to_owned(),
            revision: 1,
            terminal: true,
            opaque_offset: None,
            protocol_id: None,
            entire_parse_supported: None,
        });
        assert!(event.message.body_ref.is_none());
        assert_eq!(event.message.state, CaptureState::Incomplete);
    }

    #[test]
    fn typed_fields_use_the_existing_domain_mapping() {
        let job = job();
        let mut fields = std::collections::BTreeMap::new();
        fields.insert(
            "http.status_code".to_owned(),
            hydra_protocol_sdk::Value::Unsigned(200),
        );
        fields.insert(
            "http.reason".to_owned(),
            hydra_protocol_sdk::Value::String("OK".to_owned()),
        );
        let parse = FullParse {
            fields,
            headers: vec![HeaderField {
                name: "content-type".to_owned(),
                value: "text/plain".to_owned(),
            }],
            trailers: Vec::new(),
            entity_bytes: 2,
            body_bytes_seen: 2,
            body_length: Some(2),
            entire_parse: true,
            preview: b"ok".to_vec(),
        };
        let event = assemble(EventParts {
            job: &job,
            generation: 27,
            status: status(),
            store_id: Some("store"),
            state: CaptureState::Final,
            reason: "",
            entire_parse: true,
            parse: Some(&parse),
            counters: CaptureCounters {
                wire_bytes: 27,
                durable_prefix: 27,
                entity_bytes: 2,
                parsed_through: 27,
                reparse_count: 1,
                bytes_reparsed: 27,
                body_bytes_seen: 2,
                body_length: Some(2),
            },
            event_id: "event".to_owned(),
            revision: 2,
            terminal: true,
            opaque_offset: None,
            protocol_id: None,
            entire_parse_supported: None,
        });
        assert!(event.terminal);
        assert_eq!(event.message.state, CaptureState::Final);
        assert!(event.message.entire_parse);
        assert!(event.message.entire_parse_supported);
        assert_eq!(event.message.headers.len(), 1);
        assert_eq!(event.message.fields.len(), 2);
        assert_eq!(
            event.message.fields.get("http.status_code"),
            Some(&hydra_domain::FieldValue::Uint(200))
        );
        assert_eq!(event.message.preview_mode, PreviewMode::Snapshot);
        assert_eq!(event.message.preview, b"ok");
        assert!(event.message.preview_truncated);
        assert_eq!(event.message.message_type, "response");
        assert_eq!(event.message.ordinal, 3);
        assert_eq!(event.message.flow_id, "flow");
        assert_eq!(event.message.service_id, "svc");
    }
}
