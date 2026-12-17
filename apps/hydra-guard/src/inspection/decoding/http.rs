//! Bounded HTTP/1.x request/response decoding (`http` profile).
//!
//! Ported in spirit from the removed proxy runtime's HTTP decoder
//! (`crates/hydra-protocol-runtime/src/http.rs` at `777f3d4^`), reduced to a
//! capture decoder: no forwarding, no rewrite, no response-substitution
//! state. Bounded facts only:
//!
//! * a header block is parsed when its terminator was actually observed;
//!   the message is emitted on the observation that completed it;
//! * headers are capped (block ≤ 16 KiB, ≤ 128 fields) and the session
//!   disables itself on unsupported framing (`Transfer-Encoding`,
//!   `Upgrade`, `Expect`), over-limit input or an undelimited response body,
//!   until a gap/loss/close reset;
//! * a declared `Content-Length` body is skipped (never parsed) to resume
//!   framing; the declared length is reported as a field, body text is not
//!   fabricated from a captured prefix.

use super::{Decoded, Outcome};
use crate::flows::MessageEvent;
use hydra_domain::FieldValue;
use hydra_domain::capture::HeaderField;
use std::collections::BTreeMap;

/// Largest observed header block accepted, 16 KiB (matches the historical
/// `CAPTURE_HEADER_BLOCK_MAX`).
const HEADER_BLOCK_MAX: usize = 16 * 1024;
/// Largest number of header fields accepted.
const HEADER_FIELDS_MAX: usize = 128;
/// Largest declared body the session will skip to resume framing, 64 KiB.
const BODY_SKIP_MAX: usize = 64 * 1024;

/// Bounded per-direction HTTP/1.x session.
#[derive(Default)]
pub struct HttpSession {
    buffer: Vec<u8>,
    /// Declared body bytes still to skip before the next header block.
    body_remaining: usize,
    /// Set by unsupported framing or over-limit input; inert until reset.
    pub failed: bool,
}

pub fn feed(message: &MessageEvent, session: &mut HttpSession) -> Option<Outcome> {
    if session.failed {
        return None;
    }
    let bytes: &[u8] = &message.payload;
    // Declared body bytes are skipped, never parsed and never buffered.
    if session.body_remaining > 0 {
        let take = session.body_remaining.min(bytes.len());
        session.body_remaining -= take;
        let rest = &bytes[take..];
        if rest.is_empty() {
            return None;
        }
        session.buffer.extend_from_slice(rest);
    } else {
        session.buffer.extend_from_slice(bytes);
    }
    // The header block limit is absolute: a terminator beyond it is outside
    // the enforced boundary (audit #28). Scan only the enforced window, so a
    // huge split header block cannot grow the buffer without bound while a
    // terminator technically exists further out.
    let scan_end = session.buffer.len().min(HEADER_BLOCK_MAX);
    let terminator = session.buffer[..scan_end]
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4);
    if session.buffer.len() > HEADER_BLOCK_MAX && terminator.is_none() {
        // No header terminator inside the enforced boundary: disable rather
        // than grow.
        session.buffer.clear();
        session.failed = true;
        return Some(error_outcome("header_limit"));
    }
    let end = terminator?;
    let Ok(header) = std::str::from_utf8(&session.buffer[..end]) else {
        session.buffer.clear();
        session.failed = true;
        return Some(error_outcome("header_encoding"));
    };
    let mut lines = header.split("\r\n");
    let first = lines.next().unwrap_or("");
    let parts: Vec<&str> = first.split(' ').collect();
    let is_request = parts.len() == 3 && parts[2].starts_with("HTTP/1.");
    if parts.len() != 3 {
        session.buffer.clear();
        session.failed = true;
        return Some(error_outcome("malformed_start_line"));
    }
    let message_type;
    let mut fields = BTreeMap::new();
    if is_request {
        let (method, target, version) = (parts[0], parts[1], parts[2]);
        if method.is_empty()
            || !method.bytes().all(|b| b.is_ascii_uppercase())
            || !target.starts_with('/')
            || target.len() > 8192
            || target.bytes().any(|b| b <= 32 || b == 127)
            || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        {
            session.buffer.clear();
            session.failed = true;
            return Some(error_outcome("unsupported_request_line"));
        }
        message_type = "request";
        fields.insert("http.method".into(), FieldValue::String(method.into()));
        fields.insert("http.path".into(), FieldValue::String(target.into()));
        fields.insert("http.version".into(), FieldValue::String(version.into()));
    } else {
        let (version, status) = (parts[0], parts[1]);
        if !matches!(version, "HTTP/1.0" | "HTTP/1.1")
            || status.len() != 3
            || !status.bytes().all(|b| b.is_ascii_digit())
        {
            session.buffer.clear();
            session.failed = true;
            return Some(error_outcome("unsupported_status_line"));
        }
        message_type = "response";
        fields.insert("http.version".into(), FieldValue::String(version.into()));
        fields.insert(
            "http.status".into(),
            FieldValue::Uint(status.parse::<u64>().unwrap_or(0)),
        );
    }
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut unsupported = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            session.buffer.clear();
            session.failed = true;
            return Some(error_outcome("header_syntax"));
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || value.bytes().any(|b| b < 32 && b != 9)
        {
            session.buffer.clear();
            session.failed = true;
            return Some(error_outcome("header_syntax"));
        }
        if headers.len() == HEADER_FIELDS_MAX {
            session.buffer.clear();
            session.failed = true;
            return Some(error_outcome("header_count_limit"));
        }
        headers.push(HeaderField {
            name: name.to_string(),
            value: value.to_string(),
        });
        let trimmed = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "transfer-encoding" | "upgrade" | "expect" => unsupported = true,
            "content-length" => {
                if content_length.is_some()
                    || trimmed.is_empty()
                    || !trimmed.bytes().all(|b| b.is_ascii_digit())
                {
                    session.buffer.clear();
                    session.failed = true;
                    return Some(error_outcome("ambiguous_content_length"));
                }
                content_length = trimmed.parse::<usize>().ok();
            }
            _ => {}
        }
    }
    if unsupported {
        // Chunked bodies, upgrades and Expect are not decoded; disable until
        // the next reset instead of mis-framing the stream.
        session.buffer.clear();
        session.failed = true;
        return Some(error_outcome("unsupported_framing"));
    }
    let body = content_length.unwrap_or(0);
    if body > BODY_SKIP_MAX {
        session.buffer.clear();
        session.failed = true;
        return Some(error_outcome("body_limit"));
    }
    // Consume the header block; any body bytes already observed in this feed
    // count towards the declared body and are dropped (never parsed).
    let available_body = session.buffer.len() - end;
    let consumed_body = available_body.min(body);
    session.buffer.drain(..end + consumed_body);
    session.body_remaining = body - consumed_body;
    if body > 0 {
        fields.insert("http.body_length".into(), FieldValue::Uint(body as u64));
        fields.insert("http.body_skipped".into(), FieldValue::Bool(true));
    }
    Some(Outcome::simple(Decoded {
        protocol_id: "http".into(),
        message_type: message_type.into(),
        headers,
        fields,
        fields_truncated: false,
    }))
}

fn error_outcome(reason: &str) -> Outcome {
    Outcome::simple(Decoded {
        protocol_id: "http".into(),
        message_type: "http_error".into(),
        headers: Vec::new(),
        fields: BTreeMap::from([("http.error".into(), FieldValue::String(reason.into()))]),
        fields_truncated: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::{Coverage, Direction, FlowKey, MessageState, Transport};
    use std::sync::Arc;

    fn message(bytes: &[u8]) -> MessageEvent {
        MessageEvent {
            flow_id: "f1".into(),
            message_id: "m1".into(),
            service_id: "svc".into(),
            key: FlowKey {
                ifindex: 2,
                transport: Transport::Tcp,
                local: "10.0.0.1:80".parse().unwrap(),
                remote: "10.0.0.2:4000".parse().unwrap(),
            },
            generation: 1,
            direction: Direction::ClientToServer,
            ordinal: 0,
            payload: Arc::from(bytes),
            payload_len: bytes.len() as u32,
            truncated_bytes: 0,
            coverage: Coverage::CompleteForScope,
            state: MessageState::Partial,
            reason: "test",
            occurred_at_ns: 0,
        }
    }

    const REQUEST: &[u8] =
        b"GET /index.html HTTP/1.1\r\nHost: example.test\r\nUser-Agent: probe\r\n\r\n";
    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";

    /// RED: a request emits the names Core rows and HttpMessage.vue render.
    #[test]
    fn request_emits_method_path_and_headers() {
        let mut session = HttpSession::default();
        let outcome = feed(&message(REQUEST), &mut session).unwrap();
        let decoded = outcome.decoded;
        assert_eq!(decoded.protocol_id, "http");
        assert_eq!(decoded.message_type, "request");
        assert_eq!(
            decoded.fields.get("http.method"),
            Some(&FieldValue::String("GET".into()))
        );
        assert_eq!(
            decoded.fields.get("http.path"),
            Some(&FieldValue::String("/index.html".into()))
        );
        assert_eq!(decoded.headers.len(), 2);
        assert_eq!(decoded.headers[0].name, "Host");
        assert_eq!(decoded.headers[0].value, " example.test");
    }

    /// RED: split arrival works and declared bodies are skipped so the next
    /// message can frame.
    #[test]
    fn split_headers_and_declared_body_skipping() {
        let mut session = HttpSession::default();
        let first = feed(&message(&RESPONSE[..20]), &mut session);
        assert!(first.is_none());
        let second = feed(&message(&RESPONSE[20..]), &mut session).unwrap();
        assert_eq!(second.decoded.message_type, "response");
        assert_eq!(
            second.decoded.fields.get("http.status"),
            Some(&FieldValue::Uint(200))
        );
        assert_eq!(
            second.decoded.fields.get("http.body_length"),
            Some(&FieldValue::Uint(4))
        );
        // The body was skipped, not parsed into text.
        assert!(!second.decoded.fields.contains_key("http.body_text"));
        // After the body the session can frame the next message.
        session.body_remaining = 0;
        let next = feed(&message(REQUEST), &mut session).unwrap();
        assert_eq!(next.decoded.message_type, "request");
    }

    /// RED: unsupported framing disables the session until reset instead of
    /// mis-framing the stream.
    #[test]
    fn chunked_disables_until_reset() {
        let mut session = HttpSession::default();
        let chunked = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        let outcome = feed(&message(chunked), &mut session).unwrap();
        assert_eq!(
            outcome.decoded.fields.get("http.error"),
            Some(&FieldValue::String("unsupported_framing".into()))
        );
        assert!(session.failed);
        assert!(feed(&message(REQUEST), &mut session).is_none());
        session = HttpSession::default();
        assert!(feed(&message(REQUEST), &mut session).is_some());
    }

    /// RED: the header buffer is bounded; an endless non-header stream
    /// disables the session instead of growing.
    #[test]
    fn oversize_header_block_is_bounded() {
        let mut session = HttpSession::default();
        let outcome = feed(&message(&[b'x'; HEADER_BLOCK_MAX + 1]), &mut session).unwrap();
        assert_eq!(
            outcome.decoded.fields.get("http.error"),
            Some(&FieldValue::String("header_limit".into()))
        );
        assert!(session.failed);
        assert!(session.buffer.is_empty());
    }
}
