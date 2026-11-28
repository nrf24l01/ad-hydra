//! Bounded-lossless UTF-8 decoder contract.
//!
//! One emitted message represents at most [`SOURCE_BUDGET`] *original* bytes,
//! derives at most [`MAX_TEXT_BYTES`] UTF-8 bytes of lossy `utf8.text`, and
//! carries at most [`MAX_SPANS`] typed spans. When fragmentation would exceed
//! the span bound the decoder compacts the accumulated spans into one raw
//! original-byte span, so `utf8.spans` stays the lossless representation even
//! when it contains valid text inside a `Value::Bytes` span.
//!
//! Reconstruction rule under test: if `utf8.spans` is present, concatenate
//! `Value::String` (UTF-8 bytes) and `Value::Bytes` (verbatim) in order;
//! otherwise use `utf8.text` encoded as UTF-8. Never sum `original_size` and
//! never add `utf8.text` to `utf8.spans`.
use hydra_protocol_runtime::{Direction, ParsedMessage, Utf8Decoder, Value};
use hydra_protocol_sdk::MAX_INPUT;

/// Upper bound on original input bytes represented by one message.
const SOURCE_BUDGET: usize = 4096;
/// A lossy replacement character is three UTF-8 bytes, so text is bounded by 3x.
const MAX_TEXT_BYTES: usize = 3 * SOURCE_BUDGET;
const MAX_SPANS: usize = 64;
/// A UTF-8 code point is at most four bytes, so at most three trailing bytes
/// can be an incomplete code point carried between transport reads.
const MAX_CARRY: usize = 3;

fn feed(decoder: &mut Utf8Decoder, direction: Direction, input: &[u8]) -> Vec<ParsedMessage> {
    decoder
        .feed(direction, input)
        .expect("bounded UTF-8 input must decode")
}

fn decode(direction: Direction, input: &[u8]) -> Vec<ParsedMessage> {
    feed(&mut Utf8Decoder::default(), direction, input)
}

/// Rebuild the exact original bytes of one message and assert every
/// per-message contract bound.
fn check_message(message: &ParsedMessage) -> Vec<u8> {
    assert_eq!(message.protocol, "utf8");
    assert_eq!(message.message_type, "text");
    let text = match message.fields.get("utf8.text") {
        Some(Value::String(text)) => text,
        other => panic!("utf8.text must be a string, got {other:?}"),
    };
    assert!(
        text.len() <= MAX_TEXT_BYTES,
        "utf8.text is {} bytes, above the {MAX_TEXT_BYTES}-byte bound",
        text.len()
    );
    let Some(spans) = message.fields.get("utf8.spans") else {
        // No invalid bytes: the lossy text is the exact original text.
        assert!(!text.is_empty(), "a message must not be empty");
        assert!(
            text.len() <= SOURCE_BUDGET,
            "valid text message is {} bytes, above the {SOURCE_BUDGET}-byte source budget",
            text.len()
        );
        return text.as_bytes().to_vec();
    };
    let Value::List(spans) = spans else {
        panic!("utf8.spans must be a list, got {spans:?}");
    };
    assert!(
        spans.len() <= MAX_SPANS,
        "message carries {} spans, above the {MAX_SPANS}-span bound",
        spans.len()
    );
    let mut bytes = Vec::new();
    for span in spans {
        match span {
            Value::String(value) => bytes.extend_from_slice(value.as_bytes()),
            Value::Bytes(value) => bytes.extend_from_slice(value),
            other => panic!("unexpected utf8 span {other:?}"),
        }
    }
    assert!(!bytes.is_empty(), "a span list must not be empty");
    assert!(
        bytes.len() <= SOURCE_BUDGET,
        "message represents {} source bytes, above the {SOURCE_BUDGET}-byte budget",
        bytes.len()
    );
    bytes
}

fn assert_reconstructs(messages: &[ParsedMessage], expected: &[u8], label: &str) {
    let mut joined = Vec::new();
    for message in messages {
        joined.extend(check_message(message));
    }
    if joined != expected {
        let at = joined
            .iter()
            .zip(expected)
            .position(|(left, right)| left != right)
            .unwrap_or_else(|| joined.len().min(expected.len()));
        panic!(
            "{label}: reconstructed {} bytes differ from {} expected bytes at byte {at}",
            joined.len(),
            expected.len()
        );
    }
}

/// Message count bound derived from the source-byte budget, never from timing.
/// Every non-final message consumes at least `SOURCE_BUDGET - MAX_CARRY` source
/// bytes (a message is flushed only when the budget is full or fewer than four
/// bytes remain for the next code point); the carried tail adds at most
/// `MAX_CARRY` bytes to the represented input.
fn assert_message_count(messages: &[ParsedMessage], input: usize, label: &str) {
    let bound = (input + MAX_CARRY).div_ceil(SOURCE_BUDGET - MAX_CARRY) + 1;
    assert!(
        messages.len() <= bound,
        "{label}: {} messages exceed the {bound}-message source-budget bound",
        messages.len()
    );
}

fn invalid_dense(size: usize) -> Vec<u8> {
    const ATOM: &[u8] = b"GET /x HTTP/1.1\r\n\xff\xfe";
    ATOM.iter().copied().cycle().take(size).collect()
}

fn alternating(size: usize) -> Vec<u8> {
    (0..size)
        .map(|index| if index % 2 == 0 { b'x' } else { 0xff })
        .collect()
}

#[test]
fn valid_text_is_exact_and_source_bounded() {
    let ascii = vec![b'a'; MAX_INPUT];
    let messages = decode(Direction::ClientToServer, &ascii);
    assert_eq!(messages.len(), MAX_INPUT / SOURCE_BUDGET);
    assert!(
        messages
            .iter()
            .all(|message| !message.fields.contains_key("utf8.spans")),
        "valid text must not be annotated with spans"
    );
    assert_reconstructs(&messages, &ascii, "64 KiB ASCII");
    assert_message_count(&messages, ascii.len(), "64 KiB ASCII");

    let controls: Vec<u8> = (0..MAX_INPUT).map(|index| (index % 32) as u8).collect();
    let messages = decode(Direction::ServerToClient, &controls);
    assert!(
        messages
            .iter()
            .all(|message| !message.fields.contains_key("utf8.spans"))
    );
    assert_reconstructs(&messages, &controls, "control-heavy valid text");
    assert_message_count(&messages, controls.len(), "control-heavy valid text");

    let mut multibyte = String::new();
    for character in "a€😀".chars().cycle() {
        if multibyte.len() + character.len_utf8() > MAX_INPUT {
            break;
        }
        multibyte.push(character);
    }
    let messages = decode(Direction::ClientToServer, multibyte.as_bytes());
    for message in &messages {
        let chunk = check_message(message);
        assert!(
            std::str::from_utf8(&chunk).is_ok(),
            "valid text must never split a code point"
        );
    }
    assert_reconstructs(&messages, multibyte.as_bytes(), "multibyte valid text");
    assert_message_count(&messages, multibyte.len(), "multibyte valid text");
}

#[test]
fn invalid_dense_input_reconstructs_from_typed_spans() {
    let input = invalid_dense(MAX_INPUT);
    let messages = decode(Direction::ClientToServer, &input);
    assert_eq!(messages.len(), MAX_INPUT / SOURCE_BUDGET);
    assert!(
        messages
            .iter()
            .all(|message| message.fields.contains_key("utf8.spans")),
        "invalid bytes must be preserved as typed spans"
    );
    assert_reconstructs(&messages, &input, "64 KiB invalid-dense");
    assert_message_count(&messages, input.len(), "64 KiB invalid-dense");
    for message in &messages {
        let text = match &message.fields["utf8.text"] {
            Value::String(text) => text,
            other => panic!("utf8.text must be a string, got {other:?}"),
        };
        assert!(
            text.contains('\u{fffd}'),
            "lossy text must annotate invalid bytes"
        );
    }
}

#[test]
fn alternating_valid_invalid_compacts_spans_instead_of_splitting() {
    let input = alternating(MAX_INPUT);
    let messages = decode(Direction::ClientToServer, &input);
    assert_eq!(messages.len(), MAX_INPUT / SOURCE_BUDGET);
    assert_reconstructs(&messages, &input, "64 KiB alternating");
    assert_message_count(&messages, input.len(), "64 KiB alternating");
    let mut compacted = false;
    for message in &messages {
        let Value::List(spans) = &message.fields["utf8.spans"] else {
            panic!("invalid bytes must emit utf8.spans");
        };
        assert!(
            spans.len() <= MAX_SPANS,
            "message carries {} spans",
            spans.len()
        );
        compacted |= spans.iter().any(
            |span| matches!(span, Value::Bytes(bytes) if bytes.len() > 1 && bytes.contains(&b'x')),
        );
    }
    assert!(
        compacted,
        "high span fragmentation must compact original bytes (including valid text) \
         into a raw span instead of emitting more messages"
    );
}

#[test]
fn all_invalid_and_control_heavy_inputs_stay_bounded() {
    let binary = vec![0xff; MAX_INPUT];
    let messages = decode(Direction::ClientToServer, &binary);
    assert_eq!(messages.len(), MAX_INPUT / SOURCE_BUDGET);
    for message in &messages {
        let Value::List(spans) = &message.fields["utf8.spans"] else {
            panic!("all-invalid input must emit spans");
        };
        assert_eq!(
            spans.len(),
            1,
            "adjacent invalid runs must coalesce into one raw span"
        );
        let Value::String(text) = &message.fields["utf8.text"] else {
            panic!("utf8.text must be a string");
        };
        assert_eq!(
            text.len(),
            MAX_TEXT_BYTES,
            "all-invalid text must hit, not exceed, the UTF-8 bound"
        );
    }
    assert_reconstructs(&messages, &binary, "64 KiB all-invalid");
    assert_message_count(&messages, binary.len(), "64 KiB all-invalid");

    let mixed: Vec<u8> = (0..MAX_INPUT)
        .map(|index| if index % 2 == 0 { 0 } else { 0xff })
        .collect();
    let messages = decode(Direction::ClientToServer, &mixed);
    assert_reconstructs(&messages, &mixed, "NUL/invalid mix");
    assert_message_count(&messages, mixed.len(), "NUL/invalid mix");
    for message in &messages {
        let Value::List(spans) = &message.fields["utf8.spans"] else {
            panic!("invalid bytes must emit spans");
        };
        assert!(spans.len() <= MAX_SPANS);
    }
}

#[test]
fn multibyte_code_points_split_only_at_boundaries() {
    for (label, character) in [("3-byte", "€"), ("4-byte", "😀")] {
        let bytes = character.as_bytes();
        let split = bytes.len() - 1;
        let mut decoder = Utf8Decoder::default();
        assert!(
            feed(&mut decoder, Direction::ClientToServer, &bytes[..split]).is_empty(),
            "{label}: a partial code point must not emit early"
        );
        let messages = feed(&mut decoder, Direction::ClientToServer, &bytes[split..]);
        assert_eq!(
            messages.len(),
            1,
            "{label}: completion must emit one message"
        );
        assert_reconstructs(&messages, bytes, label);
    }

    let mut input = vec![b'a'; SOURCE_BUDGET - 1];
    input.extend_from_slice("€".as_bytes());
    let messages = decode(Direction::ClientToServer, &input);
    let lengths: Vec<usize> = messages
        .iter()
        .map(|message| check_message(message).len())
        .collect();
    assert_eq!(
        lengths,
        vec![SOURCE_BUDGET - 1, 3],
        "a code point that does not fit the remaining budget must move whole"
    );
    assert_reconstructs(
        &messages,
        &input,
        "budget boundary before a 3-byte code point",
    );

    let emoji = "😀".as_bytes();
    let mut decoder = Utf8Decoder::default();
    assert!(feed(&mut decoder, Direction::ServerToClient, &emoji[..2]).is_empty());
    let messages = feed(&mut decoder, Direction::ServerToClient, &emoji[2..]);
    assert_reconstructs(&messages, emoji, "4-byte code point split across reads");
}

#[test]
fn directions_keep_independent_partial_tails_and_payloads() {
    let euro = "€".as_bytes();
    let mut decoder = Utf8Decoder::default();
    assert!(feed(&mut decoder, Direction::ClientToServer, &euro[..2]).is_empty());
    let reply = invalid_dense(8192);
    let messages = feed(&mut decoder, Direction::ServerToClient, &reply);
    assert!(
        messages
            .iter()
            .all(|message| message.direction == Direction::ServerToClient)
    );
    assert_reconstructs(
        &messages,
        &reply,
        "server direction while a client tail is pending",
    );
    let messages = feed(&mut decoder, Direction::ClientToServer, &euro[2..]);
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].direction, Direction::ClientToServer);
    assert_reconstructs(&messages, euro, "client tail after interleaving");

    let request = invalid_dense(MAX_INPUT);
    let response = alternating(MAX_INPUT);
    let mut decoder = Utf8Decoder::default();
    let mut requests = Vec::new();
    let mut responses = Vec::new();
    let request_chunks: Vec<&[u8]> = request.chunks(7777).collect();
    let response_chunks: Vec<&[u8]> = response.chunks(9999).collect();
    for index in 0..request_chunks.len().max(response_chunks.len()) {
        if let Some(chunk) = request_chunks.get(index) {
            requests.extend(feed(&mut decoder, Direction::ClientToServer, chunk));
        }
        if let Some(chunk) = response_chunks.get(index) {
            responses.extend(feed(&mut decoder, Direction::ServerToClient, chunk));
        }
    }
    assert!(
        requests
            .iter()
            .all(|message| message.direction == Direction::ClientToServer)
    );
    assert!(
        responses
            .iter()
            .all(|message| message.direction == Direction::ServerToClient)
    );
    assert_reconstructs(&requests, &request, "interleaved client payload");
    assert_reconstructs(&responses, &response, "interleaved server payload");
}

#[test]
fn max_input_is_deterministic_and_rejects_oversize() {
    let input = invalid_dense(MAX_INPUT);
    let first = decode(Direction::ClientToServer, &input);
    let second = decode(Direction::ClientToServer, &input);
    assert_eq!(first, second, "identical input must split identically");
    assert_eq!(first.len(), MAX_INPUT / SOURCE_BUDGET);
    assert_reconstructs(&first, &input, "64 KiB invalid-dense");
    assert_message_count(&first, input.len(), "64 KiB invalid-dense");

    let mut decoder = Utf8Decoder::default();
    let mut chunked = Vec::new();
    for chunk in input.chunks(16 * 1024) {
        chunked.extend(feed(&mut decoder, Direction::ClientToServer, chunk));
    }
    assert_reconstructs(&chunked, &input, "16 KiB transport reads");
    assert_message_count(&chunked, input.len(), "16 KiB transport reads");

    let oversize = vec![b'a'; MAX_INPUT + 1];
    assert!(
        Utf8Decoder::default()
            .feed(Direction::ClientToServer, &oversize)
            .is_err(),
        "input above the 64 KiB read cap must be rejected"
    );
}

#[test]
fn small_invalid_span_output_stays_compatible() {
    let messages = decode(Direction::ServerToClient, b"A\xff\xef\xbf\xbd!");
    assert_eq!(messages.len(), 1);
    assert_eq!(
        messages[0].fields["utf8.text"],
        Value::String("A\u{fffd}\u{fffd}!".into())
    );
    assert_eq!(
        messages[0].fields["utf8.spans"],
        Value::List(vec![
            Value::String("A".into()),
            Value::Bytes(vec![0xff]),
            Value::String("\u{fffd}!".into()),
        ]),
        "small invalid-span output must stay byte-identical to the documented shape"
    );
    assert_reconstructs(&messages, b"A\xff\xef\xbf\xbd!", "small invalid message");

    let messages = decode(Direction::ServerToClient, b"plain reply");
    assert_eq!(messages.len(), 1);
    assert!(!messages[0].fields.contains_key("utf8.spans"));
    assert_eq!(
        messages[0].fields["utf8.text"],
        Value::String("plain reply".into())
    );
}

/// Mirrors `apps/hydra-core/src/modules/traffic/repository.rs::field()`: the
/// real Core stores each typed field as `{"type": kind, "value": ...}`, counts
/// keys/string/bytes bytes against a 49,152-byte budget, and rejects an event
/// row whose serialized JSON exceeds 64 KiB. No new dependency is used.
fn core_field(value: &Value, depth: usize, budget: &mut usize) -> serde_json::Value {
    assert!(depth <= 16, "Core field depth exceeded");
    *budget += 1;
    let (kind, encoded) = match value {
        Value::String(text) => {
            *budget += text.len();
            ("string", serde_json::Value::String(text.clone()))
        }
        Value::Bytes(bytes) => {
            *budget += bytes.len();
            ("bytes", serde_json::json!(bytes))
        }
        Value::List(items) => (
            "list",
            serde_json::Value::Array(
                items
                    .iter()
                    .map(|item| core_field(item, depth + 1, budget))
                    .collect(),
            ),
        ),
        other => panic!("Core does not store this UTF-8 field type: {other:?}"),
    };
    assert!(*budget <= 49_152, "Core field budget exceeded");
    serde_json::json!({"type": kind, "value": encoded})
}

fn assert_core_row_fits(label: &str, input: &[u8]) {
    let messages = decode(Direction::ClientToServer, input);
    assert_reconstructs(&messages, input, label);
    for message in &messages {
        let mut budget = 0;
        let mut fields = serde_json::Map::new();
        for (key, value) in &message.fields {
            budget += key.len();
            fields.insert(key.clone(), core_field(value, 1, &mut budget));
        }
        let row = serde_json::json!({
            "message_id": "m".repeat(36),
            "protocol_id": message.protocol.as_str(),
            "message_type": message.message_type.as_str(),
            "direction": 1,
            "fields": fields,
            "sample_id": "",
            "original_size": 16_384_u64,
            "truncated": false,
            "event_id": "e".repeat(36),
            "flow_id": "f".repeat(36),
            "service_id": "s".repeat(36),
            "occurred_ms": 1_700_000_000_000_i64,
            "kind": "message",
        });
        let encoded = serde_json::to_vec(&row).expect("Core row JSON must encode");
        assert!(
            encoded.len() <= 65_536,
            "{label}: a single Core row is {} bytes, above the 64 KiB limit",
            encoded.len()
        );
    }
}

#[test]
fn worst_case_fields_fit_core_row_limits() {
    assert_core_row_fits("all invalid", &[0xff; SOURCE_BUDGET]);
    assert_core_row_fits("all NUL control bytes", &[0x00; SOURCE_BUDGET]);
    let mixed: Vec<u8> = (0..SOURCE_BUDGET)
        .map(|index| if index % 2 == 0 { 0 } else { 0xff })
        .collect();
    assert_core_row_fits("NUL/invalid mix", &mixed);
    let emoji: String = "😀".repeat(SOURCE_BUDGET / 4);
    assert_core_row_fits("4-byte code points", emoji.as_bytes());
}
