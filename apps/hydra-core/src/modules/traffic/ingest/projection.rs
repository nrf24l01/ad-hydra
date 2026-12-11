//! Deterministic projection of one capture message into a bounded message row.
//!
//! Raw bytes are never copied into SQLite: the row carries the bounded
//! `body_ref` plus the parser state, counters and a display preview. Because the
//! encoded protobuf size is not a JSON bound, the projection measures the
//! serialized row and applies a fixed truncation chain until it fits.

use hydra_domain::FieldValue;
use hydra_domain::capture::CaptureState;
use hydra_wire::capture::from_proto;
use hydra_wire::v1;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

/// Hard cap for one stored JSON row; matches the SQLite CHECK and `hydra_zstd`.
pub const MAX_ROW_BYTES: usize = 65_536;
/// Counted byte budget for typed decoder fields (matches `CORE_FIELD_BUDGET`).
const FIELD_BUDGET: usize = 49_152;
/// Ordered header/trailer entry caps (design §7.1).
const HEADER_FIELDS_MAX: usize = 64;
const TRAILER_FIELDS_MAX: usize = 32;
/// Per-entry caps. Longer values are truncated; the raw prefix stays authoritative.
const HEADER_NAME_MAX: usize = 256;
const HEADER_VALUE_MAX: usize = 4096;
/// Diagnostic reason cap; a reason is not an identity.
const REASON_MAX: usize = 256;
/// Identity caps, matching the legacy `convert` checks.
const ID_MAX: usize = 128;

/// Which content axes the projection had to drop to fit the row cap.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TruncationFlags {
    pub preview: bool,
    pub trailers: bool,
    pub headers: bool,
    pub fields: bool,
    /// Diagnostic inspection records dropped by the bounded summary.
    pub inspection: bool,
}

/// One projected message row plus what the projection dropped.
#[derive(Clone, Debug)]
pub struct ProjectedCapture {
    pub row: Value,
    pub truncation: TruncationFlags,
}

/// Typed rejection for a capture event Core cannot store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProjectionError {
    /// An identity field is empty or longer than 128 bytes.
    InvalidIdentity(&'static str),
    /// The capture message itself failed wire validation.
    InvalidCapture(String),
    /// The capture message names a different flow than its envelope.
    FlowMismatch,
    /// The raw body reference cannot identify a fetchable message.
    InvalidBodyRef(&'static str),
    /// Even an identity-only row would exceed the row cap (defensive).
    IdentityTooLarge,
}

impl std::fmt::Display for ProjectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidIdentity(field) => write!(f, "invalid capture identity {field}"),
            Self::InvalidCapture(reason) => write!(f, "invalid capture message: {reason}"),
            Self::FlowMismatch => write!(f, "capture flow_id disagrees with its event"),
            Self::InvalidBodyRef(field) => write!(f, "invalid capture body reference {field}"),
            Self::IdentityTooLarge => write!(f, "capture identity exceeds the row cap"),
        }
    }
}

impl std::error::Error for ProjectionError {}

/// Project one wire capture message into a bounded, deterministic row.
///
/// The row is the single latest-revision message row: it carries the producer
/// state and revision, the bounded body reference, the observed counters and
/// the supplemental parsed content. The envelope owns `service_id`; the
/// capture message does not.
pub fn project_capture(
    event: &v1::Event,
    message: &v1::CaptureMessage,
) -> Result<ProjectedCapture, ProjectionError> {
    let event_id = identity(&event.event_id, "event_id")?;
    let service_id = identity(&event.service_id, "service_id")?;
    let flow_id = identity(&event.flow_id, "flow_id")?;
    let message_id = identity(&message.message_id, "message_id")?;
    if !message.flow_id.is_empty() && message.flow_id != event.flow_id {
        return Err(ProjectionError::FlowMismatch);
    }
    // Labels are supplemental: a missing or oversized protocol/type name must
    // never hide an otherwise visible raw message.
    let protocol_id = truncate_text(&message.protocol_id, ID_MAX);
    let message_type = truncate_text(&message.message_type, ID_MAX);
    let capture =
        from_proto(message).map_err(|e| ProjectionError::InvalidCapture(e.to_string()))?;
    let body_ref = body_ref(message, message_id)?;
    let occurred_ms = event_time_ms(event);

    let mut truncation = TruncationFlags::default();
    let (headers, headers_cut) = header_rows(&capture.headers, HEADER_FIELDS_MAX);
    truncation.headers |= headers_cut;
    let (trailers, trailers_cut) = header_rows(&capture.trailers, TRAILER_FIELDS_MAX);
    truncation.trailers |= trailers_cut;
    let (mut fields, fields_cut) = field_rows(&capture.fields);
    truncation.fields |= fields_cut;
    // Explicit registry mapping: a producer that omits the typed label still
    // yields a filterable `http.content_encoding`/`http.transfer_encoding`.
    register_encoding_fields(&headers, &mut fields, &mut truncation);

    let state = capture.state.as_str();
    let terminal = is_terminal(capture.state);
    let durable_prefix = message.durable_prefix;
    let parsed_through = message.parsed_through;
    let wire_bytes = capture.prefix_len;
    let amplification = if wire_bytes == 0 {
        0.0
    } else {
        capture.counters.bytes_reparsed as f64 / wire_bytes as f64
    };
    let content_decoded = fields.contains_key("http.body_text")
        && !fields.contains_key("http.content_encoding")
        && !fields.contains_key("http.transfer_encoding");
    let reason = truncate_text(&capture.reason, REASON_MAX);

    let mut row = Map::new();
    row.insert("event_id".into(), event_id.into());
    row.insert("flow_id".into(), flow_id.into());
    row.insert("service_id".into(), service_id.into());
    row.insert("occurred_ms".into(), occurred_ms.into());
    row.insert("occurred_at".into(), iso8601_ms(occurred_ms).into());
    row.insert("kind".into(), "message".into());
    row.insert("message_id".into(), message_id.into());
    row.insert("protocol_id".into(), protocol_id.into());
    row.insert("message_type".into(), message_type.into());
    row.insert("direction".into(), i64::from(message.direction).into());
    row.insert("ordinal".into(), u64::from(capture.ordinal).into());
    row.insert("revision".into(), capture.revision.into());
    row.insert("producer_state".into(), state.into());
    row.insert("producer_revision".into(), capture.revision.into());
    // Core inference is a separate overlay and is never written here.
    row.insert("inferred_state".into(), Value::Null);
    row.insert("inferred_reason".into(), Value::Null);
    row.insert("inferred_at_ms".into(), Value::Null);
    row.insert("parse_state".into(), state.into());
    row.insert("terminal".into(), terminal.into());
    row.insert("generation".into(), capture.generation.into());
    row.insert("prefix_len".into(), capture.prefix_len.into());
    row.insert(
        "durable_prefix".into(),
        durable_prefix.map_or(Value::Null, Value::from),
    );
    row.insert("wire_bytes".into(), wire_bytes.into());
    row.insert("entity_bytes".into(), capture.counters.entity_bytes.into());
    row.insert(
        "parsed_through".into(),
        parsed_through.map_or(Value::Null, Value::from),
    );
    row.insert(
        "reparse_count".into(),
        u64::from(capture.counters.reparse_count).into(),
    );
    row.insert(
        "bytes_reparsed".into(),
        capture.counters.bytes_reparsed.into(),
    );
    row.insert(
        "body_bytes_seen".into(),
        capture.counters.body_bytes_seen.into(),
    );
    row.insert(
        "has_body_length".into(),
        capture.counters.body_length.is_some().into(),
    );
    row.insert(
        "body_length".into(),
        capture
            .counters
            .body_length
            .map_or(Value::Null, Value::from),
    );
    row.insert("entire_parse".into(), capture.entire_parse.into());
    row.insert(
        "entire_parse_supported".into(),
        capture.entire_parse_supported.into(),
    );
    row.insert("content_decoded".into(), content_decoded.into());
    row.insert("amplification".into(), json!(amplification));
    // Retention outcome is Task 12's; ingest only ever writes the retained state.
    row.insert("retention_state".into(), "retained".into());
    row.insert(
        "capture_incomplete".into(),
        matches!(
            capture.state,
            CaptureState::Aborted | CaptureState::Incomplete
        )
        .into(),
    );
    // Capture completeness is a distinct fact from parser state and from any verdict. Absent
    // coverage is `unspecified`, never `complete_for_scope`; the SQL default for legacy rows is
    // the same "unknown" sentinel so an old Proxy row is never read as authoritative coverage.
    let (coverage_state, coverage_truncated_bytes, coverage_records_truncated) =
        match &capture.coverage {
            Some(coverage) => (
                coverage.state.map_or("unspecified", |state| state.as_str()),
                coverage.truncated_bytes,
                coverage.records_truncated,
            ),
            None => ("unspecified", 0, 0),
        };
    row.insert("coverage_state".into(), coverage_state.into());
    row.insert(
        "coverage_truncated_bytes".into(),
        coverage_truncated_bytes.into(),
    );
    row.insert(
        "coverage_records_truncated".into(),
        coverage_records_truncated.into(),
    );
    row.insert("terminal_unknown".into(), message.terminal_unknown.into());
    row.insert("reason".into(), reason.into());
    row.insert(
        "opaque_offset".into(),
        capture.opaque_offset.map_or(Value::Null, Value::from),
    );
    row.insert("headers".into(), Value::Array(headers));
    row.insert("trailers".into(), Value::Array(trailers));
    row.insert("headers_truncated".into(), capture.headers_truncated.into());
    row.insert(
        "trailers_truncated".into(),
        capture.trailers_truncated.into(),
    );
    row.insert("preview_mode".into(), capture.preview_mode.as_str().into());
    row.insert(
        "preview".into(),
        String::from_utf8_lossy(&capture.preview)
            .into_owned()
            .into(),
    );
    row.insert("preview_offset".into(), capture.preview_offset.into());
    row.insert("preview_truncated".into(), capture.preview_truncated.into());
    row.insert("fields".into(), Value::Object(fields));
    row.insert("fields_truncated".into(), capture.fields_truncated.into());
    row.insert(
        "body_ref".into(),
        body_ref.map_or(Value::Null, Value::Object),
    );
    // Additive (guard content filtering): per-message diagnostic inspection
    // records. A sender that never evaluated the payload sends no field, so
    // absent means "no evaluation", never "no hits". Bounded: records beyond
    // the cap are dropped and flagged like other bounded arrays.
    let (inspection, inspection_cut) = inspection_summary(message);
    truncation.inspection |= inspection_cut;
    row.insert("inspection".into(), inspection);

    let mut row = Value::Object(row);
    fit(&mut row, &mut truncation)?;
    // The row flags must describe the stored row, not only the producer's view.
    set_flag(&mut row, "headers_truncated", truncation.headers);
    set_flag(&mut row, "trailers_truncated", truncation.trailers);
    set_flag(&mut row, "preview_truncated", truncation.preview);
    set_flag(&mut row, "fields_truncated", truncation.fields);
    Ok(ProjectedCapture { row, truncation })
}

/// True for the producer states that end a message's lifecycle.
pub fn is_terminal(state: CaptureState) -> bool {
    matches!(
        state,
        CaptureState::Final
            | CaptureState::Aborted
            | CaptureState::Opaque
            | CaptureState::Incomplete
    )
}

/// Milliseconds since the Unix epoch, matching the legacy `convert` mapping.
fn event_time_ms(event: &v1::Event) -> i64 {
    event
        .occurred_at
        .map(|t| {
            t.seconds
                .saturating_mul(1000)
                .saturating_add(i64::from(t.nanos) / 1_000_000)
        })
        .unwrap_or(0)
}

fn identity<'a>(value: &'a str, field: &'static str) -> Result<&'a str, ProjectionError> {
    if value.is_empty() || value.len() > ID_MAX {
        return Err(ProjectionError::InvalidIdentity(field));
    }
    Ok(value)
}

/// Bounded, honest reference to the raw prefix in the Proxy capture store.
fn body_ref(
    message: &v1::CaptureMessage,
    message_id: &str,
) -> Result<Option<Map<String, Value>>, ProjectionError> {
    let Some(reference) = message.body_ref.as_ref() else {
        return Ok(None);
    };
    if reference.store_id.is_empty() || reference.store_id.len() > ID_MAX {
        return Err(ProjectionError::InvalidBodyRef("store_id"));
    }
    if reference.message_id != message_id {
        return Err(ProjectionError::InvalidBodyRef("message_id"));
    }
    if reference.prefix_len > hydra_domain::capture::MAX_MESSAGE_BYTES {
        return Err(ProjectionError::InvalidBodyRef("prefix_len"));
    }
    if hydra_domain::capture::CapturePlacement::parse(&reference.placement).is_none() {
        return Err(ProjectionError::InvalidBodyRef("placement"));
    }
    Ok(Some(
        json!({
            "store_id": reference.store_id,
            "message_id": reference.message_id,
            "generation": reference.generation,
            "prefix_len": reference.prefix_len,
            "placement": reference.placement,
        })
        .as_object()
        .cloned()
        .unwrap_or_default(),
    ))
}

/// Bounded ordered header/trailer entries. Returns the entries and whether any
/// entry was dropped or shortened.
fn header_rows(fields: &[hydra_domain::capture::HeaderField], max: usize) -> (Vec<Value>, bool) {
    let mut truncated = fields.len() > max;
    let rows = fields
        .iter()
        .take(max)
        .map(|field| {
            let name = truncate_text(&field.name, HEADER_NAME_MAX);
            let value = truncate_text(&field.value, HEADER_VALUE_MAX);
            if name.len() != field.name.len() || value.len() != field.value.len() {
                truncated = true;
            }
            json!({"name": name, "value": value})
        })
        .collect();
    (rows, truncated)
}

/// Typed decoder fields in the canonical `{"type","value"}` shape, bounded by
/// the counted field budget and dropped from the end (highest key) when over.
fn field_rows(fields: &BTreeMap<String, FieldValue>) -> (Map<String, Value>, bool) {
    let mut budget = 0usize;
    let mut truncated = false;
    let mut rows = Map::new();
    for (name, value) in fields {
        if !value_is_storable(value) {
            truncated = true;
            continue;
        }
        let Ok(rendered) = serde_json::to_value(value) else {
            truncated = true;
            continue;
        };
        let cost = name.len() + serde_json::to_vec(&rendered).map_or(0, |v| v.len());
        if budget + cost > FIELD_BUDGET {
            truncated = true;
            break;
        }
        budget += cost;
        rows.insert(name.clone(), rendered);
    }
    (rows, truncated)
}

/// Non-finite doubles have no JSON representation and are never invented.
fn value_is_storable(value: &FieldValue) -> bool {
    match value {
        FieldValue::Double(v) => v.is_finite(),
        FieldValue::Object(map) => map.values().all(value_is_storable),
        FieldValue::List(items) => items.iter().all(value_is_storable),
        _ => true,
    }
}

/// Map observed header labels into the typed field registry when a producer did
/// not already emit them, so field filters behave identically for every sender.
fn register_encoding_fields(
    headers: &[Value],
    fields: &mut Map<String, Value>,
    truncation: &mut TruncationFlags,
) {
    for (header, path) in [
        ("content-encoding", "http.content_encoding"),
        ("transfer-encoding", "http.transfer_encoding"),
    ] {
        if fields.contains_key(path) {
            continue;
        }
        let labels: Vec<&str> = headers
            .iter()
            .filter(|entry| {
                entry["name"]
                    .as_str()
                    .is_some_and(|name| name.eq_ignore_ascii_case(header))
            })
            .filter_map(|entry| entry["value"].as_str())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .collect();
        if labels.is_empty() {
            continue;
        }
        let rendered =
            serde_json::to_value(FieldValue::String(labels.join(", "))).unwrap_or(Value::Null);
        let cost = path.len() + serde_json::to_vec(&rendered).map_or(0, |v| v.len());
        let used: usize = fields
            .iter()
            .map(|(name, value)| name.len() + serde_json::to_vec(value).map_or(0, |v| v.len()))
            .sum();
        if used + cost > FIELD_BUDGET {
            truncation.fields = true;
            continue;
        }
        fields.insert(path.to_owned(), rendered);
    }
}

/// Apply the fixed truncation chain until the serialized row fits the cap.
///
/// Order (design §7.2): preview, trailers from the end, headers from the end,
/// typed fields from the end, then all content. Every step is measured, so the
/// result never depends on an assumption about encoded size.
fn fit(row: &mut Value, truncation: &mut TruncationFlags) -> Result<(), ProjectionError> {
    if fits(row)? {
        return Ok(());
    }
    set_str(row, "preview", "");
    truncation.preview = true;
    if fits(row)? {
        return Ok(());
    }
    truncation.trailers |= shrink_array(row, "trailers")?;
    if fits(row)? {
        return Ok(());
    }
    truncation.headers |= shrink_array(row, "headers")?;
    if fits(row)? {
        return Ok(());
    }
    truncation.fields |= shrink_map(row, "fields")?;
    if fits(row)? {
        return Ok(());
    }
    // Drop all content: identity, state, counters, flags and the body reference.
    set_array(row, "headers");
    set_array(row, "trailers");
    set_map(row, "fields");
    set_str(row, "preview", "");
    truncation.inspection |= row.get("inspection").is_some_and(|value| !value.is_null());
    if let Some(object) = row.as_object_mut() {
        object.insert("inspection".into(), Value::Null);
    }
    *truncation = TruncationFlags {
        preview: true,
        trailers: true,
        headers: true,
        fields: true,
        inspection: truncation.inspection,
    };
    if fits(row)? {
        Ok(())
    } else {
        Err(ProjectionError::IdentityTooLarge)
    }
}

/// The one final budget point for a stored capture row.
///
/// Every field that is persisted (projection content, `occurred_at`, the durable
/// spool stamp, a merged inferred overlay) must be present *before* this runs.
/// Callers that add metadata after [`project_capture`] call this again so the
/// row is measured as it will actually be stored. Overflow truncates valid
/// content; only an identity-only row can fail, and the caller then treats that
/// event as a per-event rejection rather than failing the batch.
pub fn refit(row: &mut Value, truncation: &mut TruncationFlags) -> Result<(), ProjectionError> {
    fit(row, truncation)?;
    set_flag(row, "headers_truncated", truncation.headers);
    set_flag(row, "trailers_truncated", truncation.trailers);
    set_flag(row, "preview_truncated", truncation.preview);
    set_flag(row, "fields_truncated", truncation.fields);
    Ok(())
}

/// Maximum diagnostic records retained per message row.
const INSPECTION_HITS_MAX: usize = 8;

/// Bounded per-message inspection summary: `{"hits": [{"rule_id","action",
/// "outcome","reason"}...]}` or `Null` when the sender sent none. Records
/// beyond [`INSPECTION_HITS_MAX`] are dropped and reported as truncation.
fn inspection_summary(message: &v1::CaptureMessage) -> (Value, bool) {
    let hits = &message.inspection_hits;
    if hits.is_empty() {
        return (Value::Null, false);
    }
    let cut = hits.len() > INSPECTION_HITS_MAX;
    let records: Vec<Value> = hits
        .iter()
        .take(INSPECTION_HITS_MAX)
        .map(|hit| {
            json!({
                "rule_id": truncate_text(&hit.rule_id, ID_MAX),
                "action": truncate_text(&hit.action, REASON_MAX),
                "outcome": truncate_text(&hit.outcome, REASON_MAX),
                "reason": truncate_text(&hit.reason, REASON_MAX),
            })
        })
        .collect();
    (
        json!({
            "hits": records,
            "hits_truncated": cut,
        }),
        cut,
    )
}

fn size(row: &Value) -> Result<usize, ProjectionError> {
    serde_json::to_vec(row)
        .map(|bytes| bytes.len())
        .map_err(|_| ProjectionError::IdentityTooLarge)
}

fn fits(row: &Value) -> Result<bool, ProjectionError> {
    Ok(size(row)? <= MAX_ROW_BYTES)
}

/// Keep the largest prefix of an array that fits; returns whether anything was
/// dropped. Array order is preserved, so "the end" is stable across runs.
///
/// Candidates are re-sliced from the saved original: the search is monotone
/// because removing entries never increases the serialized size.
fn shrink_array(row: &mut Value, key: &str) -> Result<bool, ProjectionError> {
    let original = row
        .get(key)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if original.is_empty() {
        return Ok(false);
    }
    let best = largest_prefix(original.len(), |count| {
        set_array_prefix(row, key, &original[..count]);
        fits(row)
    })?;
    set_array_prefix(row, key, &original[..best]);
    Ok(best < original.len())
}

/// Keep the largest prefix (in map order) of typed fields that fits.
fn shrink_map(row: &mut Value, key: &str) -> Result<bool, ProjectionError> {
    let entries: Vec<(String, Value)> = row
        .get(key)
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect()
        })
        .unwrap_or_default();
    if entries.is_empty() {
        return Ok(false);
    }
    let best = largest_prefix(entries.len(), |count| {
        set_map_prefix(row, key, &entries[..count]);
        fits(row)
    })?;
    set_map_prefix(row, key, &entries[..best]);
    Ok(best < entries.len())
}

/// Largest `count` in `0..=len` for which `apply(count)` still fits.
fn largest_prefix(
    len: usize,
    mut apply: impl FnMut(usize) -> Result<bool, ProjectionError>,
) -> Result<usize, ProjectionError> {
    let (mut low, mut high, mut best) = (0usize, len, 0usize);
    while low <= high {
        let mid = low + (high - low) / 2;
        if apply(mid)? {
            best = mid;
            low = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            high = mid - 1;
        }
    }
    Ok(best)
}

fn set_array_prefix(row: &mut Value, key: &str, entries: &[Value]) {
    if let Some(map) = row.as_object_mut() {
        map.insert(key.to_owned(), Value::Array(entries.to_vec()));
    }
}

fn set_map_prefix(row: &mut Value, key: &str, entries: &[(String, Value)]) {
    if let Some(map) = row.as_object_mut() {
        let mut content = Map::new();
        for (name, value) in entries {
            content.insert(name.clone(), value.clone());
        }
        map.insert(key.to_owned(), Value::Object(content));
    }
}

fn set_str(row: &mut Value, key: &str, value: &str) {
    if let Some(map) = row.as_object_mut() {
        map.insert(key.to_owned(), value.into());
    }
}

fn set_array(row: &mut Value, key: &str) {
    if let Some(map) = row.as_object_mut() {
        map.insert(key.to_owned(), Value::Array(Vec::new()));
    }
}

fn set_map(row: &mut Value, key: &str) {
    if let Some(map) = row.as_object_mut() {
        map.insert(key.to_owned(), Value::Object(Map::new()));
    }
}

fn set_flag(row: &mut Value, key: &str, dropped: bool) {
    if !dropped {
        return;
    }
    if let Some(map) = row.as_object_mut() {
        map.insert(key.to_owned(), true.into());
    }
}

/// Truncate text to a byte cap on a character boundary.
fn truncate_text(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

/// ISO-8601 UTC with milliseconds, matching SQLite's
/// `strftime('%Y-%m-%dT%H:%M:%fZ', ?/1000.0, 'unixepoch')`.
pub(crate) fn iso8601_ms(ms: i64) -> String {
    let seconds = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        of_day / 3600,
        (of_day % 3600) / 60,
        of_day % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_wire::v1::event::Payload;
    use hydra_wire::v1::field_value::Value as Wire;
    use std::collections::HashMap;

    fn header(name: &str, value: &str) -> v1::HeaderField {
        v1::HeaderField {
            name: name.into(),
            value: value.into(),
        }
    }

    fn typed(value: Wire) -> v1::FieldValue {
        v1::FieldValue { value: Some(value) }
    }

    fn capture() -> v1::CaptureMessage {
        v1::CaptureMessage {
            message_id: "flow:2:1".into(),
            flow_id: "flow".into(),
            direction: 2,
            protocol_id: "http".into(),
            message_type: "response".into(),
            state: 4,
            revision: 3,
            generation: 27,
            prefix_len: 27,
            ordinal: 1,
            entire_parse: true,
            entire_parse_supported: true,
            headers: vec![header("content-length", "0")],
            preview_mode: 2,
            preview: b"HTTP/1.1 200 OK\r\n".to_vec(),
            fields: Some(v1::FieldObject {
                fields: HashMap::from([("http.status".into(), typed(Wire::UintValue(200)))]),
            }),
            body_ref: Some(v1::CaptureBodyRef {
                store_id: "store".into(),
                message_id: "flow:2:1".into(),
                generation: 27,
                prefix_len: 27,
                placement: "disk".into(),
            }),
            durable_prefix: Some(27),
            parsed_through: Some(27),
            ..Default::default()
        }
    }

    fn event(message: &v1::CaptureMessage) -> v1::Event {
        let mut stamp = v1::Event::default().occurred_at.unwrap_or_default();
        stamp.seconds = 1_700_000_000;
        stamp.nanos = 123_000_000;
        v1::Event {
            event_id: "event".into(),
            flow_id: message.flow_id.clone(),
            service_id: "svc".into(),
            occurred_at: Some(stamp),
            payload: Some(Payload::Capture(message.clone())),
            ..Default::default()
        }
    }

    /// 12 KiB headers, 4 KiB trailers, 4 KiB binary preview, 8 KiB typed fields:
    /// the largest event the Proxy assembler can produce.
    fn maximal_capture() -> v1::CaptureMessage {
        let mut message = capture();
        message.headers = (0..64)
            .map(|index| header(&format!("x-header-{index:02}"), &"a".repeat(190)))
            .collect();
        message.trailers = (0..32)
            .map(|index| header(&format!("x-trailer-{index:02}"), &"b".repeat(124)))
            .collect();
        message.preview = (0..4096).map(|index| (index % 256) as u8).collect();
        message.fields = Some(v1::FieldObject {
            fields: (0..32)
                .map(|index| {
                    (
                        format!("http.field.{index:02}"),
                        typed(Wire::StringValue("c".repeat(250))),
                    )
                })
                .collect(),
        });
        message
    }

    /// Diagnostic records survive projection with their exact fields, and a
    /// sender that sent none projects `inspection: null` — never an empty
    /// list that would look like "evaluated, nothing hit".
    #[test]
    fn inspection_records_round_trip_and_absence_is_null() {
        let mut message = capture();
        message.inspection_hits = vec![
            v1::InspectionHit {
                rule_id: "flag-rule".into(),
                action: "alert".into(),
                outcome: "hit".into(),
                reason: String::new(),
            },
            v1::InspectionHit {
                rule_id: "slow-rule".into(),
                action: "alert".into(),
                outcome: "unknown".into(),
                reason: "timeout".into(),
            },
        ];
        let projected = project_capture(&event(&message), &message).unwrap();
        let hits = projected.row["inspection"]["hits"].as_array().unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0]["rule_id"], "flag-rule");
        assert_eq!(hits[0]["action"], "alert");
        assert_eq!(hits[0]["outcome"], "hit");
        assert_eq!(hits[1]["reason"], "timeout");
        assert_eq!(projected.row["inspection"]["hits_truncated"], false);

        let bare = capture();
        let projected = project_capture(&event(&bare), &bare).unwrap();
        assert!(projected.row["inspection"].is_null());
    }

    /// The summary is bounded: records beyond the cap are dropped and the row
    /// says so, rather than growing the stored row with traffic.
    #[test]
    fn inspection_records_are_bounded_and_truncation_is_reported() {
        let mut message = capture();
        message.inspection_hits = (0..12)
            .map(|index| v1::InspectionHit {
                rule_id: format!("rule-{index:02}"),
                action: "alert".into(),
                outcome: "hit".into(),
                reason: String::new(),
            })
            .collect();
        let projected = project_capture(&event(&message), &message).unwrap();
        let hits = projected.row["inspection"]["hits"].as_array().unwrap();
        assert_eq!(hits.len(), 8);
        assert_eq!(hits[0]["rule_id"], "rule-00");
        assert_eq!(projected.row["inspection"]["hits_truncated"], true);
        assert!(projected.truncation.inspection);
    }

    #[test]
    fn producer_maximal_capture_fits_without_truncation() {
        let message = maximal_capture();
        let projected = project_capture(&event(&message), &message).unwrap();
        let bytes = serde_json::to_vec(&projected.row).unwrap();
        assert!(
            bytes.len() <= MAX_ROW_BYTES,
            "row was {} bytes",
            bytes.len()
        );
        assert_eq!(projected.truncation, TruncationFlags::default());
        assert_eq!(projected.row["preview_truncated"], false);
        assert_eq!(projected.row["headers"].as_array().unwrap().len(), 64);
    }

    #[test]
    fn projection_truncates_in_documented_order_and_always_fits() {
        let mut worst = maximal_capture();
        // Far more content than any producer should send: the chain, not the
        // sender, must bound the row.
        worst.headers = (0..64)
            .map(|index| header(&format!("x-header-{index:02}"), &"d".repeat(1024)))
            .collect();
        let projected = project_capture(&event(&worst), &worst).unwrap();
        assert!(serde_json::to_vec(&projected.row).unwrap().len() <= MAX_ROW_BYTES);
        assert!(projected.truncation.preview);
        assert!(projected.truncation.trailers);
        assert!(!projected.truncation.fields);
        // Preview and trailers went first, so headers were only partly dropped.
        assert_eq!(projected.row["preview"], "");
        assert_eq!(projected.row["preview_truncated"], true);
        assert!(projected.row["trailers"].as_array().unwrap().is_empty());
        assert_eq!(projected.row["trailers_truncated"], true);
        assert!(!projected.row["headers"].as_array().unwrap().is_empty());
        assert!(!projected.row["fields"].as_object().unwrap().is_empty());
    }

    #[test]
    fn raw_reference_and_parser_state_survive_full_content_truncation() {
        let mut worst = maximal_capture();
        worst.headers = (0..64)
            .map(|index| header(&format!("x-header-{index:02}"), &"\u{1}".repeat(1024)))
            .collect();
        worst.reason = "x".repeat(4096);
        worst.state = 6;
        worst.entire_parse = false;
        let projected = project_capture(&event(&worst), &worst).unwrap();
        assert!(serde_json::to_vec(&projected.row).unwrap().len() <= MAX_ROW_BYTES);
        assert_eq!(projected.row["parse_state"], "opaque");
        assert_eq!(projected.row["entire_parse"], false);
        assert_eq!(projected.row["reason"].as_str().unwrap().len(), REASON_MAX);
        let reference = &projected.row["body_ref"];
        assert_eq!(reference["store_id"], "store");
        assert_eq!(reference["generation"], 27);
        assert_eq!(reference["placement"], "disk");
    }

    #[test]
    fn empty_service_flow_event_or_message_id_is_rejected() {
        let message = capture();
        let mut with_service = event(&message);
        with_service.service_id.clear();
        assert_eq!(
            project_capture(&with_service, &message).unwrap_err(),
            ProjectionError::InvalidIdentity("service_id")
        );
        let mut with_flow = event(&message);
        with_flow.flow_id.clear();
        assert!(project_capture(&with_flow, &message).is_err());
        let mut with_event = event(&message);
        with_event.event_id.clear();
        assert!(project_capture(&with_event, &message).is_err());
        let mut with_message = capture();
        with_message.message_id.clear();
        assert!(project_capture(&event(&with_message), &with_message).is_err());
    }

    #[test]
    fn supplemental_labels_never_hide_a_visible_raw_message() {
        let mut message = capture();
        message.protocol_id.clear();
        message.message_type = "x".repeat(4096);
        let projected = project_capture(&event(&message), &message).unwrap();
        assert_eq!(projected.row["protocol_id"], "");
        assert_eq!(
            projected.row["message_type"].as_str().unwrap().len(),
            ID_MAX
        );
        // The raw bytes are still addressable.
        assert_eq!(projected.row["body_ref"]["store_id"], "store");
    }

    #[test]
    fn mismatched_flow_and_unusable_body_reference_are_rejected() {
        let base = capture();
        let mut mismatch = base.clone();
        mismatch.flow_id = "other".into();
        assert_eq!(
            project_capture(&event(&base), &mismatch).unwrap_err(),
            ProjectionError::FlowMismatch
        );
        let mut wrong_message = capture();
        wrong_message.body_ref.as_mut().unwrap().message_id = "other".into();
        assert_eq!(
            project_capture(&event(&wrong_message), &wrong_message).unwrap_err(),
            ProjectionError::InvalidBodyRef("message_id")
        );
        // Wire validation rejects an unknown placement before projection sees it.
        let mut wrong_placement = capture();
        wrong_placement.body_ref.as_mut().unwrap().placement = "memory".into();
        assert!(matches!(
            project_capture(&event(&wrong_placement), &wrong_placement),
            Err(ProjectionError::InvalidCapture(_))
        ));
    }

    #[test]
    fn absent_durable_progress_is_null_never_fabricated_zero() {
        let mut message = capture();
        message.durable_prefix = None;
        message.parsed_through = None;
        let projected = project_capture(&event(&message), &message).unwrap();
        assert!(projected.row["durable_prefix"].is_null());
        assert!(projected.row["parsed_through"].is_null());
        let message = capture();
        let projected = project_capture(&event(&message), &message).unwrap();
        assert_eq!(projected.row["durable_prefix"], 27);
        assert_eq!(projected.row["parsed_through"], 27);
    }

    #[test]
    fn encoding_headers_become_filterable_typed_fields() {
        let mut message = capture();
        message.headers = vec![
            header("Content-Encoding", "gzip"),
            header("Transfer-Encoding", "chunked"),
        ];
        let projected = project_capture(&event(&message), &message).unwrap();
        assert_eq!(
            projected.row["fields"]["http.content_encoding"]["value"],
            "gzip"
        );
        assert_eq!(
            projected.row["fields"]["http.transfer_encoding"]["value"],
            "chunked"
        );
        // A coded body is never presented as decoded text.
        assert_eq!(projected.row["content_decoded"], false);
        // A decoder-provided label wins over the header mapping.
        let mut provided = capture();
        provided.headers = vec![header("content-encoding", "br")];
        provided.fields = Some(v1::FieldObject {
            fields: HashMap::from([(
                "http.content_encoding".into(),
                typed(Wire::StringValue("gzip".into())),
            )]),
        });
        let projected = project_capture(&event(&provided), &provided).unwrap();
        assert_eq!(
            projected.row["fields"]["http.content_encoding"]["value"],
            "gzip"
        );
    }

    #[test]
    fn counters_and_totals_are_the_observed_values() {
        let mut message = capture();
        message.entity_bytes = 900;
        message.body_bytes_seen = 940;
        message.bytes_reparsed = 54;
        message.reparse_count = 2;
        message.has_body_length = true;
        message.body_length = 900;
        let projected = project_capture(&event(&message), &message).unwrap();
        let row = &projected.row;
        assert_eq!(row["wire_bytes"], 27);
        assert_eq!(row["prefix_len"], 27);
        assert_eq!(row["entity_bytes"], 900);
        assert_eq!(row["body_bytes_seen"], 940);
        assert_eq!(row["bytes_reparsed"], 54);
        assert_eq!(row["reparse_count"], 2);
        assert_eq!(row["has_body_length"], true);
        assert_eq!(row["body_length"], 900);
        assert_eq!(row["amplification"], 2.0);
        assert_eq!(row["producer_state"], "final");
        assert_eq!(row["producer_revision"], 3);
        assert!(row["inferred_state"].is_null());
        assert_eq!(row["occurred_at"], "2023-11-14T22:13:20.123Z");
    }

    #[test]
    fn iso_time_matches_sqlite_strftime() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        for ms in [0i64, 1, 999, 1_700_000_000_123, -1, -86_400_001] {
            let expected: String = connection
                .query_row(
                    "SELECT strftime('%Y-%m-%dT%H:%M:%fZ',?1/1000.0,'unixepoch')",
                    [ms],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(iso8601_ms(ms), expected, "timestamp {ms}");
        }
    }
}
