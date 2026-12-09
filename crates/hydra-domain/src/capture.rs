//! Shared capture message model.
//!
//! These types are pure data shared by Core and Proxy. They contain no
//! transport, database, or runtime dependencies.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::FieldValue;

/// Hard cap for one captured HTTP message, raw wire bytes included.
pub const MAX_MESSAGE_BYTES: u64 = 8 * 1024 * 1024;
/// Messages at or below this length may stay in the RAM tier.
pub const RAM_MESSAGE_THRESHOLD: u64 = 256 * 1024;
/// First non-final reparse threshold; later thresholds double.
pub const CAPTURE_B0: u64 = 4 * 1024;
/// Bounded contiguous read window used by a full-prefix reparse pass.
pub const CAPTURE_READ_WINDOW: usize = 64 * 1024;
/// Maximum completed-but-unparsed messages per direction.
pub const CAPTURE_PIPELINE_OPEN_MAX: usize = 32;
/// Maximum observed HTTP header block accepted by boundary framing.
pub const CAPTURE_HEADER_BLOCK_MAX: usize = 16 * 1024;
/// Maximum observed HTTP header fields accepted by boundary framing.
pub const CAPTURE_HEADER_FIELDS_MAX: usize = 128;

/// Producer parse state for one captured message.
///
/// Raw bytes are retained independently of this value: `opaque`,
/// `incomplete`, and `aborted` messages still have a visible prefix.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureState {
    Started,
    Pending,
    Partial,
    Final,
    Aborted,
    Opaque,
    Incomplete,
}

impl CaptureState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Pending => "pending",
            Self::Partial => "partial",
            Self::Final => "final",
            Self::Aborted => "aborted",
            Self::Opaque => "opaque",
            Self::Incomplete => "incomplete",
        }
    }

    pub fn code(self) -> i32 {
        match self {
            Self::Started => 1,
            Self::Pending => 2,
            Self::Partial => 3,
            Self::Final => 4,
            Self::Aborted => 5,
            Self::Opaque => 6,
            Self::Incomplete => 7,
        }
    }

    pub fn from_code(code: i32) -> Option<Self> {
        match code {
            1 => Some(Self::Started),
            2 => Some(Self::Pending),
            3 => Some(Self::Partial),
            4 => Some(Self::Final),
            5 => Some(Self::Aborted),
            6 => Some(Self::Opaque),
            7 => Some(Self::Incomplete),
            _ => None,
        }
    }
}

/// Direction of one captured message.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureDirection {
    ClientToServer,
    ServerToClient,
}

impl CaptureDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientToServer => "client_to_server",
            Self::ServerToClient => "server_to_client",
        }
    }

    pub fn code(self) -> i32 {
        match self {
            Self::ClientToServer => 1,
            Self::ServerToClient => 2,
        }
    }

    pub fn from_code(code: i32) -> Option<Self> {
        match code {
            1 => Some(Self::ClientToServer),
            2 => Some(Self::ServerToClient),
            _ => None,
        }
    }
}

/// Where the raw prefix of a captured message currently lives.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapturePlacement {
    Ram,
    Disk,
}

impl CapturePlacement {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ram => "ram",
            Self::Disk => "disk",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ram" => Some(Self::Ram),
            "disk" => Some(Self::Disk),
            _ => None,
        }
    }
}

/// How much of the observed prefix a `CaptureMessage.preview` carries.
///
/// The two non-empty modes are distinct on the wire and in the UI: a
/// `Delta` preview carries bytes after `preview_offset` from the last
/// milestone, while a `Snapshot` preview is the bounded leading window of
/// the published prefix. The mode is never inferred from the preview length.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewMode {
    None,
    Delta,
    Snapshot,
}

impl PreviewMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Delta => "delta",
            Self::Snapshot => "snapshot",
        }
    }

    pub fn code(self) -> i32 {
        match self {
            Self::None => 0,
            Self::Delta => 1,
            Self::Snapshot => 2,
        }
    }

    pub fn from_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            1 => Some(Self::Delta),
            2 => Some(Self::Snapshot),
            _ => None,
        }
    }
}

/// One ordered header or trailer field, preserving the observed bytes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HeaderField {
    pub name: String,
    pub value: String,
}

/// Per-message capture and reparse accounting.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct CaptureCounters {
    /// Raw wire bytes accumulated for the message.
    pub wire_bytes: u64,
    /// Prefix length that has been made durable in the capture store.
    pub durable_prefix: u64,
    /// Transfer-decoded (for example dechunked) entity bytes.
    pub entity_bytes: u64,
    /// Highest byte offset a successful reparse pass read.
    pub parsed_through: u64,
    /// Number of successful reparse publications.
    pub reparse_count: u32,
    /// Total bytes read by reparse passes.
    pub bytes_reparsed: u64,
    /// Body bytes observed by boundary framing.
    pub body_bytes_seen: u64,
    /// Declared or known body length, when available.
    pub body_length: Option<u64>,
}

/// Bounded reference to the raw prefix held by the Proxy capture store.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CaptureBodyRef {
    pub store_id: String,
    pub message_id: String,
    pub generation: u64,
    pub prefix_len: u64,
    pub placement: CapturePlacement,
}

/// One captured HTTP message. Raw bytes are the primary artifact; parsed
/// headers, typed fields and preview are supplemental and may be absent.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CaptureMessage {
    pub message_id: String,
    pub flow_id: String,
    pub service_id: String,
    pub direction: CaptureDirection,
    pub protocol_id: String,
    pub message_type: String,
    pub state: CaptureState,
    pub revision: u64,
    pub generation: u64,
    pub prefix_len: u64,
    pub ordinal: u32,
    pub entire_parse: bool,
    pub entire_parse_supported: bool,
    pub headers: Vec<HeaderField>,
    pub trailers: Vec<HeaderField>,
    pub headers_truncated: bool,
    pub trailers_truncated: bool,
    pub preview_mode: PreviewMode,
    pub preview: Vec<u8>,
    pub preview_offset: u64,
    pub preview_truncated: bool,
    /// Bounded typed decoder output; supplemental to the raw prefix.
    pub fields: BTreeMap<String, FieldValue>,
    pub fields_truncated: bool,
    pub reason: String,
    pub opaque_offset: Option<u64>,
    pub counters: CaptureCounters,
    pub placement: CapturePlacement,
    pub body_ref: Option<CaptureBodyRef>,
    /// How much of the declared capture scope was actually observed.
    ///
    /// `None` means "unspecified": a producer that never measured coverage must not be read as
    /// complete. This is independent of [`CaptureState`] and of any verdict or enforcement
    /// outcome; partial data never supports a definitive negative inspection result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CaptureCoverage>,
}

/// How much of the declared capture scope one observation actually covers.
///
/// The five states are the product contract's; they are deliberately separate from
/// [`CaptureState`] (which describes parser progress) and from any verdict.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureCoverageState {
    /// Every byte in the declared scope was observed, with no gap and no truncation.
    CompleteForScope,
    /// A bounded prefix was captured; bytes beyond it were not observed.
    Partial,
    /// A known gap exists in the captured stream.
    Gap,
    /// The observation could not be decoded or attributed.
    Opaque,
    /// Coverage was not determined; never treated as complete.
    Unknown,
}

impl CaptureCoverageState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CompleteForScope => "complete_for_scope",
            Self::Partial => "partial",
            Self::Gap => "gap",
            Self::Opaque => "opaque",
            Self::Unknown => "unknown",
        }
    }

    pub fn code(self) -> i32 {
        match self {
            Self::CompleteForScope => 1,
            Self::Partial => 2,
            Self::Gap => 3,
            Self::Opaque => 4,
            Self::Unknown => 5,
        }
    }

    pub fn from_code(code: i32) -> Option<Self> {
        match code {
            1 => Some(Self::CompleteForScope),
            2 => Some(Self::Partial),
            3 => Some(Self::Gap),
            4 => Some(Self::Opaque),
            5 => Some(Self::Unknown),
            _ => None,
        }
    }

    /// Only a complete observation may support a definitive negative result.
    pub fn is_definitive(self) -> bool {
        matches!(self, Self::CompleteForScope)
    }
}

/// Bounded coverage detail carried beside one capture message.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct CaptureCoverage {
    pub state: Option<CaptureCoverageState>,
    /// Bytes known to be missing from this observation (truncation or gap).
    pub truncated_bytes: u64,
    /// Records in this observation that the capture bound truncated.
    pub records_truncated: u64,
    /// Bounded machine-readable reason; empty when complete and healthy.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

impl CaptureCoverage {
    /// A complete observation of the declared scope.
    pub fn complete() -> Self {
        Self {
            state: Some(CaptureCoverageState::CompleteForScope),
            ..Default::default()
        }
    }

    /// A record truncated at the capture bound, with the missing byte count.
    pub fn truncated(missing_bytes: u64) -> Self {
        Self {
            state: Some(CaptureCoverageState::Partial),
            truncated_bytes: missing_bytes,
            records_truncated: 1,
            reason: "capture truncated at preview bound".into(),
        }
    }
}

/// Stable identity of one captured message: flow, direction, ordinal.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct CaptureMessageId {
    pub flow_id: String,
    pub direction: CaptureDirection,
    pub ordinal: u32,
}

impl CaptureMessageId {
    pub fn new(flow_id: &str, direction: CaptureDirection, ordinal: u32) -> Self {
        Self {
            flow_id: flow_id.to_owned(),
            direction,
            ordinal,
        }
    }

    pub fn as_string(&self) -> String {
        format!(
            "{}:{}:{}",
            self.flow_id,
            self.direction.code(),
            self.ordinal
        )
    }

    pub fn parse(value: &str) -> Option<Self> {
        let mut parts = value.rsplitn(3, ':');
        let ordinal = parts.next()?.parse().ok()?;
        let direction = CaptureDirection::from_code(parts.next()?.parse().ok()?)?;
        let flow_id = parts.next()?;
        if flow_id.is_empty() {
            return None;
        }
        Some(Self {
            flow_id: flow_id.to_owned(),
            direction,
            ordinal,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_bounds_match_approved_values() {
        assert_eq!(MAX_MESSAGE_BYTES, 8_388_608);
        assert_eq!(RAM_MESSAGE_THRESHOLD, 256 * 1024);
        assert_eq!(CAPTURE_B0, 4 * 1024);
        assert_eq!(CAPTURE_READ_WINDOW, 64 * 1024);
        assert_eq!(CAPTURE_PIPELINE_OPEN_MAX, 32);
        assert_eq!(CAPTURE_HEADER_BLOCK_MAX, 16 * 1024);
        assert_eq!(CAPTURE_HEADER_FIELDS_MAX, 128);
    }

    #[test]
    fn capture_state_codes_round_trip() {
        for (state, code, text) in [
            (CaptureState::Started, 1, "started"),
            (CaptureState::Pending, 2, "pending"),
            (CaptureState::Partial, 3, "partial"),
            (CaptureState::Final, 4, "final"),
            (CaptureState::Aborted, 5, "aborted"),
            (CaptureState::Opaque, 6, "opaque"),
            (CaptureState::Incomplete, 7, "incomplete"),
        ] {
            assert_eq!(state.code(), code);
            assert_eq!(state.as_str(), text);
            assert_eq!(CaptureState::from_code(code), Some(state));
        }
        assert_eq!(CaptureState::from_code(0), None);
        assert_eq!(CaptureState::from_code(8), None);
    }

    #[test]
    fn stable_message_id_is_flow_direction_ordinal() {
        let id = CaptureMessageId::new("f1", CaptureDirection::ServerToClient, 3);
        assert_eq!(id.as_string(), "f1:2:3");
        assert_eq!(CaptureMessageId::parse("f1:2:3"), Some(id));
        assert_eq!(CaptureMessageId::parse("f1:3:3"), None);
    }

    #[test]
    fn message_id_rejects_bad_shapes() {
        assert_eq!(CaptureMessageId::parse("f1:0:3"), None);
        assert_eq!(CaptureMessageId::parse("f1:2"), None);
        assert_eq!(CaptureMessageId::parse("f1:2:x"), None);
        assert_eq!(CaptureMessageId::parse(":2:3"), None);
        assert_eq!(CaptureMessageId::parse("f1:2:3:4"), None);
    }

    #[test]
    fn message_id_allows_colons_in_flow_id() {
        let id = CaptureMessageId::new("a:b", CaptureDirection::ClientToServer, 9);
        assert_eq!(id.as_string(), "a:b:1:9");
        assert_eq!(CaptureMessageId::parse("a:b:1:9"), Some(id));
    }

    #[test]
    fn capture_placement_strings_round_trip() {
        assert_eq!(CapturePlacement::Ram.as_str(), "ram");
        assert_eq!(CapturePlacement::Disk.as_str(), "disk");
        assert_eq!(CapturePlacement::parse("ram"), Some(CapturePlacement::Ram));
        assert_eq!(
            CapturePlacement::parse("disk"),
            Some(CapturePlacement::Disk)
        );
        assert_eq!(CapturePlacement::parse("memory"), None);
    }

    #[test]
    fn preview_mode_codes_round_trip() {
        for (mode, code, text) in [
            (PreviewMode::None, 0, "none"),
            (PreviewMode::Delta, 1, "delta"),
            (PreviewMode::Snapshot, 2, "snapshot"),
        ] {
            assert_eq!(mode.code(), code);
            assert_eq!(mode.as_str(), text);
            assert_eq!(PreviewMode::from_code(code), Some(mode));
        }
        assert_eq!(PreviewMode::from_code(3), None);
        assert_eq!(PreviewMode::from_code(-1), None);
    }

    #[test]
    fn coverage_codes_round_trip_and_only_complete_is_definitive() {
        for (state, code, text) in [
            (
                CaptureCoverageState::CompleteForScope,
                1,
                "complete_for_scope",
            ),
            (CaptureCoverageState::Partial, 2, "partial"),
            (CaptureCoverageState::Gap, 3, "gap"),
            (CaptureCoverageState::Opaque, 4, "opaque"),
            (CaptureCoverageState::Unknown, 5, "unknown"),
        ] {
            assert_eq!(state.code(), code);
            assert_eq!(state.as_str(), text);
            assert_eq!(CaptureCoverageState::from_code(code), Some(state));
            assert_eq!(
                state.is_definitive(),
                state == CaptureCoverageState::CompleteForScope
            );
        }
        assert_eq!(CaptureCoverageState::from_code(0), None);
        assert_eq!(CaptureCoverageState::from_code(6), None);
    }

    #[test]
    fn coverage_is_independent_of_parse_state() {
        // A complete payload may still be an opaque parse, and a truncated payload may be a
        // final parse. Coverage must never be inferred from parser progress.
        let partial = CaptureCoverage::truncated(4096);
        assert_eq!(partial.state, Some(CaptureCoverageState::Partial));
        assert_eq!(partial.truncated_bytes, 4096);
        assert_eq!(partial.records_truncated, 1);
        assert!(!partial.state.unwrap().is_definitive());
        assert_eq!(CaptureCoverage::complete().truncated_bytes, 0);
    }
}
