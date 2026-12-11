//! Domain/protobuf conversions for the capture contract.

use crate::rules::{value_from_wire, value_to_wire};
use crate::v1;
use hydra_domain::capture::{
    CaptureBodyRef, CaptureCounters, CaptureCoverage, CaptureCoverageState, CaptureDirection,
    CaptureMessage, CapturePlacement, CaptureState, HeaderField, MAX_MESSAGE_BYTES, PreviewMode,
};
use std::collections::BTreeMap;

/// Largest preview retained in one capture event (4 KiB raw).
const MAX_PREVIEW_BYTES: usize = 4096;

/// Typed failure for a capture message that cannot be represented safely.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CaptureConversionError {
    UnknownCaptureState(i32),
    UnknownDirection(i32),
    UnknownPreviewMode(i32),
    UnknownPlacement(String),
    EmptyId(&'static str),
    PrefixTooLarge {
        prefix_len: u64,
        max: u64,
    },
    GenerationMismatch {
        generation: u64,
        prefix_len: u64,
    },
    PreviewTooLarge {
        len: usize,
        max: usize,
    },
    OrdinalOverflow(u64),
    CounterBeyondPrefix {
        field: &'static str,
        value: u64,
        prefix_len: u64,
    },
    InvalidFieldValue(String),
    UnknownCoverageState(i32),
}

impl std::fmt::Display for CaptureConversionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownCaptureState(code) => write!(f, "unknown capture state code {code}"),
            Self::UnknownDirection(code) => write!(f, "unknown direction code {code}"),
            Self::UnknownPreviewMode(code) => write!(f, "unknown preview mode code {code}"),
            Self::UnknownPlacement(value) => write!(f, "unknown capture placement {value:?}"),
            Self::EmptyId(field) => write!(f, "empty capture {field}"),
            Self::PrefixTooLarge { prefix_len, max } => {
                write!(f, "capture prefix {prefix_len} exceeds cap {max}")
            }
            Self::GenerationMismatch {
                generation,
                prefix_len,
            } => write!(
                f,
                "capture generation {generation} does not match prefix {prefix_len}"
            ),
            Self::PreviewTooLarge { len, max } => {
                write!(f, "capture preview {len} exceeds cap {max}")
            }
            Self::OrdinalOverflow(ordinal) => {
                write!(f, "capture ordinal {ordinal} does not fit u32")
            }
            Self::CounterBeyondPrefix {
                field,
                value,
                prefix_len,
            } => write!(f, "capture {field} {value} exceeds prefix {prefix_len}"),
            Self::InvalidFieldValue(reason) => {
                write!(f, "invalid capture typed field: {reason}")
            }
            Self::UnknownCoverageState(code) => {
                write!(f, "unknown capture coverage state code {code}")
            }
        }
    }
}

impl std::error::Error for CaptureConversionError {}

/// Convert a domain message into the canonical wire shape.
///
/// The protobuf `CaptureMessage` deliberately has no `service_id` (the
/// enclosing `Event` carries it) and no standalone `placement` (the body
/// reference carries it). Durable and parse progress are carried explicitly
/// in additive optional fields 33/34; this function never infers them.
pub fn to_proto(message: &CaptureMessage) -> v1::CaptureMessage {
    v1::CaptureMessage {
        message_id: message.message_id.clone(),
        flow_id: message.flow_id.clone(),
        direction: message.direction.code(),
        protocol_id: message.protocol_id.clone(),
        message_type: message.message_type.clone(),
        state: message.state.code(),
        revision: message.revision,
        has_body_length: message.counters.body_length.is_some(),
        body_length: message.counters.body_length.unwrap_or_default(),
        body_bytes_seen: message.counters.body_bytes_seen,
        headers: message.headers.iter().map(header_to_proto).collect(),
        trailers: message.trailers.iter().map(header_to_proto).collect(),
        headers_truncated: message.headers_truncated,
        trailers_truncated: message.trailers_truncated,
        preview_mode: message.preview_mode.code(),
        preview: message.preview.clone(),
        preview_offset: message.preview_offset,
        preview_truncated: message.preview_truncated,
        fields: (!message.fields.is_empty()).then(|| v1::FieldObject {
            fields: message
                .fields
                .iter()
                .map(|(name, value)| (name.clone(), value_to_wire(value)))
                .collect(),
        }),
        fields_truncated: message.fields_truncated,
        reason: message.reason.clone(),
        opaque_offset: message.opaque_offset,
        ordinal: u64::from(message.ordinal),
        terminal_unknown: false,
        generation: message.generation,
        prefix_len: message.prefix_len,
        entire_parse: message.entire_parse,
        entity_bytes: message.counters.entity_bytes,
        bytes_reparsed: message.counters.bytes_reparsed,
        reparse_count: message.counters.reparse_count,
        body_ref: message.body_ref.as_ref().map(to_proto_ref),
        entire_parse_supported: message.entire_parse_supported,
        durable_prefix: Some(message.counters.durable_prefix),
        parsed_through: Some(message.counters.parsed_through),
        coverage: message.coverage.as_ref().map(to_proto_coverage),
        // Inspection records are attached by the producer that evaluated the
        // payload (Guard), never inferred by the shared converter: a converter
        // that filled this would fabricate evaluation results for producers
        // that never ran any rules.
        inspection_hits: Vec::new(),
    }
}

/// Convert a bounded coverage observation into its wire shape.
///
/// An absent `state` is emitted as `UNSPECIFIED`, never as `complete_for_scope`: a producer that
/// did not determine coverage must not be read as complete.
pub fn to_proto_coverage(coverage: &CaptureCoverage) -> v1::CaptureCoverage {
    v1::CaptureCoverage {
        state: coverage
            .state
            .map_or(
                v1::CaptureCoverageState::Unspecified as i32,
                |state| match state {
                    CaptureCoverageState::CompleteForScope => {
                        v1::CaptureCoverageState::CompleteForScope as i32
                    }
                    CaptureCoverageState::Partial => v1::CaptureCoverageState::Partial as i32,
                    CaptureCoverageState::Gap => v1::CaptureCoverageState::Gap as i32,
                    CaptureCoverageState::Opaque => v1::CaptureCoverageState::Opaque as i32,
                    CaptureCoverageState::Unknown => v1::CaptureCoverageState::Unknown as i32,
                },
            ),
        truncated_bytes: coverage.truncated_bytes,
        records_truncated: coverage.records_truncated,
        reason: coverage.reason.clone(),
    }
}

/// Convert a wire coverage observation, rejecting an unknown state code.
fn from_proto_coverage(
    proto: &v1::CaptureCoverage,
) -> Result<CaptureCoverage, CaptureConversionError> {
    let state = match v1::CaptureCoverageState::try_from(proto.state) {
        Ok(v1::CaptureCoverageState::Unspecified) => None,
        Ok(v1::CaptureCoverageState::CompleteForScope) => {
            Some(CaptureCoverageState::CompleteForScope)
        }
        Ok(v1::CaptureCoverageState::Partial) => Some(CaptureCoverageState::Partial),
        Ok(v1::CaptureCoverageState::Gap) => Some(CaptureCoverageState::Gap),
        Ok(v1::CaptureCoverageState::Opaque) => Some(CaptureCoverageState::Opaque),
        Ok(v1::CaptureCoverageState::Unknown) => Some(CaptureCoverageState::Unknown),
        Err(_) => return Err(CaptureConversionError::UnknownCoverageState(proto.state)),
    };
    Ok(CaptureCoverage {
        state,
        truncated_bytes: proto.truncated_bytes,
        records_truncated: proto.records_truncated,
        reason: proto.reason.clone(),
    })
}

/// Convert a wire capture message, rejecting values that cannot be trusted.
pub fn from_proto(proto: &v1::CaptureMessage) -> Result<CaptureMessage, CaptureConversionError> {
    let message_id = require_id(&proto.message_id, "message_id")?;
    let flow_id = require_id(&proto.flow_id, "flow_id")?;
    if proto.prefix_len > MAX_MESSAGE_BYTES {
        return Err(CaptureConversionError::PrefixTooLarge {
            prefix_len: proto.prefix_len,
            max: MAX_MESSAGE_BYTES,
        });
    }
    if proto.generation != proto.prefix_len {
        return Err(CaptureConversionError::GenerationMismatch {
            generation: proto.generation,
            prefix_len: proto.prefix_len,
        });
    }
    if proto.preview.len() > MAX_PREVIEW_BYTES {
        return Err(CaptureConversionError::PreviewTooLarge {
            len: proto.preview.len(),
            max: MAX_PREVIEW_BYTES,
        });
    }
    let direction = CaptureDirection::from_code(proto.direction)
        .ok_or(CaptureConversionError::UnknownDirection(proto.direction))?;
    let state = CaptureState::from_code(proto.state)
        .ok_or(CaptureConversionError::UnknownCaptureState(proto.state))?;
    let preview_mode = PreviewMode::from_code(proto.preview_mode).ok_or(
        CaptureConversionError::UnknownPreviewMode(proto.preview_mode),
    )?;
    let ordinal = u32::try_from(proto.ordinal)
        .map_err(|_| CaptureConversionError::OrdinalOverflow(proto.ordinal))?;
    let durable_prefix = proto.durable_prefix.unwrap_or(0);
    if durable_prefix > proto.prefix_len {
        return Err(CaptureConversionError::CounterBeyondPrefix {
            field: "durable_prefix",
            value: durable_prefix,
            prefix_len: proto.prefix_len,
        });
    }
    let parsed_through = proto.parsed_through.unwrap_or(0);
    if parsed_through > proto.prefix_len {
        return Err(CaptureConversionError::CounterBeyondPrefix {
            field: "parsed_through",
            value: parsed_through,
            prefix_len: proto.prefix_len,
        });
    }
    let fields = match &proto.fields {
        None => BTreeMap::new(),
        Some(object) => object
            .fields
            .iter()
            .map(|(name, value)| {
                Ok((
                    name.clone(),
                    value_from_wire(value, 0).map_err(CaptureConversionError::InvalidFieldValue)?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?,
    };
    let body_ref = proto.body_ref.as_ref().map(from_proto_ref).transpose()?;
    let placement = body_ref
        .as_ref()
        .map_or(CapturePlacement::Ram, |body_ref| body_ref.placement);
    Ok(CaptureMessage {
        message_id,
        flow_id,
        // The enclosing Event owns service_id; the capture message itself does not.
        service_id: String::new(),
        direction,
        protocol_id: proto.protocol_id.clone(),
        message_type: proto.message_type.clone(),
        state,
        revision: proto.revision,
        generation: proto.generation,
        prefix_len: proto.prefix_len,
        ordinal,
        entire_parse: proto.entire_parse,
        entire_parse_supported: proto.entire_parse_supported,
        headers: proto.headers.iter().map(header_from_proto).collect(),
        trailers: proto.trailers.iter().map(header_from_proto).collect(),
        headers_truncated: proto.headers_truncated,
        trailers_truncated: proto.trailers_truncated,
        preview_mode,
        preview: proto.preview.clone(),
        preview_offset: proto.preview_offset,
        preview_truncated: proto.preview_truncated,
        fields,
        fields_truncated: proto.fields_truncated,
        reason: proto.reason.clone(),
        opaque_offset: proto.opaque_offset,
        counters: CaptureCounters {
            wire_bytes: proto.prefix_len,
            durable_prefix,
            entity_bytes: proto.entity_bytes,
            parsed_through,
            reparse_count: proto.reparse_count,
            bytes_reparsed: proto.bytes_reparsed,
            body_bytes_seen: proto.body_bytes_seen,
            body_length: proto.has_body_length.then_some(proto.body_length),
        },
        placement,
        body_ref,
        coverage: proto
            .coverage
            .as_ref()
            .map(from_proto_coverage)
            .transpose()?,
    })
}

/// Convert a bounded body reference into its wire shape.
pub fn to_proto_ref(body_ref: &CaptureBodyRef) -> v1::CaptureBodyRef {
    v1::CaptureBodyRef {
        store_id: body_ref.store_id.clone(),
        message_id: body_ref.message_id.clone(),
        generation: body_ref.generation,
        prefix_len: body_ref.prefix_len,
        placement: body_ref.placement.as_str().to_owned(),
    }
}

/// Convert a wire body reference, rejecting empty ids and unknown placements.
pub fn from_proto_ref(
    proto: &v1::CaptureBodyRef,
) -> Result<CaptureBodyRef, CaptureConversionError> {
    Ok(CaptureBodyRef {
        store_id: require_id(&proto.store_id, "store_id")?,
        message_id: require_id(&proto.message_id, "message_id")?,
        generation: proto.generation,
        prefix_len: proto.prefix_len,
        placement: CapturePlacement::parse(&proto.placement)
            .ok_or_else(|| CaptureConversionError::UnknownPlacement(proto.placement.clone()))?,
    })
}

fn require_id(value: &str, field: &'static str) -> Result<String, CaptureConversionError> {
    if value.is_empty() {
        Err(CaptureConversionError::EmptyId(field))
    } else {
        Ok(value.to_owned())
    }
}

fn header_to_proto(header: &HeaderField) -> v1::HeaderField {
    v1::HeaderField {
        name: header.name.clone(),
        value: header.value.clone(),
    }
}

fn header_from_proto(header: &v1::HeaderField) -> HeaderField {
    HeaderField {
        name: header.name.clone(),
        value: header.value.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1;
    use hydra_domain::FieldValue;
    use hydra_domain::capture::{
        CAPTURE_B0, CaptureBodyRef, CaptureCounters, CaptureDirection, CaptureMessage,
        CaptureMessageId, CapturePlacement, CaptureState, HeaderField, MAX_MESSAGE_BYTES,
        PreviewMode,
    };
    use std::collections::BTreeMap;

    fn sample_capture(state: CaptureState, prefix_len: u64) -> CaptureMessage {
        let message_id =
            CaptureMessageId::new("f1", CaptureDirection::ClientToServer, 7).as_string();
        let parsed_through = match state {
            CaptureState::Partial | CaptureState::Final => prefix_len,
            _ => 0,
        };
        CaptureMessage {
            message_id: message_id.clone(),
            flow_id: "f1".into(),
            // CaptureMessage protobuf intentionally has no service_id; Core takes
            // it from the enclosing Event. The wire round-trip therefore leaves it
            // empty.
            service_id: String::new(),
            direction: CaptureDirection::ClientToServer,
            protocol_id: "http".into(),
            message_type: "request".into(),
            state,
            revision: 3,
            generation: prefix_len,
            prefix_len,
            ordinal: 7,
            entire_parse: false,
            entire_parse_supported: true,
            headers: vec![HeaderField {
                name: "Host".into(),
                value: "example.test".into(),
            }],
            trailers: vec![HeaderField {
                name: "X-Trailer".into(),
                value: "done".into(),
            }],
            headers_truncated: false,
            trailers_truncated: true,
            preview_mode: PreviewMode::Snapshot,
            preview: b"GET / HTTP/1.1\r\n".to_vec(),
            preview_offset: 0,
            preview_truncated: false,
            fields: BTreeMap::new(),
            fields_truncated: false,
            reason: "milestone".into(),
            opaque_offset: Some(128),
            counters: CaptureCounters {
                wire_bytes: prefix_len,
                durable_prefix: prefix_len,
                entity_bytes: 1024,
                parsed_through,
                reparse_count: 2,
                bytes_reparsed: prefix_len * 2,
                body_bytes_seen: 512,
                body_length: Some(512),
            },
            placement: CapturePlacement::Ram,
            body_ref: Some(CaptureBodyRef {
                store_id: "store-1".into(),
                message_id,
                generation: prefix_len,
                prefix_len,
                placement: CapturePlacement::Ram,
            }),
            coverage: None,
        }
    }

    #[test]
    fn capture_message_round_trips_through_proto() {
        let message = sample_capture(CaptureState::Partial, 8192);
        let proto = to_proto(&message);
        let back = from_proto(&proto).unwrap();
        assert_eq!(back, message);
        assert_eq!(back.generation, 8192);
        assert_eq!(
            back.body_ref.as_ref().unwrap().placement,
            CapturePlacement::Ram
        );
    }

    #[test]
    fn proto_maps_state_direction_and_body_length() {
        let proto = to_proto(&sample_capture(CaptureState::Opaque, 4096));
        assert_eq!(proto.state, v1::CaptureState::Opaque as i32);
        assert_eq!(proto.direction, v1::Direction::ClientToServer as i32);
        assert!(proto.has_body_length);
        assert_eq!(proto.body_length, 512);
        assert_eq!(proto.opaque_offset, Some(128));

        let mut no_length = sample_capture(CaptureState::Started, 0);
        no_length.counters.body_length = None;
        let proto = to_proto(&no_length);
        assert!(!proto.has_body_length);
        assert_eq!(proto.body_length, 0);
        assert_eq!(from_proto(&proto).unwrap().counters.body_length, None);
    }

    #[test]
    fn preview_mode_is_explicit_and_delta_semantics_survive() {
        let mut delta = sample_capture(CaptureState::Partial, 8192);
        delta.preview_mode = PreviewMode::Delta;
        delta.preview = b"tail bytes".to_vec();
        delta.preview_offset = 4096;
        let proto = to_proto(&delta);
        assert_eq!(proto.preview_mode, v1::PreviewMode::Delta as i32);
        assert_eq!(proto.preview_offset, 4096);
        assert_eq!(from_proto(&proto).unwrap(), delta);

        let mut snapshot = sample_capture(CaptureState::Partial, 8192);
        snapshot.preview = Vec::new();
        let proto = to_proto(&snapshot);
        assert_eq!(proto.preview_mode, v1::PreviewMode::Snapshot as i32);
        assert_eq!(from_proto(&proto).unwrap(), snapshot);

        // A mode is never inferred from the preview length.
        let mut none = sample_capture(CaptureState::Started, 0);
        none.preview_mode = PreviewMode::None;
        none.preview = Vec::new();
        let proto = to_proto(&none);
        assert_eq!(proto.preview_mode, v1::PreviewMode::None as i32);
        assert_eq!(from_proto(&proto).unwrap(), none);
    }

    #[test]
    fn opaque_offset_presence_distinguishes_none_from_zero() {
        let mut absent = sample_capture(CaptureState::Opaque, 4096);
        absent.opaque_offset = None;
        let proto = to_proto(&absent);
        assert_eq!(proto.opaque_offset, None);
        assert_eq!(from_proto(&proto).unwrap().opaque_offset, None);

        // A parser failure at byte 0 is a real observation, not an absent field.
        let mut at_zero = sample_capture(CaptureState::Opaque, 4096);
        at_zero.opaque_offset = Some(0);
        let proto = to_proto(&at_zero);
        assert_eq!(proto.opaque_offset, Some(0));
        assert_eq!(from_proto(&proto).unwrap().opaque_offset, Some(0));

        let mut later = sample_capture(CaptureState::Opaque, 4096);
        later.opaque_offset = Some(4095);
        let proto = to_proto(&later);
        assert_eq!(proto.opaque_offset, Some(4095));
        assert_eq!(from_proto(&proto).unwrap().opaque_offset, Some(4095));
    }

    #[test]
    fn envelope_fields_are_derived_not_carried() {
        // Documented constraints, not round-trip claims: the wire CaptureMessage
        // has no service_id or standalone placement, and Core takes service_id
        // from the enclosing Event.
        let mut message = sample_capture(CaptureState::Final, 8192);
        message.service_id = "svc-from-event".into();
        message.body_ref.as_mut().unwrap().placement = CapturePlacement::Disk;
        message.counters.durable_prefix = 8192;
        message.counters.parsed_through = 8192;
        let proto = to_proto(&message);
        let back = from_proto(&proto).unwrap();
        assert_eq!(back.service_id, "");
        assert_eq!(back.placement, CapturePlacement::Disk);
        // Durable and parse progress are explicit wire facts, not inferred.
        assert_eq!(back.counters.durable_prefix, 8192);
        assert_eq!(back.counters.parsed_through, 8192);
        assert_eq!(back.counters.wire_bytes, back.prefix_len);
    }

    #[test]
    fn rejects_unknown_enums_and_placement() {
        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.state = 99;
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::UnknownCaptureState(99))
        );

        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.direction = 3;
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::UnknownDirection(3))
        );

        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.preview_mode = 9;
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::UnknownPreviewMode(9))
        );

        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.body_ref.as_mut().unwrap().placement = "memory".into();
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::UnknownPlacement("memory".into()))
        );
    }

    #[test]
    fn rejects_empty_identity() {
        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.message_id.clear();
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::EmptyId("message_id"))
        );

        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.flow_id.clear();
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::EmptyId("flow_id"))
        );

        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.body_ref.as_mut().unwrap().store_id.clear();
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::EmptyId("store_id"))
        );
    }

    #[test]
    fn rejects_generation_prefix_and_preview_violations() {
        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.generation = 8191;
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::GenerationMismatch {
                generation: 8191,
                prefix_len: 8192,
            })
        );

        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.prefix_len = MAX_MESSAGE_BYTES + 1;
        proto.generation = proto.prefix_len;
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::PrefixTooLarge {
                prefix_len: MAX_MESSAGE_BYTES + 1,
                max: MAX_MESSAGE_BYTES,
            })
        );

        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.preview = vec![0; 4097];
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::PreviewTooLarge {
                len: 4097,
                max: 4096
            })
        );
    }

    #[test]
    fn rejects_ordinal_overflow() {
        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.ordinal = u64::from(u32::MAX) + 1;
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::OrdinalOverflow(
                u64::from(u32::MAX) + 1
            ))
        );
    }

    #[test]
    fn body_ref_round_trips_independently() {
        let body_ref = sample_capture(CaptureState::Final, CAPTURE_B0)
            .body_ref
            .unwrap();
        let proto = to_proto_ref(&body_ref);
        assert_eq!(proto.placement, "ram");
        assert_eq!(from_proto_ref(&proto).unwrap(), body_ref);
    }

    #[test]
    fn missing_body_ref_is_allowed_and_derives_ram_placement() {
        let mut message = sample_capture(CaptureState::Opaque, 512);
        message.placement = CapturePlacement::Ram;
        message.body_ref = None;
        let proto = to_proto(&message);
        assert!(proto.body_ref.is_none());
        let back = from_proto(&proto).unwrap();
        assert_eq!(back.placement, CapturePlacement::Ram);
        assert!(back.body_ref.is_none());
        // Raw visibility is independent of parse state: an opaque message keeps
        // the whole observed prefix and its generation.
        assert_eq!(back.state, CaptureState::Opaque);
        assert_eq!(back.prefix_len, 512);
        assert_eq!(back.generation, 512);
        assert_eq!(back.counters.wire_bytes, 512);
        assert_eq!(back.counters.durable_prefix, 512);
        assert_eq!(back.counters.parsed_through, 0);
    }

    #[test]
    fn preserves_durable_prefix_and_parsed_through_explicitly() {
        // A partial milestone may be published before the append is fsynced.
        let mut partial = sample_capture(CaptureState::Partial, 8192);
        partial.counters.durable_prefix = 4096;
        partial.counters.parsed_through = 8192;
        let proto = to_proto(&partial);
        assert_eq!(proto.durable_prefix, Some(4096));
        assert_eq!(proto.parsed_through, Some(8192));
        assert_eq!(from_proto(&proto).unwrap(), partial);
        assert_eq!(from_proto(&proto).unwrap().counters.durable_prefix, 4096);
    }

    #[test]
    fn aborted_keeps_previous_parsed_through() {
        // An aborted message may follow a successful milestone; do not regress it.
        let mut aborted = sample_capture(CaptureState::Aborted, 8192);
        aborted.counters.durable_prefix = 8192;
        aborted.counters.parsed_through = 4096;
        let proto = to_proto(&aborted);
        let back = from_proto(&proto).unwrap();
        assert_eq!(back, aborted);
        assert_eq!(back.counters.parsed_through, 4096);
    }

    #[test]
    fn absent_counter_presence_reads_as_unknown_zero() {
        // An old sender omits the additive fields; 0 means "unknown", not "durable".
        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.durable_prefix = None;
        proto.parsed_through = None;
        let back = from_proto(&proto).unwrap();
        assert_eq!(back.counters.durable_prefix, 0);
        assert_eq!(back.counters.parsed_through, 0);
    }

    #[test]
    fn rejects_counters_beyond_prefix() {
        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.durable_prefix = Some(8193);
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::CounterBeyondPrefix {
                field: "durable_prefix",
                value: 8193,
                prefix_len: 8192,
            })
        );

        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.parsed_through = Some(8193);
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::CounterBeyondPrefix {
                field: "parsed_through",
                value: 8193,
                prefix_len: 8192,
            })
        );
    }

    #[test]
    fn typed_fields_round_trip_all_variants() {
        let mut message = sample_capture(CaptureState::Final, 8192);
        message.fields = BTreeMap::from([
            ("string".into(), FieldValue::String("v".into())),
            ("int".into(), FieldValue::Int(-5)),
            ("uint".into(), FieldValue::Uint(u64::MAX)),
            ("double".into(), FieldValue::Double(1.5)),
            ("bool".into(), FieldValue::Bool(true)),
            ("bytes".into(), FieldValue::Bytes(vec![0, 255])),
            (
                "object".into(),
                FieldValue::Object(BTreeMap::from([(
                    "nested".into(),
                    FieldValue::String("x".into()),
                )])),
            ),
            (
                "list".into(),
                FieldValue::List(vec![FieldValue::Int(1), FieldValue::Bool(false)]),
            ),
        ]);
        message.fields_truncated = true;
        let proto = to_proto(&message);
        assert!(proto.fields.is_some());
        assert!(proto.fields_truncated);
        assert_eq!(from_proto(&proto).unwrap(), message);
    }

    #[test]
    fn typed_fields_reject_missing_value_and_nonfinite_double() {
        let mut proto = to_proto(&sample_capture(CaptureState::Final, 8192));
        proto.fields = Some(v1::FieldObject {
            fields: std::collections::HashMap::from([(
                "broken".into(),
                v1::FieldValue { value: None },
            )]),
        });
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::InvalidFieldValue(
                "missing value".into()
            ))
        );

        let mut proto = to_proto(&sample_capture(CaptureState::Final, 8192));
        proto.fields = Some(v1::FieldObject {
            fields: std::collections::HashMap::from([(
                "nan".into(),
                v1::FieldValue {
                    value: Some(v1::field_value::Value::DoubleValue(f64::NAN)),
                },
            )]),
        });
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::InvalidFieldValue(
                "nonfinite value".into()
            ))
        );
    }

    #[test]
    fn empty_typed_fields_map_to_no_field_object() {
        let message = sample_capture(CaptureState::Started, 0);
        assert!(message.fields.is_empty());
        let proto = to_proto(&message);
        assert!(proto.fields.is_none());
        assert!(from_proto(&proto).unwrap().fields.is_empty());
    }

    #[test]
    fn coverage_round_trips_and_absent_means_unspecified() {
        let mut message = sample_capture(CaptureState::Partial, 8192);
        message.coverage = Some(CaptureCoverage {
            state: Some(CaptureCoverageState::Partial),
            truncated_bytes: 4096,
            records_truncated: 2,
            reason: "preview bound".into(),
        });
        let proto = to_proto(&message);
        let wire = proto.coverage.as_ref().expect("coverage is carried");
        assert_eq!(wire.state, v1::CaptureCoverageState::Partial as i32);
        assert_eq!(wire.truncated_bytes, 4096);
        assert_eq!(wire.records_truncated, 2);
        assert_eq!(from_proto(&proto).unwrap().coverage, message.coverage);

        // A producer that never measured coverage must not be read as complete.
        let legacy = to_proto(&sample_capture(CaptureState::Partial, 8192));
        assert!(legacy.coverage.is_none());
        assert_eq!(from_proto(&legacy).unwrap().coverage, None);
    }

    #[test]
    fn coverage_absent_state_is_unspecified_not_complete() {
        let message = CaptureMessage {
            coverage: Some(CaptureCoverage::default()),
            ..sample_capture(CaptureState::Partial, 8192)
        };
        let proto = to_proto(&message);
        let wire = proto.coverage.as_ref().unwrap();
        assert_eq!(wire.state, v1::CaptureCoverageState::Unspecified as i32);
        let back = from_proto(&proto).unwrap();
        assert_eq!(back.coverage.unwrap().state, None);
    }

    #[test]
    fn coverage_rejects_unknown_state_code() {
        let mut proto = to_proto(&sample_capture(CaptureState::Partial, 8192));
        proto.coverage = Some(v1::CaptureCoverage {
            state: 99,
            ..Default::default()
        });
        assert_eq!(
            from_proto(&proto),
            Err(CaptureConversionError::UnknownCoverageState(99))
        );
    }

    #[test]
    fn coverage_complete_round_trips_independently_of_parse_state() {
        // A complete observed payload may still be opaque to the parser; the two facts are
        // separate and both survive the wire.
        let mut message = sample_capture(CaptureState::Opaque, 512);
        message.coverage = Some(CaptureCoverage::complete());
        let proto = to_proto(&message);
        let back = from_proto(&proto).unwrap();
        assert_eq!(back.state, CaptureState::Opaque);
        assert_eq!(
            back.coverage.unwrap().state,
            Some(CaptureCoverageState::CompleteForScope)
        );
    }
}
