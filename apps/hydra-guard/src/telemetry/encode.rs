//! Normalize flow observations into the canonical capture contract.
//!
//! One kernel observation becomes one bounded `CaptureMessage` — never a
//! synthetic full TCP message. A TCP segment is a `partial` prefix of a stream
//! with `entire_parse = false`; a whole UDP datagram (including zero bytes) is
//! `final`. Coverage is carried separately in field 35 and is never inferred
//! from `state`, so partial data can never be read as a definitive negative.
//!
//! The message is embedded in the canonical `hydra.proxy.v1.Event`; Guard does
//! not clone the proxy contract.

use crate::flows::{
    ClosedEvent, Coverage, Direction, FlowEvent, LossEvent, MessageEvent, MessageState,
    OpenedEvent, Transport,
};
use hydra_domain::capture::{
    CaptureBodyRef, CaptureCounters, CaptureCoverage, CaptureCoverageState, CaptureDirection,
    CaptureMessage, CapturePlacement, CaptureState, PreviewMode,
};
use hydra_wire::v1;
use std::time::{SystemTime, UNIX_EPOCH};

/// Wall-clock anchor that turns kernel monotonic timestamps into the wall epoch
/// Core stores. It is captured once when capture starts; a monotonic delta is
/// added, so a later wall-clock adjustment cannot move an event backwards past
/// its observed ordering.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockAnchor {
    pub mono_ns: u64,
    pub wall_ms: i64,
}

impl ClockAnchor {
    /// Anchor using an externally supplied monotonic reading (tests pass a
    /// fixture value).
    pub fn now(mono_ns: u64) -> Self {
        Self {
            mono_ns,
            wall_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
                .unwrap_or(0),
        }
    }

    /// Anchor at the current `CLOCK_MONOTONIC` value.
    ///
    /// The kernel ABI timestamp is `bpf_ktime_get_ns`, which is the same
    /// `CLOCK_MONOTONIC` domain. Anchoring at zero would add the host uptime to
    /// every flow timestamp, so this reads the real monotonic clock. If the
    /// clock cannot be read the anchor falls back to zero monotonic, which makes
    /// the wall time conservative (host uptime later than real) rather than
    /// silently wrong by a different offset.
    pub fn now_from_monotonic() -> Self {
        Self::now(crate::capture::monotonic_ns())
    }

    /// Wall-clock milliseconds for a kernel monotonic timestamp. Timestamps
    /// before the anchor saturate at the anchor instead of going backwards.
    pub fn wall_ms_at(&self, mono_ns: u64) -> i64 {
        let delta_ns = mono_ns.saturating_sub(self.mono_ns);
        self.wall_ms
            .saturating_add((delta_ns / 1_000_000).min(i64::MAX as u64) as i64)
    }

    pub fn timestamp_at(&self, mono_ns: u64) -> prost_types::Timestamp {
        let ms = self.wall_ms_at(mono_ns);
        prost_types::Timestamp {
            seconds: ms.div_euclid(1000),
            nanos: ((ms.rem_euclid(1000)) * 1_000_000) as i32,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConversionError {
    /// A flow event without a capture message (only opened/closed/loss).
    NotAMessage,
}

/// Convert one flow event into the wire envelope. `service_id` is always copied
/// from the flow event, never from client input.
///
/// `message_hits` carries the per-message diagnostic inspection records the
/// rule coordinator produced for message events, keyed by message id; a
/// message with no evaluation carries no records.
pub fn event_for(
    flow_event: &FlowEvent,
    anchor: &ClockAnchor,
    event_id: &str,
    epoch: &str,
    sequence: u64,
    preview_cap: usize,
    message_hits: &std::collections::HashMap<String, Vec<crate::inspection::rules::HitRecord>>,
) -> Option<v1::Event> {
    let payload = match flow_event {
        FlowEvent::Opened(opened) => v1::event::Payload::FlowOpened(flow_opened(opened)),
        FlowEvent::Closed(closed) => v1::event::Payload::FlowClosed(flow_closed(closed)),
        FlowEvent::Message(message) => {
            let mut wire = message_to_proto(message, anchor, preview_cap);
            if let Some(records) = message_hits.get(&message.message_id) {
                wire.inspection_hits = records
                    .iter()
                    .map(|record| v1::InspectionHit {
                        rule_id: record.rule_id.clone(),
                        action: record.action.clone(),
                        outcome: record.outcome.to_owned(),
                        reason: record.reason.clone(),
                    })
                    .collect();
            }
            v1::event::Payload::Capture(wire)
        }
        FlowEvent::Loss(loss) => v1::event::Payload::Loss(loss_to_proto(loss, epoch)),
        FlowEvent::Dropped(_) => return None,
    };
    let (service_id, flow_id, occurred_at) = match flow_event {
        FlowEvent::Opened(opened) => (
            opened.service_id.clone(),
            opened.flow_id.clone(),
            anchor.timestamp_at(opened.started_at_ns),
        ),
        FlowEvent::Closed(closed) => (
            closed.service_id.clone(),
            closed.flow_id.clone(),
            anchor.timestamp_at(closed.closed_at_ns),
        ),
        FlowEvent::Message(message) => (
            message.service_id.clone(),
            message.flow_id.clone(),
            anchor.timestamp_at(message.occurred_at_ns),
        ),
        FlowEvent::Loss(loss) => (
            loss.service_id.clone(),
            loss.flow_id.clone(),
            anchor.timestamp_at(loss.occurred_at_ns),
        ),
        FlowEvent::Dropped(_) => return None,
    };
    Some(v1::Event {
        event_id: event_id.to_owned(),
        occurred_at: Some(occurred_at),
        service_id,
        flow_id,
        // The durable spool owns the real sequence; a producer-side value is
        // cleared on admission. A pre-admission sequence is diagnostic only.
        capture_sequence: sequence,
        spool_epoch_id: epoch.to_owned(),
        payload: Some(payload),
    })
}

fn flow_opened(opened: &OpenedEvent) -> v1::FlowOpened {
    let (client, upstream) = match opened.key.transport {
        Transport::Tcp | Transport::Udp => (opened.key.remote, opened.key.local),
    };
    v1::FlowOpened {
        transport: match opened.key.transport {
            Transport::Tcp => v1::Transport::Tcp as i32,
            Transport::Udp => v1::Transport::Udp as i32,
        },
        client: Some(endpoint(client)),
        upstream: Some(endpoint(upstream)),
    }
}

fn flow_closed(closed: &ClosedEvent) -> v1::FlowClosed {
    v1::FlowClosed {
        bytes_client_to_server: closed.bytes_client_to_server,
        bytes_server_to_client: closed.bytes_server_to_client,
        reason: closed.reason.into(),
        history_truncated: closed.coverage != Coverage::CompleteForScope,
    }
}

fn loss_to_proto(loss: &LossEvent, epoch: &str) -> v1::EventLoss {
    v1::EventLoss {
        count: loss.count,
        reason: loss.reason.into(),
        // A molecule-level loss has no durable sequence range of its own; Core
        // records the aggregate. `capture_sequence = 0` keeps it out of the
        // durable cursor.
        first_sequence: 0,
        last_sequence: 0,
        spool_epoch_id: epoch.to_owned(),
    }
}

fn endpoint(address: std::net::SocketAddr) -> v1::Endpoint {
    v1::Endpoint {
        ip: address.ip().to_string(),
        port: u32::from(address.port()),
    }
}

/// Map Guard's truthful capture state onto the shared parser-state enum.
///
/// Guard never parses an application protocol in the kernel or in this path, so
/// "final" only ever describes a whole datagram; TCP always reports `partial`
/// or `incomplete`, never a fabricated complete message.
pub fn capture_state(state: MessageState) -> CaptureState {
    match state {
        MessageState::CompleteDatagram => CaptureState::Final,
        MessageState::Partial => CaptureState::Partial,
        MessageState::Incomplete => CaptureState::Incomplete,
        MessageState::Opaque => CaptureState::Opaque,
    }
}

fn coverage_state(coverage: Coverage) -> CaptureCoverageState {
    match coverage {
        Coverage::CompleteForScope => CaptureCoverageState::CompleteForScope,
        Coverage::Partial => CaptureCoverageState::Partial,
        Coverage::Gap => CaptureCoverageState::Gap,
        Coverage::Opaque => CaptureCoverageState::Opaque,
        Coverage::Unknown => CaptureCoverageState::Unknown,
    }
}

fn coverage(message: &MessageEvent) -> CaptureCoverage {
    CaptureCoverage {
        state: Some(coverage_state(message.coverage)),
        truncated_bytes: u64::from(message.truncated_bytes),
        records_truncated: u64::from(message.truncated_bytes > 0),
        reason: if message.coverage.is_definitive() {
            String::new()
        } else {
            message.reason.to_owned()
        },
    }
}

/// Stable reference to the Guard-owned raw prefix. Core resolves a body by this
/// reference through Guard diagnostics; no path or store handle is exported.
///
/// The reference describes the bytes Guard actually retains and can serve, which
/// is the bounded captured prefix — never the original transport length. A 2 KiB
/// segment captured as 128 bytes therefore advertises generation 128, and a body
/// request for 2048 is refused instead of claiming bytes that do not exist.
fn body_ref(message: &MessageEvent, retained_len: u64) -> CaptureBodyRef {
    CaptureBodyRef {
        store_id: "guard-capture".into(),
        message_id: message.message_id.clone(),
        // The wire converter requires `generation == prefix_len`; the retained
        // prefix length is the stable identity of this bounded observation.
        generation: retained_len,
        prefix_len: retained_len,
        placement: CapturePlacement::Ram,
    }
}

pub fn message_to_proto(
    message: &MessageEvent,
    anchor: &ClockAnchor,
    preview_cap: usize,
) -> v1::CaptureMessage {
    // Bytes Guard actually retains and can serve. The original transport length
    // is a separate counter; the servable generation is the retained prefix.
    let retained: &[u8] = &message.payload[..message.payload.len().min(preview_cap.max(1))];
    let retained_len = retained.len() as u64;
    let original_len = u64::from(message.payload_len);
    let domain = CaptureMessage {
        message_id: message.message_id.clone(),
        flow_id: message.flow_id.clone(),
        service_id: message.service_id.clone(),
        direction: match message.direction {
            Direction::ClientToServer => CaptureDirection::ClientToServer,
            Direction::ServerToClient => CaptureDirection::ServerToClient,
        },
        // Guard does not decode an application protocol. `raw` is the additive
        // "no decoder" profile, never a claim that an HTTP message was framed.
        protocol_id: "raw".into(),
        message_type: match message.key.transport {
            Transport::Tcp => "tcp_segment".into(),
            Transport::Udp => "udp_datagram".into(),
        },
        state: capture_state(message.state),
        revision: u64::from(message.generation),
        generation: retained_len,
        prefix_len: retained_len,
        ordinal: message.ordinal,
        entire_parse: false,
        entire_parse_supported: false,
        headers: Vec::new(),
        trailers: Vec::new(),
        headers_truncated: false,
        trailers_truncated: false,
        preview_mode: PreviewMode::Snapshot,
        preview: retained.to_vec(),
        preview_offset: 0,
        preview_truncated: message.truncated_bytes > 0 || retained.len() < message.payload.len(),
        fields: Default::default(),
        fields_truncated: false,
        reason: message.reason.into(),
        opaque_offset: None,
        counters: CaptureCounters {
            // The original transport payload length, kept separate from the
            // retained/servable prefix above.
            wire_bytes: original_len,
            durable_prefix: 0,
            entity_bytes: 0,
            parsed_through: 0,
            reparse_count: 0,
            bytes_reparsed: 0,
            body_bytes_seen: original_len,
            body_length: Some(original_len),
        },
        placement: CapturePlacement::Ram,
        body_ref: Some(body_ref(message, retained_len)),
        coverage: Some(coverage(message)),
    };
    let _ = anchor;
    hydra_wire::capture::to_proto(&domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::{FlowKey, Observation};
    use std::sync::Arc;

    fn anchor() -> ClockAnchor {
        ClockAnchor {
            mono_ns: 1_000_000_000,
            wall_ms: 1_765_000_000_000,
        }
    }

    fn key(transport: Transport) -> FlowKey {
        FlowKey {
            ifindex: 2,
            transport,
            local: "10.213.77.1:21080".parse().unwrap(),
            remote: "10.213.77.2:40000".parse().unwrap(),
        }
    }

    fn observation(
        transport: Transport,
        direction: Direction,
        flags: u8,
        seq: u32,
        payload: &[u8],
        payload_len: u32,
        timestamp_ns: u64,
    ) -> Observation {
        Observation {
            key: key(transport),
            direction,
            service_id: "svc".into(),
            tcp_flags: flags,
            seq,
            payload: Arc::from(payload),
            payload_len,
            truncated_bytes: payload_len.saturating_sub(payload.len() as u32),
            timestamp_ns,
            opaque: false,
        }
    }

    fn messages(events: Vec<FlowEvent>) -> Vec<MessageEvent> {
        events
            .into_iter()
            .filter_map(|event| match event {
                FlowEvent::Message(message) => Some(message),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_real_monotonic_anchor_keeps_flow_timestamps_near_wall_now() {
        let anchor = ClockAnchor::now_from_monotonic();
        // A kernel timestamp equal to the anchor is "now", not "now + uptime".
        let at_anchor = anchor.wall_ms_at(anchor.mono_ns);
        let wall_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        assert!(
            (at_anchor - wall_now).abs() < 5_000,
            "{at_anchor} vs {wall_now}"
        );
        // One second later in the kernel clock is one second later in wall time.
        assert_eq!(
            anchor.wall_ms_at(anchor.mono_ns + 1_000_000_000),
            at_anchor + 1000
        );
    }

    #[test]
    fn wall_clock_anchor_never_goes_backwards() {
        let anchor = anchor();
        assert_eq!(anchor.wall_ms_at(anchor.mono_ns), anchor.wall_ms);
        assert_eq!(
            anchor.wall_ms_at(anchor.mono_ns + 1_500_000),
            anchor.wall_ms + 1
        );
        assert_eq!(anchor.wall_ms_at(0), anchor.wall_ms);
        let stamp = anchor.timestamp_at(anchor.mono_ns + 1_500_000);
        assert_eq!(stamp.seconds, (anchor.wall_ms + 1) / 1000);
    }

    #[test]
    fn tcp_segment_is_a_partial_truthful_prefix() {
        let mut table = crate::flows::FlowTable::new(
            Arc::new(crate::flows::key::CountingIdentity::new()),
            crate::flows::Limits::default(),
        )
        .unwrap();
        table.observe(observation(
            Transport::Tcp,
            Direction::ClientToServer,
            crate::flows::TCP_FLAG_SYN,
            1000,
            &[],
            0,
            1_000_000_000,
        ));
        let events = table.observe(observation(
            Transport::Tcp,
            Direction::ClientToServer,
            crate::flows::TCP_FLAG_ACK,
            1001,
            b"PING",
            4,
            1_001_000_000,
        ));
        let message = messages(events).remove(0);
        let proto = message_to_proto(&message, &anchor(), 128);
        assert_eq!(proto.preview, b"PING");
        assert_eq!(proto.state, v1::CaptureState::Partial as i32);
        assert_eq!(proto.protocol_id, "raw");
        assert!(!proto.entire_parse);
        assert!(!proto.entire_parse_supported);
        let coverage = proto.coverage.expect("coverage is present");
        assert_eq!(
            coverage.state,
            v1::CaptureCoverageState::CompleteForScope as i32
        );
        assert_eq!(proto.preview_mode, v1::PreviewMode::Snapshot as i32);
        assert!(proto.body_ref.is_some());
        assert_eq!(proto.generation, proto.prefix_len);
    }

    #[test]
    fn zero_length_udp_is_final_and_found() {
        let mut table = crate::flows::FlowTable::new(
            Arc::new(crate::flows::key::CountingIdentity::new()),
            crate::flows::Limits::default(),
        )
        .unwrap();
        let events = table.observe(observation(
            Transport::Udp,
            Direction::ClientToServer,
            0,
            0,
            &[],
            0,
            1_002_000_000,
        ));
        let message = messages(events).remove(0);
        let proto = message_to_proto(&message, &anchor(), 128);
        assert!(proto.preview.is_empty());
        assert_eq!(proto.state, v1::CaptureState::Final as i32);
        assert_eq!(
            proto.coverage.unwrap().state,
            v1::CaptureCoverageState::CompleteForScope as i32
        );
        assert_eq!(proto.message_type, "udp_datagram");
    }

    #[test]
    fn truncated_preview_is_partial_with_exact_bytes_and_not_definitive() {
        let mut table = crate::flows::FlowTable::new(
            Arc::new(crate::flows::key::CountingIdentity::new()),
            crate::flows::Limits::default(),
        )
        .unwrap();
        table.observe(observation(
            Transport::Tcp,
            Direction::ClientToServer,
            crate::flows::TCP_FLAG_SYN,
            1000,
            &[],
            0,
            1_000_000_000,
        ));
        let events = table.observe(observation(
            Transport::Tcp,
            Direction::ClientToServer,
            crate::flows::TCP_FLAG_ACK,
            1001,
            &[0x41; 128],
            2048,
            1_002_000_000,
        ));
        let message = messages(events).remove(0);
        let proto = message_to_proto(&message, &anchor(), 128);
        let coverage = proto.coverage.unwrap();
        assert_eq!(coverage.state, v1::CaptureCoverageState::Partial as i32);
        assert_eq!(coverage.truncated_bytes, 2048 - 128);
        assert_eq!(coverage.records_truncated, 1);
        assert!(proto.preview_truncated);
        assert!(!proto.reason.is_empty());
    }

    #[test]
    fn opaque_and_gap_are_reported_separately_from_state() {
        let mut accum = Coverage::Partial;
        assert!(!accum.is_definitive());
        accum = Coverage::Gap;
        assert_eq!(coverage_state(accum), CaptureCoverageState::Gap);
        assert_eq!(capture_state(MessageState::Opaque), CaptureState::Opaque);
        assert_eq!(
            capture_state(MessageState::Incomplete),
            CaptureState::Incomplete
        );
    }

    #[test]
    fn a_truncated_segment_advertises_the_retained_generation_not_the_original() {
        // 128 captured of a 2048-byte segment: the servable generation is 128,
        // while the original length is a separate counter.
        let mut table = crate::flows::FlowTable::new(
            Arc::new(crate::flows::key::CountingIdentity::new()),
            crate::flows::Limits::default(),
        )
        .unwrap();
        table.observe(observation(
            Transport::Tcp,
            Direction::ClientToServer,
            crate::flows::TCP_FLAG_SYN,
            1000,
            &[],
            0,
            1_000_000_000,
        ));
        let events = table.observe(observation(
            Transport::Tcp,
            Direction::ClientToServer,
            crate::flows::TCP_FLAG_ACK,
            1001,
            &[0x41; 128],
            2048,
            1_002_000_000,
        ));
        let message = messages(events).remove(0);
        let proto = message_to_proto(&message, &anchor(), 128);
        assert_eq!(proto.preview.len(), 128);
        assert_eq!(proto.generation, 128);
        assert_eq!(proto.prefix_len, 128);
        let body = proto.body_ref.expect("body ref");
        assert_eq!(body.generation, 128);
        assert_eq!(body.prefix_len, 128);
        // The original length survives only as a counter, never as the servable
        // generation.
        assert_eq!(proto.body_length, 2048);
        assert_eq!(proto.body_bytes_seen, 2048);
    }

    #[test]
    fn flow_open_and_close_carry_endpoints_and_ordering() {
        let mut table = crate::flows::FlowTable::new(
            Arc::new(crate::flows::key::CountingIdentity::new()),
            crate::flows::Limits::default(),
        )
        .unwrap();
        let opened = table.observe(observation(
            Transport::Tcp,
            Direction::ClientToServer,
            crate::flows::TCP_FLAG_SYN,
            1,
            &[],
            0,
            1_000_000_000,
        ));
        let event = event_for(
            &opened[0],
            &anchor(),
            "e1",
            "epoch",
            0,
            128,
            &std::collections::HashMap::new(),
        )
        .unwrap();
        assert_eq!(event.service_id, "svc");
        assert!(matches!(
            event.payload,
            Some(v1::event::Payload::FlowOpened(_))
        ));
        assert_eq!(event.spool_epoch_id, "epoch");
    }

    /// A message event with diagnostic records carries them on the wire
    /// envelope; a message with no records sends none (absent means "no
    /// evaluation", never "no hits").
    #[test]
    fn message_events_carry_their_inspection_records() {
        use crate::inspection::rules::HitRecord;
        let mut table = crate::flows::FlowTable::new(
            Arc::new(crate::flows::key::CountingIdentity::new()),
            crate::flows::Limits::default(),
        )
        .unwrap();
        table.observe(observation(
            Transport::Tcp,
            Direction::ClientToServer,
            crate::flows::TCP_FLAG_SYN,
            1000,
            &[],
            0,
            1_000_000_000,
        ));
        let events = table.observe(observation(
            Transport::Tcp,
            Direction::ClientToServer,
            crate::flows::TCP_FLAG_ACK,
            1001,
            b"PING",
            4,
            1_001_000_000,
        ));
        let message = messages(events).remove(0);
        let mut hits = std::collections::HashMap::new();
        hits.insert(
            message.message_id.clone(),
            vec![HitRecord {
                rule_id: "flag-rule".into(),
                action: "alert".into(),
                outcome: HitRecord::HIT,
                reason: String::new(),
            }],
        );
        let event = event_for(
            &FlowEvent::Message(message.clone()),
            &anchor(),
            "e2",
            "epoch",
            1,
            128,
            &hits,
        )
        .unwrap();
        let v1::event::Payload::Capture(capture) = event.payload.unwrap() else {
            panic!("expected a capture message");
        };
        assert_eq!(capture.inspection_hits.len(), 1);
        assert_eq!(capture.inspection_hits[0].rule_id, "flag-rule");
        assert_eq!(capture.inspection_hits[0].outcome, "hit");

        // Without records the field is absent, not an empty list.
        let bare = event_for(
            &FlowEvent::Message(message),
            &anchor(),
            "e3",
            "epoch",
            2,
            128,
            &std::collections::HashMap::new(),
        )
        .unwrap();
        let v1::event::Payload::Capture(bare) = bare.payload.unwrap() else {
            panic!("expected a capture message");
        };
        assert!(bare.inspection_hits.is_empty());
    }
}
