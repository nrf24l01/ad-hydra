use super::*;
use crate::flows::key::CountingIdentity;
use std::sync::Arc;

fn key(transport: Transport) -> FlowKey {
    FlowKey {
        ifindex: 3,
        transport,
        local: "10.213.77.1:21080".parse().unwrap(),
        remote: "10.213.77.2:40000".parse().unwrap(),
    }
}

fn observation(
    key: FlowKey,
    direction: Direction,
    flags: u8,
    seq: u32,
    payload: &[u8],
    payload_len: u32,
    timestamp_ns: u64,
) -> Observation {
    let truncated = payload_len.saturating_sub(payload.len() as u32);
    Observation {
        key,
        direction,
        service_id: "svc".into(),
        tcp_flags: flags,
        seq,
        payload: Arc::from(payload),
        payload_len,
        truncated_bytes: truncated,
        timestamp_ns,
        opaque: false,
    }
}

fn table(limits: Limits) -> FlowTable {
    FlowTable::new(Arc::new(CountingIdentity::new()), limits).unwrap()
}

fn opened(events: &[FlowEvent]) -> Option<&OpenedEvent> {
    events.iter().find_map(|e| match e {
        FlowEvent::Opened(o) => Some(o),
        _ => None,
    })
}

fn messages(events: &[FlowEvent]) -> Vec<&MessageEvent> {
    events
        .iter()
        .filter_map(|e| match e {
            FlowEvent::Message(m) => Some(m),
            _ => None,
        })
        .collect()
}

fn losses(events: &[FlowEvent]) -> Vec<&LossEvent> {
    events
        .iter()
        .filter_map(|e| match e {
            FlowEvent::Loss(l) => Some(l),
            _ => None,
        })
        .collect()
}

fn closed(events: &[FlowEvent]) -> Option<&ClosedEvent> {
    events.iter().find_map(|e| match e {
        FlowEvent::Closed(c) => Some(c),
        _ => None,
    })
}

#[test]
fn opened_precedes_message_and_fin_closes() {
    let mut table = table(Limits::default());
    let key = key(Transport::Tcp);
    let syn = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    let open = opened(&syn).expect("flow opened");
    assert!(open.start_observed);
    assert_eq!(open.generation, 0);
    assert!(messages(&syn).is_empty(), "SYN carries no payload");

    let data = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1001,
        b"PING",
        4,
        20,
    ));
    let message = messages(&data);
    assert_eq!(message.len(), 1);
    assert_eq!(&*message[0].payload, b"PING");
    assert_eq!(message[0].ordinal, 0);
    assert_eq!(message[0].state, MessageState::Partial);
    assert_eq!(message[0].reason, "tcp_stream_prefix");
    assert_eq!(message[0].coverage, Coverage::CompleteForScope);

    let fin_client = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_FIN | TCP_FLAG_ACK,
        1005,
        &[],
        0,
        30,
    ));
    assert!(closed(&fin_client).is_none(), "one FIN is half-close");
    let fin_server = table.observe(observation(
        key,
        Direction::ServerToClient,
        TCP_FLAG_FIN | TCP_FLAG_ACK,
        5000,
        &[],
        0,
        40,
    ));
    let close = closed(&fin_server).expect("both FINs close");
    assert_eq!(close.reason, "fin");
    assert_eq!(close.bytes_client_to_server, 4);
    assert_eq!(close.bytes_server_to_client, 0);
}

#[test]
fn syn_retransmit_does_not_create_a_generation() {
    let mut table = table(Limits::default());
    let key = key(Transport::Tcp);
    let first = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    let second = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        20,
    ));
    let a = opened(&first).unwrap();
    assert!(opened(&second).is_none());
    assert_eq!(table.stats().total, 1);
    assert_eq!(table.stats().active, 1);
    assert_eq!(a.generation, 0);
}

#[test]
fn tuple_reuse_gets_a_new_generation_and_flow_id() {
    let mut table = table(Limits::default());
    let key = key(Transport::Tcp);
    let first = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    let first_id = opened(&first).unwrap().flow_id.clone();
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_RST,
        1001,
        &[],
        0,
        20,
    ));
    let second = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        9000,
        &[],
        0,
        30,
    ));
    let open = opened(&second).unwrap();
    assert_eq!(open.generation, 1);
    assert_ne!(open.flow_id, first_id);
    assert_eq!(table.stats().total, 2);
}

#[test]
fn zero_length_udp_datagram_is_complete_not_a_gap() {
    let mut table = table(Limits::default());
    let key = key(Transport::Udp);
    let events = table.observe(observation(
        key,
        Direction::ClientToServer,
        0,
        0,
        &[],
        0,
        10,
    ));
    let message = messages(&events);
    assert_eq!(message.len(), 1);
    assert!(message[0].payload.is_empty());
    assert_eq!(message[0].payload_len, 0);
    assert_eq!(message[0].truncated_bytes, 0);
    assert_eq!(message[0].state, MessageState::CompleteDatagram);
    assert_eq!(message[0].coverage, Coverage::CompleteForScope);
    assert_eq!(message[0].reason, "complete_datagram");
    assert!(losses(&events).is_empty());
}

/// The UDP lengths the run-7 fixture sends, in send order.
const UDP_FIXTURE_LENGTHS: [u32; 6] = [0, 4, 127, 128, 513, 584];

/// Fixture-compatible payload byte: `ABCDEFGHIJKLMNOPQRSTUVWXYZ` cycling.
fn fixture_payload(len: u32) -> Vec<u8> {
    (0..len as usize).map(|i| ((i % 26) + 65) as u8).collect()
}

/// One kernel observation of a UDP datagram: `seq` is always 0 for UDP, the
/// captured payload is the bounded preview and `payload_len` is the original
/// datagram length.
fn udp_observation(
    key: &FlowKey,
    direction: Direction,
    payload_len: u32,
    timestamp_ns: u64,
) -> Observation {
    let full = fixture_payload(payload_len);
    let preview = &full[..full.len().min(crate::capture::MAX_PREVIEW_BYTES)];
    observation(
        key.clone(),
        direction,
        0,
        0,
        preview,
        payload_len,
        timestamp_ns,
    )
}

#[derive(Debug)]
struct SeenMessage {
    ordinal: u32,
    direction: Direction,
    payload_len: u32,
    truncated_bytes: u32,
    state: MessageState,
    reason: &'static str,
    coverage: Coverage,
    payload: Vec<u8>,
}

fn record_messages(events: &[FlowEvent], out: &mut Vec<SeenMessage>) {
    for message in messages(events) {
        out.push(SeenMessage {
            ordinal: message.ordinal,
            direction: message.direction,
            payload_len: message.payload_len,
            truncated_bytes: message.truncated_bytes,
            state: message.state,
            reason: message.reason,
            coverage: message.coverage,
            payload: message.payload.to_vec(),
        });
    }
}

/// RED on the pre-fix source: this yields `0, 4, 123, 1` (the run-7 numbers)
/// because payload-bearing UDP is fed to the TCP sequence reassembler.
#[test]
fn udp_datagrams_on_one_tuple_keep_boundaries_and_lengths() {
    let mut table = table(Limits::default());
    let key = key(Transport::Udp);
    let mut seen = Vec::new();
    let mut loss_count = 0usize;
    for (index, payload_len) in UDP_FIXTURE_LENGTHS.iter().copied().enumerate() {
        let events = table.observe(udp_observation(
            &key,
            Direction::ClientToServer,
            payload_len,
            10 + index as u64,
        ));
        loss_count += losses(&events).len();
        record_messages(&events, &mut seen);
    }

    let lengths: Vec<u32> = seen.iter().map(|m| m.payload_len).collect();
    assert_eq!(
        seen.len(),
        UDP_FIXTURE_LENGTHS.len(),
        "one semantic message per UDP datagram; actual lengths {lengths:?}"
    );
    assert_eq!(lengths, UDP_FIXTURE_LENGTHS);
    assert_eq!(loss_count, 0, "truncation is a truthful preview, not loss");

    let truncated: Vec<u32> = seen.iter().map(|m| m.truncated_bytes).collect();
    assert_eq!(truncated, [0, 0, 0, 0, 1, 72]);
    for (index, message) in seen.iter().enumerate() {
        assert_eq!(message.ordinal, index as u32);
        assert_eq!(message.direction, Direction::ClientToServer);
        let sent = fixture_payload(UDP_FIXTURE_LENGTHS[index]);
        let expected_preview = &sent[..sent.len().min(crate::capture::MAX_PREVIEW_BYTES)];
        assert_eq!(
            message.payload, expected_preview,
            "datagram {index} must retain the byte-exact leading prefix"
        );
        if let Some(first) = message.payload.first() {
            assert_eq!(*first, 0x41, "leading byte must never be trimmed");
        }
        if message.truncated_bytes == 0 {
            assert_eq!(message.state, MessageState::CompleteDatagram);
            assert_eq!(message.reason, "complete_datagram");
            assert_eq!(message.coverage, Coverage::CompleteForScope);
            assert!(message.coverage.is_definitive());
        } else {
            assert_eq!(message.state, MessageState::Partial);
            assert_eq!(message.reason, "capture_truncated");
            assert_eq!(message.coverage, Coverage::Partial);
            assert!(
                !message.coverage.is_definitive(),
                "discarded bytes must never support a definitive negative"
            );
        }
    }
}

/// Two consecutive runs of the fixture datagrams on one tuple (same kernel
/// `seq = 0` for every datagram) must not share a byte cursor: 12 messages,
/// truthful per-direction byte accounting, and no fabricated loss rows.
#[test]
fn repeated_udp_runs_on_one_tuple_do_not_advance_a_cursor() {
    let mut table = table(Limits::default());
    let key = key(Transport::Udp);
    let mut seen = Vec::new();
    let mut loss_count = 0usize;
    let mut timestamp_ns = 10u64;
    for _run in 0..2 {
        for payload_len in UDP_FIXTURE_LENGTHS {
            let events = table.observe(udp_observation(
                &key,
                Direction::ClientToServer,
                payload_len,
                timestamp_ns,
            ));
            loss_count += losses(&events).len();
            record_messages(&events, &mut seen);
            timestamp_ns += 1;
        }
    }

    let lengths: Vec<u32> = seen.iter().map(|m| m.payload_len).collect();
    let expected: Vec<u32> = UDP_FIXTURE_LENGTHS
        .iter()
        .copied()
        .chain(UDP_FIXTURE_LENGTHS)
        .collect();
    assert_eq!(
        seen.len(),
        2 * UDP_FIXTURE_LENGTHS.len(),
        "each run must emit one message per datagram; actual lengths {lengths:?}"
    );
    assert_eq!(lengths, expected);
    assert_eq!(loss_count, 0);

    let closed_events = table.tick(40_000_000_000);
    let close = closed(&closed_events).expect("idle expiry closes the UDP flow");
    assert_eq!(close.reason, "idle");
    assert_eq!(close.records_client_to_server, 12);
    assert_eq!(
        close.bytes_client_to_server,
        2 * u64::from(UDP_FIXTURE_LENGTHS.iter().sum::<u32>())
    );
    assert_eq!(close.coverage, Coverage::Partial);
}

/// Datagrams of equal length are distinct observations; the second one must
/// not be mistaken for a TCP retransmission.
#[test]
fn repeated_length_udp_datagrams_are_both_emitted() {
    let mut table = table(Limits::default());
    let key = key(Transport::Udp);
    let first = table.observe(udp_observation(&key, Direction::ClientToServer, 100, 10));
    let second = table.observe(udp_observation(&key, Direction::ClientToServer, 100, 20));
    let first_message = messages(&first);
    let second_message = messages(&second);
    assert_eq!(first_message.len(), 1);
    assert_eq!(
        second_message.len(),
        1,
        "a second 100-byte datagram must not vanish as a retransmission"
    );
    assert_eq!(first_message[0].payload_len, 100);
    assert_eq!(second_message[0].payload_len, 100);
    assert_eq!(first_message[0].payload, second_message[0].payload);
    assert_eq!(first_message[0].ordinal, 0);
    assert_eq!(second_message[0].ordinal, 1);
    assert!(losses(&first).is_empty());
    assert!(losses(&second).is_empty());
}

/// UDP direction state is independent: each direction keeps its own message
/// boundaries and ordinal counter even though both report `seq = 0`.
#[test]
fn udp_directions_do_not_share_a_sequence_cursor() {
    let mut table = table(Limits::default());
    let key = key(Transport::Udp);
    let mut seen = Vec::new();
    for (index, payload_len) in UDP_FIXTURE_LENGTHS.iter().copied().enumerate() {
        let events = table.observe(udp_observation(
            &key,
            Direction::ClientToServer,
            payload_len,
            10 + index as u64,
        ));
        record_messages(&events, &mut seen);
        let events = table.observe(udp_observation(
            &key,
            Direction::ServerToClient,
            payload_len,
            20 + index as u64,
        ));
        record_messages(&events, &mut seen);
    }
    assert_eq!(seen.len(), 2 * UDP_FIXTURE_LENGTHS.len());
    for direction in [Direction::ClientToServer, Direction::ServerToClient] {
        let lengths: Vec<u32> = seen
            .iter()
            .filter(|m| m.direction == direction)
            .map(|m| m.payload_len)
            .collect();
        assert_eq!(lengths, UDP_FIXTURE_LENGTHS, "{direction:?}");
        let ordinals: Vec<u32> = seen
            .iter()
            .filter(|m| m.direction == direction)
            .map(|m| m.ordinal)
            .collect();
        assert_eq!(ordinals, [0, 1, 2, 3, 4, 5], "{direction:?}");
    }
}

/// Duplicate content, zero-length and binary/NUL datagrams are distinct
/// messages with their bytes preserved exactly.
#[test]
fn udp_duplicate_empty_and_binary_datagrams_are_distinct_messages() {
    let mut table = table(Limits::default());
    let key = key(Transport::Udp);
    let duplicate = [0x00u8, 0x01, 0x00, 0xff];
    let datagrams: [&[u8]; 4] = [&duplicate, &duplicate, &[], &[0x00]];
    for (index, payload) in datagrams.into_iter().enumerate() {
        let events = table.observe(observation(
            key.clone(),
            Direction::ClientToServer,
            0,
            0,
            payload,
            payload.len() as u32,
            10 + index as u64,
        ));
        let message = messages(&events);
        assert_eq!(
            message.len(),
            1,
            "datagram {index} must emit exactly one message"
        );
        assert_eq!(&*message[0].payload, payload, "datagram {index} bytes");
        assert_eq!(message[0].payload_len, payload.len() as u32);
        assert_eq!(message[0].truncated_bytes, 0);
        assert_eq!(message[0].ordinal, index as u32);
        assert_eq!(message[0].state, MessageState::CompleteDatagram);
        assert_eq!(message[0].reason, "complete_datagram");
        assert!(losses(&events).is_empty());
    }
}

/// A datagram larger than the 512-byte preview keeps its original length and
/// byte-exact prefix, reports the exact truncation and is never definitive.
#[test]
fn udp_datagram_larger_than_preview_keeps_original_length_and_prefix() {
    let mut table = table(Limits::default());
    let key = key(Transport::Udp);
    let full: Vec<u8> = (0..600usize)
        .map(|i| if i % 7 == 0 { 0x00 } else { (i % 251) as u8 })
        .collect();
    let events = table.observe(observation(
        key,
        Direction::ClientToServer,
        0,
        0,
        &full[..crate::capture::MAX_PREVIEW_BYTES],
        600,
        10,
    ));
    let message = messages(&events);
    assert_eq!(message.len(), 1);
    assert_eq!(message[0].payload_len, 600);
    assert_eq!(
        &*message[0].payload,
        &full[..crate::capture::MAX_PREVIEW_BYTES]
    );
    assert_eq!(message[0].truncated_bytes, 600 - 512);
    assert_eq!(message[0].state, MessageState::Partial);
    assert_eq!(message[0].reason, "capture_truncated");
    assert_eq!(message[0].coverage, Coverage::Partial);
    assert!(!message[0].coverage.is_definitive());
    assert!(losses(&events).is_empty());
}

/// Partial, opaque and inconsistent UDP inputs follow the shared completeness
/// contract: truncation stays partial, opaque stays opaque, and an observation
/// whose lengths cannot be reconciled is dropped instead of fabricated.
#[test]
fn udp_partial_opaque_and_inconsistent_inputs_follow_the_completeness_contract() {
    let mut table = table(Limits::default());
    let key = key(Transport::Udp);
    // A truncated datagram makes the direction partial.
    let truncated = table.observe(udp_observation(&key, Direction::ClientToServer, 600, 10));
    let message = messages(&truncated);
    assert_eq!(message.len(), 1);
    assert_eq!(message[0].coverage, Coverage::Partial);
    assert!(!message[0].coverage.is_definitive());
    // A later complete datagram is emitted, but the direction cannot silently
    // return to `complete_for_scope`.
    let complete = table.observe(udp_observation(&key, Direction::ClientToServer, 4, 20));
    let message = messages(&complete);
    assert_eq!(message.len(), 1);
    assert_eq!(message[0].state, MessageState::CompleteDatagram);
    assert_eq!(message[0].coverage, Coverage::Partial);
    assert!(!message[0].coverage.is_definitive());

    // An opaque datagram is reported as opaque and never definitive.
    let opaque_key = key.clone();
    let mut opaque = udp_observation(&opaque_key, Direction::ServerToClient, 0, 30);
    opaque.opaque = true;
    let events = table.observe(opaque);
    let message = messages(&events);
    assert_eq!(message.len(), 1);
    assert_eq!(message[0].state, MessageState::Opaque);
    assert_eq!(message[0].reason, "opaque_protocol");
    assert_eq!(message[0].coverage, Coverage::Opaque);
    assert!(!message[0].coverage.is_definitive());

    // Lengths that do not reconcile are dropped, not guessed.
    let mut inconsistent = udp_observation(&key, Direction::ClientToServer, 4, 40);
    inconsistent.truncated_bytes += 1;
    let events = table.observe(inconsistent);
    assert!(matches!(
        events.as_slice(),
        [FlowEvent::Dropped(DroppedEvent {
            reason: "inconsistent_capture_lengths",
            ..
        })]
    ));
}

#[test]
fn truncated_tcp_preview_is_partial_with_exact_truncated_bytes() {
    let mut table = table(Limits::default());
    let key = key(Transport::Tcp);
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    let preview = vec![0x41u8; crate::capture::MAX_PREVIEW_BYTES];
    let events = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1001,
        &preview,
        2048,
        20,
    ));
    let message = messages(&events);
    assert_eq!(message.len(), 1);
    assert_eq!(message[0].truncated_bytes, 2048 - 512);
    assert_eq!(message[0].coverage, Coverage::Partial);
    assert_eq!(message[0].state, MessageState::Partial);
    assert_eq!(message[0].reason, "capture_truncated");
    assert!(!message[0].coverage.is_definitive());
}

#[test]
fn midstream_tcp_without_syn_is_partial() {
    let mut table = table(Limits::default());
    let key = key(Transport::Tcp);
    let events = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        777,
        b"abc",
        3,
        10,
    ));
    let open = opened(&events).unwrap();
    assert!(!open.start_observed);
    let message = messages(&events);
    assert_eq!(message.len(), 1);
    assert_eq!(message[0].coverage, Coverage::Partial);
    assert_eq!(message[0].reason, "tcp_stream_prefix");
}

#[test]
fn retransmit_is_ignored_and_overlap_is_trimmed() {
    let mut table = table(Limits::default());
    let key = key(Transport::Tcp);
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    let first = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1001,
        b"abcdef",
        6,
        20,
    ));
    assert_eq!(messages(&first)[0].ordinal, 0);
    let duplicate = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1001,
        b"abcdef",
        6,
        30,
    ));
    assert!(messages(&duplicate).is_empty());
    let overlap = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1003,
        b"cdefgh",
        6,
        40,
    ));
    let message = messages(&overlap);
    assert_eq!(message.len(), 1);
    assert_eq!(&*message[0].payload, b"gh");
    assert_eq!(message[0].ordinal, 1);
}

#[test]
fn out_of_order_segments_are_emitted_in_sequence_order() {
    let mut table = table(Limits::default());
    let key = key(Transport::Tcp);
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    let buffered = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1004,
        b"def",
        3,
        20,
    ));
    assert!(messages(&buffered).is_empty());
    assert_eq!(table.stats().pending_bytes, 3);
    let flushed = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1001,
        b"abc",
        3,
        30,
    ));
    let message = messages(&flushed);
    assert_eq!(message.len(), 2);
    assert_eq!(&*message[0].payload, b"abc");
    assert_eq!(&*message[1].payload, b"def");
    assert_eq!(message[0].ordinal, 0);
    assert_eq!(message[1].ordinal, 1);
    assert_eq!(table.stats().pending_bytes, 0);
}

#[test]
fn unfillable_gap_emits_explicit_loss_before_the_next_message() {
    let mut table = table(Limits {
        reassembly_window: 100,
        ..Limits::default()
    });
    let key = key(Transport::Tcp);
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    let events = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        2000,
        b"x",
        1,
        20,
    ));
    let loss = losses(&events);
    assert_eq!(loss.len(), 1);
    assert_eq!(loss[0].reason, "sequence_gap");
    assert_eq!(loss[0].coverage, Coverage::Gap);
    let message = messages(&events);
    assert_eq!(message.len(), 1);
    assert_eq!(message[0].state, MessageState::Incomplete);
    assert_eq!(message[0].coverage, Coverage::Gap);
    assert_eq!(message[0].reason, "sequence_gap");
}

#[test]
fn idle_expiry_closes_and_reuse_starts_a_new_generation() {
    let mut table = table(Limits {
        udp_idle_ns: 100,
        ..Limits::default()
    });
    let key = key(Transport::Udp);
    let first = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        0,
        0,
        b"one",
        3,
        10,
    ));
    let first_id = opened(&first).unwrap().flow_id.clone();
    let ticked = table.tick(111);
    assert_eq!(closed(&ticked).unwrap().reason, "idle");
    let second = table.observe(observation(
        key,
        Direction::ClientToServer,
        0,
        0,
        b"two",
        3,
        120,
    ));
    let open = opened(&second).unwrap();
    assert_eq!(open.generation, 1);
    assert_ne!(open.flow_id, first_id);
}

#[test]
fn table_bound_evicts_the_oldest_flow_with_an_explicit_close() {
    let mut table = table(Limits {
        max_flows: 1,
        ..Limits::default()
    });
    let first_key = key(Transport::Tcp);
    let second_key = FlowKey {
        remote: "10.213.77.3:40001".parse().unwrap(),
        ..first_key.clone()
    };
    table.observe(observation(
        first_key,
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1,
        &[],
        0,
        10,
    ));
    let events = table.observe(observation(
        second_key,
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        2,
        &[],
        0,
        20,
    ));
    assert_eq!(closed(&events).unwrap().reason, "table_pressure");
    assert!(opened(&events).is_some());
    assert_eq!(table.stats().active, 1);
    assert_eq!(table.stats().evicted, 1);
}

#[test]
fn inconsistent_lengths_are_dropped_not_guessed() {
    let mut table = table(Limits::default());
    let key = key(Transport::Tcp);
    let mut obs = observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1,
        b"ab",
        9,
        10,
    );
    obs.truncated_bytes = 3; // 2 + 3 != 9
    let events = table.observe(obs);
    assert!(matches!(
        events.as_slice(),
        [FlowEvent::Dropped(DroppedEvent {
            reason: "inconsistent_capture_lengths",
            ..
        })]
    ));
    assert_eq!(table.stats().dropped, 1);
}

#[test]
fn a_proven_gap_releases_buffered_pending_bytes() {
    let mut table = table(Limits {
        reassembly_window: 100,
        ..Limits::default()
    });
    let key = key(Transport::Tcp);
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    // Buffer one out-of-order segment (3 bytes).
    let buffered = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1004,
        b"def",
        3,
        20,
    ));
    assert!(messages(&buffered).is_empty());
    assert_eq!(table.stats().pending_bytes, 3);
    // A far-ahead segment proves a gap and must release the buffered bytes.
    let gap = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        2000,
        b"x",
        1,
        30,
    ));
    assert_eq!(losses(&gap).len(), 1);
    assert_eq!(table.stats().pending_bytes, 0);
    assert_eq!(table.recomputed_pending_bytes(), 0);
}

#[test]
fn closing_a_flow_releases_buffered_pending_bytes() {
    let mut table = table(Limits::default());
    let key = key(Transport::Tcp);
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1004,
        b"def",
        3,
        20,
    ));
    assert_eq!(table.stats().pending_bytes, 3);
    let events = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_RST,
        1007,
        &[],
        0,
        30,
    ));
    assert!(closed(&events).is_some());
    assert_eq!(table.stats().pending_bytes, 0);
    assert_eq!(table.recomputed_pending_bytes(), 0);
}

#[test]
fn repeated_gaps_do_not_accumulate_pending_bytes() {
    let mut table = table(Limits {
        reassembly_window: 100,
        ..Limits::default()
    });
    for round in 0..8u32 {
        let key = key(Transport::Tcp);
        let base = 1000 + round * 100_000;
        table.observe(observation(
            key.clone(),
            Direction::ClientToServer,
            TCP_FLAG_SYN,
            base,
            &[],
            0,
            10,
        ));
        // Buffer a segment, then force a gap that clears it.
        table.observe(observation(
            key.clone(),
            Direction::ClientToServer,
            TCP_FLAG_ACK,
            base + 5,
            b"zz",
            2,
            20,
        ));
        table.observe(observation(
            key.clone(),
            Direction::ClientToServer,
            TCP_FLAG_ACK,
            base + 5_000,
            b"y",
            1,
            30,
        ));
        assert_eq!(
            table.stats().pending_bytes,
            0,
            "round {round}: pending account must not grow"
        );
        // RST closes and evicts the flow so the next round uses a fresh tuple.
        table.observe(observation(
            key,
            Direction::ClientToServer,
            TCP_FLAG_RST,
            base + 5_001,
            &[],
            0,
            40,
        ));
    }
    assert_eq!(table.recomputed_pending_bytes(), 0);
}

#[test]
fn pending_segments_at_close_become_a_proven_gap() {
    let mut table = table(Limits::default());
    let key = key(Transport::Tcp);
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1004,
        b"def",
        3,
        20,
    ));
    let events = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_RST,
        1007,
        &[],
        0,
        30,
    ));
    let loss = losses(&events);
    assert_eq!(loss.len(), 1);
    assert_eq!(loss[0].reason, "sequence_gap_at_close");
    assert_eq!(loss[0].count, 1);
    assert_eq!(closed(&events).unwrap().coverage, Coverage::Gap);
}

// ---- Stream window accumulator (capture plan task 4) ----

/// Table limits with a small stream window enabled for deterministic tests.
fn windowed_table(window_bytes: u32) -> FlowTable {
    table(Limits {
        stream_window_bytes: window_bytes,
        ..Default::default()
    })
}

/// (a) Two in-order segments merge into one window payload.
#[test]
fn stream_window_merges_in_order_segments() {
    let mut table = windowed_table(64);
    let key = key(Transport::Tcp);
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    let first = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1001,
        b"PING ",
        5,
        20,
    ));
    let m = messages(&first);
    assert_eq!(m.len(), 2, "segment message + window snapshot");
    assert_eq!(m[0].reason, "tcp_stream_prefix");
    assert_eq!(m[1].reason, "stream_window");
    assert_eq!(&*m[1].payload, b"PING ");
    assert_eq!(m[1].payload_len, 5);
    assert_eq!(m[1].truncated_bytes, 0);
    assert_eq!(m[1].state, MessageState::Partial);
    assert_eq!(m[1].direction, Direction::ClientToServer);

    let second = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1006,
        b"PONG",
        4,
        30,
    ));
    let m = messages(&second);
    assert_eq!(m.len(), 2);
    assert_eq!(m[1].reason, "stream_window");
    assert_eq!(&*m[1].payload, b"PING PONG", "window accumulates in order");
    assert_eq!(m[1].payload_len, 9);
    assert_eq!(m[1].truncated_bytes, 0);
    assert_ne!(m[0].message_id, m[1].message_id, "unique ids");
    assert!(
        m[1].ordinal > m[0].ordinal,
        "window event follows the segment"
    );
}

/// (b) Request and response windows are independent.
#[test]
fn stream_window_directions_are_independent() {
    let mut table = windowed_table(64);
    let key = key(Transport::Tcp);
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1001,
        b"GET",
        3,
        20,
    ));
    let events = table.observe(observation(
        key,
        Direction::ServerToClient,
        TCP_FLAG_ACK,
        5000,
        b"HTTP/1.1 200",
        12,
        30,
    ));
    let m = messages(&events);
    assert_eq!(m.len(), 2);
    assert_eq!(m[1].reason, "stream_window");
    assert_eq!(m[1].direction, Direction::ServerToClient);
    assert_eq!(
        &*m[1].payload, b"HTTP/1.1 200",
        "response window has no request bytes"
    );
}

/// (c) Window eviction drops the oldest bytes and reports the exact count.
#[test]
fn stream_window_evicts_oldest_bytes_and_counts_them() {
    let mut table = windowed_table(8);
    let key = key(Transport::Tcp);
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1001,
        b"ABCDEFGH",
        8,
        20,
    ));
    let events = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1009,
        b"IJKL",
        4,
        30,
    ));
    let m = messages(&events);
    assert_eq!(m.len(), 2);
    assert_eq!(m[1].reason, "stream_window");
    assert_eq!(
        &*m[1].payload, b"EFGHIJKL",
        "window keeps the newest window_bytes"
    );
    assert_eq!(m[1].truncated_bytes, 4, "exactly the evicted count");
    assert_eq!(m[1].payload_len, 12, "window content plus evicted bytes");
    assert_eq!(
        m[1].payload.len() as u32 + m[1].truncated_bytes,
        m[1].payload_len
    );
    assert_eq!(m[1].state, MessageState::Partial);
}

/// (d) A sequence gap clears the window, reports the loss, and the post-gap
/// segment re-seeds a fresh window epoch.
#[test]
fn stream_window_gap_clears_and_reseeds() {
    let mut table = table(Limits {
        stream_window_bytes: 64,
        reassembly_window: 32,
        ..Default::default()
    });
    let key = key(Transport::Tcp);
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1001,
        b"KEEP",
        4,
        20,
    ));
    // Jump 100 bytes ahead: proven gap within the reassembly window.
    let events = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1105,
        b"AFTER",
        5,
        30,
    ));
    let loss = losses(&events);
    assert_eq!(loss.len(), 1);
    assert_eq!(loss[0].reason, "sequence_gap");
    let m = messages(&events);
    let window = m.iter().find(|m| m.reason == "stream_window").unwrap();
    assert_eq!(&*window.payload, b"AFTER", "window restarted at the gap");
    assert_eq!(
        window.truncated_bytes, 0,
        "evicted counter reset with the window"
    );
    assert_eq!(window.payload_len, 5);
}

/// (e) `stream_window_bytes = 0` disables window events entirely.
#[test]
fn stream_window_disabled_emits_no_window_events() {
    let mut table = table(Limits::default());
    let key = key(Transport::Tcp);
    table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_SYN,
        1000,
        &[],
        0,
        10,
    ));
    let first = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1001,
        b"PING",
        4,
        20,
    ));
    assert_eq!(messages(&first).len(), 1, "segment message only");
    let second = table.observe(observation(
        key,
        Direction::ClientToServer,
        TCP_FLAG_ACK,
        1005,
        b"PONG",
        4,
        30,
    ));
    let m = messages(&second);
    assert_eq!(m.len(), 1);
    assert_ne!(m[0].reason, "stream_window");
}

/// (e2) UDP datagrams never enter the TCP window accumulator.
#[test]
fn stream_window_never_touches_udp() {
    let mut table = windowed_table(64);
    let key = key(Transport::Udp);
    let events = table.observe(observation(
        key.clone(),
        Direction::ClientToServer,
        0,
        0,
        b"AAA",
        3,
        10,
    ));
    assert_eq!(
        messages(&events).len(),
        1,
        "datagram only, no window snapshot"
    );
    let events = table.observe(observation(
        key,
        Direction::ClientToServer,
        0,
        0,
        b"BBB",
        3,
        20,
    ));
    let m = messages(&events);
    assert_eq!(m.len(), 1, "UDP has no stream window");
    assert_eq!(m[0].reason, "complete_datagram");
}

/// Limits validation bounds the window.
#[test]
fn stream_window_limits_are_validated() {
    let mut limits = Limits {
        stream_window_bytes: 0,
        ..Default::default()
    };
    assert!(limits.validate().is_ok(), "0 disables the window");
    limits.stream_window_bytes = crate::flows::table::MAX_STREAM_WINDOW_BYTES;
    assert!(limits.validate().is_ok());
    limits.stream_window_bytes = crate::flows::table::MAX_STREAM_WINDOW_BYTES + 1;
    assert!(limits.validate().is_err());
}
