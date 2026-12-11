//! ABI layout, codec, coverage and scope encoding tests.

use core::mem::{align_of, offset_of, size_of};

use crate::scope::{ScopeKey, decode_scope_words, encode_scope_table, scope_words, validate_scope};
use crate::*;

fn valid_header() -> CaptureHeader {
    CaptureHeader {
        abi_version: ABI_VERSION,
        kind: KIND_CAPTURE,
        transport: TRANSPORT_TCP,
        direction: DIRECTION_INGRESS,
        family: FAMILY_IPV4,
        tcp_flags: 0x12,
        reserved: 0,
        ifindex: 0x0102_0304,
        src_port: 0x0506,
        dst_port: 0x0708,
        src_addr: [10, 213, 77, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        dst_addr: [10, 213, 77, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        seq: 0x1122_3344,
        ack: 0x5566_7788,
        captured_len: 4,
        original_len: 44,
        payload_offset: 40,
        payload_len: 4,
        timestamp_ns: 0x0102_0304_0506_0708,
        cpu: 3,
        reserved2: 0,
    }
}

fn event_with(header: CaptureHeader, payload: &[u8]) -> CaptureEvent {
    let mut event = CaptureEvent {
        header,
        ..CaptureEvent::default()
    };
    event.bytes[..payload.len()].copy_from_slice(payload);
    event
}

fn decode_err(header: CaptureHeader) -> DecodeError {
    let wire = event_with(header, b"PING").to_wire();
    decode(&wire).expect_err("record must be rejected")
}

#[test]
fn header_layout_is_stable() {
    // Layout-critical v2 values; v2-only details live in the v2 section below.
    assert_eq!(ABI_VERSION, 2);
    assert_eq!(MAX_SCOPES, 32);
    assert_eq!(SCOPE_WORDS, 4);
    assert_eq!(SCOPE_TABLE_WORDS, 128);
    assert_eq!(MAX_CAPTURE_BYTES, 512);
    assert_eq!(HEADER_SIZE, 80);
    assert_eq!(EVENT_SIZE, 592);

    assert_eq!(size_of::<CaptureHeader>(), 80);
    assert_eq!(align_of::<CaptureHeader>(), 8);
    assert_eq!(offset_of!(CaptureHeader, abi_version), 0);
    assert_eq!(offset_of!(CaptureHeader, kind), 2);
    assert_eq!(offset_of!(CaptureHeader, transport), 3);
    assert_eq!(offset_of!(CaptureHeader, direction), 4);
    assert_eq!(offset_of!(CaptureHeader, family), 5);
    assert_eq!(offset_of!(CaptureHeader, tcp_flags), 6);
    assert_eq!(offset_of!(CaptureHeader, reserved), 7);
    assert_eq!(offset_of!(CaptureHeader, ifindex), 8);
    assert_eq!(offset_of!(CaptureHeader, src_port), 12);
    assert_eq!(offset_of!(CaptureHeader, dst_port), 14);
    assert_eq!(offset_of!(CaptureHeader, src_addr), 16);
    assert_eq!(offset_of!(CaptureHeader, dst_addr), 32);
    assert_eq!(offset_of!(CaptureHeader, seq), 48);
    assert_eq!(offset_of!(CaptureHeader, ack), 52);
    assert_eq!(offset_of!(CaptureHeader, captured_len), 56);
    assert_eq!(offset_of!(CaptureHeader, original_len), 58);
    assert_eq!(offset_of!(CaptureHeader, payload_offset), 60);
    assert_eq!(offset_of!(CaptureHeader, payload_len), 62);
    assert_eq!(offset_of!(CaptureHeader, timestamp_ns), 64);
    assert_eq!(offset_of!(CaptureHeader, cpu), 72);
    assert_eq!(offset_of!(CaptureHeader, reserved2), 76);

    assert_eq!(size_of::<CaptureEvent>(), 592);
    assert_eq!(align_of::<CaptureEvent>(), 8);
    assert_eq!(offset_of!(CaptureEvent, header), 0);
    assert_eq!(offset_of!(CaptureEvent, bytes), 80);
}

#[test]
fn wire_encoding_is_known_little_endian_bytes() {
    let wire = valid_header().to_wire();

    assert_eq!(&wire[0..2], &[0x02, 0x00], "abi_version");
    assert_eq!(wire[2], 0x01, "kind");
    assert_eq!(wire[3], 0x06, "transport");
    assert_eq!(wire[4], 0x01, "direction");
    assert_eq!(wire[5], 0x04, "family");
    assert_eq!(wire[6], 0x12, "tcp_flags");
    assert_eq!(wire[7], 0x00, "reserved");
    assert_eq!(&wire[8..12], &[0x04, 0x03, 0x02, 0x01], "ifindex LE");
    assert_eq!(&wire[12..14], &[0x06, 0x05], "src_port LE");
    assert_eq!(&wire[14..16], &[0x08, 0x07], "dst_port LE");
    assert_eq!(&wire[16..20], &[10, 213, 77, 1], "src_addr");
    assert_eq!(&wire[32..36], &[10, 213, 77, 2], "dst_addr");
    assert_eq!(&wire[48..52], &[0x44, 0x33, 0x22, 0x11], "seq LE");
    assert_eq!(&wire[52..56], &[0x88, 0x77, 0x66, 0x55], "ack LE");
    assert_eq!(&wire[56..58], &[0x04, 0x00], "captured_len LE");
    assert_eq!(&wire[58..60], &[0x2c, 0x00], "original_len LE");
    assert_eq!(&wire[60..62], &[0x28, 0x00], "payload_offset LE");
    assert_eq!(&wire[62..64], &[0x04, 0x00], "payload_len LE");
    assert_eq!(
        &wire[64..72],
        &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01],
        "timestamp LE"
    );
    assert_eq!(&wire[72..76], &[0x03, 0x00, 0x00, 0x00], "cpu LE");
    assert_eq!(&wire[76..80], &[0, 0, 0, 0], "reserved2");
}

#[test]
fn header_round_trips_through_its_wire_form() {
    let header = valid_header();
    let decoded = CaptureHeader::from_wire(&header.to_wire()).expect("80 bytes decode");
    assert_eq!(decoded, header);
    decoded.validate().expect("valid header");
}

#[test]
fn event_round_trips_and_decode_borrows_captured_prefix() {
    let header = valid_header();
    let event = event_with(header, b"PING");
    let wire = event.to_wire();
    let decoded = decode(&wire).expect("valid event");

    assert_eq!(decoded.header(), &header);
    assert_eq!(decoded.payload(), b"PING");
    assert_eq!(decoded.captured_len(), 4);
    assert_eq!(decoded.payload_len(), 4);
    assert!(!decoded.is_truncated());
    assert_eq!(decoded.truncated_bytes(), 0);
    assert!(!decoded.is_empty_payload());
    assert_eq!(decoded.coverage(), RecordCoverage::Complete);

    let reencoded = CaptureEvent::from_wire(&wire).expect("event decode");
    assert_eq!(reencoded, event);
}

#[test]
fn bytes_after_the_captured_prefix_are_ignored() {
    let event = event_with(valid_header(), b"PING");
    let mut wire = event.to_wire();
    for byte in &mut wire[HEADER_SIZE + 4..] {
        *byte = 0xAA;
    }
    let decoded = decode(&wire).expect("valid event");
    assert_eq!(decoded.payload(), b"PING");
}

#[test]
fn wrong_lengths_are_rejected() {
    let event = event_with(valid_header(), b"PING");
    let wire = event.to_wire();
    for len in [0usize, 1, 79, 80, 207, 209] {
        let mut bytes = wire.to_vec();
        bytes.resize(len, 0);
        let err = decode(&bytes).expect_err("length must be rejected");
        assert!(
            matches!(
                err,
                DecodeError::WrongLength {
                    expected: EVENT_SIZE,
                    ..
                }
            ),
            "unexpected error for len {len}: {err:?}"
        );
    }
}

#[test]
fn metadata_validation_rejects_each_invalid_field() {
    assert_eq!(
        decode_err(CaptureHeader {
            abi_version: 3,
            ..valid_header()
        }),
        DecodeError::UnsupportedAbiVersion(3)
    );
    // ABI v1 records are refused by a v2 build: one supported version, no
    // silent downgrades.
    assert_eq!(
        decode_err(CaptureHeader {
            abi_version: 1,
            ..valid_header()
        }),
        DecodeError::UnsupportedAbiVersion(1)
    );
    assert_eq!(
        decode_err(CaptureHeader {
            kind: 2,
            ..valid_header()
        }),
        DecodeError::UnknownKind(2)
    );
    assert_eq!(
        decode_err(CaptureHeader {
            transport: 1,
            ..valid_header()
        }),
        DecodeError::UnknownTransport(1)
    );
    assert_eq!(
        decode_err(CaptureHeader {
            direction: 0,
            ..valid_header()
        }),
        DecodeError::UnknownDirection(0)
    );
    assert_eq!(
        decode_err(CaptureHeader {
            direction: 3,
            ..valid_header()
        }),
        DecodeError::UnknownDirection(3)
    );
    assert_eq!(
        decode_err(CaptureHeader {
            family: 5,
            ..valid_header()
        }),
        DecodeError::UnknownFamily(5)
    );
    assert_eq!(
        decode_err(CaptureHeader {
            ifindex: 0,
            ..valid_header()
        }),
        DecodeError::ZeroIfindex
    );
    assert_eq!(
        decode_err(CaptureHeader {
            src_port: 0,
            ..valid_header()
        }),
        DecodeError::ZeroPort
    );
    assert_eq!(
        decode_err(CaptureHeader {
            dst_port: 0,
            ..valid_header()
        }),
        DecodeError::ZeroPort
    );
    assert_eq!(
        decode_err(CaptureHeader {
            reserved: 1,
            ..valid_header()
        }),
        DecodeError::NonZeroReserved
    );
    assert_eq!(
        decode_err(CaptureHeader {
            reserved2: 1,
            ..valid_header()
        }),
        DecodeError::NonZeroReserved2
    );
    assert_eq!(
        decode_err(CaptureHeader {
            src_addr: [10, 213, 77, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ..valid_header()
        }),
        DecodeError::InvalidIpv4AddressTail
    );
}

#[test]
fn length_rules_are_rejected() {
    assert_eq!(
        decode_err(CaptureHeader {
            captured_len: 513,
            payload_len: 600,
            original_len: 640,
            ..valid_header()
        }),
        DecodeError::CapturedLenTooLarge(513)
    );
    assert_eq!(
        decode_err(CaptureHeader {
            captured_len: 5,
            ..valid_header()
        }),
        DecodeError::CapturedExceedsPayload
    );
    assert_eq!(
        decode_err(CaptureHeader {
            original_len: 45,
            ..valid_header()
        }),
        DecodeError::InconsistentLengths
    );
}

#[test]
fn a_full_preview_is_complete() {
    let wire = event_with(valid_header(), b"PING").to_wire();
    let decoded = decode(&wire).expect("valid");
    assert_eq!(decoded.coverage(), RecordCoverage::Complete);
    assert!(!decoded.is_truncated());
}

#[test]
fn a_short_preview_is_explicit_partial() {
    let header = CaptureHeader {
        payload_len: 600,
        original_len: 640,
        captured_len: 512,
        ..valid_header()
    };
    let event = CaptureEvent {
        header,
        bytes: [0x5A; MAX_CAPTURE_BYTES],
    };
    let wire = event.to_wire();
    let decoded = decode(&wire).expect("partial record is valid");
    assert!(decoded.is_truncated());
    assert_eq!(decoded.captured_len(), 512);
    assert_eq!(decoded.truncated_bytes(), 88);
    assert_eq!(
        decoded.coverage(),
        RecordCoverage::Partial {
            truncated_bytes: 88
        }
    );
    assert_eq!(decoded.payload().len(), 512);
}

#[test]
fn zero_captured_bytes_with_a_payload_is_truncation() {
    let header = CaptureHeader {
        payload_len: 20,
        original_len: 60,
        captured_len: 0,
        ..valid_header()
    };
    let wire = event_with(header, b"").to_wire();
    let decoded = decode(&wire).expect("valid");
    assert!(decoded.is_truncated());
    assert_eq!(decoded.truncated_bytes(), 20);
    assert_eq!(
        decoded.coverage(),
        RecordCoverage::Partial {
            truncated_bytes: 20
        }
    );
}

#[test]
fn a_zero_length_udp_datagram_is_complete_not_a_gap() {
    let header = CaptureHeader {
        transport: TRANSPORT_UDP,
        payload_offset: 28,
        payload_len: 0,
        original_len: 28,
        captured_len: 0,
        ..valid_header()
    };
    assert_eq!(header.original_len, header.payload_offset);
    let wire = event_with(header, b"").to_wire();
    let decoded = decode(&wire).expect("valid");
    assert!(decoded.is_empty_payload());
    assert!(!decoded.is_truncated());
    assert_eq!(decoded.truncated_bytes(), 0);
    assert_eq!(decoded.coverage(), RecordCoverage::Complete);
    assert_eq!(decoded.payload(), b"");
}

#[test]
fn ipv6_metadata_is_decodable_but_the_tail_is_not_restricted() {
    let header = CaptureHeader {
        family: FAMILY_IPV6,
        src_addr: [1; 16],
        dst_addr: [2; 16],
        ..valid_header()
    };
    let wire = event_with(header, b"PING").to_wire();
    let decoded = decode(&wire).expect("valid v6 metadata");
    assert_eq!(decoded.header().family, FAMILY_IPV6);
    assert_eq!(decoded.header().src_addr, [1; 16]);
}

fn scope(ifindex: u32, port: u16, family: u8, transport: u8, addr: [u8; 16]) -> ScopeKey {
    ScopeKey {
        ifindex,
        port,
        family,
        transport,
        addr,
    }
}

#[test]
fn scope_words_have_a_known_encoding() {
    let key = scope(
        7,
        21080,
        FAMILY_IPV4,
        TRANSPORT_TCP,
        [10, 213, 77, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(
        scope_words(&key),
        [0x5258_0604_0000_0007, 0x0000_0000_014D_D50A, 0, 0]
    );
    assert_eq!(decode_scope_words(&scope_words(&key)), Ok(key));
}

#[test]
fn scope_words_round_trip_ipv6_and_match() {
    let key = scope(
        9,
        443,
        FAMILY_IPV6,
        TRANSPORT_UDP,
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    );
    let words = scope_words(&key);
    assert!(scope_matches(&words, &key));
    assert_eq!(decode_scope_words(&words), Ok(key));
    let mut other = key;
    other.port = 444;
    assert!(!scope_matches(&words, &other));
}

#[test]
fn scope_validation_rejects_invalid_tuples() {
    let valid = scope(
        1,
        80,
        FAMILY_IPV4,
        TRANSPORT_TCP,
        [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(validate_scope(&valid), Ok(()));
    assert_eq!(
        validate_scope(&ScopeKey {
            ifindex: 0,
            ..valid
        }),
        Err(ScopeError::ZeroIfindex)
    );
    assert_eq!(
        validate_scope(&ScopeKey { port: 0, ..valid }),
        Err(ScopeError::ZeroPort)
    );
    assert_eq!(
        validate_scope(&ScopeKey { family: 5, ..valid }),
        Err(ScopeError::UnknownFamily(5))
    );
    assert_eq!(
        validate_scope(&ScopeKey {
            transport: 1,
            ..valid
        }),
        Err(ScopeError::UnknownTransport(1))
    );
    assert_eq!(
        validate_scope(&ScopeKey {
            addr: [127, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ..valid
        }),
        Err(ScopeError::NonZeroIpv4AddressTail)
    );
    assert_eq!(
        decode_scope_words(&[0, 0, 0, 1]),
        Err(ScopeError::NonZeroReservedWord)
    );
}

#[test]
fn scope_table_encoding_is_flat_and_zero_filled() {
    let a = scope(
        1,
        21080,
        FAMILY_IPV4,
        TRANSPORT_TCP,
        [10, 213, 77, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    let b = scope(
        1,
        21090,
        FAMILY_IPV4,
        TRANSPORT_UDP,
        [10, 213, 77, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    let (table, count) = encode_scope_table(&[a, b]).expect("valid table");
    assert_eq!(count, 2);
    assert_eq!([table[0], table[1], table[2], table[3]], scope_words(&a));
    assert_eq!([table[4], table[5], table[6], table[7]], scope_words(&b));
    assert!(table[8..].iter().all(|&w| w == 0));

    let (empty, count) = encode_scope_table(&[]).expect("empty table");
    assert_eq!(count, 0);
    assert!(empty.iter().all(|&w| w == 0));
}

#[test]
fn scope_table_rejects_too_many_or_invalid_scopes() {
    let key = scope(
        1,
        80,
        FAMILY_IPV4,
        TRANSPORT_TCP,
        [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    let too_many = vec![key; MAX_SCOPES + 1];
    assert_eq!(
        encode_scope_table(&too_many),
        Err(ScopeError::TooManyScopes(MAX_SCOPES + 1))
    );
    assert_eq!(
        encode_scope_table(&[ScopeKey { port: 0, ..key }]),
        Err(ScopeError::ZeroPort)
    );
    let exactly_max = vec![key; MAX_SCOPES];
    let (_, count) = encode_scope_table(&exactly_max).expect("32 scopes fit");
    assert_eq!(count, MAX_SCOPES as u32);
}

#[test]
fn counter_names_cover_every_slot() {
    assert_eq!(COUNTER_NAMES.len(), COUNTER_SLOTS);
    for (slot, name) in COUNTER_NAMES.iter().enumerate() {
        assert!(!name.is_empty(), "slot {slot} has a name");
    }
    assert_eq!(COUNTER_NAMES[COUNTER_PACKETS_SEEN as usize], "packets_seen");
    assert_eq!(
        COUNTER_NAMES[COUNTER_RESERVE_FAILED as usize],
        "reserve_failed"
    );
}

/// The counter map is append-only: a new slot goes at the end, the ABI v1 slots
/// keep their numbers, and the record wire format is untouched, so
/// `ABI_VERSION` does not move. A newer userspace reading an older object simply
/// finds the appended slot absent.
#[test]
fn counter_slots_are_append_only_and_keep_abi_v1_stable() {
    assert_eq!(COUNTER_SLOTS_V1, 8);
    assert_eq!(COUNTER_SLOTS, COUNTER_SLOTS_V1 + 1);
    assert_eq!(COUNTER_AMBIENT_NON_IP as usize, COUNTER_SLOTS_V1);
    assert_eq!(
        COUNTER_NAMES[COUNTER_AMBIENT_NON_IP as usize],
        "ambient_non_ip"
    );
    // Every ABI v1 slot keeps its number and its name.
    for (slot, name) in [
        (COUNTER_PACKETS_SEEN, "packets_seen"),
        (COUNTER_SCOPE_MATCHED, "scope_matched"),
        (COUNTER_SCOPE_MISS, "scope_miss"),
        (COUNTER_UNSUPPORTED_SHAPE, "unsupported_shape"),
        (COUNTER_CONFIG_INVALID, "config_invalid"),
        (COUNTER_RESERVE_FAILED, "reserve_failed"),
        (COUNTER_PREVIEW_TRUNCATED, "preview_truncated"),
        (COUNTER_PAYLOAD_READ_FAILED, "payload_read_failed"),
    ] {
        assert_eq!(COUNTER_NAMES[slot as usize], name, "slot {slot}");
        assert!((slot as usize) < COUNTER_SLOTS_V1, "slot {slot}");
    }
    // Counter slots are append-only across the ABI bump; the v2 header layout
    // is unchanged from v1 (only the payload array widened).
    const { assert!(ABI_VERSION >= 1) };
    assert_eq!(HEADER_SIZE, 80);
    assert_eq!(EVENT_SIZE, 592);
}

// --- ABI v2: bounded payload extension (512-byte preview) ---

#[test]
fn abi_v2_captures_up_to_512_bytes_per_record() {
    assert_eq!(ABI_VERSION, 2);
    assert_eq!(MAX_CAPTURE_BYTES, 512);
    assert_eq!(EVENT_SIZE, HEADER_SIZE + 512);
    assert_eq!(size_of::<CaptureEvent>(), EVENT_SIZE);
}

#[test]
fn v2_event_round_trips_a_full_512_byte_payload() {
    let mut header = valid_header();
    header.captured_len = MAX_CAPTURE_BYTES as u16;
    header.payload_len = MAX_CAPTURE_BYTES as u16;
    header.original_len = header.payload_offset + MAX_CAPTURE_BYTES as u16;
    let payload: [u8; MAX_CAPTURE_BYTES] = core::array::from_fn(|i| (i % 251) as u8);
    let mut event = CaptureEvent {
        header,
        ..CaptureEvent::default()
    };
    event.bytes = payload;
    let wire = event.to_wire();
    let decoded = decode(&wire).expect("full preview must decode");
    assert_eq!(decoded.payload(), &payload);
    assert!(!decoded.is_truncated());
}

#[test]
fn v2_still_rejects_captured_len_over_512() {
    let mut header = valid_header();
    header.captured_len = (MAX_CAPTURE_BYTES + 1) as u16;
    header.payload_len = header.captured_len;
    header.original_len = header.payload_offset + header.captured_len;
    let error = decode_err(header);
    assert!(
        matches!(error, DecodeError::CapturedLenTooLarge(513)),
        "unexpected {error:?}"
    );
}

#[test]
fn v2_keeps_the_v1_header_layout() {
    // v2 widens only the payload array; every v1 header field keeps its
    // offset so the decoder diff is one length constant.
    assert_eq!(offset_of!(CaptureHeader, abi_version), 0);
    assert_eq!(offset_of!(CaptureHeader, captured_len), 56);
    assert_eq!(offset_of!(CaptureHeader, timestamp_ns), 64);
    assert_eq!(HEADER_SIZE, 80);
}

#[test]
fn v2_config_bounds_are_published() {
    // The kernel clamps the configured capture length into this window; the
    // constants are part of the published contract consumed by Guard config.
    assert_eq!(MIN_CAPTURE_BYTES, 64);
    assert_eq!(DEFAULT_CAPTURE_BYTES, MAX_CAPTURE_BYTES);
    assert_eq!(CONFIG_CAPTURE_BYTES, 0);
}

#[test]
fn clamp_capture_bytes_follows_the_published_window() {
    assert_eq!(clamp_capture_bytes(64), 64);
    assert_eq!(clamp_capture_bytes(65), 65);
    assert_eq!(clamp_capture_bytes(512), 512);
    assert_eq!(clamp_capture_bytes(513), 512);
    assert_eq!(clamp_capture_bytes(u64::MAX), 512);
    // Below the floor clamps up: a bad value cannot disable capture.
    assert_eq!(clamp_capture_bytes(0), 64);
    assert_eq!(clamp_capture_bytes(1), 64);
}
