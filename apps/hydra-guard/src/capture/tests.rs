use super::kernel::decode_record;
use super::*;
use crate::config::scope::ScopeIndex;
use hydra_ebpf_common::{CaptureHeader, KIND_CAPTURE};

fn ipv4(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[..4].copy_from_slice(&[a, b, c, d]);
    bytes
}

#[allow(clippy::too_many_arguments)] // test fixture mirrors the ABI field list
fn event(
    ifindex: u32,
    transport: u8,
    direction: u8,
    flags: u8,
    seq: u32,
    payload: &[u8],
    payload_len: u16,
    timestamp_ns: u64,
) -> Vec<u8> {
    let mut bytes = [0u8; hydra_ebpf_common::MAX_CAPTURE_BYTES];
    bytes[..payload.len()].copy_from_slice(payload);
    let header = CaptureHeader {
        abi_version: hydra_ebpf_common::ABI_VERSION,
        kind: KIND_CAPTURE,
        transport,
        direction,
        family: hydra_ebpf_common::FAMILY_IPV4,
        tcp_flags: flags,
        reserved: 0,
        ifindex,
        src_port: if direction == 1 { 40000 } else { 21080 },
        dst_port: if direction == 1 { 21080 } else { 40000 },
        src_addr: if direction == 1 {
            ipv4(10, 213, 77, 2)
        } else {
            ipv4(10, 213, 77, 1)
        },
        dst_addr: if direction == 1 {
            ipv4(10, 213, 77, 1)
        } else {
            ipv4(10, 213, 77, 2)
        },
        seq,
        ack: 0,
        captured_len: payload.len() as u16,
        original_len: 20 + payload_len,
        payload_offset: 20,
        payload_len,
        timestamp_ns,
        reserved2: 0,
        cpu: 1,
    };
    let mut out = Vec::with_capacity(hydra_ebpf_common::EVENT_SIZE);
    encode_header(&header, &mut out);
    out.extend_from_slice(&bytes);
    out
}

fn encode_header(header: &CaptureHeader, out: &mut Vec<u8>) {
    out.extend_from_slice(&header.abi_version.to_le_bytes());
    out.push(header.kind);
    out.push(header.transport);
    out.push(header.direction);
    out.push(header.family);
    out.push(header.tcp_flags);
    out.push(header.reserved);
    out.extend_from_slice(&header.ifindex.to_le_bytes());
    out.extend_from_slice(&header.src_port.to_le_bytes());
    out.extend_from_slice(&header.dst_port.to_le_bytes());
    out.extend_from_slice(&header.src_addr);
    out.extend_from_slice(&header.dst_addr);
    out.extend_from_slice(&header.seq.to_le_bytes());
    out.extend_from_slice(&header.ack.to_le_bytes());
    out.extend_from_slice(&header.captured_len.to_le_bytes());
    out.extend_from_slice(&header.original_len.to_le_bytes());
    out.extend_from_slice(&header.payload_offset.to_le_bytes());
    out.extend_from_slice(&header.payload_len.to_le_bytes());
    out.extend_from_slice(&header.timestamp_ns.to_le_bytes());
    out.extend_from_slice(&header.cpu.to_le_bytes());
    out.extend_from_slice(&header.reserved2.to_le_bytes());
}

fn scope() -> ScopeIndex {
    let plan = crate::config::scope::ScopePlan {
        services: vec![crate::config::scope::ScopeService {
            service_id: "svc".into(),
            transport: crate::flows::Transport::Tcp,
            interface: "lab0".into(),
            local_address: "10.213.77.1".parse().unwrap(),
            ports: vec![21080],
            inspection_mode: hydra_domain::InspectionMode::Observe,
        }],
    };
    plan.index(&std::collections::HashMap::from([(
        "lab0".to_string(),
        3u32,
    )]))
    .unwrap()
}

#[test]
fn decodes_a_real_abi_record_and_normalizes_the_service_side() {
    let bytes = event(
        3,
        hydra_ebpf_common::TRANSPORT_TCP,
        hydra_ebpf_common::DIRECTION_INGRESS,
        crate::flows::TCP_FLAG_ACK,
        1001,
        b"PING",
        4,
        5_000,
    );
    let record = decode_record(&bytes).expect("decode");
    assert_eq!(record.ifindex, 3);
    assert_eq!(record.payload, b"PING");
    assert_eq!(record.truncated_bytes(), 0);
    assert_eq!(record.cpu, 1);
    let (observation, direction) = normalize(&record, &scope()).expect("normalize");
    assert_eq!(direction, crate::flows::Direction::ClientToServer);
    assert_eq!(observation.service_id, "svc");
    assert_eq!(observation.key.local, "10.213.77.1:21080".parse().unwrap());
    assert_eq!(observation.key.remote, "10.213.77.2:40000".parse().unwrap());
    assert_eq!(&*observation.payload, b"PING");
    assert_eq!(observation.payload_len, 4);
}

#[test]
fn egress_is_normalized_to_server_to_client() {
    let bytes = event(
        3,
        hydra_ebpf_common::TRANSPORT_TCP,
        hydra_ebpf_common::DIRECTION_EGRESS,
        crate::flows::TCP_FLAG_ACK,
        10,
        b"PONG",
        4,
        5_000,
    );
    let record = decode_record(&bytes).unwrap();
    let (observation, direction) = normalize(&record, &scope()).unwrap();
    assert_eq!(direction, crate::flows::Direction::ServerToClient);
    assert_eq!(observation.key.local, "10.213.77.1:21080".parse().unwrap());
}

#[test]
fn inconsistent_or_hostile_records_are_rejected_by_the_abi_decoder() {
    // Wrong length.
    assert!(decode_record(&[0u8; 10]).is_err());
    // Wrong ABI version.
    let mut bytes = event(3, 6, 1, 0, 1, b"x", 1, 1);
    bytes[0] = 9;
    assert!(matches!(
        decode_record(&bytes),
        Err(DecodeError::AbiVersion(9))
    ));
    // Zero ifindex.
    let bytes = event(0, 6, 1, 0, 1, b"x", 1, 1);
    assert!(matches!(
        decode_record(&bytes),
        Err(DecodeError::ZeroIfindex)
    ));
    // Unknown transport.
    let bytes = event(3, 1, 1, 0, 1, b"x", 1, 1);
    assert!(matches!(
        decode_record(&bytes),
        Err(DecodeError::UnknownTransport(1))
    ));
}

#[test]
fn zero_length_udp_is_complete_at_record_level() {
    let bytes = event(3, hydra_ebpf_common::TRANSPORT_UDP, 1, 0, 0, &[], 0, 7);
    let record = decode_record(&bytes).expect("decode");
    assert_eq!(record.captured_len, 0);
    assert_eq!(record.original_len, 20);
    assert_eq!(record.payload_offset, 20);
    assert_eq!(record.original_payload_len(), 0);
    assert_eq!(record.truncated_bytes(), 0);
    // The scope here is TCP-only, so a UDP record is not attributed to it. That
    // is a scope decision, not a capture gap.
    assert!(normalize(&record, &scope()).is_err());
}

#[test]
fn truncated_preview_keeps_the_exact_missing_byte_count() {
    let payload = vec![0x41u8; 128];
    let bytes = event(3, 6, 1, 0, 1, &payload, 2048, 1);
    let record = decode_record(&bytes).unwrap();
    assert_eq!(record.captured_len, 128);
    assert_eq!(record.truncated_bytes(), 2048 - 128);
    let (observation, _) = normalize(&record, &scope()).unwrap();
    assert_eq!(observation.truncated_bytes, 2048 - 128);
    assert_eq!(
        observation.payload.len() + observation.truncated_bytes as usize,
        observation.payload_len as usize
    );
}

#[test]
fn out_of_scope_bytes_are_not_silently_attributed() {
    let mut bytes = event(3, 6, 1, 0, 1, b"x", 1, 1);
    // Move the destination port off the configured scope (offset 14..16).
    bytes[14..16].copy_from_slice(&9999u16.to_le_bytes());
    let record = decode_record(&bytes).unwrap();
    assert!(normalize(&record, &scope()).is_err());
}

#[test]
fn a_scripted_ring_source_drains_in_bounded_batches_and_counts_loss() {
    struct Scripted {
        records: Vec<Vec<u8>>,
    }
    impl RingSource for Scripted {
        fn next(&mut self) -> Result<Option<KernelRecord>, SourceError> {
            if self.records.is_empty() {
                return Ok(None);
            }
            let bytes = self.records.remove(0);
            Ok(Some(decode_record(&bytes).expect("decode")))
        }
        fn counters(&mut self) -> KernelCounters {
            KernelCounters::default()
        }
    }
    let mut source = Scripted {
        records: vec![
            event(3, 6, 1, crate::flows::TCP_FLAG_SYN, 1, &[], 0, 1),
            event(3, 6, 1, crate::flows::TCP_FLAG_ACK, 2, b"PING", 4, 2),
            // A UDP record on a TCP-only scope: accepted by the ABI, rejected by
            // attribution and counted as an unsupported shape.
            event(3, 17, 1, 0, 0, b"x", 1, 3),
        ],
    };
    let mut observations = Vec::new();
    let mut stats = DrainStats::default();
    let report = drain(&mut source, &scope(), 16, &mut observations, &mut stats);
    assert_eq!(report.drained, 3);
    assert_eq!(report.stats.normalized, 2);
    assert_eq!(report.stats.unsupported_shape, 1);
    assert_eq!(report.stats.decode_rejected, 0);
    assert_eq!(observations.len(), 2);
}

#[test]
fn batched_drain_respects_its_bound() {
    struct Endless {
        remaining: usize,
    }
    impl RingSource for Endless {
        fn next(&mut self) -> Result<Option<KernelRecord>, SourceError> {
            if self.remaining == 0 {
                return Ok(None);
            }
            self.remaining -= 1;
            let bytes = event(3, 6, 1, 0, 1, b"x", 1, 1);
            Ok(Some(decode_record(&bytes).unwrap()))
        }
        fn counters(&mut self) -> KernelCounters {
            KernelCounters::default()
        }
    }
    let mut source = Endless { remaining: 100 };
    let mut observations = Vec::new();
    let mut stats = DrainStats::default();
    let report = drain(&mut source, &scope(), 4, &mut observations, &mut stats);
    assert_eq!(report.drained, 4);
    assert_eq!(source.remaining, 96);
}

#[test]
fn a_scope_handle_swap_is_observable_without_restarting_the_drain() {
    let handle = parking_lot_scope::ScopeHandle::default();
    assert!(handle.get().is_empty());
    handle.replace(scope(), 1_000);
    assert!(!handle.get().is_empty());
    assert_eq!(
        handle
            .get()
            .match_packet(
                3,
                crate::flows::Transport::Tcp,
                "10.213.77.2:40000".parse().unwrap(),
                "10.213.77.1:21080".parse().unwrap(),
            )
            .unwrap()
            .service_id,
        "svc"
    );
}

#[test]
fn endpoint_builder_accepts_ipv4_and_rejects_a_nonzero_tail() {
    let mut bytes = ipv4(10, 0, 0, 1);
    assert_eq!(
        build_endpoint(4, &bytes, 80).unwrap(),
        "10.0.0.1:80".parse().unwrap()
    );
    bytes[15] = 1;
    assert!(matches!(
        build_endpoint(4, &bytes, 80),
        Err(DecodeError::UnknownFamily(4))
    ));
    assert!(matches!(
        build_endpoint(5, &bytes, 80),
        Err(DecodeError::UnknownFamily(5))
    ));
}

/// The `COUNTERS` map is append-only, so a snapshot must be bounded by what the
/// loaded object actually exposes: an object built before `ambient_non_ip` was
/// appended has eight slots and must still produce a complete snapshot with that
/// field at zero — never a crash and never a fabricated loss.
#[test]
fn counters_from_an_older_object_read_eight_slots_and_zero_the_ambient_one() {
    let mut read_slots = Vec::new();
    let counters = KernelCounters::from_slots(COUNTER_SLOTS_V1 as u32, |slot| {
        read_slots.push(slot);
        Ok(u64::from(slot) + 100)
    })
    .expect("an ABI v1 object is readable");
    assert_eq!(
        read_slots,
        (0..COUNTER_SLOTS_V1 as u32).collect::<Vec<_>>(),
        "only the slots the object exposes are read"
    );
    assert_eq!(counters.packets, 100);
    assert_eq!(counters.unsupported_shape, 103);
    assert_eq!(counters.payload_read_failures, 107);
    assert_eq!(counters.ambient_non_ip, 0, "an absent slot reads as zero");
    assert_eq!(counters.scope_miss, 102, "ABI v1 slots keep their numbers");
    assert!(
        counters.indicates_loss(),
        "the in-scope slots are non-zero here"
    );

    // The appended slot is read when the object has it.
    let counters = KernelCounters::from_slots(COUNTER_SLOTS as u32, |slot| {
        Ok(if slot == COUNTER_AMBIENT_NON_IP { 9 } else { 0 })
    })
    .expect("a current object is readable");
    assert_eq!(counters.ambient_non_ip, 9);
    assert!(!counters.indicates_loss(), "ambient alone is not loss");
}

#[test]
fn counters_reject_a_short_object_and_a_failed_guaranteed_slot() {
    assert_eq!(
        KernelCounters::from_slots(COUNTER_SLOTS_V1 as u32 - 1, |_| Ok(0)),
        Err(CounterSlotError::TooFewSlots(COUNTER_SLOTS_V1 as u32 - 1))
    );
    let error = KernelCounters::from_slots(COUNTER_SLOTS as u32, |slot| {
        if slot == COUNTER_SCOPE_MISS {
            Err("map read failed".to_owned())
        } else {
            Ok(0)
        }
    })
    .expect_err("a failed guaranteed slot is an error, not a zero");
    assert_eq!(
        error,
        CounterSlotError::Read {
            slot: COUNTER_SCOPE_MISS,
            detail: "map read failed".to_owned()
        }
    );
}
