//! Bounded decoded-record encoder (Core's `hydra_zstd` scalar function).
//!
//! Core stores one decoded traffic record per row, capped at 64 KiB. The generic
//! `encode_at_level` builds a fresh zstd stream encoder per call, which was measured to
//! allocate up to **262 144 B per record** for high-entropy content — twice musl's 128 KiB
//! mmap threshold, so every record cost an `mmap` + fresh page faults + kernel zeroing +
//! `munmap`. A per-connection reusable context drops that to 65 824 B in one allocation,
//! which stays inside the heap.
//!
//! These tests pin the contract that makes the reuse safe:
//!
//! * frames written by the reusable encoder still decode with the existing bounded
//!   `decode()` (no decoder change, no compatibility break);
//! * frames written by the old per-call encoder still decode (old data keeps working);
//! * the integrity checksum that the old encoder included is still present;
//! * the 64 KiB record cap and the bounded decode budget are unchanged.

use hydra_compression::{RECORD_WINDOW_LOG, RecordEncoder, decode, encode_at_level};

const RECORD_CAP: usize = 65_536;

fn record(seed: u64, len: usize) -> Vec<u8> {
    let mut value = vec![0u8; len];
    let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ seed;
    for byte in value.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *byte = x as u8;
    }
    value
}

/// zstd frame header: magic(4) + frame_header_descriptor(1). Bit 2 is the content checksum.
fn frame_header(frame: &[u8]) -> (bool, bool, u32) {
    let descriptor = frame[4];
    let checksum = descriptor & 0x04 != 0;
    let single_segment = descriptor & 0x20 != 0;
    let window = if single_segment {
        0
    } else {
        let exponent = (frame[5] >> 3) as u32;
        let mantissa = (frame[5] & 7) as u64;
        let base = 1u64 << (10 + exponent);
        (base + base / 8 * mantissa) as u32
    };
    (checksum, single_segment, window)
}

#[test]
fn a_reused_encoder_round_trips_through_the_existing_bounded_decoder() {
    let mut encoder = RecordEncoder::new();
    for seed in 0..8 {
        let input = record(seed, RECORD_CAP);
        let frame = encoder.encode(&input).expect("encode");
        let decoded = decode(&frame, RECORD_CAP).expect("existing decoder accepts the frame");
        assert_eq!(decoded, input, "record {seed} must round-trip byte-exactly");
    }
}

#[test]
fn a_reused_encoder_keeps_the_integrity_checksum() {
    let mut encoder = RecordEncoder::new();
    let frame = encoder.encode(&record(1, 4096)).expect("encode");
    let (checksum, _, _) = frame_header(&frame);
    assert!(
        checksum,
        "the stored record must keep its content checksum; the generic bulk API drops it"
    );
}

#[test]
fn a_reused_encoder_declares_the_documented_window() {
    let mut encoder = RecordEncoder::new();
    // Incompressible input keeps the window honest: zstd shrinks it for compressible data.
    let frame = encoder.encode(&record(2, RECORD_CAP)).expect("encode");
    let (_, single_segment, window) = frame_header(&frame);
    if single_segment {
        // A single-segment frame carries its content size instead of a window
        // descriptor; that is valid and the bounded decoder accepts it.
        assert!(decode(&frame, RECORD_CAP).is_ok());
    } else {
        assert!(
            window <= 1 << RECORD_WINDOW_LOG,
            "declared window {window} must not exceed 1<<{RECORD_WINDOW_LOG}"
        );
    }
}

#[test]
fn frames_from_the_old_per_call_encoder_still_decode() {
    // Existing databases were written by `encode_at_level` at level 3 with an 8 MiB
    // window and a checksum. That path is unchanged and must stay readable.
    let input = record(3, RECORD_CAP);
    let old = encode_at_level(&input, 3).expect("legacy encode");
    let (checksum, _, window) = frame_header(&old);
    assert!(checksum, "legacy frames carried a checksum");
    assert_eq!(
        window,
        1 << 23,
        "legacy frames declare the 8 MiB history window"
    );
    assert_eq!(
        decode(&old, RECORD_CAP).expect("legacy frame decodes"),
        input
    );
}

#[test]
fn the_reused_encoder_keeps_the_record_cap_and_rejects_oversize_input() {
    let mut encoder = RecordEncoder::new();
    assert!(encoder.encode(&record(4, RECORD_CAP)).is_ok());
    assert!(
        encoder.encode(&record(5, RECORD_CAP + 1)).is_err(),
        "a record above the 64 KiB cap must be refused, not silently truncated"
    );
    // A refused call must not wedge the context for later records.
    assert!(
        encoder.encode(&record(6, 1024)).is_ok(),
        "the context must stay usable after a refused input"
    );
}

#[test]
fn decoding_remains_bounded_for_a_corrupt_frame() {
    let mut encoder = RecordEncoder::new();
    let frame = encoder.encode(&record(7, RECORD_CAP)).expect("encode");
    let mut corrupt = frame.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0xff;
    assert!(
        decode(&corrupt, RECORD_CAP).is_err(),
        "a corrupted frame must fail the checksum, not decode silently"
    );
}
