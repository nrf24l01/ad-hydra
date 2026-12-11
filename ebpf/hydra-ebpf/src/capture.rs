//! Per-packet capture pipeline shared by the ingress and egress programs.
//!
//! Observation only: the entry points return the non-terminating `TCX_NEXT`
//! action unconditionally, no map is written except the bounded counters and the
//! ring, and no verdict exists in this object.

use aya_ebpf::programs::TcContext;
use hydra_ebpf_common::{
    COUNTER_CONFIG_INVALID, COUNTER_PACKETS_SEEN, COUNTER_PAYLOAD_READ_FAILED,
    COUNTER_PREVIEW_TRUNCATED, COUNTER_RESERVE_FAILED, COUNTER_SCOPE_MATCHED, COUNTER_SCOPE_MISS,
    COUNTER_UNSUPPORTED_SHAPE, DIRECTION_INGRESS, HEADER_SIZE, MAX_CAPTURE_BYTES, MAX_SCOPES,
};

/// Zero payload tail for clearing a fresh ring reservation with one
/// constant-size copy (a dynamic memset would not be verifier-friendly).

const ZERO_PAYLOAD_TAIL: [u8; MAX_CAPTURE_BYTES] = [0; MAX_CAPTURE_BYTES];

use crate::classify;
use crate::kernel::{self, TcReader};
use crate::maps::{CONFIG, COUNTERS, EVENTS, SCOPE_COUNT, SCOPES};
use hydra_ebpf_common::{CONFIG_CAPTURE_BYTES, DEFAULT_CAPTURE_BYTES, clamp_capture_bytes};

fn bump(slot: u32) {
    if let Some(value) = COUNTERS.get(slot) {
        let next = value.wrapping_add(1);
        let _ = COUNTERS.set(slot, &next, 0);
    }
}

/// The configured capture length, clamped into the published window.
///
/// A missing entry means the default; a present value is clamped, never
/// rejected, so a bad operator value cannot disable capture or widen the read.
///
/// `#[inline(never)]` is load-bearing: LLVM must not prove the read-side size
/// guard in `TcReader::read` dead. When it can, the kernel verifier — which
/// loses a spilled scalar's refined range across the record-fill bpf2bpf
/// boundary — rejects the whole program for an unbounded helper size
/// (`size=65535 > mem_size=592`, kernel 6.8). An opaque call result keeps the
/// guard alive and the helper size verifiable. The same opaque call makes LLVM
/// lower the record fill into a `bpf_loop` helper call, which is why 0xEE is
/// on the approved helper list in `scripts/build-ebpf.sh`.
#[inline(never)]
fn capture_len() -> usize {
    let raw = CONFIG
        .get(CONFIG_CAPTURE_BYTES)
        .copied()
        .unwrap_or(DEFAULT_CAPTURE_BYTES as u64);
    clamp_capture_bytes(raw)
}

fn scope_count() -> Option<u32> {
    let count = *SCOPE_COUNT.get(0)?;
    if count as usize > MAX_SCOPES {
        None
    } else {
        Some(count)
    }
}

/// Observe one packet and, for a matching service scope, enqueue one bounded
/// capture record.
///
/// Every failure increments a specific counter and returns without emitting a
/// record; the caller still returns the non-terminating `TCX_NEXT` action, so
/// the original packet is untouched.
pub fn observe(ctx: &TcContext, direction: u8) {
    bump(COUNTER_PACKETS_SEEN);

    let count = match scope_count() {
        Some(count) => count,
        None => {
            bump(COUNTER_CONFIG_INVALID);
            return;
        }
    };
    if count == 0 {
        bump(COUNTER_SCOPE_MISS);
        return;
    }
    let Some(table) = SCOPES.get(0) else {
        bump(COUNTER_CONFIG_INVALID);
        return;
    };

    let reader = TcReader::new(ctx, direction != DIRECTION_INGRESS);
    let packet = match classify::classify(&reader, direction) {
        Ok(packet) => packet,
        Err(error) => {
            // Bounded counters only: a frame that provably cannot match an IPv4
            // scope (non-IPv4 ethertype, non-IPv4 version) is ambient traffic
            // and is counted separately, so it never reads as in-scope capture
            // loss. Every other failure stays `unsupported_shape` and is
            // severity-driving userspace-side (fail closed).
            bump(error.failure_counter());
            return;
        }
    };
    let ifindex = kernel::ifindex(ctx);
    if ifindex == 0 {
        // The frame is IPv4-shaped but cannot be attributed to an interface, so
        // the scope cannot be decided: in-scope loss (fail closed), never
        // ambient.
        bump(COUNTER_UNSUPPORTED_SHAPE);
        return;
    }

    let key = classify::scope_key(&packet, direction, ifindex);
    if !classify::scope_table_contains(table, count, &key) {
        bump(COUNTER_SCOPE_MISS);
        return;
    }
    bump(COUNTER_SCOPE_MATCHED);

    // Reserve the record first and use its payload tail as the read buffer: a
    // 592-byte record cannot exist on the 512-byte BPF stack, and ring memory
    // is verifier-tracked destination memory, so no per-CPU staging map is
    // needed. A failed reserve is explicit capture loss.
    let Some(mut entry) = EVENTS.reserve_bytes(hydra_ebpf_common::EVENT_SIZE, 0) else {
        bump(COUNTER_RESERVE_FAILED);
        return;
    };
    let slot: &mut [u8] = &mut *entry;
    // Reserved ring memory may hold stale bytes from a previous record. Clear
    // the whole payload tail so the record is zero beyond `captured` regardless
    // of what read_payload writes. LLVM lowers this constant-size fill into a
    // `bpf_loop` helper call (approved in scripts/build-ebpf.sh); the kernel
    // verifier bounds it by the loop-iteration argument.
    slot[HEADER_SIZE..hydra_ebpf_common::EVENT_SIZE]
        .copy_from_slice(&ZERO_PAYLOAD_TAIL);
    let capture_len = capture_len();
    // The read size is the validated `want = min(payload_len, capture_len)`,
    // computed inside `read_payload` after its own zero-length branch. This keeps
    // the emitted helper size provably >= 1 and avoids the L2-inclusive
    // `packet_len` estimate that broke egress short-payload reads (B4).
    // The opaque `capture_len()` call keeps the read-side size guard in
    // `TcReader::read` alive: the kernel verifier does not carry a spilled
    // scalar's refined range across the record-fill boundary above, so the
    // guard — not the pre-call clamp — is what proves the helper size bounded
    // (BPF_PROG_LOAD was rejected with `size=65535 > mem_size=592` on 6.8).
    //
    // Egress payloads can live in page frags, so a failed egress read is retried
    // once after a bounded `bpf_skb_pull_data` prefix (B6). Ingress never pulls.
    // A failed pull or retry still returns here and is counted as
    // `payload_read_failed`: the event is lost explicitly, never silently, and
    // the half-written reservation is discarded.
    let captured = match classify::read_payload(
        &reader,
        &packet,
        direction,
        capture_len,
        &mut slot[HEADER_SIZE..hydra_ebpf_common::EVENT_SIZE],
    ) {
        Ok(captured) => captured,
        Err(_) => {
            entry.discard(0);
            bump(COUNTER_PAYLOAD_READ_FAILED);
            return;
        }
    };
    let truncated = captured < usize::from(packet.payload_len);

    // Stamp the 80-byte header in front of the already-placed payload.
    classify::write_event(
        slot,
        &packet,
        direction,
        ifindex,
        kernel::now_ns(),
        kernel::cpu_id(),
        capture_len,
        captured,
    );
    entry.submit(0);
    // Count only records that actually reached the ring, so the name is
    // truthful: a truncated record dropped by a failed reserve appears in
    // `reserve_failed`, not here.
    if truncated {
        bump(COUNTER_PREVIEW_TRUNCATED);
    }
}
