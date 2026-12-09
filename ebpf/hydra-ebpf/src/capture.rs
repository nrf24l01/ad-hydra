//! Per-packet capture pipeline shared by the ingress and egress programs.
//!
//! Observation only: the entry points return the non-terminating `TCX_NEXT`
//! action unconditionally, no map is written except the bounded counters and the
//! ring, and no verdict exists in this object.

use aya_ebpf::programs::TcContext;
use hydra_ebpf_common::{
    COUNTER_CONFIG_INVALID, COUNTER_PACKETS_SEEN, COUNTER_PAYLOAD_READ_FAILED,
    COUNTER_PREVIEW_TRUNCATED, COUNTER_RESERVE_FAILED, COUNTER_SCOPE_MATCHED, COUNTER_SCOPE_MISS,
    COUNTER_UNSUPPORTED_SHAPE, CaptureEvent, DIRECTION_INGRESS, MAX_CAPTURE_BYTES, MAX_SCOPES,
};

use crate::classify;
use crate::kernel::{self, TcReader};
use crate::maps::{COUNTERS, EVENTS, SCOPE_COUNT, SCOPES};

fn bump(slot: u32) {
    if let Some(value) = COUNTERS.get(slot) {
        let next = value.wrapping_add(1);
        let _ = COUNTERS.set(slot, &next, 0);
    }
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

    let mut payload = [0u8; MAX_CAPTURE_BYTES];
    // The read size is the validated `want = min(payload_len, MAX_CAPTURE_BYTES)`,
    // computed inside `read_payload` after its own zero-length branch. This keeps
    // the emitted helper size provably >= 1 and avoids the L2-inclusive
    // `packet_len` estimate that broke egress short-payload reads (B4).
    //
    // Egress payloads can live in page frags, so a failed egress read is retried
    // once after a bounded `bpf_skb_pull_data` prefix (B6). Ingress never pulls.
    // A failed pull or retry still returns here and is counted as
    // `payload_read_failed`: the event is lost explicitly, never silently.
    let captured = match classify::read_payload(&reader, &packet, direction, &mut payload) {
        Ok(captured) => captured,
        Err(_) => {
            bump(COUNTER_PAYLOAD_READ_FAILED);
            return;
        }
    };

    let event = classify::build_event(
        &packet,
        direction,
        ifindex,
        kernel::now_ns(),
        kernel::cpu_id(),
        &payload,
        captured,
    );
    let truncated = captured < usize::from(packet.payload_len);

    if let Some(mut entry) = EVENTS.reserve::<CaptureEvent>(0) {
        entry.write(event);
        entry.submit(0);
        // Count only records that actually reached the ring, so the name is
        // truthful: a truncated record dropped by a failed reserve appears in
        // `reserve_failed`, not here.
        if truncated {
            bump(COUNTER_PREVIEW_TRUNCATED);
        }
    } else {
        bump(COUNTER_RESERVE_FAILED);
    }
}
