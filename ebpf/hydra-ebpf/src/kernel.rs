//! Narrow kernel boundary.
//!
//! This is the only place in the kernel crate that performs unsafe operations:
//!
//! * two read-only BPF helper calls used for record identity (`ktime`, CPU id),
//! * the read-only `bpf_skb_load_bytes` (ingress) and `bpf_skb_load_bytes_relative`
//!   (egress) calls, each with a size proven `>= 1`,
//! * one read of the read-only `__sk_buff.ifindex` field,
//! * the panic handler, which is unreachable in a verifier-accepted program.
//!
//! The egress payload retry additionally uses Aya's safe `TcContext::pull_data`
//! wrapper (helper 39). It linearises at most a caller-bounded prefix and never
//! changes packet bytes.
//!
//! The classifier itself (header parsing, bounds checks, scope matching, event
//! building) is safe code in `classify.rs` and is tested on the host.

#![allow(unsafe_code)]

use aya_ebpf::{
    EbpfContext as _, bindings::__sk_buff, bindings::bpf_hdr_start_off::BPF_HDR_START_NET, helpers,
    programs::TcContext,
};

use crate::classify::{PacketReader, ReadError};
use hydra_ebpf_common::MAX_CAPTURE_BYTES;

/// Monotonic kernel time in nanoseconds for the record timestamp.
pub fn now_ns() -> u64 {
    // SAFETY: `bpf_ktime_get_ns` is a read-only helper available to TC programs.
    unsafe { helpers::bpf_ktime_get_ns() }
}


/// CPU that is executing the program.
pub fn cpu_id() -> u32 {
    // SAFETY: `bpf_get_smp_processor_id` is a read-only helper available to TC
    // programs.
    unsafe { helpers::bpf_get_smp_processor_id() }
}

/// Interface index of the TCX attachment.
pub fn ifindex(ctx: &TcContext) -> u32 {
    // SAFETY: the kernel passes a valid `__sk_buff` pointer that stays valid for
    // the duration of the program; `ifindex` is a read-only field permitted for
    // SCHED_CLS programs.
    unsafe { (*ctx.as_ptr().cast::<__sk_buff>()).ifindex }
}

/// [`PacketReader`] over a TC context.
///
/// Ingress reads at the current data pointer, which is the link header. Egress
/// reads relative to the network header (`BPF_HDR_START_NET`), so classification
/// is correct whether or not the link header is materialized at that hook. An
/// egress payload read that lands in page frags is retried once after a bounded
/// `bpf_skb_pull_data` prefix; ingress never pulls.
pub struct TcReader<'a> {
    ctx: &'a TcContext,
    network_header_base: bool,
}

impl<'a> TcReader<'a> {
    /// Wrap a TC context for bounded reads.
    #[must_use]
    pub fn new(ctx: &'a TcContext, network_header_base: bool) -> Self {
        Self {
            ctx,
            network_header_base,
        }
    }
}

impl PacketReader for TcReader<'_> {
    fn packet_len(&self) -> usize {
        self.ctx.len() as usize
    }

    fn read(&self, offset: usize, dst: &mut [u8]) -> Result<usize, ReadError> {
        // Both helpers (26 `bpf_skb_load_bytes`, 68 `bpf_skb_load_bytes_relative`)
        // take the size as `ARG_CONST_SIZE`; the verifier rejects a size whose
        // lower bound could be 0. `dst.len()` is a compile-time constant at the
        // header callsites and a caller-computed `min(avail, cap) >= 1` at the
        // payload callsite; the `size == 0` guard makes `size >= 1` explicit for
        // the verifier on every path. The helper itself validates
        // `offset + size <= packet`, returning an error (never an over-read).
        let size = dst.len();
        if size == 0 {
            return Err(ReadError);
        }
        // The destination is always the ring-slot payload tail (512 bytes) or a
        // fixed-size header array, so any larger size is a caller bug and would
        // fail the helper anyway. The explicit jump bound is also what lets the
        // verifier prove `size <= MAX_CAPTURE_BYTES` after inlining: a select-
        // based `min` higher up can lose precision across stack spills, and the
        // kernel then rejects the whole program (observed on 6.8).
        if size > MAX_CAPTURE_BYTES {
            return Err(ReadError);
        }
        let ret = if self.network_header_base {
            // SAFETY: `bpf_skb_load_bytes_relative` is a read-only TC helper;
            // `size` is proven >= 1 and `dst` is a bounded caller slice.
            unsafe {
                helpers::bpf_skb_load_bytes_relative(
                    self.ctx.as_ptr(),
                    offset as u32,
                    dst.as_mut_ptr().cast(),
                    size as u32,
                    BPF_HDR_START_NET,
                )
            }
        } else {
            // SAFETY: `bpf_skb_load_bytes` is a read-only TC helper; `size` is
            // proven >= 1 and `dst` is a bounded caller slice.
            unsafe {
                helpers::bpf_skb_load_bytes(
                    self.ctx.as_ptr(),
                    offset as u32,
                    dst.as_mut_ptr().cast(),
                    size as u32,
                )
            }
        };
        if ret == 0 { Ok(size) } else { Err(ReadError) }
    }

    fn pull_data(&self, len: usize) -> Result<(), ReadError> {
        // Ingress has no nonlinear payload problem: helper 26 reads page frags.
        // Refuse here as a second line of defence even though `read_payload`
        // already gates the retry on direction.
        if !self.network_header_base {
            return Err(ReadError);
        }
        // `len` is already `min(packet_len, MAX_PULL_BYTES)` from `read_payload`;
        // clamp again so a future caller cannot ask for more than the skb holds.
        // `bpf_skb_pull_data` fails when `len > skb->len`, so this is required for
        // short frag-backed packets, not just a belt-and-braces check.
        let len = len.min(self.packet_len());
        if len == 0 {
            return Err(ReadError);
        }
        // `bpf_skb_pull_data` (helper 39) only makes the first `len` bytes
        // linear/writable; this program never writes packet bytes and returns
        // TCX_NEXT unchanged. The helper may unclone/linearise the skb and
        // therefore invalidates direct packet pointers; this reader only uses
        // offset-based helper loads, so there is no cached pointer to refresh.
        // Aya's safe wrapper performs the only raw helper call.
        self.ctx.pull_data(len as u32).map_err(|_| ReadError)
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // SAFETY: the classifier avoids panicking paths (checked arithmetic and
    // fallible slice access). A reachable panic would be rejected by the
    // verifier, so this branch must not be reachable in a loaded program.
    unsafe { core::hint::unreachable_unchecked() }
}
