//! eBPF map definitions. The exported names and sizes are part of the
//! published kernel/userspace contract consumed by Guard.
//!
//! | name | type | entries | meaning |
//! |---|---|---|---|
//! | `SCOPES` | `Array<[u64; 128]>` | 1 | flat scope table, 32 scopes x 4 words |
//! | `SCOPE_COUNT` | `Array<u32>` | 1 | number of valid scopes, 0..=32 |
//! | `EVENTS` | `RingBuf` | 2 MiB | capture records, 592 bytes each |
//! | `COUNTERS` | `PerCpuArray<u64>` | 9 | per-CPU counters, names in the ABI crate |
//! | `CONFIG` | `Array<u64>` | 1 | runtime capture configuration, slot 0 = capture length bytes |
//!
//! `SCOPES` is one map value rather than 32 entries so a packet performs one
//! table lookup; the match itself is a bounded scan of at most 32 scopes.
//! `COUNTERS` is append-only: slot 8 (`ambient_non_ip`) was added after the
//! eight ABI v1 slots, so an object built from older sources still satisfies
//! every slot a reader requires.

#![allow(unsafe_code)] // Aya map macros emit unsafe(link_section/export_name) attributes.

use aya_ebpf::{
    macros::map,
    maps::{Array, PerCpuArray, RingBuf},
};
use hydra_ebpf_common::{COUNTER_SLOTS, DEFAULT_CAPTURE_BYTES, SCOPE_TABLE_WORDS};

/// Flat table of up to 32 service scopes, four `u64` words each.
#[map]
pub static SCOPES: Array<[u64; SCOPE_TABLE_WORDS]> = Array::with_max_entries(1, 0);

/// Number of valid scopes in [`SCOPES`].
#[map]
pub static SCOPE_COUNT: Array<u32> = Array::with_max_entries(1, 0);

/// Bounded capture ring: 2 MiB, exactly 592-byte records. Sized so the widened
/// ABI v2 preview still holds well over a thousand in-flight events (the v1
/// 1 MiB ring held ~5000 of the 208-byte records; 2 MiB of 592-byte records
/// keeps ~3500), preserving the same burst-absorption margin at 4x payload
/// depth.
#[map]
pub static EVENTS: RingBuf = RingBuf::with_byte_size(2 << 20, 0);

/// Runtime capture configuration. Slot 0 holds the configured capture length
/// in bytes (`u64`); the kernel clamps it into
/// `MIN_CAPTURE_BYTES..=MAX_CAPTURE_BYTES` via
/// [`hydra_ebpf_common::clamp_capture_bytes`]. An absent or zeroed entry means
/// the default 512.
#[map]
pub static CONFIG: Array<u64> = Array::with_max_entries(1, 0);

/// Per-CPU counters; see the counter constants and names in `hydra-ebpf-common`.
#[map]
pub static COUNTERS: PerCpuArray<u64> = PerCpuArray::with_max_entries(COUNTER_SLOTS as u32, 0);
