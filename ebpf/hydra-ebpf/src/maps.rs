//! eBPF map definitions. The exported names and sizes are part of the
//! published kernel/userspace contract consumed by Guard.
//!
//! | name | type | entries | meaning |
//! |---|---|---|---|
//! | `SCOPES` | `Array<[u64; 128]>` | 1 | flat scope table, 32 scopes x 4 words |
//! | `SCOPE_COUNT` | `Array<u32>` | 1 | number of valid scopes, 0..=32 |
//! | `EVENTS` | `RingBuf` | 1 MiB | capture records, 208 bytes each |
//! | `COUNTERS` | `PerCpuArray<u64>` | 9 | per-CPU counters, names in the ABI crate |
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
use hydra_ebpf_common::{COUNTER_SLOTS, SCOPE_TABLE_WORDS};

/// Flat table of up to 32 service scopes, four `u64` words each.
#[map]
pub static SCOPES: Array<[u64; SCOPE_TABLE_WORDS]> = Array::with_max_entries(1, 0);

/// Number of valid scopes in [`SCOPES`].
#[map]
pub static SCOPE_COUNT: Array<u32> = Array::with_max_entries(1, 0);

/// Bounded capture ring: 1 MiB, exactly 208-byte records.
#[map]
pub static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

/// Per-CPU counters; see the counter constants and names in `hydra-ebpf-common`.
#[map]
pub static COUNTERS: PerCpuArray<u64> = PerCpuArray::with_max_entries(COUNTER_SLOTS as u32, 0);
