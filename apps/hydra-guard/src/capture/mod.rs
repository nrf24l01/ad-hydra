//! Kernel record normalization into Guard flow observations.
//!
//! The capture task drains one ring buffer, decodes each record with the shared
//! ABI crate, rejects anything inconsistent, and hands a bounded
//! [`Observation`] to the flow table. This module holds the normalization and
//! the ring-drain loop; it never parses an application protocol and never
//! allocates proportional to the original packet size.
//!
//! The kernel *source* is abstracted behind [`RingSource`] so the drain loop and
//! its cancellation/loss accounting are unit-testable without root, a BPF
//! object or an interface. The Aya/TCX implementation lives behind the `kernel`
//! feature and is the only code allowed to call the kernel.

pub mod kernel;
pub mod mirror_adapter;
pub mod mirroring;
pub mod supervisor;
pub mod task;

use crate::config::scope::ScopeIndex;
use crate::flows::{Direction, FlowKey, Observation, Transport};
use hydra_ebpf_common::{
    COUNTER_AMBIENT_NON_IP, COUNTER_CONFIG_INVALID, COUNTER_PACKETS_SEEN,
    COUNTER_PAYLOAD_READ_FAILED, COUNTER_PREVIEW_TRUNCATED, COUNTER_RESERVE_FAILED,
    COUNTER_SCOPE_MATCHED, COUNTER_SCOPE_MISS, COUNTER_SLOTS, COUNTER_SLOTS_V1,
    COUNTER_UNSUPPORTED_SHAPE,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

/// Bounded preview length from the capture design. The decoder refuses a longer
/// record rather than truncating silently; the kernel never sends one. Widen in
/// lockstep with `hydra_ebpf_common::MAX_CAPTURE_BYTES` (ABI v2, 128 -> 512).
pub const MAX_PREVIEW_BYTES: usize = hydra_ebpf_common::MAX_CAPTURE_BYTES;

/// One decoded ABI record, already validated for internal consistency.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelRecord {
    pub abi_version: u16,
    pub kind: RecordKind,
    pub transport: u8,
    pub direction: u8,
    pub family: u8,
    pub tcp_flags: u8,
    pub ifindex: u32,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub payload_offset: u16,
    pub captured_len: u16,
    pub original_len: u16,
    pub payload: Vec<u8>,
    pub timestamp_ns: u64,
    pub cpu: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordKind {
    Packet,
    /// A shape the kernel classified but could not attribute (non-first IPv4
    /// fragment, malformed header). Counted, never emitted as traffic.
    UnsupportedShape,
}

impl KernelRecord {
    /// Verify the length/offset invariants the ABI guarantees and userspace must
    /// not trust blindly. A record that fails is counted as a decode rejection.
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.abi_version != crate::capture::ABI_VERSION {
            return Err(DecodeError::AbiVersion(self.abi_version));
        }
        if self.ifindex == 0 {
            return Err(DecodeError::ZeroIfindex);
        }
        if self.captured_len as usize != self.payload.len() {
            return Err(DecodeError::CapturedLengthMismatch);
        }
        if self.captured_len as usize > MAX_PREVIEW_BYTES {
            return Err(DecodeError::PreviewTooLarge(self.captured_len));
        }
        if self.original_len < self.captured_len {
            return Err(DecodeError::OriginalShorterThanCaptured);
        }
        if u32::from(self.payload_offset) + u32::from(self.captured_len)
            > u32::from(self.original_len)
        {
            return Err(DecodeError::OffsetOutsideOriginal);
        }
        if self.src.port() == 0 || self.dst.port() == 0 {
            return Err(DecodeError::ZeroPort);
        }
        // The payload must contain exactly the captured prefix; the truncation
        // count is derived, never supplied by the record.
        Ok(())
    }

    /// Bytes of the original transport payload missing from the preview.
    ///
    /// `original_len` is `payload_offset + payload_len` (see the ABI crate), so
    /// truncation is `payload_len - captured_len`. Using `original_len` here
    /// would silently count the IP/transport header as missing payload.
    pub fn truncated_bytes(&self) -> u32 {
        u32::from(self.original_len)
            .saturating_sub(u32::from(self.payload_offset))
            .saturating_sub(u32::from(self.captured_len))
    }

    /// Original transport payload length (never including the header).
    pub fn original_payload_len(&self) -> u32 {
        u32::from(self.original_len).saturating_sub(u32::from(self.payload_offset))
    }

    pub fn transport(&self) -> Option<Transport> {
        match self.transport {
            6 => Some(Transport::Tcp),
            17 => Some(Transport::Udp),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    AbiVersion(u16),
    ZeroIfindex,
    CapturedLengthMismatch,
    PreviewTooLarge(u16),
    OriginalShorterThanCaptured,
    OffsetOutsideOriginal,
    ZeroPort,
    UnknownTransport(u8),
    UnknownDirection(u8),
    UnknownFamily(u8),
    UnsupportedShape,
}

impl DecodeError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AbiVersion(_) => "abi_version_mismatch",
            Self::ZeroIfindex => "zero_ifindex",
            Self::CapturedLengthMismatch => "captured_length_mismatch",
            Self::PreviewTooLarge(_) => "preview_too_large",
            Self::OriginalShorterThanCaptured => "original_shorter_than_captured",
            Self::OffsetOutsideOriginal => "offset_outside_original",
            Self::ZeroPort => "zero_port",
            Self::UnknownTransport(_) => "unknown_transport",
            Self::UnknownDirection(_) => "unknown_direction",
            Self::UnknownFamily(_) => "unknown_family",
            Self::UnsupportedShape => "unsupported_shape",
        }
    }
}

/// ABI version this Guard build understands. Must match
/// `hydra_ebpf_common::ABI_VERSION`; the adapter asserts it at compile time.
pub const ABI_VERSION: u16 = hydra_ebpf_common::ABI_VERSION;

/// The one clock the kernel ABI uses: `CLOCK_MONOTONIC` in nanoseconds.
///
/// `bpf_ktime_get_ns` and this helper are the same clock domain, so idle-expiry
/// comparisons, the scope cutover and the kernel record timestamp all share one
/// timebase. Wall-clock milliseconds are only for wire timestamps and history
/// TTL; they must never be compared with a kernel timestamp.
pub fn monotonic_ns() -> u64 {
    match nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC) {
        Ok(now) => (now.tv_sec().max(0) as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(now.tv_nsec().max(0) as u64),
        // A clock read failure must not fabricate a timestamp; zero means the
        // caller cannot prove any interval, and expiry stays conservative.
        Err(_) => 0,
    }
}

/// Normalize one decoded kernel record to a Guard observation, using the
/// configured scope to choose the service and the local/remote sides.
pub fn normalize(
    record: &KernelRecord,
    scope: &ScopeIndex,
) -> Result<(Observation, Direction), DecodeError> {
    if record.kind == RecordKind::UnsupportedShape {
        return Err(DecodeError::UnsupportedShape);
    }
    record.validate()?;
    let transport = record
        .transport()
        .ok_or(DecodeError::UnknownTransport(record.transport))?;
    let direction = match record.direction {
        1 => Direction::ClientToServer,
        2 => Direction::ServerToClient,
        other => return Err(DecodeError::UnknownDirection(other)),
    };
    let matched = scope
        .match_packet(record.ifindex, transport, record.src, record.dst)
        .ok_or(DecodeError::UnsupportedShape)?;
    let observation = Observation {
        key: FlowKey {
            ifindex: record.ifindex,
            transport,
            local: matched.key.local,
            remote: matched.key.remote,
        },
        direction: matched.direction,
        service_id: matched.service_id,
        tcp_flags: record.tcp_flags,
        seq: record.seq,
        payload: Arc::from(record.payload.as_slice()),
        payload_len: record.original_payload_len(),
        truncated_bytes: record.truncated_bytes(),
        timestamp_ns: record.timestamp_ns,
        opaque: false,
    };
    // The ABI direction and the scope match must agree; a mismatch means the
    // record was attributed to the wrong side, so it is refused rather than
    // flipped.
    if direction != matched.direction {
        return Err(DecodeError::UnknownDirection(record.direction));
    }
    Ok((observation, matched.direction))
}

/// One ring source of decoded records. Implementations must be non-blocking:
/// `next` returns `Ok(None)` when the ring is empty and must not busy-spin.
pub trait RingSource: Send {
    fn next(&mut self) -> Result<Option<KernelRecord>, SourceError>;
    /// Per-CPU kernel counters, used for explicit loss reporting.
    fn counters(&mut self) -> KernelCounters;
}

/// The kernel counter slots, summed across CPUs.
///
/// The slot meanings are the published ABI contract
/// (`hydra_ebpf_common::COUNTER_*`); every slot is mapped explicitly so a
/// scope miss or a payload-read failure cannot be silently folded into another
/// counter. A zero value is only meaningful when the map was actually read.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KernelCounters {
    pub packets: u64,
    pub scope_hits: u64,
    pub scope_miss: u64,
    pub unsupported_shape: u64,
    pub config_invalid: u64,
    pub reserve_failures: u64,
    pub truncations: u64,
    pub payload_read_failures: u64,
    /// Frames rejected before the scope check because they provably cannot match
    /// an IPv4 service scope (ARP, IPv6 ND, ...). Counted and reported, but it is
    /// ambient traffic: it is not in-scope loss and must not force `degraded`.
    /// Zero when the loaded object predates the appended counter slot.
    pub ambient_non_ip: u64,
}

impl KernelCounters {
    /// True when any slot proves the kernel dropped or could not attribute
    /// **in-scope** traffic. A lossy kernel must never be reported as
    /// `complete_for_scope`.
    ///
    /// `ambient_non_ip` is deliberately excluded: an out-of-scope non-IP frame
    /// was never capturable, so counting it as loss would make a live link
    /// permanently degraded. It stays observable in the status loss map.
    pub fn indicates_loss(self) -> bool {
        self.scope_miss > 0
            || self.unsupported_shape > 0
            || self.config_invalid > 0
            || self.reserve_failures > 0
            || self.payload_read_failures > 0
    }

    /// Assemble the counters from `slot_count` readable slots.
    ///
    /// `slot_count` is what the loaded object actually exposes. Slots at or past
    /// it are absent, not failed: the `COUNTERS` map is append-only, so an object
    /// built before a slot was added simply has fewer entries. Those slots read
    /// as zero and never fail the snapshot. An object with fewer slots than
    /// [`COUNTER_SLOTS_V1`] guarantees, or a failed read of a guaranteed slot, is
    /// an error rather than a silent zero.
    pub fn from_slots<F>(slot_count: u32, mut read: F) -> Result<Self, CounterSlotError>
    where
        F: FnMut(u32) -> Result<u64, String>,
    {
        if (slot_count as usize) < COUNTER_SLOTS_V1 {
            return Err(CounterSlotError::TooFewSlots(slot_count));
        }
        let mut totals = [0u64; COUNTER_SLOTS];
        for (slot, value) in totals.iter_mut().enumerate() {
            if slot as u32 >= slot_count {
                break;
            }
            *value = read(slot as u32).map_err(|detail| CounterSlotError::Read {
                slot: slot as u32,
                detail,
            })?;
        }
        Ok(Self {
            packets: totals[COUNTER_PACKETS_SEEN as usize],
            scope_hits: totals[COUNTER_SCOPE_MATCHED as usize],
            scope_miss: totals[COUNTER_SCOPE_MISS as usize],
            unsupported_shape: totals[COUNTER_UNSUPPORTED_SHAPE as usize],
            config_invalid: totals[COUNTER_CONFIG_INVALID as usize],
            reserve_failures: totals[COUNTER_RESERVE_FAILED as usize],
            truncations: totals[COUNTER_PREVIEW_TRUNCATED as usize],
            payload_read_failures: totals[COUNTER_PAYLOAD_READ_FAILED as usize],
            ambient_non_ip: totals[COUNTER_AMBIENT_NON_IP as usize],
        })
    }
}

/// Why a bounded counter snapshot could not be assembled.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CounterSlotError {
    /// The loaded object exposes fewer slots than ABI v1 guarantees.
    TooFewSlots(u32),
    /// A guaranteed slot could not be read.
    Read { slot: u32, detail: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceError {
    pub code: &'static str,
    pub message: String,
}

impl SourceError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Bounded loss accounting emitted alongside normalization failures.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DrainStats {
    pub records: u64,
    pub normalized: u64,
    pub decode_rejected: u64,
    pub unsupported_shape: u64,
    /// Records whose capture timestamp predates the retained scope cutover
    /// history. They are counted as loss, never normalised with a newer scope.
    pub stale_scope: u64,
    pub batches: u64,
}

/// Outcome of one drain pass.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DrainReport {
    pub drained: usize,
    pub stats: DrainStats,
    pub source_error: Option<&'static str>,
}

/// Drain at most `max_records` records from a ring source without awaiting and
/// without spinning. Every normalized observation is appended to `out` in ring
/// order; the caller applies it to the flow table and publishes the events.
pub fn drain(
    source: &mut dyn RingSource,
    scope: &ScopeIndex,
    max_records: usize,
    out: &mut Vec<Observation>,
    stats: &mut DrainStats,
) -> DrainReport {
    let mut drained = 0usize;
    let mut source_error = None;
    while drained < max_records {
        match source.next() {
            Ok(Some(record)) => {
                drained += 1;
                stats.records = stats.records.saturating_add(1);
                match normalize(&record, scope) {
                    Ok((observation, _)) => {
                        out.push(observation);
                        stats.normalized = stats.normalized.saturating_add(1);
                    }
                    Err(DecodeError::UnsupportedShape) => {
                        stats.unsupported_shape = stats.unsupported_shape.saturating_add(1);
                    }
                    Err(_) => {
                        stats.decode_rejected = stats.decode_rejected.saturating_add(1);
                    }
                }
            }
            Ok(None) => break,
            Err(error) => {
                stats.decode_rejected = stats.decode_rejected.saturating_add(1);
                source_error = Some(error.code);
                break;
            }
        }
    }
    if drained > 0 {
        stats.batches = stats.batches.saturating_add(1);
    }
    DrainReport {
        drained,
        stats: *stats,
        source_error,
    }
}

/// A read-only, atomically replaceable scope index with a cutover timebase.
///
/// Applying a new snapshot swaps the index; the drain loop never blocks on the
/// control plane and never observes a half-written scope. Because a ring record
/// was captured under the kernel scope active at its own `timestamp_ns`, the
/// handle keeps the immediately previous index and the cutover instant, so a
/// record queued across an apply is normalised with the scope that actually
/// selected it. A record older than the retained history resolves to `None` and
/// is counted as loss, never silently relabelled to the new service.
pub mod parking_lot_scope {
    use super::ScopeIndex;
    use std::sync::{Arc, RwLock};

    struct Snapshot {
        current: Arc<ScopeIndex>,
        since_ns: u64,
        previous: Option<(Arc<ScopeIndex>, u64)>,
    }

    pub struct ScopeHandle {
        inner: RwLock<Snapshot>,
    }

    impl Default for ScopeHandle {
        fn default() -> Self {
            Self::new(ScopeIndex::default(), 0)
        }
    }

    impl ScopeHandle {
        pub fn new(index: ScopeIndex, since_ns: u64) -> Self {
            Self {
                inner: RwLock::new(Snapshot {
                    current: Arc::new(index),
                    since_ns,
                    previous: None,
                }),
            }
        }

        /// The current index, for status/telemetry that has no packet timestamp.
        pub fn get(&self) -> Arc<ScopeIndex> {
            self.inner
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .current
                .clone()
        }

        /// The index that was active at `ts_ns`, or `None` when the record
        /// predates the retained cutover history.
        pub fn index_at(&self, ts_ns: u64) -> Option<Arc<ScopeIndex>> {
            let snapshot = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if ts_ns >= snapshot.since_ns {
                return Some(snapshot.current.clone());
            }
            if let Some((previous, previous_since)) = &snapshot.previous
                && ts_ns >= *previous_since
            {
                return Some(previous.clone());
            }
            None
        }

        /// Publish a new index effective at `since_ns`. The previous index is
        /// retained as the one-step cutover history.
        pub fn replace(&self, index: ScopeIndex, since_ns: u64) {
            let mut snapshot = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let old = std::mem::replace(
                &mut *snapshot,
                Snapshot {
                    current: Arc::new(index),
                    since_ns,
                    previous: None,
                },
            );
            snapshot.previous = Some((old.current, old.since_ns));
        }
    }
}

#[cfg(test)]
pub mod testing;

#[cfg(test)]
mod tests;

/// Build a socket address from ABI primitive fields. IPv4 is stored in the low
/// four bytes of the 16-byte field; IPv6 uses the full field.
pub fn build_endpoint(
    family: u8,
    address: &[u8; 16],
    port: u16,
) -> Result<SocketAddr, DecodeError> {
    match family {
        4 => {
            let v4 = Ipv4Addr::new(address[0], address[1], address[2], address[3]);
            if address[4..].iter().any(|byte| *byte != 0) {
                return Err(DecodeError::UnknownFamily(4));
            }
            Ok(SocketAddr::new(IpAddr::V4(v4), port))
        }
        6 => Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(*address)), port)),
        other => Err(DecodeError::UnknownFamily(other)),
    }
}
