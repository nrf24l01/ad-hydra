//! Versioned kernel/userspace ABI for the Hydra Guard capture plane.
//!
//! This crate is the single definition of the eBPF ring-buffer record and the
//! service-scope map value shared by `ebpf/hydra-ebpf` (kernel) and Guard
//! userspace. It is `no_std`, has zero dependencies and forbids `unsafe` code;
//! it never implements Aya's `Pod` trait and never offers a byte-cast decode.
//!
//! # Wire contract (ABI version 1)
//!
//! Every multi-byte integer is **little-endian** on the wire. Aya implements
//! the kernel side for the `bpfel-unknown-none` target, which is little-endian,
//! so the kernel writes native field values into the `#[repr(C)]` record. The
//! userspace decoder reads primitives explicitly with `from_le_bytes` and is
//! therefore independent of the host's alignment and endianness.
//!
//! `CaptureHeader` is 80 bytes with alignment 8. Field offsets are asserted by
//! tests; the declaration order below is the wire order.
//!
//! | offset | size | field |
//! |---|---|---|
//! | 0 | 2 | `abi_version` |
//! | 2 | 1 | `kind` |
//! | 3 | 1 | `transport` |
//! | 4 | 1 | `direction` |
//! | 5 | 1 | `family` |
//! | 6 | 1 | `tcp_flags` |
//! | 7 | 1 | `reserved` (zero) |
//! | 8 | 4 | `ifindex` |
//! | 12 | 2 | `src_port` |
//! | 14 | 2 | `dst_port` |
//! | 16 | 16 | `src_addr` |
//! | 32 | 16 | `dst_addr` |
//! | 48 | 4 | `seq` |
//! | 52 | 4 | `ack` |
//! | 56 | 2 | `captured_len` |
//! | 58 | 2 | `original_len` |
//! | 60 | 2 | `payload_offset` |
//! | 62 | 2 | `payload_len` |
//! | 64 | 8 | `timestamp_ns` |
//! | 72 | 4 | `cpu` |
//! | 76 | 4 | `reserved2` (zero) |
//!
//! `CaptureEvent` appends `bytes: [u8; 128]` and is exactly 208 bytes with
//! alignment 8. A ring-buffer record is always exactly 208 bytes.
//!
//! # Length semantics
//!
//! `payload_offset` and `original_len` are measured from the **start of the
//! IPv4 header**, not from the start of the link-layer frame. This makes the
//! record independent of Ethernet/VLAN framing and keeps the approved
//! truncation rule exact:
//!
//! * `payload_offset` = IPv4 header length + transport header length.
//! * `payload_len` = original transport payload length (the full datagram for
//!   UDP; the usable TCP payload for TCP).
//! * `original_len` = `payload_offset + payload_len`, i.e. the offset one past
//!   the last original payload byte.
//! * `captured_len` = number of payload bytes copied into `bytes`, at most
//!   [`MAX_CAPTURE_BYTES`] and never more than `payload_len`.
//! * A record is truncated exactly when `captured_len < payload_len`, which is
//!   equivalent to `payload_offset + captured_len < original_len`.
//! * A zero-length UDP datagram has `payload_len == 0`,
//!   `captured_len == 0` and `original_len == payload_offset`; it is
//!   **complete**, not a gap. Zero captured bytes with a non-zero
//!   `payload_len` is truncation.
//!
//! A truncated preview is an explicit partial observation. It must never be
//! used to produce a definitive negative result for bytes that were not
//! inspected.
//!
//! # Scope value
//!
//! [`scope_words`] is the one encoder for a service scope and is used by the
//! kernel matcher as well. The `SCOPES` map value is a flat
//! `[u64; SCOPE_TABLE_WORDS]` array holding at most [`MAX_SCOPES`] scopes of
//! [`SCOPE_WORDS`] words each, in use order; `SCOPE_COUNT` holds the number of
//! valid scopes. Unused words are zero.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod codec;
pub mod scope;

pub use codec::decode;
pub use scope::{
    ScopeError, ScopeKey, decode_scope_words, encode_scope_table, scope_matches, scope_words,
    validate_scope,
};

/// Version of this kernel/userspace ABI.
pub const ABI_VERSION: u16 = 2;

/// Maximum number of service scopes in the `SCOPES` map.
pub const MAX_SCOPES: usize = 32;

/// Words per encoded service scope.
pub const SCOPE_WORDS: usize = 4;

/// Total `u64` words in the `SCOPES` map value.
pub const SCOPE_TABLE_WORDS: usize = MAX_SCOPES * SCOPE_WORDS;

/// Maximum number of payload bytes captured per record (ABI v2).
pub const MAX_CAPTURE_BYTES: usize = 512;

/// Minimum configurable capture length. The kernel clamps the `CONFIG` entry
/// into `MIN_CAPTURE_BYTES..=MAX_CAPTURE_BYTES`, so a record never carries
/// fewer than 64 meaningful payload bytes when capture is enabled.
pub const MIN_CAPTURE_BYTES: usize = 64;

/// Capture length used when the `CONFIG` map entry is absent. Equal to
/// [`MAX_CAPTURE_BYTES`]; lowering it is an operator decision, never a default.
pub const DEFAULT_CAPTURE_BYTES: usize = MAX_CAPTURE_BYTES;

/// `CONFIG` map slot holding the configured capture length as a `u64` byte
/// count. The kernel clamps it with [`clamp_capture_bytes`]; userspace must
/// apply the same function so both sides agree on what one record can hold.
pub const CONFIG_CAPTURE_BYTES: u32 = 0;

/// Clamp a configured capture length into the published window.
///
/// Missing (`None`) configuration is the caller's default; a present value is
/// clamped, never rejected, so a bad operator value cannot disable capture.
///
/// The lower bound is applied **last** and via an explicit comparison rather
/// than `usize::clamp`: LLVM otherwise computes `min(raw, MAX)` before the
/// `raw >= MIN` guard and stores the copy, so the object-level B3 check (see
/// `scripts/check-ebpf-b3.py`) cannot connect the guard's refinement to the
/// stored register through the CFG merge. With the guard-last shape the
/// `jgt MIN-1` taken branch refines the very register that is stored, and the
/// read size's lower bound stays provably >= 1.
#[inline(always)]
#[must_use]
// `manual_clamp` is deliberate: `usize::clamp` lets LLVM compute `min(raw, MAX)`
// before the lower-bound guard, which severs the verifier refinement chain this
// shape exists to preserve (see the doc comment above and check-ebpf-b3.py).
#[allow(clippy::manual_clamp)]
pub fn clamp_capture_bytes(raw: u64) -> usize {
    let mut len = usize::try_from(raw).unwrap_or(MAX_CAPTURE_BYTES);
    if len > MAX_CAPTURE_BYTES {
        len = MAX_CAPTURE_BYTES;
    }
    if len < MIN_CAPTURE_BYTES {
        len = MIN_CAPTURE_BYTES;
    }
    len
}

/// Wire size of [`CaptureHeader`].
pub const HEADER_SIZE: usize = 80;

/// Wire size of [`CaptureEvent`].
pub const EVENT_SIZE: usize = HEADER_SIZE + MAX_CAPTURE_BYTES;

/// `kind` value for a capture record.
pub const KIND_CAPTURE: u8 = 1;

/// IP protocol number for TCP.
pub const TRANSPORT_TCP: u8 = 6;

/// IP protocol number for UDP.
pub const TRANSPORT_UDP: u8 = 17;

/// Direction value for traffic entering the observed interface.
pub const DIRECTION_INGRESS: u8 = 1;

/// Direction value for traffic leaving the observed interface.
pub const DIRECTION_EGRESS: u8 = 2;

/// Address family value for IPv4.
pub const FAMILY_IPV4: u8 = 4;

/// Address family value for IPv6.
///
/// ABI v1 can decode this value, but the first Guard topology does not capture
/// IPv6 and the kernel program does not emit it.
pub const FAMILY_IPV6: u8 = 6;

/// Number of entries in the per-CPU `COUNTERS` map.
///
/// **Append-only.** Slots are added at the end and existing slot numbers never
/// change, so a newer userspace can read an older object (the added slots are
/// simply absent) and an older userspace can read a newer object (it ignores
/// the trailing slots). Adding a slot is therefore not an `ABI_VERSION` change:
/// the record wire format is unchanged. [`COUNTER_SLOTS_V1`] is the number of
/// slots every ABI v1 object is guaranteed to expose.
pub const COUNTER_SLOTS: usize = 9;

/// Counter slots guaranteed by ABI v1. A loaded object that exposes fewer
/// slots than this is not an object this build can read.
pub const COUNTER_SLOTS_V1: usize = 8;

/// Packets seen by either TC program, before scope or shape checks.
pub const COUNTER_PACKETS_SEEN: u32 = 0;
/// Packets matching a configured service scope (capture attempted).
pub const COUNTER_SCOPE_MATCHED: u32 = 1;
/// Well-formed supported packets that matched no configured scope.
pub const COUNTER_SCOPE_MISS: u32 = 2;
/// Packets rejected by bounded classification (not IPv4, fragment, non-TCP/UDP,
/// malformed or short headers). No record is emitted.
///
/// Only **in-scope-relevant** shapes are counted here: a frame that is IPv4
/// shaped (or unreadable/truncated, so scope attribution is impossible) and
/// could therefore have matched a configured IPv4 service scope. These are
/// capture loss.
pub const COUNTER_UNSUPPORTED_SHAPE: u32 = 3;
/// Scope configuration is missing or invalid (`SCOPE_COUNT > MAX_SCOPES` or the
/// `SCOPES` value is unavailable). No record is emitted.
pub const COUNTER_CONFIG_INVALID: u32 = 4;
/// Ring-buffer reservation failed; only that record was dropped.
pub const COUNTER_RESERVE_FAILED: u32 = 5;
/// Records whose captured preview is shorter than the original payload.
pub const COUNTER_PREVIEW_TRUNCATED: u32 = 6;
/// The payload read helper failed; no record was emitted for that packet.
pub const COUNTER_PAYLOAD_READ_FAILED: u32 = 7;
/// Frames rejected before the scope check because they provably cannot match
/// any configured IPv4 service scope: a non-IPv4 link-layer ethertype
/// (ARP, IPv6 ND, LLDP, ...) or a non-IPv4 IP version. Ambient traffic on a
/// live link, not in-scope capture loss.
///
/// Appended after the ABI v1 slots (see [`COUNTER_SLOTS`]).
pub const COUNTER_AMBIENT_NON_IP: u32 = 8;

/// Stable diagnostic names for the per-CPU counter slots.
pub const COUNTER_NAMES: [&str; COUNTER_SLOTS] = [
    "packets_seen",
    "scope_matched",
    "scope_miss",
    "unsupported_shape",
    "config_invalid",
    "reserve_failed",
    "preview_truncated",
    "payload_read_failed",
    "ambient_non_ip",
];

/// Fixed wire header of one capture record.
///
/// The layout is `#[repr(C)]` with no implicit padding: the kernel writes this
/// struct directly into a ring-buffer reservation. Userspace must decode the
/// bytes with [`decode`] instead of casting or transmuting them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CaptureHeader {
    /// ABI version; must equal [`ABI_VERSION`].
    pub abi_version: u16,
    /// Record kind; [`KIND_CAPTURE`] in ABI v1.
    pub kind: u8,
    /// IP protocol number ([`TRANSPORT_TCP`] or [`TRANSPORT_UDP`]).
    pub transport: u8,
    /// [`DIRECTION_INGRESS`] or [`DIRECTION_EGRESS`].
    pub direction: u8,
    /// Address family ([`FAMILY_IPV4`]; [`FAMILY_IPV6`] is decodable only).
    pub family: u8,
    /// TCP flags byte; zero for UDP.
    pub tcp_flags: u8,
    /// Reserved; must be zero.
    pub reserved: u8,
    /// Interface index the TCX link is attached to.
    pub ifindex: u32,
    /// Packet source port (zero is rejected).
    pub src_port: u16,
    /// Packet destination port (zero is rejected).
    pub dst_port: u16,
    /// Packet source address; IPv4 occupies the first four bytes and the tail
    /// must be zero.
    pub src_addr: [u8; 16],
    /// Packet destination address; IPv4 occupies the first four bytes and the
    /// tail must be zero.
    pub dst_addr: [u8; 16],
    /// TCP sequence number; zero for UDP.
    pub seq: u32,
    /// TCP acknowledgement number; zero for UDP.
    pub ack: u32,
    /// Number of payload bytes copied into the record.
    pub captured_len: u16,
    /// Offset one past the last original payload byte, relative to the IPv4
    /// header. Always `payload_offset + payload_len`.
    pub original_len: u16,
    /// Offset of the transport payload, relative to the IPv4 header.
    pub payload_offset: u16,
    /// Original transport payload length.
    pub payload_len: u16,
    /// Kernel monotonic timestamp (`bpf_ktime_get_ns`), not wall-clock time.
    pub timestamp_ns: u64,
    /// CPU that produced the record.
    pub cpu: u32,
    /// Reserved; must be zero.
    pub reserved2: u32,
}

/// One ring-buffer record: fixed header followed by a bounded payload preview.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureEvent {
    /// Record metadata.
    pub header: CaptureHeader,
    /// Payload preview; only `header.captured_len` bytes are meaningful and
    /// the remaining bytes are zero.
    pub bytes: [u8; MAX_CAPTURE_BYTES],
}

impl Default for CaptureEvent {
    fn default() -> Self {
        Self {
            header: CaptureHeader::default(),
            bytes: [0; MAX_CAPTURE_BYTES],
        }
    }
}

/// A validated record borrowing its payload preview from the input bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedCapture<'a> {
    pub(crate) header: CaptureHeader,
    pub(crate) payload: &'a [u8],
}

impl<'a> DecodedCapture<'a> {
    /// Decoded header.
    #[must_use]
    pub const fn header(&self) -> &CaptureHeader {
        &self.header
    }

    /// Captured payload preview, exactly `header.captured_len` bytes long.
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Number of captured payload bytes.
    #[must_use]
    pub const fn captured_len(&self) -> usize {
        self.header.captured_len as usize
    }

    /// Original transport payload length.
    #[must_use]
    pub const fn payload_len(&self) -> usize {
        self.header.payload_len as usize
    }

    /// Whether the preview is shorter than the original payload.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        (self.header.captured_len as u32) < (self.header.payload_len as u32)
    }

    /// Number of original payload bytes missing from the preview.
    #[must_use]
    pub const fn truncated_bytes(&self) -> u32 {
        (self.header.payload_len as u32).saturating_sub(self.header.captured_len as u32)
    }

    /// Zero-length payload (for example a zero-length UDP datagram).
    #[must_use]
    pub const fn is_empty_payload(&self) -> bool {
        self.header.payload_len == 0
    }

    /// Record-level coverage derived only from the lengths.
    #[must_use]
    pub const fn coverage(&self) -> RecordCoverage {
        if self.is_truncated() {
            RecordCoverage::Partial {
                truncated_bytes: self.truncated_bytes(),
            }
        } else {
            RecordCoverage::Complete
        }
    }
}

/// Record-level coverage. This is not the five-state flow coverage owned by
/// Guard: it only states whether this record holds the full payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordCoverage {
    /// Every original payload byte is present.
    Complete,
    /// Only a prefix is present; `truncated_bytes` bytes are missing.
    Partial {
        /// Number of original payload bytes missing from the preview.
        truncated_bytes: u32,
    },
}

/// Reason a byte slice is not a valid ABI v1 capture record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The input did not have the required size.
    WrongLength {
        /// Required size in bytes.
        expected: usize,
        /// Actual size in bytes.
        actual: usize,
    },
    /// `abi_version` is not [`ABI_VERSION`].
    UnsupportedAbiVersion(u16),
    /// Unknown record kind.
    UnknownKind(u8),
    /// Unknown IP protocol.
    UnknownTransport(u8),
    /// Unknown direction.
    UnknownDirection(u8),
    /// Unknown address family.
    UnknownFamily(u8),
    /// `ifindex` was zero.
    ZeroIfindex,
    /// A source or destination port was zero.
    ZeroPort,
    /// `captured_len` exceeded [`MAX_CAPTURE_BYTES`].
    CapturedLenTooLarge(u16),
    /// `captured_len` exceeded `payload_len`.
    CapturedExceedsPayload,
    /// `original_len` did not equal `payload_offset + payload_len`.
    InconsistentLengths,
    /// `reserved` was not zero.
    NonZeroReserved,
    /// `reserved2` was not zero.
    NonZeroReserved2,
    /// An IPv4 address had non-zero bytes after the first four.
    InvalidIpv4AddressTail,
    /// The captured preview range was outside the record.
    PayloadOutOfRange,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongLength { expected, actual } => {
                write!(f, "wrong record length: expected {expected}, got {actual}")
            }
            Self::UnsupportedAbiVersion(v) => write!(f, "unsupported ABI version {v}"),
            Self::UnknownKind(k) => write!(f, "unknown record kind {k}"),
            Self::UnknownTransport(t) => write!(f, "unknown transport {t}"),
            Self::UnknownDirection(d) => write!(f, "unknown direction {d}"),
            Self::UnknownFamily(family) => write!(f, "unknown address family {family}"),
            Self::ZeroIfindex => f.write_str("ifindex is zero"),
            Self::ZeroPort => f.write_str("source or destination port is zero"),
            Self::CapturedLenTooLarge(n) => {
                write!(f, "captured length {n} exceeds {MAX_CAPTURE_BYTES}")
            }
            Self::CapturedExceedsPayload => {
                f.write_str("captured length exceeds original payload length")
            }
            Self::InconsistentLengths => {
                f.write_str("original_len is not payload_offset + payload_len")
            }
            Self::NonZeroReserved => f.write_str("reserved field is not zero"),
            Self::NonZeroReserved2 => f.write_str("reserved2 field is not zero"),
            Self::InvalidIpv4AddressTail => f.write_str("IPv4 address has non-zero tail bytes"),
            Self::PayloadOutOfRange => f.write_str("captured payload is outside the record"),
        }
    }
}

impl core::error::Error for DecodeError {}

#[cfg(test)]
mod tests;
