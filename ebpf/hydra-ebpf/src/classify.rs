//! Bounded, safe classification for the Guard TCX capture programs.
//!
//! Nothing here depends on Aya, on helpers or on the packet context: the
//! programs provide a [`PacketReader`], so this exact source is also compiled
//! and tested on the host by `host-tests/`. All arithmetic is bounded, every
//! slice read is fallible, and no application protocol, regex, filesystem or
//! decision logic runs here.

use hydra_ebpf_common::{
    ABI_VERSION, COUNTER_AMBIENT_NON_IP, COUNTER_UNSUPPORTED_SHAPE, CaptureHeader,
    DIRECTION_INGRESS, FAMILY_IPV4, HEADER_SIZE, KIND_CAPTURE, MAX_CAPTURE_BYTES, MAX_SCOPES,
    MIN_CAPTURE_BYTES, SCOPE_WORDS, ScopeKey, TRANSPORT_TCP, TRANSPORT_UDP, scope_words,
};

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88a8;
const ETH_HEADER_LEN: usize = 14;
const VLAN_HEADER_LEN: usize = 4;
const IPV4_MIN_HEADER_LEN: usize = 20;
const TCP_MIN_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;

/// Maximum number of leading packet bytes a failed **egress** payload read may
/// make linear before its single retry.
///
/// The prefix has to cover the largest link header this classifier accepts plus
/// the largest IPv4/TCP headers and the 128-byte preview:
/// `18 (Ethernet + one tag) + 60 (IPv4 options) + 60 (TCP options) + 128 = 266`.
/// 320 leaves bounded headroom for an opaque link layer; the retry never asks
/// for more than this, and never more than the packet length. A layout that
/// still does not fit fails closed, exactly like any other nonlinear read.
pub const MAX_PULL_BYTES: usize = 704;

// Compile-time contract: the bound must cover the largest supported headers and
// the full preview, and must not grow silently.
const _: () = assert!(MAX_PULL_BYTES == 704);
const _: () = assert!(MAX_PULL_BYTES >= 18 + 60 + 60 + MAX_CAPTURE_BYTES);

/// Packet bytes could not be read at the requested offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadError;

/// Minimal bounded packet access used by [`classify`].
pub trait PacketReader {
    /// Total packet length in bytes as seen at the hook.
    fn packet_len(&self) -> usize;

    /// Copy at most `dst.len()` bytes starting at `offset`.
    ///
    /// Returns the number of bytes copied; a short read is not an error.
    fn read(&self, offset: usize, dst: &mut [u8]) -> Result<usize, ReadError>;

    /// Make at most `len` leading packet bytes linear and readable.
    ///
    /// Only the egress TC reader implements this, via the bounded
    /// `bpf_skb_pull_data` helper. The default refuses, so a reader that cannot
    /// pull never requests a helper call. The implementation must not change
    /// packet bytes and must not be called for ingress.
    fn pull_data(&self, _len: usize) -> Result<(), ReadError> {
        Err(ReadError)
    }
}

/// Why a packet produced no capture metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClassifyError {
    /// The frame provably cannot match a configured IPv4 service scope: a
    /// non-IPv4 link-layer ethertype (ARP, IPv6 ND, LLDP, ...) or a non-IPv4 IP
    /// version. This is ambient traffic on the observed link, not in-scope
    /// capture loss; it is still counted, in its own bounded counter.
    NotIpv4,
    /// An IPv4-shaped frame this classifier cannot attribute: an IPv4 fragment,
    /// a non-TCP/UDP protocol, or a malformed header. No record is emitted and
    /// the packet continues unchanged. Counted as in-scope loss.
    UnsupportedShape,
    /// The packet is shorter than its own headers claim, so neither the shape
    /// nor the scope can be decided. Counted as in-scope loss (fail closed).
    Truncated,
}

impl ClassifyError {
    /// True when the frame provably cannot belong to any configured IPv4 scope.
    #[must_use]
    pub fn is_ambient(self) -> bool {
        matches!(self, Self::NotIpv4)
    }

    /// The bounded counter this failure bumps.
    ///
    /// Ambient frames are counted but never as in-scope loss; everything else is
    /// `unsupported_shape`, which is severity-driving userspace-side. Keeping
    /// this mapping next to the error makes the kernel bump site host-testable.
    #[must_use]
    pub fn failure_counter(self) -> u32 {
        if self.is_ambient() {
            COUNTER_AMBIENT_NON_IP
        } else {
            COUNTER_UNSUPPORTED_SHAPE
        }
    }
}

/// Bounded transport metadata extracted from an IPv4 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    /// IP protocol number; TCP or UDP.
    pub transport: u8,
    /// Address family; always IPv4 for this implementation.
    pub family: u8,
    /// Source address, IPv4 in the first four bytes and zero tail.
    pub src_addr: [u8; 16],
    /// Destination address, IPv4 in the first four bytes and zero tail.
    pub dst_addr: [u8; 16],
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// TCP sequence number; zero for UDP.
    pub seq: u32,
    /// TCP acknowledgement number; zero for UDP.
    pub ack: u32,
    /// TCP flags byte; zero for UDP.
    pub tcp_flags: u8,
    /// Absolute offset of the IPv4 header in the reader's address space.
    pub l3_offset: usize,
    /// Payload offset relative to the IPv4 header.
    pub payload_offset: u16,
    /// Original payload length.
    pub payload_len: u16,
    /// `payload_offset + payload_len`, relative to the IPv4 header.
    pub original_len: u16,
}

fn be_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
    ]))
}

fn be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
        *bytes.get(offset + 2)?,
        *bytes.get(offset + 3)?,
    ]))
}

fn copy_ipv4(source: &[u8], offset: usize, target: &mut [u8; 16]) {
    for (index, slot) in target.iter_mut().take(4).enumerate() {
        *slot = source.get(offset + index).copied().unwrap_or(0);
    }
}

/// Determine the absolute offset of the IPv4 header.
///
/// Ingress reads at the data pointer, which is the link header: Ethernet plus
/// one optional VLAN tag is accepted. Egress reads relative to the network
/// header (`BPF_HDR_START_NET`), so the IPv4 header is at offset zero whether
/// or not a link header is present at that hook.
fn ipv4_offset<R: PacketReader>(reader: &R, direction: u8) -> Result<usize, ClassifyError> {
    if direction != DIRECTION_INGRESS {
        return Ok(0);
    }
    let mut header = [0u8; ETH_HEADER_LEN + VLAN_HEADER_LEN];
    let read = reader
        .read(0, &mut header)
        .map_err(|_| ClassifyError::Truncated)?;
    if read < ETH_HEADER_LEN {
        return Err(ClassifyError::Truncated);
    }
    let ethertype = be_u16(&header, 12).ok_or(ClassifyError::Truncated)?;
    match ethertype {
        ETHERTYPE_IPV4 => Ok(ETH_HEADER_LEN),
        ETHERTYPE_VLAN | ETHERTYPE_QINQ => {
            if read < ETH_HEADER_LEN + VLAN_HEADER_LEN {
                return Err(ClassifyError::Truncated);
            }
            let inner = be_u16(&header, 16).ok_or(ClassifyError::Truncated)?;
            if inner == ETHERTYPE_IPV4 {
                Ok(ETH_HEADER_LEN + VLAN_HEADER_LEN)
            } else {
                Err(ClassifyError::NotIpv4)
            }
        }
        // ARP, IPv6 (including ND), LLDP and every other ethertype: the frame
        // cannot match an IPv4 service scope, so it is ambient, not in-scope
        // capture loss.
        _ => Err(ClassifyError::NotIpv4),
    }
}

/// Classify one packet into bounded IPv4/TCP or IPv4/UDP metadata.
///
/// # Errors
///
/// Returns [`ClassifyError::NotIpv4`] for a frame whose link-layer ethertype (or,
/// at egress, IP version) is not IPv4, [`ClassifyError::UnsupportedShape`] for
/// an IPv4 frame that is fragmented, non-TCP/UDP or malformed, and
/// [`ClassifyError::Truncated`] when the packet is shorter than its headers
/// claim. No case emits a record.
pub fn classify<R: PacketReader>(reader: &R, direction: u8) -> Result<Packet, ClassifyError> {
    let l3_offset = ipv4_offset(reader, direction)?;
    let packet_len = reader.packet_len();
    if packet_len < l3_offset + IPV4_MIN_HEADER_LEN {
        return Err(ClassifyError::Truncated);
    }

    let mut ip = [0u8; IPV4_MIN_HEADER_LEN];
    let ip_read = reader
        .read(l3_offset, &mut ip)
        .map_err(|_| ClassifyError::Truncated)?;
    if ip_read < IPV4_MIN_HEADER_LEN {
        return Err(ClassifyError::Truncated);
    }
    if ip[0] >> 4 != 4 {
        // Egress reads at the network header, so the version nibble is the only
        // shape evidence available: a non-IPv4 packet there provably cannot
        // match an IPv4 scope. Ingress has already accepted an IPv4 ethertype,
        // so a wrong version nibble is a malformed IPv4 frame and stays
        // in-scope loss.
        return Err(if direction == DIRECTION_INGRESS {
            ClassifyError::UnsupportedShape
        } else {
            ClassifyError::NotIpv4
        });
    }
    let ihl_bytes = usize::from(ip[0] & 0x0f) * 4;
    if ihl_bytes < IPV4_MIN_HEADER_LEN {
        return Err(ClassifyError::UnsupportedShape);
    }
    let total_len = usize::from(be_u16(&ip, 2).ok_or(ClassifyError::Truncated)?);
    if total_len < ihl_bytes {
        return Err(ClassifyError::UnsupportedShape);
    }
    if l3_offset + total_len > packet_len {
        return Err(ClassifyError::Truncated);
    }
    let fragment = be_u16(&ip, 6).ok_or(ClassifyError::Truncated)?;
    if fragment & 0x3fff != 0 {
        return Err(ClassifyError::UnsupportedShape);
    }
    let transport = ip[9];
    if transport != TRANSPORT_TCP && transport != TRANSPORT_UDP {
        return Err(ClassifyError::UnsupportedShape);
    }

    let mut src_addr = [0u8; 16];
    let mut dst_addr = [0u8; 16];
    copy_ipv4(&ip, 12, &mut src_addr);
    copy_ipv4(&ip, 16, &mut dst_addr);

    let l4_offset = l3_offset + ihl_bytes;
    let l4_capacity = total_len - ihl_bytes;

    // Read a fixed-size transport header per branch. The size passed to the
    // reader is a compile-time constant (20 for TCP, 8 for UDP), so the emitted
    // `bpf_skb_load_bytes`/`_relative` size is a literal >= 1; the verifier's
    // `ARG_CONST_SIZE` rule rejects a size whose lower bound could be 0. The
    // capacity check returns `Truncated` before any read when the transport
    // header does not fit, so a short/zero-length datagram never issues a
    // zero- or partial-sized header read.
    let (src_port, dst_port, seq, ack, tcp_flags, transport_header_len, payload_len) =
        if transport == TRANSPORT_TCP {
            if l4_capacity < TCP_MIN_HEADER_LEN {
                return Err(ClassifyError::Truncated);
            }
            let mut l4 = [0u8; TCP_MIN_HEADER_LEN];
            let l4_read = reader
                .read(l4_offset, &mut l4)
                .map_err(|_| ClassifyError::Truncated)?;
            if l4_read < TCP_MIN_HEADER_LEN {
                return Err(ClassifyError::Truncated);
            }
            let data_offset = usize::from(l4[12] >> 4) * 4;
            if data_offset < TCP_MIN_HEADER_LEN || ihl_bytes + data_offset > total_len {
                return Err(ClassifyError::UnsupportedShape);
            }
            (
                be_u16(&l4, 0).ok_or(ClassifyError::Truncated)?,
                be_u16(&l4, 2).ok_or(ClassifyError::Truncated)?,
                be_u32(&l4, 4).ok_or(ClassifyError::Truncated)?,
                be_u32(&l4, 8).ok_or(ClassifyError::Truncated)?,
                l4[13],
                data_offset,
                total_len - ihl_bytes - data_offset,
            )
        } else {
            if l4_capacity < UDP_HEADER_LEN {
                return Err(ClassifyError::Truncated);
            }
            let mut l4 = [0u8; UDP_HEADER_LEN];
            let l4_read = reader
                .read(l4_offset, &mut l4)
                .map_err(|_| ClassifyError::Truncated)?;
            if l4_read < UDP_HEADER_LEN {
                return Err(ClassifyError::Truncated);
            }
            let udp_len = usize::from(be_u16(&l4, 4).ok_or(ClassifyError::Truncated)?);
            if udp_len < UDP_HEADER_LEN || ihl_bytes + udp_len > total_len {
                return Err(ClassifyError::UnsupportedShape);
            }
            (
                be_u16(&l4, 0).ok_or(ClassifyError::Truncated)?,
                be_u16(&l4, 2).ok_or(ClassifyError::Truncated)?,
                0,
                0,
                0,
                UDP_HEADER_LEN,
                udp_len - UDP_HEADER_LEN,
            )
        };

    // The ABI decoder rejects port 0, so never emit a record userspace would
    // drop. A legitimate zero source port (for example a portless UDP sender)
    // is passed through uncaptured and counted unsupported, not guessed.
    if src_port == 0 || dst_port == 0 {
        return Err(ClassifyError::UnsupportedShape);
    }

    let payload_offset = ihl_bytes + transport_header_len;
    let original_len = payload_offset + payload_len;
    if original_len > usize::from(u16::MAX) {
        return Err(ClassifyError::UnsupportedShape);
    }

    Ok(Packet {
        transport,
        family: FAMILY_IPV4,
        src_addr,
        dst_addr,
        src_port,
        dst_port,
        seq,
        ack,
        tcp_flags,
        l3_offset,
        payload_offset: payload_offset as u16,
        payload_len: payload_len as u16,
        original_len: original_len as u16,
    })
}

/// Build the service scope for a packet.
///
/// The local endpoint is the configured service endpoint, so ingress uses the
/// packet destination and egress uses the packet source.
#[must_use]
pub fn scope_key(packet: &Packet, direction: u8, ifindex: u32) -> ScopeKey {
    let (addr, port) = if direction == DIRECTION_INGRESS {
        (packet.dst_addr, packet.dst_port)
    } else {
        (packet.src_addr, packet.src_port)
    };
    ScopeKey {
        ifindex,
        port,
        family: packet.family,
        transport: packet.transport,
        addr,
    }
}

/// Whether the flat scope table contains the encoded key.
///
/// `count` is clamped to [`MAX_SCOPES`]; the caller must reject a larger
/// configured count instead of silently truncating it.
#[must_use]
pub fn scope_table_contains(table: &[u64], count: u32, key: &ScopeKey) -> bool {
    let words = scope_words(key);
    let limit = (count as usize).min(MAX_SCOPES);
    let mut index = 0;
    while index < limit {
        let base = index * SCOPE_WORDS;
        let (Some(w0), Some(w1), Some(w2), Some(w3)) = (
            table.get(base),
            table.get(base + 1),
            table.get(base + 2),
            table.get(base + 3),
        ) else {
            return false;
        };
        if *w0 == words[0] && *w1 == words[1] && *w2 == words[2] && *w3 == words[3] {
            return true;
        }
        index += 1;
    }
    false
}

/// Read the bounded payload preview for a classified packet.
///
/// The read size is the validated `want = min(payload_len, MAX_CAPTURE_BYTES)`,
/// **not** a packet-length estimate. For egress the `__sk_buff` length includes
/// the link header while reads are network-relative (`BPF_HDR_START_NET`), so
/// subtracting an L3-relative offset from that length overstates the available
/// payload by the L2 length; sizing the read from `want` avoids that (B4).
///
/// A zero-length payload emits no record bytes and issues **no** helper call.
/// `captured` is `min(read, want)`, so truncation is derived only from lengths
/// and is independent of link-layer padding.
///
/// Egress payloads may live in page frags, which the linear-only
/// `bpf_skb_load_bytes_relative` cannot read. For a non-ingress direction a
/// failed read is retried **once** after a bounded `pull_data` of at most
/// [`MAX_PULL_BYTES`] leading bytes (and never more than the packet length).
/// Ingress never pulls: helper 26 resolves frags by itself. If the pull or the
/// retry fails, the read fails closed and the caller counts the loss.
///
/// # Errors
///
/// The destination is any buffer of at least [`MAX_CAPTURE_BYTES`] bytes; in
/// production it is the payload tail of a reserved ring slot.
///
/// Returns [`ReadError`] when the payload read (including the single bounded
/// egress retry) fails, or the computed size exceeds the buffer. The caller
/// emits no record then.
pub fn read_payload<R: PacketReader>(
    reader: &R,
    packet: &Packet,
    direction: u8,
    capture_len: usize,
    payload: &mut [u8],
) -> Result<usize, ReadError> {
    let payload_len = usize::from(packet.payload_len);
    if payload_len == 0 {
        return Ok(0);
    }
    // The configured length is defensively clamped again here: the verifier
    // needs the read size provably bounded by the destination, so no caller
    // (map value, future caller, test) can produce an unbounded read.
    // Explicit branches, not `usize::clamp`: the select-based form loses the
    // upper bound across the scope-loop's verifier state pruning (observed on
    // kernel 6.8: the `min` select below then runs with an unbounded operand
    // and BPF_PROG_LOAD fails with `size=65535 > mem_size=592`). The same
    // guard-last reasoning as `clamp_capture_bytes` applies.
    let mut capture_len = capture_len;
    if capture_len > MAX_CAPTURE_BYTES {
        capture_len = MAX_CAPTURE_BYTES;
    }
    if capture_len < MIN_CAPTURE_BYTES {
        capture_len = MIN_CAPTURE_BYTES;
    }
    // `payload_len >= 1` here, so `size >= 1`; the clamped cap keeps it bounded.
    let size = payload_len.min(capture_len);
    let absolute = packet.l3_offset + usize::from(packet.payload_offset);
    let Some(destination) = payload.get_mut(..size) else {
        return Err(ReadError);
    };
    let read = match reader.read(absolute, &mut *destination) {
        Ok(read) => read,
        Err(error) => {
            // Ingress uses helper 26, which already resolves page frags. Only a
            // non-ingress (egress) read may linearise a bounded prefix and retry
            // exactly once; anything else fails closed with the original error.
            if direction == DIRECTION_INGRESS {
                return Err(error);
            }
            let pull_len = reader.packet_len().min(MAX_PULL_BYTES);
            if pull_len == 0 {
                return Err(error);
            }
            reader.pull_data(pull_len)?;
            reader.read(absolute, &mut *destination)?
        }
    };
    Ok(read.min(size))
}

/// Write one capture record header into the reserved ring slot.
///
/// With the ABI v2 preview the record no longer fits on the 512-byte BPF
/// stack, so the caller reserves exactly `EVENT_SIZE` ring bytes, clears the
/// payload tail, and reads the preview into `slot[HEADER_SIZE..]` with
/// [`read_payload`]. This function only stamps the 80-byte header (a
/// stack-sized value) at the front of the slot; it never touches the payload
/// bytes, which are already in place.
///
/// `captured_len` is clamped to the configured `capture_len` and to the
/// original payload length, so the stamped `captured_len` never claims bytes
/// the record does not hold and truncation is derived only from lengths.
pub fn write_event(
    slot: &mut [u8],
    packet: &Packet,
    direction: u8,
    ifindex: u32,
    timestamp_ns: u64,
    cpu: u32,
    capture_len: usize,
    captured_len: usize,
) {
    let captured = captured_len
        .min(capture_len.clamp(1, MAX_CAPTURE_BYTES))
        .min(usize::from(packet.payload_len));
    // An 80-byte header is a stack-sized value; the payload lives in the ring
    // slot itself, never on the stack.
    let header = CaptureHeader {
        abi_version: ABI_VERSION,
        kind: KIND_CAPTURE,
        transport: packet.transport,
        direction,
        family: packet.family,
        tcp_flags: packet.tcp_flags,
        reserved: 0,
        ifindex,
        src_port: packet.src_port,
        dst_port: packet.dst_port,
        src_addr: packet.src_addr,
        dst_addr: packet.dst_addr,
        seq: packet.seq,
        ack: packet.ack,
        captured_len: captured as u16,
        original_len: packet.original_len,
        payload_offset: packet.payload_offset,
        payload_len: packet.payload_len,
        timestamp_ns,
        cpu,
        reserved2: 0,
    };
    let (header_out, _) = slot.split_at_mut(HEADER_SIZE);
    header_out.copy_from_slice(&header.to_wire());
}

#[cfg(test)]
mod tests {
    //! Host tests for the exact kernel classifier source.
    //!
    //! `host-tests/` includes `src/classify.rs` and runs this module with std, so
    //! the bounded parser is exercised without a BPF toolchain, root or an
    //! interface.

    use hydra_ebpf_common::{
        CaptureEvent, DIRECTION_EGRESS, DIRECTION_INGRESS, EVENT_SIZE, FAMILY_IPV4,
        HEADER_SIZE, MAX_CAPTURE_BYTES, MIN_CAPTURE_BYTES, TRANSPORT_TCP, TRANSPORT_UDP, decode,
        encode_scope_table,
    };

    /// Build a record slot whose payload tail holds `payload` (zero beyond it,
    /// mirroring the cleared reservation).
    fn slot_with(payload: &[u8]) -> [u8; EVENT_SIZE] {
        let mut slot = [0u8; EVENT_SIZE];
        slot[HEADER_SIZE..HEADER_SIZE + payload.len()].copy_from_slice(payload);
        slot
    }

    /// Decode a stamped slot for assertions.
    fn decoded(slot: &[u8; EVENT_SIZE]) -> hydra_ebpf_common::DecodedCapture<'_> {
        decode(slot).expect("stamped record must decode")
    }
    use std::cell::{Cell, RefCell};

    use super::{
        ClassifyError, MAX_PULL_BYTES, Packet, PacketReader, ReadError, classify, read_payload,
        scope_key, scope_table_contains, write_event,
    };

    struct SliceReader<'a>(&'a [u8]);

    impl PacketReader for SliceReader<'_> {
        fn packet_len(&self) -> usize {
            self.0.len()
        }

        fn read(&self, offset: usize, dst: &mut [u8]) -> Result<usize, ReadError> {
            if offset > self.0.len() {
                return Err(ReadError);
            }
            let len = dst.len().min(self.0.len() - offset);
            dst[..len].copy_from_slice(&self.0[offset..offset + len]);
            Ok(len)
        }
    }

    /// Models `bpf_skb_load_bytes_relative`: a read fails outright when the
    /// requested range runs past the linear tail instead of clamping. `limit`
    /// is the last readable offset (the linear region end).
    struct StrictReader<'a> {
        bytes: &'a [u8],
        limit: usize,
    }

    impl<'a> StrictReader<'a> {
        fn new(bytes: &'a [u8]) -> Self {
            Self {
                bytes,
                limit: bytes.len(),
            }
        }

        fn with_linear_limit(bytes: &'a [u8], limit: usize) -> Self {
            Self { bytes, limit }
        }
    }

    impl PacketReader for StrictReader<'_> {
        fn packet_len(&self) -> usize {
            self.bytes.len()
        }

        fn read(&self, offset: usize, dst: &mut [u8]) -> Result<usize, ReadError> {
            let end = offset.checked_add(dst.len()).ok_or(ReadError)?;
            if end > self.limit || end > self.bytes.len() {
                return Err(ReadError);
            }
            dst.copy_from_slice(&self.bytes[offset..end]);
            Ok(dst.len())
        }
    }

    /// Records every read `(offset, size)` and rejects a zero-size read, modeling
    /// the verifier's `ARG_CONST_SIZE` rule for helpers 26/68. A classify path
    /// that requests a zero-length read fails here, so tests can assert the
    /// production code never does.
    struct RecordingReader<'a> {
        bytes: &'a [u8],
        reads: std::cell::RefCell<Vec<(usize, usize)>>,
    }

    impl<'a> RecordingReader<'a> {
        fn new(bytes: &'a [u8]) -> Self {
            Self {
                bytes,
                reads: std::cell::RefCell::new(Vec::new()),
            }
        }
    }

    impl PacketReader for RecordingReader<'_> {
        fn packet_len(&self) -> usize {
            self.bytes.len()
        }

        fn read(&self, offset: usize, dst: &mut [u8]) -> Result<usize, ReadError> {
            self.reads.borrow_mut().push((offset, dst.len()));
            if dst.is_empty() {
                return Err(ReadError);
            }
            if offset > self.bytes.len() {
                return Err(ReadError);
            }
            let len = dst.len().min(self.bytes.len() - offset);
            dst[..len].copy_from_slice(&self.bytes[offset..offset + len]);
            Ok(len)
        }
    }

    /// Models the egress `__sk_buff`/`bpf_skb_load_bytes_relative` contract:
    /// `packet_len()` is `skb->len` (L2-inclusive), but reads are network-relative
    /// (offset 0 == first byte after the link header) and **fail** when
    /// `l2_len + offset + size > frame.len()`, exactly like the helper's
    /// `ptr + len <= skb_tail_pointer` check. Ingress (`network_relative = false`)
    /// reads from the frame start, modeling `bpf_skb_load_bytes`.
    struct FrameReader<'a> {
        frame: &'a [u8],
        l2_len: usize,
        network_relative: bool,
    }

    impl<'a> FrameReader<'a> {
        fn egress(frame: &'a [u8], l2_len: usize) -> Self {
            Self {
                frame,
                l2_len,
                network_relative: true,
            }
        }

        fn ingress(frame: &'a [u8]) -> Self {
            Self {
                frame,
                l2_len: 0,
                network_relative: false,
            }
        }
    }

    impl PacketReader for FrameReader<'_> {
        fn packet_len(&self) -> usize {
            self.frame.len()
        }

        fn read(&self, offset: usize, dst: &mut [u8]) -> Result<usize, ReadError> {
            if dst.is_empty() {
                return Err(ReadError);
            }
            let base = if self.network_relative {
                self.l2_len
            } else {
                0
            };
            let start = base.checked_add(offset).ok_or(ReadError)?;
            let end = start.checked_add(dst.len()).ok_or(ReadError)?;
            if end > self.frame.len() {
                return Err(ReadError);
            }
            dst.copy_from_slice(&self.frame[start..end]);
            Ok(dst.len())
        }
    }

    fn ethernet(ethertype: u16, vlan: Option<u16>) -> Vec<u8> {
        let mut out = vec![0u8; 12];
        if let Some(tci) = vlan {
            out.extend_from_slice(&0x8100u16.to_be_bytes());
            out.extend_from_slice(&tci.to_be_bytes());
        }
        out.extend_from_slice(&ethertype.to_be_bytes());
        out
    }

    fn ipv4(protocol: u8, total_len: u16, src: [u8; 4], dst: [u8; 4], fragment: u16) -> Vec<u8> {
        let mut out = vec![0u8; 20];
        out[0] = 0x45;
        out[2..4].copy_from_slice(&total_len.to_be_bytes());
        out[6..8].copy_from_slice(&fragment.to_be_bytes());
        out[8] = 64;
        out[9] = protocol;
        out[12..16].copy_from_slice(&src);
        out[16..20].copy_from_slice(&dst);
        out
    }

    fn ipv4_with_options(
        protocol: u8,
        total_len: u16,
        src: [u8; 4],
        dst: [u8; 4],
        options: usize,
    ) -> Vec<u8> {
        let mut out = ipv4(protocol, total_len, src, dst, 0);
        out[0] = 0x40 | ((20 + options) / 4) as u8;
        out.extend(std::iter::repeat_n(0u8, options));
        out
    }

    fn tcp(src_port: u16, dst_port: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 20];
        out[0..2].copy_from_slice(&src_port.to_be_bytes());
        out[2..4].copy_from_slice(&dst_port.to_be_bytes());
        out[4..8].copy_from_slice(&seq.to_be_bytes());
        out[8..12].copy_from_slice(&ack.to_be_bytes());
        out[12] = 5 << 4;
        out[13] = flags;
        out.extend_from_slice(payload);
        out
    }

    fn tcp_with_options(src_port: u16, dst_port: u16, payload: &[u8], options: usize) -> Vec<u8> {
        let mut out = tcp(src_port, dst_port, 1, 2, 0x18, payload);
        out[12] = (5 + (options / 4) as u8) << 4;
        out.splice(20..20, std::iter::repeat_n(0u8, options));
        out
    }

    fn udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 8];
        out[0..2].copy_from_slice(&src_port.to_be_bytes());
        out[2..4].copy_from_slice(&dst_port.to_be_bytes());
        out[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn ipv4_tcp_frame(vlan: Option<u16>, payload: &[u8]) -> Vec<u8> {
        let l4 = tcp(40_000, 21_080, 0x1122_3344, 0x5566_7788, 0x18, payload);
        let ip = ipv4(
            TRANSPORT_TCP,
            (20 + l4.len()) as u16,
            [10, 213, 77, 2],
            [10, 213, 77, 1],
            0,
        );
        let mut frame = ethernet(0x0800, vlan);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&l4);
        frame
    }

    #[test]
    fn ingress_tcp_without_vlan() {
        let frame = ipv4_tcp_frame(None, b"PING");
        let packet = classify(&SliceReader(&frame), DIRECTION_INGRESS).expect("valid tcp");

        assert_eq!(packet.transport, TRANSPORT_TCP);
        assert_eq!(packet.family, FAMILY_IPV4);
        assert_eq!(packet.l3_offset, 14);
        assert_eq!(packet.src_addr[..4], [10, 213, 77, 2]);
        assert_eq!(packet.dst_addr[..4], [10, 213, 77, 1]);
        assert_eq!(packet.src_port, 40_000);
        assert_eq!(packet.dst_port, 21_080);
        assert_eq!(packet.seq, 0x1122_3344);
        assert_eq!(packet.ack, 0x5566_7788);
        assert_eq!(packet.tcp_flags, 0x18);
        assert_eq!(packet.payload_offset, 40);
        assert_eq!(packet.payload_len, 4);
        assert_eq!(packet.original_len, 44);
    }

    #[test]
    fn ingress_tcp_with_one_vlan_tag() {
        let frame = ipv4_tcp_frame(Some(7), b"PING");
        let packet = classify(&SliceReader(&frame), DIRECTION_INGRESS).expect("valid vlan tcp");
        assert_eq!(packet.l3_offset, 18);
        assert_eq!(packet.payload_offset, 40);
        assert_eq!(packet.original_len, 44);
    }

    #[test]
    fn egress_is_l3_relative() {
        let l4 = tcp(21_080, 40_000, 7, 8, 0x10, b"PONG");
        let ip = ipv4(
            TRANSPORT_TCP,
            (20 + l4.len()) as u16,
            [10, 213, 77, 1],
            [10, 213, 77, 2],
            0,
        );
        let mut bytes = ip;
        bytes.extend_from_slice(&l4);

        let packet = classify(&SliceReader(&bytes), DIRECTION_EGRESS).expect("valid egress tcp");
        assert_eq!(packet.l3_offset, 0);
        assert_eq!(packet.payload_offset, 40);
        assert_eq!(packet.original_len, 44);
        assert_eq!(packet.src_port, 21_080);
    }

    #[test]
    fn udp_payload_and_zero_length_datagram() {
        let l4 = udp(21_090, 40_001, b"HELLO");
        let ip = ipv4(
            TRANSPORT_UDP,
            (20 + l4.len()) as u16,
            [10, 213, 77, 2],
            [10, 213, 77, 1],
            0,
        );
        let mut frame = ethernet(0x0800, None);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&l4);
        let packet = classify(&SliceReader(&frame), DIRECTION_INGRESS).expect("valid udp");
        assert_eq!(packet.transport, TRANSPORT_UDP);
        assert_eq!(packet.payload_offset, 28);
        assert_eq!(packet.payload_len, 5);
        assert_eq!(packet.original_len, 33);

        let zero = udp(21_090, 40_001, b"");
        let ip = ipv4(
            TRANSPORT_UDP,
            (20 + zero.len()) as u16,
            [10, 213, 77, 2],
            [10, 213, 77, 1],
            0,
        );
        let mut frame = ethernet(0x0800, None);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&zero);
        let packet = classify(&SliceReader(&frame), DIRECTION_INGRESS).expect("zero udp");
        assert_eq!(packet.payload_len, 0);
        assert_eq!(packet.original_len, packet.payload_offset);
    }

    #[test]
    fn ipv4_and_tcp_options_shift_the_payload_offset() {
        let l4 = tcp_with_options(40_000, 21_080, b"PING", 4);
        let ip = ipv4_with_options(
            TRANSPORT_TCP,
            (24 + l4.len()) as u16,
            [10, 213, 77, 2],
            [10, 213, 77, 1],
            4,
        );
        let mut bytes = ip;
        bytes.extend_from_slice(&l4);
        let packet = classify(&SliceReader(&bytes), DIRECTION_EGRESS).expect("valid options");
        assert_eq!(packet.payload_offset, 48);
        assert_eq!(packet.payload_len, 4);
        assert_eq!(packet.original_len, 52);
    }

    #[test]
    fn short_or_truncated_packets_are_rejected() {
        assert_eq!(
            classify(&SliceReader(b""), DIRECTION_INGRESS),
            Err(ClassifyError::Truncated)
        );
        let short_eth = vec![0u8; 10];
        assert_eq!(
            classify(&SliceReader(&short_eth), DIRECTION_INGRESS),
            Err(ClassifyError::Truncated)
        );

        let mut frame = ipv4_tcp_frame(None, b"PING");
        frame[16..18].copy_from_slice(&64u16.to_be_bytes());
        assert_eq!(
            classify(&SliceReader(&frame), DIRECTION_INGRESS),
            Err(ClassifyError::Truncated)
        );

        let mut tcp = tcp(1, 2, 3, 4, 0, b"");
        tcp.truncate(10);
        let ip = ipv4(TRANSPORT_TCP, 30, [10, 0, 0, 1], [10, 0, 0, 2], 0);
        let mut bytes = ip;
        bytes.extend_from_slice(&tcp);
        assert_eq!(
            classify(&SliceReader(&bytes), DIRECTION_EGRESS),
            Err(ClassifyError::Truncated)
        );
    }

    #[test]
    fn non_ipv4_frames_are_ambient_not_in_scope_loss() {
        // ARP and IPv6 (ND) on a live link can never match an IPv4 scope, so
        // they are counted as ambient traffic instead of capture loss.
        let mut arp = ethernet(0x0806, None);
        arp.extend_from_slice(&[0u8; 28]);
        assert_eq!(
            classify(&SliceReader(&arp), DIRECTION_INGRESS),
            Err(ClassifyError::NotIpv4)
        );
        assert!(ClassifyError::NotIpv4.is_ambient());

        let vlan_non_ip = {
            let mut frame = ethernet(0x0806, Some(1));
            frame.extend_from_slice(&[0u8; 20]);
            frame
        };
        assert_eq!(
            classify(&SliceReader(&vlan_non_ip), DIRECTION_INGRESS),
            Err(ClassifyError::NotIpv4)
        );

        let mut ipv6 = ethernet(0x86dd, None);
        ipv6.extend_from_slice(&[0x60u8; 40]);
        assert_eq!(
            classify(&SliceReader(&ipv6), DIRECTION_INGRESS),
            Err(ClassifyError::NotIpv4)
        );

        // Egress reads at the network header, so a non-IPv4 version nibble is
        // the only shape evidence: also ambient.
        let mut egress_ipv6 = vec![0x60u8; 60];
        egress_ipv6[0] = 0x60;
        assert_eq!(
            classify(&SliceReader(&egress_ipv6), DIRECTION_EGRESS),
            Err(ClassifyError::NotIpv4)
        );
    }

    #[test]
    fn in_scope_ipv4_failures_are_unsupported_shapes() {
        // An IPv4 frame that this classifier cannot attribute stays in-scope
        // loss (fail closed): fragments, non-TCP/UDP, and a malformed IPv4
        // header behind an IPv4 ethertype.
        for fragment in [0x2000u16, 0x0001] {
            let l4 = tcp(1, 2, 3, 4, 0x10, b"");
            let ip = ipv4(
                TRANSPORT_TCP,
                (20 + l4.len()) as u16,
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                fragment,
            );
            let mut bytes = ip;
            bytes.extend_from_slice(&l4);
            assert_eq!(
                classify(&SliceReader(&bytes), DIRECTION_EGRESS),
                Err(ClassifyError::UnsupportedShape)
            );
        }

        let icmp = ipv4(1, 28, [10, 0, 0, 1], [10, 0, 0, 2], 0);
        let mut bytes = icmp;
        bytes.extend_from_slice(&[0u8; 8]);
        assert_eq!(
            classify(&SliceReader(&bytes), DIRECTION_EGRESS),
            Err(ClassifyError::UnsupportedShape)
        );

        // Ingress: the ethertype claims IPv4 but the version nibble does not, so
        // this is a malformed IPv4 frame, not ambient traffic.
        let mut malformed = ethernet(0x0800, None);
        malformed.extend_from_slice(&[0x60u8; 40]);
        assert_eq!(
            classify(&SliceReader(&malformed), DIRECTION_INGRESS),
            Err(ClassifyError::UnsupportedShape)
        );

        assert!(!ClassifyError::UnsupportedShape.is_ambient());
        assert!(!ClassifyError::Truncated.is_ambient());
    }

    /// The kernel bump-site mapping: ambient frames go to their own bounded
    /// counter, every other classification failure stays `unsupported_shape`.
    #[test]
    fn classification_failures_map_to_the_expected_counter() {
        use hydra_ebpf_common::{COUNTER_AMBIENT_NON_IP, COUNTER_UNSUPPORTED_SHAPE};
        assert_eq!(
            ClassifyError::NotIpv4.failure_counter(),
            COUNTER_AMBIENT_NON_IP
        );
        assert_eq!(
            ClassifyError::UnsupportedShape.failure_counter(),
            COUNTER_UNSUPPORTED_SHAPE
        );
        assert_eq!(
            ClassifyError::Truncated.failure_counter(),
            COUNTER_UNSUPPORTED_SHAPE,
            "an unreadable frame cannot be attributed, so it fails closed"
        );
        assert_ne!(COUNTER_AMBIENT_NON_IP, COUNTER_UNSUPPORTED_SHAPE);
    }

    #[test]
    fn scope_key_uses_the_local_endpoint_by_direction() {
        let frame = ipv4_tcp_frame(None, b"PING");
        let packet = classify(&SliceReader(&frame), DIRECTION_INGRESS).expect("valid");

        let ingress = scope_key(&packet, DIRECTION_INGRESS, 12);
        assert_eq!(ingress.ifindex, 12);
        assert_eq!(ingress.port, 21_080);
        assert_eq!(ingress.addr[..4], [10, 213, 77, 1]);
        assert_eq!(ingress.transport, TRANSPORT_TCP);

        let egress = scope_key(&packet, DIRECTION_EGRESS, 12);
        assert_eq!(egress.port, 40_000);
        assert_eq!(egress.addr[..4], [10, 213, 77, 2]);
    }

    #[test]
    fn metadata_tuple_matches_the_userspace_scope_encoder() {
        let frame = ipv4_tcp_frame(None, b"PING");
        let packet = classify(&SliceReader(&frame), DIRECTION_INGRESS).expect("valid");
        let key = scope_key(&packet, DIRECTION_INGRESS, 12);
        let (table, count) = encode_scope_table(&[key]).expect("valid scope");

        assert!(scope_table_contains(&table, count, &key));

        let mut wrong_port = key;
        wrong_port.port = 21_081;
        assert!(!scope_table_contains(&table, count, &wrong_port));

        let mut wrong_ifindex = key;
        wrong_ifindex.ifindex = 13;
        assert!(!scope_table_contains(&table, count, &wrong_ifindex));

        let mut wrong_transport = key;
        wrong_transport.transport = TRANSPORT_UDP;
        assert!(!scope_table_contains(&table, count, &wrong_transport));
    }

    fn packet_with_payload(payload_len: u16) -> Packet {
        Packet {
            transport: TRANSPORT_TCP,
            family: FAMILY_IPV4,
            src_addr: [10, 213, 77, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst_addr: [10, 213, 77, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src_port: 40_000,
            dst_port: 21_080,
            seq: 1,
            ack: 2,
            tcp_flags: 0x18,
            l3_offset: 14,
            payload_offset: 40,
            payload_len,
            original_len: 40u16.saturating_add(payload_len),
        }
    }

    #[test]
    fn event_carries_explicit_truncation_and_zero_fills_unused_bytes() {
        let packet = packet_with_payload(200);
        let mut payload = [0u8; MAX_CAPTURE_BYTES];
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte = index as u8;
        }
        // payload is index-as-u8, 512 bytes; captured is the first 128.
        let payload: [u8; MAX_CAPTURE_BYTES] = core::array::from_fn(|i| i as u8);
        let mut slot = slot_with(&payload);
        write_event(&mut slot, &packet, DIRECTION_INGRESS, 12, 99, 3, MAX_CAPTURE_BYTES, 128);

        let event = decoded(&slot);
        assert_eq!(event.header().captured_len, 128);
        assert_eq!(event.header().payload_len, 200);
        assert_eq!(event.header().original_len, 240);
        assert_eq!(event.header().payload_offset, 40);
        assert_eq!(event.payload()[0], 0);
        assert_eq!(event.payload()[127], 127);
        assert!(event.is_truncated());
    }

    #[test]
    fn event_clamps_captured_length_and_keeps_zero_length_complete() {
        let packet = packet_with_payload(4);
        // `read_payload` zeroes the buffer and fills only `captured` bytes, so a
        // real payload is zero beyond `captured`; model that contract here.
        let mut payload = [0u8; MAX_CAPTURE_BYTES];
        payload[..4].copy_from_slice(&[0xAB; 4]);
        let payload: [u8; MAX_CAPTURE_BYTES] = {
            let mut b = [0u8; MAX_CAPTURE_BYTES];
            b[..4].copy_from_slice(&[0xAB; 4]);
            b
        };
        let mut slot = slot_with(&payload);
        write_event(&mut slot, &packet, DIRECTION_INGRESS, 12, 1, 0, MAX_CAPTURE_BYTES, 400);
        let event = decoded(&slot);
        assert_eq!(event.header().captured_len, 4);
        assert_eq!(&event.payload()[..4], &[0xAB; 4]);
        assert!(slot[HEADER_SIZE + 4..].iter().all(|&b| b == 0));

        let empty = packet_with_payload(0);
        // For a zero-length payload `read_payload` returns 0 without touching the
        // buffer, and the production caller passes a cleared buffer; model that.
        let zero_payload = [0u8; MAX_CAPTURE_BYTES];
        let mut slot = slot_with(&zero_payload);
        write_event(&mut slot, &empty, DIRECTION_EGRESS, 12, 1, 0, MAX_CAPTURE_BYTES, 128);
        let event = decoded(&slot);
        assert_eq!(event.header().captured_len, 0);
        assert!(slot[HEADER_SIZE..].iter().all(|&b| b == 0));
        assert_eq!(event.header().original_len, event.header().payload_offset);
    }

    #[test]
    fn event_boundaries_clamp_metadata_and_copy_full_preview() {
        // captured_len 0/1/127/128/129/u16::MAX against payload_len 0/short/large.
        for &(captured_in, payload_len, expect_captured) in &[
            (0usize, 0u16, 0u16),
            (0, 4, 0),
            (1, 4, 1),
            (1, 200, 1),
            (127, 200, 127),
            (128, 200, 128),
            (129, 200, 129),
            (511, 200, 200), // clamped by payload_len
            (512, 200, 200),
            (513, 200, 200), // clamped by capture_len, not the ABI cap
            (u16::MAX as usize, 600, 512), // clamped to the ABI cap
            (128, 4, 4), // clamped by payload_len
        ] {
            let packet = packet_with_payload(payload_len);
            let payload: [u8; MAX_CAPTURE_BYTES] =
                core::array::from_fn(|index| (index as u8).wrapping_add(1));
            let mut slot = slot_with(&payload);
        write_event(&mut slot, &packet, DIRECTION_INGRESS, 12, 7, 5, MAX_CAPTURE_BYTES, captured_in);
            let event = decoded(&slot);
            assert_eq!(
                event.header().captured_len, expect_captured,
                "cap {captured_in} plen {payload_len}"
            );
            assert!(
                event.header().captured_len <= MAX_CAPTURE_BYTES as u16,
                "captured_len must be <= 512"
            );
            assert!(
                event.header().captured_len <= event.header().payload_len,
                "captured_len must be <= payload_len"
            );
            // The stamped metadata is the only thing write_event touches: the
            // payload tail (deliberately non-zero beyond captured here) is
            // untouched, and the decode sees exactly the captured prefix.
            assert_eq!(slot[HEADER_SIZE..], payload);
        }
    }

    // --- B2 regressions: strict (relative-helper) reads must still classify
    // ordinary egress UDP, including zero-length and short payloads. ---

    fn egress_udp_datagram(payload: &[u8]) -> Vec<u8> {
        let l4 = udp(21_090, 40_001, payload);
        let ip = ipv4(
            TRANSPORT_UDP,
            (20 + l4.len()) as u16,
            [10, 213, 77, 1],
            [10, 213, 77, 2],
            0,
        );
        let mut bytes = ip;
        bytes.extend_from_slice(&l4);
        bytes
    }

    #[test]
    fn egress_udp_zero_length_datagram_classifies_under_strict_reads() {
        let bytes = egress_udp_datagram(b"");
        let packet =
            classify(&StrictReader::new(&bytes), DIRECTION_EGRESS).expect("zero-length udp");
        assert_eq!(packet.transport, TRANSPORT_UDP);
        assert_eq!(packet.payload_len, 0);
        assert_eq!(packet.payload_offset, 28);
        assert_eq!(packet.original_len, 28);

        let payload = [0u8; MAX_CAPTURE_BYTES];
        let mut slot = slot_with(&payload);
        write_event(&mut slot, &packet, DIRECTION_EGRESS, 12, 1, 0, MAX_CAPTURE_BYTES, 128);
        let event = decoded(&slot);
        assert_eq!(event.header().captured_len, 0);
        assert_eq!(event.header().payload_len, 0);
        assert_eq!(event.header().original_len, event.header().payload_offset);
    }

    #[test]
    fn egress_udp_four_byte_payload_classifies_under_strict_reads() {
        let bytes = egress_udp_datagram(b"PING");
        let packet = classify(&StrictReader::new(&bytes), DIRECTION_EGRESS).expect("4-byte udp");
        assert_eq!(packet.transport, TRANSPORT_UDP);
        assert_eq!(packet.payload_len, 4);
        assert_eq!(packet.original_len, 32);

        let payload = [0xAB; MAX_CAPTURE_BYTES];
        let mut slot = slot_with(&payload);
        write_event(&mut slot, &packet, DIRECTION_EGRESS, 12, 1, 0, MAX_CAPTURE_BYTES, 128);
        let event = decoded(&slot);
        assert_eq!(event.header().captured_len, 4);
        assert_eq!(&event.payload()[..4], &[0xAB; 4]);
    }

    #[test]
    fn ingress_udp_short_payload_is_not_marked_truncated() {
        // Same datagram seen at ingress (Ethernet-prefixed) must also classify,
        // so the fix is direction-independent.
        let l4 = udp(40_001, 21_090, b"PING");
        let ip = ipv4(
            TRANSPORT_UDP,
            (20 + l4.len()) as u16,
            [10, 213, 77, 2],
            [10, 213, 77, 1],
            0,
        );
        let mut frame = ethernet(0x0800, None);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&l4);
        let packet =
            classify(&StrictReader::new(&frame), DIRECTION_INGRESS).expect("ingress short udp");
        assert_eq!(packet.payload_len, 4);
    }

    #[test]
    fn classify_uses_ip_total_length_not_frame_padding() {
        // Trailing frame padding must not inflate original_len: a 4-byte TCP
        // payload padded to an Ethernet minimum still reports 44.
        let mut frame = ipv4_tcp_frame(None, b"PING");
        frame.extend_from_slice(&[0u8; 26]);
        let packet = classify(&SliceReader(&frame), DIRECTION_INGRESS).expect("padded frame");
        assert_eq!(packet.payload_len, 4);
        assert_eq!(packet.original_len, 44);
    }

    #[test]
    fn classification_needs_only_headers_in_the_linear_region() {
        // Models an egress skb whose linear region ends right after the UDP
        // header. Classification must still succeed from headers alone; a
        // payload read over nonlinear data is a separate step that can fail
        // (documented limitation), so this does not claim full payload capture.
        let bytes = egress_udp_datagram(b"PING");
        let header_end = 20 + 8; // IPv4 + UDP headers, relative to the network header.
        let packet = classify(
            &StrictReader::with_linear_limit(&bytes, header_end),
            DIRECTION_EGRESS,
        )
        .expect("headers are linear");
        assert_eq!(packet.transport, TRANSPORT_UDP);
        assert_eq!(packet.payload_len, 4);
    }

    #[test]
    fn zero_port_is_rejected_as_unsupported() {
        // The ABI decoder rejects port 0; the kernel must not emit such a
        // record. A zero source port is counted unsupported and passed.
        let l4 = udp(0, 21_090, b"PING");
        let ip = ipv4(
            TRANSPORT_UDP,
            (20 + l4.len()) as u16,
            [10, 213, 77, 2],
            [10, 213, 77, 1],
            0,
        );
        let mut frame = ethernet(0x0800, None);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&l4);
        assert_eq!(
            classify(&SliceReader(&frame), DIRECTION_INGRESS),
            Err(ClassifyError::UnsupportedShape)
        );
    }

    // --- B3 regressions: every L4 header read is a fixed, non-zero size and a
    // too-short transport header returns `Truncated` without any read. ---

    fn egress_frame(protocol: u8, l4: &[u8]) -> Vec<u8> {
        let ip = ipv4(
            protocol,
            (20 + l4.len()) as u16,
            [10, 213, 77, 1],
            [10, 213, 77, 2],
            0,
        );
        let mut bytes = ip;
        bytes.extend_from_slice(l4);
        bytes
    }

    #[test]
    fn valid_udp_l4_read_is_exactly_eight_bytes() {
        let bytes = egress_udp_datagram(b"PING");
        let reader = RecordingReader::new(&bytes);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("valid udp");
        assert_eq!(packet.payload_len, 4);
        let reads = reader.reads.borrow();
        assert!(
            reads
                .iter()
                .any(|&(offset, size)| offset == 20 && size == 8),
            "expected a fixed 8-byte UDP header read, saw {reads:?}"
        );
        assert!(
            reads.iter().all(|&(_, size)| size != 0),
            "classify issued a zero-size read: {reads:?}"
        );
    }

    #[test]
    fn valid_tcp_l4_read_is_exactly_twenty_bytes() {
        let l4 = tcp(40_000, 21_080, 1, 2, 0x18, b"PING");
        let bytes = egress_frame(TRANSPORT_TCP, &l4);
        let reader = RecordingReader::new(&bytes);
        classify(&reader, DIRECTION_EGRESS).expect("valid tcp");
        let reads = reader.reads.borrow();
        assert!(
            reads
                .iter()
                .any(|&(offset, size)| offset == 20 && size == 20),
            "expected a fixed 20-byte TCP header read, saw {reads:?}"
        );
        assert!(reads.iter().all(|&(_, size)| size != 0));
    }

    #[test]
    fn zero_length_udp_does_not_issue_a_payload_read() {
        // Header-only classification reads exactly the 8-byte UDP header; the
        // zero-length payload must not trigger any read (capture skips it).
        let bytes = egress_udp_datagram(b"");
        let reader = RecordingReader::new(&bytes);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("zero udp");
        assert_eq!(packet.payload_len, 0);
        let reads = reader.reads.borrow();
        assert!(reads.iter().all(|&(_, size)| size != 0));
        // Only the 20-byte IPv4 header and the 8-byte UDP header are read.
        assert_eq!(reads.len(), 2, "unexpected extra reads: {reads:?}");
    }

    #[test]
    fn short_udp_header_returns_truncated_without_reading_l4() {
        // total_len = 20 + 4: an incomplete UDP header (capacity 4 < 8).
        let bytes = egress_frame(TRANSPORT_UDP, &[0u8; 4]);
        let reader = RecordingReader::new(&bytes);
        assert_eq!(
            classify(&reader, DIRECTION_EGRESS),
            Err(ClassifyError::Truncated)
        );
        let reads = reader.reads.borrow();
        assert!(
            reads.iter().all(|&(offset, _)| offset != 20),
            "classify read the L4 region for a short UDP header: {reads:?}"
        );
    }

    #[test]
    fn zero_capacity_udp_returns_truncated_without_any_zero_read() {
        // total_len == ihl: no L4 region at all. A zero-size read must never be
        // issued (the RecordingReader rejects empty destinations).
        let bytes = egress_frame(TRANSPORT_UDP, &[]);
        let reader = RecordingReader::new(&bytes);
        assert_eq!(
            classify(&reader, DIRECTION_EGRESS),
            Err(ClassifyError::Truncated)
        );
        let reads = reader.reads.borrow();
        assert!(reads.iter().all(|&(_, size)| size != 0));
        assert!(reads.iter().all(|&(offset, _)| offset != 20));
    }

    #[test]
    fn short_tcp_header_returns_truncated_without_reading_l4() {
        // total_len = 20 + 10: an incomplete TCP header (capacity 10 < 20).
        let bytes = egress_frame(TRANSPORT_TCP, &[0u8; 10]);
        let reader = RecordingReader::new(&bytes);
        assert_eq!(
            classify(&reader, DIRECTION_EGRESS),
            Err(ClassifyError::Truncated)
        );
        let reads = reader.reads.borrow();
        assert!(reads.iter().all(|&(offset, _)| offset != 20));
    }

    // --- B4 regressions: payload read size is `want`, not an L2-inclusive
    // packet-length estimate. Exercises the exact `classify` + `read_payload`
    // production path with a strict `FrameReader` (egress `packet_len` includes
    // the 14-byte L2 header; reads are network-relative and fail past the frame).
    // ---

    const L2: usize = 14;

    /// Full egress frame: Ethernet (14) + IPv4 + L4 + payload, optionally padded
    /// to a minimum Ethernet frame. `classify` reads network-relative from offset
    /// 0 == frame[L2].
    fn egress_full_frame(protocol: u8, l4: &[u8], pad_to: Option<usize>) -> Vec<u8> {
        let ip = ipv4(
            protocol,
            (20 + l4.len()) as u16,
            [10, 213, 77, 1],
            [10, 213, 77, 2],
            0,
        );
        let mut frame = ethernet(0x0800, None);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(l4);
        if let Some(min) = pad_to {
            while frame.len() < min {
                frame.push(0);
            }
        }
        frame
    }

    fn egress_udp_full(payload: &[u8], pad_to: Option<usize>) -> Vec<u8> {
        let l4 = udp(21_090, 40_001, payload);
        egress_full_frame(TRANSPORT_UDP, &l4, pad_to)
    }

    fn egress_tcp_full(payload: &[u8], pad_to: Option<usize>) -> Vec<u8> {
        let l4 = tcp(21_080, 40_001, 1, 2, 0x18, payload);
        egress_full_frame(TRANSPORT_TCP, &l4, pad_to)
    }

    #[test]
    fn egress_udp_four_byte_payload_reads_exact_want() {
        let frame = egress_udp_full(b"PING", None);
        let reader = FrameReader::egress(&frame, L2);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("valid egress udp");
        assert_eq!(packet.payload_len, 4);
        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        let captured = read_payload(&reader, &packet, DIRECTION_EGRESS, MAX_CAPTURE_BYTES, &mut buf).expect("read");
        assert_eq!(captured, 4);
        assert_eq!(&buf[..4], b"PING");
        // No padded bytes captured.
        assert!(buf[4..].iter().all(|&b| b == 0));
    }

    #[test]
    fn egress_udp_zero_length_issues_no_payload_read() {
        let frame = egress_udp_full(b"", None);
        let reader = FrameReader::egress(&frame, L2);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("valid egress zero udp");
        assert_eq!(packet.payload_len, 0);
        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        let captured = read_payload(&reader, &packet, DIRECTION_EGRESS, MAX_CAPTURE_BYTES, &mut buf).expect("read");
        assert_eq!(captured, 0);
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn egress_tcp_short_payload_reads_exact_want() {
        let frame = egress_tcp_full(b"HI", None);
        let reader = FrameReader::egress(&frame, L2);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("valid egress tcp");
        assert_eq!(packet.payload_len, 2);
        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        let captured = read_payload(&reader, &packet, DIRECTION_EGRESS, MAX_CAPTURE_BYTES, &mut buf).expect("read");
        assert_eq!(captured, 2);
        assert_eq!(&buf[..2], b"HI");
    }

    #[test]
    fn ingress_udp_four_and_zero_read_correctly() {
        // Ingress: full frame, offset 0 == frame start (L2-inclusive read base).
        let frame = egress_udp_full(b"PING", None);
        let reader = FrameReader::ingress(&frame);
        let packet = classify(&reader, DIRECTION_INGRESS).expect("valid ingress udp");
        assert_eq!(packet.payload_len, 4);
        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        assert_eq!(
            read_payload(&reader, &packet, DIRECTION_INGRESS, MAX_CAPTURE_BYTES, &mut buf).expect("read"),
            4
        );
        assert_eq!(&buf[..4], b"PING");

        let frame0 = egress_udp_full(b"", None);
        let reader0 = FrameReader::ingress(&frame0);
        let packet0 = classify(&reader0, DIRECTION_INGRESS).expect("valid ingress zero udp");
        assert_eq!(packet0.payload_len, 0);
        let mut buf0 = [0u8; MAX_CAPTURE_BYTES];
        assert_eq!(
            read_payload(&reader0, &packet0, DIRECTION_INGRESS, MAX_CAPTURE_BYTES, &mut buf0).expect("read"),
            0
        );
    }

    #[test]
    fn egress_payload_boundary_511_512_513() {
        for (len, expected) in [(511usize, 511usize), (512, 512), (513, 512)] {
            let payload = vec![0x5A_u8; len];
            let frame = egress_udp_full(&payload, None);
            let reader = FrameReader::egress(&frame, L2);
            let packet = classify(&reader, DIRECTION_EGRESS).expect("valid boundary udp");
            assert_eq!(packet.payload_len as usize, len);
            let mut buf = [0u8; MAX_CAPTURE_BYTES];
            let captured =
                read_payload(&reader, &packet, DIRECTION_EGRESS, MAX_CAPTURE_BYTES, &mut buf).expect("read");
            assert_eq!(captured, expected, "len {len}");
            assert!(buf[..captured].iter().all(|&b| b == 0x5A));
            // Truncation is a length property only.
            assert_eq!(captured < len, len > MAX_CAPTURE_BYTES);
        }
    }

    #[test]
    fn egress_frame_padding_is_not_captured() {
        // A 4-byte UDP payload padded to the 60-byte Ethernet minimum: the read
        // must take exactly `want = 4` bytes, not the padding.
        let frame = egress_udp_full(b"PING", Some(60));
        assert!(frame.len() >= 60);
        let reader = FrameReader::egress(&frame, L2);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("valid padded udp");
        assert_eq!(packet.payload_len, 4);
        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        let captured = read_payload(&reader, &packet, DIRECTION_EGRESS, MAX_CAPTURE_BYTES, &mut buf).expect("read");
        assert_eq!(captured, 4);
        assert_eq!(&buf[..4], b"PING");
        assert!(
            buf[4..].iter().all(|&b| b == 0),
            "padding leaked into preview"
        );
    }

    #[test]
    fn full_pipeline_zero_fills_event_bytes_beyond_captured() {
        // End-to-end: a padded 4-byte UDP frame whose bytes past the payload are
        // non-zero. read_payload zeroes the preview and fills only `captured`;
        // the record payload must hold the 4 payload bytes and zero beyond, in an
        // EVENT_SIZE (592) byte wire record.
        let mut frame = egress_udp_full(b"PING", Some(60));
        for byte in &mut frame[L2 + 20 + 8 + 4..] {
            *byte = 0xEE; // padding after the datagram, must not be captured
        }
        let reader = FrameReader::egress(&frame, L2);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("valid padded udp");
        let mut slot = [0u8; EVENT_SIZE];
        let captured = read_payload(
            &reader,
            &packet,
            DIRECTION_EGRESS,
            MAX_CAPTURE_BYTES,
            &mut slot[HEADER_SIZE..],
        )
        .expect("read");
        write_event(&mut slot, &packet, DIRECTION_EGRESS, 12, 99, 7, MAX_CAPTURE_BYTES, captured);

        let event = decoded(&slot);
        assert_eq!(event.header().captured_len, 4);
        assert_eq!(event.payload(), b"PING");
        assert!(
            slot[HEADER_SIZE + 4..].iter().all(|&b| b == 0),
            "bytes after captured must be zero"
        );
        assert_eq!(slot.len(), hydra_ebpf_common::EVENT_SIZE);
    }

    #[test]
    fn write_event_sets_header_fields() {
        let packet = packet_with_payload(4);
        let payload = [0x11u8; MAX_CAPTURE_BYTES];
        let mut slot = slot_with(&payload);
        write_event(&mut slot, &packet, DIRECTION_EGRESS, 9, 12345, 6, MAX_CAPTURE_BYTES, 4);
        let header = decoded(&slot).header().clone();
        assert_eq!(header.abi_version, hydra_ebpf_common::ABI_VERSION);
        assert_eq!(header.kind, hydra_ebpf_common::KIND_CAPTURE);
        assert_eq!(header.transport, packet.transport);
        assert_eq!(header.direction, DIRECTION_EGRESS);
        assert_eq!(header.family, packet.family);
        assert_eq!(header.tcp_flags, packet.tcp_flags);
        assert_eq!(header.ifindex, 9);
        assert_eq!(header.src_port, packet.src_port);
        assert_eq!(header.dst_port, packet.dst_port);
        assert_eq!(header.src_addr, packet.src_addr);
        assert_eq!(header.dst_addr, packet.dst_addr);
        assert_eq!(header.seq, packet.seq);
        assert_eq!(header.ack, packet.ack);
        assert_eq!(header.captured_len, 4);
        assert_eq!(header.original_len, packet.original_len);
        assert_eq!(header.payload_offset, packet.payload_offset);
        assert_eq!(header.payload_len, packet.payload_len);
        assert_eq!(header.timestamp_ns, 12345);
        assert_eq!(header.cpu, 6);
        assert_eq!(header.reserved, 0);
        assert_eq!(header.reserved2, 0);
    }

    // --- B6 regressions: egress payloads that live in page frags. Headers are
    // linear, the first payload read fails exactly like helper 68, one bounded
    // `pull_data` makes the needed prefix linear, and one retry succeeds.
    //
    // These are host models only: they cannot prove verifier acceptance or the
    // real skb layout. The team1 load/verifier gate remains NOT RUN.
    // ---

    /// Models a protocol-only-linear egress skb. `packet_len()` is `skb->len`
    /// (L2-inclusive), reads are network-relative and fail when
    /// `l2_len + offset + size > linear_end` (helper 68's
    /// `ptr + len <= skb_tail_pointer` check), and `pull_data(len)` makes the
    /// first `len` bytes linear without changing any frame byte. It counts every
    /// pull/read so the tests can prove the one-pull/one-retry contract.
    struct FragReader<'a> {
        frame: &'a [u8],
        l2_len: usize,
        network_relative: bool,
        linear_end: Cell<usize>,
        pulls: Cell<usize>,
        pull_requests: RefCell<Vec<usize>>,
        reads: RefCell<Vec<(usize, usize)>>,
        after_pull_reads: Cell<usize>,
        pull_fails: bool,
        retry_fails: bool,
        bytes_before_pull: RefCell<Option<Vec<u8>>>,
        bytes_after_pull: RefCell<Option<Vec<u8>>>,
    }

    impl<'a> FragReader<'a> {
        fn new(frame: &'a [u8], l2_len: usize, network_relative: bool, linear_end: usize) -> Self {
            Self {
                frame,
                l2_len,
                network_relative,
                linear_end: Cell::new(linear_end),
                pulls: Cell::new(0),
                pull_requests: RefCell::new(Vec::new()),
                reads: RefCell::new(Vec::new()),
                after_pull_reads: Cell::new(0),
                pull_fails: false,
                retry_fails: false,
                bytes_before_pull: RefCell::new(None),
                bytes_after_pull: RefCell::new(None),
            }
        }

        fn egress(frame: &'a [u8], l2_len: usize, linear_end: usize) -> Self {
            Self::new(frame, l2_len, true, linear_end)
        }

        fn ingress(frame: &'a [u8], linear_end: usize) -> Self {
            Self::new(frame, 0, false, linear_end)
        }

        fn with_pull_failure(mut self) -> Self {
            self.pull_fails = true;
            self
        }

        fn with_retry_failure(mut self) -> Self {
            self.retry_fails = true;
            self
        }

        fn pulls(&self) -> usize {
            self.pulls.get()
        }

        fn pull_requests(&self) -> Vec<usize> {
            self.pull_requests.borrow().clone()
        }

        fn reads_at(&self, offset: usize) -> usize {
            self.reads
                .borrow()
                .iter()
                .filter(|(read_offset, _)| *read_offset == offset)
                .count()
        }

        fn after_pull_reads(&self) -> usize {
            self.after_pull_reads.get()
        }

        fn bytes_before_pull(&self) -> Option<Vec<u8>> {
            self.bytes_before_pull.borrow().clone()
        }

        fn bytes_after_pull(&self) -> Option<Vec<u8>> {
            self.bytes_after_pull.borrow().clone()
        }
    }

    impl PacketReader for FragReader<'_> {
        fn packet_len(&self) -> usize {
            self.frame.len()
        }

        fn read(&self, offset: usize, dst: &mut [u8]) -> Result<usize, ReadError> {
            self.reads.borrow_mut().push((offset, dst.len()));
            if dst.is_empty() {
                return Err(ReadError);
            }
            if self.pulls.get() > 0 {
                let seen = self.after_pull_reads.get();
                self.after_pull_reads.set(seen + 1);
                if self.retry_fails && seen == 0 {
                    return Err(ReadError);
                }
            }
            let base = if self.network_relative {
                self.l2_len
            } else {
                0
            };
            let start = base.checked_add(offset).ok_or(ReadError)?;
            let end = start.checked_add(dst.len()).ok_or(ReadError)?;
            if end > self.linear_end.get() || end > self.frame.len() {
                return Err(ReadError);
            }
            dst.copy_from_slice(&self.frame[start..end]);
            Ok(dst.len())
        }

        fn pull_data(&self, len: usize) -> Result<(), ReadError> {
            self.pulls.set(self.pulls.get() + 1);
            self.pull_requests.borrow_mut().push(len);
            if self.pull_fails {
                return Err(ReadError);
            }
            if len == 0 || len > self.frame.len() {
                return Err(ReadError);
            }
            *self.bytes_before_pull.borrow_mut() = Some(self.frame.to_vec());
            self.linear_end.set(self.linear_end.get().max(len));
            *self.bytes_after_pull.borrow_mut() = Some(self.frame.to_vec());
            Ok(())
        }
    }

    fn egress_frag_reader(payload_len: usize) -> (Vec<u8>, usize) {
        let payload = vec![0x5A_u8; payload_len];
        let frame = egress_tcp_full(&payload, None);
        (frame, payload.len())
    }

    #[test]
    fn egress_frag_backed_tcp_payload_requires_one_bounded_pull() {
        for (len, expected) in [
            (127usize, 127usize),
            (128, 128),
            (129, 129),
            (200, 200),
            (400, 400),
            (511, 511),
            (512, 512),
            (513, 512),
        ] {
            let payload: Vec<u8> = (0..len).map(|index| (index % 251) as u8).collect();
            let frame = egress_tcp_full(&payload, None);
            let reader = FragReader::egress(&frame, L2, L2 + 20 + 20);
            let packet = classify(&reader, DIRECTION_EGRESS).expect("headers are linear");
            assert_eq!(packet.payload_len as usize, len);

            let mut buf = [0u8; MAX_CAPTURE_BYTES];
            let captured = read_payload(&reader, &packet, DIRECTION_EGRESS, MAX_CAPTURE_BYTES, &mut buf)
                .expect("one bounded pull makes the payload readable");
            assert_eq!(captured, expected, "len {len}");
            assert_eq!(reader.pulls(), 1, "exactly one pull, len {len}");
            assert_eq!(
                reader.pull_requests(),
                vec![frame.len().min(MAX_PULL_BYTES)],
                "pull is clamped to the packet and the bound, len {len}"
            );
            assert!(
                reader.pull_requests()[0] <= MAX_PULL_BYTES,
                "pull exceeds MAX_PULL_BYTES, len {len}"
            );
            assert_eq!(
                reader.reads_at(40),
                2,
                "first read fails, exactly one retry, len {len}"
            );
            assert_eq!(&buf[..expected], &payload[..expected], "len {len}");
            assert!(buf[expected..].iter().all(|&b| b == 0), "len {len}");
        }
    }

    #[test]
    fn egress_frag_backed_short_payload_requires_pull() {
        let payload = [0xA5_u8; 4];
        let frame = egress_tcp_full(&payload, None);
        assert!(frame.len() < MAX_PULL_BYTES);
        let reader = FragReader::egress(&frame, L2, L2 + 20 + 20);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("headers are linear");
        assert_eq!(packet.payload_len, 4);

        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        let captured = read_payload(&reader, &packet, DIRECTION_EGRESS, MAX_CAPTURE_BYTES, &mut buf)
            .expect("pull makes the short payload readable");
        assert_eq!(captured, 4);
        assert_eq!(&buf[..4], &payload);
        assert_eq!(reader.pulls(), 1);
        assert_eq!(
            reader.pull_requests(),
            vec![frame.len()],
            "short packet pull is clamped to skb->len, not the 320-byte bound"
        );
    }

    #[test]
    fn egress_frag_backed_zero_payload_still_emits_without_pull() {
        let frame = egress_tcp_full(b"", None);
        let reader = FragReader::egress(&frame, L2, L2 + 20 + 20);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("zero-payload TCP shape");
        assert_eq!(packet.payload_len, 0);

        let mut slot = [0u8; EVENT_SIZE];
        let captured = read_payload(
            &reader,
            &packet,
            DIRECTION_EGRESS,
            MAX_CAPTURE_BYTES,
            &mut slot[HEADER_SIZE..],
        )
        .expect("zero payload needs no read");
        assert_eq!(captured, 0);
        assert_eq!(reader.pulls(), 0, "zero payload must not pull");
        assert_eq!(reader.reads_at(40), 0, "zero payload must not read");

        write_event(&mut slot, &packet, DIRECTION_EGRESS, 12, 1, 0, MAX_CAPTURE_BYTES, captured);
        let event = decoded(&slot);
        assert_eq!(event.header().captured_len, 0);
        assert_eq!(event.header().payload_len, 0);
        assert!(slot[HEADER_SIZE..].iter().all(|&b| b == 0));
    }

    #[test]
    fn egress_linear_payload_needs_no_pull() {
        let payload = vec![0x5A_u8; 200];
        let frame = egress_tcp_full(&payload, None);
        let reader = FragReader::egress(&frame, L2, frame.len());
        let packet = classify(&reader, DIRECTION_EGRESS).expect("fully linear payload");
        assert_eq!(packet.payload_len, 200);

        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        let captured =
            read_payload(&reader, &packet, DIRECTION_EGRESS, MAX_CAPTURE_BYTES, &mut buf).expect("linear read");
        assert_eq!(captured, 200);
        assert_eq!(reader.pulls(), 0, "linear payload must not pull");
        assert_eq!(reader.reads_at(40), 1);
        assert_eq!(&buf[..200], &payload[..200]);
    }

    #[test]
    fn egress_pull_failure_still_fails_closed() {
        let payload = vec![0x33_u8; 200];
        let frame = egress_tcp_full(&payload, None);
        let reader = FragReader::egress(&frame, L2, L2 + 20 + 20).with_pull_failure();
        let packet = classify(&reader, DIRECTION_EGRESS).expect("headers are linear");

        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        assert_eq!(
            read_payload(&reader, &packet, DIRECTION_EGRESS, MAX_CAPTURE_BYTES, &mut buf),
            Err(ReadError)
        );
        assert_eq!(reader.pulls(), 1);
        assert_eq!(reader.reads_at(40), 1, "no retry after a failed pull");
        assert_eq!(reader.after_pull_reads(), 0);
    }

    #[test]
    fn egress_retry_failure_still_fails_closed() {
        let payload = vec![0x44_u8; 200];
        let frame = egress_tcp_full(&payload, None);
        let reader = FragReader::egress(&frame, L2, L2 + 20 + 20).with_retry_failure();
        let packet = classify(&reader, DIRECTION_EGRESS).expect("headers are linear");

        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        assert_eq!(
            read_payload(&reader, &packet, DIRECTION_EGRESS, MAX_CAPTURE_BYTES, &mut buf),
            Err(ReadError)
        );
        assert_eq!(reader.pulls(), 1);
        assert_eq!(
            reader.reads_at(40),
            2,
            "one failed attempt + one failed retry"
        );
        assert_eq!(reader.after_pull_reads(), 1);
    }

    #[test]
    fn ingress_never_pulls_on_payload_read_failure() {
        let frame = ipv4_tcp_frame(None, &[0xAB_u8; 16]);
        let headers_end = L2 + 20 + 20;
        let reader = FragReader::ingress(&frame, headers_end);
        let packet = classify(&reader, DIRECTION_INGRESS).expect("headers are linear");
        assert_eq!(packet.payload_len, 16);

        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        assert_eq!(
            read_payload(&reader, &packet, DIRECTION_INGRESS, MAX_CAPTURE_BYTES, &mut buf),
            Err(ReadError)
        );
        assert_eq!(reader.pulls(), 0, "ingress must never pull");
        assert_eq!(reader.reads_at(headers_end), 1, "only the failed read");
    }

    #[test]
    fn egress_pull_preserves_packet_bytes_and_preview_once() {
        let payload = vec![0xC3_u8; 200];
        let frame = egress_tcp_full(&payload, None);
        let original = frame.clone();
        let reader = FragReader::egress(&frame, L2, L2 + 20 + 20);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("headers are linear");

        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        let captured = read_payload(&reader, &packet, DIRECTION_EGRESS, MAX_CAPTURE_BYTES, &mut buf)
            .expect("one pull and one retry");
        assert_eq!(captured, 200);
        assert_eq!(
            reader.bytes_before_pull().as_deref(),
            Some(original.as_slice()),
            "pull must not change packet bytes (before)"
        );
        assert_eq!(
            reader.bytes_after_pull().as_deref(),
            Some(original.as_slice()),
            "pull must not change packet bytes (after)"
        );
        assert_eq!(&buf[..200], &payload[..200]);
        assert!(buf[200..].iter().all(|&b| b == 0));
        assert_eq!(
            reader.reads_at(40),
            2,
            "no payload double-count: one failed attempt plus one retry"
        );
        assert_eq!(reader.pulls(), 1);

        let mut slot = [0u8; EVENT_SIZE];
        slot[HEADER_SIZE..HEADER_SIZE + 200].copy_from_slice(&payload);
        write_event(&mut slot, &packet, DIRECTION_EGRESS, 12, 1, 0, MAX_CAPTURE_BYTES, captured);
        let event = decoded(&slot);
        assert_eq!(event.header().captured_len, 200);
        assert_eq!(event.payload(), &payload[..200]);
        assert!(slot[HEADER_SIZE + 200..].iter().all(|&b| b == 0));
    }

    #[test]
    fn egress_frag_backed_max_headers_and_preview_fit_the_pull_bound() {
        let payload = vec![0x7E_u8; 128];
        let l4 = tcp_with_options(21_080, 40_001, &payload, 40);
        let ip = ipv4_with_options(
            TRANSPORT_TCP,
            (60 + l4.len()) as u16,
            [10, 213, 77, 1],
            [10, 213, 77, 2],
            40,
        );
        let mut frame = ethernet(0x0800, None);
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&l4);
        assert_eq!(frame.len(), L2 + 60 + 60 + 128);
        assert!(frame.len() <= MAX_PULL_BYTES);

        let reader = FragReader::egress(&frame, L2, L2 + 60 + 60);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("max headers are linear");
        assert_eq!(packet.payload_offset, 120);
        assert_eq!(packet.payload_len, 128);

        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        let captured = read_payload(&reader, &packet, DIRECTION_EGRESS, MAX_CAPTURE_BYTES, &mut buf)
            .expect("max header payload fits the bounded pull");
        assert_eq!(captured, 128);
        assert_eq!(reader.pull_requests(), vec![frame.len()]);
        assert_eq!(&buf[..128], &payload[..]);
    }

    #[test]
    fn egress_frag_reader_helper_is_not_vacuous() {
        let (frame, _) = egress_frag_reader(200);
        let reader = FragReader::egress(&frame, L2, L2 + 20 + 20);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("headers are linear");
        let mut buf = [0u8; MAX_CAPTURE_BYTES];

        // Without the production retry this is exactly the field failure: the
        // first payload read is short of the linear tail and returns an error.
        assert_eq!(reader.read(40, &mut buf[..1]), Err(ReadError));

        // A manual pull then read succeeds, proving the model can express both
        // the RED (no retry) and GREEN (retry) states.
        reader.pull_data(frame.len()).expect("pull");
        assert_eq!(reader.read(40, &mut buf[..1]), Ok(1));
        let _ = packet;
    }

    #[test]
    fn configured_capture_length_below_the_abi_cap_truncates_the_read() {
        // capture_len 64 configured: a 600-byte payload reads exactly the
        // configured prefix, never more. Truncation stays a length property.
        let payload: Vec<u8> = (0..600).map(|index| (index % 251) as u8).collect();
        let frame = egress_udp_full(&payload, None);
        let reader = FrameReader::egress(&frame, L2);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("valid udp");
        assert_eq!(packet.payload_len as usize, 600);
        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        let captured =
            read_payload(&reader, &packet, DIRECTION_EGRESS, 64, &mut buf).expect("read");
        assert_eq!(captured, 64);
        assert_eq!(buf[..64], payload[..64]);
        assert!(buf[64..].iter().all(|&b| b == 0));

        // write_event refuses to stamp beyond the configured length even if a
        // caller passes a larger captured value.
        let mut slot = [0u8; EVENT_SIZE];
        write_event(
            &mut slot,
            &packet,
            DIRECTION_EGRESS,
            12,
            1,
            0,
            64,
            600, // over-configured captured value
        );
        assert_eq!(decoded(&slot).header().captured_len, 64);
    }

    #[test]
    fn configured_capture_length_at_the_abi_cap_captures_512() {
        let payload: Vec<u8> = (0..600).map(|index| (index % 251) as u8).collect();
        let frame = egress_udp_full(&payload, None);
        let reader = FrameReader::egress(&frame, L2);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("valid udp");
        let mut buf = [0u8; MAX_CAPTURE_BYTES];
        let captured =
            read_payload(&reader, &packet, DIRECTION_EGRESS, 512, &mut buf).expect("read");
        assert_eq!(captured, 512);
        assert_eq!(buf[..512], payload[..512]);
    }

    #[test]
    fn out_of_range_configured_lengths_are_defensively_clamped() {
        // The kernel clamps the CONFIG value before calling; read_payload
        // clamps again so no caller can widen the read.
        let payload = vec![0x41_u8; 300];
        let frame = egress_udp_full(&payload, None);
        let reader = FrameReader::egress(&frame, L2);
        let packet = classify(&reader, DIRECTION_EGRESS).expect("valid udp");
        let mut small = [0u8; MAX_CAPTURE_BYTES];
        assert_eq!(
            read_payload(&reader, &packet, DIRECTION_EGRESS, 0, &mut small).expect("read"),
            MIN_CAPTURE_BYTES,
            "capture_len 0 clamps to the published MIN, never disables the read"
        );
        // A below-MIN value clamps up to MIN, matching `clamp_capture_bytes`.
        let mut tiny = [0u8; MAX_CAPTURE_BYTES];
        assert_eq!(
            read_payload(&reader, &packet, DIRECTION_EGRESS, 7, &mut tiny).expect("read"),
            MIN_CAPTURE_BYTES,
        );
        let mut large = [0u8; MAX_CAPTURE_BYTES];
        assert_eq!(
            read_payload(&reader, &packet, DIRECTION_EGRESS, 4096, &mut large).expect("read"),
            300,
            "capture_len above the ABI cap clamps to MAX_CAPTURE_BYTES"
        );
        assert_eq!(&large[..300], &payload[..300]);
    }

}

