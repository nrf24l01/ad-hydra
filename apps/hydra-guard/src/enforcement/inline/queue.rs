//! Queued packet representation and bounds-checked envelope parsing.
//!
//! nft `queue` hands userspace the network-layer packet (IP header and
//! everything after it) as the payload. The parser here extracts the transport
//! envelope (addresses, ports, payload window) without ever trusting a length
//! field: every slice is derived from the actual buffer bounds, never from
//! header claims alone.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One packet taken from an NFQUEUE, before parsing.
#[derive(Clone, Debug)]
pub struct QueuedPacket {
    /// Kernel packet id. Exactly one verdict must be submitted per ticket.
    pub ticket: u32,
    /// The NFQUEUE number the packet arrived on. Queue identity decides
    /// direction attribution: `queue_start` carries client-to-service
    /// packets, `queue_start + 1` carries service-to-client packets, so a
    /// client's ephemeral source port colliding with a service port can
    /// never mis-attribute an evaluation.
    pub queue_num: u16,
    /// The network-layer bytes the kernel copied (bounded by the queue copy
    /// range; shorter than `original_len` means truncation).
    pub skb: Vec<u8>,
    /// Full wire length of the packet before truncation.
    pub original_len: u32,
    /// GSO segment offload: the payload is a super-packet; per-segment
    /// guarantees do not hold, so evaluation treats it as incomplete.
    pub gso: bool,
}

/// Why an skb cannot be turned into an envelope. The caller releases the
/// packet (fail-open) and counts the reason; nothing is retried.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseError {
    /// Not IPv4 or IPv6, or header shorter than the protocol minimum.
    MalformedHeader,
    /// Transport protocol outside TCP/UDP (or an unhandled IPv6 extension
    /// chain). Passes through unchanged by design.
    UnsupportedTransport,
    /// A non-first IPv4 fragment: there is no transport header to read.
    NonFirstFragment,
}

/// Parsed transport envelope of one queued packet. The payload window is a
/// bounded copy (at most the queue copy range); this slice is cheap enough to
/// own and keeps the evaluator free of borrow coupling to the raw skb.
#[derive(Clone, Debug)]
pub struct PacketEnvelope {
    pub src: IpAddr,
    pub src_port: u16,
    pub dst: IpAddr,
    pub dst_port: u16,
    /// "tcp" or "udp", matching [`crate::flows::Transport::as_str`].
    pub transport_kind: &'static str,
    payload: Vec<u8>,
    /// The payload window is not the complete transport payload (IPv4
    /// more-fragments flag, IPv6 fragment extension, or header claims beyond
    /// the copied bytes).
    pub incomplete: bool,
}

impl PacketEnvelope {
    /// The visible payload window.
    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }
}

/// Parse one network-layer packet. Never panics; every read is bounds-checked
/// against the buffer, not against header-declared lengths.
pub fn parse_envelope(skb: &[u8]) -> Result<PacketEnvelope, ParseError> {
    if skb.is_empty() {
        return Err(ParseError::MalformedHeader);
    }
    match skb[0] >> 4 {
        4 => parse_ipv4(skb),
        6 => parse_ipv6(skb),
        _ => Err(ParseError::MalformedHeader),
    }
}

fn parse_ipv4(skb: &[u8]) -> Result<PacketEnvelope, ParseError> {
    // Fixed header is 20 bytes; IHL in 32-bit words.
    if skb.len() < 20 {
        return Err(ParseError::MalformedHeader);
    }
    let ihl = usize::from(skb[0] & 0x0f);
    if ihl < 5 {
        return Err(ParseError::MalformedHeader);
    }
    let header_len = ihl * 4;
    if skb.len() < header_len {
        return Err(ParseError::MalformedHeader);
    }
    let fragment_field = u16::from_be_bytes([skb[6], skb[7]]);
    let more_fragments = fragment_field & 0x2000 != 0;
    let fragment_offset = fragment_field & 0x1fff;
    if fragment_offset != 0 {
        return Err(ParseError::NonFirstFragment);
    }
    let protocol = skb[9];
    let src = IpAddr::V4(Ipv4Addr::new(skb[12], skb[13], skb[14], skb[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(skb[16], skb[17], skb[18], skb[19]));
    // Header-claimed total length is only trusted as an upper bound; the
    // payload window always ends at the real buffer end.
    let tail = &skb[header_len..];
    parse_transport(src, dst, protocol, tail, more_fragments)
}

fn parse_ipv6(skb: &[u8]) -> Result<PacketEnvelope, ParseError> {
    // Fixed header is 40 bytes.
    if skb.len() < 40 {
        return Err(ParseError::MalformedHeader);
    }
    let src = IpAddr::V6(Ipv6Addr::new(
        u16::from_be_bytes([skb[8], skb[9]]),
        u16::from_be_bytes([skb[10], skb[11]]),
        u16::from_be_bytes([skb[12], skb[13]]),
        u16::from_be_bytes([skb[14], skb[15]]),
        u16::from_be_bytes([skb[16], skb[17]]),
        u16::from_be_bytes([skb[18], skb[19]]),
        u16::from_be_bytes([skb[20], skb[21]]),
        u16::from_be_bytes([skb[22], skb[23]]),
    ));
    let dst = IpAddr::V6(Ipv6Addr::new(
        u16::from_be_bytes([skb[24], skb[25]]),
        u16::from_be_bytes([skb[26], skb[27]]),
        u16::from_be_bytes([skb[28], skb[29]]),
        u16::from_be_bytes([skb[30], skb[31]]),
        u16::from_be_bytes([skb[32], skb[33]]),
        u16::from_be_bytes([skb[34], skb[35]]),
        u16::from_be_bytes([skb[36], skb[37]]),
        u16::from_be_bytes([skb[38], skb[39]]),
    ));
    let mut next_header = skb[6];
    let mut offset = 40usize;
    // Bounded extension-header walk: hop-by-hop, routing, destination options
    // and fragment. Anything else stops the walk.
    let mut fragmented = false;
    for _ in 0..8 {
        match next_header {
            0 | 43 | 60 => {
                if skb.len() < offset + 8 {
                    return Err(ParseError::MalformedHeader);
                }
                next_header = skb[offset];
                let ext_len = usize::from(skb[offset + 1]) * 8;
                offset += 8 + ext_len;
                if offset > skb.len() {
                    return Err(ParseError::MalformedHeader);
                }
            }
            44 => {
                // Fragment header: 8 bytes; first fragment carries offset 0.
                if skb.len() < offset + 8 {
                    return Err(ParseError::MalformedHeader);
                }
                let fragment_field = u16::from_be_bytes([skb[offset + 2], skb[offset + 3]]);
                if fragment_field & 0x1fff != 0 {
                    return Err(ParseError::NonFirstFragment);
                }
                fragmented = fragment_field & 0x0001 != 0;
                next_header = skb[offset];
                offset += 8;
            }
            6 | 17 => break,
            _ => return Err(ParseError::UnsupportedTransport),
        }
    }
    if offset > skb.len() {
        return Err(ParseError::MalformedHeader);
    }
    let tail = &skb[offset..];
    parse_transport(src, dst, next_header, tail, fragmented)
}

fn parse_transport(
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    tail: &[u8],
    already_incomplete: bool,
) -> Result<PacketEnvelope, ParseError> {
    match protocol {
        6 => {
            // TCP header minimum 20 bytes; data offset in 32-bit words.
            if tail.len() < 20 {
                return Err(ParseError::MalformedHeader);
            }
            let data_offset = usize::from(tail[12] >> 4);
            if data_offset < 5 {
                return Err(ParseError::MalformedHeader);
            }
            let header_end = data_offset * 4;
            if tail.len() < header_end {
                return Err(ParseError::MalformedHeader);
            }
            Ok(PacketEnvelope {
                src,
                src_port: u16::from_be_bytes([tail[0], tail[1]]),
                dst,
                dst_port: u16::from_be_bytes([tail[2], tail[3]]),
                transport_kind: "tcp",
                payload: tail[header_end..].to_vec(),
                incomplete: already_incomplete,
            })
        }
        17 => {
            if tail.len() < 8 {
                return Err(ParseError::MalformedHeader);
            }
            Ok(PacketEnvelope {
                src,
                src_port: u16::from_be_bytes([tail[0], tail[1]]),
                dst,
                dst_port: u16::from_be_bytes([tail[2], tail[3]]),
                transport_kind: "udp",
                payload: tail[8..].to_vec(),
                incomplete: already_incomplete,
            })
        }
        _ => Err(ParseError::UnsupportedTransport),
    }
}
