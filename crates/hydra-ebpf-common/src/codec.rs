//! Explicit little-endian wire codec for [`CaptureHeader`] and
//! [`CaptureEvent`](crate::CaptureEvent).
//!
//! Encoding and decoding touch bytes only; no cast, transmute or alignment
//! assumption is used, so the decoder is safe on any host.

use crate::{
    ABI_VERSION, CaptureEvent, CaptureHeader, DIRECTION_EGRESS, DIRECTION_INGRESS, DecodeError,
    DecodedCapture, EVENT_SIZE, FAMILY_IPV4, FAMILY_IPV6, HEADER_SIZE, KIND_CAPTURE,
    MAX_CAPTURE_BYTES, TRANSPORT_TCP, TRANSPORT_UDP,
};

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

impl CaptureHeader {
    /// Validate a decoded header against the ABI v1 contract.
    ///
    /// # Errors
    ///
    /// Returns the first violated rule as a [`DecodeError`].
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.abi_version != ABI_VERSION {
            return Err(DecodeError::UnsupportedAbiVersion(self.abi_version));
        }
        if self.kind != KIND_CAPTURE {
            return Err(DecodeError::UnknownKind(self.kind));
        }
        if self.transport != TRANSPORT_TCP && self.transport != TRANSPORT_UDP {
            return Err(DecodeError::UnknownTransport(self.transport));
        }
        if self.direction != DIRECTION_INGRESS && self.direction != DIRECTION_EGRESS {
            return Err(DecodeError::UnknownDirection(self.direction));
        }
        if self.family != FAMILY_IPV4 && self.family != FAMILY_IPV6 {
            return Err(DecodeError::UnknownFamily(self.family));
        }
        if self.ifindex == 0 {
            return Err(DecodeError::ZeroIfindex);
        }
        if self.src_port == 0 || self.dst_port == 0 {
            return Err(DecodeError::ZeroPort);
        }
        if self.captured_len as usize > MAX_CAPTURE_BYTES {
            return Err(DecodeError::CapturedLenTooLarge(self.captured_len));
        }
        if self.captured_len > self.payload_len {
            return Err(DecodeError::CapturedExceedsPayload);
        }
        if self.original_len as u32 != self.payload_offset as u32 + self.payload_len as u32 {
            return Err(DecodeError::InconsistentLengths);
        }
        if self.reserved != 0 {
            return Err(DecodeError::NonZeroReserved);
        }
        if self.reserved2 != 0 {
            return Err(DecodeError::NonZeroReserved2);
        }
        if self.family == FAMILY_IPV4
            && (self.src_addr[4..].iter().any(|&b| b != 0)
                || self.dst_addr[4..].iter().any(|&b| b != 0))
        {
            return Err(DecodeError::InvalidIpv4AddressTail);
        }
        Ok(())
    }

    /// Encode this header as the 80-byte little-endian wire form.
    #[must_use]
    pub fn to_wire(&self) -> [u8; HEADER_SIZE] {
        let mut out = [0u8; HEADER_SIZE];
        out[0..2].copy_from_slice(&self.abi_version.to_le_bytes());
        out[2] = self.kind;
        out[3] = self.transport;
        out[4] = self.direction;
        out[5] = self.family;
        out[6] = self.tcp_flags;
        out[7] = self.reserved;
        out[8..12].copy_from_slice(&self.ifindex.to_le_bytes());
        out[12..14].copy_from_slice(&self.src_port.to_le_bytes());
        out[14..16].copy_from_slice(&self.dst_port.to_le_bytes());
        out[16..32].copy_from_slice(&self.src_addr);
        out[32..48].copy_from_slice(&self.dst_addr);
        out[48..52].copy_from_slice(&self.seq.to_le_bytes());
        out[52..56].copy_from_slice(&self.ack.to_le_bytes());
        out[56..58].copy_from_slice(&self.captured_len.to_le_bytes());
        out[58..60].copy_from_slice(&self.original_len.to_le_bytes());
        out[60..62].copy_from_slice(&self.payload_offset.to_le_bytes());
        out[62..64].copy_from_slice(&self.payload_len.to_le_bytes());
        out[64..72].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        out[72..76].copy_from_slice(&self.cpu.to_le_bytes());
        out[76..80].copy_from_slice(&self.reserved2.to_le_bytes());
        out
    }

    /// Decode a header from at least its fixed wire size.
    ///
    /// This reads the fields but does not validate them; call
    /// [`CaptureHeader::validate`], or use [`decode`].
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::WrongLength`] when fewer than
    /// [`HEADER_SIZE`](crate::HEADER_SIZE) bytes are supplied.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < HEADER_SIZE {
            return Err(DecodeError::WrongLength {
                expected: HEADER_SIZE,
                actual: bytes.len(),
            });
        }
        let mut src_addr = [0u8; 16];
        src_addr.copy_from_slice(&bytes[16..32]);
        let mut dst_addr = [0u8; 16];
        dst_addr.copy_from_slice(&bytes[32..48]);
        Ok(Self {
            abi_version: le_u16(bytes, 0),
            kind: bytes[2],
            transport: bytes[3],
            direction: bytes[4],
            family: bytes[5],
            tcp_flags: bytes[6],
            reserved: bytes[7],
            ifindex: le_u32(bytes, 8),
            src_port: le_u16(bytes, 12),
            dst_port: le_u16(bytes, 14),
            src_addr,
            dst_addr,
            seq: le_u32(bytes, 48),
            ack: le_u32(bytes, 52),
            captured_len: le_u16(bytes, 56),
            original_len: le_u16(bytes, 58),
            payload_offset: le_u16(bytes, 60),
            payload_len: le_u16(bytes, 62),
            timestamp_ns: le_u64(bytes, 64),
            cpu: le_u32(bytes, 72),
            reserved2: le_u32(bytes, 76),
        })
    }
}

impl CaptureEvent {
    /// Encode this event as the 208-byte little-endian wire form.
    #[must_use]
    pub fn to_wire(&self) -> [u8; EVENT_SIZE] {
        let mut out = [0u8; EVENT_SIZE];
        out[..HEADER_SIZE].copy_from_slice(&self.header.to_wire());
        out[HEADER_SIZE..].copy_from_slice(&self.bytes);
        out
    }

    /// Decode an event without validating the header.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::WrongLength`] unless the input is exactly
    /// [`EVENT_SIZE`](crate::EVENT_SIZE) bytes.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, DecodeError> {
        let header = CaptureHeader::from_wire(bytes)?;
        if bytes.len() != EVENT_SIZE {
            return Err(DecodeError::WrongLength {
                expected: EVENT_SIZE,
                actual: bytes.len(),
            });
        }
        let mut payload = [0u8; MAX_CAPTURE_BYTES];
        payload.copy_from_slice(&bytes[HEADER_SIZE..EVENT_SIZE]);
        Ok(Self {
            header,
            bytes: payload,
        })
    }
}

/// Decode and validate one exact 208-byte ring-buffer record.
///
/// The returned [`DecodedCapture`] borrows exactly `header.captured_len` bytes
/// of payload from `bytes`. Bytes after the captured preview are ignored even
/// if non-zero.
///
/// # Errors
///
/// Returns a [`DecodeError`] when the size, version, metadata or length rules
/// of ABI v1 are violated. A truncated preview is valid and is reported through
/// [`DecodedCapture::coverage`]; it is never an error.
pub fn decode(bytes: &[u8]) -> Result<DecodedCapture<'_>, DecodeError> {
    if bytes.len() != EVENT_SIZE {
        return Err(DecodeError::WrongLength {
            expected: EVENT_SIZE,
            actual: bytes.len(),
        });
    }
    let header = CaptureHeader::from_wire(bytes)?;
    header.validate()?;
    let end = HEADER_SIZE + header.captured_len as usize;
    let payload = bytes
        .get(HEADER_SIZE..end)
        .ok_or(DecodeError::PayloadOutOfRange)?;
    Ok(DecodedCapture { header, payload })
}
