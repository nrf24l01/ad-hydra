//! Stable length-framed mirror record.
//!
//! One record is the diagnostic copy of one normalized observation after policy redaction. The
//! format is deliberately small, binary-safe and versioned so the archive and the collector stream
//! share it. It never reconstructs bytes that were not captured: `original_len` and
//! `completeness` describe the observation, `captured_len` is exactly the payload stored.
//!
//! Layout (all integers big-endian):
//!
//! ```text
//! 0..4    magic "HYMR"
//! 4       format version (1)
//! 5       flags: bit0 payload_included, bit1 truncated_by_mirror
//! 6..8    reserved (0)
//! 8..16   mirror timestamp (unix ms)
//! 16..24  source epoch
//! 24..32  observation id
//! 32..40  original observed length
//! 40..44  captured payload length
//! 44      direction (1 client_to_server, 2 server_to_client)
//! 45      transport (1 tcp, 2 udp)
//! 46      completeness (1 complete, 2 partial, 3 gap, 4 opaque, 5 unknown)
//! 47      redaction kind (1 metadata_only, 2 captured_prefix, 3 raw_captured)
//! 48..52  policy id length
//! 52..56  service id length
//! 56..60  instance id length
//! 60..64  local address length
//! 64..68  remote address length
//! 68..    policy id, service id, instance id, local address, remote address, payload
//! ```
//!
//! Archive files and collector streams frame each record with a `u32` length prefix.
//!
//! A zero-length payload field is meaningful only when `payload_included` is set (a redaction
//! other than `MetadataOnly`). The default `MetadataOnly` omits the payload field entirely; the
//! `payload_included = false` bit distinguishes "intentionally omitted" from a captured gap, and
//! the record keeps the source completeness unchanged.

use hydra_domain::Transport;
use hydra_domain::capture::CaptureDirection;
use hydra_domain::mirroring::{
    MAX_MIRROR_ID_BYTES, MAX_MIRROR_RECORD_BYTES, MirrorCompleteness, MirrorPolicy,
    MirrorRedaction, MirrorValidationError,
};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use super::observation::MirrorObservation;

pub const RECORD_MAGIC: &[u8; 4] = b"HYMR";
pub const RECORD_FORMAT_VERSION: u8 = 1;
pub const RECORD_HEADER_BYTES: usize = 68;

/// Maximum length of a `SocketAddr::to_string()` rendering. The longest IPv6 form is
/// `[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535` (47 bytes); 48 leaves one byte of slack.
const MAX_SOCKET_ADDR_STRING_BYTES: usize = 48;

/// Structural lower bound on the encoded length of one valid record.
///
/// The 68-byte header already contains the five `u32` length fields (offsets 48..68), so the only
/// bytes after the header are the five strings and the payload. The five strings are at least one
/// byte each, giving `RECORD_HEADER_BYTES + 5 = 73`. This is a **structural** lower bound, not the
/// actual smallest valid record (a real record with 1-byte ids and `[::]:0` endpoints is 83 bytes);
/// any record claiming fewer than 73 bytes is malformed and must not be counted as a complete
/// record.
pub const MIN_VALID_RECORD_BYTES: usize = RECORD_HEADER_BYTES + 5;

/// Conservative maximum encoded length of one valid record: header, the three bounded ids, two
/// bounded address strings and the maximum payload. It deliberately includes slack (the five length
/// fields already sit inside the header), so it is an over-estimate; a frame claiming more than this
/// is malformed, never a complete record.
pub const MAX_ENCODED_RECORD_BYTES: usize = RECORD_HEADER_BYTES
    + 5 * 4
    + 3 * MAX_MIRROR_ID_BYTES
    + 2 * MAX_SOCKET_ADDR_STRING_BYTES
    + MAX_MIRROR_RECORD_BYTES as usize;

/// Fixed per-record heap/struct overhead above the encoded bytes.
///
/// The queue budget charges `encoded_len() + RECORD_RETAINED_OVERHEAD` so the accounting covers the
/// `Arc<MirrorRecord>` allocation, the payload `Arc` header, the three owned `String` structs and
/// the queue node — not only the encoded byte count. `size_of::<MirrorRecord>()` is 208 B on the
/// target; 512 B is a conservative upper bound that also absorbs small `String` capacity slack. A
/// test asserts the actual retained bytes never exceed it.
pub const RECORD_RETAINED_OVERHEAD: usize = 512;

const FLAG_PAYLOAD_INCLUDED: u8 = 0b0000_0001;
const FLAG_TRUNCATED: u8 = 0b0000_0010;

/// Shared zero-length payload. `MetadataOnly` records reference this instead of retaining the
/// observation's (possibly large) buffer, so no per-record payload allocation is made and no
/// secret bytes are kept alive.
fn empty_payload() -> Arc<[u8]> {
    static EMPTY: OnceLock<Arc<[u8]>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::from(&[] as &[u8])))
}

/// One diagnostic mirror record.
#[derive(Clone)]
pub struct MirrorRecord {
    pub policy_id: String,
    pub service_id: String,
    pub instance_id: String,
    pub source_epoch: u64,
    pub observation_id: u64,
    pub direction: CaptureDirection,
    pub transport: Transport,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub completeness: MirrorCompleteness,
    pub original_len: u64,
    /// Exact number of payload bytes in this record.
    pub captured_len: u32,
    /// True when a payload field is part of the record, including a valid zero-length datagram.
    pub payload_included: bool,
    /// True when the mirror truncated bytes that the capture source did observe.
    pub truncated: bool,
    pub redaction: MirrorRedaction,
    /// Exactly the emitted bytes; `payload.len() == captured_len`. Never a view of the whole
    /// observation buffer.
    pub payload: Arc<[u8]>,
    pub timestamp_ms: u64,
}

impl fmt::Debug for MirrorRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print payload bytes: a record may carry sensitive diagnostics under an approved
        // raw policy, and `Debug`/tracing output must not become a second egress path.
        f.debug_struct("MirrorRecord")
            .field("policy_id", &self.policy_id)
            .field("service_id", &self.service_id)
            .field("instance_id", &self.instance_id)
            .field("source_epoch", &self.source_epoch)
            .field("observation_id", &self.observation_id)
            .field("direction", &self.direction)
            .field("transport", &self.transport)
            .field("completeness", &self.completeness)
            .field("original_len", &self.original_len)
            .field("captured_len", &self.captured_len)
            .field("payload_included", &self.payload_included)
            .field("truncated", &self.truncated)
            .field("redaction", &self.redaction)
            .field("timestamp_ms", &self.timestamp_ms)
            .finish_non_exhaustive()
    }
}

impl MirrorRecord {
    /// Build a record from one policy and observation. This is the only place where redaction and
    /// the per-record cap are applied; the caller never blocks on I/O.
    pub fn from_observation(
        policy: &MirrorPolicy,
        observation: &MirrorObservation,
        max_record_bytes: u32,
        now_ms: u64,
    ) -> Result<Self, RecordError> {
        observation
            .validate()
            .map_err(|error| RecordError::InvalidObservation(error.to_string()))?;
        let emitted = policy
            .spec
            .emitted_payload_len(observation.payload.len())
            .min(max_record_bytes as usize);
        let payload_included = policy.spec.redaction != MirrorRedaction::MetadataOnly;
        let captured_len = if payload_included { emitted } else { 0 };
        let source_truncated = (observation.payload.len() as u64) < observation.original_len;
        // Mirror-side truncation only applies when the mirror actually emits payload bytes. A
        // `MetadataOnly` record intentionally omits the payload (signalled by
        // `payload_included = false`); it must not relabel a complete source capture as partial.
        let mirror_truncated = payload_included && captured_len < observation.payload.len();
        let truncated = mirror_truncated || source_truncated;
        let completeness = if truncated && observation.completeness == MirrorCompleteness::Complete
        {
            MirrorCompleteness::Partial
        } else {
            observation.completeness
        };
        // Retain exactly the emitted bytes in a fresh bounded allocation. Cloning the observation's
        // Arc would keep the whole captured buffer (up to 64 KiB) alive for a metadata-only or
        // small-prefix record, breaking the queue byte budget and the metadata-only guarantee.
        let payload: Arc<[u8]> = if captured_len == 0 {
            empty_payload()
        } else {
            Arc::from(&observation.payload[..captured_len])
        };
        let record = Self {
            policy_id: policy.id.clone(),
            service_id: observation.service_id.clone(),
            instance_id: observation.instance_id.clone(),
            source_epoch: observation.source_epoch,
            observation_id: observation.observation_id,
            direction: observation.direction,
            transport: observation.transport,
            local: observation.local,
            remote: observation.remote,
            completeness,
            original_len: observation.original_len,
            captured_len: captured_len as u32,
            payload_included,
            truncated,
            redaction: policy.spec.redaction,
            payload,
            timestamp_ms: now_ms,
        };
        record.validate()?;
        Ok(record)
    }

    /// Bytes this record retains in memory, used as the queue/budget weight.
    ///
    /// The payload is exactly `captured_len`, and the encoded length already counts the ids,
    /// addresses and payload. `RECORD_RETAINED_OVERHEAD` covers the fixed per-record allocations.
    pub fn retained_len(&self) -> usize {
        self.encoded_len().saturating_add(RECORD_RETAINED_OVERHEAD)
    }

    pub fn encoded_len(&self) -> usize {
        RECORD_HEADER_BYTES
            + self.policy_id.len()
            + self.service_id.len()
            + self.instance_id.len()
            + self.local.to_string().len()
            + self.remote.to_string().len()
            + self.captured_len as usize
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(RECORD_MAGIC);
        out.push(RECORD_FORMAT_VERSION);
        let mut flags = 0u8;
        if self.payload_included {
            flags |= FLAG_PAYLOAD_INCLUDED;
        }
        if self.truncated {
            flags |= FLAG_TRUNCATED;
        }
        out.push(flags);
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out.extend_from_slice(&self.source_epoch.to_be_bytes());
        out.extend_from_slice(&self.observation_id.to_be_bytes());
        out.extend_from_slice(&self.original_len.to_be_bytes());
        out.extend_from_slice(&self.captured_len.to_be_bytes());
        out.push(direction_code(self.direction));
        out.push(transport_code(self.transport));
        out.push(self.completeness.code());
        out.push(redaction_code(self.redaction));
        let local = self.local.to_string();
        let remote = self.remote.to_string();
        for text in [
            self.policy_id.as_str(),
            self.service_id.as_str(),
            self.instance_id.as_str(),
            local.as_str(),
            remote.as_str(),
        ] {
            out.extend_from_slice(&(text.len() as u32).to_be_bytes());
        }
        out.extend_from_slice(self.policy_id.as_bytes());
        out.extend_from_slice(self.service_id.as_bytes());
        out.extend_from_slice(self.instance_id.as_bytes());
        out.extend_from_slice(local.as_bytes());
        out.extend_from_slice(remote.as_bytes());
        out.extend_from_slice(&self.payload[..self.captured_len as usize]);
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() < RECORD_HEADER_BYTES {
            return Err(RecordError::Truncated {
                needed: RECORD_HEADER_BYTES,
                available: bytes.len(),
            });
        }
        if &bytes[0..4] != RECORD_MAGIC {
            return Err(RecordError::BadMagic);
        }
        if bytes[4] != RECORD_FORMAT_VERSION {
            return Err(RecordError::UnsupportedVersion(bytes[4]));
        }
        let flags = bytes[5];
        let payload_included = flags & FLAG_PAYLOAD_INCLUDED != 0;
        let truncated = flags & FLAG_TRUNCATED != 0;
        let timestamp_ms = read_u64(bytes, 8)?;
        let source_epoch = read_u64(bytes, 16)?;
        let observation_id = read_u64(bytes, 24)?;
        let original_len = read_u64(bytes, 32)?;
        let captured_len = read_u32(bytes, 40)?;
        let direction = direction_from_code(bytes[44]).ok_or(RecordError::InvalidField)?;
        let transport = transport_from_code(bytes[45]).ok_or(RecordError::InvalidField)?;
        let completeness =
            MirrorCompleteness::from_code(bytes[46]).ok_or(RecordError::InvalidField)?;
        let redaction =
            redaction_from_code(bytes[47], captured_len).ok_or(RecordError::InvalidField)?;
        let policy_len = read_u32(bytes, 48)? as usize;
        let service_len = read_u32(bytes, 52)? as usize;
        let instance_len = read_u32(bytes, 56)? as usize;
        let local_len = read_u32(bytes, 60)? as usize;
        let remote_len = read_u32(bytes, 64)? as usize;
        let strings_len = policy_len
            .checked_add(service_len)
            .and_then(|value| value.checked_add(instance_len))
            .and_then(|value| value.checked_add(local_len))
            .and_then(|value| value.checked_add(remote_len))
            .ok_or(RecordError::InvalidField)?;
        let expected = RECORD_HEADER_BYTES
            .checked_add(strings_len)
            .and_then(|value| value.checked_add(captured_len as usize))
            .ok_or(RecordError::InvalidField)?;
        if bytes.len() != expected {
            return Err(RecordError::LengthMismatch {
                expected,
                actual: bytes.len(),
            });
        }
        if !payload_included && captured_len != 0 {
            return Err(RecordError::InvalidField);
        }
        let mut cursor = RECORD_HEADER_BYTES;
        let mut take = |len: usize| -> Result<&[u8], RecordError> {
            let end = cursor.checked_add(len).ok_or(RecordError::InvalidField)?;
            let slice = bytes.get(cursor..end).ok_or(RecordError::InvalidField)?;
            cursor = end;
            Ok(slice)
        };
        let policy_id = utf8(take(policy_len)?)?;
        let service_id = utf8(take(service_len)?)?;
        let instance_id = utf8(take(instance_len)?)?;
        let local = utf8(take(local_len)?)?
            .parse::<SocketAddr>()
            .map_err(|_| RecordError::InvalidField)?;
        let remote = utf8(take(remote_len)?)?
            .parse::<SocketAddr>()
            .map_err(|_| RecordError::InvalidField)?;
        let payload: Arc<[u8]> = Arc::from(take(captured_len as usize)?);
        Ok(Self {
            policy_id,
            service_id,
            instance_id,
            source_epoch,
            observation_id,
            direction,
            transport,
            local,
            remote,
            completeness,
            original_len,
            captured_len,
            payload_included,
            truncated,
            redaction,
            payload,
            timestamp_ms,
        })
    }

    fn validate(&self) -> Result<(), RecordError> {
        if self.payload_included != (self.redaction != MirrorRedaction::MetadataOnly) {
            return Err(RecordError::InvalidField);
        }
        if self.captured_len as usize > self.payload.len() {
            return Err(RecordError::InvalidField);
        }
        if !self.payload_included && self.captured_len != 0 {
            return Err(RecordError::InvalidField);
        }
        if self.original_len < self.captured_len as u64 {
            return Err(RecordError::InvalidField);
        }
        Ok(())
    }
}

fn utf8(bytes: &[u8]) -> Result<String, RecordError> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| RecordError::InvalidField)
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, RecordError> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or(RecordError::Truncated {
            needed: offset + 8,
            available: bytes.len(),
        })?;
    Ok(u64::from_be_bytes(slice.try_into().expect("8 bytes")))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, RecordError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(RecordError::Truncated {
            needed: offset + 4,
            available: bytes.len(),
        })?;
    Ok(u32::from_be_bytes(slice.try_into().expect("4 bytes")))
}

fn direction_code(direction: CaptureDirection) -> u8 {
    match direction {
        CaptureDirection::ClientToServer => 1,
        CaptureDirection::ServerToClient => 2,
    }
}

fn direction_from_code(code: u8) -> Option<CaptureDirection> {
    match code {
        1 => Some(CaptureDirection::ClientToServer),
        2 => Some(CaptureDirection::ServerToClient),
        _ => None,
    }
}

fn transport_code(transport: Transport) -> u8 {
    match transport {
        Transport::Tcp => 1,
        Transport::Udp => 2,
    }
}

fn transport_from_code(code: u8) -> Option<Transport> {
    match code {
        1 => Some(Transport::Tcp),
        2 => Some(Transport::Udp),
        _ => None,
    }
}

fn redaction_code(redaction: MirrorRedaction) -> u8 {
    match redaction {
        MirrorRedaction::MetadataOnly => 1,
        MirrorRedaction::CapturedPrefix { .. } => 2,
        MirrorRedaction::RawCaptured => 3,
    }
}

fn redaction_from_code(code: u8, captured_len: u32) -> Option<MirrorRedaction> {
    match code {
        1 => Some(MirrorRedaction::MetadataOnly),
        2 => Some(MirrorRedaction::CapturedPrefix {
            max_bytes: captured_len,
        }),
        3 => Some(MirrorRedaction::RawCaptured),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordError {
    Truncated { needed: usize, available: usize },
    BadMagic,
    UnsupportedVersion(u8),
    InvalidField,
    LengthMismatch { expected: usize, actual: usize },
    InvalidObservation(String),
    InvalidPolicy(MirrorValidationError),
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, available } => {
                write!(f, "record truncated: need {needed}, have {available}")
            }
            Self::BadMagic => f.write_str("record magic is not HYMR"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported mirror record version {version}")
            }
            Self::InvalidField => f.write_str("record contains an invalid field"),
            Self::LengthMismatch { expected, actual } => {
                write!(f, "record length {actual} does not match {expected}")
            }
            Self::InvalidObservation(message) => write!(f, "invalid observation: {message}"),
            Self::InvalidPolicy(error) => write!(f, "invalid policy: {error}"),
        }
    }
}

impl std::error::Error for RecordError {}

#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;
    use hydra_domain::capture::CaptureDirection;

    /// A valid record for sink/queue tests. Zero-length payloads are intentionally allowed so the
    /// empty-UDP-datagram shape is covered.
    pub(crate) fn test_record(id: u64, payload: &[u8]) -> MirrorRecord {
        MirrorRecord {
            policy_id: "p1".into(),
            service_id: "svc".into(),
            instance_id: "guard-1".into(),
            source_epoch: 1,
            observation_id: id,
            direction: CaptureDirection::ClientToServer,
            transport: Transport::Tcp,
            local: "192.0.2.10:8080".parse().unwrap(),
            remote: "198.51.100.5:5555".parse().unwrap(),
            completeness: MirrorCompleteness::Complete,
            original_len: payload.len() as u64,
            captured_len: payload.len() as u32,
            payload_included: true,
            truncated: false,
            redaction: MirrorRedaction::CapturedPrefix {
                max_bytes: payload.len() as u32,
            },
            payload: Arc::from(payload),
            timestamp_ms: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_domain::capture::CaptureDirection;
    use hydra_domain::mirroring::{
        MirrorActor, MirrorCaptureLevel, MirrorPolicyLimits, MirrorPolicySpec, MirrorSelection,
    };

    fn policy(redaction: MirrorRedaction, capture_level: MirrorCaptureLevel) -> MirrorPolicy {
        let spec = MirrorPolicySpec {
            name: "diag".into(),
            enabled: true,
            selection: MirrorSelection {
                service_ids: vec!["svc".into()],
                directions: vec![CaptureDirection::ClientToServer],
                transport: None,
                local_ports: vec![],
                remote_ports: vec![],
            },
            capture_level,
            redaction,
            destination_id: "d1".into(),
            limits: MirrorPolicyLimits::default(),
        };
        MirrorPolicy::new("p1", spec, MirrorActor::user("alice"), 100)
    }

    fn observation(payload: &[u8], original_len: u64, transport: Transport) -> MirrorObservation {
        MirrorObservation {
            service_id: "svc".into(),
            instance_id: "guard-1".into(),
            source_epoch: 7,
            observation_id: 42,
            direction: CaptureDirection::ClientToServer,
            transport,
            local: "192.0.2.10:8080".parse().unwrap(),
            remote: "198.51.100.5:5555".parse().unwrap(),
            completeness: MirrorCompleteness::Complete,
            original_len,
            payload: Arc::from(payload),
            origin: super::super::observation::MirrorOrigin::Captured,
        }
    }

    #[test]
    fn binary_payload_round_trips_exactly() {
        let payload = [0u8, 255, 0, 1, 2, 128, 10, 13];
        let record = MirrorRecord::from_observation(
            &policy(
                MirrorRedaction::CapturedPrefix { max_bytes: 8 },
                MirrorCaptureLevel::FullFrame,
            ),
            &observation(&payload, 8, Transport::Tcp),
            64 * 1024,
            1234,
        )
        .unwrap();
        assert_eq!(record.captured_len, 8);
        assert!(record.payload_included);
        let encoded = record.encode();
        assert_eq!(encoded.len(), record.encoded_len());
        let decoded = MirrorRecord::decode(&encoded).unwrap();
        assert_eq!(decoded.payload.as_ref(), &payload);
        assert_eq!(decoded.original_len, 8);
        assert_eq!(decoded.completeness, MirrorCompleteness::Complete);
        assert_eq!(decoded.timestamp_ms, 1234);
        assert_eq!(decoded.direction, CaptureDirection::ClientToServer);
        assert_eq!(decoded.transport, Transport::Tcp);
    }

    #[test]
    fn zero_length_udp_datagram_is_a_present_empty_payload() {
        let record = MirrorRecord::from_observation(
            &policy(
                MirrorRedaction::CapturedPrefix { max_bytes: 8 },
                MirrorCaptureLevel::FullFrame,
            ),
            &observation(&[], 0, Transport::Udp),
            64 * 1024,
            1,
        )
        .unwrap();
        assert_eq!(record.captured_len, 0);
        assert!(record.payload_included);
        assert_eq!(record.completeness, MirrorCompleteness::Complete);
        let encoded = record.encode();
        assert_eq!(encoded[5] & FLAG_PAYLOAD_INCLUDED, FLAG_PAYLOAD_INCLUDED);
        let decoded = MirrorRecord::decode(&encoded).unwrap();
        assert_eq!(decoded.captured_len, 0);
        assert!(decoded.payload_included);
        assert_eq!(decoded.payload.as_ref(), &[] as &[u8]);
    }

    #[test]
    fn metadata_only_clears_payload_and_keeps_length() {
        let record = MirrorRecord::from_observation(
            &policy(MirrorRedaction::MetadataOnly, MirrorCaptureLevel::FullFrame),
            &observation(b"secret flag", 11, Transport::Tcp),
            64 * 1024,
            1,
        )
        .unwrap();
        assert_eq!(record.captured_len, 0);
        assert!(!record.payload_included);
        assert_eq!(record.original_len, 11);
        let decoded = MirrorRecord::decode(&record.encode()).unwrap();
        assert_eq!(decoded.captured_len, 0);
        assert!(!decoded.payload_included);
        assert_eq!(decoded.original_len, 11);
    }

    #[test]
    fn mirror_truncation_marks_partial_and_preserves_original_length() {
        let payload = vec![7u8; 200];
        let record = MirrorRecord::from_observation(
            &policy(
                MirrorRedaction::CapturedPrefix { max_bytes: 64 },
                MirrorCaptureLevel::FullFrame,
            ),
            &observation(&payload, 200, Transport::Tcp),
            64,
            1,
        )
        .unwrap();
        assert_eq!(record.captured_len, 64);
        assert!(record.truncated);
        assert_eq!(record.completeness, MirrorCompleteness::Partial);
        assert_eq!(record.original_len, 200);
        let decoded = MirrorRecord::decode(&record.encode()).unwrap();
        assert!(decoded.truncated);
        assert_eq!(decoded.original_len, 200);
        assert_eq!(decoded.completeness, MirrorCompleteness::Partial);
    }

    #[test]
    fn source_side_truncation_never_claims_complete() {
        let record = MirrorRecord::from_observation(
            &policy(
                MirrorRedaction::CapturedPrefix { max_bytes: 8 },
                MirrorCaptureLevel::FullFrame,
            ),
            &observation(b"1234", 4096, Transport::Tcp),
            64 * 1024,
            1,
        )
        .unwrap();
        assert_eq!(record.captured_len, 4);
        assert!(record.truncated);
        assert_eq!(record.original_len, 4096);
        assert_eq!(record.completeness, MirrorCompleteness::Partial);
    }

    #[test]
    fn decode_rejects_corruption_and_trailing_bytes() {
        let record = MirrorRecord::from_observation(
            &policy(
                MirrorRedaction::MetadataOnly,
                MirrorCaptureLevel::MetadataOnly,
            ),
            &observation(b"x", 1, Transport::Tcp),
            64 * 1024,
            1,
        )
        .unwrap();
        let mut encoded = record.encode();
        encoded[0] = b'X';
        assert_eq!(
            MirrorRecord::decode(&encoded).unwrap_err(),
            RecordError::BadMagic
        );
        let mut encoded = record.encode();
        encoded[4] = 2;
        assert_eq!(
            MirrorRecord::decode(&encoded).unwrap_err(),
            RecordError::UnsupportedVersion(2)
        );
        let mut encoded = record.encode();
        encoded.push(0);
        assert!(matches!(
            MirrorRecord::decode(&encoded).unwrap_err(),
            RecordError::LengthMismatch { .. }
        ));
        assert!(matches!(
            MirrorRecord::decode(&encoded[..10]).unwrap_err(),
            RecordError::Truncated { .. }
        ));
    }

    #[test]
    fn encoded_len_matches_encoding() {
        for payload_len in [0usize, 1, 17, 128] {
            let payload = vec![0xAB; payload_len];
            let record = MirrorRecord::from_observation(
                &policy(
                    MirrorRedaction::CapturedPrefix { max_bytes: 128 },
                    MirrorCaptureLevel::Preview,
                ),
                &observation(&payload, payload_len as u64, Transport::Udp),
                64 * 1024,
                1,
            )
            .unwrap();
            assert_eq!(record.encode().len(), record.encoded_len());
        }
    }

    // ---- B2: the record retains only the emitted bytes ----

    #[test]
    fn b2_metadata_only_retains_no_payload_bytes() {
        let observation = observation(&vec![7u8; 64 * 1024], 64 * 1024, Transport::Tcp);
        let record = MirrorRecord::from_observation(
            &policy(MirrorRedaction::MetadataOnly, MirrorCaptureLevel::FullFrame),
            &observation,
            64 * 1024,
            1,
        )
        .unwrap();
        assert_eq!(record.captured_len, 0);
        assert_eq!(record.payload.len(), 0);
        assert_eq!(record.original_len, 64 * 1024);
        // The big observation buffer is not retained by the record.
        assert_eq!(Arc::strong_count(&observation.payload), 1);
    }

    #[test]
    fn b2_prefix_retains_only_the_emitted_bytes() {
        let observation = observation(&vec![7u8; 64 * 1024], 64 * 1024, Transport::Tcp);
        let record = MirrorRecord::from_observation(
            &policy(
                MirrorRedaction::CapturedPrefix { max_bytes: 16 },
                MirrorCaptureLevel::FullFrame,
            ),
            &observation,
            64 * 1024,
            1,
        )
        .unwrap();
        assert_eq!(record.captured_len, 16);
        assert_eq!(record.payload.len(), 16);
        assert_eq!(Arc::strong_count(&observation.payload), 1);
        // The retained allocation is a fresh buffer, not a slice of the observation buffer.
        assert!(!Arc::ptr_eq(&record.payload, &observation.payload));
    }

    #[test]
    fn b2_retained_len_covers_the_actual_allocations() {
        let observation = observation(&vec![7u8; 4096], 4096, Transport::Tcp);
        let record = MirrorRecord::from_observation(
            &policy(
                MirrorRedaction::CapturedPrefix { max_bytes: 128 },
                MirrorCaptureLevel::FullFrame,
            ),
            &observation,
            64 * 1024,
            1,
        )
        .unwrap();
        let actual = record.payload.len()
            + record.policy_id.capacity()
            + record.service_id.capacity()
            + record.instance_id.capacity()
            + std::mem::size_of::<MirrorRecord>();
        assert!(
            actual <= record.retained_len(),
            "retained_len {} must bound actual allocations {actual}",
            record.retained_len()
        );
    }

    #[test]
    fn b2_record_debug_does_not_print_payload() {
        let record = MirrorRecord::from_observation(
            &policy(
                MirrorRedaction::CapturedPrefix { max_bytes: 16 },
                MirrorCaptureLevel::FullFrame,
            ),
            &observation(b"SECRETFLAGVALUE!!", 17, Transport::Tcp),
            64 * 1024,
            1,
        )
        .unwrap();
        let debug = format!("{record:?}");
        assert!(!debug.contains("SECRETFLAGVALUE"));
        assert!(debug.contains("captured_len"));
    }

    // ---- B3: MetadataOnly preserves the source completeness ----

    #[test]
    fn b3_metadata_only_keeps_source_completeness() {
        for (source, expected) in [
            (MirrorCompleteness::Complete, MirrorCompleteness::Complete),
            (MirrorCompleteness::Partial, MirrorCompleteness::Partial),
            (MirrorCompleteness::Gap, MirrorCompleteness::Gap),
            (MirrorCompleteness::Opaque, MirrorCompleteness::Opaque),
            (MirrorCompleteness::Unknown, MirrorCompleteness::Unknown),
        ] {
            let mut observation = observation(b"hello", 5, Transport::Tcp);
            observation.completeness = source;
            let record = MirrorRecord::from_observation(
                &policy(MirrorRedaction::MetadataOnly, MirrorCaptureLevel::FullFrame),
                &observation,
                64 * 1024,
                1,
            )
            .unwrap();
            assert_eq!(record.completeness, expected);
            assert!(!record.truncated, "metadata-only did not truncate");
            assert!(!record.payload_included);
        }
    }

    #[test]
    fn b3_metadata_only_keeps_source_side_truncation() {
        let mut observation = observation(b"1234", 4096, Transport::Tcp);
        observation.completeness = MirrorCompleteness::Complete;
        let record = MirrorRecord::from_observation(
            &policy(MirrorRedaction::MetadataOnly, MirrorCaptureLevel::FullFrame),
            &observation,
            64 * 1024,
            1,
        )
        .unwrap();
        assert!(record.truncated, "source-side truncation is still reported");
        assert_eq!(record.completeness, MirrorCompleteness::Partial);
    }

    #[test]
    fn b3_prefix_truncation_is_partial_and_metadata_empty_is_complete() {
        let payload = vec![7u8; 200];
        let prefix = MirrorRecord::from_observation(
            &policy(
                MirrorRedaction::CapturedPrefix { max_bytes: 64 },
                MirrorCaptureLevel::FullFrame,
            ),
            &observation(&payload, 200, Transport::Tcp),
            64,
            1,
        )
        .unwrap();
        assert!(prefix.truncated);
        assert_eq!(prefix.completeness, MirrorCompleteness::Partial);
        let empty = MirrorRecord::from_observation(
            &policy(
                MirrorRedaction::CapturedPrefix { max_bytes: 8 },
                MirrorCaptureLevel::FullFrame,
            ),
            &observation(&[], 0, Transport::Udp),
            64 * 1024,
            1,
        )
        .unwrap();
        assert!(!empty.truncated);
        assert_eq!(empty.completeness, MirrorCompleteness::Complete);
        assert!(empty.payload_included);
    }

    #[test]
    fn wire_bounds_cover_real_records() {
        // Compile-time invariant: the wire minimum never exceeds the wire maximum.
        const _: () = assert!(MIN_VALID_RECORD_BYTES <= MAX_ENCODED_RECORD_BYTES);
        for payload_len in [0usize, 1, 128, 64 * 1024] {
            let payload = vec![0xAB; payload_len];
            let record = MirrorRecord::from_observation(
                &policy(
                    MirrorRedaction::CapturedPrefix {
                        max_bytes: payload_len.max(1) as u32,
                    },
                    MirrorCaptureLevel::FullFrame,
                ),
                &observation(&payload, payload_len as u64, Transport::Tcp),
                64 * 1024,
                1,
            )
            .unwrap();
            assert!(record.encoded_len() >= MIN_VALID_RECORD_BYTES);
            assert!(record.encoded_len() <= MAX_ENCODED_RECORD_BYTES);
        }
    }

    #[test]
    fn structural_minimum_is_header_plus_five() {
        // The 68-byte header already contains the five u32 length fields, so the structural lower
        // bound is header + five 1-byte strings. It must not double-count the length fields.
        assert_eq!(MIN_VALID_RECORD_BYTES, RECORD_HEADER_BYTES + 5);
        assert_eq!(MIN_VALID_RECORD_BYTES, 73);
    }

    #[test]
    fn smallest_actual_record_is_83_bytes() {
        // One-byte ids and the shortest IPv6 endpoints (`[::]:0`, 6 bytes) with no payload: the
        // actual smallest valid record is 68 + 1 + 1 + 1 + 6 + 6 = 83 bytes.
        let mut observation = observation(&[], 0, Transport::Udp);
        observation.service_id = "s".into();
        observation.instance_id = "i".into();
        observation.local = "[::]:0".parse().unwrap();
        observation.remote = "[::]:0".parse().unwrap();
        let spec = MirrorPolicySpec {
            name: "p".into(),
            enabled: true,
            selection: MirrorSelection {
                service_ids: vec!["s".into()],
                directions: vec![CaptureDirection::ClientToServer],
                transport: None,
                local_ports: vec![],
                remote_ports: vec![],
            },
            capture_level: MirrorCaptureLevel::MetadataOnly,
            redaction: MirrorRedaction::MetadataOnly,
            destination_id: "d".into(),
            limits: MirrorPolicyLimits::default(),
        };
        let minimal_policy = MirrorPolicy::new("p", spec, MirrorActor::user("a"), 1);
        let record =
            MirrorRecord::from_observation(&minimal_policy, &observation, 64 * 1024, 1).unwrap();
        let encoded = record.encode();
        assert_eq!(encoded.len(), 83);
        assert_eq!(record.encoded_len(), 83);
        // The structural bound is below the actual minimum, so a valid 83-byte record is accepted.
        assert!(encoded.len() >= MIN_VALID_RECORD_BYTES);
        assert!(encoded.len() <= MAX_ENCODED_RECORD_BYTES);
    }
}
