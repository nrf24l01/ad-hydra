//! On-disk capture-spool format: record framing, CRC32C, `state.json`, epoch
//! and segment naming.
//!
//! A segment is a sequence of independent records:
//!
//! ```text
//! magic u32 | version u8 | kind u8 | len u32 | seq u64 | occurred_ms i64
//!   | event_id[16] | protobuf Event | crc32c u32
//! ```
//!
//! Recovery trusts only a record whose magic, version, kind, length, CRC and
//! event-id tag are all valid. The first invalid record ends the durable prefix;
//! everything after it is a lost tail (design §9.6/§9.7).
//!
//! The record's `seq` is assigned by the single disk writer immediately before
//! the record is appended; it is never assigned by admission. `capture_sequence`
//! and `spool_epoch_id` inside the stored `Event` are cleared before encoding
//! (the record carries them) and stamped again on replay.

use super::loss::LossReason;
use super::state::MAX_HOLES;
use hydra_wire::v1;
use prost::Message;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// Record magic: "HYSP" little-endian.
pub const RECORD_MAGIC: u32 = 0x4859_5350;
pub const RECORD_VERSION: u8 = 1;
pub const KIND_CAPTURE: u8 = 1;
/// `magic | version | kind | len | seq | occurred_ms | event_id[16]`.
pub const RECORD_HEADER: usize = 4 + 1 + 1 + 4 + 8 + 8 + 16;
/// Trailing CRC32C.
pub const RECORD_CRC: usize = 4;
pub const RECORD_OVERHEAD: usize = RECORD_HEADER + RECORD_CRC;
/// Transport-only admission cap for one encoded `Event` (design §7.1).
pub const EVENT_ENCODED_MAX: usize = 64 * 1024;

/// Segment cap. Production is 8 MiB (design §9.5). Tests use a small cap so
/// rotation, recovery and the physical bound are exercised without writing
/// hundreds of megabytes.
#[cfg(not(test))]
pub const SEGMENT_MAX: u64 = 8 * 1024 * 1024;
#[cfg(test)]
pub const SEGMENT_MAX: u64 = 64 * 1024;

/// Hard bound for `state.json` (the path is the only variable-length field).
pub const STATE_MAX: usize = 16 * 1024;
/// On-disk state layout. Bumped to 2 for the checksummed envelope: an older
/// (v1) file is refused rather than trusted, which recovers conservatively with
/// ack floor 0 instead of trimming on an unverified watermark.
pub const STATE_VERSION: u32 = 2;
const MAX_PATH_BYTES: usize = 4096;

/// Reflected CRC32C (Castagnoli). Self-contained to avoid a dependency whose
/// only purpose would be this checksum; the capture store uses the same
/// polynomial in its own module.
pub fn crc32c(bytes: &[u8]) -> u32 {
    const POLYNOMIAL: u32 = 0x82f6_3b78;
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLYNOMIAL & mask);
        }
    }
    !crc
}

/// Stable 16-byte tag for an event identity.
///
/// Task 5 publishes UUID event ids, so the tag is the UUID bytes. A non-UUID id
/// (a future/foreign producer) is tagged with the first 16 bytes of SHA-256 so
/// the record format stays fixed; the canonical string lives in the protobuf
/// and is what replay returns.
pub fn event_tag(event_id: &str) -> [u8; 16] {
    if let Ok(uuid) = uuid::Uuid::parse_str(event_id) {
        return *uuid.as_bytes();
    }
    let digest = Sha256::digest(event_id.as_bytes());
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest[..16]);
    tag
}

/// Milliseconds since the Unix epoch for the record header.
pub fn occurred_ms(event: &v1::Event) -> i64 {
    event
        .occurred_at
        .as_ref()
        .map(|timestamp| {
            timestamp
                .seconds
                .saturating_mul(1000)
                .saturating_add(i64::from(timestamp.nanos) / 1_000_000)
        })
        .unwrap_or(0)
}

/// Encode one record into `out` (cleared first). Returns the record length.
///
/// `event.capture_sequence` and `event.spool_epoch_id` must already be cleared
/// by the caller; the record header is the single source of the durable
/// sequence and the epoch is a property of the whole spool directory.
pub fn encode_record(seq: u64, event: &v1::Event, out: &mut Vec<u8>) -> io::Result<usize> {
    let body_len = event.encoded_len();
    if body_len > EVENT_ENCODED_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "capture event exceeds encoded cap",
        ));
    }
    let total = RECORD_OVERHEAD + body_len;
    out.clear();
    out.reserve(total);
    out.extend_from_slice(&RECORD_MAGIC.to_le_bytes());
    out.push(RECORD_VERSION);
    out.push(KIND_CAPTURE);
    out.extend_from_slice(&(body_len as u32).to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&occurred_ms(event).to_le_bytes());
    out.extend_from_slice(&event_tag(&event.event_id));
    event
        .encode(&mut *out)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    debug_assert_eq!(out.len(), total - RECORD_CRC);
    let crc = crc32c(out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(total)
}

/// One decoded record.
#[derive(Clone, Debug)]
pub struct Record {
    pub seq: u64,
    pub occurred_ms: i64,
    pub event: v1::Event,
}

/// Why a record could not be decoded, split by whether the caller can still
/// find the next record boundary.
///
/// The distinction is the whole point: a corrupt *body* is one lost sequence and
/// the spool can keep serving; unusable *framing* means the byte stream can no
/// longer be walked, so the tail from there is unreadable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordError {
    /// The header (magic/version/kind/length) is intact, so `total` bytes are
    /// exactly this record and the next record starts right after it. Only this
    /// record's payload is unusable (CRC mismatch, undecodable event, identity
    /// mismatch). The sequence is recoverable from the header for reporting.
    Body {
        total: usize,
        /// Sequence from the header. Untrusted when the CRC failed, so callers
        /// that know the contiguous position must prefer that instead.
        seq: u64,
        reason: &'static str,
    },
    /// The file simply ends before this record is complete (a torn tail from a
    /// crash). Everything before it is valid and nothing follows it, so the
    /// caller truncates at this offset and continues appending.
    Tail { reason: &'static str },
    /// The framing itself is unusable (bad magic/version/kind/length) *within*
    /// the file: the next boundary cannot be determined, so the range from here
    /// is unreadable and must be quarantined.
    Framing { reason: &'static str },
}

impl RecordError {
    /// True when the record boundary is still known, so the caller can skip
    /// exactly one record and continue.
    pub fn is_isolatable(&self) -> bool {
        matches!(self, Self::Body { .. })
    }

    pub fn reason(&self) -> &'static str {
        match self {
            Self::Body { reason, .. } | Self::Tail { reason } | Self::Framing { reason } => reason,
        }
    }

    /// True when the file ends here: the caller truncates and keeps appending.
    pub fn is_tail(&self) -> bool {
        matches!(self, Self::Tail { .. })
    }
}

/// Decode exactly one record from `bytes`; returns the record and its length.
///
/// A `Body` error names the exact record length, so a caller may skip one record
/// and continue. A `Framing` error means the boundary is unknown and the tail
/// must be treated as unreadable.
pub fn decode_record(bytes: &[u8]) -> Result<(Record, usize), RecordError> {
    if bytes.len() < RECORD_OVERHEAD {
        return Err(RecordError::Tail {
            reason: "truncated capture record header",
        });
    }
    let magic = u32::from_le_bytes(match bytes[0..4].try_into() {
        Ok(magic) => magic,
        Err(_) => {
            return Err(RecordError::Framing {
                reason: "capture record magic",
            });
        }
    });
    if magic != RECORD_MAGIC {
        return Err(RecordError::Framing {
            reason: "invalid capture record magic",
        });
    }
    if bytes[4] != RECORD_VERSION {
        return Err(RecordError::Framing {
            reason: "unsupported capture record version",
        });
    }
    if bytes[5] != KIND_CAPTURE {
        return Err(RecordError::Framing {
            reason: "unsupported capture record kind",
        });
    }
    let body_len = u32::from_le_bytes(match bytes[6..10].try_into() {
        Ok(len) => len,
        Err(_) => {
            return Err(RecordError::Framing {
                reason: "capture record length",
            });
        }
    }) as usize;
    if body_len > EVENT_ENCODED_MAX {
        return Err(RecordError::Framing {
            reason: "oversized capture record",
        });
    }
    let total = RECORD_OVERHEAD + body_len;
    // The header is intact from here on: every failure below is isolated to this
    // record, and `total` is the exact stride to the next one.
    let seq = u64::from_le_bytes(match bytes[10..18].try_into() {
        Ok(seq) => seq,
        Err(_) => {
            return Err(RecordError::Framing {
                reason: "capture record sequence",
            });
        }
    });
    if bytes.len() < total {
        // Framing is fine but the record is short: the file ends mid-record, so
        // there is nothing after it to walk. That is a torn tail, not corruption.
        return Err(RecordError::Tail {
            reason: "truncated capture record",
        });
    }
    let body = |reason: &'static str| RecordError::Body { total, seq, reason };
    let expected = u32::from_le_bytes(match bytes[total - RECORD_CRC..total].try_into() {
        Ok(crc) => crc,
        Err(_) => return Err(body("capture record crc")),
    });
    if crc32c(&bytes[..total - RECORD_CRC]) != expected {
        return Err(body("capture record crc mismatch"));
    }
    let occurred_ms = i64::from_le_bytes(match bytes[18..26].try_into() {
        Ok(ms) => ms,
        Err(_) => return Err(body("capture record timestamp")),
    });
    let tag: [u8; 16] = match bytes[26..42].try_into() {
        Ok(tag) => tag,
        Err(_) => return Err(body("capture record tag")),
    };
    let event = match v1::Event::decode(&bytes[RECORD_HEADER..RECORD_HEADER + body_len]) {
        Ok(event) => event,
        Err(_) => return Err(body("invalid capture event")),
    };
    if event_tag(&event.event_id) != tag {
        return Err(body("capture record event identity mismatch"));
    }
    Ok((
        Record {
            seq,
            occurred_ms,
            event,
        },
        total,
    ))
}

/// Commit watermark stored atomically in `state.json`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct State {
    pub version: u32,
    pub epoch: String,
    /// Canonicalized spool directory; startup refuses to mix two directories.
    pub spool_path: String,
    /// Highest durable sequence the writer has committed (readable watermark).
    pub durable_seq: u64,
    /// Highest sequence that was ever durable: valid records, or the watermark a
    /// trusted state file proved. Above this, a sequence was never assigned, so it
    /// can only be `NeverDurable` — never "lost". Recovery derives holes only up
    /// to this bound, which is what lets a proven hole above `durable_seq` be
    /// reported without inventing durability across an unfsynced tail.
    #[serde(default)]
    pub resolved_through: u64,
    /// Next sequence the writer will assign. Persisted separately from
    /// `durable_seq` so a recovered loss never lets a sequence be reused.
    #[serde(default)]
    pub next_seq: u64,
    /// Highest sequence Core has durably acknowledged.
    pub acked_floor: u64,
    /// Segment the writer will append to next.
    pub segment_index: u64,
    /// Authoritative holes discovered by recovery (bounded).
    #[serde(default)]
    pub holes: Vec<(u64, u64)>,
    /// False when the bounded hole list overflowed; ambiguous ranges then answer
    /// `Unknown` instead of inventing presence.
    #[serde(default = "default_true")]
    pub holes_complete: bool,
    pub updated_ms: i64,
}

impl State {
    pub fn new(epoch: &str, spool_path: &str) -> Self {
        Self {
            version: STATE_VERSION,
            epoch: epoch.to_owned(),
            spool_path: spool_path.to_owned(),
            durable_seq: 0,
            resolved_through: 0,
            next_seq: 1,
            acked_floor: 0,
            segment_index: 1,
            holes: Vec::new(),
            holes_complete: true,
            updated_ms: now_ms(),
        }
    }

    fn validate(&self) -> io::Result<()> {
        if self.version != STATE_VERSION {
            return Err(invalid("unsupported capture spool state version"));
        }
        if uuid::Uuid::parse_str(&self.epoch).is_err() {
            return Err(invalid("invalid capture spool state epoch"));
        }
        if self.spool_path.is_empty() || self.spool_path.len() > MAX_PATH_BYTES {
            return Err(invalid("invalid capture spool state path"));
        }
        if self.resolved_through < self.durable_seq {
            return Err(invalid("capture spool resolved bound below durable"));
        }
        if self.acked_floor > self.resolved_through {
            return Err(invalid("capture spool acked floor exceeds resolved bound"));
        }
        if self.next_seq != 0 && self.next_seq <= self.durable_seq {
            return Err(invalid("capture spool next sequence not after durable"));
        }
        if self.segment_index == 0 {
            return Err(invalid("invalid capture spool segment index"));
        }
        if self.holes.len() > MAX_HOLES {
            return Err(invalid("capture spool state has too many holes"));
        }
        Ok(())
    }
}

/// Checksummed on-disk envelope for [`State`].
///
/// The state file controls trimming, so it needs the same integrity guarantee as
/// the records: a bit flip that leaves valid JSON (for example `acked_floor: 5`
/// becoming `9`) must not be trusted, because trusting it would delete unacked
/// records. `checksum` is CRC32C over the canonical serialization of `state`.
#[derive(Debug, Deserialize)]
struct StateEnvelope {
    version: u32,
    checksum: u32,
    state: State,
}

/// Load `state.json`. `Ok(None)` means absent; a corrupt file is an error so the
/// caller can count `spool_state_missing` and treat every valid record as
/// unacked.
///
/// Every rejection path here is conservative: a missing file, a syntax error, a
/// checksum mismatch and an unknown version all yield `Err`/`None`, and recovery
/// then trusts no watermark at all (all records unacked, ack floor 0). Nothing is
/// deleted on the strength of an unverified state file.
pub fn load_state(path: &Path) -> io::Result<Option<State>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take((STATE_MAX + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > STATE_MAX {
        return Err(invalid("capture spool state exceeds bound"));
    }
    let envelope: StateEnvelope =
        serde_json::from_slice(&bytes).map_err(|_| invalid("invalid state json"))?;
    if envelope.version != STATE_VERSION {
        return Err(invalid("unsupported capture spool state envelope version"));
    }
    let canonical = serde_json::to_vec(&envelope.state).map_err(io::Error::other)?;
    if crc32c(&canonical) != envelope.checksum {
        return Err(invalid("capture spool state checksum mismatch"));
    }
    envelope.state.validate()?;
    Ok(Some(envelope.state))
}

/// Atomically replace `state.json`: temp file, fsync, rename, directory fsync.
///
/// The caller must not expose the new watermark before this returns `Ok`.
pub fn save_state(dir: &Path, state: &State) -> io::Result<()> {
    let temp = dir.join("state.json.tmp");
    let canonical = dir.join("state.json");
    let body = serde_json::to_vec(state).map_err(io::Error::other)?;
    let mut bytes = Vec::with_capacity(body.len() + 48);
    bytes.extend_from_slice(
        format!(
            "{{\"version\":{},\"checksum\":{},\"state\":",
            STATE_VERSION,
            crc32c(&body)
        )
        .as_bytes(),
    );
    bytes.extend_from_slice(&body);
    bytes.push(b'}');
    if bytes.len() > STATE_MAX {
        return Err(invalid("capture spool state exceeds bound"));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temp)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temp, &canonical)?;
    sync_dir(dir)
}

/// Persist the epoch file (UUID text) with a durable directory entry.
pub fn save_epoch(dir: &Path, epoch: &str) -> io::Result<()> {
    let path = dir.join("epoch");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(epoch.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);
    sync_dir(dir)
}

/// Read the epoch file. `Ok(None)` means absent; invalid contents are an error
/// (the directory is quarantined by recovery).
pub fn load_epoch(dir: &Path) -> io::Result<Option<String>> {
    let mut bytes = Vec::new();
    match File::open(dir.join("epoch")) {
        Ok(mut file) => {
            Read::by_ref(&mut file).take(128).read_to_end(&mut bytes)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| invalid("invalid capture spool epoch"))?
        .trim();
    uuid::Uuid::parse_str(text).map_err(|_| invalid("invalid capture spool epoch"))?;
    Ok(Some(text.to_owned()))
}

/// Remove a stale temporary file left by a crash before its rename.
pub fn remove_stale_temp(dir: &Path) -> io::Result<()> {
    match fs::remove_file(dir.join("state.json.tmp")) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Segment file name: 16 decimal digits plus `.seg`.
pub fn segment_name(index: u64) -> String {
    format!("{index:016}.seg")
}

/// Parse a segment file name. Other files in `segments/` are ignored.
pub fn parse_segment_name(name: &str) -> Option<u64> {
    let stem = name.strip_suffix(".seg")?;
    if stem.len() != 16 || !stem.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    stem.parse::<u64>().ok().filter(|index| *index > 0)
}

pub fn segment_path(dir: &Path, index: u64) -> PathBuf {
    dir.join("segments").join(segment_name(index))
}

fn default_true() -> bool {
    true
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

/// fsync a directory so a create/rename/unlink is durable.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Turn a decode/state error into the ledger reason used by recovery.
pub fn recovery_reason(error: &io::Error) -> LossReason {
    if error.kind() == io::ErrorKind::InvalidData {
        LossReason::SpoolTailTruncated
    } else {
        LossReason::SpoolWriteError
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_known_vectors() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c(b""), 0);
    }

    #[test]
    fn record_round_trip_preserves_event_identity_and_sequence() {
        let event = v1::Event {
            event_id: uuid::Uuid::new_v4().to_string(),
            service_id: "svc".into(),
            flow_id: "flow".into(),
            payload: Some(v1::event::Payload::Loss(v1::EventLoss {
                count: 1,
                reason: "test".into(),
                ..Default::default()
            })),
            ..Default::default()
        };
        let mut bytes = Vec::new();
        let len = encode_record(7, &event, &mut bytes).unwrap();
        assert_eq!(len, bytes.len());
        let (record, consumed) = decode_record(&bytes).unwrap();
        assert_eq!(consumed, len);
        assert_eq!(record.seq, 7);
        assert_eq!(record.event.event_id, event.event_id);
        assert_eq!(record.event.service_id, "svc");
    }

    #[test]
    fn a_single_bit_flip_is_rejected() {
        let event = v1::Event {
            event_id: uuid::Uuid::new_v4().to_string(),
            ..Default::default()
        };
        let mut bytes = Vec::new();
        encode_record(1, &event, &mut bytes).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0x01;
        assert!(decode_record(&bytes).is_err());
    }

    #[test]
    fn segment_names_round_trip_and_reject_other_files() {
        assert_eq!(parse_segment_name(&segment_name(42)), Some(42));
        assert_eq!(parse_segment_name("0000000000000000.seg"), None);
        assert_eq!(parse_segment_name("state.json"), None);
        assert_eq!(parse_segment_name("0000000000000042.tmp"), None);
    }

    #[test]
    fn state_round_trip() {
        let dir = std::env::temp_dir().join(format!("hydra-spool-state-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state = State::new(&uuid::Uuid::new_v4().to_string(), "/tmp/spool");
        save_state(&dir, &state).unwrap();
        assert_eq!(load_state(&dir.join("state.json")).unwrap(), Some(state));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn corrupt_state_is_an_error_not_a_default() {
        let dir = std::env::temp_dir().join(format!("hydra-spool-state-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("state.json"), b"not json").unwrap();
        assert!(load_state(&dir.join("state.json")).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
