//! On-disk capture-store format: chunk records, sidecar metadata and the
//! store identity file.
//!
//! A message file is a sequence of independent chunk records:
//!
//! ```text
//! magic u32 | version u8 | chunk_len u32 | crc32c u32 | bytes
//! ```
//!
//! Recovery trusts only a record whose magic, version, length and CRC are all
//! valid. The first invalid record ends the durable prefix; everything after
//! it is a lost tail. Metadata is replaced atomically at milestones only.

use super::crc::crc32c;
use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const CHUNK_MAGIC: u32 = 0x4859_5243; // "HYRC" little-endian
pub(crate) const CHUNK_VERSION: u8 = 1;
pub(crate) const CHUNK_OVERHEAD: usize = 4 + 1 + 4 + 4;
/// Largest data payload written in one chunk record.
pub(crate) const MAX_CHUNK_DATA: usize = 64 * 1024;
/// Bounds the per-message chunk index. A message that exceeds it becomes
/// incomplete rather than growing unbounded metadata.
pub(crate) const MAX_CHUNKS_PER_MESSAGE: usize = 4096;
pub(crate) const MAX_META_BYTES: usize = 16 * 1024;
const STATE_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct MessageMeta {
    pub flow_id: String,
    pub message_id: String,
    pub service_id: String,
    pub direction: i32,
    pub ordinal: u32,
    pub created_ms: i64,
    pub updated_ms: i64,
    pub prefix_len: u64,
    pub max_bytes: u64,
    pub placement: String,
    pub state: String,
    pub reason: String,
    pub generation: u64,
    pub durable_prefix: u64,
    #[serde(default)]
    pub final_event_id: Option<String>,
    #[serde(default)]
    pub final_revision: Option<u64>,
    /// Parse context that produced the persisted final. Without it a recovered
    /// final cannot be reproduced: close-delimited framing needs the clean-EOF
    /// context and a bodyless `HEAD` response needs the L1 `None` hint, neither
    /// of which can be re-derived from the raw bytes. Absent on older sidecars
    /// and on messages that never reached a successful final.
    #[serde(default)]
    pub final_context: Option<PersistedFinalContext>,
}

/// Serializable start-line context for a persisted final.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct PersistedStartLine {
    pub method: Option<String>,
    pub target: Option<String>,
    pub version: String,
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub message_type: String,
}

/// Serializable final parse context: start line, body framing and completion.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct PersistedFinalContext {
    pub start: PersistedStartLine,
    /// `none` / `fixed` / `chunked` / `close_delimited`.
    pub framing: String,
    /// `open` / `clean_eof` / `aborted`.
    pub completion: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoreState {
    pub version: u32,
    pub canonical_path: String,
    pub epoch: String,
    pub created_ms: i64,
}

pub(crate) struct ScannedFile {
    /// Raw data bytes in valid chunks.
    pub data_len: u64,
    /// File bytes occupied by valid chunks (headers plus data).
    pub file_len: u64,
    /// Cumulative raw end offset of each valid chunk.
    pub chunk_ends: Vec<u64>,
    pub tail_lost: bool,
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

pub(crate) fn encode_chunk(data: &[u8], out: &mut Vec<u8>) {
    out.reserve(CHUNK_OVERHEAD + data.len());
    out.extend_from_slice(&CHUNK_MAGIC.to_le_bytes());
    out.push(CHUNK_VERSION);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc32c(data).to_le_bytes());
    out.extend_from_slice(data);
}

/// Scan a message file and stop at the first invalid chunk record.
pub(crate) fn scan_file(path: &Path, max_data: u64) -> io::Result<ScannedFile> {
    let file = File::open(path)?;
    let file_size = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    let mut header = [0u8; CHUNK_OVERHEAD];
    let mut data_len = 0u64;
    let mut file_len = 0u64;
    let mut chunk_ends = Vec::new();
    let mut tail_lost = false;

    loop {
        match reader.read_exact(&mut header) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                // A clean EOF ends the file; a partial header is a lost tail.
                let position = file_len;
                if position < file_size {
                    tail_lost = true;
                }
                break;
            }
            Err(error) => return Err(error),
        }
        let magic = u32::from_le_bytes(header[0..4].try_into().expect("four bytes"));
        let version = header[4];
        let chunk_len = u32::from_le_bytes(header[5..9].try_into().expect("four bytes"));
        let expected_crc = u32::from_le_bytes(header[9..13].try_into().expect("four bytes"));
        if magic != CHUNK_MAGIC || version != CHUNK_VERSION {
            tail_lost = true;
            break;
        }
        let chunk_len = u64::from(chunk_len);
        if chunk_len > MAX_CHUNK_DATA as u64
            || data_len.saturating_add(chunk_len) > max_data
            || chunk_ends.len() >= MAX_CHUNKS_PER_MESSAGE
        {
            tail_lost = true;
            break;
        }
        let mut data = vec![0u8; chunk_len as usize];
        if reader.read_exact(&mut data).is_err() {
            tail_lost = true;
            break;
        }
        if crc32c(&data) != expected_crc {
            tail_lost = true;
            break;
        }
        data_len += chunk_len;
        file_len += (CHUNK_OVERHEAD as u64) + chunk_len;
        chunk_ends.push(data_len);
    }

    if file_len < file_size {
        tail_lost = true;
    }
    Ok(ScannedFile {
        data_len,
        file_len,
        chunk_ends,
        tail_lost,
    })
}

/// Truncate a file to the end of its last valid chunk.
pub(crate) fn truncate_file(path: &Path, file_len: u64) -> io::Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(file_len)?;
    file.sync_all()?;
    Ok(())
}

pub(crate) fn read_meta(path: &Path) -> anyhow::Result<MessageMeta> {
    safe_file(path)?;
    let bytes = fs::read(path)?;
    ensure!(
        bytes.len() <= MAX_META_BYTES,
        "capture metadata exceeds bound"
    );
    serde_json::from_slice(&bytes).context("invalid capture metadata")
}

pub(crate) fn write_meta_atomic(
    directory: &Path,
    stem: &str,
    meta: &MessageMeta,
) -> anyhow::Result<u64> {
    let bytes = serde_json::to_vec(meta)?;
    ensure!(
        bytes.len() <= MAX_META_BYTES,
        "capture metadata exceeds bound"
    );
    let temporary = directory.join(format!(".{stem}.meta.tmp.{}", uuid::Uuid::new_v4()));
    let final_path = directory.join(format!("{stem}.meta"));
    let result = (|| -> anyhow::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, &final_path)?;
        fsync_dir(directory)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result?;
    Ok(bytes.len() as u64)
}

pub(crate) fn remove_meta(directory: &Path, stem: &str) -> io::Result<()> {
    match fs::remove_file(directory.join(format!("{stem}.meta"))) {
        Ok(()) => fsync_dir(directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn remove_message_file(directory: &Path, stem: &str) -> io::Result<()> {
    match fs::remove_file(directory.join(format!("{stem}.msg"))) {
        Ok(()) => fsync_dir(directory),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn fsync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

pub(crate) fn safe_directory(path: &Path) -> anyhow::Result<()> {
    for ancestor in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        if ancestor.exists() && fs::symlink_metadata(ancestor)?.file_type().is_symlink() {
            anyhow::bail!("capture store symlink ancestor");
        }
    }
    if !path.exists() {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == fs::metadata("/proc/self")?.uid()
            && metadata.mode() & 0o077 == 0,
        "capture store directory must be private and owned"
    );
    Ok(())
}

pub(crate) fn safe_file(path: &Path) -> anyhow::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == fs::metadata("/proc/self")?.uid()
            && metadata.mode() & 0o077 == 0,
        "capture store file must be private and owned"
    );
    Ok(())
}

pub(crate) fn create_message_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

pub(crate) fn open_message_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).open(path)
}

pub(crate) fn load_or_create_state(root: &Path, canonical: &str) -> anyhow::Result<StoreState> {
    let path = root.join("state.json");
    if path.exists() {
        safe_file(&path)?;
        let bytes = fs::read(&path)?;
        ensure!(bytes.len() <= 4096, "capture state exceeds bound");
        let state: StoreState = serde_json::from_slice(&bytes).context("invalid capture state")?;
        ensure!(
            state.version == STATE_VERSION,
            "unsupported capture store version"
        );
        ensure!(
            state.canonical_path == canonical,
            "capture store path mismatch"
        );
        // The epoch is joined into the store path, so it must be a plain UUID.
        // A corrupt `state.json` must never be able to point outside the root.
        ensure!(
            uuid::Uuid::parse_str(&state.epoch).is_ok(),
            "capture store epoch is not a UUID"
        );
        return Ok(state);
    }
    let state = StoreState {
        version: STATE_VERSION,
        canonical_path: canonical.to_owned(),
        epoch: uuid::Uuid::new_v4().to_string(),
        created_ms: now_ms(),
    };
    let temporary = root.join(format!(".state.json.tmp.{}", uuid::Uuid::new_v4()));
    let bytes = serde_json::to_vec(&state)?;
    let result = (|| -> anyhow::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, &path)?;
        fsync_dir(root)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result?;
    Ok(state)
}

pub(crate) fn hash_name(input: &str, hex_len: usize) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(hex_len);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        if out.len() >= hex_len {
            break;
        }
    }
    out.truncate(hex_len);
    out
}

pub(crate) fn flow_dir_name(flow_id: &str) -> String {
    hash_name(flow_id, 16)
}

pub(crate) fn message_stem(id: &hydra_domain::capture::CaptureMessageId) -> String {
    hash_name(&id.as_string(), 32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspection::capture::store::CaptureStoreConfig;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "hydra-capture-format-{name}-{}",
            uuid::Uuid::new_v4()
        ))
    }

    #[test]
    fn chunk_record_round_trips_and_detects_a_corrupt_byte() {
        let directory = temp_dir("chunk");
        safe_directory(&directory).unwrap();
        let path = directory.join("message.msg");
        let mut file = create_message_file(&path).unwrap();
        let mut encoded = Vec::new();
        encode_chunk(b"GET / HTTP/1.1\r\n", &mut encoded);
        encode_chunk(b"Host: example\r\n\r\n", &mut encoded);
        file.write_all(&encoded).unwrap();
        file.sync_all().unwrap();
        drop(file);

        let scanned = scan_file(&path, 1024).unwrap();
        // "GET / HTTP/1.1\r\n" is 16 bytes and "Host: example\r\n\r\n" is 17.
        assert_eq!(scanned.data_len, 33);
        assert!(!scanned.tail_lost);
        assert_eq!(scanned.chunk_ends, vec![16, 33]);

        // Corrupt the last byte of the last chunk.
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&path, &bytes).unwrap();
        let scanned = scan_file(&path, 1024).unwrap();
        assert_eq!(scanned.data_len, 16);
        assert!(scanned.tail_lost);
        assert_eq!(scanned.chunk_ends, vec![16]);
        assert_eq!(scanned.file_len, (CHUNK_OVERHEAD + 16) as u64);
        truncate_file(&path, scanned.file_len).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), scanned.file_len);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn metadata_replace_is_atomic_and_bounded() {
        let directory = temp_dir("meta");
        safe_directory(&directory).unwrap();
        let meta = MessageMeta {
            flow_id: "flow".into(),
            message_id: "flow:1:0".into(),
            service_id: "svc".into(),
            direction: 1,
            ordinal: 0,
            created_ms: 1,
            updated_ms: 2,
            prefix_len: 3,
            max_bytes: 8,
            placement: "ram".into(),
            state: "partial".into(),
            reason: String::new(),
            generation: 3,
            durable_prefix: 0,
            final_event_id: None,
            final_revision: None,
            final_context: None,
        };
        let bytes = write_meta_atomic(&directory, "stem", &meta).unwrap();
        assert!(bytes > 0);
        let loaded = read_meta(&directory.join("stem.meta")).unwrap();
        assert_eq!(loaded.message_id, "flow:1:0");
        assert_eq!(loaded.prefix_len, 3);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn state_file_records_the_canonical_path() {
        let directory = temp_dir("state");
        safe_directory(&directory).unwrap();
        let canonical = directory.canonicalize().unwrap().display().to_string();
        let state = load_or_create_state(&directory, &canonical).unwrap();
        assert_eq!(state.canonical_path, canonical);
        let again = load_or_create_state(&directory, &canonical).unwrap();
        assert_eq!(again.epoch, state.epoch);
        assert!(load_or_create_state(&directory, "/different/path").is_err());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn store_config_defaults_match_the_approved_bounds() {
        let config = CaptureStoreConfig::new("/tmp/hydra-capture");
        assert_eq!(config.quota_bytes, 256 * 1024 * 1024);
        assert_eq!(config.ttl_ms, 3_600_000);
        assert_eq!(config.ram_bytes, 64 * 1024 * 1024);
        assert_eq!(
            config.ram_threshold,
            hydra_domain::capture::RAM_MESSAGE_THRESHOLD
        );
        assert_eq!(config.append_chunks, 4096);
        assert_eq!(config.append_bytes, 8 * 1024 * 1024);
    }
}
