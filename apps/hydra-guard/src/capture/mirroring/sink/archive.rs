//! Bounded local traffic archive sink.
//!
//! The archive lives under an operator-configured managed root and a validated archive UUID. It
//! never accepts a user path. Directories are private (`0700`), files are `0600`, symlinks are
//! rejected, and retention is bounded by bytes, records, file count and age independently of the
//! capture/history store.
//!
//! Construction is **non-destructive**: it scans and accounts existing files but never rotates,
//! truncates or deletes. Retention runs only on the worker write path, after the revision has been
//! accepted, and only for the policy that owns this archive directory. A rejected or stale apply
//! therefore cannot delete previous archive data.

use hydra_domain::mirroring::{MirrorPolicyLimits, is_managed_archive_id};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use super::{MirrorSink, SinkError, SinkErrorKind, SinkKind};
use crate::capture::mirroring::clock::MirrorClock;
use crate::capture::mirroring::config::ArchiveLimits;
use crate::capture::mirroring::record::{
    MAX_ENCODED_RECORD_BYTES, MIN_VALID_RECORD_BYTES, MirrorRecord,
};
use crate::capture::mirroring::stats::{SinkHealth, SinkState, sanitize_error};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const ARCHIVE_MAGIC: &[u8; 8] = b"HYMARCH1";
const ARCHIVE_VERSION: u16 = 1;
const FILE_PREFIX: &str = "mirror-";
const FILE_SUFFIX: &str = ".hym";

/// Minimum valid on-disk frame: the `u32` length prefix plus the **structural** minimum encoded
/// record (`RECORD_HEADER_BYTES + 5`).
///
/// Used only as the divisor for a conservative upper bound on the record count of an
/// unparseable/unknown region. It is a structural lower bound (the actual smallest valid record is
/// larger), not an arbitrary constant.
const MIN_FRAME_BYTES: u64 = 4 + MIN_VALID_RECORD_BYTES as u64;

/// Bounded total startup scan for files whose name does not carry an exact record count. A file
/// that cannot be scanned within this budget is counted conservatively (never undercounted).
const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// Ensure the managed mirror root exists, is a real directory and is private.
pub(crate) fn ensure_private_root(root: &Path) -> Result<(), SinkError> {
    if !root.is_absolute() {
        return Err(SinkError::new(
            SinkErrorKind::Permission,
            "archive root must be absolute",
        ));
    }
    match fs::symlink_metadata(root) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(SinkError::new(
                    SinkErrorKind::Permission,
                    "archive root must not be a symlink",
                ));
            }
            if !metadata.is_dir() {
                return Err(SinkError::new(
                    SinkErrorKind::Permission,
                    "archive root is not a directory",
                ));
            }
            tighten_to_private(root)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(root)
                .map_err(|error| SinkError::io(SinkErrorKind::Permission, error))?;
            set_mode(root, 0o700)?;
        }
        Err(error) => return Err(SinkError::io(SinkErrorKind::Permission, error)),
    }
    Ok(())
}

/// Restrict an existing path to owner-only access **only when needed**: a directory the operator
/// already made private (no group/other permission bits) is never chmodded, so an unusual but
/// private mode chosen deliberately (for example read-only `0o500`) is preserved.
#[cfg(unix)]
fn tighten_to_private(path: &Path) -> Result<(), SinkError> {
    let metadata =
        fs::metadata(path).map_err(|error| SinkError::io(SinkErrorKind::Permission, error))?;
    let mode = metadata.permissions().mode();
    if mode & 0o077 != 0 {
        set_mode(path, 0o700)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn tighten_to_private(_path: &Path) -> Result<(), SinkError> {
    Ok(())
}

fn ensure_archive_dir(root: &Path, archive_id: &str) -> Result<PathBuf, SinkError> {
    if !is_managed_archive_id(archive_id) {
        return Err(SinkError::new(
            SinkErrorKind::Permission,
            "archive id is not a managed UUID",
        ));
    }
    let dir = root.join(archive_id);
    match fs::symlink_metadata(&dir) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(SinkError::new(
                    SinkErrorKind::Permission,
                    "archive directory must not be a symlink",
                ));
            }
            if !metadata.is_dir() {
                return Err(SinkError::new(
                    SinkErrorKind::Permission,
                    "archive path exists but is not a directory",
                ));
            }
            tighten_to_private(&dir)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match fs::create_dir(&dir) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(SinkError::io(SinkErrorKind::Permission, error)),
            }
            set_mode(&dir, 0o700)?;
        }
        Err(error) => return Err(SinkError::io(SinkErrorKind::Permission, error)),
    }
    Ok(dir)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), SinkError> {
    let mut permissions = fs::metadata(path)
        .map_err(|error| SinkError::io(SinkErrorKind::Permission, error))?
        .permissions();
    permissions.set_mode(mode);
    fs::set_permissions(path, permissions)
        .map_err(|error| SinkError::io(SinkErrorKind::Permission, error))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<(), SinkError> {
    Ok(())
}

#[derive(Clone, Debug)]
struct FileEntry {
    path: PathBuf,
    bytes: u64,
    records: u64,
    created_ms: u64,
    seq: u64,
}

pub struct ArchiveSink {
    dir: PathBuf,
    limits: MirrorPolicyLimits,
    archive_limits: ArchiveLimits,
    clock: Arc<dyn MirrorClock>,
    max_file_bytes: u64,
    max_records_per_file: u64,
    state: Mutex<ArchiveState>,
    health: Mutex<SinkHealth>,
}

struct ArchiveState {
    file: Option<File>,
    file_path: Option<PathBuf>,
    file_bytes: u64,
    file_records: u64,
    file_created_ms: u64,
    file_seq: u64,
    next_seq: u64,
    files: Vec<FileEntry>,
    total_bytes: u64,
    total_records: u64,
    forwarded_records: u64,
    forwarded_bytes: u64,
    /// Set at construction; the first worker write applies retention for the pre-existing files.
    retention_pending: bool,
    /// A retention/rotation failure stops new records instead of growing the directory unbounded.
    poisoned: bool,
}

impl ArchiveSink {
    pub fn new(
        root: &Path,
        archive_id: &str,
        limits: MirrorPolicyLimits,
        archive_limits: ArchiveLimits,
        clock: Arc<dyn MirrorClock>,
    ) -> Result<Self, SinkError> {
        ensure_private_root(root)?;
        let dir = ensure_archive_dir(root, archive_id)?;
        let files = scan_archive(&dir)?;
        // Named record counts come from file names and unknown regions are charged conservatively;
        // saturate the totals so an absurd or many-file sum can never overflow (debug panic) or
        // wrap to a small value.
        let total_bytes = files
            .iter()
            .fold(0u64, |acc, entry| acc.saturating_add(entry.bytes));
        let total_records = files
            .iter()
            .fold(0u64, |acc, entry| acc.saturating_add(entry.records));
        let next_seq = files
            .iter()
            .map(|entry| entry.seq)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let max_file_bytes = archive_limits
            .max_file_bytes
            .min(limits.retention_bytes)
            .max(4096);
        let max_records_per_file = u64::from(limits.retention_records).clamp(1, 65_536);
        Ok(Self {
            dir,
            limits,
            archive_limits,
            clock,
            max_file_bytes,
            max_records_per_file,
            state: Mutex::new(ArchiveState {
                file: None,
                file_path: None,
                file_bytes: 0,
                file_records: 0,
                file_created_ms: 0,
                file_seq: 0,
                next_seq,
                files,
                total_bytes,
                total_records,
                forwarded_records: 0,
                forwarded_bytes: 0,
                retention_pending: true,
                poisoned: false,
            }),
            health: Mutex::new(SinkHealth::ready()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, ArchiveState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn health_lock(&self) -> MutexGuard<'_, SinkHealth> {
        self.health
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn set_failing(&self, message: &str) {
        let mut health = self.health_lock();
        health.state = SinkState::Failing;
        health.last_error = Some(sanitize_error(message));
    }

    fn set_ready(&self, records: u64, bytes: u64) {
        let mut health = self.health_lock();
        health.state = SinkState::Ready;
        health.last_error = None;
        health.records = records;
        health.bytes = bytes;
    }

    fn poison(&self, state: &mut ArchiveState, error: SinkError) -> SinkError {
        state.poisoned = true;
        self.set_failing(&error.message);
        error
    }

    /// Clear the poisoned state after a successful retention retry. A
    /// transient retention failure (disk full, momentary IO error) must not
    /// disable mirroring until the next revision change (audit #43): the
    /// write path retries the cleanup on the next record and a success here
    /// restores the sink.
    fn clear_poison(&self, state: &mut ArchiveState) {
        if state.poisoned {
            state.poisoned = false;
            state.retention_pending = true;
        }
    }

    fn open_new(&self, state: &mut ArchiveState, now_ms: u64) -> Result<(), SinkError> {
        // Build the header before creating the file so a header failure cannot leave an empty file.
        let header = archive_header(&self.dir, now_ms)?;
        for _ in 0..16 {
            let seq = state.next_seq;
            state.next_seq = state.next_seq.saturating_add(1);
            let name = format!("{FILE_PREFIX}{now_ms}-{seq}{FILE_SUFFIX}");
            let path = self.dir.join(name);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            match options.open(&path) {
                Ok(mut file) => {
                    if let Err(error) = file.write_all(&header) {
                        drop(file);
                        let _ = fs::remove_file(&path);
                        return Err(SinkError::io(SinkErrorKind::Io, error));
                    }
                    state.file = Some(file);
                    state.file_path = Some(path);
                    state.file_bytes = header.len() as u64;
                    state.file_records = 0;
                    state.file_created_ms = now_ms;
                    state.file_seq = seq;
                    state.total_bytes = state.total_bytes.saturating_add(header.len() as u64);
                    return Ok(());
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(SinkError::io(SinkErrorKind::Permission, error)),
            }
        }
        Err(SinkError::new(
            SinkErrorKind::Io,
            "could not allocate a unique archive file name",
        ))
    }

    fn rotate(&self, state: &mut ArchiveState) -> Result<(), SinkError> {
        let Some(mut file) = state.file.take() else {
            return Ok(());
        };
        let path = state.file_path.take();
        let bytes = state.file_bytes;
        let records = state.file_records;
        let created_ms = state.file_created_ms;
        let seq = state.file_seq;
        let flush_result = file.flush();
        drop(file);
        let Some(original_path) = path else {
            return Ok(());
        };
        let final_path = if records > 0 {
            let name = format!("{FILE_PREFIX}{created_ms}-{seq}-{records}{FILE_SUFFIX}");
            let renamed = self.dir.join(name);
            match fs::rename(&original_path, &renamed) {
                Ok(()) => renamed,
                Err(_) => original_path,
            }
        } else {
            original_path
        };
        state.files.push(FileEntry {
            path: final_path,
            bytes,
            records,
            created_ms,
            seq,
        });
        if let Err(error) = self.cleanup(state, true) {
            return Err(self.poison(state, error));
        }
        if let Err(error) = flush_result {
            let sink_error = SinkError::io(map_io_kind(&error), error);
            return Err(self.poison(state, sink_error));
        }
        Ok(())
    }

    /// Enforce retention. `reserve_active` accounts for the file about to be opened, so the total
    /// number of files (closed + active) never exceeds `max_files`.
    fn cleanup(&self, state: &mut ArchiveState, reserve_active: bool) -> Result<(), SinkError> {
        let now = self.clock.now_ms();
        let reserve = u64::from(reserve_active);
        while let Some(oldest) = state.files.first() {
            let total_files = state.files.len() as u64 + reserve;
            let over_files = total_files > self.archive_limits.max_files as u64;
            let over_bytes = state.total_bytes > self.limits.retention_bytes;
            let over_records = state.total_records > u64::from(self.limits.retention_records);
            let over_age = now.saturating_sub(oldest.created_ms) > self.limits.retention_ms;
            if !(over_files || over_bytes || over_records || over_age) {
                break;
            }
            let entry = state.files.remove(0);
            match fs::remove_file(&entry.path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    state.files.insert(0, entry);
                    return Err(SinkError::io(SinkErrorKind::Permission, error));
                }
            }
            state.total_bytes = state.total_bytes.saturating_sub(entry.bytes);
            state.total_records = state.total_records.saturating_sub(entry.records);
        }
        Ok(())
    }

    /// Number of archive files including the active one.
    pub fn file_count(&self) -> usize {
        let state = self.lock();
        state.files.len() + usize::from(state.file.is_some())
    }

    /// Total records currently accounted for retention (exact for clean files, conservatively
    /// over-counted for unknown/truncated regions). Read-only diagnostic for tests and status.
    pub fn accounted_records(&self) -> u64 {
        self.lock().total_records
    }
}

impl MirrorSink for ArchiveSink {
    fn write(&self, record: &MirrorRecord) -> Result<(), SinkError> {
        let mut state = self.lock();
        if state.poisoned {
            // The poison came from a retention/rotation failure: retry the
            // cleanup now. Success restores the sink; failure keeps it
            // failing (still reported honestly in health).
            if self.cleanup(&mut state, true).is_err() {
                return Err(SinkError::new(
                    SinkErrorKind::Io,
                    "archive sink stopped after a retention/rotation failure",
                ));
            }
            self.clear_poison(&mut state);
            tracing::info!("archive sink recovered after a retention failure");
        }
        let now = self.clock.now_ms();
        if state.retention_pending {
            if let Err(error) = self.cleanup(&mut state, true) {
                return Err(self.poison(&mut state, error));
            }
            state.retention_pending = false;
        }
        let wire_len = 4u64.saturating_add(record.encoded_len() as u64);
        if state.file.is_some() {
            let over_file = state.file_bytes.saturating_add(wire_len) > self.max_file_bytes;
            let over_records = state.file_records >= self.max_records_per_file;
            let over_age = now.saturating_sub(state.file_created_ms) > self.limits.retention_ms;
            if (over_file || over_records || over_age)
                && let Err(error) = self.rotate(&mut state)
            {
                return Err(self.poison(&mut state, error));
            }
        }
        if state.file.is_none() {
            if let Err(error) = self.cleanup(&mut state, true) {
                return Err(self.poison(&mut state, error));
            }
            if let Err(error) = self.open_new(&mut state, now) {
                return Err(self.poison(&mut state, error));
            }
        }

        let encoded = record.encode();
        let mut frame = Vec::with_capacity(4 + encoded.len());
        frame.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        frame.extend_from_slice(&encoded);
        let good_offset = state.file_bytes;
        let Some(file) = state.file.as_mut() else {
            return Err(SinkError::new(
                SinkErrorKind::Io,
                "archive file is not open",
            ));
        };
        let (written, result) = write_frame_counting(file, &frame);
        if let Err(error) = result {
            // Truncate any partially written frame back to the last good offset so the file stays
            // a valid frame stream, and do not count the discarded bytes.
            let truncated = file.set_len(good_offset).is_ok();
            // The handle is dropped when `state.file` is cleared below.
            // The file is no longer the active sink file, but it still exists on disk with
            // whatever bytes survived. Register it as a closed entry so retention (cleanup)
            // accounts for and eventually removes it — an unregistered file would sit outside
            // the retention accounting forever (plan 2026-12-12 archive accounting fix). The
            // bytes already counted (through `file_bytes`) stay counted; only a failed truncation
            // leaves *extra* uncounted on-disk bytes, which are added here.
            let extra_bytes = if truncated { 0 } else { written };
            if let Some(path) = state.file_path.take() {
                let entry_bytes = state.file_bytes.saturating_add(extra_bytes);
                let entry = FileEntry {
                    path,
                    bytes: entry_bytes,
                    records: state.file_records,
                    created_ms: state.file_created_ms,
                    seq: state.file_seq,
                };
                state.files.push(entry);
                state.total_bytes = state.total_bytes.saturating_add(extra_bytes);
            }
            state.file = None;
            state.file_bytes = 0;
            state.file_records = 0;
            state.file_created_ms = 0;
            state.file_seq = 0;
            let sink_error = SinkError::io(map_io_kind(&error), error);
            return Err(self.poison(&mut state, sink_error));
        }
        state.file_bytes = state.file_bytes.saturating_add(frame.len() as u64);
        state.file_records = state.file_records.saturating_add(1);
        state.total_bytes = state.total_bytes.saturating_add(frame.len() as u64);
        state.total_records = state.total_records.saturating_add(1);
        state.forwarded_records = state.forwarded_records.saturating_add(1);
        state.forwarded_bytes = state.forwarded_bytes.saturating_add(frame.len() as u64);
        let (records, bytes) = (state.forwarded_records, state.forwarded_bytes);
        self.set_ready(records, bytes);

        let over_bytes = state.total_bytes > self.limits.retention_bytes;
        let over_records = state.total_records > u64::from(self.limits.retention_records);
        if (over_bytes || over_records)
            && let Err(error) = self.rotate(&mut state)
        {
            return Err(self.poison(&mut state, error));
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), SinkError> {
        let mut state = self.lock();
        if let Some(file) = state.file.as_mut() {
            file.flush()
                .map_err(|error| SinkError::io(map_io_kind(&error), error))?;
        }
        Ok(())
    }

    fn health(&self) -> SinkHealth {
        self.health_lock().clone()
    }

    fn kind(&self) -> SinkKind {
        SinkKind::Archive
    }
}

fn write_frame_counting(file: &mut File, frame: &[u8]) -> (u64, std::io::Result<()>) {
    let mut written = 0u64;
    while (written as usize) < frame.len() {
        match file.write(&frame[written as usize..]) {
            Ok(0) => {
                return (
                    written,
                    Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "archive write accepted zero bytes",
                    )),
                );
            }
            Ok(n) => written += n as u64,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return (written, Err(error)),
        }
    }
    (written, Ok(()))
}

fn map_io_kind(error: &std::io::Error) -> SinkErrorKind {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => SinkErrorKind::Permission,
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => SinkErrorKind::Timeout,
        std::io::ErrorKind::NotFound => SinkErrorKind::Unavailable,
        _ => SinkErrorKind::Io,
    }
}

fn archive_header(dir: &Path, created_ms: u64) -> Result<Vec<u8>, SinkError> {
    let archive_id = dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| SinkError::new(SinkErrorKind::Permission, "invalid archive directory"))?;
    let mut header = Vec::with_capacity(22 + archive_id.len());
    header.extend_from_slice(ARCHIVE_MAGIC);
    header.extend_from_slice(&ARCHIVE_VERSION.to_be_bytes());
    header.extend_from_slice(&0u16.to_be_bytes());
    header.extend_from_slice(&(archive_id.len() as u16).to_be_bytes());
    header.extend_from_slice(archive_id.as_bytes());
    header.extend_from_slice(&created_ms.to_be_bytes());
    Ok(header)
}

/// Scan the archive directory and account every file.
///
/// A file renamed by a clean rotation carries its exact record count in the name. A file whose name
/// has no count (an active file from an unclean kill) is counted by a bounded frame scan that stops
/// at the last complete frame and charges the remaining bytes conservatively. Recovery is for
/// **budget accounting only**: it never replays or repairs records, and it never mutates the file.
///
/// The scan is bounded (`MAX_SCAN_BYTES` per archive sink) but not constant-time; it runs on the
/// control plane during `apply`, never on the capture path.
fn scan_archive(dir: &Path) -> Result<Vec<FileEntry>, SinkError> {
    let mut entries = Vec::new();
    let mut budget = MAX_SCAN_BYTES;
    let read_dir =
        fs::read_dir(dir).map_err(|error| SinkError::io(SinkErrorKind::Permission, error))?;
    for entry in read_dir {
        let entry = entry.map_err(|error| SinkError::io(SinkErrorKind::Io, error))?;
        let path = entry.path();
        let metadata =
            fs::symlink_metadata(&path).map_err(|error| SinkError::io(SinkErrorKind::Io, error))?;
        if metadata.file_type().is_symlink() {
            return Err(SinkError::new(
                SinkErrorKind::Permission,
                "archive directory contains a symlink; refusing to follow it",
            ));
        }
        if !metadata.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(rest) = name
            .strip_prefix(FILE_PREFIX)
            .and_then(|value| value.strip_suffix(FILE_SUFFIX))
        else {
            continue;
        };
        let parts: Vec<&str> = rest.split('-').collect();
        let (Some(created), Some(seq)) = (parts.first(), parts.get(1)) else {
            continue;
        };
        let (Ok(created_ms), Ok(seq)) = (created.parse::<u64>(), seq.parse::<u64>()) else {
            continue;
        };
        let named_records = parts.get(2).and_then(|value| value.parse::<u64>().ok());
        let bytes = metadata.len();
        let records = match named_records {
            Some(count) => count,
            None => count_unknown_records(&path, bytes, &mut budget),
        };
        entries.push(FileEntry {
            path,
            bytes,
            records,
            created_ms,
            seq,
        });
        if entries.len() > 1024 {
            return Err(SinkError::new(
                SinkErrorKind::Full,
                "archive directory contains too many files",
            ));
        }
    }
    entries.sort_by(|left, right| {
        left.created_ms
            .cmp(&right.created_ms)
            .then_with(|| left.seq.cmp(&right.seq))
    });
    Ok(entries)
}

/// Conservative record count for `bytes` of unknown/unparseable archive data.
///
/// Rounds **up** so the count is always an over-estimate (never under-counts the record cap), and
/// saturates. A zero-byte region charges 0; any non-empty region charges at least 1.
fn conservative_records(bytes: u64) -> u64 {
    bytes.div_ceil(MIN_FRAME_BYTES)
}

/// Count framed records in a file whose name has no count, within the remaining startup budget.
///
/// This **never fails** for a Hydra-owned `mirror-*.hym` file. It stops at the last complete frame
/// and charges the remaining bytes conservatively, so a truncated/empty tail left by an unclean
/// kill cannot disable mirroring after restart. A genuine read error also falls back to the
/// size-based conservative count. The file is never modified, truncated or deleted.
fn count_unknown_records(path: &Path, file_bytes: u64, budget: &mut u64) -> u64 {
    if file_bytes == 0 {
        // An empty file has no data and therefore no records.
        return 0;
    }
    if *budget == 0 {
        return conservative_records(file_bytes);
    }
    match scan_complete_frames(path, file_bytes, budget) {
        Ok(count) => count,
        Err(_) => conservative_records(file_bytes),
    }
}

/// Best-effort scan of complete frames. Returns the number of complete frames plus a conservative
/// charge for any malformed/partial tail. Returns `Err` only on a genuine I/O failure.
fn scan_complete_frames(path: &Path, file_bytes: u64, budget: &mut u64) -> std::io::Result<u64> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 14];
    // A file shorter than the header, or with a bad magic/version, is entirely unknown data.
    if file.read_exact(&mut header).is_err() || &header[0..8] != ARCHIVE_MAGIC {
        return Ok(conservative_records(file_bytes));
    }
    let version = u16::from_be_bytes([header[8], header[9]]);
    if version != ARCHIVE_VERSION {
        return Ok(conservative_records(file_bytes));
    }
    let id_len = u16::from_be_bytes([header[12], header[13]]) as u64;
    let mut scanned = 14 + id_len + 8;
    if scanned > file_bytes {
        // Header declares an id longer than the file: the whole file is unknown.
        return Ok(conservative_records(file_bytes));
    }
    file.seek(SeekFrom::Start(scanned))?;
    let mut count = 0u64;
    while scanned < file_bytes {
        let remaining = file_bytes - scanned;
        if *budget == 0 {
            return Ok(count.saturating_add(conservative_records(remaining)));
        }
        // A complete frame needs at least the 4-byte length prefix.
        if remaining < 4 {
            return Ok(count.saturating_add(conservative_records(remaining)));
        }
        let mut length = [0u8; 4];
        file.read_exact(&mut length)?;
        let length = u32::from_be_bytes(length) as u64;
        let payload_remaining = remaining - 4;
        // A valid frame must be within the real wire bounds and fully present. A zero, too-small,
        // too-large or truncated length is a malformed/partial tail, not a complete record.
        let within_bounds =
            (MIN_VALID_RECORD_BYTES as u64..=MAX_ENCODED_RECORD_BYTES as u64).contains(&length);
        if !within_bounds || length > payload_remaining {
            return Ok(count.saturating_add(conservative_records(remaining)));
        }
        scanned += 4 + length;
        *budget = budget.saturating_sub(4 + length);
        file.seek(SeekFrom::Current(length as i64))?;
        count = count.saturating_add(1);
    }
    Ok(count)
}

/// Read every framed record from one archive file. Used by tests and by the documented reader
/// format; the Guard write path never reads an archive back.
pub fn read_archive_file(path: &Path) -> Result<Vec<MirrorRecord>, SinkError> {
    let mut file = File::open(path).map_err(|error| SinkError::io(SinkErrorKind::Io, error))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| SinkError::io(SinkErrorKind::Io, error))?;
    if bytes.len() < 22 || &bytes[0..8] != ARCHIVE_MAGIC {
        return Err(SinkError::new(
            SinkErrorKind::InvalidRecord,
            "archive file header is invalid",
        ));
    }
    let version = u16::from_be_bytes([bytes[8], bytes[9]]);
    if version != ARCHIVE_VERSION {
        return Err(SinkError::new(
            SinkErrorKind::InvalidRecord,
            format!("unsupported archive version {version}"),
        ));
    }
    let id_len = u16::from_be_bytes([bytes[12], bytes[13]]) as usize;
    let mut cursor = 14 + id_len + 8;
    if cursor > bytes.len() {
        return Err(SinkError::new(
            SinkErrorKind::InvalidRecord,
            "archive file header is truncated",
        ));
    }
    let mut records = Vec::new();
    while cursor < bytes.len() {
        if bytes.len() - cursor < 4 {
            return Err(SinkError::new(
                SinkErrorKind::InvalidRecord,
                "archive record length is truncated",
            ));
        }
        let len =
            u32::from_be_bytes(bytes[cursor..cursor + 4].try_into().expect("4 bytes")) as usize;
        cursor += 4;
        if bytes.len() - cursor < len {
            return Err(SinkError::new(
                SinkErrorKind::InvalidRecord,
                "archive record is truncated",
            ));
        }
        let record = MirrorRecord::decode(&bytes[cursor..cursor + len])
            .map_err(|error| SinkError::new(SinkErrorKind::InvalidRecord, error.to_string()))?;
        records.push(record);
        cursor += len;
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::mirroring::clock::ManualClock;
    use crate::capture::mirroring::record::tests_support::test_record;
    use crate::capture::mirroring::testing::TempDir;
    use hydra_domain::Transport;
    use hydra_domain::capture::CaptureDirection;
    use hydra_domain::mirroring::{
        MirrorActor, MirrorCaptureLevel, MirrorCompleteness, MirrorPolicy, MirrorPolicyLimits,
        MirrorPolicySpec, MirrorRedaction, MirrorSelection,
    };

    const ARCHIVE_ID: &str = "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab";

    fn limits() -> MirrorPolicyLimits {
        MirrorPolicyLimits::default()
    }

    fn sink(root: &Path, limits: MirrorPolicyLimits, archive: ArchiveLimits) -> ArchiveSink {
        ArchiveSink::new(
            root,
            ARCHIVE_ID,
            limits,
            archive,
            Arc::new(ManualClock::new(1_000)),
        )
        .unwrap()
    }

    fn archive_files(root: &Path) -> Vec<PathBuf> {
        let dir = root.join(ARCHIVE_ID);
        fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .collect()
    }

    #[test]
    fn writes_binary_records_under_private_paths() {
        let temp = TempDir::new();
        let sink = sink(
            temp.path(),
            limits(),
            ArchiveLimits {
                max_file_bytes: 1024 * 1024,
                max_files: 4,
            },
        );
        let record = std::sync::Arc::new(test_record(0, b"\0\xffbinary"));
        sink.write(&record).unwrap();
        sink.flush().unwrap();
        let dir = temp.path().join(ARCHIVE_ID);
        let files = archive_files(temp.path());
        assert_eq!(files.len(), 1);
        #[cfg(unix)]
        {
            assert_eq!(
                fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&files[0]).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let records = read_archive_file(&files[0]).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].payload.as_ref(), b"\0\xffbinary");
    }

    #[test]
    fn rotation_and_file_count_retention_are_bounded() {
        let temp = TempDir::new();
        let sink = sink(
            temp.path(),
            limits(),
            ArchiveLimits {
                max_file_bytes: 4096,
                max_files: 2,
            },
        );
        for id in 0..40 {
            sink.write(&std::sync::Arc::new(test_record(id, &[0xAB; 128])))
                .unwrap();
        }
        sink.flush().unwrap();
        assert!(sink.file_count() <= 2, "file count {}", sink.file_count());
        let files = archive_files(temp.path()).len();
        assert!(files <= 2, "directory contains {files} files");
    }

    #[test]
    fn partial_record_keeps_original_length_and_completeness() {
        let temp = TempDir::new();
        let sink = sink(temp.path(), limits(), ArchiveLimits::default());
        let mut record = test_record(1, b"prefix");
        record.completeness = hydra_domain::mirroring::MirrorCompleteness::Partial;
        record.original_len = 4096;
        record.truncated = true;
        sink.write(&std::sync::Arc::new(record)).unwrap();
        sink.flush().unwrap();
        let files = archive_files(temp.path());
        let records = read_archive_file(&files[0]).unwrap();
        assert_eq!(records[0].original_len, 4096);
        assert_eq!(
            records[0].completeness,
            hydra_domain::mirroring::MirrorCompleteness::Partial
        );
        assert_eq!(records[0].payload.as_ref(), b"prefix");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_symlinked_archive_directory() {
        use std::os::unix::fs::symlink;
        let temp = TempDir::new();
        let outside = TempDir::new();
        let dir = temp.path().join(ARCHIVE_ID);
        symlink(outside.path(), &dir).unwrap();
        let result = ArchiveSink::new(
            temp.path(),
            ARCHIVE_ID,
            limits(),
            ArchiveLimits::default(),
            Arc::new(ManualClock::new(1)),
        );
        assert!(result.is_err());
    }

    #[test]
    fn rejects_non_uuid_archive_ids_and_non_directories() {
        let temp = TempDir::new();
        let result = ArchiveSink::new(
            temp.path(),
            "../../etc",
            limits(),
            ArchiveLimits::default(),
            Arc::new(ManualClock::new(1)),
        );
        assert!(result.is_err());
        fs::write(temp.path().join(ARCHIVE_ID), b"not a directory").unwrap();
        let result = ArchiveSink::new(
            temp.path(),
            ARCHIVE_ID,
            limits(),
            ArchiveLimits::default(),
            Arc::new(ManualClock::new(1)),
        );
        assert!(result.is_err());
    }

    // ---- B4: construction is non-destructive and retention runs on the worker path ----

    #[test]
    fn b4_construction_does_not_delete_existing_files() {
        let temp = TempDir::new();
        let writer = sink(
            temp.path(),
            limits(),
            ArchiveLimits {
                max_file_bytes: 4096,
                max_files: 8,
            },
        );
        for id in 0..40 {
            writer
                .write(&std::sync::Arc::new(test_record(id, &[0xAB; 256])))
                .unwrap();
        }
        writer.flush().unwrap();
        let before = archive_files(temp.path());
        assert!(before.len() > 2);
        // A second sink with tiny retention over the same directory must not delete anything at
        // construction time.
        let mut tiny = limits();
        tiny.retention_records = 1;
        let _second = sink(
            temp.path(),
            tiny,
            ArchiveLimits {
                max_file_bytes: 4096,
                max_files: 8,
            },
        );
        let after = archive_files(temp.path());
        assert_eq!(
            before.len(),
            after.len(),
            "construction deleted existing archive files"
        );
    }

    #[test]
    fn b4_retention_runs_on_the_first_write_not_construction() {
        let temp = TempDir::new();
        let writer = sink(
            temp.path(),
            limits(),
            ArchiveLimits {
                max_file_bytes: 4096,
                max_files: 8,
            },
        );
        for id in 0..40 {
            writer
                .write(&std::sync::Arc::new(test_record(id, &[0xAB; 256])))
                .unwrap();
        }
        writer.flush().unwrap();
        let before = archive_files(temp.path()).len();
        let mut tiny = limits();
        tiny.retention_records = 1;
        tiny.retention_bytes = 1024 * 1024;
        let second = sink(
            temp.path(),
            tiny,
            ArchiveLimits {
                max_file_bytes: 4096,
                max_files: 8,
            },
        );
        assert_eq!(archive_files(temp.path()).len(), before);
        // The first accepted worker write applies retention.
        second
            .write(&std::sync::Arc::new(test_record(99, &[0xCD; 64])))
            .unwrap();
        assert!(
            archive_files(temp.path()).len() < before,
            "retention did not run on the worker write path"
        );
    }

    #[test]
    fn b4_record_count_is_recovered_for_a_file_without_a_named_count() {
        let temp = TempDir::new();
        let writer = sink(temp.path(), limits(), ArchiveLimits::default());
        writer
            .write(&std::sync::Arc::new(test_record(1, b"one")))
            .unwrap();
        writer
            .write(&std::sync::Arc::new(test_record(2, b"two")))
            .unwrap();
        writer.flush().unwrap();
        let files = archive_files(temp.path());
        // Rename to the unclean-kill shape: no `-records` suffix.
        let original = &files[0];
        let stripped = original
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .replace("-2.hym", ".hym");
        let renamed = original.with_file_name(stripped);
        fs::rename(original, &renamed).unwrap();
        let recovered = sink(temp.path(), limits(), ArchiveLimits::default());
        assert_eq!(recovered.file_count(), 1);
        // The recovered count is exact (2), so a retention_records=2 budget keeps exactly one
        // file rather than undercounting it as zero.
        let mut strict = limits();
        strict.retention_records = 2;
        let strict_sink = sink(temp.path(), strict, ArchiveLimits::default());
        strict_sink
            .write(&std::sync::Arc::new(test_record(3, b"three")))
            .unwrap();
        // The first file (2 records) plus the new one exceeds 2 records, so the oldest is removed.
        assert!(archive_files(temp.path()).len() <= 2);
    }

    // ---- B4-R1: an unclean-kill tail must not block restart ----

    fn append_bytes(root: &Path, bytes: &[u8]) {
        let file = archive_files(root)
            .into_iter()
            .next()
            .expect("archive file");
        let mut file = fs::OpenOptions::new().append(true).open(file).unwrap();
        file.write_all(bytes).unwrap();
    }

    fn write_records(root: &Path, count: u64) {
        let writer = sink(root, limits(), ArchiveLimits::default());
        for id in 0..count {
            writer
                .write(&std::sync::Arc::new(test_record(id, b"payload")))
                .unwrap();
        }
        writer.flush().unwrap();
    }

    #[test]
    fn b4r1_complete_file_is_counted_exactly() {
        let temp = TempDir::new();
        write_records(temp.path(), 3);
        let recovered = sink(temp.path(), limits(), ArchiveLimits::default());
        assert_eq!(recovered.accounted_records(), 3);
    }

    #[test]
    fn conservative_records_rounds_up_and_saturates() {
        assert_eq!(conservative_records(0), 0);
        assert_eq!(conservative_records(1), 1);
        assert_eq!(conservative_records(MIN_FRAME_BYTES), 1);
        assert_eq!(conservative_records(MIN_FRAME_BYTES + 1), 2);
        // Saturating ceil on the largest possible input does not panic or wrap.
        assert_eq!(
            conservative_records(u64::MAX),
            u64::MAX.div_ceil(MIN_FRAME_BYTES)
        );
    }

    fn minimal_policy() -> MirrorPolicy {
        MirrorPolicy::new(
            "p",
            MirrorPolicySpec {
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
            },
            MirrorActor::user("a"),
            1,
        )
    }

    /// The smallest valid encoded record: 1-byte ids, `[::]:0` endpoints, no payload (83 bytes).
    fn minimal_record(id: u64) -> MirrorRecord {
        let observation = crate::capture::mirroring::observation::MirrorObservation {
            service_id: "s".into(),
            instance_id: "i".into(),
            source_epoch: 1,
            observation_id: id,
            direction: CaptureDirection::ClientToServer,
            transport: Transport::Udp,
            local: "[::]:0".parse().unwrap(),
            remote: "[::]:0".parse().unwrap(),
            completeness: MirrorCompleteness::Complete,
            original_len: 0,
            payload: std::sync::Arc::from(&[][..]),
            origin: crate::capture::mirroring::observation::MirrorOrigin::Captured,
        };
        MirrorRecord::from_observation(&minimal_policy(), &observation, 64 * 1024, 1).unwrap()
    }

    /// Write `count` minimal records as a nameless-count archive file (the unclean-kill shape).
    fn write_minimal_file(root: &Path, count: u64) {
        let dir = root.join(ARCHIVE_ID);
        fs::create_dir_all(&dir).unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(ARCHIVE_MAGIC);
        bytes.extend_from_slice(&ARCHIVE_VERSION.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&(ARCHIVE_ID.len() as u16).to_be_bytes());
        bytes.extend_from_slice(ARCHIVE_ID.as_bytes());
        bytes.extend_from_slice(&1000u64.to_be_bytes());
        for id in 0..count {
            let encoded = minimal_record(id).encode();
            bytes.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
            bytes.extend_from_slice(&encoded);
        }
        fs::write(dir.join("mirror-1000-1.hym"), &bytes).unwrap();
    }

    #[test]
    fn b4r2_two_hundred_minimal_records_are_recovered_exactly() {
        // The actual smallest valid record is 83 bytes; the old 93-byte bound rejected it as
        // malformed and under-counted 200*87 bytes as 180.
        assert_eq!(minimal_record(0).encode().len(), 83);
        let temp = TempDir::new();
        write_minimal_file(temp.path(), 200);
        let recovered = sink(temp.path(), limits(), ArchiveLimits::default());
        assert_eq!(recovered.file_count(), 1);
        assert_eq!(recovered.accounted_records(), 200);
    }

    #[test]
    fn b4r2_conservative_tail_charge_never_undercounts() {
        // For a tail of `n` complete frames each `frame` bytes, the conservative charge
        // `ceil(n*frame / MIN_FRAME_BYTES)` must be >= n for every valid frame size, and must not
        // overflow.
        for n in [0u64, 1, 2, 7, 100, 1_000] {
            for frame in [MIN_FRAME_BYTES, 83, 87, 128, 1024, 65_536] {
                let bytes = n.saturating_mul(frame);
                let charge = conservative_records(bytes);
                assert!(
                    charge >= n,
                    "n={n} frame={frame}: charge {charge} undercounts"
                );
                if n > 0 {
                    assert!(charge <= n.saturating_mul(frame));
                }
            }
        }
        // No overflow on extreme inputs.
        let _ = conservative_records(u64::MAX);
        let _ = conservative_records(u64::MAX - 1);
    }

    #[test]
    fn b4r1_truncated_frame_tail_is_counted_conservatively() {
        let temp = TempDir::new();
        write_records(temp.path(), 3);
        // A length prefix declaring 200 bytes, then none present (a kill mid-frame).
        append_bytes(temp.path(), &[0, 0, 0, 200]);
        let recovered = sink(temp.path(), limits(), ArchiveLimits::default());
        assert_eq!(recovered.file_count(), 1);
        assert!(
            recovered.accounted_records() >= 4,
            "complete prefix 3 + at least one unknown charge, got {}",
            recovered.accounted_records()
        );
    }

    #[test]
    fn b4r1_two_trailing_bytes_are_counted_conservatively() {
        let temp = TempDir::new();
        write_records(temp.path(), 2);
        append_bytes(temp.path(), &[0xAB, 0xCD]);
        let recovered = sink(temp.path(), limits(), ArchiveLimits::default());
        assert_eq!(recovered.file_count(), 1);
        assert!(recovered.accounted_records() >= 3);
    }

    #[test]
    fn b4r1_zero_length_and_oversized_length_prefixes_are_unknown() {
        for prefix in [0u32, u32::MAX] {
            let temp = TempDir::new();
            write_records(temp.path(), 2);
            append_bytes(temp.path(), &prefix.to_be_bytes());
            let recovered = sink(temp.path(), limits(), ArchiveLimits::default());
            assert_eq!(recovered.file_count(), 1);
            assert!(
                recovered.accounted_records() >= 3,
                "prefix {prefix} must be charged conservatively, got {}",
                recovered.accounted_records()
            );
        }
    }

    #[test]
    fn b4r1_empty_and_partial_header_files_do_not_block_restart() {
        // 0-byte file: retained, charges 0 records (no data).
        let temp = TempDir::new();
        let dir = temp.path().join(ARCHIVE_ID);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("mirror-1000-1.hym"), b"").unwrap();
        let recovered = sink(temp.path(), limits(), ArchiveLimits::default());
        assert_eq!(recovered.file_count(), 1);
        assert_eq!(recovered.accounted_records(), 0);

        // Partial header: retained, charges at least one record.
        let temp = TempDir::new();
        let dir = temp.path().join(ARCHIVE_ID);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("mirror-1000-1.hym"), b"HYMARCH1").unwrap();
        let recovered = sink(temp.path(), limits(), ArchiveLimits::default());
        assert_eq!(recovered.file_count(), 1);
        assert!(recovered.accounted_records() >= 1);
    }

    #[test]
    fn b4r1_header_only_file_charges_zero_records() {
        let temp = TempDir::new();
        let dir = temp.path().join(ARCHIVE_ID);
        fs::create_dir_all(&dir).unwrap();
        // A valid header with no frames: 14 bytes + id + 8-byte created timestamp.
        let mut header = Vec::new();
        header.extend_from_slice(ARCHIVE_MAGIC);
        header.extend_from_slice(&ARCHIVE_VERSION.to_be_bytes());
        header.extend_from_slice(&0u16.to_be_bytes());
        header.extend_from_slice(&(ARCHIVE_ID.len() as u16).to_be_bytes());
        header.extend_from_slice(ARCHIVE_ID.as_bytes());
        header.extend_from_slice(&1000u64.to_be_bytes());
        fs::write(dir.join("mirror-1000-1.hym"), &header).unwrap();
        let recovered = sink(temp.path(), limits(), ArchiveLimits::default());
        assert_eq!(recovered.file_count(), 1);
        assert_eq!(recovered.accounted_records(), 0);
    }

    #[test]
    fn b4r1_bad_magic_and_version_are_counted_conservatively() {
        for (magic, version) in [(b"NOTARCH1", ARCHIVE_VERSION), (ARCHIVE_MAGIC, 2u16)] {
            let temp = TempDir::new();
            let dir = temp.path().join(ARCHIVE_ID);
            fs::create_dir_all(&dir).unwrap();
            let mut header = Vec::new();
            header.extend_from_slice(magic);
            header.extend_from_slice(&version.to_be_bytes());
            header.extend_from_slice(&0u16.to_be_bytes());
            header.extend_from_slice(&(ARCHIVE_ID.len() as u16).to_be_bytes());
            header.extend_from_slice(ARCHIVE_ID.as_bytes());
            header.extend_from_slice(&1000u64.to_be_bytes());
            fs::write(dir.join("mirror-1000-1.hym"), &header).unwrap();
            let recovered = sink(temp.path(), limits(), ArchiveLimits::default());
            assert_eq!(recovered.file_count(), 1);
            assert!(recovered.accounted_records() >= 1);
        }
    }

    #[test]
    fn b4r1_construction_does_not_mutate_a_corrupt_file() {
        let temp = TempDir::new();
        write_records(temp.path(), 2);
        append_bytes(temp.path(), &[0, 0, 0, 200]);
        let file = archive_files(temp.path()).into_iter().next().unwrap();
        let before = fs::read(&file).unwrap();
        let _recovered = sink(temp.path(), limits(), ArchiveLimits::default());
        let after = fs::read(&file).unwrap();
        assert_eq!(before, after, "construction must not modify the file");
    }

    #[test]
    fn b4r1_recovered_writer_creates_a_new_readable_file() {
        let temp = TempDir::new();
        write_records(temp.path(), 2);
        append_bytes(temp.path(), &[0, 0, 0, 200]);
        let corrupt = archive_files(temp.path()).into_iter().next().unwrap();
        let corrupt_before = fs::read(&corrupt).unwrap();
        let recovered = sink(temp.path(), limits(), ArchiveLimits::default());
        // A new accepted write must not append behind the corrupt tail.
        recovered
            .write(&std::sync::Arc::new(test_record(99, b"fresh")))
            .unwrap();
        recovered.flush().unwrap();
        let files = archive_files(temp.path());
        assert_eq!(files.len(), 2, "a fresh file is created");
        // The corrupt file is unchanged and the fresh file decodes independently.
        assert_eq!(fs::read(&corrupt).unwrap(), corrupt_before);
        let fresh = files.iter().find(|path| **path != corrupt).unwrap();
        let records = read_archive_file(fresh).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].payload.as_ref(), b"fresh");
    }

    /// A root that is already private is not chmodded: a deliberately unusual but private mode
    /// (here read-only 0o500) survives construction. A permissive root is still tightened.
    #[test]
    fn existing_private_root_mode_is_preserved() {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempDir::new();
        let ro = temp.path().join("private");
        fs::create_dir_all(&ro).unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o500)).unwrap();
        ensure_private_root(&ro).unwrap();
        assert_eq!(
            fs::metadata(&ro).unwrap().permissions().mode() & 0o777,
            0o500,
            "already-private root must not be chmodded"
        );

        let open = temp.path().join("open");
        fs::create_dir_all(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_root(&open).unwrap();
        assert_eq!(
            fs::metadata(&open).unwrap().permissions().mode() & 0o777,
            0o700,
            "a permissive root must be tightened to owner-only"
        );
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// A frame write failure must leave the archive file inside the retention accounting, so a
    /// later retention pass (or archive reopen) removes it instead of leaking it on disk forever.
    #[test]
    fn failed_frame_write_keeps_the_file_accounted_for_retention() {
        let temp = TempDir::new();
        let archive = sink(temp.path(), limits(), ArchiveLimits::default());
        // One successful write opens the active file (header + one frame). Then put the active
        // handle into a state where the next write fails: /dev/full always returns ENOSPC.
        // `file_path` stays a real file inside the archive so retention can delete it.
        archive
            .write(&Arc::new(test_record(1, b"payload")))
            .expect("first write opens the file and succeeds");
        let real_path = {
            let mut state = archive.lock();
            state
                .file
                .take()
                .expect("active file is open after a successful write");
            let path = state.file_path.clone().unwrap();
            let full = fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .expect("open /dev/full (Linux)");
            state.file = Some(full);
            path
        };
        let real_bytes = fs::metadata(&real_path).unwrap().len();
        let bytes_before = archive.lock().total_bytes;
        let result = archive.write(&Arc::new(test_record(2, b"payload")));
        assert!(result.is_err(), "write to /dev/full must fail");
        let state = archive.lock();
        assert!(
            state.files.iter().any(|entry| entry.path == real_path),
            "the failed file must be registered for retention"
        );
        let entry = state
            .files
            .iter()
            .find(|entry| entry.path == real_path)
            .unwrap();
        assert_eq!(entry.bytes, real_bytes, "surviving bytes are accounted");
        assert_eq!(entry.records, 1);
        // Surviving bytes stay counted; a failed truncation can only add the partial-frame bytes.
        assert!(state.total_bytes >= bytes_before);
        assert!(state.poisoned);
    }
}
