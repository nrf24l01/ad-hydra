//! Startup recovery for the capture store.
//!
//! Recovery trusts only valid chunk CRCs. It truncates a damaged tail, marks
//! the loss, rebuilds the bounded index and reports durable-but-unparsed
//! messages plus persisted final checkpoints for Task 5.
//!
//! The scan is streaming and bounded: it never collects a directory into an
//! unbounded `Vec`, it stops at the same entry/quota bounds that cap the index,
//! and an unreadable directory or entry degrades to `store_unavailable`
//! instead of aborting startup. The only collection is a bounded
//! newest-first selection of at most the legal index bound, so a store that
//! shut down at its maximum index is fully rebuilt and, if it ever exceeds that
//! bound, the **newest** messages are the ones retained.

use super::disk::DiskFile;
use super::format::{
    MessageMeta, read_meta, remove_message_file, remove_meta, safe_file, scan_file, truncate_file,
};
use super::{
    CaptureMessageId, CapturePlacement, CaptureState, FinalParseContext, MessageState,
    RecoveredFinal, RecoveredMessage, RecoveryReport, StoreInner,
};
use hydra_domain::capture::{CaptureDirection, MAX_MESSAGE_BYTES};
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    fs,
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
};

/// Upper bound on flow directories visited in one recovery pass.
const MAX_FLOW_DIRECTORIES: usize = 4096;
/// Upper bound on directory entries examined per flow directory.
const MAX_ENTRIES_PER_DIRECTORY: usize = 8192;

/// One metadata record selected for indexing.
struct Candidate {
    /// Persisted creation time: the age key for retention and drop order.
    created_ms: i64,
    /// Deterministic tiebreaker for equal `created_ms` (the hashed stem), so a
    /// trim never depends on `read_dir` order.
    stem: String,
    meta_path: PathBuf,
    directory: PathBuf,
}

pub(crate) fn recover(inner: &Arc<StoreInner>) -> anyhow::Result<RecoveryReport> {
    let mut report = RecoveryReport::default();
    // Admission may legally reach the hard ceiling, so recovery must index up to
    // the same bound. Indexing less would leave files that `disk_bytes` never
    // counts and eviction never reaches: permanent unaccounted disk use.
    let index_bound = inner.retained_hard_ceiling();
    // Hard work budget over *all* directory entries (`.msg` + `.meta` + temps).
    let entry_budget = (index_bound as u64).saturating_mul(3).clamp(64, 1_000_000);

    // Phase A: stream the tree, remove junk, and keep the newest `index_bound`
    // metadata candidates. Memory is bounded by `index_bound` small records.
    let candidates = collect_candidates(inner, index_bound, entry_budget, &mut report);

    // Phase B: index newest -> oldest (ordered by the persisted `created_ms`
    // with the hashed stem as a deterministic tiebreaker), so the retained set
    // is deterministic and a byte-quota stop drops the *oldest* first.
    let mut disk_bytes = 0u64;
    let mut active = 0u64;
    let mut remaining = candidates.into_iter();
    while let Some(candidate) = remaining.next() {
        if index_candidate(inner, &candidate, &mut report, &mut disk_bytes, &mut active) {
            continue;
        }
        // The quota stopped the pass. Unlink this candidate too: it was never
        // inserted, so its bytes are not in `disk_bytes` and no eviction could
        // ever reach it. Then unlink the rest so nothing stays unaccounted.
        unlink_unindexed(&candidate, &mut report);
        for dropped in remaining {
            unlink_unindexed(&dropped, &mut report);
        }
        break;
    }
    finish(inner, report, disk_bytes, active)
}

/// Stream the store tree and return at most `index_bound` metadata candidates,
/// oldest first. Junk (temps, orphan `.msg`, corrupt or invalid metadata) is
/// removed and counted. When more than `index_bound` valid records exist, the
/// **oldest** are dropped (and unlinked) so the newest are retained.
fn collect_candidates(
    inner: &Arc<StoreInner>,
    index_bound: usize,
    entry_budget: u64,
    report: &mut RecoveryReport,
) -> Vec<Candidate> {
    let root = match fs::read_dir(&inner.epoch_dir) {
        Ok(root) => root,
        Err(error) => {
            // A missing or unreadable epoch directory means "nothing to
            // recover", not a startup failure: capture starts degraded.
            tracing::warn!(%error, "capture store epoch directory unreadable");
            report.unavailable += 1;
            report.reason = Some("store_unavailable");
            return Vec::new();
        }
    };

    // Bounded newest-first selection: a min-heap keyed by age. Ties on
    // `created_ms` break on the hashed stem, so the trimmed set is deterministic
    // and independent of `read_dir` order.
    let mut selected: BinaryHeap<Reverse<(i64, String, PathBuf, PathBuf)>> =
        BinaryHeap::with_capacity(index_bound.min(1024));
    let mut entries_seen = 0u64;
    let mut directories = 0usize;

    'flows: for entry in root {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                report.unavailable += 1;
                continue;
            }
        };
        let directory = entry.path();
        // Only real directories are flow directories. A symlink or a regular
        // file here is corruption, not a message.
        match fs::symlink_metadata(&directory) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                report.unavailable += 1;
                continue;
            }
            Err(_) => {
                report.unavailable += 1;
                continue;
            }
        }
        if directories >= MAX_FLOW_DIRECTORIES {
            report.truncated = true;
            break;
        }
        directories += 1;
        let read = match fs::read_dir(&directory) {
            Ok(read) => read,
            Err(error) => {
                // One unreadable directory must not abort the whole store.
                tracing::warn!(%error, "capture store flow directory unreadable");
                report.unavailable += 1;
                report.reason.get_or_insert("store_unavailable");
                continue;
            }
        };
        for (entries, item) in read.enumerate() {
            // Bound the total work (`.msg` + `.meta` + temps), not the index.
            if entries_seen >= entry_budget {
                report.truncated = true;
                break 'flows;
            }
            if entries >= MAX_ENTRIES_PER_DIRECTORY {
                report.truncated = true;
                break;
            }
            entries_seen += 1;
            let item = match item {
                Ok(item) => item,
                Err(_) => {
                    report.unavailable += 1;
                    continue;
                }
            };
            let path = item.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name.contains(".tmp.") {
                let _ = fs::remove_file(&path);
                continue;
            }
            if let Some(stem) = name.strip_suffix(".msg") {
                let meta_path = directory.join(format!("{stem}.meta"));
                // A crash before the first metadata replacement leaves an
                // orphan file with no owner. Count only a real removal, not a
                // record another branch already cleaned up.
                if !meta_path.exists() && path.exists() {
                    let _ = remove_message_file(&directory, stem);
                    report.unavailable += 1;
                    report.reason.get_or_insert("store_orphan_removed");
                }
                continue;
            }
            let Some(stem) = name.strip_suffix(".meta") else {
                continue;
            };
            report.scanned += 1;
            let meta_path = directory.join(format!("{stem}.meta"));
            let meta = match read_meta(&meta_path) {
                Ok(meta) => meta,
                Err(_) => {
                    let _ = remove_meta(&directory, stem);
                    let _ = remove_message_file(&directory, stem);
                    report.unavailable += 1;
                    report.reason.get_or_insert("store_metadata_corrupt");
                    continue;
                }
            };
            if capture_id(&meta).is_none() {
                let _ = remove_meta(&directory, stem);
                let _ = remove_message_file(&directory, stem);
                report.unavailable += 1;
                report.reason.get_or_insert("store_metadata_corrupt");
                continue;
            }
            selected.push(Reverse((
                meta.created_ms,
                stem.to_owned(),
                meta_path,
                directory.clone(),
            )));
            if selected.len() > index_bound {
                // Over the legal index bound: drop the oldest record (lowest
                // `created_ms`, then lowest stem), and unlink it so it cannot
                // linger unaccounted.
                if let Some(Reverse((_, dropped_stem, dropped_meta, dropped_dir))) = selected.pop()
                {
                    let _ = dropped_meta;
                    let _ = remove_message_file(&dropped_dir, &dropped_stem);
                    let _ = remove_meta(&dropped_dir, &dropped_stem);
                    report.unavailable += 1;
                    report.reason.get_or_insert("store_index_trimmed");
                }
            }
        }
    }

    let mut candidates: Vec<Candidate> = selected
        .into_iter()
        .map(
            |Reverse((created_ms, stem, meta_path, directory))| Candidate {
                created_ms,
                stem,
                meta_path,
                directory,
            },
        )
        .collect();
    // Newest first, deterministically; the quota stop then drops oldest-first.
    candidates.sort_by(|a, b| (b.created_ms, &b.stem).cmp(&(a.created_ms, &a.stem)));
    candidates
}

/// Unlink a candidate that could not be indexed, counting the loss. Used for the
/// quota-stop candidate itself and for everything after it.
fn unlink_unindexed(candidate: &Candidate, report: &mut RecoveryReport) {
    let _ = remove_message_file(&candidate.directory, &candidate.stem);
    let _ = remove_meta(&candidate.directory, &candidate.stem);
    report.unavailable += 1;
    report.reason.get_or_insert("store_quota");
}

/// Index one recovered message. Returns `false` when the byte quota stopped the
/// pass (the caller then unlinks the rest).
fn index_candidate(
    inner: &Arc<StoreInner>,
    candidate: &Candidate,
    report: &mut RecoveryReport,
    disk_bytes: &mut u64,
    active: &mut u64,
) -> bool {
    let directory = &candidate.directory;
    let stem = candidate.stem.as_str();
    let meta = match read_meta(&candidate.meta_path) {
        Ok(meta) => meta,
        Err(_) => {
            let _ = remove_meta(directory, stem);
            let _ = remove_message_file(directory, stem);
            report.unavailable += 1;
            report.reason.get_or_insert("store_metadata_corrupt");
            return true;
        }
    };
    let Some(id) = capture_id(&meta) else {
        let _ = remove_meta(directory, stem);
        let _ = remove_message_file(directory, stem);
        report.unavailable += 1;
        report.reason.get_or_insert("store_metadata_corrupt");
        return true;
    };
    if inner
        .messages
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&id.as_string())
    {
        // A duplicate id would silently replace the first record and leak its
        // file. Keep the first and count the duplicate.
        let _ = remove_meta(directory, stem);
        let _ = remove_message_file(directory, stem);
        report.unavailable += 1;
        report.reason.get_or_insert("store_duplicate_id");
        return true;
    }
    let placement = CapturePlacement::parse(&meta.placement).unwrap_or(CapturePlacement::Disk);
    let message_path = directory.join(format!("{stem}.msg"));
    let meta_bytes = fs::metadata(&candidate.meta_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let mut message = MessageState::new(
        id.clone(),
        meta.service_id.clone(),
        stem.to_owned(),
        directory.clone(),
        meta.created_ms,
        inner.next_seq.fetch_add(1, Ordering::AcqRel),
        placement,
        CaptureState::Incomplete,
        "store_unavailable",
    );
    // A recovered message is terminal on arrival, so it must not hold an active
    // admission slot (recovery rebuilds the retained index only).
    message.active_slot.store(false, Ordering::Release);
    {
        let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        core.meta_bytes = meta_bytes;
        core.updated_ms = meta.updated_ms;
        core.final_event_id = meta.final_event_id.clone();
        core.final_revision = meta.final_revision;
        core.final_context = meta.final_context.clone();
    }

    let mut data_len = 0u64;
    let mut reason: Option<&'static str> = None;
    let mut final_state = false;
    if placement == CapturePlacement::Ram {
        // RAM bytes are not durable across a process restart.
        reason = Some("store_unavailable");
        report.unavailable += 1;
    } else if !message_path.exists() {
        reason = Some("store_unavailable");
        report.unavailable += 1;
    } else if let Err(error) = safe_file(&message_path) {
        // Never truncate or read through a symlink or a foreign file.
        tracing::warn!(%error, "capture store message file rejected");
        reason = Some("store_unavailable");
        report.unavailable += 1;
    } else {
        match scan_file(&message_path, MAX_MESSAGE_BYTES) {
            Ok(scanned) => {
                if scanned.tail_lost {
                    let _ = truncate_file(&message_path, scanned.file_len);
                    reason = Some("store_tail_lost");
                    report.tail_lost += 1;
                }
                data_len = scanned.data_len;
                if data_len == 0 {
                    reason = Some("store_unavailable");
                    report.unavailable += 1;
                } else {
                    let expected_final =
                        meta.state == "final" && meta.prefix_len == data_len && reason.is_none();
                    if expected_final {
                        final_state = true;
                    } else if reason.is_some() {
                        message = with_state(
                            message,
                            CaptureState::Incomplete,
                            reason.unwrap_or("store_recovered_partial"),
                        );
                    } else if meta.state == "aborted" {
                        message = with_state(message, CaptureState::Aborted, "aborted");
                    } else {
                        message = with_state(
                            message,
                            CaptureState::Incomplete,
                            "store_recovered_partial",
                        );
                    }
                    // Verify the bytes are readable, then drop the handle: a
                    // recovered message is terminal, and keeping one open file
                    // per retained entry would blow the FD bound. `read_message`
                    // reopens on demand.
                    if DiskFile::open(&message_path).is_ok() {
                        let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
                        core.file = None;
                        core.file_len = scanned.file_len;
                        core.chunk_ends = scanned.chunk_ends;
                        core.last_sync_len = data_len;
                        core.placement = CapturePlacement::Disk;
                    } else {
                        reason = Some("store_unavailable");
                        report.unavailable += 1;
                        data_len = 0;
                    }
                }
            }
            Err(_) => {
                reason = Some("store_unavailable");
                report.unavailable += 1;
            }
        }
    }

    if final_state {
        message = with_state(message, CaptureState::Final, "");
    }
    message.admitted_len.store(data_len, Ordering::Release);
    message.committed_len.store(data_len, Ordering::Release);
    message.durable_prefix.store(data_len, Ordering::Release);
    if let Some(reason) = reason {
        report.reason.get_or_insert(reason);
    }
    report.prefix_len = report.prefix_len.max(data_len);

    let message_bytes = message.disk_accounted();
    if disk_bytes.saturating_add(message_bytes) > inner.quota_bytes() {
        report.truncated = true;
        return false;
    }
    *disk_bytes = disk_bytes.saturating_add(message_bytes);
    *active += 1;

    report.recovered += 1;
    report.messages.push(RecoveredMessage {
        id: id.clone(),
        service_id: meta.service_id.clone(),
        placement,
        durable_prefix: data_len,
        reason,
    });
    if final_state
        && let (Some(event_id), Some(revision)) = (meta.final_event_id.clone(), meta.final_revision)
    {
        report.finals.push(RecoveredFinal {
            id,
            event_id,
            revision,
            durable_prefix: data_len,
            // An older sidecar has no context. The caller must not reuse the
            // persisted identity for a state it cannot reproduce; it falls back
            // to a fresh event id.
            context: meta
                .final_context
                .as_ref()
                .and_then(FinalParseContext::from_persisted),
        });
    }
    inner.order_insert(&message);
    inner
        .messages
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(message.key.clone(), Arc::new(message));
    true
}

fn finish(
    inner: &Arc<StoreInner>,
    report: RecoveryReport,
    disk_bytes: u64,
    active: u64,
) -> anyhow::Result<RecoveryReport> {
    inner.disk_bytes.store(disk_bytes, Ordering::Release);
    inner.active.store(active, Ordering::Release);
    Ok(report)
}

fn capture_id(meta: &MessageMeta) -> Option<CaptureMessageId> {
    if meta.flow_id.is_empty() {
        return None;
    }
    Some(CaptureMessageId {
        flow_id: meta.flow_id.clone(),
        direction: CaptureDirection::from_code(meta.direction)?,
        ordinal: meta.ordinal,
    })
}

fn with_state(message: MessageState, state: CaptureState, reason: &'static str) -> MessageState {
    let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
    core.state = state;
    core.reason = reason;
    drop(core);
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspection::capture::store::format::{encode_chunk, write_meta_atomic};
    use crate::inspection::capture::store::{CaptureStore, CaptureStoreConfig};
    use std::{
        fs::{self, File},
        io::Write,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
    };

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("hydra-recovery-{name}-{}", uuid::Uuid::new_v4()))
    }

    fn config(directory: &Path) -> CaptureStoreConfig {
        let mut config = CaptureStoreConfig::new(directory);
        config.quota_bytes = 64 * 1024;
        config.ttl_ms = 60_000;
        config.ram_bytes = 64 * 1024;
        config.ram_threshold = 4096;
        config.append_chunks = 16;
        config.append_bytes = 64 * 1024;
        config
    }

    fn epoch_dir(directory: &Path) -> PathBuf {
        let state: serde_json::Value =
            serde_json::from_slice(&fs::read(directory.join("state.json")).unwrap()).unwrap();
        directory.join(state["epoch"].as_str().unwrap())
    }

    fn write_message(directory: &Path, meta: &MessageMeta, chunks: &[&[u8]]) -> PathBuf {
        let flow = directory.join("flow");
        fs::create_dir_all(&flow).unwrap();
        let stem = "stem";
        let message_path = flow.join(format!("{stem}.msg"));
        let mut file = File::create(&message_path).unwrap();
        for chunk in chunks {
            let mut encoded = Vec::new();
            encode_chunk(chunk, &mut encoded);
            file.write_all(&encoded).unwrap();
        }
        file.sync_all().unwrap();
        drop(file);
        fs::set_permissions(&message_path, fs::Permissions::from_mode(0o600)).unwrap();
        write_meta_atomic(&flow, stem, meta).unwrap();
        message_path
    }

    fn meta(state: &str, prefix_len: u64) -> MessageMeta {
        MessageMeta {
            flow_id: "flow".into(),
            message_id: "flow:1:0".into(),
            service_id: "svc".into(),
            direction: 1,
            ordinal: 0,
            created_ms: 1,
            updated_ms: 1,
            prefix_len,
            max_bytes: MAX_MESSAGE_BYTES,
            placement: "disk".into(),
            state: state.into(),
            reason: String::new(),
            generation: prefix_len,
            durable_prefix: prefix_len,
            final_event_id: None,
            final_revision: None,
            final_context: None,
        }
    }

    #[test]
    fn corrupt_metadata_is_removed_and_reported() {
        let directory = temp_dir("corrupt-meta");
        let store = CaptureStore::open(&config(&directory)).unwrap();
        drop(store);
        let flow = epoch_dir(&directory).join("flow");
        fs::create_dir_all(&flow).unwrap();
        fs::write(flow.join("stem.meta"), b"{not json").unwrap();
        fs::write(flow.join("stem.msg"), b"bytes").unwrap();
        fs::set_permissions(flow.join("stem.meta"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(flow.join("stem.msg"), fs::Permissions::from_mode(0o600)).unwrap();

        let store = CaptureStore::open(&config(&directory)).unwrap();
        let report = store.recovery();
        assert_eq!(report.unavailable, 1);
        assert_eq!(report.reason, Some("store_metadata_corrupt"));
        assert_eq!(store.counters().messages, 0);
        assert!(!flow.join("stem.meta").exists());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn orphan_message_file_is_removed_and_counted() {
        let directory = temp_dir("orphan");
        let store = CaptureStore::open(&config(&directory)).unwrap();
        drop(store);
        let flow = epoch_dir(&directory).join("flow");
        fs::create_dir_all(&flow).unwrap();
        fs::write(flow.join("orphan.msg"), b"bytes").unwrap();
        fs::set_permissions(flow.join("orphan.msg"), fs::Permissions::from_mode(0o600)).unwrap();

        let store = CaptureStore::open(&config(&directory)).unwrap();
        let report = store.recovery();
        assert_eq!(report.unavailable, 1);
        assert!(!flow.join("orphan.msg").exists());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn ram_placed_metadata_recovers_as_unavailable() {
        let directory = temp_dir("ram-meta");
        let store = CaptureStore::open(&config(&directory)).unwrap();
        drop(store);
        let mut ram_meta = meta("partial", 16);
        ram_meta.placement = "ram".into();
        write_message(&epoch_dir(&directory), &ram_meta, &[b"0123456789abcdef"]);

        let store = CaptureStore::open(&config(&directory)).unwrap();
        let report = store.recovery();
        assert_eq!(report.unavailable, 1);
        assert_eq!(report.prefix_len, 0);
        assert_eq!(store.counters().messages, 1);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn damaged_tail_is_truncated_to_the_last_valid_chunk() {
        let directory = temp_dir("tail");
        let store = CaptureStore::open(&config(&directory)).unwrap();
        drop(store);
        let path = write_message(
            &epoch_dir(&directory),
            &meta("partial", 26),
            &[b"GET / HTTP/1.1\r\n", b"Host: x\r\n\r\n"],
        );
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&path, &bytes).unwrap();

        let store = CaptureStore::open(&config(&directory)).unwrap();
        let report = store.recovery();
        assert_eq!(report.prefix_len, 16);
        assert_eq!(report.reason, Some("store_tail_lost"));
        assert_eq!(report.tail_lost, 1);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn duplicate_message_ids_keep_the_first_and_are_counted() {
        let directory = temp_dir("duplicate");
        let store = CaptureStore::open(&config(&directory)).unwrap();
        drop(store);
        let root = epoch_dir(&directory);
        write_message(&root, &meta("partial", 4), &[b"aaaa"]);
        // A second record with the same message id in a different directory.
        let flow = root.join("other");
        fs::create_dir_all(&flow).unwrap();
        let mut encoded = Vec::new();
        encode_chunk(b"bbbb", &mut encoded);
        fs::write(flow.join("second.msg"), &encoded).unwrap();
        fs::set_permissions(flow.join("second.msg"), fs::Permissions::from_mode(0o600)).unwrap();
        write_meta_atomic(&flow, "second", &meta("partial", 4)).unwrap();

        let store = CaptureStore::open(&config(&directory)).unwrap();
        let report = store.recovery();
        assert_eq!(store.counters().messages, 1, "{report:?}");
        assert_eq!(report.unavailable, 1, "{report:?}");
        assert_eq!(report.reason, Some("store_duplicate_id"));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn message_symlink_is_never_truncated() {
        let directory = temp_dir("symlink");
        let store = CaptureStore::open(&config(&directory)).unwrap();
        drop(store);
        let root = epoch_dir(&directory);
        let flow = root.join("flow");
        fs::create_dir_all(&flow).unwrap();
        let outside = directory.join("outside");
        fs::write(&outside, b"do not touch").unwrap();
        std::os::unix::fs::symlink(&outside, flow.join("stem.msg")).unwrap();
        write_meta_atomic(&flow, "stem", &meta("partial", 9)).unwrap();

        let store = CaptureStore::open(&config(&directory)).unwrap();
        let report = store.recovery();
        assert_eq!(report.unavailable, 1);
        assert_eq!(fs::read(&outside).unwrap(), b"do not touch");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn unreadable_flow_directory_does_not_abort_startup() {
        let directory = temp_dir("unreadable");
        let store = CaptureStore::open(&config(&directory)).unwrap();
        drop(store);
        let root = epoch_dir(&directory);
        let broken = root.join("broken");
        fs::create_dir_all(&broken).unwrap();
        fs::set_permissions(&broken, fs::Permissions::from_mode(0o000)).unwrap();
        let good = root.join("good");
        fs::create_dir_all(&good).unwrap();
        let mut encoded = Vec::new();
        encode_chunk(b"abcd", &mut encoded);
        fs::write(good.join("ok.msg"), &encoded).unwrap();
        fs::set_permissions(good.join("ok.msg"), fs::Permissions::from_mode(0o600)).unwrap();
        write_meta_atomic(&good, "ok", &meta("partial", 4)).unwrap();

        // Startup must succeed degraded, not fail on the unreadable directory.
        let store = CaptureStore::open(&config(&directory)).unwrap();
        let report = store.recovery();
        assert_eq!(report.recovered, 1, "{report:?}");
        assert!(report.unavailable >= 1);
        let _ = fs::set_permissions(&broken, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn recovery_scan_is_bounded_by_entries_not_by_collection() {
        // The scan is a streaming iterator with a hard work budget over all
        // entries; it never collects a directory and it stops at the budget.
        let directory = temp_dir("bounded");
        let mut config = config(&directory);
        config.quota_bytes = 64 * 1024;
        config.retained_cap = Some(16);
        let store = CaptureStore::open(&config).unwrap();
        let budget = (store.retained_hard_ceiling_for_test() as u64) * 3;
        drop(store);
        let root = epoch_dir(&directory);
        // Comfortably more entries than the budget, spread over many flows.
        let per_flow = 60u32;
        for flow in 0..((budget / u64::from(per_flow)) + 20) {
            let flow = root.join(format!("flow-{flow}"));
            fs::create_dir_all(&flow).unwrap();
            for entry in 0..per_flow {
                fs::write(flow.join(format!("junk-{entry}")), b"").unwrap();
            }
        }
        let store = CaptureStore::open(&config).unwrap();
        let report = store.recovery();
        assert!(
            report.truncated,
            "the scan did not stop at the work budget: {report:?}"
        );
        assert_eq!(report.recovered, 0, "{report:?}");
        assert_eq!(store.counters().messages, 0);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_full_store_recovers_every_message_without_truncation() {
        // N4: the entry bound used to count `.msg` files as well, so a store at
        // its configured maximum (one `.msg` + one `.meta` per message) tripped
        // `truncated` and left files unindexed. The index bound must accept a
        // full store while the hard work budget stays bounded.
        let directory = temp_dir("full-store");
        let mut config = config(&directory);
        // 64 KiB quota => 16 active slots; pin the retained cap to the same.
        config.retained_cap = Some(16);
        let store = CaptureStore::open(&config).unwrap();
        drop(store);
        let root = epoch_dir(&directory);
        for ordinal in 0..16 {
            let flow = root.join(format!("flow-{ordinal}"));
            fs::create_dir_all(&flow).unwrap();
            let stem = format!("stem-{ordinal}");
            let mut encoded = Vec::new();
            encode_chunk(b"abcd", &mut encoded);
            let message_path = flow.join(format!("{stem}.msg"));
            fs::write(&message_path, &encoded).unwrap();
            fs::set_permissions(&message_path, fs::Permissions::from_mode(0o600)).unwrap();
            let mut meta = meta("partial", 4);
            meta.flow_id = format!("flow-{ordinal}");
            meta.message_id = format!("flow-{ordinal}:1:0");
            write_meta_atomic(&flow, &stem, &meta).unwrap();
        }
        // A full store can legitimately hold a stray temp file from a write in
        // flight; it must not consume the index bound.
        let temp = root.join("flow-0").join(".stray.tmp.1");
        fs::write(&temp, b"").unwrap();

        config.quota_bytes = 64 * 1024;
        let store = CaptureStore::open(&config).unwrap();
        let report = store.recovery();
        assert_eq!(report.recovered, 16, "{report:?}");
        assert!(
            !report.truncated,
            "a store at its configured maximum was reported truncated: {report:?}"
        );
        assert_eq!(store.counters().messages, 16);
        let _ = fs::remove_dir_all(&directory);
    }

    /// Write `count` independent messages into one flow directory, oldest first.
    fn write_many(directory: &Path, count: u32) -> u64 {
        let flow = directory.join("flow");
        fs::create_dir_all(&flow).unwrap();
        let mut total_bytes = 0u64;
        for ordinal in 0..count {
            let stem = format!("m{ordinal:05}");
            let mut encoded = Vec::new();
            encode_chunk(b"abcd", &mut encoded);
            let message_path = flow.join(format!("{stem}.msg"));
            fs::write(&message_path, &encoded).unwrap();
            fs::set_permissions(&message_path, fs::Permissions::from_mode(0o600)).unwrap();
            let mut message_meta = meta("partial", 4);
            message_meta.flow_id = "flow".into();
            message_meta.message_id = format!("flow:1:{ordinal}");
            message_meta.ordinal = ordinal;
            // Oldest first, distinct so "newest" is well defined.
            message_meta.created_ms = 1_000 + i64::from(ordinal);
            message_meta.updated_ms = message_meta.created_ms;
            write_meta_atomic(&flow, &stem, &message_meta).unwrap();
            total_bytes += fs::metadata(&message_path).unwrap().len();
            total_bytes += fs::metadata(flow.join(format!("{stem}.meta")))
                .unwrap()
                .len();
        }
        total_bytes
    }

    #[test]
    fn recovery_indexes_the_whole_legal_index_bound() {
        // I-2: admission legally reaches `retained_hard_ceiling()`, but recovery
        // used to index only `retained_cap`. The surplus files were never
        // indexed, never counted in `disk_bytes` and never evicted: permanent
        // unaccounted disk use.
        let directory = temp_dir("index-bound");
        let mut config = config(&directory);
        config.quota_bytes = 1024 * 1024;
        // Pin a small retained cap so this test writes a manageable number of
        // files; the production formula is asserted separately.
        config.retained_cap = Some(256);
        let store = CaptureStore::open(&config).unwrap();
        let index_bound = store.retained_hard_ceiling_for_test() as u32;
        assert_eq!(index_bound, 768);
        drop(store);

        let written = write_many(&epoch_dir(&directory), index_bound);

        let store = CaptureStore::open(&config).unwrap();
        let report = store.recovery();
        assert_eq!(
            report.recovered, index_bound as u64,
            "a store at the legal index bound was only partially indexed: {report:?}"
        );
        assert!(!report.truncated, "{report:?}");
        assert_eq!(store.counters().messages, u64::from(index_bound));
        // Accounting equals the real files, so eviction can reclaim them.
        assert_eq!(
            store.counters().bytes,
            written,
            "disk accounting does not match the files on disk"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn recovery_keeps_the_newest_when_over_the_bound() {
        // Beyond the bound, the newest messages must survive deterministically
        // (not whichever `read_dir` happened to yield last), and the dropped
        // files must be removed rather than left unaccounted.
        let directory = temp_dir("newest-kept");
        let mut config = config(&directory);
        config.quota_bytes = 1024 * 1024;
        config.retained_cap = Some(256);
        let store = CaptureStore::open(&config).unwrap();
        let index_bound = store.retained_hard_ceiling_for_test() as u32;
        drop(store);

        let extra = 12u32;
        let total = index_bound + extra;
        write_many(&epoch_dir(&directory), total);

        let store = CaptureStore::open(&config).unwrap();
        let report = store.recovery();
        assert_eq!(report.recovered, u64::from(index_bound), "{report:?}");
        assert_eq!(
            report.unavailable,
            u64::from(extra),
            "dropped files must be counted, not silently left behind: {report:?}"
        );
        // The retained set is the newest `index_bound` ordinals. Phase B indexes
        // newest-first, so compare as a set rather than by report order.
        let mut retained: Vec<u32> = report.messages.iter().map(|m| m.id.ordinal).collect();
        retained.sort_unstable();
        let expected: Vec<u32> = (extra..total).collect();
        assert_eq!(retained, expected, "recovery did not keep the newest");
        let _ = fs::remove_dir_all(&directory);
    }

    /// Every `.msg`/`.meta` still on disk under the epoch directory.
    fn files_on_disk(directory: &Path) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut stack = vec![directory.to_owned()];
        while let Some(directory) = stack.pop() {
            for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && (name.ends_with(".msg") || name.ends_with(".meta"))
                {
                    found.push(path);
                }
            }
        }
        found.sort();
        found
    }

    /// Real bytes of every message file on disk (`.msg` + `.meta`).
    fn bytes_on_disk(directory: &Path) -> u64 {
        files_on_disk(directory)
            .iter()
            .map(|path| fs::metadata(path).map(|m| m.len()).unwrap_or(0))
            .sum()
    }

    #[test]
    fn a_quota_stop_leaves_no_unindexed_files_on_disk() {
        // I-2a: the candidate that *triggers* the byte-quota stop was never
        // inserted, so nothing counted its bytes and no eviction could reach it.
        // It must be unlinked and counted like the rest of the drop set.
        let directory = temp_dir("quota-stop");
        let mut config = config(&directory);
        config.quota_bytes = 1024 * 1024;
        let store = CaptureStore::open(&config).unwrap();
        drop(store);
        let root = epoch_dir(&directory);
        write_many(&root, 40);

        // Reopen with a quota smaller than one message: the very first indexed
        // candidate trips the stop.
        config.quota_bytes = 1;
        let store = CaptureStore::open(&config).unwrap();
        let report = store.recovery();
        assert!(report.truncated, "{report:?}");
        assert_eq!(report.recovered, 0, "{report:?}");

        // Nothing may remain on disk unindexed, and accounting must match the
        // real files (here: none).
        let leftover = files_on_disk(&root);
        assert!(
            leftover.is_empty(),
            "a quota stop left {} unindexed file(s) on disk: {leftover:?}",
            leftover.len()
        );
        assert_eq!(store.counters().bytes, bytes_on_disk(&root));
        assert_eq!(store.counters().bytes, 0);
        assert_eq!(store.counters().messages, 0);
        // Every dropped message is counted, including the triggering one.
        assert_eq!(report.unavailable, 40, "{report:?}");

        // Now a quota that admits only part of the set: the *oldest* are the
        // ones dropped (phase B indexes newest-first), and nothing is left
        // unindexed on disk.
        let flow = root.join("flow");
        fs::create_dir_all(&flow).unwrap();
        for ordinal in 0..40u32 {
            let stem = format!("q{ordinal:05}");
            let mut encoded = Vec::new();
            encode_chunk(b"abcd", &mut encoded);
            let message_path = flow.join(format!("{stem}.msg"));
            fs::write(&message_path, &encoded).unwrap();
            fs::set_permissions(&message_path, fs::Permissions::from_mode(0o600)).unwrap();
            let mut message_meta = meta("partial", 4);
            message_meta.message_id = format!("flow:1:{ordinal}");
            message_meta.ordinal = ordinal;
            message_meta.created_ms = 1_000 + i64::from(ordinal);
            message_meta.updated_ms = message_meta.created_ms;
            write_meta_atomic(&flow, &stem, &message_meta).unwrap();
        }
        // Each message is ~4 bytes of data + a ~330-byte sidecar; a quota that
        // fits roughly half the set.
        let per_message = bytes_on_disk(&root) / 40;
        config.quota_bytes = per_message * 20;
        let store = CaptureStore::open(&config).unwrap();
        let report = store.recovery();
        assert!(report.truncated, "{report:?}");
        let mut retained: Vec<u32> = report.messages.iter().map(|m| m.id.ordinal).collect();
        retained.sort_unstable();
        assert!(
            !retained.is_empty() && retained.len() < 40,
            "expected a partial recovery, got {} of 40",
            retained.len()
        );
        // Newest-first indexing means the retained set is the high ordinals.
        let expected: Vec<u32> = (40 - retained.len() as u32..40).collect();
        assert_eq!(
            retained, expected,
            "the quota stop did not drop oldest-first"
        );
        // Every file still on disk belongs to an indexed message: one `.msg` and
        // one `.meta` per retained entry, nothing orphaned.
        let files = files_on_disk(&root);
        assert_eq!(
            files.len(),
            retained.len() * 2,
            "quota stop left unindexed files: {} files for {} indexed messages",
            files.len(),
            retained.len()
        );
        // And accounting equals exactly those files' real sizes.
        assert_eq!(store.counters().bytes, bytes_on_disk(&root));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn tied_created_ms_trim_is_deterministic() {
        // Equal `created_ms` must trim by a stable key, not by `read_dir`/
        // creation order. The same set of messages written in two different
        // orders must retain the same subset.
        let directory = temp_dir("tied-trim");
        let mut config = config(&directory);
        config.quota_bytes = 1024 * 1024;
        config.retained_cap = Some(256);
        let store = CaptureStore::open(&config).unwrap();
        let index_bound = store.retained_hard_ceiling_for_test() as u32;
        drop(store);
        let root = epoch_dir(&directory);

        let extra = 8u32;
        let total = index_bound + extra;
        // `ascending = true` writes m00000.. in order; `false` writes them in
        // reverse, so `read_dir`/inode order differs between the two runs.
        let write_all = |ascending: bool| {
            let flow = root.join("flow");
            let _ = fs::remove_dir_all(&flow);
            fs::create_dir_all(&flow).unwrap();
            let order: Vec<u32> = if ascending {
                (0..total).collect()
            } else {
                (0..total).rev().collect()
            };
            for ordinal in order {
                let stem = format!("m{ordinal:05}");
                let mut encoded = Vec::new();
                encode_chunk(b"abcd", &mut encoded);
                let message_path = flow.join(format!("{stem}.msg"));
                fs::write(&message_path, &encoded).unwrap();
                fs::set_permissions(&message_path, fs::Permissions::from_mode(0o600)).unwrap();
                let mut message_meta = meta("partial", 4);
                message_meta.message_id = format!("flow:1:{ordinal}");
                message_meta.ordinal = ordinal;
                message_meta.created_ms = 5_000; // identical for every message
                message_meta.updated_ms = 5_000;
                write_meta_atomic(&flow, &stem, &message_meta).unwrap();
            }
        };

        let mut retained_sets = Vec::new();
        for ascending in [true, false] {
            write_all(ascending);
            let store = CaptureStore::open(&config).unwrap();
            let report = store.recovery();
            assert_eq!(report.recovered, u64::from(index_bound), "{report:?}");
            assert_eq!(report.unavailable, u64::from(extra), "{report:?}");
            let mut retained: Vec<u32> = report.messages.iter().map(|m| m.id.ordinal).collect();
            retained.sort_unstable();
            // The lowest stems are the deterministic drop side.
            assert_eq!(
                retained,
                (extra..total).collect::<Vec<_>>(),
                "the tied trim did not use a stable key"
            );
            retained_sets.push(retained);
        }
        assert_eq!(
            retained_sets[0], retained_sets[1],
            "the trim set depended on write/read order"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn tampered_epoch_is_rejected() {
        let directory = temp_dir("epoch");
        let store = CaptureStore::open(&config(&directory)).unwrap();
        drop(store);
        let state_path = directory.join("state.json");
        let mut state: serde_json::Value =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        state["epoch"] = serde_json::Value::String("../../escape".into());
        fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();

        let error = match CaptureStore::open(&config(&directory)) {
            Ok(_) => panic!("tampered epoch was accepted"),
            Err(error) => error,
        };
        assert!(format!("{error}").contains("epoch"), "{error}");
        let _ = fs::remove_dir_all(&directory);
    }
}
