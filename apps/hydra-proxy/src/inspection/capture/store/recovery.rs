//! Startup recovery for the capture store.
//!
//! Recovery trusts only valid chunk CRCs. It truncates a damaged tail, marks
//! the loss, rebuilds the bounded index and reports durable-but-unparsed
//! messages plus persisted final checkpoints for Task 5.

use super::disk::DiskFile;
use super::format::{
    MessageMeta, read_meta, remove_message_file, remove_meta, scan_file, truncate_file,
};
use super::{
    CaptureMessageId, CapturePlacement, CaptureState, MessageState, RecoveredFinal,
    RecoveredMessage, RecoveryReport, StoreInner,
};
use hydra_domain::capture::{CaptureDirection, MAX_MESSAGE_BYTES};
use std::{
    fs,
    sync::{Arc, atomic::Ordering},
};

pub(crate) fn recover(inner: &Arc<StoreInner>) -> anyhow::Result<RecoveryReport> {
    let mut report = RecoveryReport::default();
    let mut disk_bytes = 0u64;
    let mut active = 0u64;
    let max_active = inner.max_active();

    let mut flow_directories: Vec<_> = fs::read_dir(&inner.epoch_dir)?
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.path())
        .collect();
    flow_directories.sort();

    'flows: for directory in flow_directories {
        let mut entries: Vec<_> = fs::read_dir(&directory)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .collect();
        entries.sort();
        for path in entries {
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name.contains(".tmp.") {
                let _ = fs::remove_file(&path);
                continue;
            }
            if let Some(stem) = name.strip_suffix(".msg") {
                let meta_path = directory.join(format!("{stem}.meta"));
                if !meta_path.exists() {
                    // A crash before the first metadata replacement leaves an
                    // orphan file with no owner. Remove it bounded by the scan.
                    let _ = remove_message_file(&directory, stem);
                    continue;
                }
                continue;
            }
            let Some(stem) = name.strip_suffix(".meta") else {
                continue;
            };
            if report.scanned >= max_active as u64 * 2 {
                report.truncated = true;
                break 'flows;
            }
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
            if active as usize >= max_active {
                report.truncated = true;
                break 'flows;
            }
            let Some(id) = capture_id(&meta) else {
                let _ = remove_meta(&directory, stem);
                let _ = remove_message_file(&directory, stem);
                report.unavailable += 1;
                report.reason.get_or_insert("store_metadata_corrupt");
                continue;
            };
            let placement =
                CapturePlacement::parse(&meta.placement).unwrap_or(CapturePlacement::Disk);
            let message_path = directory.join(format!("{stem}.msg"));
            let meta_bytes = fs::metadata(&meta_path).map(|m| m.len()).unwrap_or(0);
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
            {
                let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
                core.meta_bytes = meta_bytes;
                core.updated_ms = meta.updated_ms;
                core.final_event_id = meta.final_event_id.clone();
                core.final_revision = meta.final_revision;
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
                            let expected_final = meta.state == "final"
                                && meta.prefix_len == data_len
                                && reason.is_none();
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
                            if let Ok(file) = DiskFile::open(&message_path) {
                                let mut core =
                                    message.core.lock().unwrap_or_else(|e| e.into_inner());
                                core.file = Some(file);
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
            if disk_bytes.saturating_add(message_bytes) > inner.config.quota_bytes {
                report.truncated = true;
                break 'flows;
            }
            disk_bytes = disk_bytes.saturating_add(message_bytes);
            active += 1;

            let recovered = RecoveredMessage {
                id: id.clone(),
                service_id: meta.service_id.clone(),
                placement,
                durable_prefix: data_len,
                reason,
            };
            report.recovered += 1;
            report.messages.push(recovered);
            if final_state
                && let (Some(event_id), Some(revision)) =
                    (meta.final_event_id.clone(), meta.final_revision)
            {
                report.finals.push(RecoveredFinal {
                    id,
                    event_id,
                    revision,
                    durable_prefix: data_len,
                });
            }
            inner
                .messages
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(message.key.clone(), Arc::new(message));
        }
    }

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
