//! Startup recovery for the durable capture spool (design §9.7).
//!
//! Recovery builds the sequence index from the **segments themselves**, not from
//! `state.json`; the state file supplies only the acked floor and the next
//! sequence. The first invalid record ends the durable prefix and is truncated
//! with `spool_tail_truncated`. A missing/corrupt state file is not fatal: every
//! valid record becomes unacked, which can duplicate delivery but never loses
//! data. A corrupt epoch (or an epoch/state mismatch) quarantines the directory
//! and starts a new epoch; it never renumbers silently.
//!
//! `state.durable_seq` is a lower bound on what was committed. Valid records
//! above it are adopted (the crash happened after the segment fsync and before
//! the state rename). `state.durable_seq` above the readable prefix is a real
//! loss: the range is recorded as an authoritative hole and `next_seq` advances
//! past it, so a lost sequence is never reused.

use super::{
    format::{self, EVENT_ENCODED_MAX, RECORD_OVERHEAD, SEGMENT_MAX, State},
    loss::{LossLedger, LossReason},
    segments,
    state::{Holes, RecordRef, SegmentMeta, ServiceTable},
};
use anyhow::{Context, Result, bail};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::Read,
    path::Path,
};

pub const MAX_PATH_BYTES: usize = 4096;

/// Reconciled startup state handed to the writer.
pub struct Recovered {
    pub epoch: String,
    pub spool_path: String,
    pub durable_seq: u64,
    /// Highest sequence that was ever durable (records or trusted state).
    pub resolved_through: u64,
    pub acked_floor: u64,
    pub segment_index: u64,
    pub current_len: u64,
    pub next_seq: u64,
    pub refs: Vec<RecordRef>,
    pub services: ServiceTable,
    pub segments: Vec<SegmentMeta>,
    pub holes: Holes,
    pub per_service: Vec<(String, u64)>,
    pub degraded: bool,
    pub poisoned: bool,
    /// Isolated corrupt records (framing intact, body unreadable).
    pub corrupt_records: u64,
    /// Ranges quarantined because their framing was unusable.
    pub quarantined_ranges: u64,
}

pub fn recover(path: &Path, loss: &LossLedger) -> Result<Recovered> {
    let canonical = segments::ensure_dir(path).context("capture spool directory")?;
    let spool_path = canonical.to_string_lossy().into_owned();
    if spool_path.len() > MAX_PATH_BYTES {
        bail!("capture spool path exceeds {MAX_PATH_BYTES} bytes");
    }
    segments::ensure_segments_dir(&canonical)?;
    format::remove_stale_temp(&canonical)?;

    let mut had_epoch = false;
    let mut epoch = match format::load_epoch(&canonical) {
        Ok(Some(epoch)) => {
            had_epoch = true;
            epoch
        }
        Ok(None) => String::new(),
        Err(_) => {
            reset(path, &canonical, loss)?;
            had_epoch = false;
            String::new()
        }
    };

    // Distinguish "no state file yet" (a brand-new spool: not a loss) from "the
    // state file existed but cannot be trusted" (a real loss). Only the latter
    // is degraded, and only the latter counts `spool_state_missing`.
    let state_path = canonical.join("state.json");
    let state_existed = state_path.exists();
    let mut state_lost = false;
    let mut state = match format::load_state(&state_path) {
        Ok(Some(state)) => Some(state),
        Ok(None) => None,
        Err(_) => {
            loss.record(LossReason::SpoolStateMissing, 1);
            state_lost = true;
            None
        }
    };

    if let Some(existing) = &state {
        if existing.spool_path != spool_path {
            bail!(
                "capture spool path mismatch: configured {spool_path}, state {}",
                existing.spool_path
            );
        }
        if epoch.is_empty() {
            epoch = existing.epoch.clone();
            format::save_epoch(&canonical, &epoch)?;
        } else if epoch != existing.epoch {
            reset(path, &canonical, loss)?;
            had_epoch = false;
            state = None;
            epoch = String::new();
        }
    }

    let listed = segments::list_segments(&canonical)?;
    if state.is_none() && !state_lost && state_existed {
        // The file is gone but a spool already existed: the watermark is lost.
        loss.record(LossReason::SpoolStateMissing, 1);
        state_lost = true;
    } else if state.is_none() && !state_lost && (had_epoch || !listed.is_empty()) {
        // Data without a watermark (crash before the first state write, or an
        // older layout): every valid record is unacked. Counted, not degraded
        // for a spool that never had a state file.
        loss.record(LossReason::SpoolStateMissing, 1);
        state_lost = true;
    }
    if epoch.is_empty() {
        epoch = uuid::Uuid::new_v4().to_string();
        format::save_epoch(&canonical, &epoch)?;
    }

    let (
        state_durable,
        state_resolved,
        state_acked,
        state_next,
        state_index,
        state_holes,
        state_holes_complete,
    ) = state
        .as_ref()
        .map(|state| {
            (
                state.durable_seq,
                state.resolved_through.max(state.durable_seq),
                state.acked_floor,
                state.next_seq,
                state.segment_index,
                state.holes.clone(),
                state.holes_complete,
            )
        })
        .unwrap_or((0, 0, 0, 0, 1, Vec::new(), true));

    let mut scan = Scan::new(state_acked);
    for (index, file_path) in &listed {
        if *index > u32::MAX as u64 {
            scan.poisoned = true;
            break;
        }
        if !scan.segment(*index, file_path)? {
            break;
        }
    }

    // A torn tail is truncated only after the whole prefix has been indexed.
    if let Some(stop_index) = scan.stop_index
        && !scan.poisoned
    {
        let path = format::segment_path(&canonical, stop_index);
        let truncated = OpenOptions::new().write(true).open(&path).and_then(|file| {
            file.set_len(scan.stop_len)?;
            file.sync_all()
        });
        if truncated.is_err() {
            scan.poisoned = true;
        }
        for (index, _) in listed.iter().filter(|(index, _)| *index > stop_index) {
            // Records beyond the first invalid record cannot be served in
            // order; they are part of the lost tail, not a valid orphan.
            let _ = segments::remove_segment(&canonical, *index);
        }
        scan.segments.retain(|meta| meta.index <= stop_index);
    }

    let readable = scan.max_valid.max(state_acked);
    let durable = readable;
    // The high bound comes only from evidence: CRC-valid records, or a *trusted*
    // (checksummed) state watermark. An untrusted state contributes nothing, so a
    // sequence is never declared lost merely because a corrupt file mentioned it.
    let resolved_through = readable.max(state_resolved).max(state_durable);
    let mut next = state_next.max(resolved_through.saturating_add(1));
    // Holes are normalized by `Holes::add`: re-detecting a permanent gap on every
    // restart merges into the existing range instead of consuming a new slot, so
    // the bounded list cannot be exhausted by restarts.
    let mut holes = Holes::new();
    for (first, last) in &state_holes {
        holes.add(*first, *last);
    }
    for (first, last) in &scan.holes.ranges {
        holes.add(*first, *last);
    }
    holes.complete = holes.complete && state_holes_complete && scan.holes.complete;
    // Only an actual recovery/durability problem degrades the spool. A fresh
    // directory with no data is healthy.
    let mut degraded = scan.truncated || scan.poisoned || state_lost;
    // A trusted watermark above the readable records proves those sequences were
    // durable and are now gone: a real, reportable hole (FormerDurableLost).
    if resolved_through > readable {
        let first = readable.saturating_add(1);
        if first <= resolved_through {
            holes.add(first, resolved_through);
        }
        degraded = true;
    }
    if next <= resolved_through {
        next = resolved_through.saturating_add(1);
    }
    // `spool_tail_truncated` counts *sequences* proven lost, in one unit, so it
    // can be compared with Core's `capture_loss.count`. When the exact count is
    // unknowable (no trusted state to say which sequences were assigned), one
    // truncation event is reported as a single lost sequence.
    let lost_tail = state_next
        .saturating_sub(1)
        .max(resolved_through)
        .saturating_sub(readable);
    if scan.truncated || state_durable > readable {
        loss.record(LossReason::SpoolTailTruncated, lost_tail.max(1));
    }
    if scan.poisoned {
        loss.record(LossReason::SpoolWriteError, 1);
    }
    // A hole at or below the acked floor was deliberately trimmed, not lost.
    holes.prune(state_acked);

    // Current segment: the truncated tail if recovery stopped, otherwise the
    // highest file or the state's next segment (which may not exist yet).
    let (current_index, mut current_len) = match scan.stop_index {
        Some(index) => (index, scan.stop_len),
        None => {
            let last = listed.last().map(|(index, _)| *index).unwrap_or(0);
            let index = last.max(state_index).max(1);
            let len = match listed.iter().find(|(candidate, _)| *candidate == index) {
                Some((_, path)) => fs::metadata(path)?.len(),
                None => 0,
            };
            (index, len)
        }
    };

    // Fully acked segments are deleted oldest-first; the current segment is
    // truncated instead of unlinked so the next append reuses its index.
    if state_acked > 0 && !scan.poisoned {
        for meta in &scan.segments {
            if meta.index == current_index {
                continue;
            }
            if meta.last_seq == 0 || meta.last_seq <= state_acked {
                let _ = segments::remove_segment(&canonical, meta.index);
            }
        }
        if let Some(meta) = scan
            .segments
            .iter()
            .find(|meta| meta.index == current_index)
            .filter(|meta| meta.last_seq > 0 && meta.last_seq <= state_acked)
        {
            let path = format::segment_path(&canonical, meta.index);
            let truncated = OpenOptions::new().write(true).open(&path).and_then(|file| {
                file.set_len(0)?;
                file.sync_all()
            });
            if truncated.is_err() {
                scan.poisoned = true;
                degraded = true;
            } else {
                current_len = 0;
            }
        }
    }

    if !format::segment_path(&canonical, current_index).exists() {
        segments::create_segment(&canonical, current_index)?;
        format::sync_dir(&canonical.join("segments"))?;
        current_len = 0;
    }
    let current_meta = scan
        .segments
        .iter()
        .find(|meta| meta.index == current_index)
        .cloned()
        .map(|mut meta| {
            if current_len == 0 {
                meta.first_seq = 0;
                meta.last_seq = 0;
                meta.bytes = 0;
                meta.per_service.clear();
            }
            meta
        });
    scan.segments.retain(|meta| {
        format::segment_path(&canonical, meta.index).exists() && meta.index != current_index
    });
    scan.segments.push(current_meta.unwrap_or(SegmentMeta {
        index: current_index,
        first_seq: 0,
        last_seq: 0,
        bytes: 0,
        per_service: Vec::new(),
        unlink_failed: false,
    }));
    scan.segments.sort_by_key(|meta| meta.index);

    let per_service: Vec<(String, u64)> = scan.per_service.into_iter().collect();
    let state = State {
        version: format::STATE_VERSION,
        epoch: epoch.clone(),
        spool_path: spool_path.clone(),
        durable_seq: durable,
        resolved_through,
        next_seq: next,
        acked_floor: state_acked,
        segment_index: current_index,
        holes: holes.ranges.clone(),
        holes_complete: holes.complete,
        updated_ms: format::now_ms(),
    };
    format::save_state(&canonical, &state).context("capture spool state")?;

    Ok(Recovered {
        epoch,
        spool_path,
        durable_seq: durable,
        resolved_through,
        acked_floor: state_acked,
        segment_index: current_index,
        current_len,
        next_seq: next,
        refs: scan.refs,
        services: scan.services,
        segments: scan.segments,
        holes,
        per_service,
        degraded,
        poisoned: scan.poisoned,
        corrupt_records: scan.lost_records,
        // One quarantine per recovery whose framing was unusable (the tail from
        // the first unreadable boundary).
        quarantined_ranges: u64::from(scan.framing_lost),
    })
}

fn reset(original: &Path, canonical: &Path, loss: &LossLedger) -> Result<()> {
    segments::quarantine(canonical)?;
    segments::ensure_dir(original)?;
    segments::ensure_segments_dir(original)?;
    loss.record(LossReason::SpoolReset, 1);
    Ok(())
}

struct Scan {
    acked: u64,
    prev_seq: u64,
    max_valid: u64,
    refs: Vec<RecordRef>,
    services: ServiceTable,
    segments: Vec<SegmentMeta>,
    holes: Holes,
    per_service: HashMap<String, u64>,
    truncated: bool,
    poisoned: bool,
    /// Records whose framing was intact but whose body was unreadable, so the
    /// scan skipped exactly one record and continued.
    lost_records: u64,
    /// Framing was unusable inside a segment, so the tail was quarantined.
    framing_lost: bool,
    stop_index: Option<u64>,
    stop_len: u64,
}

impl Scan {
    fn new(acked: u64) -> Self {
        Self {
            acked,
            prev_seq: 0,
            max_valid: 0,
            refs: Vec::new(),
            services: ServiceTable::new(),
            segments: Vec::new(),
            holes: Holes::new(),
            per_service: HashMap::new(),
            truncated: false,
            poisoned: false,
            lost_records: 0,
            framing_lost: false,
            stop_index: None,
            stop_len: 0,
        }
    }

    /// Scan one segment. Returns `false` when scanning must stop.
    fn segment(&mut self, index: u64, path: &Path) -> Result<bool> {
        let metadata = fs::metadata(path)?;
        let len = metadata.len();
        if len == 0 {
            self.segments.push(SegmentMeta {
                index,
                first_seq: 0,
                last_seq: 0,
                bytes: 0,
                per_service: Vec::new(),
                unlink_failed: false,
            });
            return Ok(true);
        }
        let bound = SEGMENT_MAX
            .saturating_add(EVENT_ENCODED_MAX as u64)
            .saturating_add(RECORD_OVERHEAD as u64);
        let read_len = len.min(bound);
        let mut data = vec![0u8; read_len as usize];
        let mut file = File::open(path)?;
        file.read_exact(&mut data)?;

        let mut offset = 0usize;
        let mut first_seq = 0u64;
        let mut last_seq = 0u64;
        let mut bytes = 0u64;
        let mut segment_services: HashMap<u32, u64> = HashMap::new();
        while offset < data.len() {
            let (record, used) = match format::decode_record(&data[offset..]) {
                Ok(decoded) => decoded,
                Err(format::RecordError::Body { total, .. }) => {
                    // Boundaries are still known: this one record is lost and the
                    // scan continues past it. The lost sequence is the next one the
                    // writer would have assigned (`prev_seq + 1`), which is
                    // authoritative because the writer assigns contiguously; the
                    // corrupt header's own seq is untrusted after a CRC failure.
                    let lost = self.prev_seq.saturating_add(1);
                    self.holes.add(lost, lost);
                    self.prev_seq = lost;
                    self.lost_records = self.lost_records.saturating_add(1);
                    offset += total;
                    continue;
                }
                Err(format::RecordError::Tail { .. }) => {
                    // The file ends mid-record: truncate here and keep appending.
                    self.truncate(index, offset);
                    break;
                }
                Err(format::RecordError::Framing { .. }) => {
                    // Unusable framing inside the file: the tail from here cannot
                    // be walked. Truncate at the last valid boundary and record the
                    // quarantine; the spool keeps running (no process restart).
                    self.truncate(index, offset);
                    self.framing_lost = true;
                    break;
                }
            };
            if record.seq == 0 || record.seq <= self.prev_seq {
                self.truncate(index, offset);
                break;
            }
            if record.seq > self.acked {
                let expected = self.prev_seq.saturating_add(1);
                if record.seq > expected {
                    let hole_start = expected.max(self.acked.saturating_add(1));
                    if hole_start < record.seq {
                        self.holes.add(hole_start, record.seq - 1);
                    }
                }
                let service = self.services.id(&record.event.service_id);
                self.refs.push(RecordRef {
                    seq: record.seq,
                    segment: index as u32,
                    offset: offset as u32,
                    len: used as u32,
                    service,
                });
                *self
                    .per_service
                    .entry(record.event.service_id.clone())
                    .or_default() += used as u64;
                *segment_services.entry(service).or_default() += used as u64;
            }
            self.prev_seq = record.seq;
            self.max_valid = self.max_valid.max(record.seq);
            if first_seq == 0 {
                first_seq = record.seq;
            }
            last_seq = record.seq;
            bytes = bytes.saturating_add(used as u64);
            offset += used;
        }
        if len > bound && !self.truncated && !self.poisoned {
            // A segment larger than the writer can ever produce: the tail beyond
            // the scanned prefix is not trustworthy.
            self.truncate(index, offset);
        }
        self.segments.push(SegmentMeta {
            index,
            first_seq,
            last_seq,
            bytes,
            per_service: segment_services.into_iter().collect(),
            unlink_failed: false,
        });
        Ok(!self.truncated && !self.poisoned)
    }

    fn truncate(&mut self, index: u64, offset: usize) {
        self.truncated = true;
        self.stop_index = Some(index);
        self.stop_len = offset as u64;
    }
}
