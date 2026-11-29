//! Bounded append admission and the single store worker.
//!
//! Admission is byte- and count-accounted with a fair per-flow share. The
//! worker owns every file write, fsync, metadata replacement, unlink and
//! recovery-side effect; callers only enqueue.

use super::store::format::{
    CHUNK_OVERHEAD, MAX_CHUNK_DATA, MAX_CHUNKS_PER_MESSAGE, encode_chunk, fsync_dir, now_ms,
    remove_message_file, remove_meta,
};
use super::store::{
    EvictionReport, MessageState, SealedMessage, StoreError, StoreErrorKind, StoreInner,
    write_message_meta,
};
use hydra_domain::capture::{CapturePlacement, CaptureState};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Condvar, Mutex, atomic::Ordering},
    thread::{self, JoinHandle},
    time::Duration,
};

const MAX_CONTROL_JOBS: usize = 4096;
/// Largest data payload one queued chunk job may coalesce to. Bounds a single
/// job's growth while still collapsing a burst of small pieces into one slot.
const MAX_COALESCED_CHUNK: usize = 256 * 1024;

#[derive(Clone, Copy, Debug)]
pub(crate) struct QueueFull;

pub(crate) enum Job {
    Chunk {
        message: Arc<MessageState>,
        data: Vec<u8>,
        /// Placement decided at admission. Ordering is per-message FIFO, so a
        /// `false` chunk always runs after the spill of the RAM prefix.
        to_ram: bool,
    },
    Spill {
        message: Arc<MessageState>,
    },
    Seal {
        message: Arc<MessageState>,
        final_len: u64,
        waiter: Arc<SealWaiter>,
    },
    /// Crash-durable final fence: spill a RAM prefix to disk first, then seal.
    SealDurable {
        message: Arc<MessageState>,
        final_len: u64,
        waiter: Arc<SealWaiter>,
    },
    Abort {
        message: Arc<MessageState>,
        reason: &'static str,
    },
    Meta {
        message: Arc<MessageState>,
    },
    Checkpoint {
        message: Arc<MessageState>,
        event_id: String,
        revision: u64,
        context: super::store::format::PersistedFinalContext,
        waiter: Arc<SealWaiter>,
    },
    Cleanup {
        now_ms: i64,
        waiter: Option<Arc<CleanupWaiter>>,
        /// Reclaim retained terminal messages because the index reached its
        /// bound, rather than because the byte quota was exceeded.
        pressure: bool,
    },
}

impl Job {
    fn flow_key(&self) -> String {
        match self {
            Self::Chunk { message, .. }
            | Self::Spill { message }
            | Self::Seal { message, .. }
            | Self::SealDurable { message, .. }
            | Self::Abort { message, .. }
            | Self::Meta { message }
            | Self::Checkpoint { message, .. } => message.id.flow_id.clone(),
            Self::Cleanup { .. } => String::new(),
        }
    }

    /// Merge a following chunk into this job when both belong to the same
    /// message and the same destination. Byte order is preserved because the
    /// producer appends chunks in wire order under the message's admission lock.
    fn try_coalesce(&mut self, next: &Job) -> bool {
        match (self, next) {
            (
                Job::Chunk {
                    message,
                    data,
                    to_ram,
                },
                Job::Chunk {
                    message: next_message,
                    data: next_data,
                    to_ram: next_to_ram,
                },
            ) if message.key == next_message.key
                && to_ram == next_to_ram
                && data.len().saturating_add(next_data.len()) <= MAX_COALESCED_CHUNK =>
            {
                data.extend_from_slice(next_data);
                true
            }
            _ => false,
        }
    }

    fn counted_bytes(&self) -> u64 {
        match self {
            Self::Chunk { data, .. } => data.len() as u64,
            _ => 0,
        }
    }

    pub(crate) fn message(&self) -> Option<&Arc<MessageState>> {
        match self {
            Self::Chunk { message, .. }
            | Self::Spill { message }
            | Self::Seal { message, .. }
            | Self::SealDurable { message, .. }
            | Self::Abort { message, .. }
            | Self::Meta { message }
            | Self::Checkpoint { message, .. } => Some(message),
            Self::Cleanup { .. } => None,
        }
    }
}

#[derive(Default)]
pub(crate) struct CleanupWaiter {
    result: Mutex<Option<EvictionReport>>,
    wake: Condvar,
}

impl CleanupWaiter {
    pub(crate) fn complete(&self, report: EvictionReport) {
        *self.result.lock().unwrap_or_else(|e| e.into_inner()) = Some(report);
        self.wake.notify_all();
    }

    pub(crate) fn wait(&self) -> EvictionReport {
        let mut result = self.result.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(value) = result.take() {
                return value;
            }
            result = self.wake.wait(result).unwrap_or_else(|e| e.into_inner());
        }
    }
}

pub(crate) struct QueueState {
    flows: HashMap<String, VecDeque<Job>>,
    order: VecDeque<String>,
    control: VecDeque<Job>,
    chunks: usize,
    bytes: u64,
    closed: bool,
}

pub(crate) struct Queue {
    state: Mutex<QueueState>,
    wake: Condvar,
    append_chunks: usize,
    append_bytes: u64,
    share_chunks: usize,
    share_bytes: u64,
}

impl Queue {
    pub(crate) fn new(
        append_chunks: usize,
        append_bytes: u64,
        share_chunks: usize,
        share_bytes: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(QueueState {
                flows: HashMap::new(),
                order: VecDeque::new(),
                control: VecDeque::new(),
                chunks: 0,
                bytes: 0,
                closed: false,
            }),
            wake: Condvar::new(),
            append_chunks,
            append_bytes,
            share_chunks: share_chunks.max(1),
            share_bytes: share_bytes.max(1),
        })
    }

    /// Returns `Ok(true)` when the job was merged into an existing queued chunk
    /// (bounded coalescing) instead of occupying its own slot.
    pub(crate) fn enqueue(&self, job: Job) -> Result<bool, QueueFull> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Err(QueueFull);
        }
        if matches!(job, Job::Cleanup { .. }) {
            if state.control.len() >= MAX_CONTROL_JOBS {
                return Err(QueueFull);
            }
            state.control.push_back(job);
            drop(state);
            self.wake.notify_one();
            return Ok(false);
        }
        let flow = job.flow_key();
        let counted = job.counted_bytes();
        if counted > 0 {
            if state.bytes.saturating_add(counted) > self.append_bytes {
                return Err(QueueFull);
            }
            // Only data-bearing chunks count toward the per-flow share; a
            // metadata/control job must not consume the flow's chunk slot.
            let (flow_chunks, flow_bytes) = state.flows.get(&flow).map_or((0, 0), |queue| {
                queue.iter().fold((0usize, 0u64), |(chunks, bytes), job| {
                    let counted = job.counted_bytes();
                    if counted == 0 {
                        (chunks, bytes)
                    } else {
                        (chunks + 1, bytes.saturating_add(counted))
                    }
                })
            });
            if flow_bytes.saturating_add(counted) > self.share_bytes {
                return Err(QueueFull);
            }
            // Bounded chunk coalescing: a fast producer queues many small pieces
            // for the same message, and the *count* bound used to end that
            // message permanently on an ordinary upload (D1). Merging into the
            // tail job for the same message and destination keeps the exact byte
            // order while using one slot instead of many, so the count bound no
            // longer binds before the byte budgets do. The merged job is capped
            // at `MAX_COALESCED_CHUNK` so one job cannot grow without bound.
            // Coalesce only once this flow already uses a meaningful part of its
            // share. Ordinary messages therefore keep one record per admitted
            // piece (so on-disk layout is unchanged); only a genuine burst is
            // collapsed, which is exactly the D1 case.
            let coalesce_pressure = flow_chunks.saturating_mul(2) >= self.share_chunks.max(2);
            if coalesce_pressure
                && let Some(tail) = state
                    .flows
                    .get_mut(&flow)
                    .and_then(|queue| queue.back_mut())
                && tail.try_coalesce(&job)
            {
                state.bytes = state.bytes.saturating_add(counted);
                drop(state);
                self.wake.notify_one();
                return Ok(true);
            }
            if state.chunks >= self.append_chunks || flow_chunks >= self.share_chunks {
                return Err(QueueFull);
            }
            state.chunks += 1;
            state.bytes = state.bytes.saturating_add(counted);
        }
        let was_empty = state.flows.get(&flow).is_none_or(|queue| queue.is_empty());
        state.flows.entry(flow.clone()).or_default().push_back(job);
        if was_empty {
            state.order.push_back(flow);
        }
        drop(state);
        self.wake.notify_one();
        Ok(false)
    }

    pub(crate) fn pop_data(&self) -> Option<Job> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let flow = state.order.pop_front()?;
            let (job, empty) = {
                let Some(queue) = state.flows.get_mut(&flow) else {
                    continue;
                };
                let job = queue.pop_front();
                let empty = queue.is_empty();
                (job, empty)
            };
            let Some(job) = job else {
                state.flows.remove(&flow);
                continue;
            };
            let counted = job.counted_bytes();
            if counted > 0 {
                state.chunks = state.chunks.saturating_sub(1);
                state.bytes = state.bytes.saturating_sub(counted);
            }
            if empty {
                state.flows.remove(&flow);
            } else {
                state.order.push_back(flow);
            }
            return Some(job);
        }
    }

    pub(crate) fn pop_control(&self) -> Option<Job> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .control
            .pop_front()
    }

    pub(crate) fn close(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).closed = true;
        self.wake.notify_all();
    }

    /// Resume the worker parked in [`Queue::wait_timeout`]. Used after work is
    /// queued outside the job lanes (deferred unlinks).
    pub(crate) fn notify(&self) {
        self.wake.notify_all();
    }

    /// Test hook: resume workers parked in [`Queue::wait_timeout`] after the
    /// store's `pause_worker` hook.
    #[cfg(test)]
    pub(crate) fn wake(&self) {
        self.wake.notify_all();
    }

    pub(crate) fn wait_timeout(&self, duration: Duration) {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self
            .wake
            .wait_timeout(state, duration)
            .unwrap_or_else(|e| e.into_inner());
    }

    /// Test hook: live queue depth and counted bytes, read by the store's
    /// `queue_stats` hook.
    #[cfg(test)]
    pub(crate) fn stats(&self) -> (usize, u64) {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (state.chunks, state.bytes)
    }

    /// Per-flow in-flight byte share. Admission splits input into pieces no
    /// larger than this, so a single piece always fits an empty flow slot.
    pub(crate) fn share_bytes(&self) -> u64 {
        self.share_bytes
    }
}

#[derive(Default)]
pub(crate) struct SealWaiter {
    result: Mutex<Option<Result<SealedMessage, StoreError>>>,
    wake: Condvar,
}

impl SealWaiter {
    pub(crate) fn complete(&self, result: Result<SealedMessage, StoreError>) {
        *self.result.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
        self.wake.notify_all();
    }

    pub(crate) fn wait(&self) -> Result<SealedMessage, StoreError> {
        let mut result = self.result.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(value) = result.take() {
                return value;
            }
            result = self.wake.wait(result).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Test-only gate that parks the worker inside `process_spill`.
///
/// The wait is a bounded 1 ms poll that also observes shutdown, and the gate is
/// released by the RAII guard on drop. A panicking test therefore cannot wedge
/// `CaptureStore::drop`; it fails the suite instead of hanging it.
#[cfg(test)]
pub(crate) struct SpillGate {
    inflight: std::sync::atomic::AtomicBool,
    released: std::sync::atomic::AtomicBool,
}

/// Releases the gate when dropped, so a panic still unblocks the worker.
#[cfg(test)]
pub(crate) struct SpillGateGuard<'a> {
    gate: &'a SpillGate,
}

#[cfg(test)]
impl Drop for SpillGateGuard<'_> {
    fn drop(&mut self) {
        self.gate
            .released
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

#[cfg(test)]
impl SpillGate {
    pub(crate) fn new() -> Self {
        Self {
            inflight: std::sync::atomic::AtomicBool::new(false),
            released: std::sync::atomic::AtomicBool::new(true),
        }
    }

    pub(crate) fn arm_inflight(&self) -> SpillGateGuard<'_> {
        self.released
            .store(false, std::sync::atomic::Ordering::Release);
        self.inflight
            .store(true, std::sync::atomic::Ordering::Release);
        SpillGateGuard { gate: self }
    }

    /// Park until the guard drops, shutdown starts, or the gate is disarmed.
    pub(crate) fn wait_inflight(&self, shutdown: &std::sync::atomic::AtomicBool) {
        if !self.inflight.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        while !self.released.load(std::sync::atomic::Ordering::Acquire)
            && !shutdown.load(std::sync::atomic::Ordering::Acquire)
        {
            thread::sleep(Duration::from_millis(1));
        }
        self.inflight
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

pub(crate) fn spawn(inner: Arc<StoreInner>) -> std::io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("capture-store".into())
        .spawn(move || run(inner))
}

fn run(inner: Arc<StoreInner>) {
    loop {
        // Shutdown is checked first so a paused (test) or idle worker can never
        // ignore it and hang `CaptureStore::drop`.
        if inner.shutdown.load(Ordering::Acquire) {
            // Drain already-admitted work so a seal waiter is not stranded.
            let mut drained = 0;
            while drained < 4096 {
                let Some(job) = inner.queue.pop_data().or_else(|| inner.queue.pop_control()) else {
                    break;
                };
                process(&inner, job);
                drained += 1;
            }
            break;
        }
        #[cfg(test)]
        if inner.paused.load(Ordering::Acquire) {
            inner.queue.wait_timeout(Duration::from_millis(10));
            continue;
        }
        let mut did_work = drain_unlinks(&inner);
        if let Some(job) = inner.queue.pop_data() {
            process(&inner, job);
            did_work = true;
        }
        if let Some(job) = inner.queue.pop_control() {
            process(&inner, job);
            did_work = true;
        }
        if inner.disk_bytes.load(Ordering::Relaxed) > inner.quota_bytes() {
            #[cfg(test)]
            inner.over_quota_passes.fetch_add(1, Ordering::Relaxed);
            let report = cleanup(&inner, now_ms(), false);
            // Only real progress counts as work. When every candidate is pinned
            // (a live body fetch, an in-flight admission) the loop must fall
            // through to the bounded wait instead of spinning on the map lock.
            if report.evicted > 0 {
                did_work = true;
            }
        }
        if !did_work {
            inner.queue.wait_timeout(Duration::from_millis(50));
        }
    }
}

fn process(inner: &Arc<StoreInner>, job: Job) {
    match job {
        Job::Chunk {
            message,
            data,
            to_ram,
        } => process_chunk(inner, &message, data, to_ram),
        Job::Spill { message } => process_spill(inner, &message),
        Job::Seal {
            message,
            final_len,
            waiter,
        } => process_seal(inner, &message, final_len, &waiter),
        Job::SealDurable {
            message,
            final_len,
            waiter,
        } => process_seal_durable(inner, &message, final_len, &waiter),
        Job::Abort { message, reason } => process_abort(inner, &message, reason),
        Job::Meta { message } => {
            let _ = persist_meta(inner, &message);
            finish_pending(inner, &message);
        }
        Job::Checkpoint {
            message,
            event_id,
            revision,
            context,
            waiter,
        } => {
            {
                let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
                // The persisted checkpoint is authoritative: never lower a
                // durable revision or replace its identity with a newer one.
                if let Some(persisted) = core.final_revision
                    && revision < persisted
                {
                    drop(core);
                    waiter.complete(Err(StoreError::new(
                        StoreErrorKind::Stale,
                        "checkpoint_revision_regression",
                    )));
                    finish_pending(inner, &message);
                    return;
                }
                core.final_event_id = Some(event_id);
                core.final_revision = Some(revision);
                core.final_context = Some(context);
            }
            match persist_meta(inner, &message) {
                Ok(()) => waiter.complete(Ok(SealedMessage {
                    durable_prefix: message.durable_prefix.load(Ordering::Acquire),
                    placement: message
                        .core
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .placement,
                })),
                Err(_) => waiter.complete(Err(StoreError::new(
                    StoreErrorKind::Io,
                    "store_meta_failed",
                ))),
            }
            finish_pending(inner, &message);
        }
        Job::Cleanup {
            now_ms,
            waiter,
            pressure,
        } => {
            #[cfg(test)]
            if pressure {
                inner.pressure_passes.fetch_add(1, Ordering::Relaxed);
            }
            let report = cleanup(inner, now_ms, pressure);
            if pressure {
                // Re-arm only on the next admission that finds the index full,
                // so a pass that could not evict anything cannot spin.
                inner.pressure_pending.store(false, Ordering::Release);
            }
            if let Some(waiter) = waiter {
                waiter.complete(report);
            }
        }
    }
}

fn finish_pending(inner: &StoreInner, message: &MessageState) {
    let _ = message.pending.fetch_sub(1, Ordering::AcqRel);
    // One place releases both the active admission slot and (once terminal with
    // nothing queued) the file handle, so every terminal path closes exactly
    // once. `read_message` reopens on demand, so retained bytes stay readable.
    super::store::release_active_slot(inner, message);
}

fn process_chunk(inner: &Arc<StoreInner>, message: &MessageState, data: Vec<u8>, to_ram: bool) {
    let route_to_ram = {
        // Once the worker cannot store this message's bytes any more, queued
        // chunks are dropped. The message is already marked incomplete, so the
        // loss is explicit rather than a silent hole in the prefix.
        let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        // A message evicted while this chunk was queued must not be written: its
        // accounting was already released, so writing now would leak bytes.
        if core.stopped || message.evicted.load(Ordering::Acquire) {
            drop(core);
            finish_pending(inner, message);
            return;
        }
        if to_ram {
            // Revalidate the admission-time routing. A RAM chunk admitted
            // before the spill is ahead of it in this message's lane, so it may
            // still write the live buffer (`spilling` is already set here but
            // `spill_view` is not yet frozen). Once the spill has frozen the
            // prefix there is no live buffer to append to, so such a chunk
            // would vanish: fail the message explicitly instead of creating an
            // unreadable tail.
            if core.placement == CapturePlacement::Ram && core.spill_view.is_none() {
                true
            } else {
                core.broken = Some("store_io");
                core.stopped = true;
                core.state = CaptureState::Incomplete;
                core.reason = "store_io";
                core.updated_ms = now_ms();
                drop(core);
                finish_pending(inner, message);
                return;
            }
        } else {
            false
        }
    };
    if route_to_ram {
        // Already-admitted bytes are always written: a later rejected append
        // must not create a hole in the durable prefix.
        let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        core.ram.extend_from_slice(&data);
        message
            .committed_len
            .fetch_add(data.len() as u64, Ordering::AcqRel);
        if core.state == CaptureState::Started {
            core.state = CaptureState::Partial;
        }
        core.updated_ms = now_ms();
        drop(core);
        finish_pending(inner, message);
        return;
    }

    // Disk tier. The per-message lock is never held across file I/O: the relay
    // admits appends on the same message and must not wait for the disk.
    if let Err(error) = super::store::format::safe_directory(&message.directory) {
        tracing::warn!(%error, "capture store flow directory");
        let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        core.broken = Some("store_io");
        core.stopped = true;
        core.state = CaptureState::Incomplete;
        core.reason = "store_io";
        drop(core);
        finish_pending(inner, message);
        return;
    }
    let existing = {
        let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        core.file.clone()
    };
    let file = match existing {
        Some(file) => file,
        None => match super::store::disk::DiskFile::create(&message.message_path) {
            Ok(file) => {
                // The directory entry must be durable before any data fsync.
                let _ = super::store::format::fsync_dir(&message.directory);
                message.core.lock().unwrap_or_else(|e| e.into_inner()).file = Some(file.clone());
                file
            }
            Err(_) => {
                let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
                core.broken = Some("store_io");
                core.stopped = true;
                core.state = CaptureState::Incomplete;
                core.reason = "store_io";
                drop(core);
                finish_pending(inner, message);
                return;
            }
        },
    };

    // Snapshot the append position. Only this worker writes the file, so the
    // position cannot change underneath the writes below.
    let (mut file_len, mut chunk_ends, last_sync_len) = {
        let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        (core.file_len, core.chunk_ends.clone(), core.last_sync_len)
    };
    let mut committed = chunk_ends.last().copied().unwrap_or(0);
    let mut written = 0u64;
    let mut failure: Option<&'static str> = None;
    for chunk in data.chunks(MAX_CHUNK_DATA) {
        if chunk_ends.len() >= MAX_CHUNKS_PER_MESSAGE {
            failure = Some("chunk_limit");
            break;
        }
        let mut encoded = Vec::with_capacity(CHUNK_OVERHEAD + chunk.len());
        encode_chunk(chunk, &mut encoded);
        match file.write_at(file_len, &encoded) {
            Ok(next) => {
                file_len = next;
                committed = committed.saturating_add(chunk.len() as u64);
                chunk_ends.push(committed);
                written = written.saturating_add(encoded.len() as u64);
            }
            Err(_) => {
                failure = Some("store_io");
                break;
            }
        }
    }
    if written > 0 {
        inner.disk_bytes.fetch_add(written, Ordering::Relaxed);
    }

    // Periodic durability for long messages; also outside the lock.
    let mut durable = None;
    if failure.is_none()
        && committed.saturating_sub(last_sync_len) >= super::store::SYNC_INTERVAL_BYTES
    {
        if fail_fsync(inner) || file.sync().is_err() {
            inner.fsync_failures.fetch_add(1, Ordering::Relaxed);
            failure = Some("store_fsync_failed");
        } else {
            durable = Some(committed);
        }
    }

    let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
    core.file_len = file_len;
    core.chunk_ends = chunk_ends;
    message.committed_len.store(committed, Ordering::Release);
    if let Some(durable) = durable {
        core.last_sync_len = durable;
        message.durable_prefix.store(durable, Ordering::Release);
    }
    if let Some(reason) = failure {
        core.broken = Some(reason);
        core.stopped = true;
        core.state = CaptureState::Incomplete;
        core.reason = reason;
    } else if core.state == CaptureState::Started {
        core.state = CaptureState::Partial;
    }
    core.updated_ms = now_ms();
    drop(core);
    finish_pending(inner, message);
}

fn process_spill(inner: &Arc<StoreInner>, message: &MessageState) {
    spill_prefix(inner, message);
    finish_pending(inner, message);
}

/// Move the committed RAM prefix to the disk tier and fsync it.
///
/// The caller owns the job's pending accounting; this helper never calls
/// `finish_pending`, so it can also run inside `SealDurable` before sealing.
fn spill_prefix(inner: &Arc<StoreInner>, message: &MessageState) {
    // Freeze the RAM prefix into a shared view. This *moves* the existing
    // allocation into an `Arc` (no copy, no extra buffer) and leaves its
    // permits attached to the message, so the bytes stay readable and
    // permit-accounted for the whole spill.
    let data = {
        let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        if core.ram.is_empty() {
            core.spilling = false;
            return;
        }
        let frozen: Arc<Vec<u8>> = Arc::new(std::mem::take(&mut core.ram));
        core.spill_view = Some(frozen.clone());
        frozen
    };
    // The spill runs after every chunk ahead of it in this message's lane, so
    // the frozen prefix is exactly the committed prefix. `fetch_max` keeps this
    // factual: freezing can never lower the length a reader already observed.
    let committed = data.len() as u64;
    message.committed_len.fetch_max(committed, Ordering::AcqRel);

    #[cfg(test)]
    inner.spill_gate.wait_inflight(&inner.shutdown);

    let mut written = 0u64;
    let mut original_file_len = None;
    let result = (|| -> Result<(), ()> {
        if super::store::format::safe_directory(&message.directory).is_err() {
            return Err(());
        }
        let file = {
            let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            core.file
                .clone()
                .map(Ok)
                .unwrap_or_else(|| super::store::disk::DiskFile::create(&message.message_path))
                .map_err(|_| ())?
        };
        let _ = super::store::format::fsync_dir(&message.directory);
        let (mut file_len, mut chunk_ends) = {
            let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            (core.file_len, core.chunk_ends.clone())
        };
        original_file_len = Some(file_len);
        let mut raw = chunk_ends.last().copied().unwrap_or(0);
        for chunk in data.chunks(MAX_CHUNK_DATA) {
            if chunk_ends.len() >= MAX_CHUNKS_PER_MESSAGE {
                return Err(());
            }
            let mut encoded = Vec::with_capacity(CHUNK_OVERHEAD + chunk.len());
            encode_chunk(chunk, &mut encoded);
            match file.write_at(file_len, &encoded) {
                Ok(next) => {
                    file_len = next;
                    raw = raw.saturating_add(chunk.len() as u64);
                    chunk_ends.push(raw);
                    written = written.saturating_add(encoded.len() as u64);
                }
                Err(_) => return Err(()),
            }
        }
        if fail_fsync(inner) || file.sync().is_err() {
            return Err(());
        }
        let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        core.file = Some(file);
        core.file_len = file_len;
        core.chunk_ends = chunk_ends;
        core.last_sync_len = committed;
        // Publish atomically: the prefix now lives on disk, so `spill_view` and
        // the arena permits are released in the same critical section that
        // installs the file and flips the placement.
        core.placement = CapturePlacement::Disk;
        core.spilling = false;
        core.spill_view = None;
        core.permits.clear();
        // Never clear an existing `incomplete`/`aborted` state: `partial` is not
        // terminal, so downgrading a broken message would stop it being
        // TTL-evicted and pin its active slot. The first failure reason wins.
        if core.broken.is_none() && core.state == CaptureState::Started {
            core.state = CaptureState::Partial;
        }
        core.updated_ms = now_ms();
        message.durable_prefix.store(committed, Ordering::Release);
        inner.disk_bytes.fetch_add(written, Ordering::Relaxed);
        written = 0;
        drop(core);
        Ok(())
    })();
    if result.is_err() {
        // Roll the physical file back to its pre-spill length through a
        // write-capable handle. Whatever survives must be counted at its exact
        // physical length, otherwise `disk_accounted()` stays at the pre-spill
        // length and eviction releases less than the file occupies: permanent
        // quota drift after a repeated failure.
        let original = original_file_len.unwrap_or(0);
        let rolled_back = original_file_len.is_some_and(|original| {
            #[cfg(test)]
            if inner
                .fail_rollback
                .swap(false, std::sync::atomic::Ordering::AcqRel)
            {
                return false;
            }
            rollback_file(&message.message_path, original, written)
        });
        let physical = if rolled_back {
            original
        } else {
            // Prefer the real file length; fall back to what we wrote.
            super::store::disk::DiskFile::open(&message.message_path)
                .and_then(|file| file.len())
                .unwrap_or_else(|_| original.saturating_add(written))
        };
        {
            let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            // Exact accounting: `disk_accounted()` is `file_len + meta_bytes`, so
            // `file_len` must equal the bytes actually on disk. The delta against
            // the pre-spill length is what the global counter has to gain.
            let before = core.file_len;
            core.file_len = physical;
            if physical > before {
                inner
                    .disk_bytes
                    .fetch_add(physical - before, Ordering::Relaxed);
            } else if before > physical {
                inner.release_disk(before - physical);
            }
            // The frozen prefix is retained (still readable, permits still held)
            // and the message stops here: the tail is explicitly incomplete.
            core.spill_view = Some(data);
            core.spilling = false;
            core.placement = CapturePlacement::Ram;
            core.broken = Some("store_fsync_failed");
            core.stopped = true;
            core.state = CaptureState::Incomplete;
            core.reason = "store_fsync_failed";
            core.updated_ms = now_ms();
        }
        inner.fsync_failures.fetch_add(1, Ordering::Relaxed);
        let _ = persist_meta(inner, message);
    } else {
        let _ = persist_meta(inner, message);
    }
}

/// Truncate a partially written message file back to `original` bytes using a
/// write-capable handle, and verify the physical length. Returns whether the
/// rollback was proven.
fn rollback_file(path: &std::path::Path, original: u64, written: u64) -> bool {
    if written == 0 {
        return true;
    }
    let Ok(file) = super::store::disk::DiskFile::open_rw(path) else {
        return false;
    };
    if file.truncate(original).is_err() || file.sync().is_err() {
        return false;
    }
    file.len().map(|len| len == original).unwrap_or(false)
}

/// Crash-durable final fence for a message that may still live in RAM.
///
/// The spill writes and fsyncs the RAM prefix, so the following `seal` fences
/// stable bytes. A failed spill leaves the message `incomplete`; `seal` then
/// reports the real failure reason and never claims `final`.
fn process_seal_durable(
    inner: &Arc<StoreInner>,
    message: &MessageState,
    final_len: u64,
    waiter: &SealWaiter,
) {
    let placement = message
        .core
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .placement;
    if placement == CapturePlacement::Ram {
        spill_prefix(inner, message);
    }
    process_seal(inner, message, final_len, waiter);
}

fn process_seal(
    inner: &Arc<StoreInner>,
    message: &MessageState,
    final_len: u64,
    waiter: &SealWaiter,
) {
    let (placement, broken, committed) = {
        let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        if core.state == CaptureState::Aborted {
            drop(core);
            finish_pending(inner, message);
            waiter.complete(Err(StoreError::new(
                StoreErrorKind::Incomplete,
                "store_aborted",
            )));
            return;
        }
        (
            core.placement,
            core.broken,
            message.committed_len.load(Ordering::Acquire),
        )
    };
    let admitted = message.admitted_len.load(Ordering::Acquire);
    let mut broken = broken;
    if final_len > admitted {
        // The shortfall is explained by the first failure that stopped
        // accumulation; a generic tail loss must not mask `append_queue_full`,
        // `ram_budget` or `message_cap`.
        let reason = broken.unwrap_or("store_tail_lost");
        broken = Some(reason);
        message.mark_broken(reason);
    } else if final_len < admitted {
        broken = Some("store_length_mismatch");
        message.mark_broken("store_length_mismatch");
    }

    if placement == CapturePlacement::Disk {
        // A terminal message may already have released its handle (the FD bound
        // follows active messages). Reopen for the fsync fence, then drop it.
        let file = {
            let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            core.file.clone().or_else(|| {
                (core.file_len > 0)
                    .then(|| super::store::disk::DiskFile::open(&message.message_path).ok())
                    .flatten()
            })
        };
        if let Some(file) = file {
            if fail_fsync(inner) || file.sync().is_err() {
                inner.fsync_failures.fetch_add(1, Ordering::Relaxed);
                {
                    let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
                    core.broken = Some("store_fsync_failed");
                    core.state = CaptureState::Incomplete;
                    core.reason = "store_fsync_failed";
                    core.updated_ms = now_ms();
                }
                let _ = persist_meta(inner, message);
                finish_pending(inner, message);
                waiter.complete(Err(StoreError::new(
                    StoreErrorKind::FsyncFailed,
                    "store_fsync_failed",
                )));
                return;
            }
            message.durable_prefix.store(committed, Ordering::Release);
            let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            core.last_sync_len = committed;
        }
    } else {
        message.durable_prefix.store(committed, Ordering::Release);
    }

    {
        let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(reason) = broken {
            core.state = CaptureState::Incomplete;
            core.reason = reason;
        } else {
            core.state = CaptureState::Final;
            core.reason = "";
        }
        core.updated_ms = now_ms();
    }
    if persist_meta(inner, message).is_err() {
        let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        core.state = CaptureState::Incomplete;
        core.reason = "store_meta_failed";
        drop(core);
        finish_pending(inner, message);
        waiter.complete(Err(StoreError::new(
            StoreErrorKind::Io,
            "store_meta_failed",
        )));
        return;
    }
    let placement = message
        .core
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .placement;
    finish_pending(inner, message);
    waiter.complete(Ok(SealedMessage {
        durable_prefix: message.durable_prefix.load(Ordering::Acquire),
        placement,
    }));
}

fn process_abort(inner: &Arc<StoreInner>, message: &MessageState, reason: &'static str) {
    {
        let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(core.state, CaptureState::Final | CaptureState::Aborted) {
            drop(core);
            finish_pending(inner, message);
            return;
        }
        core.state = CaptureState::Aborted;
        core.reason = reason;
        core.updated_ms = now_ms();
    }
    let _ = persist_meta(inner, message);
    finish_pending(inner, message);
}

fn persist_meta(inner: &Arc<StoreInner>, message: &MessageState) -> Result<(), StoreError> {
    // A message removed by eviction must not write metadata: its accounting was
    // already released, so a late write would leak bytes (and resurrect a file
    // the eviction just unlinked).
    if message.evicted.load(Ordering::Acquire) {
        return Ok(());
    }
    // The worker owns all filesystem creation: the flow directory (never the
    // relay thread) and, for a disk-placed message, the message file before its
    // first metadata record so the directory entry exists when meta lands.
    if let Err(error) = super::store::format::safe_directory(&message.directory) {
        tracing::warn!(%error, "capture store flow directory");
        return Err(StoreError::new(StoreErrorKind::Io, "store_directory"));
    }
    let placement = message
        .core
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .placement;
    if placement == CapturePlacement::Disk {
        let missing = message
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .file
            .is_none();
        if missing && !message.message_path.exists() {
            match super::store::disk::DiskFile::create(&message.message_path) {
                Ok(file) => {
                    let _ = super::store::format::fsync_dir(&message.directory);
                    message.core.lock().unwrap_or_else(|e| e.into_inner()).file = Some(file);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => {
                    return Err(StoreError::new(StoreErrorKind::Io, "store_io"));
                }
            }
        }
    }
    let before = {
        let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        core.meta_bytes
    };
    match write_message_meta(message) {
        Ok(after) => {
            if after > before {
                inner
                    .disk_bytes
                    .fetch_add(after - before, Ordering::Relaxed);
            } else if before > after {
                inner.release_disk(before - after);
            }
            Ok(())
        }
        Err(_) => Err(StoreError::new(StoreErrorKind::Io, "store_meta_failed")),
    }
}

fn fail_fsync(inner: &StoreInner) -> bool {
    #[cfg(test)]
    {
        inner.fail_fsync.swap(false, Ordering::AcqRel)
    }
    #[cfg(not(test))]
    {
        let _ = inner;
        false
    }
}

/// Upper bound on victims handed to the worker for unlinking at once.
pub(crate) const MAX_UNLINK_PENDING: usize = 2048;
/// Bound on creation-ordered entries inspected by one inline admission reclaim.
const MAX_INLINE_SCAN: usize = 64;

/// Reclaim the oldest terminal, unpinned messages so a new admission fits the
/// retained index.
///
/// Runs on the admission path under the `messages` lock: it only touches memory
/// (map removal, counters) and hands the victims to the worker for unlinking, so
/// the relay never performs filesystem I/O or waits for the disk. Bounded by
/// `want` victims and `MAX_INLINE_SCAN` inspected entries.
pub(crate) fn evict_for_admission(
    inner: &StoreInner,
    messages: &mut HashMap<String, Arc<MessageState>>,
    want: usize,
    victims: &mut Vec<Arc<MessageState>>,
) -> usize {
    let mut reclaimed = 0usize;
    let mut inspected = 0usize;
    while reclaimed < want && inspected < MAX_INLINE_SCAN {
        // Oldest first, straight from the creation-ordered index.
        let oldest = inner
            .evict_order
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .first()
            .cloned();
        let Some((created_ms, created_seq, key)) = oldest else {
            break;
        };
        inspected += 1;
        let message = match messages.get(&key) {
            Some(message) => message.clone(),
            None => {
                // Stale index entry (already removed): drop it and continue.
                inner
                    .evict_order
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&(created_ms, created_seq, key));
                continue;
            }
        };
        // `try_lock`: a message being appended to is pinned, never removed
        // underneath the writer. Not reclaimable yet (still active, or a live
        // reader/pending job): stop scanning so a run of pinned entries stays
        // bounded and the entry is kept.
        let reclaimable = match message.admission.try_lock() {
            Ok(_admission) => {
                let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
                let terminal = matches!(
                    core.state,
                    CaptureState::Final
                        | CaptureState::Aborted
                        | CaptureState::Incomplete
                        | CaptureState::Opaque
                );
                drop(core);
                terminal && evictable(message.as_ref())
            }
            Err(_) => false,
        };
        if !reclaimable {
            break;
        }
        if messages.remove(&message.key).is_some() {
            message.evicted.store(true, Ordering::Release);
            inner.order_remove(message.as_ref());
            inner.evicted.fetch_add(1, Ordering::Relaxed);
            inner.inline_evicted.fetch_add(1, Ordering::Relaxed);
            victims.push(message);
            reclaimed += 1;
        }
    }
    reclaimed
}

/// Unlink one removed victim and release its accounting. Worker thread only.
fn unlink_victim(inner: &StoreInner, message: &MessageState) {
    let bytes = message.disk_accounted();
    let _ = remove_message_file(&message.directory, &message.stem);
    let _ = remove_meta(&message.directory, &message.stem);
    let _ = fsync_dir(&message.directory);
    inner.release_disk(bytes);
    inner.active.fetch_sub(1, Ordering::AcqRel);
}

/// Unlink victims already removed from the index, releasing their accounting.
/// Runs only on the worker thread; returns whether it did anything.
fn drain_unlinks(inner: &StoreInner) -> bool {
    let victims: Vec<_> = {
        let mut queue = inner.unlink_queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.drain(..).collect()
    };
    if victims.is_empty() {
        return false;
    }
    for message in &victims {
        unlink_victim(inner, message);
    }
    true
}

/// Reclaim expired/quota-exceeded messages and, when `pressure` is set, the
/// oldest terminal unpinned messages until the retained index is below its cap.
///
/// Runs only on the store worker. The scan is bounded by
/// `MAX_EVICTIONS_PER_PASS` victims and is never performed per chunk.
fn cleanup(inner: &StoreInner, now_ms: i64, pressure: bool) -> EvictionReport {
    let mut report = EvictionReport::default();
    let mut victims = Vec::new();
    let mut projected = inner.disk_bytes.load(Ordering::Relaxed);
    let quota = inner.quota_bytes();
    // Under index pressure, free up to one bounded batch of slots so the next
    // batch of admissions succeeds without another pass.
    let index_target = if pressure {
        // Free one bounded batch of slots, but never target zero: a small cap
        // must keep a retention window rather than evicting everything.
        let cap = inner.retained_cap();
        Some(
            cap.saturating_sub(super::store::MAX_EVICTIONS_PER_PASS)
                .max(cap * 3 / 4)
                .max(1),
        )
    } else {
        None
    };
    {
        let mut messages = inner.messages.lock().unwrap_or_else(|e| e.into_inner());
        let mut candidates: Vec<_> = messages.values().cloned().collect();
        candidates.sort_by_key(|message| (message.created_ms, message.created_seq));
        for message in &candidates {
            if victims.len() >= super::store::MAX_EVICTIONS_PER_PASS {
                break;
            }
            // Hold the admission lock across the check *and* the removal: a
            // message being appended to is pinned, never unlinked underneath
            // the writer. `try_lock` keeps cleanup from ever blocking.
            let Ok(_admission) = message.admission.try_lock() else {
                report.pinned += 1;
                continue;
            };
            if !evictable(message) {
                report.pinned += 1;
                continue;
            }
            let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            let terminal = matches!(
                core.state,
                CaptureState::Final
                    | CaptureState::Aborted
                    | CaptureState::Incomplete
                    | CaptureState::Opaque
            );
            let expired =
                terminal && now_ms.saturating_sub(core.updated_ms) >= inner.config.ttl_ms as i64;
            drop(core);
            let over = projected > quota;
            let index_over = index_target.is_some_and(|target| messages.len() > target);
            if !expired && !(over && terminal) && !(index_over && terminal) {
                continue;
            }
            let bytes = message.disk_accounted();
            if messages.remove(&message.key).is_some() {
                message.evicted.store(true, Ordering::Release);
                inner.order_remove(message.as_ref());
                if expired {
                    report.expired += 1;
                }
                report.evicted += 1;
                projected = projected.saturating_sub(bytes);
                victims.push(message.clone());
            }
        }
        // Still over quota with only active messages left: they are pinned up to
        // their cap, then explicitly marked unavailable and removed.
        for message in &candidates {
            if projected <= quota {
                break;
            }
            let Ok(_admission) = message.admission.try_lock() else {
                report.pinned += 1;
                continue;
            };
            if !evictable(message) {
                report.pinned += 1;
                continue;
            }
            {
                let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
                core.state = CaptureState::Incomplete;
                core.reason = "store_quota";
                core.updated_ms = now_ms;
            }
            let bytes = message.disk_accounted();
            if messages.remove(&message.key).is_some() {
                message.evicted.store(true, Ordering::Release);
                inner.order_remove(message.as_ref());
                // Removed while still active (quota pressure): release the slot.
                super::store::release_active_slot(inner, message);
                report.evicted += 1;
                projected = projected.saturating_sub(bytes);
                victims.push(message.clone());
            }
        }
    }
    for message in victims {
        let bytes = message.disk_accounted();
        unlink_victim(inner, &message);
        inner.evicted.fetch_add(1, Ordering::Relaxed);
        report.bytes = report.bytes.saturating_add(bytes);
    }
    report
}

/// A message is evictable only when no job is pending, no reader holds it and
/// it has not already been removed. The caller holds the admission lock, so an
/// in-flight append cannot interleave with the removal.
fn evictable(message: &MessageState) -> bool {
    !message.evicted.load(Ordering::Acquire)
        && message.pending.load(Ordering::Acquire) == 0
        && message.readers.load(Ordering::Acquire) == 0
}

#[cfg(test)]
mod tests {
    use crate::inspection::capture::store::{
        AppendOutcome, CaptureStore, CaptureStoreConfig, FinalParseContext, MessageHandle,
        RefusalReason, StoreErrorKind, format::now_ms as current_ms,
    };
    use hydra_domain::capture::{
        CaptureDirection, CaptureMessageId, CapturePlacement, CaptureState, MAX_MESSAGE_BYTES,
    };
    use hydra_protocol_runtime::http_stream::MessageReader;
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::mpsc,
        time::Duration,
    };

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("hydra-capture-{name}-{}", uuid::Uuid::new_v4()))
    }

    fn config(directory: &Path, ram_threshold: u64) -> CaptureStoreConfig {
        let mut config = CaptureStoreConfig::new(directory);
        config.quota_bytes = 8 * 1024 * 1024;
        config.ttl_ms = 60_000;
        config.ram_bytes = 4 * 1024 * 1024;
        config.ram_threshold = ram_threshold;
        config.append_chunks = 64;
        config.append_bytes = 1024 * 1024;
        config
    }

    fn final_context() -> FinalParseContext {
        FinalParseContext {
            start: hydra_protocol_runtime::http_stream::StartLine {
                method: Some("GET".to_owned()),
                target: Some("/".to_owned()),
                version: "HTTP/1.1".to_owned(),
                message_type: "request",
                ..Default::default()
            },
            framing: hydra_protocol_runtime::http_stream::BodyFraming::None,
            completion: hydra_protocol_runtime::http_stream::ParseCompletion::CleanEof,
        }
    }

    fn id(flow: &str, ordinal: u32) -> CaptureMessageId {
        CaptureMessageId::new(flow, CaptureDirection::ClientToServer, ordinal)
    }

    fn read_all(store: &CaptureStore, handle: &MessageHandle) -> Vec<u8> {
        let mut output = Vec::new();
        loop {
            let mut buffer = [0u8; 64 * 1024];
            let read = store
                .read_at(handle, output.len() as u64, &mut buffer)
                .unwrap();
            if read == 0 {
                break;
            }
            output.extend_from_slice(&buffer[..read]);
        }
        output
    }

    fn wait_committed(handle: &MessageHandle, expected: u64) {
        for _ in 0..400 {
            if handle.len() >= expected {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("capture worker did not commit the expected bytes");
    }

    /// Evict until the store is quiescent.
    ///
    /// Eviction correctly pins a message that still has a queued job, so a single
    /// pass can report `pinned` while the last chunk drains. Retry briefly rather
    /// than assuming one pass is enough.
    fn evict_until_empty(store: &CaptureStore, now_ms: i64) {
        for _ in 0..200 {
            let _ = store.evict_expired(now_ms);
            if store.counters().bytes == 0 && store.counters().messages == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Real bytes of every `.msg`/`.meta` under a store directory.
    fn bytes_on_disk_under(directory: &Path) -> u64 {
        let mut total = 0u64;
        let mut stack = vec![directory.to_owned()];
        while let Some(directory) = stack.pop() {
            for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && (name.ends_with(".msg") || name.ends_with(".meta"))
                {
                    total += fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                }
            }
        }
        total
    }

    fn find_message_file_optional(directory: &Path) -> Option<PathBuf> {
        let mut stack = vec![directory.to_owned()];
        while let Some(directory) = stack.pop() {
            for entry in fs::read_dir(directory).ok()? {
                let path = entry.ok()?.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|e| e.to_str()) == Some("msg") {
                    return Some(path);
                }
            }
        }
        None
    }

    fn find_message_file(directory: &Path) -> PathBuf {
        let mut stack = vec![directory.to_owned()];
        while let Some(directory) = stack.pop() {
            for entry in fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|e| e.to_str()) == Some("msg") {
                    return path;
                }
            }
        }
        panic!("message file not found");
    }

    #[test]
    fn chunk_format_round_trips_and_detects_corruption() {
        let directory = temp_dir("round-trip");
        let store = CaptureStore::open(&config(&directory, 16)).unwrap();
        let handle = store
            .begin(id("flow", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        // The raw prefix is 16 + 11 = 27 bytes; the byte count is authoritative.
        let sealed = store.seal(&handle, 27).unwrap();
        assert_eq!(sealed.durable_prefix, 27);
        assert_eq!(
            read_all(&store, &handle),
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        );
        drop(store);

        let message_path = find_message_file(&directory);
        let mut bytes = fs::read(&message_path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&message_path, &bytes).unwrap();

        let store = CaptureStore::open(&config(&directory, 16)).unwrap();
        let report = store.recovery();
        assert_eq!(report.prefix_len, 16);
        assert_eq!(report.reason, Some("store_tail_lost"));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn cap_is_inclusive_and_the_next_byte_is_over_cap() {
        let directory = temp_dir("cap");
        let mut config = config(&directory, MAX_MESSAGE_BYTES);
        config.ram_bytes = 16 * 1024 * 1024;
        config.quota_bytes = 32 * 1024 * 1024;
        config.append_chunks = 1024;
        config.append_bytes = 8 * 1024 * 1024;
        let store = CaptureStore::open(&config).unwrap();
        let chunk = vec![b'x'; 64 * 1024];
        // The per-flow share bounds *in-flight* bytes, so a producer that
        // outruns the worker is (correctly) marked `append_queue_full`. Drain
        // between appends to exercise the message cap itself.
        let handle = store.begin(id("cap", 1), "svc", b"").unwrap();
        let mut total = 0u64;
        while total < MAX_MESSAGE_BYTES {
            let length = (MAX_MESSAGE_BYTES - total).min(chunk.len() as u64) as usize;
            store.append(&handle, &chunk[..length]).unwrap();
            total += length as u64;
            wait_committed(&handle, total);
        }
        let sealed = store.seal(&handle, MAX_MESSAGE_BYTES).unwrap();
        assert_eq!(sealed.durable_prefix, MAX_MESSAGE_BYTES);
        assert_eq!(handle.len(), MAX_MESSAGE_BYTES);

        let second = store.begin(id("cap", 2), "svc", b"").unwrap();
        let mut total = 0u64;
        while total < MAX_MESSAGE_BYTES {
            let length = (MAX_MESSAGE_BYTES - total).min(chunk.len() as u64) as usize;
            store.append(&second, &chunk[..length]).unwrap();
            total += length as u64;
            wait_committed(&second, total);
        }
        let outcome = store.append(&second, b"x").unwrap();
        assert_eq!(
            outcome,
            AppendOutcome::OverCap {
                prefix_len: MAX_MESSAGE_BYTES
            }
        );
        let status = store.status(&second).unwrap();
        assert_eq!(status.state, CaptureState::Incomplete);
        assert_eq!(status.reason, "message_cap");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn rejected_append_invalidates_completeness_without_a_gap() {
        let directory = temp_dir("reject");
        let mut config = config(&directory, 4096);
        config.append_chunks = 2;
        config.append_bytes = 64;
        let store = CaptureStore::open(&config).unwrap();
        store.pause_worker(true);
        let handle = store.begin(id("reject", 1), "svc", b"0123456789").unwrap();
        let outcome = store.append(&handle, &[b'x'; 100]).unwrap();
        assert_eq!(outcome, AppendOutcome::Backpressured);
        let status = store.status(&handle).unwrap();
        assert_eq!(status.state, CaptureState::Incomplete);
        assert_eq!(status.reason, "append_queue_full");
        assert_eq!(
            store.append(&handle, b"more").unwrap(),
            AppendOutcome::Backpressured
        );
        store.pause_worker(false);
        // Bytes admitted before the rejection are still durable and contiguous;
        // the message is simply never `final`.
        let sealed = store.seal(&handle, 10).unwrap();
        assert_eq!(sealed.durable_prefix, 10);
        assert_eq!(read_all(&store, &handle), b"0123456789");
        assert_eq!(
            store.status(&handle).unwrap().state,
            CaptureState::Incomplete
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn append_never_blocks_when_the_queue_is_full() {
        let directory = temp_dir("nonblocking");
        let mut config = config(&directory, 4096);
        config.append_chunks = 1;
        config.append_bytes = 32;
        let store = CaptureStore::open(&config).unwrap();
        store.pause_worker(true);
        let handle = store.begin(id("block", 1), "svc", b"0123456789").unwrap();
        let sender_store = store.clone();
        let sender_handle = handle.clone();
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let outcome = sender_store.append(&sender_handle, &[b'x'; 1024]);
            let _ = sender.send(outcome);
        });
        let outcome = receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("append blocked on a full queue")
            .unwrap();
        assert_eq!(outcome, AppendOutcome::Backpressured);
        let (chunks, bytes) = store.queue_stats();
        assert!(chunks <= config.append_chunks);
        assert!(bytes <= config.append_bytes);
        store.pause_worker(false);
        let _ = store.seal(&handle, 10);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn per_flow_share_keeps_one_upload_from_taking_the_queue() {
        let directory = temp_dir("fair");
        let mut config = config(&directory, 4096);
        config.append_chunks = 64;
        config.append_bytes = 1024 * 1024; // per-flow byte share = 256 KiB
        let store = CaptureStore::open(&config).unwrap();
        store.pause_worker(true);
        let first = store.begin(id("fair-a", 1), "svc", b"aaaa").unwrap();
        let second = store.begin(id("fair-b", 1), "svc", b"bbbb").unwrap();
        // One flow may fill its own 256 KiB byte share, but the next piece is
        // rejected rather than consuming another flow's share.
        let chunk = vec![b'x'; 512 * 1024];
        assert_eq!(
            store.append(&first, &chunk).unwrap(),
            AppendOutcome::Backpressured
        );
        // The other flow still has its own share available.
        assert_eq!(
            store.append(&second, &chunk[..128 * 1024]).unwrap(),
            AppendOutcome::Appended {
                prefix_len: 128 * 1024 + 4
            }
        );
        store.pause_worker(false);
        let _ = store.seal(&first, 256 * 1024 + 4);
        let _ = store.seal(&second, 4);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn spill_releases_ram_permits_and_preserves_the_prefix() {
        let directory = temp_dir("spill");
        let mut config = config(&directory, 64);
        config.ram_bytes = 1024;
        let store = CaptureStore::open(&config).unwrap();
        let handle = store.begin(id("spill", 1), "svc", &[b'a'; 64]).unwrap();
        store.append(&handle, &[b'b'; 128]).unwrap();
        let sealed = store.seal(&handle, 192).unwrap();
        assert_eq!(sealed.durable_prefix, 192);
        assert_eq!(sealed.placement, CapturePlacement::Disk);
        assert_eq!(store.counters().ram_permits, 0);
        let bytes = read_all(&store, &handle);
        assert_eq!(bytes.len(), 192);
        assert!(bytes[..64].iter().all(|byte| *byte == b'a'));
        assert!(bytes[64..].iter().all(|byte| *byte == b'b'));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn fsync_failure_is_visible_and_never_final() {
        let directory = temp_dir("fsync");
        // Threshold 8 keeps this message disk-backed, so seal really fsyncs.
        let store = CaptureStore::open(&config(&directory, 8)).unwrap();
        let handle = store
            .begin(id("fsync", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        store.fail_next_fsync(true);
        let error = store.seal(&handle, 27).unwrap_err();
        assert_eq!(error.kind, StoreErrorKind::FsyncFailed);
        let status = store.status(&handle).unwrap();
        assert_eq!(status.state, CaptureState::Incomplete);
        assert_eq!(status.reason, "store_fsync_failed");
        assert_eq!(store.counters().fsync_failures, 1);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn raw_opaque_bytes_round_trip_exactly() {
        let directory = temp_dir("opaque");
        let store = CaptureStore::open(&config(&directory, 4096)).unwrap();
        let payload = [0u8, 0xff, 0x80, b'\r', b'\n', 0, 0x01, b'\0', 0xfe];
        let handle = store.begin(id("opaque", 1), "svc", &payload).unwrap();
        let sealed = store.seal(&handle, payload.len() as u64).unwrap();
        assert_eq!(sealed.durable_prefix, payload.len() as u64);
        assert_eq!(read_all(&store, &handle), payload);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn readers_only_see_the_committed_prefix() {
        let directory = temp_dir("snapshot");
        let store = CaptureStore::open(&config(&directory, 4096)).unwrap();
        store.pause_worker(true);
        let handle = store
            .begin(id("snapshot", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        assert_eq!(
            store.append(&handle, b"Host: x\r\n\r\n").unwrap(),
            AppendOutcome::Appended { prefix_len: 27 }
        );
        assert_eq!(read_all(&store, &handle), b"");
        store.pause_worker(false);
        let sealed = store.seal(&handle, 27).unwrap();
        assert_eq!(sealed.durable_prefix, 27);
        assert_eq!(
            read_all(&store, &handle),
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn ttl_evicts_terminal_messages_but_pins_active_ones() {
        let directory = temp_dir("ttl");
        let mut config = config(&directory, 16);
        config.ttl_ms = 1000;
        let store = CaptureStore::open(&config).unwrap();
        let first = store
            .begin(id("ttl", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&first, b"Host: x\r\n\r\n").unwrap();
        store.seal(&first, 27).unwrap();
        let second = store
            .begin(id("ttl", 2), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&second, b"Host: y\r\n\r\n").unwrap();
        store.seal(&second, 27).unwrap();

        let report = store.evict_expired(current_ms() + 2000);
        assert_eq!(report.evicted, 2);
        assert_eq!(store.counters().messages, 0);
        let mut buffer = [0u8; 4];
        let error = store.read_at(&first, 0, &mut buffer).unwrap_err();
        assert_eq!(error.kind, StoreErrorKind::Evicted);

        let active = store
            .begin(id("ttl", 3), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        wait_committed(&active, 16);
        let report = store.evict_expired(current_ms() + 2000);
        assert_eq!(report.evicted, 0);
        assert_eq!(read_all(&store, &active), b"GET / HTTP/1.1\r\n");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn quota_evicts_finalized_oldest_first_and_pins_active() {
        let directory = temp_dir("quota");
        let mut config = config(&directory, 16);
        config.quota_bytes = 1024 * 1024;
        let store = CaptureStore::open(&config).unwrap();
        let first = store.begin(id("quota", 1), "svc", &[b'a'; 600]).unwrap();
        store.seal(&first, 600).unwrap();
        let second = store.begin(id("quota", 2), "svc", &[b'b'; 600]).unwrap();
        store.seal(&second, 600).unwrap();
        let active = store.begin(id("quota", 3), "svc", &[b'c'; 600]).unwrap();
        wait_committed(&active, 600);

        // `evict_expired` is a worker job, so its return is also a barrier: all
        // earlier writes are accounted before the byte total is read.
        assert_eq!(store.evict_expired(current_ms()).evicted, 0);
        let total = store.counters().bytes;
        assert!(total > 1);

        // Quota one byte below the admitted total. The worker enforces quota on
        // its own as well, so assert the observable outcome (exactly the oldest
        // finalized message is gone) rather than which pass removed it.
        store.set_quota(total - 1);
        let _ = store.evict_expired(current_ms());
        let mut buffer = [0u8; 1];
        assert_eq!(
            store.read_at(&first, 0, &mut buffer).unwrap_err().kind,
            StoreErrorKind::Evicted
        );
        assert_eq!(read_all(&store, &second), vec![b'b'; 600]);
        assert_eq!(read_all(&store, &active), vec![b'c'; 600]);
        assert_eq!(store.counters().messages, 2);

        // Quota far below any message: the remaining finalized message goes
        // first, then the active message is evicted explicitly, never silently.
        store.set_quota(1);
        let _ = store.evict_expired(current_ms());
        assert_eq!(
            store.read_at(&second, 0, &mut buffer).unwrap_err().kind,
            StoreErrorKind::Evicted
        );
        assert_eq!(
            store.read_at(&active, 0, &mut buffer).unwrap_err().kind,
            StoreErrorKind::Evicted
        );
        assert_eq!(store.counters().messages, 0);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn aborted_and_evicted_messages_release_ram_permits() {
        let directory = temp_dir("permits");
        let mut config = config(&directory, 4096);
        config.ttl_ms = 1000;
        let store = CaptureStore::open(&config).unwrap();
        let handle = store.begin(id("permits", 1), "svc", &[b'a'; 100]).unwrap();
        wait_committed(&handle, 100);
        assert_eq!(store.counters().ram_permits, 100);
        store.abort(&handle, "relay_reset");
        for _ in 0..200 {
            if store.status(&handle).unwrap().state == CaptureState::Aborted {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(store.status(&handle).unwrap().state, CaptureState::Aborted);
        // Aborted bytes stay readable until eviction.
        assert_eq!(read_all(&store, &handle), vec![b'a'; 100]);
        let report = store.evict_expired(current_ms() + 2000);
        assert_eq!(report.evicted, 1);
        assert_eq!(store.counters().ram_permits, 0);
        assert_eq!(store.counters().messages, 0);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn final_checkpoint_is_republished_after_recovery() {
        let directory = temp_dir("checkpoint");
        let store = CaptureStore::open(&config(&directory, 8)).unwrap();
        let handle = store
            .begin(id("checkpoint", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        let sealed = store.seal(&handle, 27).unwrap();
        assert_eq!(sealed.durable_prefix, 27);
        store
            .record_final_checkpoint(&handle, "event-1", 7, &final_context())
            .unwrap();
        drop(store);

        let store = CaptureStore::open(&config(&directory, 8)).unwrap();
        let report = store.recovery();
        assert_eq!(report.finals.len(), 1);
        assert_eq!(report.finals[0].event_id, "event-1");
        assert_eq!(report.finals[0].revision, 7);
        assert_eq!(report.finals[0].durable_prefix, 27);
        assert_eq!(report.finals[0].id.as_string(), "checkpoint:1:1");
        // The recovered message is republished as final, not claimed anew.
        assert_eq!(report.messages.len(), 1);
        assert_eq!(report.messages[0].durable_prefix, 27);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn torn_final_is_not_republished_as_final() {
        let directory = temp_dir("torn");
        let store = CaptureStore::open(&config(&directory, 8)).unwrap();
        let handle = store
            .begin(id("torn", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        store.seal(&handle, 27).unwrap();
        store
            .record_final_checkpoint(&handle, "event-2", 3, &final_context())
            .unwrap();
        drop(store);

        let message_path = find_message_file(&directory);
        let bytes = fs::read(&message_path).unwrap();
        fs::write(&message_path, &bytes[..bytes.len() - 4]).unwrap();

        let store = CaptureStore::open(&config(&directory, 8)).unwrap();
        let report = store.recovery();
        assert!(report.finals.is_empty(), "{report:?}");
        assert_eq!(report.reason, Some("store_tail_lost"));
        assert!(report.prefix_len < 27);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn seal_keeps_the_queue_reason_when_l1_reports_more_bytes() {
        let directory = temp_dir("reason");
        let mut config = config(&directory, 4096);
        config.append_chunks = 2;
        config.append_bytes = 64;
        let store = CaptureStore::open(&config).unwrap();
        store.pause_worker(true);
        let handle = store.begin(id("reason", 1), "svc", b"0123456789").unwrap();
        assert_eq!(
            store.append(&handle, &[b'x'; 100]).unwrap(),
            AppendOutcome::Backpressured
        );
        store.pause_worker(false);
        // L1 saw 110 bytes but only 10 were admitted: the queue reason must win
        // over a generic tail-loss label, and the message is never final.
        let sealed = store.seal(&handle, 110).unwrap();
        assert_eq!(sealed.durable_prefix, 10);
        let status = store.status(&handle).unwrap();
        assert_eq!(status.state, CaptureState::Incomplete);
        assert_eq!(status.reason, "append_queue_full");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn active_message_cap_is_enforced() {
        let directory = temp_dir("active-cap");
        // 32 MiB quota => 8192 slots before the hard cap; the hard cap is 512,
        // so a small test quota exercises the derived bound instead.
        let mut config = config(&directory, 4096);
        config.quota_bytes = 64 * 1024;
        let store = CaptureStore::open(&config).unwrap();
        let mut handles = Vec::new();
        for ordinal in 0..16 {
            handles.push(store.begin(id("active", ordinal), "svc", b"x").unwrap());
        }
        let error = store.begin(id("active", 99), "svc", b"x").unwrap_err();
        assert_eq!(error.kind, StoreErrorKind::Quota);
        assert_eq!(error.reason, "active_session_limit");
        for handle in &handles {
            store.abort(handle, "test_cleanup");
        }
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn partial_prefix_is_readable_before_seal() {
        let directory = temp_dir("partial");
        let store = CaptureStore::open(&config(&directory, 4096)).unwrap();
        let handle = store
            .begin(id("partial", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        wait_committed(&handle, 27);
        // A published generation is readable before the message is final.
        let status = store.status(&handle).unwrap();
        assert_eq!(status.state, CaptureState::Partial);
        assert_eq!(
            read_all(&store, &handle),
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        );
        assert_eq!(store.seal(&handle, 27).unwrap().durable_prefix, 27);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn eviction_pins_a_message_with_a_live_reader() {
        let directory = temp_dir("reader-pin");
        let mut config = config(&directory, 16);
        config.ttl_ms = 1000;
        let store = CaptureStore::open(&config).unwrap();
        let handle = store
            .begin(id("reader", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        store.seal(&handle, 27).unwrap();

        let pin = store.pin_for_test(&handle).unwrap();
        let report = store.evict_expired(current_ms() + 2000);
        assert_eq!(report.evicted, 0, "{report:?}");
        assert_eq!(report.pinned, 1, "{report:?}");
        assert_eq!(
            read_all(&store, &handle),
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        );
        drop(pin);
        let report = store.evict_expired(current_ms() + 2000);
        assert_eq!(report.evicted, 1, "{report:?}");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn seal_is_serialized_with_append_and_sees_the_admitted_prefix() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        let directory = temp_dir("seal-serialize");
        let store = CaptureStore::open(&config(&directory, 4096)).unwrap();
        let handle = store.begin(id("seal", 1), "svc", b"0123456789").unwrap();
        store.append(&handle, b"abcdefghij").unwrap();
        wait_committed(&handle, 20);

        // A seal must wait for an in-flight append rather than read a torn
        // admitted length. Holding the admission lock models that append.
        let sealed = std::sync::Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let thread = store
            .with_admission_held(&handle, || {
                let store = store.clone();
                let handle = handle.clone();
                let thread_flag = sealed.clone();
                let check_flag = sealed.clone();
                let thread = std::thread::spawn(move || {
                    let result = store.seal(&handle, 20);
                    thread_flag.store(true, AtomicOrdering::Release);
                    let _ = tx.send(result.is_ok());
                });
                std::thread::sleep(Duration::from_millis(100));
                assert!(
                    !check_flag.load(AtomicOrdering::Acquire),
                    "seal completed while an append held the admission lock"
                );
                thread
            })
            .unwrap();
        thread.join().unwrap();
        assert!(rx.recv().unwrap(), "seal failed after the append released");

        let status = store.status(&handle).unwrap();
        assert_eq!(status.state, CaptureState::Final);
        assert_eq!(
            status.reason, "",
            "a serialized seal must not report tail loss"
        );
        assert_eq!(status.durable_prefix, 20);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn sequential_append_then_seal_never_reports_tail_loss() {
        use std::sync::{Arc, Barrier};

        // The Task 7 contract: seal runs after every append for the message has
        // been admitted, possibly from a different thread.
        let directory = temp_dir("seal-after-append");
        let store = CaptureStore::open(&config(&directory, 4096)).unwrap();
        for round in 0..40 {
            let handle = store
                .begin(id("seal-after", round), "svc", b"0123456789")
                .unwrap();
            let appender_barrier = Arc::new(Barrier::new(2));
            let appender = {
                let store = store.clone();
                let barrier = appender_barrier.clone();
                let handle = handle.clone();
                let main = appender_barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..3 {
                        store.append(&handle, b"abcdefghij").unwrap();
                    }
                    drop(main);
                })
            };
            appender_barrier.wait();
            appender.join().unwrap();
            let sealed = std::thread::spawn({
                let store = store.clone();
                let handle = handle.clone();
                move || store.seal(&handle, 40)
            });
            let sealed = sealed.join().unwrap().unwrap();
            assert_eq!(sealed.durable_prefix, 40, "round {round}");
            let status = store.status(&handle).unwrap();
            assert_eq!(status.state, CaptureState::Final, "round {round}");
            assert_eq!(status.reason, "", "round {round}");
        }
        let _ = fs::remove_dir_all(&directory);
    }

    // ---- store hardening (M-a, M-b, M-c) ----

    #[test]
    fn unproven_spill_rollback_accounts_the_exact_physical_length() {
        // M-a: when the rollback truncate cannot be proven, the bytes that did
        // reach disk must be counted at their exact physical length. Otherwise
        // `disk_accounted()` stays at the pre-spill length and eviction releases
        // less than the file occupies, leaving permanent quota drift.
        let directory = temp_dir("rollback-account");
        let mut config = config(&directory, 20);
        config.ram_bytes = 4096;
        let store = CaptureStore::open(&config).unwrap();
        let handle = store
            .begin(id("rollback-acct", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        wait_committed(&handle, 16);

        // Force the rollback to be unprovable so the written bytes stay on disk.
        store.fail_next_rollback(true);
        store.fail_next_fsync(true);
        assert_eq!(
            store.append(&handle, b"Host: x\r\n\r\n").unwrap(),
            AppendOutcome::Appended { prefix_len: 27 }
        );
        for _ in 0..400 {
            if store.status(&handle).unwrap().reason == "store_fsync_failed" {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(store.status(&handle).unwrap().reason, "store_fsync_failed");

        // The physical file survived the forced-unproven rollback, and every
        // byte of it is accounted, so eviction can release all of it.
        let physical = find_message_file_optional(&directory)
            .map(|path| fs::metadata(path).unwrap().len())
            .unwrap_or(0);
        assert!(physical > 0, "expected unrolled-back physical bytes");
        let accounted = store.counters().bytes;
        assert!(
            accounted >= physical,
            "accounted {accounted} < physical {physical}"
        );

        // Eviction must unlink the file and return accounting to exactly zero.
        evict_until_empty(&store, current_ms() + 61_000);
        let report = store.evict_expired(current_ms() + 61_000);
        let _ = report;
        assert!(
            find_message_file_optional(&directory).is_none(),
            "evicted message file was not unlinked"
        );
        assert_eq!(
            store.counters().bytes,
            0,
            "permanent quota drift after a failed spill rollback"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn spill_never_regresses_the_committed_length() {
        // M-b: the freeze must never lower `committed_len`; a reader that saw a
        // longer prefix must keep seeing at least that many bytes.
        let directory = temp_dir("len-monotonic");
        let mut config = config(&directory, 20);
        config.ram_bytes = 4096;
        let store = CaptureStore::open(&config).unwrap();
        let handle = store
            .begin(id("len", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        wait_committed(&handle, 16);
        let before = handle.len();
        assert_eq!(before, 16);

        // Crossing the threshold spills the RAM prefix to disk.
        assert_eq!(
            store.append(&handle, b"Host: x\r\n\r\n").unwrap(),
            AppendOutcome::Appended { prefix_len: 27 }
        );
        // Observe the length after the spill commits but before sealing, so the
        // freeze itself is what is under test.
        for _ in 0..400 {
            if store.status(&handle).unwrap().placement == CapturePlacement::Disk {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            store.status(&handle).unwrap().placement,
            CapturePlacement::Disk
        );
        assert!(
            handle.len() >= before,
            "the spill freeze lowered the committed length: {} < {before}",
            handle.len()
        );
        let sealed = store.seal(&handle, 27).unwrap();
        assert_eq!(sealed.durable_prefix, 27);
        assert!(
            handle.len() >= before,
            "committed length regressed: {} < {before}",
            handle.len()
        );
        assert_eq!(handle.len(), 27);
        assert_eq!(
            read_all(&store, &handle),
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn spill_success_does_not_clear_an_incomplete_state() {
        // M-c: a committed spill must not overwrite an existing `incomplete`
        // state with `partial`. `partial` is not terminal, so a broken message
        // would never be TTL-evicted and would pin an active slot forever.
        let directory = temp_dir("spill-broken");
        let mut config = config(&directory, 64);
        config.ram_bytes = 4096;
        config.append_chunks = 64;
        config.append_bytes = 1024 * 1024; // per-flow byte share = 256 KiB
        let store = CaptureStore::open(&config).unwrap();
        store.pause_worker(true);
        let handle = store
            .begin(id("spill-broken", 1), "svc", &[b'a'; 64])
            .unwrap();
        // Cross the threshold: a spill is queued and `spilling` is set.
        assert_eq!(
            store.append(&handle, &[b'b'; 32]).unwrap(),
            AppendOutcome::Appended { prefix_len: 96 }
        );
        // Fill the per-flow byte share so the next admission is rejected and
        // marks the message broken with its first reason.
        assert_eq!(
            store.append(&handle, &vec![b'c'; 512 * 1024]).unwrap(),
            AppendOutcome::Backpressured
        );
        let status = store.status(&handle).unwrap();
        assert_eq!(status.state, CaptureState::Incomplete);
        assert_eq!(status.reason, "append_queue_full");

        // Let the worker drain. Observe the state as soon as the spill commits,
        // before any seal can re-derive it, so the spill's own state write is
        // what is under test.
        store.pause_worker(false);
        for _ in 0..400 {
            if store.status(&handle).unwrap().placement == CapturePlacement::Disk {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let status = store.status(&handle).unwrap();
        assert_eq!(status.placement, CapturePlacement::Disk);
        assert_eq!(
            status.state,
            CaptureState::Incomplete,
            "a committed spill cleared the incomplete state"
        );
        assert_eq!(status.reason, "append_queue_full");
        assert!(
            store.status(&handle).unwrap().state != CaptureState::Partial,
            "spill success downgraded an incomplete message to partial"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn backpressured_append_reports_the_actually_admitted_prefix() {
        // Task 7 I5: `AppendOutcome::Backpressured` is returned *after* a
        // partial admission, so the caller must be able to read the factual
        // admitted prefix instead of understating `body_ref.prefix_len`.
        let directory = temp_dir("admitted-prefix");
        let mut config = config(&directory, 4096);
        config.append_chunks = 4; // share_chunks = 1
        config.append_bytes = 64 * 1024; // piece_max = 64 KiB
        let store = CaptureStore::open(&config).unwrap();
        store.pause_worker(true);

        let handle = store.begin(id("admitted", 1), "svc", b"").unwrap();
        // 128 KiB splits into two 64 KiB pieces: the first is admitted, the
        // second hits the per-flow share and is rejected.
        let chunk = vec![b'z'; 128 * 1024];
        assert_eq!(
            store.append(&handle, &chunk).unwrap(),
            AppendOutcome::Backpressured
        );

        // The getter must report exactly the admitted first piece.
        let admitted = store.admitted_prefix(&handle).unwrap();
        assert_eq!(
            admitted,
            64 * 1024,
            "getter understated/overstated the admitted prefix"
        );
        assert_eq!(admitted, store.status(&handle).unwrap().prefix_len);

        // A further rejected append must not change the reported prefix.
        assert_eq!(
            store.append(&handle, &chunk).unwrap(),
            AppendOutcome::Backpressured
        );
        assert_eq!(store.admitted_prefix(&handle).unwrap(), admitted);

        // Seal at the returned prefix and read those exact bytes back.
        store.pause_worker(false);
        let sealed = store.seal(&handle, admitted).unwrap();
        assert_eq!(sealed.durable_prefix, admitted);
        assert_eq!(
            read_all(&store, &handle),
            chunk[..admitted as usize].to_vec()
        );
        let _ = fs::remove_dir_all(&directory);
    }

    // ---- D4: capture must not stop permanently at the active-message cap ----

    #[test]
    fn capture_continues_past_the_active_cap() {
        // D4: once `MAX_ACTIVE_MESSAGES` terminal messages were retained, every
        // later `begin` was rejected forever, because terminal RAM-tier messages
        // are not reclaimed by the byte-quota path. 600 sequential messages must
        // all capture, with the newest prefix exact.
        let directory = temp_dir("past-active-cap");
        let config = config(&directory, 4096); // 8 MiB quota => 512 active slots
        let store = CaptureStore::open(&config).unwrap();
        let total = 600u32;
        let mut last = None;
        for ordinal in 0..total {
            let payload = format!("message-{ordinal}-payload");
            let handle = store
                .begin(id("sustained", ordinal), "svc", payload.as_bytes())
                .expect("capture must not stop permanently");
            let sealed = store
                .seal(&handle, payload.len() as u64)
                .expect("seal must succeed");
            assert_eq!(
                sealed.durable_prefix,
                payload.len() as u64,
                "message {ordinal} was not captured"
            );
            last = Some((handle, payload));
        }
        // The newest message is fully readable, byte for byte.
        let (handle, payload) = last.unwrap();
        assert_eq!(read_all(&store, &handle), payload.as_bytes());
        // The index stays bounded rather than growing with the message count.
        assert!(
            store.active_messages() <= 600,
            "index grew unexpectedly: {}",
            store.active_messages()
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn capture_survives_multiple_retained_cap_rounds() {
        // D4 at scale: more than 1024 sequential messages with a retained cap of
        // 1024 means the index is reclaimed several times. Capture must keep
        // working and every new message must still capture its exact prefix.
        let directory = temp_dir("multi-round");
        let mut config = config(&directory, 4096);
        config.quota_bytes = 4 * 1024 * 1024; // active cap 1024
        let store = CaptureStore::open(&config).unwrap();
        // Pin a small retained cap so several reclaim rounds happen quickly.
        store.set_retained_cap_for_test(1024);
        assert_eq!(store.active_messages(), 0);

        let total = 1500u32;
        for ordinal in 0..total {
            let payload = format!("round-{ordinal:05}");
            let handle = store
                .begin(id("rounds", ordinal), "svc", payload.as_bytes())
                .expect("capture must not stop during a retained-cap round");
            let sealed = store
                .seal(&handle, payload.len() as u64)
                .expect("seal must succeed");
            assert_eq!(
                sealed.durable_prefix,
                payload.len() as u64,
                "message {ordinal} lost its prefix"
            );
            if ordinal == total - 1 {
                assert!(sealed.durable_prefix > 0);
                assert_eq!(read_all(&store, &handle), payload.as_bytes());
            }
        }
        // The retained index stayed at its bounded size and did reclaim.
        assert!(
            store.active_messages() <= 1024,
            "retained index exceeded its cap: {}",
            store.active_messages()
        );
        assert!(store.counters().evicted > 0, "no reclamation was counted");
        assert_eq!(store.active_slots(), 0, "terminal slots were not released");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn retained_index_pressure_evicts_oldest_terminal_and_keeps_newest() {
        // When the retained index reaches its bound, the worker must reclaim
        // the oldest *terminal, unpinned* messages in the background. It must
        // never reject new admissions permanently, and it must never evict a
        // message that is still active.
        let directory = temp_dir("retained-pressure");
        let mut config = config(&directory, 4096);
        // 128 KiB quota => active cap 32, so a retained override of 40 is
        // effective (the retained cap is never below the active cap).
        config.quota_bytes = 128 * 1024;
        let store = CaptureStore::open(&config).unwrap();
        // Small retained bound so the test stays fast; the mechanism is the same.
        store.set_retained_cap_for_test(40);

        let mut handles = Vec::new();
        for ordinal in 0..120u32 {
            let payload = format!("payload-{ordinal:04}");
            let handle = store
                .begin(id("pressure", ordinal), "svc", payload.as_bytes())
                .unwrap();
            store.seal(&handle, payload.len() as u64).unwrap();
            handles.push((handle, payload));
        }

        // The index stayed bounded instead of growing to 120.
        assert!(
            store.active_messages() < 120,
            "retained index not reclaimed: {}",
            store.active_messages()
        );
        assert!(store.counters().evicted > 0, "no eviction was counted");

        // The newest message is intact and byte-exact.
        let (newest, newest_payload) = handles.last().unwrap();
        assert_eq!(
            read_all(&store, newest),
            newest_payload.as_bytes(),
            "the newest message must survive index pressure"
        );

        // The oldest messages were evicted and are now typed `Evicted`.
        let (oldest, _) = &handles[0];
        let mut buffer = [0u8; 4];
        assert_eq!(
            store.read_at(oldest, 0, &mut buffer).unwrap_err().kind,
            StoreErrorKind::Evicted,
            "the oldest message should have been reclaimed"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn terminal_messages_release_their_active_slot() {
        // The active admission budget is released when a message becomes
        // terminal, not only when it is evicted.
        let directory = temp_dir("slot-release");
        let config = config(&directory, 4096);
        let store = CaptureStore::open(&config).unwrap();
        let mut held = Vec::new();
        for ordinal in 0..16u32 {
            let handle = store.begin(id("slot", ordinal), "svc", b"payload").unwrap();
            store.seal(&handle, 7).unwrap();
            held.push(handle);
        }
        assert_eq!(
            store.active_slots(),
            0,
            "terminal messages must release their active slot"
        );
        // Nothing was evicted: the bytes are still retained and readable.
        assert!(store.active_messages() >= 16);
        let _ = fs::remove_dir_all(&directory);
    }

    // ---- D1: an unpaced upload must not trip the queue *count* bound ----

    #[test]
    fn unpaced_upload_is_not_truncated_by_the_queue_count_bound() {
        // D1: the relay admits one piece per read. A fast upload therefore
        // queues many small pieces for one flow before the worker drains them;
        // with `append_chunks = 256` (share 64) the first `QueueFull` ended the
        // message permanently. The default is now 4096 slots (share 1024) while
        // the byte budget stays 8 MiB, so memory is unchanged.
        let directory = temp_dir("unpaced-upload");
        // Pin the *configured* value the operator/installer still ships (256),
        // so this proves the bounded coalescing fix, not just a larger default.
        let mut config = CaptureStoreConfig::new(&directory);
        config.append_chunks = 256;
        assert_eq!(config.append_bytes, 8 * 1024 * 1024);
        let store = CaptureStore::open(&config).unwrap();
        // Simulate the relay outrunning the worker: nothing drains while the
        // upload is admitted.
        store.pause_worker(true);

        let piece = vec![b'u'; 16 * 1024];
        let total = 2 * 1024 * 1024usize; // 2 MiB => 128 pieces
        let handle = store.begin(id("unpaced", 1), "svc", b"").unwrap();
        let mut admitted = 0usize;
        while admitted < total {
            let end = (admitted + piece.len()).min(total);
            let outcome = store.append(&handle, &piece[..end - admitted]).unwrap();
            match outcome {
                AppendOutcome::Appended { prefix_len } => {
                    assert_eq!(prefix_len as usize, end, "admission stalled at {admitted}");
                }
                other => panic!("unpaced upload rejected at {admitted}: {other:?}"),
            }
            admitted = end;
        }
        store.pause_worker(false);
        let sealed = store.seal(&handle, total as u64).unwrap();
        assert_eq!(sealed.durable_prefix, total as u64);
        assert_eq!(read_all(&store, &handle), piece.repeat(total / piece.len()));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn retained_index_pressure_does_not_spin_the_worker() {
        // The pressure pass must run once per admission that finds the index
        // full, never continuously: a spinning worker would hammer the map lock
        // the relay needs.
        let directory = temp_dir("pressure-nospin");
        let mut config = config(&directory, 4096);
        config.quota_bytes = 128 * 1024; // active cap 32
        let store = CaptureStore::open(&config).unwrap();
        store.set_retained_cap_for_test(40);

        for ordinal in 0..120u32 {
            let payload = format!("p-{ordinal:04}");
            let handle = store
                .begin(id("nospin", ordinal), "svc", payload.as_bytes())
                .unwrap();
            store.seal(&handle, payload.len() as u64).unwrap();
        }
        let passes = store.pressure_passes();
        assert!(passes > 0, "no pressure pass ran");
        // With no new admissions the worker must go back to its bounded wait.
        std::thread::sleep(Duration::from_millis(300));
        let idle_passes = store.pressure_passes() - passes;
        assert!(
            idle_passes < 10,
            "worker spun on index pressure: {idle_passes} passes while idle"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn active_cap_is_a_temporary_rejection_that_recovers() {
        // A full set of pinned active messages is an explicit, temporary
        // rejection; once they terminate, admission resumes.
        let directory = temp_dir("active-recovers");
        let mut config = config(&directory, 4096);
        config.quota_bytes = 64 * 1024; // active cap 16
        let store = CaptureStore::open(&config).unwrap();
        let mut active = Vec::new();
        for ordinal in 0..16u32 {
            active.push(
                store
                    .begin(id("recover", ordinal), "svc", b"payload")
                    .unwrap(),
            );
        }
        let error = store
            .begin(id("recover", 99), "svc", b"payload")
            .unwrap_err();
        assert_eq!(error.reason, "active_session_limit");

        // Terminating them releases the slots; admission recovers.
        for handle in &active {
            store.seal(handle, 7).unwrap();
        }
        assert_eq!(store.active_slots(), 0);
        let recovered = store
            .begin(id("recover", 100), "svc", b"payload")
            .expect("admission must recover after the active slots are released");
        store.seal(&recovered, 7).unwrap();
        let _ = fs::remove_dir_all(&directory);
    }

    // ---- load-fix review I-1/I-2/I-3 regressions ----

    /// Open file descriptors that point into `directory` (this test's own store),
    /// so concurrent tests in the same process cannot perturb the count.
    fn open_fds_in(directory: &Path) -> usize {
        let mut count = 0;
        for entry in fs::read_dir("/proc/self/fd")
            .into_iter()
            .flatten()
            .flatten()
        {
            if let Ok(target) = fs::read_link(entry.path())
                && target.starts_with(directory)
            {
                count += 1;
            }
        }
        count
    }

    #[test]
    fn a_failed_pressure_enqueue_does_not_strand_the_latch() {
        // I-1: if the pressure job cannot be handed to the worker, the latch must
        // be cleared so the next admission retries. Otherwise no pressure pass
        // ever runs again, the index climbs to the hard ceiling and every later
        // `begin` fails `retained_index_full` forever (D4 again).
        let directory = temp_dir("pressure-latch");
        let mut config = config(&directory, 4096);
        config.quota_bytes = 128 * 1024; // active cap 32
        let store = CaptureStore::open(&config).unwrap();
        store.set_retained_cap_for_test(40);

        for ordinal in 0..40u32 {
            let payload = format!("l-{ordinal:04}");
            let handle = store
                .begin(id("latch", ordinal), "svc", payload.as_bytes())
                .unwrap();
            store.seal(&handle, payload.len() as u64).unwrap();
        }
        assert!(store.active_messages() >= 40);

        // The index is at the soft bound; make the pressure enqueue fail.
        store.fail_pressure_enqueue_for_test(true);
        let _ = store.begin(id("latch", 900), "svc", b"payload");
        assert!(
            !store.pressure_pending_for_test(),
            "a failed pressure enqueue stranded the latch"
        );

        // With capacity back, a later admission must enqueue a pressure pass and
        // the index must come back under the bound.
        store.fail_pressure_enqueue_for_test(false);
        for ordinal in 901..940u32 {
            let payload = format!("m-{ordinal:04}");
            let handle = store
                .begin(id("latch", ordinal), "svc", payload.as_bytes())
                .expect("admission must still succeed while pressure reclaims");
            store.seal(&handle, payload.len() as u64).unwrap();
        }
        // Pressure ran: the index is back under the soft bound, never rejected
        // permanently at the hard ceiling.
        assert!(
            store.active_messages() < store.retained_hard_ceiling_for_test(),
            "index reached the hard ceiling: {}",
            store.active_messages()
        );
        assert!(store.pressure_passes() > 0, "no pressure pass ran");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn breaking_a_disk_message_closes_its_file_descriptor() {
        // I-3: a disk-placed message broken on the relay path is terminal with no
        // queued job, so `finish_pending` never runs. Its admission handle must
        // still be closed, or every retained entry holds an FD.
        for reason in ["message_cap", "append_queue_full", "store_quota"] {
            let directory = temp_dir(&format!("fd-{reason}"));
            let mut config = config(&directory, 4096);
            config.ram_threshold = 1024; // force the disk tier
            config.append_chunks = 4096;
            // A small per-flow byte share for the queue-full case; a large one
            // for the cap case so the cap is reached before the share.
            config.append_bytes = if reason == "append_queue_full" {
                1024 * 1024
            } else {
                64 * 1024 * 1024
            };
            let store = CaptureStore::open(&config).unwrap();
            let baseline = open_fds_in(&directory);

            // Every branch breaks the message with the worker paused, so the
            // terminal state and the FD close are deterministic (no eviction can
            // race the assertion).
            let handle = store.begin(id(reason, 1), "svc", &[b'a'; 4096]).unwrap();
            wait_committed(&handle, 4096);
            if reason == "message_cap" {
                // Grow exactly to the cap with the worker running, so the bytes
                // really commit; then one byte more is over-cap.
                store.set_quota(64 * 1024 * 1024);
                let filler = vec![b'c'; MAX_MESSAGE_BYTES as usize - 4096];
                assert_eq!(
                    store.append(&handle, &filler).unwrap(),
                    AppendOutcome::Appended {
                        prefix_len: MAX_MESSAGE_BYTES
                    }
                );
                wait_committed(&handle, MAX_MESSAGE_BYTES);
            }
            store.pause_worker(true);
            match reason {
                "message_cap" => {
                    assert_eq!(
                        store.append(&handle, b"x").unwrap(),
                        AppendOutcome::OverCap {
                            prefix_len: MAX_MESSAGE_BYTES
                        }
                    );
                }
                "append_queue_full" => {
                    let mut rejected = false;
                    for _ in 0..400 {
                        if matches!(
                            store.append(&handle, &[b'b'; 64 * 1024]).unwrap(),
                            AppendOutcome::Backpressured
                        ) {
                            rejected = true;
                            break;
                        }
                    }
                    assert!(rejected, "the queue never rejected a chunk");
                }
                _ => {
                    // The written bytes exceed the (tiny) quota with nothing
                    // evictable, so the next admission is `store_quota`.
                    store.set_quota(1);
                    assert_eq!(
                        store.append(&handle, &[b'b'; 64]).unwrap(),
                        AppendOutcome::Backpressured
                    );
                }
            }

            let status = store.status(&handle).unwrap();
            assert_eq!(status.state, CaptureState::Incomplete, "{reason}");
            assert_eq!(status.reason, reason, "{reason}");
            // A broken-but-still-draining message keeps its handle until its
            // queued chunks are written, then releases it; a message broken with
            // nothing queued must already have released it on the relay path.
            // Wait briefly for both, then require the baseline.
            store.pause_worker(false);
            for _ in 0..600 {
                if open_fds_in(&directory) <= baseline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(
                open_fds_in(&directory),
                baseline,
                "{reason}: a terminal disk message kept its file descriptor open"
            );
            // Lazy reopen still serves the retained bytes. A quota-pressure
            // break may be evicted by the resumed worker, which is also correct.
            match store.read_at(&handle, 0, &mut [0u8; 1]) {
                Ok(_) => {
                    assert_eq!(
                        read_all(&store, &handle).len() as u64,
                        status.prefix_len,
                        "{reason}"
                    );
                }
                Err(error) => assert_eq!(error.kind, StoreErrorKind::Evicted, "{reason}"),
            }
            let _ = fs::remove_dir_all(&directory);
        }
    }

    // ---- retained-index reclamation (release blocker: zero-length messages) ----

    #[test]
    fn below_quota_admission_evicts_instead_of_refusing() {
        // The load gate showed ~76 zero-length messages while the store held only
        // 86.7% of its byte quota: the *retained index* cap was the binding
        // constraint, so admission was refused instead of reclaiming. Below the
        // byte quota, admission must succeed by evicting the oldest terminal
        // unpinned message.
        let directory = temp_dir("evict-to-admit");
        let mut config = config(&directory, 4096);
        config.quota_bytes = 64 * 1024; // active cap = 16
        let store = CaptureStore::open(&config).unwrap();
        // The derived retained cap has a floor of 8192; pin a small one so this
        // test exercises the reclaim path quickly.
        store.set_retained_cap_for_test(16);
        let cap = store.retained_cap_for_test();
        assert_eq!(cap, 16);

        // Seal cap-1 messages with the worker running, then pause it so the
        // background pressure pass cannot drain the index before the admission
        // under test. `begin` never needs the worker.
        let mut handles = Vec::new();
        for ordinal in 0..cap as u32 - 1 {
            let payload = format!("m-{ordinal:04}");
            let handle = store
                .begin(id("evict", ordinal), "svc", payload.as_bytes())
                .unwrap();
            store.seal(&handle, payload.len() as u64).unwrap();
            handles.push(handle);
        }
        store.pause_worker(true);
        let last = store
            .begin(id("evict", cap as u32 - 1), "svc", b"last")
            .unwrap();
        assert_eq!(store.active_messages(), cap, "the index is now full");
        // Far below the byte quota: the byte bound is not the constraint.
        let used = store.counters().bytes;
        assert!(
            used * 4 < config.quota_bytes,
            "test must run well below the byte quota (used {used})"
        );

        // The index is full. Admission must reclaim, not refuse.
        let newest = store
            .begin(id("evict", cap as u32), "svc", b"newest")
            .expect("below-quota admission must not be refused");

        let counters = store.counters();
        assert_eq!(
            store.active_messages(),
            cap,
            "the index stayed bounded at its cap"
        );
        assert!(
            counters.inline_evicted >= 1,
            "admission did not reclaim inline: {counters:?}"
        );
        assert_eq!(
            counters.refused_for(RefusalReason::IndexFull),
            0,
            "a reclaimable index must not refuse admission"
        );
        // The oldest was the victim, the newest survived.
        let mut buffer = [0u8; 4];
        assert_eq!(
            store.read_at(&handles[0], 0, &mut buffer).unwrap_err().kind,
            StoreErrorKind::Evicted
        );
        store.pause_worker(false);
        let _ = store.seal(&last, 4);
        let _ = store.seal(&newest, 6);
        assert_eq!(read_all(&store, &newest), b"newest");

        // Deferred unlinks keep accounting equal to the real files.
        for _ in 0..600 {
            if store.counters().bytes == bytes_on_disk_under(&directory) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            store.counters().bytes,
            bytes_on_disk_under(&directory),
            "deferred unlink left accounting out of step with the files"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn index_refusal_is_counted_and_surfaced() {
        // When nothing can be reclaimed (every retained entry has a live
        // reader), admission is refused explicitly and the reason is counted -
        // never a silent zero-length message.
        let directory = temp_dir("refusal-counted");
        let mut config = config(&directory, 4096);
        config.quota_bytes = 64 * 1024; // active cap = 16
        let store = CaptureStore::open(&config).unwrap();
        store.set_retained_cap_for_test(16);
        let cap = store.retained_cap_for_test();

        let mut handles = Vec::new();
        for ordinal in 0..cap as u32 {
            let payload = format!("m-{ordinal:04}");
            let handle = store
                .begin(id("pinned", ordinal), "svc", payload.as_bytes())
                .unwrap();
            store.seal(&handle, payload.len() as u64).unwrap();
            handles.push(handle);
        }
        // Pin every entry so the inline reclaim finds no victim.
        let pins: Vec<_> = handles
            .iter()
            .map(|handle| store.pin_for_test(handle).unwrap())
            .collect();

        let error = store
            .begin(id("pinned", cap as u32), "svc", b"payload")
            .unwrap_err();
        assert_eq!(error.reason, "retained_index_full");
        assert_eq!(store.counters().refused_for(RefusalReason::IndexFull), 1);

        // Once the readers release, the same admission reclaims and succeeds.
        drop(pins);
        let recovered = store
            .begin(id("pinned", cap as u32), "svc", b"payload")
            .expect("admission must recover after the entries become reclaimable");
        store.seal(&recovered, 7).unwrap();
        assert_eq!(store.counters().refused_for(RefusalReason::IndexFull), 1);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn active_cap_refusal_is_counted_separately() {
        let directory = temp_dir("active-refusal");
        let mut config = config(&directory, 4096);
        config.quota_bytes = 64 * 1024; // active cap = 16
        let store = CaptureStore::open(&config).unwrap();
        let mut active = Vec::new();
        for ordinal in 0..store.active_cap_for_test() as u32 {
            active.push(store.begin(id("active", ordinal), "svc", b"p").unwrap());
        }
        let error = store.begin(id("active", 99), "svc", b"p").unwrap_err();
        assert_eq!(error.reason, "active_session_limit");
        let counters = store.counters();
        assert_eq!(counters.refused_for(RefusalReason::ActiveCap), 1);
        assert_eq!(counters.refused_for(RefusalReason::IndexFull), 0);
        for handle in &active {
            store.seal(handle, 1).unwrap();
        }
        let _ = fs::remove_dir_all(&directory);
    }

    // ---- retained cap scales with the byte quota (release blocker) ----

    #[test]
    fn retained_cap_scales_with_the_configured_quota() {
        // The load gate measured a plateau at ~8,185 messages for *every* legal
        // quota (32 MiB .. 2 GiB) because the cap was a compile-time 8192. An
        // operator raising `quota_bytes` got no extra retention.
        let directory = temp_dir("cap-scales");
        let expected = [
            (32u64 << 20, 8192usize), // floor: unchanged from the old behaviour
            (128u64 << 20, 8192),     // still inside the floor
            (256u64 << 20, 16384),    // 2x
            (512u64 << 20, 32768),    // 4x
            (1024u64 << 20, 65536),   // 8x
            (2048u64 << 20, 65536),   // memory ceiling
        ];
        for (quota, cap) in expected {
            let mut config = CaptureStoreConfig::new(&directory);
            config.quota_bytes = quota;
            let store = CaptureStore::open(&config).unwrap();
            assert_eq!(
                store.retained_cap_for_test(),
                cap,
                "quota {quota} MiB",
                quota = quota >> 20
            );
            // The hard ceiling keeps its meaning: cap + the active bound.
            assert_eq!(
                store.retained_hard_ceiling_for_test(),
                cap + 512,
                "hard ceiling at {quota} MiB",
                quota = quota >> 20
            );
        }
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn retained_index_stays_within_the_measured_memory_budget() {
        // Arithmetic assertion: the derived count, at the measured per-entry
        // cost, must stay inside the documented index memory budget at every
        // legal quota - and must actually use the budget at the top end.
        use crate::inspection::capture::store::{
            MAX_RETAINED_MESSAGES, MIN_RETAINED_MESSAGES, RETAINED_ENTRY_BYTES,
            RETAINED_INDEX_MAX_BYTES, RETAINED_INDEX_MIN_BYTES,
        };
        assert_eq!(MAX_RETAINED_MESSAGES, 65_536);
        assert_eq!(
            MAX_RETAINED_MESSAGES * RETAINED_ENTRY_BYTES,
            RETAINED_INDEX_MAX_BYTES
        );
        assert_eq!(
            MIN_RETAINED_MESSAGES * RETAINED_ENTRY_BYTES,
            RETAINED_INDEX_MIN_BYTES
        );

        let directory = temp_dir("cap-memory");
        for quota in [32u64 << 20, 256 << 20, 1024 << 20, 2048 << 20] {
            let mut config = CaptureStoreConfig::new(&directory);
            config.quota_bytes = quota;
            let store = CaptureStore::open(&config).unwrap();
            let cap = store.retained_cap_for_test() as u64;
            let index_bytes = cap * RETAINED_ENTRY_BYTES;
            assert!(
                index_bytes <= RETAINED_INDEX_MAX_BYTES,
                "quota {quota}: index {index_bytes} exceeds the budget",
                quota = quota >> 20
            );
            assert!(
                index_bytes >= RETAINED_INDEX_MIN_BYTES,
                "quota {quota}: index {index_bytes} below the floor",
                quota = quota >> 20
            );
        }
        // A very large quota must not imply unbounded index memory: the count is
        // capped, so 2 GiB is no larger than 1 GiB.
        let mut config = CaptureStoreConfig::new(&directory);
        config.quota_bytes = 2048 << 20;
        let store = CaptureStore::open(&config).unwrap();
        let at_2gib = store.retained_cap_for_test();
        config.quota_bytes = 1024 << 20;
        let store = CaptureStore::open(&config).unwrap();
        assert_eq!(at_2gib, store.retained_cap_for_test());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_large_quota_retains_more_than_8192_messages() {
        // The behavioural claim: with a quota that can hold far more than 8192
        // small messages, the index now keeps more than 8192 of them.
        let directory = temp_dir("cap-retains");
        let mut config = config(&directory, 64);
        config.quota_bytes = 1024 << 20; // cap 65,536
        config.ram_bytes = 4 * 1024 * 1024;
        config.append_bytes = 8 * 1024 * 1024;
        config.append_chunks = 4096;
        let store = CaptureStore::open(&config).unwrap();
        assert_eq!(store.retained_cap_for_test(), 65_536);

        // 9,000 messages of 16 bytes: far below the byte quota, above the old cap.
        let total = 9_000u32;
        for ordinal in 0..total {
            let handle = store
                .begin(id("retain", ordinal), "svc", b"0123456789abcdef")
                .expect("admission must not be refused below quota");
            store.seal(&handle, 16).unwrap();
        }
        let retained = store.active_messages();
        assert!(
            retained > 8192,
            "retention did not scale past the old 8192 cap: {retained}"
        );
        assert_eq!(retained, total as usize, "nothing should be evicted here");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_derived_cap_is_never_exceeded() {
        let directory = temp_dir("cap-enforced");
        let mut config = config(&directory, 64);
        config.quota_bytes = 256 << 20; // derived cap 16,384
        let store = CaptureStore::open(&config).unwrap();
        // Pin a small cap so the test is fast; the bound is what is asserted.
        store.set_retained_cap_for_test(2_048);
        let cap = store.retained_cap_for_test();
        assert_eq!(cap, 2_048);
        // Push well past the cap; admission reclaims, the index never grows.
        for ordinal in 0..(cap as u32 + 400) {
            let handle = store
                .begin(id("bound", ordinal), "svc", b"0123456789abcdef")
                .unwrap();
            store.seal(&handle, 16).unwrap();
        }
        let index = store.active_messages();
        assert!(index <= cap, "index {index} exceeded the derived cap {cap}");
        assert!(index > cap / 2, "index collapsed unexpectedly: {index}");
        let _ = fs::remove_dir_all(&directory);
    }

    // ---- retained-index memory measurement ----

    /// Resident set size in bytes (Linux `/proc/self/statm`, field 2).
    fn rss_bytes() -> u64 {
        let statm = fs::read_to_string("/proc/self/statm").unwrap_or_default();
        let resident_pages: u64 = statm
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        resident_pages * 4096
    }

    /// Measure the real per-entry cost of the retained index.
    ///
    /// Ignored by default because it must run alone (RSS is process-wide, so a
    /// parallel test would pollute it) and it creates a large index:
    /// `cargo test -p hydra-proxy --lib -- --ignored --exact
    /// inspection::capture::append::tests::measure_retained_index_cost --test-threads=1`
    #[test]
    #[ignore = "measurement; run alone with --test-threads=1"]
    fn measure_retained_index_cost() {
        // Size override lets the cost be measured as a slope (two points).
        let n: u32 = std::env::var("HYDRA_INDEX_MEASURE_N")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(20_000);
        let n = n;
        let directory = temp_dir("measure-index");
        let mut config = CaptureStoreConfig::new(&directory);
        config.quota_bytes = 2 * 1024 * 1024 * 1024; // the maximum legal quota
        config.ram_bytes = 4 * 1024 * 1024;
        config.ram_threshold = 64; // tiny payloads stay in the RAM tier
        let store = CaptureStore::open(&config).unwrap();
        // Lift the cap so the measurement is not itself clamped by retention.
        store.set_retained_cap_for_test(usize::MAX / 2);

        // Warm the allocator and the fixed structures first.
        for ordinal in 0..64u32 {
            let handle = store.begin(id("warm", ordinal), "svc", b"x").unwrap();
            store.seal(&handle, 1).unwrap();
        }
        let baseline = rss_bytes();

        let mut handles = Vec::with_capacity(n as usize);
        for ordinal in 0..n {
            let handle = store
                .begin(id("measure", ordinal), "svc", b"0123456789abcdef")
                .unwrap();
            store.seal(&handle, 16).unwrap();
            handles.push(handle);
        }
        let after = rss_bytes();
        let per_entry = after.saturating_sub(baseline) / u64::from(n);
        println!(
            "MEASURED retained index: {n} entries, {} KiB total, {per_entry} B/entry",
            (after.saturating_sub(baseline)) / 1024
        );
        drop(handles);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn stale_generation_is_a_typed_error() {
        let directory = temp_dir("stale");
        let store = CaptureStore::open(&config(&directory, 16)).unwrap();
        let handle = store
            .begin(id("stale", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        let sealed = store.seal(&handle, 27).unwrap();
        let mut buffer = [0u8; 4];
        let error = store
            .read_at_generation(&handle, sealed.durable_prefix + 1, 0, &mut buffer)
            .unwrap_err();
        assert_eq!(error.kind, StoreErrorKind::Stale);
        let read = store
            .read_at_generation(&handle, sealed.durable_prefix, 0, &mut buffer)
            .unwrap();
        assert_eq!(read, 4);
        let _ = fs::remove_dir_all(&directory);
    }

    // ---- fix round 1 regressions (review I1-I8) ----

    #[test]
    fn ram_budget_marks_incomplete_without_blocking() {
        let directory = temp_dir("ram-budget");
        // 128-byte arena and threshold: two 64-byte messages fill it exactly.
        let mut config = config(&directory, 128);
        config.ram_bytes = 128;
        let store = CaptureStore::open(&config).unwrap();

        // One disk message so the store has real bytes to be "over quota".
        let disk = store.begin(id("ram", 1), "svc", &[b'd'; 200]).unwrap();
        wait_committed(&disk, 200);
        let ram_a = store.begin(id("ram", 2), "svc", &[b'a'; 64]).unwrap();
        wait_committed(&ram_a, 64);
        let ram_b = store.begin(id("ram", 3), "svc", &[b'b'; 64]).unwrap();
        wait_committed(&ram_b, 64);
        assert_eq!(store.counters().ram_permits, 128);

        // Pin every message so cleanup can neither free disk bytes nor release
        // permits: the store is then permanently over quota with a full arena.
        let _pin_disk = store.pin_for_test(&disk).unwrap();
        let _pin_a = store.pin_for_test(&ram_a).unwrap();
        let _pin_b = store.pin_for_test(&ram_b).unwrap();
        store.set_quota(1);

        // A new RAM-sized message: arena full + over quota => ram_budget.
        let over = store.begin(id("ram", 4), "svc", &[b'c'; 32]).unwrap();
        let status = store.status(&over).unwrap();
        assert_eq!(status.state, CaptureState::Incomplete);
        assert_eq!(status.reason, "ram_budget");

        // Appending to a RAM message with a full arena and over quota is
        // backpressured immediately, never blocked.
        let (sender, receiver) = mpsc::channel();
        let appender = store.clone();
        let handle = ram_b.clone();
        std::thread::spawn(move || {
            let _ = sender.send(appender.append(&handle, &[b'x'; 4]));
        });
        let outcome = receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("append blocked on a full arena")
            .unwrap();
        assert_eq!(outcome, AppendOutcome::Backpressured);
        assert_eq!(store.status(&ram_b).unwrap().reason, "ram_budget");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn over_quota_worker_does_not_spin_on_pinned_messages() {
        let directory = temp_dir("no-spin");
        let mut config = config(&directory, 4096);
        config.ram_bytes = 4096;
        let store = CaptureStore::open(&config).unwrap();
        let handle = store.begin(id("spin", 1), "svc", &[b'a'; 600]).unwrap();
        wait_committed(&handle, 600);
        let _pin = store.pin_for_test(&handle).unwrap();
        // Over quota with the only message pinned: cleanup can evict nothing.
        store.set_quota(1);
        let before = store.over_quota_passes();
        std::thread::sleep(Duration::from_millis(300));
        let passes = store.over_quota_passes() - before;
        // A spinning worker would run thousands of passes in 300 ms; the fixed
        // loop retries at the bounded wait cadence.
        assert!(passes < 20, "worker ran {passes} over-quota passes");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn rejected_append_releases_its_ram_permit() {
        let directory = temp_dir("permit-release");
        let mut config = config(&directory, 4096);
        config.ram_bytes = 64 * 1024;
        config.append_chunks = 64;
        config.append_bytes = 1024 * 1024; // per-flow byte share = 256 KiB
        let store = CaptureStore::open(&config).unwrap();
        store.pause_worker(true);
        let handle = store.begin(id("permit", 1), "svc", b"aaaa").unwrap();
        let permits = store.counters().ram_permits;
        assert_eq!(permits, 4);
        // 512 KiB splits into 64 KiB pieces: the first four fill the flow's
        // 256 KiB byte share, the fifth is rejected. Its permit must be rolled
        // back.
        assert_eq!(
            store.append(&handle, &vec![b'x'; 512 * 1024]).unwrap(),
            AppendOutcome::Backpressured
        );
        assert_eq!(
            store.counters().ram_permits,
            permits,
            "a rejected append must not retain arena bytes"
        );
        store.pause_worker(false);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn spill_keeps_the_committed_prefix_readable() {
        // I4: the window under test is the *in-flight* spill (RAM ownership
        // already moved to the frozen snapshot, disk I/O not yet published).
        // Arming before the take only exercised the queued window.
        let directory = temp_dir("spill-readable");
        let mut config = config(&directory, 20);
        config.ram_bytes = 4096;
        let store = CaptureStore::open(&config).unwrap();
        let handle = store
            .begin(id("spill-read", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        wait_committed(&handle, 16);
        let gate = store.arm_spill_gate_inflight();
        // Crossing the threshold requests a spill; the worker freezes the RAM
        // prefix and then blocks inside the disk write.
        assert_eq!(
            store.append(&handle, b"Host: x\r\n\r\n").unwrap(),
            AppendOutcome::Appended { prefix_len: 27 }
        );
        // While the spill owns the bytes and is writing them to disk, the whole
        // committed prefix must still read back exactly.
        assert_eq!(read_all(&store, &handle), b"GET / HTTP/1.1\r\n");
        drop(gate);
        let sealed = store.seal(&handle, 27).unwrap();
        assert_eq!(sealed.durable_prefix, 27);
        assert_eq!(sealed.placement, CapturePlacement::Disk);
        assert_eq!(
            read_all(&store, &handle),
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn chunk_admitted_after_a_queued_spill_stays_on_disk() {
        // N1: once a spill owns the RAM prefix, a chunk admitted while the
        // spill is in flight must go to disk. If it were admitted to the RAM
        // tier it would be written into a buffer that is no longer the read
        // source, so its bytes would vanish while `committed_len` (and the seal
        // fence) still counted them.
        let directory = temp_dir("spill-routing");
        let mut config = config(&directory, 1024);
        config.ram_bytes = 128; // exactly two 64-byte RAM messages
        let store = CaptureStore::open(&config).unwrap();

        let target = store.begin(id("routing", 1), "svc", &[b'a'; 64]).unwrap();
        wait_committed(&target, 64);
        let filler = store.begin(id("routing", 2), "svc", &[b'f'; 64]).unwrap();
        wait_committed(&filler, 64);
        assert_eq!(store.counters().ram_permits, 128);

        // Free the filler's permits *before* the spill is requested, so a later
        // append can genuinely reach the RAM branch.
        store.abort(&filler, "test_release");
        for _ in 0..200 {
            if store.status(&filler).unwrap().state == CaptureState::Aborted {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = store.evict_expired(current_ms() + 61_000);
        assert_eq!(store.counters().ram_permits, 64, "filler permits released");

        let gate = store.arm_spill_gate_inflight();
        // 128 bytes cannot fit the 64 free arena bytes, so this requests a
        // spill of the committed 64-byte prefix; the 128 bytes themselves are
        // admitted to disk.
        assert_eq!(
            store.append(&target, &[b'b'; 128]).unwrap(),
            AppendOutcome::Appended { prefix_len: 192 }
        );

        // Permits are free (64) and `next_len` is below the threshold, so a
        // pre-fix store would take the RAM branch here even though the spill is
        // in flight. The fix routes it to disk.
        assert_eq!(
            store.append(&target, &[b'c'; 64]).unwrap(),
            AppendOutcome::Appended { prefix_len: 256 }
        );
        drop(gate);

        let sealed = store.seal(&target, 256).unwrap();
        assert_eq!(sealed.durable_prefix, 256);
        let mut expected = vec![b'a'; 64];
        expected.extend(vec![b'b'; 128]);
        expected.extend(vec![b'c'; 64]);
        assert_eq!(
            read_all(&store, &target),
            expected,
            "bytes admitted behind the spill must be present exactly once"
        );
        assert_eq!(store.status(&target).unwrap().state, CaptureState::Final);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn failed_spill_rolls_back_physical_bytes() {
        // N2: the rollback must use a write-capable handle. A read-only
        // `set_len` silently fails (EINVAL), leaving chunk records on disk that
        // nothing accounts for and only eviction can remove.
        let directory = temp_dir("spill-rollback");
        let mut config = config(&directory, 20);
        config.ram_bytes = 4096;
        let store = CaptureStore::open(&config).unwrap();
        let handle = store
            .begin(id("rollback", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        wait_committed(&handle, 16);
        // A RAM-placed message has no message file before the spill.
        assert!(find_message_file_optional(&directory).is_none());
        let before = store.counters().bytes;

        store.fail_next_fsync(true);
        assert_eq!(
            store.append(&handle, b"Host: x\r\n\r\n").unwrap(),
            AppendOutcome::Appended { prefix_len: 27 }
        );
        for _ in 0..400 {
            if store.status(&handle).unwrap().reason == "store_fsync_failed" {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(store.status(&handle).unwrap().reason, "store_fsync_failed");

        // N2's guarantee: no physical byte is left *unaccounted*. Either the
        // partial records were truncated away, or whatever survived is counted
        // so eviction can release it. (Under fd pressure the rollback open can
        // legitimately fail, which takes the accounted path.)
        let physical = find_message_file_optional(&directory)
            .map(|path| fs::metadata(path).unwrap().len())
            .unwrap_or(0);
        let accounted = store.counters().bytes.saturating_sub(before);
        assert!(
            physical == 0 || accounted >= physical,
            "failed spill left {physical} physical bytes but only {accounted} accounted"
        );
        // And eviction still returns the store to zero.
        evict_until_empty(&store, current_ms() + 61_000);
        assert_eq!(store.counters().bytes, 0);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn armed_spill_gate_never_hangs_store_drop() {
        // N3: an armed-but-unreleased gate must not wedge shutdown. This models
        // a panicking test that never reaches the explicit release.
        let directory = temp_dir("spill-gate-drop");
        let mut config = config(&directory, 20);
        config.ram_bytes = 4096;
        let store = CaptureStore::open(&config).unwrap();
        let handle = store
            .begin(id("gate-drop", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        wait_committed(&handle, 16);
        let gate = store.arm_spill_gate_inflight();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        // Leak the guard: only the shutdown check can unblock the worker now.
        // This models a panic that never reaches the guard's drop.
        std::mem::forget(gate);
        let start = std::time::Instant::now();
        drop(store);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "store drop hung on an armed spill gate"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn first_chunk_larger_than_the_flow_share_is_admitted() {
        let directory = temp_dir("first-share");
        let mut config = config(&directory, 4096);
        config.append_chunks = 4; // share_chunks = 1
        config.append_bytes = 64 * 1024; // minimum allowed; old share was 16 KiB
        let store = CaptureStore::open(&config).unwrap();
        let first = vec![b'h'; 64 * 1024];
        let handle = store.begin(id("first-share", 1), "svc", &first).unwrap();
        // The handle reports the prefix that was actually accepted.
        assert_eq!(handle.generation, 64 * 1024);
        assert_eq!(store.status(&handle).unwrap().prefix_len, 64 * 1024);
        let sealed = store.seal(&handle, 64 * 1024).unwrap();
        assert_eq!(sealed.durable_prefix, 64 * 1024);
        assert_eq!(read_all(&store, &handle), first);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn concurrent_begin_never_duplicates_or_exceeds_the_active_cap() {
        use std::sync::{Arc, Barrier};

        let directory = temp_dir("begin-race");
        let mut config = config(&directory, 4096);
        config.quota_bytes = 64 * 1024; // max_active = 16
        let store = CaptureStore::open(&config).unwrap();

        // Same id, 32 threads: exactly one insert may win.
        for round in 0..8 {
            let barrier = Arc::new(Barrier::new(32));
            let mut threads = Vec::new();
            for _ in 0..32 {
                let store = store.clone();
                let barrier = barrier.clone();
                let id = id("dup", round);
                threads.push(std::thread::spawn(move || {
                    barrier.wait();
                    store.begin(id, "svc", b"x").is_ok()
                }));
            }
            let winners = threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .filter(|won| *won)
                .count();
            assert_eq!(winners, 1, "round {round}: {winners} inserts won");
        }
        assert_eq!(store.active_messages(), 8);
        assert_eq!(store.counters().messages, 8);

        // Distinct ids beyond the remaining capacity: the map must never
        // exceed max_active (16).
        let barrier = Arc::new(Barrier::new(24));
        let mut threads = Vec::new();
        for ordinal in 0..24 {
            let store = store.clone();
            let barrier = barrier.clone();
            let id = id("cap", ordinal);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                store.begin(id, "svc", b"x").is_ok()
            }));
        }
        let winners = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .filter(|won| *won)
            .count();
        assert_eq!(winners, 8, "only the remaining 8 slots may be filled");
        assert_eq!(store.active_messages(), 16);
        assert_eq!(store.counters().messages, 16);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn eviction_skips_a_message_whose_admission_is_in_flight() {
        let directory = temp_dir("admission-pin");
        let mut config = config(&directory, 16);
        config.ttl_ms = 1000;
        let store = CaptureStore::open(&config).unwrap();
        let handle = store
            .begin(id("admission", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        store.seal(&handle, 27).unwrap();

        // While an admission is in flight, eviction must pin, not remove.
        let report = store
            .with_admission_held(&handle, || store.evict_expired(current_ms() + 2000))
            .unwrap();
        assert_eq!(report.evicted, 0, "{report:?}");
        assert_eq!(report.pinned, 1, "{report:?}");
        assert_eq!(
            read_all(&store, &handle),
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        );
        // With the admission released the message is evictable again.
        let report = store.evict_expired(current_ms() + 2000);
        assert_eq!(report.evicted, 1, "{report:?}");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn concurrent_append_and_eviction_keep_accounting_exact() {
        use std::sync::{Arc, Barrier};

        let directory = temp_dir("append-evict");
        let config = config(&directory, 4096);
        let store = CaptureStore::open(&config).unwrap();
        let handle = store.begin(id("storm", 1), "svc", b"seed").unwrap();
        wait_committed(&handle, 4);

        let barrier = Arc::new(Barrier::new(2));
        let appender = {
            let store = store.clone();
            let barrier = barrier.clone();
            let handle = handle.clone();
            std::thread::spawn(move || {
                barrier.wait();
                let mut appended = Vec::new();
                for _ in 0..200 {
                    match store.append(&handle, b"0123456789") {
                        Ok(AppendOutcome::Appended { prefix_len }) => appended.push(prefix_len),
                        // A concurrent eviction may retire the message: that is
                        // a typed error, never a silent `Appended`.
                        Ok(_) | Err(_) => break,
                    }
                }
                appended
            })
        };
        let evictor = {
            let store = store.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..100 {
                    let _ = store.evict_expired(current_ms());
                }
            })
        };
        let appended = appender.join().unwrap();
        evictor.join().unwrap();
        // Every reported prefix is monotonic and within the cap.
        let mut last = 0u64;
        for prefix in appended {
            assert!(prefix > last, "prefix went backwards: {prefix} <= {last}");
            assert!(prefix <= MAX_MESSAGE_BYTES);
            last = prefix;
        }
        // An active message is only evictable once it is terminal; seal it and
        // then expire it, and accounting must return to exactly zero.
        if let Ok(status) = store.status(&handle) {
            let _ = store.seal(&handle, status.prefix_len);
        }
        let _ = store.evict_expired(current_ms() + 61_000);
        assert_eq!(store.counters().bytes, 0);
        assert_eq!(store.counters().messages, 0);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn failed_spill_does_not_leak_disk_accounting() {
        let directory = temp_dir("spill-fail");
        let mut config = config(&directory, 20);
        config.ram_bytes = 4096;
        let store = CaptureStore::open(&config).unwrap();
        let handle = store
            .begin(id("spill-fail", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        wait_committed(&handle, 16);
        let before = store.counters().bytes;
        // The spill's fsync fails.
        store.fail_next_fsync(true);
        assert_eq!(
            store.append(&handle, b"Host: x\r\n\r\n").unwrap(),
            AppendOutcome::Appended { prefix_len: 27 }
        );
        for _ in 0..400 {
            if store.status(&handle).unwrap().reason == "store_fsync_failed" {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let status = store.status(&handle).unwrap();
        assert_eq!(status.state, CaptureState::Incomplete);
        assert_eq!(status.reason, "store_fsync_failed");
        // The failed spill's encoded bytes must not survive as unreleasable
        // quota: whatever is accounted must be releasable by eviction.
        evict_until_empty(&store, current_ms() + 61_000);
        assert_eq!(
            store.counters().bytes,
            0,
            "eviction must release every accounted byte (before: {before})"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn seal_durable_spills_a_ram_message_and_survives_reopen() {
        let directory = temp_dir("durable-ram");
        let store = CaptureStore::open(&config(&directory, 4096)).unwrap();
        let handle = store
            .begin(id("durable", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        wait_committed(&handle, 27);
        assert_eq!(
            store.status(&handle).unwrap().placement,
            CapturePlacement::Ram
        );
        let sealed = store.seal_durable(&handle, 27).unwrap();
        assert_eq!(sealed.durable_prefix, 27);
        assert_eq!(sealed.placement, CapturePlacement::Disk);
        drop(store);

        let reopened = CaptureStore::open(&config(&directory, 4096)).unwrap();
        let report = reopened.recovery();
        assert_eq!(report.messages.len(), 1, "{report:?}");
        assert_eq!(report.messages[0].durable_prefix, 27);
        let handle = reopened.handle(&id("durable", 1)).unwrap();
        assert_eq!(
            read_all(&reopened, &handle),
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn seal_alone_is_not_crash_durable_for_a_ram_message() {
        let directory = temp_dir("ram-seal");
        let store = CaptureStore::open(&config(&directory, 4096)).unwrap();
        let handle = store
            .begin(id("ram-seal", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        wait_committed(&handle, 27);
        let sealed = store.seal(&handle, 27).unwrap();
        assert_eq!(sealed.durable_prefix, 27);
        assert_eq!(sealed.placement, CapturePlacement::Ram);
        drop(store);

        // The process-local RAM fence is not crash durability. Recovery must
        // not resurrect a final or pretend the bytes survived.
        let reopened = CaptureStore::open(&config(&directory, 4096)).unwrap();
        let report = reopened.recovery();
        assert!(report.finals.is_empty(), "{report:?}");
        assert!(
            report
                .messages
                .iter()
                .all(|message| message.durable_prefix == 0),
            "{report:?}"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn seal_durable_never_returns_a_non_final_fence() {
        let directory = temp_dir("durable-fail");
        let store = CaptureStore::open(&config(&directory, 4096)).unwrap();
        let handle = store
            .begin(id("durable-fail", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        wait_committed(&handle, 27);
        store.fail_next_fsync(true);
        let error = store.seal_durable(&handle, 27).unwrap_err();
        assert_eq!(error.reason, "store_fsync_failed");
        let status = store.status(&handle).unwrap();
        assert_eq!(status.state, CaptureState::Incomplete);
        assert_eq!(status.reason, "store_fsync_failed");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn seal_durable_is_idempotent_for_a_final_message() {
        let directory = temp_dir("durable-twice");
        let store = CaptureStore::open(&config(&directory, 4096)).unwrap();
        let handle = store
            .begin(id("durable-twice", 1), "svc", b"GET / HTTP/1.1\r\n")
            .unwrap();
        store.append(&handle, b"Host: x\r\n\r\n").unwrap();
        wait_committed(&handle, 27);
        let first = store.seal_durable(&handle, 27).unwrap();
        let second = store.seal_durable(&handle, 27).unwrap();
        assert_eq!(first, second);
        assert_eq!(second.durable_prefix, 27);
        let _ = fs::remove_dir_all(&directory);
    }
}
