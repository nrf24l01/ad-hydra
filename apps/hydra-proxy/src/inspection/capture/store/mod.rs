//! Bounded capture store: raw HTTP message bytes with a permit-budgeted RAM
//! tier and a crash-safe disk tier.
//!
//! The store is observational. It never parses, never changes relay bytes and
//! never waits for disk on the relay path: `begin`/`append` only admit work to
//! a bounded, fair queue; one dedicated worker owns file writes, fsync,
//! metadata replacement and cleanup. Readers use immutable prefix snapshots.

mod crc;
pub(crate) mod disk;
pub(crate) mod format;
mod message;
mod ram;
mod read;
mod recovery;

pub use message::MessageHandle;
pub(crate) use message::{MessageState, write_message_meta};

use super::append::{CleanupWaiter, Job, Queue, SealWaiter};
use crate::inspection::capture::store::format::{
    flow_dir_name, message_stem, now_ms, safe_directory,
};
use crate::inspection::capture::store::ram::RamArena;
use hydra_domain::capture::{
    CaptureMessageId, CapturePlacement, CaptureState, MAX_MESSAGE_BYTES, RAM_MESSAGE_THRESHOLD,
};
use std::{
    collections::HashMap,
    fmt,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::JoinHandle,
};

pub const DEFAULT_QUOTA_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_TTL_MS: u64 = 60 * 60 * 1000;
pub const DEFAULT_RAM_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_APPEND_CHUNKS: usize = 256;
pub const DEFAULT_APPEND_BYTES: u64 = 8 * 1024 * 1024;
/// Fsync a long message at this interval.
pub(crate) const SYNC_INTERVAL_BYTES: u64 = 4 * 1024 * 1024;
/// Bounded victims per cleanup pass.
pub(crate) const MAX_EVICTIONS_PER_PASS: usize = 256;
/// Hard cap on concurrently tracked messages; bounds open file descriptors.
pub(crate) const MAX_ACTIVE_MESSAGES: u64 = 512;

#[derive(Clone, Debug)]
pub struct CaptureStoreConfig {
    pub path: PathBuf,
    pub quota_bytes: u64,
    pub ttl_ms: u64,
    pub ram_bytes: u64,
    pub ram_threshold: u64,
    pub append_chunks: usize,
    pub append_bytes: u64,
}

impl CaptureStoreConfig {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            quota_bytes: DEFAULT_QUOTA_BYTES,
            ttl_ms: DEFAULT_TTL_MS,
            ram_bytes: DEFAULT_RAM_BYTES,
            ram_threshold: RAM_MESSAGE_THRESHOLD,
            append_chunks: DEFAULT_APPEND_CHUNKS,
            append_bytes: DEFAULT_APPEND_BYTES,
        }
    }

    /// Structural validation used by the store itself. Product ranges (for
    /// example the 32 MiB minimum quota) are enforced by the proxy config.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.path.as_os_str().is_empty(), "capture store path");
        anyhow::ensure!(
            self.quota_bytes > 0 && self.quota_bytes <= 2 * 1024 * 1024 * 1024,
            "capture store quota"
        );
        anyhow::ensure!(
            (1..=24 * 60 * 60 * 1000).contains(&self.ttl_ms),
            "capture store ttl"
        );
        anyhow::ensure!(
            self.ram_bytes > 0 && self.ram_bytes <= 512 * 1024 * 1024,
            "capture store ram budget"
        );
        anyhow::ensure!(
            self.ram_threshold > 0 && self.ram_threshold <= MAX_MESSAGE_BYTES,
            "capture store ram threshold"
        );
        anyhow::ensure!(
            (1..=4096).contains(&self.append_chunks),
            "capture append chunk bound"
        );
        anyhow::ensure!(
            self.append_bytes > 0 && self.append_bytes <= 64 * 1024 * 1024,
            "capture append byte bound"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppendOutcome {
    Appended { prefix_len: u64 },
    OverCap { prefix_len: u64 },
    Backpressured,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealedMessage {
    pub durable_prefix: u64,
    pub placement: CapturePlacement,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreErrorKind {
    Io,
    Quota,
    Evicted,
    Stale,
    Incomplete,
    FsyncFailed,
    Unavailable,
    Closed,
    Invalid,
}

impl StoreErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::Quota => "quota",
            Self::Evicted => "evicted",
            Self::Stale => "stale",
            Self::Incomplete => "incomplete",
            Self::FsyncFailed => "fsync_failed",
            Self::Unavailable => "unavailable",
            Self::Closed => "closed",
            Self::Invalid => "invalid",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreError {
    pub kind: StoreErrorKind,
    pub reason: &'static str,
}

impl StoreError {
    pub(crate) fn new(kind: StoreErrorKind, reason: &'static str) -> Self {
        Self { kind, reason }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "capture store {}: {}",
            self.kind.as_str(),
            self.reason
        )
    }
}

impl std::error::Error for StoreError {}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CaptureStoreCounters {
    pub bytes: u64,
    pub messages: u64,
    pub evicted: u64,
    pub ram_permits: u64,
    pub fsync_failures: u64,
    pub append_backpressure: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EvictionReport {
    pub evicted: u64,
    pub expired: u64,
    pub bytes: u64,
    pub pinned: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MessageStatus {
    pub state: CaptureState,
    pub reason: &'static str,
    pub prefix_len: u64,
    pub durable_prefix: u64,
    pub placement: CapturePlacement,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveredMessage {
    pub id: CaptureMessageId,
    pub service_id: String,
    pub placement: CapturePlacement,
    pub durable_prefix: u64,
    pub reason: Option<&'static str>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveredFinal {
    pub id: CaptureMessageId,
    pub event_id: String,
    pub revision: u64,
    pub durable_prefix: u64,
}

#[derive(Clone, Debug, Default)]
pub struct RecoveryReport {
    /// Largest durable prefix observed for a single recovered message.
    pub prefix_len: u64,
    /// Reason of the first degraded message, if any.
    pub reason: Option<&'static str>,
    pub scanned: u64,
    pub recovered: u64,
    pub tail_lost: u64,
    pub unavailable: u64,
    pub truncated: bool,
    pub messages: Vec<RecoveredMessage>,
    /// Finals persisted before a crash. Task 5 republishes these exact values.
    pub finals: Vec<RecoveredFinal>,
}

pub(crate) struct StoreInner {
    pub(crate) config: CaptureStoreConfig,
    pub(crate) store_id: String,
    pub(crate) epoch_dir: PathBuf,
    pub(crate) messages: Mutex<HashMap<String, Arc<MessageState>>>,
    pub(crate) arena: Arc<RamArena>,
    pub(crate) queue: Arc<Queue>,
    pub(crate) disk_bytes: AtomicU64,
    pub(crate) active: AtomicU64,
    /// Monotonic creation order; breaks `created_ms` ties so eviction is
    /// deterministically oldest-first.
    pub(crate) next_seq: AtomicU64,
    pub(crate) evicted: AtomicU64,
    pub(crate) fsync_failures: AtomicU64,
    pub(crate) append_backpressure: AtomicU64,
    pub(crate) shutdown: AtomicBool,
    pub(crate) recovery: Mutex<RecoveryReport>,
    #[cfg(test)]
    pub(crate) fail_fsync: AtomicBool,
    #[cfg(test)]
    pub(crate) paused: AtomicBool,
    /// Test-only quota override; `0` means "use the configured quota".
    #[cfg(test)]
    pub(crate) quota_override: AtomicU64,
}

impl StoreInner {
    pub(crate) fn quota_bytes(&self) -> u64 {
        #[cfg(test)]
        {
            let override_bytes = self.quota_override.load(Ordering::Relaxed);
            if override_bytes > 0 {
                return override_bytes;
            }
        }
        self.config.quota_bytes
    }

    /// Concurrent message cap. One disk message holds one open file, so this
    /// is also the store's file-descriptor bound.
    pub(crate) fn max_active(&self) -> usize {
        (self.config.quota_bytes / 4096).clamp(16, MAX_ACTIVE_MESSAGES) as usize
    }

    /// Exact bytes currently accounted on disk. Reservations are not counted:
    /// in-flight chunks are bounded by the append queue budget, and the worker
    /// accounts the real encoded size when it writes.
    pub(crate) fn over_quota(&self) -> bool {
        self.disk_bytes.load(Ordering::Relaxed) >= self.quota_bytes()
    }

    pub(crate) fn release_disk(&self, bytes: u64) {
        let mut current = self.disk_bytes.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_sub(bytes);
            match self.disk_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }

    pub(crate) fn has_evictable(&self) -> bool {
        let messages = self.messages.lock().unwrap_or_else(|e| e.into_inner());
        messages
            .values()
            .any(|message| message.is_terminal() && message.pending.load(Ordering::Relaxed) == 0)
    }

    pub(crate) fn message(&self, handle: &MessageHandle) -> Result<Arc<MessageState>, StoreError> {
        if handle.store_id != self.store_id {
            return Err(StoreError::new(StoreErrorKind::Stale, "store_id_mismatch"));
        }
        self.messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&handle.id.as_string())
            .cloned()
            .ok_or_else(|| StoreError::new(StoreErrorKind::Evicted, "store_evicted"))
    }
}

pub struct CaptureStore {
    inner: Arc<StoreInner>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl CaptureStore {
    /// Open the store, recover its durable state and start the single worker.
    pub fn open(config: &CaptureStoreConfig) -> anyhow::Result<Arc<Self>> {
        config.validate()?;
        safe_directory(&config.path)?;
        let canonical = config
            .path
            .canonicalize()
            .map_err(|error| anyhow::anyhow!("capture store path: {error}"))?;
        let state = format::load_or_create_state(&canonical, &canonical.display().to_string())?;
        let epoch_dir = canonical.join(&state.epoch);
        safe_directory(&epoch_dir)?;
        let store_id = format::hash_name(&format!("{}:{}", state.canonical_path, state.epoch), 32);
        let queue = Queue::new(
            config.append_chunks,
            config.append_bytes,
            config.append_chunks.max(4) / 4,
            config.append_bytes.max(4) / 4,
        );
        let inner = Arc::new(StoreInner {
            config: config.clone(),
            store_id,
            epoch_dir,
            messages: Mutex::new(HashMap::new()),
            arena: RamArena::new(config.ram_bytes),
            queue,
            disk_bytes: AtomicU64::new(0),
            active: AtomicU64::new(0),
            next_seq: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
            fsync_failures: AtomicU64::new(0),
            append_backpressure: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            recovery: Mutex::new(RecoveryReport::default()),
            #[cfg(test)]
            fail_fsync: AtomicBool::new(false),
            #[cfg(test)]
            paused: AtomicBool::new(false),
            #[cfg(test)]
            quota_override: AtomicU64::new(0),
        });
        let report = recovery::recover(&inner)?;
        *inner.recovery.lock().unwrap_or_else(|e| e.into_inner()) = report;
        let worker = super::append::spawn(inner.clone())?;
        Ok(Arc::new(Self {
            inner,
            worker: Mutex::new(Some(worker)),
        }))
    }

    /// Admit a new message. Never waits for disk, fsync or a worker permit.
    pub fn begin(
        &self,
        id: CaptureMessageId,
        service_id: &str,
        first: &[u8],
    ) -> Result<MessageHandle, StoreError> {
        if self.inner.shutdown.load(Ordering::Acquire) {
            return Err(StoreError::new(StoreErrorKind::Closed, "store_closed"));
        }
        let key = id.as_string();
        {
            let messages = self
                .inner
                .messages
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if messages.contains_key(&key) {
                return Err(StoreError::new(
                    StoreErrorKind::Stale,
                    "duplicate_message_id",
                ));
            }
            if messages.len() >= self.inner.max_active() {
                return Err(StoreError::new(
                    StoreErrorKind::Quota,
                    "active_session_limit",
                ));
            }
        }

        let first_len = (first.len() as u64).min(MAX_MESSAGE_BYTES);
        let wants_ram = first_len <= self.inner.config.ram_threshold;
        let mut placement = if wants_ram {
            CapturePlacement::Ram
        } else {
            CapturePlacement::Disk
        };
        let mut permits = Vec::new();
        if wants_ram {
            match self.inner.arena.try_acquire(first_len) {
                Some(permit) => permits.push(permit),
                None => {
                    // RAM is full: spill this message to disk when quota allows.
                    if !self.inner.over_quota() {
                        placement = CapturePlacement::Disk;
                    } else {
                        placement = CapturePlacement::Ram;
                    }
                }
            }
        } else if self.inner.over_quota() {
            let _ = self.enqueue(Job::Cleanup {
                now_ms: now_ms(),
                waiter: None,
            });
            return Err(StoreError::new(StoreErrorKind::Quota, "store_quota"));
        }

        let directory = self.inner.epoch_dir.join(flow_dir_name(&id.flow_id));
        if let Err(error) = safe_directory(&directory) {
            tracing::warn!(%error, "capture store flow directory");
            return Err(StoreError::new(StoreErrorKind::Io, "store_directory"));
        }
        let stem = message_stem(&id);
        let message = Arc::new(MessageState::new(
            id.clone(),
            service_id.to_owned(),
            stem,
            directory,
            now_ms(),
            self.inner.next_seq.fetch_add(1, Ordering::AcqRel),
            placement,
            CaptureState::Started,
            "",
        ));
        {
            let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            core.permits = permits;
            if first_len > 0 && placement == CapturePlacement::Ram && core.permits.is_empty() {
                core.broken = Some("ram_budget");
                core.state = CaptureState::Incomplete;
                core.reason = "ram_budget";
            }
        }
        self.inner
            .messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone(), message.clone());
        self.inner.active.fetch_add(1, Ordering::AcqRel);

        let handle = MessageHandle {
            store_id: self.inner.store_id.clone(),
            id,
            placement,
            generation: first_len,
            inner: self.inner.clone(),
        };

        if let Err(error) = self.enqueue(Job::Meta {
            message: message.clone(),
        }) {
            tracing::warn!(%error, "capture store metadata admission");
        }
        if first_len > 0 && message.status().state != CaptureState::Incomplete {
            let data = first[..first_len as usize].to_vec();
            match self.enqueue(Job::Chunk {
                message: message.clone(),
                data,
                to_ram: placement == CapturePlacement::Ram,
            }) {
                Ok(()) => {
                    message.admitted_len.store(first_len, Ordering::Release);
                }
                Err(_) => {
                    message.mark_broken("append_queue_full");
                    self.inner
                        .append_backpressure
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        if first_len < first.len() as u64 {
            message.mark_broken("message_cap");
        }
        Ok(handle)
    }

    /// Admit a raw chunk. The bytes are copied into the bounded queue; no disk
    /// I/O and no fsync happen on the caller's thread.
    pub fn append(
        &self,
        handle: &MessageHandle,
        chunk: &[u8],
    ) -> Result<AppendOutcome, StoreError> {
        let message = self.inner.message(handle)?;
        let _admission = message.admission.lock().unwrap_or_else(|e| e.into_inner());
        if self.inner.shutdown.load(Ordering::Acquire) {
            return Err(StoreError::new(StoreErrorKind::Closed, "store_closed"));
        }
        {
            let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(reason) = core.broken {
                if reason == "message_cap" {
                    return Ok(AppendOutcome::OverCap {
                        prefix_len: message.admitted_len.load(Ordering::Relaxed),
                    });
                }
                return Ok(AppendOutcome::Backpressured);
            }
            if core.state == CaptureState::Final || core.state == CaptureState::Aborted {
                return Err(StoreError::new(
                    StoreErrorKind::Incomplete,
                    "store_terminal",
                ));
            }
        }
        let admitted = message.admitted_len.load(Ordering::Relaxed);
        let allowed = (chunk.len() as u64).min(MAX_MESSAGE_BYTES.saturating_sub(admitted));
        if allowed == 0 {
            message.mark_broken("message_cap");
            return Ok(AppendOutcome::OverCap {
                prefix_len: admitted,
            });
        }
        let over_cap = allowed < chunk.len() as u64;

        let placement = message
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .placement;
        // Admission target for this chunk. Spilling the RAM prefix flips it to
        // disk; the chunk must then land after the spilled prefix, never back
        // in the RAM buffer.
        let mut to_ram = placement == CapturePlacement::Ram;
        if placement == CapturePlacement::Ram {
            let next_len = admitted.saturating_add(allowed);
            if next_len <= self.inner.config.ram_threshold {
                match self.inner.arena.try_acquire(allowed) {
                    Some(permit) => {
                        message
                            .core
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .permits
                            .push(permit);
                    }
                    None => {
                        // Spill the existing prefix and continue on disk.
                        if self.inner.over_quota() {
                            message.mark_broken("ram_budget");
                            self.inner
                                .append_backpressure
                                .fetch_add(1, Ordering::Relaxed);
                            return Ok(AppendOutcome::Backpressured);
                        }
                        message
                            .core
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .placement = CapturePlacement::Disk;
                        to_ram = false;
                        if self
                            .enqueue(Job::Spill {
                                message: message.clone(),
                            })
                            .is_err()
                        {
                            message.mark_broken("append_queue_full");
                            self.inner
                                .append_backpressure
                                .fetch_add(1, Ordering::Relaxed);
                            return Ok(AppendOutcome::Backpressured);
                        }
                    }
                }
            } else {
                // Crossing the threshold: spill and continue on disk.
                if self.inner.over_quota() {
                    message.mark_broken("ram_budget");
                    self.inner
                        .append_backpressure
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(AppendOutcome::Backpressured);
                }
                message
                    .core
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .placement = CapturePlacement::Disk;
                to_ram = false;
                if self
                    .enqueue(Job::Spill {
                        message: message.clone(),
                    })
                    .is_err()
                {
                    message.mark_broken("append_queue_full");
                    self.inner
                        .append_backpressure
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(AppendOutcome::Backpressured);
                }
            }
        } else if self.inner.over_quota() {
            if self.inner.has_evictable() {
                let _ = self.enqueue(Job::Cleanup {
                    now_ms: now_ms(),
                    waiter: None,
                });
            } else {
                message.mark_broken("store_quota");
                self.inner
                    .append_backpressure
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(AppendOutcome::Backpressured);
            }
        }

        let data = chunk[..allowed as usize].to_vec();
        if self
            .enqueue(Job::Chunk {
                message: message.clone(),
                data,
                to_ram,
            })
            .is_err()
        {
            message.mark_broken("append_queue_full");
            self.inner
                .append_backpressure
                .fetch_add(1, Ordering::Relaxed);
            return Ok(AppendOutcome::Backpressured);
        }
        let prefix_len = message
            .admitted_len
            .fetch_add(allowed, Ordering::AcqRel)
            .saturating_add(allowed);
        if over_cap {
            message.mark_broken("message_cap");
            return Ok(AppendOutcome::OverCap { prefix_len });
        }
        Ok(AppendOutcome::Appended { prefix_len })
    }

    /// Look up a message and pin it against eviction in one critical section.
    fn pinned(
        &self,
        handle: &MessageHandle,
    ) -> Result<(Arc<MessageState>, read::ReaderGuard), StoreError> {
        if handle.store_id != self.inner.store_id {
            return Err(StoreError::new(StoreErrorKind::Stale, "store_id_mismatch"));
        }
        let messages = self
            .inner
            .messages
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let message = messages
            .get(&handle.id.as_string())
            .cloned()
            .ok_or_else(|| StoreError::new(StoreErrorKind::Evicted, "store_evicted"))?;
        let guard = read::pin(message.clone());
        drop(messages);
        Ok((message, guard))
    }

    /// Read an immutable prefix range. Concurrent appends only extend the
    /// prefix, so the returned bytes are stable for the snapshot length.
    pub fn read_at(
        &self,
        handle: &MessageHandle,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StoreError> {
        let (message, _pin) = self.pinned(handle)?;
        read::read_message(&message, offset, buf)
    }

    /// Read a specific published generation. A generation the store no longer
    /// has (evicted, truncated by recovery or never durable) is a typed stale
    /// error, never a silent short read.
    pub fn read_at_generation(
        &self,
        handle: &MessageHandle,
        generation: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StoreError> {
        let (message, _pin) = self.pinned(handle)?;
        if generation > message.durable_prefix.load(Ordering::Acquire) {
            return Err(StoreError::new(
                StoreErrorKind::Stale,
                "store_stale_generation",
            ));
        }
        if offset >= generation {
            return Ok(0);
        }
        let limit = (generation - offset).min(buf.len() as u64) as usize;
        read::read_message(&message, offset, &mut buf[..limit])
    }

    /// Flush and fence a message. `seal` is a terminal/control call: it waits
    /// for the store worker to finish prior chunks and fsync. It is not the
    /// relay hot path.
    pub fn seal(
        &self,
        handle: &MessageHandle,
        final_len: u64,
    ) -> Result<SealedMessage, StoreError> {
        let message = self.inner.message(handle)?;
        {
            let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            if core.state == CaptureState::Final {
                return Ok(SealedMessage {
                    durable_prefix: message.durable_prefix.load(Ordering::Acquire),
                    placement: core.placement,
                });
            }
            if core.state == CaptureState::Aborted {
                return Err(StoreError::new(StoreErrorKind::Incomplete, "store_aborted"));
            }
        }
        let waiter = Arc::new(SealWaiter::default());
        self.enqueue(Job::Seal {
            message: message.clone(),
            final_len,
            waiter: waiter.clone(),
        })?;
        waiter.wait()
    }

    /// Abort a message without making a durability claim. Already admitted
    /// bytes stay readable until TTL/quota eviction.
    pub fn abort(&self, handle: &MessageHandle, reason: &'static str) {
        let Ok(message) = self.inner.message(handle) else {
            return;
        };
        let _ = self.enqueue(Job::Abort { message, reason });
    }

    /// Remove expired terminal messages and enforce the disk quota. Active
    /// messages and messages with a live reader or pending job are pinned.
    pub fn evict_expired(&self, now_ms: i64) -> EvictionReport {
        let waiter = Arc::new(CleanupWaiter::default());
        if self
            .enqueue(Job::Cleanup {
                now_ms,
                waiter: Some(waiter.clone()),
            })
            .is_err()
        {
            return EvictionReport::default();
        }
        waiter.wait()
    }

    pub fn counters(&self) -> CaptureStoreCounters {
        CaptureStoreCounters {
            bytes: self.inner.disk_bytes.load(Ordering::Relaxed),
            messages: self.inner.active.load(Ordering::Relaxed),
            evicted: self.inner.evicted.load(Ordering::Relaxed),
            ram_permits: self.inner.arena.used(),
            fsync_failures: self.inner.fsync_failures.load(Ordering::Relaxed),
            append_backpressure: self.inner.append_backpressure.load(Ordering::Relaxed),
        }
    }

    pub fn recovery(&self) -> RecoveryReport {
        self.inner
            .recovery
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn status(&self, handle: &MessageHandle) -> Result<MessageStatus, StoreError> {
        Ok(self.inner.message(handle)?.status())
    }

    /// Persist the final `event_id`/`revision` checkpoint. Task 5 calls this
    /// before publishing; recovery republishes the same pair idempotently.
    pub fn record_final_checkpoint(
        &self,
        handle: &MessageHandle,
        event_id: &str,
        revision: u64,
    ) -> Result<(), StoreError> {
        let message = self.inner.message(handle)?;
        if event_id.is_empty() {
            return Err(StoreError::new(StoreErrorKind::Invalid, "empty_event_id"));
        }
        let waiter = Arc::new(SealWaiter::default());
        self.enqueue(Job::Checkpoint {
            message,
            event_id: event_id.to_owned(),
            revision,
            waiter: waiter.clone(),
        })?;
        waiter.wait().map(|_| ())
    }

    fn enqueue(&self, job: Job) -> Result<(), StoreError> {
        if self.inner.shutdown.load(Ordering::Acquire) {
            return Err(StoreError::new(StoreErrorKind::Closed, "store_closed"));
        }
        let pending = job.message().cloned();
        if let Some(message) = &pending {
            message.pending.fetch_add(1, Ordering::AcqRel);
        }
        if self.inner.queue.enqueue(job).is_err() {
            if let Some(message) = &pending {
                message.pending.fetch_sub(1, Ordering::AcqRel);
            }
            return Err(StoreError::new(
                StoreErrorKind::Incomplete,
                "append_queue_full",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn fail_next_fsync(&self, fail: bool) {
        self.inner.fail_fsync.store(fail, Ordering::Release);
    }

    /// Test hook: hold a reader pin so eviction must treat the message as
    /// in-use. Production readers take the same pin inside `read_at`.
    #[cfg(test)]
    pub(crate) fn pin_for_test(
        &self,
        handle: &MessageHandle,
    ) -> Result<read::ReaderGuard, StoreError> {
        Ok(self.pinned(handle)?.1)
    }

    #[cfg(test)]
    pub(crate) fn queue_stats(&self) -> (usize, u64) {
        self.inner.queue.stats()
    }

    /// Test hook: lower the effective quota to model pressure without
    /// admitting more bytes than the configured quota allows.
    #[cfg(test)]
    pub(crate) fn set_quota(&self, bytes: u64) {
        self.inner.quota_override.store(bytes, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn pause_worker(&self, paused: bool) {
        self.inner.paused.store(paused, Ordering::Release);
        if !paused {
            self.inner.queue.wake();
        }
    }
}

impl Drop for CaptureStore {
    fn drop(&mut self) {
        self.inner.shutdown.store(true, Ordering::Release);
        self.inner.queue.close();
        if let Some(worker) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = worker.join();
        }
    }
}
