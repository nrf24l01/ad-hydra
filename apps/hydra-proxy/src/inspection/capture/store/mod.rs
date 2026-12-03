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
pub(crate) use message::{MessageState, release_active_slot, write_message_meta};

use super::append::{CleanupWaiter, Job, Queue, SealWaiter};
use crate::inspection::capture::store::format::{
    MAX_CHUNK_DATA, PersistedFinalContext, PersistedStartLine, flow_dir_name, message_stem, now_ms,
    safe_directory,
};
use crate::inspection::capture::store::ram::RamArena;
use hydra_domain::capture::{
    CaptureMessageId, CapturePlacement, CaptureState, MAX_MESSAGE_BYTES, RAM_MESSAGE_THRESHOLD,
};
use hydra_protocol_runtime::http_stream::{BodyFraming, ParseCompletion, StartLine};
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
/// Default append-queue chunk slots.
///
/// D1: the relay admits one piece per read, so an unpaced upload can queue
/// pieces faster than the worker drains them. The byte budget (`append_bytes`,
/// 8 MiB) bounds memory; the *count* bound only limits in-flight pieces, so a
/// larger count costs no memory. 4096 slots (1024 per flow with the 1/4 fair
/// share) was measured to keep ordinary 256 KiB–2 MiB uploads intact, where 256
/// truncated them. It is a finite bound: a sustained burst beyond it still
/// degrades explicitly (`append_queue_full`), which is the documented overload
/// behaviour rather than silent loss.
pub const DEFAULT_APPEND_CHUNKS: usize = 4096;
pub const DEFAULT_APPEND_BYTES: u64 = 8 * 1024 * 1024;
/// Fsync a long message at this interval.
pub(crate) const SYNC_INTERVAL_BYTES: u64 = 4 * 1024 * 1024;
/// Bounded victims per cleanup pass.
pub(crate) const MAX_EVICTIONS_PER_PASS: usize = 256;
/// Hard cap on *simultaneously active* (non-terminal) messages. This is the
/// admission budget and the open-file-descriptor bound: a terminal message
/// releases its slot immediately and, if disk-placed, closes its file handle.
pub(crate) const MAX_ACTIVE_MESSAGES: u64 = 512;
/// **Measured** resident cost of one retained index entry.
///
/// Measured on this codebase (Linux x86_64, release, `--test-threads=1`), as the
/// RSS slope of a store holding only terminal RAM-tier messages:
///
/// | entries | index RSS | bytes/entry |
/// | --- | --- | --- |
/// | 8,192 | 14,288 KiB | 1,786 |
/// | 16,384 | 28,320 KiB | 1,770 |
/// | 32,768 | 56,264 KiB | 1,758 |
///
/// The slope is 1,746-1,786 B; `2 KiB` is used for planning headroom. An entry
/// is an `Arc<MessageState>` (key, flow id, service id, stem, two paths, seven
/// atomics, two mutexes, `MsgCore` with three vectors and two options) plus its
/// `HashMap` slot and its creation-ordered `BTreeSet` key.
pub(crate) const RETAINED_ENTRY_BYTES: u64 = 2 * 1024;

/// Index memory reserved for the retained cache, as a fraction of the byte
/// quota, clamped to a floor and a hard ceiling.
///
/// The quota is the operator's statement of how much raw traffic to keep, so
/// retention scales with it. The ceiling is what keeps that honest on a
/// 2 vCPU / 2 GiB box: 128 MiB of index at the measured 2 KiB/entry is 65,536
/// entries, which is ~113 MiB of real RSS (measured 1.76 KiB/entry). Measured
/// proxy peaks are 141-184 MiB and Core ~160 MiB, so the worst case stays under
/// the 500 MiB combined target.
pub(crate) const RETAINED_INDEX_MIN_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const RETAINED_INDEX_MAX_BYTES: u64 = 128 * 1024 * 1024;
/// A retained index of `quota / 8` bytes.
pub(crate) const RETAINED_INDEX_QUOTA_DIVISOR: u64 = 8;

/// Floor/ceiling on the derived retained-message count.
///
/// The floor is the historical 8,192, which keeps the minimum legal quota
/// (32 MiB) behaving exactly as before. The ceiling is
/// `RETAINED_INDEX_MAX_BYTES / RETAINED_ENTRY_BYTES`.
pub(crate) const MIN_RETAINED_MESSAGES: u64 = 8192;
pub(crate) const MAX_RETAINED_MESSAGES: u64 = RETAINED_INDEX_MAX_BYTES / RETAINED_ENTRY_BYTES;

#[derive(Clone, Debug)]
pub struct CaptureStoreConfig {
    pub path: PathBuf,
    pub quota_bytes: u64,
    pub ttl_ms: u64,
    pub ram_bytes: u64,
    pub ram_threshold: u64,
    pub append_chunks: usize,
    pub append_bytes: u64,
    /// Test-only: pin the derived retained-message cap. Recovery reads the cap
    /// during `open`, before a post-open override could be applied, so tests
    /// that need a small index bound set it here.
    #[cfg(test)]
    pub(crate) retained_cap: Option<usize>,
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
            #[cfg(test)]
            retained_cap: None,
        }
    }

    /// Structural validation used by the store itself. Product ranges (for
    /// example the 32 MiB minimum quota) are enforced by the proxy config.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(!self.path.as_os_str().is_empty(), "capture store path");
        // Structural bounds only. Product ranges (for example the 32 MiB quota
        // floor and the 1 MiB arena floor) live in `CaptureConfig`, the only
        // production entry point. These hard maxima are never stricter than the
        // config, so a config that loads can always open the store.
        anyhow::ensure!(
            self.quota_bytes > 0 && self.quota_bytes <= 2 * 1024 * 1024 * 1024,
            "capture store quota"
        );
        anyhow::ensure!(
            (1..=24 * 60 * 60 * 1000).contains(&self.ttl_ms),
            "capture store ttl"
        );
        anyhow::ensure!(
            self.ram_bytes > 0 && self.ram_bytes <= 1024 * 1024 * 1024,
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

/// Why the store refused to admit (or stopped admitting) a message.
///
/// These are bounded, per-reason counters: a zero-length captured message is
/// always explained by exactly one of them, so an operator can see *why*
/// admission failed instead of only observing an empty prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalReason {
    /// The byte quota is full and no terminal victim could be reclaimed.
    ByteQuota,
    /// All active admission slots are held by messages that are still in flight.
    ActiveCap,
    /// The retained index is at its hard ceiling and every entry is pinned.
    IndexFull,
    /// The message hit the 8 MiB per-message cap.
    MessageCap,
    /// The append queue (chunk count / byte budget / per-flow share) is full.
    AppendQueue,
    /// The RAM arena has no permits left and the message cannot spill.
    ArenaBudget,
    /// A chunk was admitted partially and the remainder was refused.
    Backpressure,
}

impl RefusalReason {
    pub const COUNT: usize = 7;

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ByteQuota => "byte_quota",
            Self::ActiveCap => "active_cap",
            Self::IndexFull => "index_full",
            Self::MessageCap => "message_cap",
            Self::AppendQueue => "append_queue",
            Self::ArenaBudget => "arena_budget",
            Self::Backpressure => "backpressure",
        }
    }

    pub(crate) fn index(self) -> usize {
        match self {
            Self::ByteQuota => 0,
            Self::ActiveCap => 1,
            Self::IndexFull => 2,
            Self::MessageCap => 3,
            Self::AppendQueue => 4,
            Self::ArenaBudget => 5,
            Self::Backpressure => 6,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CaptureStoreCounters {
    pub bytes: u64,
    pub messages: u64,
    pub evicted: u64,
    pub ram_permits: u64,
    pub fsync_failures: u64,
    pub append_backpressure: u64,
    /// Refusals per [`RefusalReason`], indexed by [`RefusalReason::index`].
    pub refused: [u64; RefusalReason::COUNT],
    /// Reclamation performed inline on the admission path (evict-to-admit).
    pub inline_evicted: u64,
}

impl CaptureStoreCounters {
    /// Refusals recorded for one reason. Only tests read individual reasons today; the status
    /// path reports the array, so this accessor stays test-only instead of being dead in release.
    #[cfg(test)]
    pub fn refused_for(&self, reason: RefusalReason) -> u64 {
        self.refused[reason.index()]
    }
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
    /// Parse context that produced the persisted final. `None` on older
    /// sidecars, in which case the recovered final cannot be reproduced and
    /// must not reuse the persisted identity for a different state.
    pub context: Option<FinalParseContext>,
}

/// L1 + completion context that produced a successful final pass.
///
/// Persisted with the final `event_id`/`revision` so a restart republishes the
/// same result. Two pieces cannot be re-derived from the raw bytes: a
/// close-delimited body needs `CleanEof`, and a bodyless `HEAD` response needs
/// the L1 `BodyFraming::None` hint. Deriving hints from bytes alone silently
/// downgrades those finals to `incomplete` under their own final identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalParseContext {
    pub start: StartLine,
    pub framing: BodyFraming,
    pub completion: ParseCompletion,
}

impl FinalParseContext {
    pub(crate) fn to_persisted(&self) -> PersistedFinalContext {
        PersistedFinalContext {
            start: PersistedStartLine {
                method: self.start.method.clone(),
                target: self.start.target.clone(),
                version: self.start.version.clone(),
                status: self.start.status,
                reason: self.start.reason.clone(),
                message_type: self.start.message_type.to_owned(),
            },
            framing: framing_label(self.framing).to_owned(),
            completion: self.completion.as_str().to_owned(),
        }
    }

    pub(crate) fn from_persisted(persisted: &PersistedFinalContext) -> Option<Self> {
        Some(Self {
            start: StartLine {
                method: persisted.start.method.clone(),
                target: persisted.start.target.clone(),
                version: persisted.start.version.clone(),
                status: persisted.start.status,
                reason: persisted.start.reason.clone(),
                message_type: message_type_static(&persisted.start.message_type),
            },
            framing: framing_from_label(&persisted.framing)?,
            completion: completion_from_label(&persisted.completion)?,
        })
    }
}

fn framing_label(framing: BodyFraming) -> &'static str {
    match framing {
        BodyFraming::None => "none",
        BodyFraming::Fixed => "fixed",
        BodyFraming::Chunked => "chunked",
        BodyFraming::CloseDelimited => "close_delimited",
    }
}

fn framing_from_label(label: &str) -> Option<BodyFraming> {
    match label {
        "none" => Some(BodyFraming::None),
        "fixed" => Some(BodyFraming::Fixed),
        "chunked" => Some(BodyFraming::Chunked),
        "close_delimited" => Some(BodyFraming::CloseDelimited),
        _ => None,
    }
}

fn completion_from_label(label: &str) -> Option<ParseCompletion> {
    match label {
        "open" => Some(ParseCompletion::Open),
        "clean_eof" => Some(ParseCompletion::CleanEof),
        "aborted" => Some(ParseCompletion::Aborted),
        _ => None,
    }
}

/// `StartLine::message_type` is a `&'static str`; persist only the known values.
fn message_type_static(value: &str) -> &'static str {
    match value {
        "request" => "request",
        "response" => "response",
        "informational" => "informational",
        _ => "",
    }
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
    /// Retained cache index size (active + retained terminal messages).
    pub(crate) active: AtomicU64,
    /// Simultaneously *active* (non-terminal) messages. Bounded by
    /// `active_cap()`; released when a message becomes terminal.
    pub(crate) active_slots: AtomicU64,
    /// A background index-pressure pass is queued or in flight, so rejected
    /// admissions coalesce instead of enqueuing one cleanup job each.
    pub(crate) pressure_pending: AtomicBool,
    /// Monotonic creation order; breaks `created_ms` ties so eviction is
    /// deterministically oldest-first.
    pub(crate) next_seq: AtomicU64,
    pub(crate) evicted: AtomicU64,
    /// Inline (admission-path) evictions, a subset of `evicted`.
    pub(crate) inline_evicted: AtomicU64,
    pub(crate) fsync_failures: AtomicU64,
    pub(crate) append_backpressure: AtomicU64,
    /// Refusals per reason, indexed by `RefusalReason::index`.
    pub(crate) refused: [AtomicU64; RefusalReason::COUNT],
    /// Creation-ordered index of tracked messages, so the oldest terminal
    /// unpinned victim can be found in `O(log n)` instead of scanning the map.
    /// Lock order is always `messages` then `evict_order`.
    pub(crate) evict_order: Mutex<std::collections::BTreeSet<(i64, u64, String)>>,
    /// Victims already removed from `messages` whose files the worker must still
    /// unlink. Bounded, drained every worker iteration; keeps filesystem work
    /// off the relay path.
    pub(crate) unlink_queue: Mutex<Vec<Arc<MessageState>>>,
    pub(crate) shutdown: AtomicBool,
    pub(crate) recovery: Mutex<RecoveryReport>,
    #[cfg(test)]
    pub(crate) fail_fsync: AtomicBool,
    #[cfg(test)]
    pub(crate) paused: AtomicBool,
    /// Test-only quota override; `0` means "use the configured quota".
    #[cfg(test)]
    pub(crate) quota_override: AtomicU64,
    #[cfg(test)]
    pub(crate) over_quota_passes: AtomicU64,
    #[cfg(test)]
    pub(crate) pressure_passes: AtomicU64,
    #[cfg(test)]
    pub(crate) spill_gate: super::append::SpillGate,
    /// Test-only: make the next spill rollback unprovable.
    #[cfg(test)]
    pub(crate) fail_rollback: AtomicBool,
    /// Test-only retained-index bound override; `0` means "use the derived cap".
    #[cfg(test)]
    pub(crate) retained_cap_override: AtomicU64,
    /// Test-only: make the next pressure-cleanup enqueue fail, modelling a full
    /// control lane.
    #[cfg(test)]
    pub(crate) fail_pressure_enqueue: AtomicBool,
}

impl StoreInner {
    /// Largest single admission piece. A piece never exceeds the per-flow byte
    /// share, the queue byte bound or one on-disk chunk record, so a single
    /// piece can always be admitted to an otherwise-empty flow slot.
    pub(crate) fn piece_max(&self) -> usize {
        let share = self.queue.share_bytes();
        let bound = share
            .min(self.config.append_bytes)
            .min(MAX_CHUNK_DATA as u64);
        bound.clamp(1, MAX_CHUNK_DATA as u64) as usize
    }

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

    /// Simultaneous *active* (non-terminal) message cap.
    ///
    /// Compatibility note: this is the previous `max_active()` value with
    /// unchanged semantics (quota-derived, clamped to 16..=512). It now bounds
    /// only in-flight messages, because a terminal message releases its slot
    /// immediately. It is still the open-file-descriptor bound.
    pub(crate) fn active_cap(&self) -> usize {
        (self.config.quota_bytes / 4096).clamp(16, MAX_ACTIVE_MESSAGES) as usize
    }

    /// Retained cache index cap (active + retained terminal messages).
    ///
    /// Derived from the configured byte quota so retention scales with it:
    ///
    /// ```text
    /// index_budget = clamp(quota_bytes / 8, 16 MiB, 128 MiB)
    /// count        = clamp(index_budget / RETAINED_ENTRY_BYTES, 8192, 65536)
    /// ```
    ///
    /// | quota | index budget | entries | worst-case index RSS |
    /// | --- | --- | --- | --- |
    /// | 32 MiB | 16 MiB (floor) | 8,192 | 14 MiB |
    /// | 128 MiB | 16 MiB (floor) | 8,192 | 14 MiB |
    /// | 256 MiB | 32 MiB | 16,384 | 28 MiB |
    /// | 512 MiB | 64 MiB | 32,768 | 56 MiB |
    /// | 1 GiB | 128 MiB | 65,536 | 113 MiB |
    /// | 2 GiB | 128 MiB (ceiling) | 65,536 | 113 MiB |
    ///
    /// Above ~1 GiB the ceiling binds before the byte quota, so the part of the
    /// quota beyond roughly `65,536 x average message size` is advisory: it
    /// cannot be retained without exceeding the measured index memory budget.
    ///
    /// Always at least `active_cap()`, so every active message always fits.
    pub(crate) fn retained_cap(&self) -> usize {
        #[cfg(test)]
        {
            if let Some(pinned) = self.config.retained_cap {
                return pinned.max(self.active_cap());
            }
            let override_cap = self.retained_cap_override.load(Ordering::Relaxed);
            if override_cap > 0 {
                return (override_cap.max(self.active_cap() as u64)) as usize;
            }
        }
        let index_budget = (self.config.quota_bytes / RETAINED_INDEX_QUOTA_DIVISOR)
            .clamp(RETAINED_INDEX_MIN_BYTES, RETAINED_INDEX_MAX_BYTES);
        let derived = (index_budget / RETAINED_ENTRY_BYTES)
            .clamp(MIN_RETAINED_MESSAGES, MAX_RETAINED_MESSAGES);
        derived.max(self.active_cap() as u64) as usize
    }

    /// Record one refusal so a zero-length message always has a visible cause.
    pub(crate) fn refuse(&self, reason: RefusalReason) {
        self.refused[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    /// Add a message to the creation-ordered eviction index.
    /// Caller holds the `messages` lock (lock order: messages -> evict_order).
    pub(crate) fn order_insert(&self, message: &MessageState) {
        self.evict_order
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((message.created_ms, message.created_seq, message.key.clone()));
    }

    /// Remove a message from the eviction index (idempotent).
    pub(crate) fn order_remove(&self, message: &MessageState) {
        self.evict_order
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(message.created_ms, message.created_seq, message.key.clone()));
    }

    /// Exact bytes currently accounted on disk. Reservations are not counted:
    /// in-flight chunks are bounded by the append queue budget, and the worker
    /// accounts the real encoded size when it writes.
    /// Absolute retained-index ceiling: the soft cap plus one full batch of
    /// active admissions. Bounded and finite, but high enough that ordinary
    /// admission is never rejected while the worker reclaims in the background.
    pub(crate) fn retained_hard_ceiling(&self) -> usize {
        self.retained_cap()
            .saturating_add(MAX_ACTIVE_MESSAGES as usize)
    }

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
        // The per-flow byte share is at least one full chunk record, so a single
        // 64 KiB piece is never rejected by the share itself, and it is capped
        // at the whole queue budget so it can never exceed the configured bound.
        //
        // Known limitation (N7, documented rather than silent): at the minimum
        // `append_bytes` (64 KiB) the share equals the whole queue, so one flow
        // may momentarily occupy 100% of the queue byte budget. It stays
        // bounded because `share_chunks` is at least 1 (one chunk per flow) and
        // the total queue is still `append_bytes`. Making the share a strict
        // fraction at that extreme would require splitting a single chunk into
        // more pieces than `append_chunks` allows, i.e. a queue/limit product
        // change; deferred with this note.
        let share_bytes = (config.append_bytes / 4)
            .max(MAX_CHUNK_DATA as u64)
            .min(config.append_bytes);
        let queue = Queue::new(
            config.append_chunks,
            config.append_bytes,
            (config.append_chunks / 4).max(1),
            share_bytes,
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
            active_slots: AtomicU64::new(0),
            pressure_pending: AtomicBool::new(false),
            next_seq: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
            inline_evicted: AtomicU64::new(0),
            fsync_failures: AtomicU64::new(0),
            append_backpressure: AtomicU64::new(0),
            refused: std::array::from_fn(|_| AtomicU64::new(0)),
            evict_order: Mutex::new(std::collections::BTreeSet::new()),
            unlink_queue: Mutex::new(Vec::new()),
            shutdown: AtomicBool::new(false),
            recovery: Mutex::new(RecoveryReport::default()),
            #[cfg(test)]
            fail_fsync: AtomicBool::new(false),
            #[cfg(test)]
            paused: AtomicBool::new(false),
            #[cfg(test)]
            quota_override: AtomicU64::new(0),
            #[cfg(test)]
            over_quota_passes: AtomicU64::new(0),
            #[cfg(test)]
            pressure_passes: AtomicU64::new(0),
            #[cfg(test)]
            spill_gate: super::append::SpillGate::new(),
            #[cfg(test)]
            fail_rollback: AtomicBool::new(false),
            #[cfg(test)]
            retained_cap_override: AtomicU64::new(0),
            #[cfg(test)]
            fail_pressure_enqueue: AtomicBool::new(false),
        });
        let report = recovery::recover(&inner)?;
        *inner.recovery.lock().unwrap_or_else(|e| e.into_inner()) = report;
        let worker = super::append::spawn(inner.clone())?;
        Ok(Arc::new(Self {
            inner,
            worker: Mutex::new(Some(worker)),
        }))
    }

    /// Admit a new message. Never waits for disk, fsync or a worker permit, and
    /// never performs filesystem work on the caller's thread: the flow
    /// directory and message file are created by the store worker.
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
        let first_len = (first.len() as u64).min(MAX_MESSAGE_BYTES);
        // Placement is decided per admitted piece; the arena permit is acquired
        // there, once, so a chunk is never accounted twice.
        let placement = if first_len <= self.inner.config.ram_threshold {
            CapturePlacement::Ram
        } else {
            if self.inner.over_quota() {
                let _ = self.enqueue(Job::Cleanup {
                    now_ms: now_ms(),
                    waiter: None,
                    pressure: false,
                });
                self.inner.refuse(RefusalReason::ByteQuota);
                return Err(StoreError::new(StoreErrorKind::Quota, "store_quota"));
            }
            CapturePlacement::Disk
        };

        let directory = self.inner.epoch_dir.join(flow_dir_name(&id.flow_id));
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
        // Hold the message's admission lock across insert + first admission so
        // eviction cannot observe a half-admitted message, and so the duplicate
        // and cap checks are atomic with the insert.
        let admission = message.admission.lock().unwrap_or_else(|e| e.into_inner());
        let mut request_pressure = false;
        let mut hard_full = false;
        let mut inline_victims: Vec<Arc<MessageState>> = Vec::new();
        {
            let mut messages = self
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
            // Two independent bounds:
            //  - active slots bound *simultaneous* in-flight messages. They are
            //    released when a message becomes terminal, so a full set of
            //    pinned active messages is an explicit, temporary rejection that
            //    recovers as soon as they finish.
            //  - the retained index bound caps retained terminal messages. When
            //    it is reached the worker reclaims the oldest terminal, unpinned
            //    messages in the background; capture never stops permanently.
            if self.inner.active_slots.load(Ordering::Acquire) >= self.inner.active_cap() as u64 {
                self.inner.refuse(RefusalReason::ActiveCap);
                return Err(StoreError::new(
                    StoreErrorKind::Quota,
                    "active_session_limit",
                ));
            }
            if messages.len() >= self.inner.retained_cap() {
                // Evict-to-admit: free the slot on the admission path by
                // dropping the oldest terminal, unpinned messages. This is
                // bounded (one per admission in steady state), does no
                // filesystem work here (the worker unlinks the victims), and is
                // the reason a full retained index must never refuse admission
                // while the byte quota still has room.
                let want = messages.len() + 1 - self.inner.retained_cap();
                let reclaimed = super::append::evict_for_admission(
                    &self.inner,
                    &mut messages,
                    want,
                    &mut inline_victims,
                );
                // Ask the worker for a broader pass too (TTL / byte quota /
                // entries the inline scan could not reach), coalesced so a
                // burst cannot enqueue one job each.
                request_pressure = self
                    .inner
                    .pressure_pending
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok();
                let _ = reclaimed;
                hard_full = messages.len() >= self.inner.retained_cap();
            }
            if !hard_full {
                messages.insert(key.clone(), message.clone());
                self.inner.order_insert(&message);
                self.inner.active.fetch_add(1, Ordering::AcqRel);
                self.inner.active_slots.fetch_add(1, Ordering::AcqRel);
            }
        }
        // Enqueue the pressure pass before any early return, so a coalesced
        // request is never stranded with its pending marker set.
        if request_pressure
            && self
                .enqueue(Job::Cleanup {
                    now_ms: now_ms(),
                    waiter: None,
                    pressure: true,
                })
                .is_err()
        {
            // The pass never reached the worker (e.g. a full control lane while
            // the worker is stalled). Clear the latch so the next admission can
            // retry; otherwise no pressure pass ever runs again and the index
            // climbs to the hard ceiling, which is the permanent-stop class.
            self.inner.pressure_pending.store(false, Ordering::Release);
        }
        if !inline_victims.is_empty() {
            self.queue_unlinks(inline_victims);
        }
        if hard_full {
            // Every retained entry is still pinned/active, so nothing can be
            // reclaimed: an explicit, temporary rejection that recovers as soon
            // as messages terminate. Never permanent.
            self.inner.refuse(RefusalReason::IndexFull);
            return Err(StoreError::new(
                StoreErrorKind::Quota,
                "retained_index_full",
            ));
        }
        if let Err(error) = self.enqueue(Job::Meta {
            message: message.clone(),
        }) {
            tracing::warn!(%error, "capture store metadata admission");
        }
        if first_len > 0 && message.status().state != CaptureState::Incomplete {
            let mut offset = 0usize;
            while offset < first_len as usize {
                let end = (offset + self.inner.piece_max()).min(first_len as usize);
                if !self.admit_piece(&message, &first[offset..end]) {
                    message.mark_broken("append_queue_full");
                    self.inner
                        .append_backpressure
                        .fetch_add(1, Ordering::Relaxed);
                    self.inner.refuse(RefusalReason::AppendQueue);
                    release_active_slot(&self.inner, &message);
                    break;
                }
                offset = end;
            }
        }
        if first_len < first.len() as u64 {
            message.mark_broken(RefusalReason::MessageCap.as_str());
            self.inner.refuse(RefusalReason::MessageCap);
            release_active_slot(&self.inner, &message);
        }
        // The handle reports the prefix that was actually accepted, never the
        // caller's raw first-chunk length.
        let generation = message.admitted_len.load(Ordering::Acquire);
        let placement = message
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .placement;
        drop(admission);

        Ok(MessageHandle {
            store_id: self.inner.store_id.clone(),
            id,
            placement,
            generation,
            inner: self.inner.clone(),
        })
    }

    /// Admit a raw chunk. The bytes are copied into the bounded queue; no disk
    /// I/O and no fsync happen on the caller's thread.
    pub fn append(
        &self,
        handle: &MessageHandle,
        chunk: &[u8],
    ) -> Result<AppendOutcome, StoreError> {
        let outcome = self.append_inner(handle, chunk)?;
        if outcome == AppendOutcome::Backpressured {
            self.inner.refuse(RefusalReason::Backpressure);
        }
        Ok(outcome)
    }

    fn append_inner(
        &self,
        handle: &MessageHandle,
        chunk: &[u8],
    ) -> Result<AppendOutcome, StoreError> {
        let message = self.inner.message(handle)?;
        let _admission = message.admission.lock().unwrap_or_else(|e| e.into_inner());
        if message.evicted.load(Ordering::Acquire) {
            return Err(StoreError::new(StoreErrorKind::Evicted, "store_evicted"));
        }
        if self.inner.shutdown.load(Ordering::Acquire) {
            return Err(StoreError::new(StoreErrorKind::Closed, "store_closed"));
        }
        {
            let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(reason) = core.broken {
                if reason == RefusalReason::MessageCap.as_str() {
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
            message.mark_broken(RefusalReason::MessageCap.as_str());
            self.inner.refuse(RefusalReason::MessageCap);
            release_active_slot(&self.inner, &message);
            return Ok(AppendOutcome::OverCap {
                prefix_len: admitted,
            });
        }
        let over_cap = allowed < chunk.len() as u64;

        // Split at admission so a chunk larger than the per-flow share (or the
        // queue byte bound) is never rejected outright, and so only admitted
        // bytes are copied.
        let mut offset = 0usize;
        while offset < allowed as usize {
            let end = (offset + self.inner.piece_max()).min(allowed as usize);
            if !self.admit_piece(&message, &chunk[offset..end]) {
                message.mark_broken("append_queue_full");
                self.inner
                    .append_backpressure
                    .fetch_add(1, Ordering::Relaxed);
                self.inner.refuse(RefusalReason::AppendQueue);
                release_active_slot(&self.inner, &message);
                return Ok(AppendOutcome::Backpressured);
            }
            offset = end;
        }
        let prefix_len = message.admitted_len.load(Ordering::Acquire);
        if over_cap {
            message.mark_broken(RefusalReason::MessageCap.as_str());
            self.inner.refuse(RefusalReason::MessageCap);
            release_active_slot(&self.inner, &message);
            return Ok(AppendOutcome::OverCap { prefix_len });
        }
        Ok(AppendOutcome::Appended { prefix_len })
    }

    /// Admit one bounded piece. The caller holds `message.admission`, so the
    /// placement/permit/enqueue sequence is atomic for this message. Returns
    /// `false` when the piece was not admitted; the caller marks the message
    /// incomplete, so this never fails with an unclassified error.
    fn admit_piece(&self, message: &Arc<MessageState>, piece: &[u8]) -> bool {
        if piece.is_empty() {
            return true;
        }
        let (placement, spilling) = {
            let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            if core.stopped || core.broken.is_some() {
                return false;
            }
            (core.placement, core.spilling)
        };
        let admitted = message.admitted_len.load(Ordering::Relaxed);
        let allowed = piece.len() as u64;
        // Routing is decided here, once, under the message's admission lock.
        // Once a spill owns the RAM prefix, every later chunk is disk-routed:
        // a RAM chunk behind the spill would be written into a buffer that is
        // no longer the read source, silently dropping bytes that the seal
        // fence still counts.
        let mut to_ram = placement == CapturePlacement::Ram && !spilling;
        let mut permit = None;
        if to_ram {
            let next_len = admitted.saturating_add(allowed);
            if next_len <= self.inner.config.ram_threshold {
                match self.inner.arena.try_acquire(allowed) {
                    Some(acquired) => permit = Some(acquired),
                    None => {
                        // RAM is full: spill the committed prefix and continue
                        // on disk. Placement stays `Ram` until the spill commits.
                        if !self.request_spill(message) {
                            return false;
                        }
                        to_ram = false;
                    }
                }
            } else if !self.request_spill(message) {
                return false;
            } else {
                to_ram = false;
            }
        } else if self.inner.over_quota() {
            if self.inner.has_evictable() {
                let _ = self.enqueue(Job::Cleanup {
                    now_ms: now_ms(),
                    waiter: None,
                    pressure: false,
                });
            } else {
                message.mark_broken("store_quota");
                self.inner
                    .append_backpressure
                    .fetch_add(1, Ordering::Relaxed);
                self.inner.refuse(RefusalReason::ByteQuota);
                return false;
            }
        }

        // Attach the permit before the worker can see the chunk, and roll it
        // back if admission fails: a rejected append must not hold arena bytes.
        let held_permit = permit.is_some();
        if let Some(permit) = permit {
            message
                .core
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .permits
                .push(permit);
        }
        let data = piece.to_vec();
        if self
            .enqueue(Job::Chunk {
                message: message.clone(),
                data,
                to_ram,
            })
            .is_err()
        {
            if held_permit {
                message
                    .core
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .permits
                    .pop();
            }
            return false;
        }
        message.admitted_len.fetch_add(allowed, Ordering::AcqRel);
        true
    }

    /// Ask the worker to move the committed RAM prefix to disk. Placement is
    /// left as `Ram` so the prefix stays readable until the spill commits.
    fn request_spill(&self, message: &Arc<MessageState>) -> bool {
        if self.inner.over_quota() {
            message.mark_broken("ram_budget");
            self.inner
                .append_backpressure
                .fetch_add(1, Ordering::Relaxed);
            self.inner.refuse(RefusalReason::ArenaBudget);
            return false;
        }
        {
            let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            let committed = message.committed_len.load(Ordering::Acquire);
            let admitted = message.admitted_len.load(Ordering::Acquire);
            if core.ram.is_empty() && committed == admitted {
                // Every admitted byte is already committed and none is in RAM:
                // there is nothing to spill, so place the message on disk
                // directly. A queued RAM chunk (`committed < admitted`) must
                // instead run before the spill, so it takes the job path.
                core.placement = CapturePlacement::Disk;
                core.spilling = false;
                return true;
            }
            core.spilling = true;
        }
        if self
            .enqueue(Job::Spill {
                message: message.clone(),
            })
            .is_err()
        {
            message
                .core
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .spilling = false;
            message.mark_broken("append_queue_full");
            self.inner
                .append_backpressure
                .fetch_add(1, Ordering::Relaxed);
            self.inner.refuse(RefusalReason::AppendQueue);
            return false;
        }
        true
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
    #[allow(dead_code)] // Generation-pinned reads: the store tests in `append.rs` exercise this; the current body-fetch reader uses `read_at`.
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
    ///
    /// `seal` holds the message's admission lock while it snapshots the
    /// admitted length, so it is serialized with `append` and can never observe
    /// a stale prefix and report a false `store_tail_lost`.
    #[allow(dead_code)] // Non-durable seal: the store tests in `append.rs` exercise it; production seals through `seal_durable`.
    pub fn seal(
        &self,
        handle: &MessageHandle,
        final_len: u64,
    ) -> Result<SealedMessage, StoreError> {
        let message = self.inner.message(handle)?;
        let _admission = message.admission.lock().unwrap_or_else(|e| e.into_inner());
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

    /// Resolve a handle for an admitted message without performing I/O.
    ///
    /// Task 5 workers read immutable generations through this handle; a message
    /// that was evicted is a typed error, never a silent empty read.
    pub fn handle(&self, id: &CaptureMessageId) -> Result<MessageHandle, StoreError> {
        let message = self
            .inner
            .messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id.as_string())
            .cloned()
            .ok_or_else(|| StoreError::new(StoreErrorKind::Evicted, "store_evicted"))?;
        let (placement, generation) = {
            let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            (core.placement, message.admitted_len.load(Ordering::Acquire))
        };
        Ok(MessageHandle {
            store_id: self.inner.store_id.clone(),
            id: id.clone(),
            placement,
            generation,
            inner: self.inner.clone(),
        })
    }

    /// The prefix length actually admitted for this message, as a single atomic
    /// read.
    ///
    /// [`CaptureStore::append`] can return [`AppendOutcome::Backpressured`]
    /// **after** admitting part of the chunk (it splits a chunk into bounded
    /// pieces and stops at the first rejected piece). Callers that build a
    /// `body_ref`/`prefix_len` from this value therefore report what the store
    /// really accepted instead of understating it with `0` or the raw
    /// `first.len()`.
    ///
    /// This performs no disk I/O and takes no per-message `core` lock: it uses
    /// the same handle validation as [`CaptureStore::status`] (store identity
    /// plus eviction) and then loads `admitted_len`. A message that was evicted
    /// is a typed [`StoreErrorKind::Evicted`], never a silent `0`.
    pub fn admitted_prefix(&self, handle: &MessageHandle) -> Result<u64, StoreError> {
        let message = self.inner.message(handle)?;
        Ok(message.admitted_len.load(Ordering::Acquire))
    }

    /// Flush and fence a message for publication.
    ///
    /// Unlike [`CaptureStore::seal`], a RAM-placed message is first spilled to
    /// the disk tier and fsynced. `seal` alone only fences the process-local RAM
    /// arena: its `durable_prefix` is not crash-durable. Task 5 final jobs use
    /// this method so a published `final` is backed by stable bytes.
    pub fn seal_durable(
        &self,
        handle: &MessageHandle,
        final_len: u64,
    ) -> Result<SealedMessage, StoreError> {
        let message = self.inner.message(handle)?;
        let _admission = message.admission.lock().unwrap_or_else(|e| e.into_inner());
        {
            let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            // Only a disk-backed Final is already crash-durable. A RAM Final
            // came from the process-local `seal` fence and must still spill.
            if core.state == CaptureState::Final && core.placement == CapturePlacement::Disk {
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
        self.enqueue(Job::SealDurable {
            message: message.clone(),
            final_len,
            waiter: waiter.clone(),
        })?;
        let sealed = waiter.wait()?;
        // The worker may have sealed a message whose bytes were not durable
        // (fsync failure, backpressure, cap). Never hand back a durable-looking
        // prefix for a non-Final message.
        let status = self.status(handle)?;
        if status.state != CaptureState::Final {
            return Err(StoreError::new(
                StoreErrorKind::Incomplete,
                if status.reason.is_empty() {
                    "store_fsync_failed"
                } else {
                    status.reason
                },
            ));
        }
        Ok(sealed)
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
                pressure: false,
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
            refused: std::array::from_fn(|index| self.inner.refused[index].load(Ordering::Relaxed)),
            inline_evicted: self.inner.inline_evicted.load(Ordering::Relaxed),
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

    /// Persist the final `event_id`/`revision` **and the parse context that
    /// produced them**. Task 5 calls this before publishing; recovery
    /// republishes the same pair idempotently.
    ///
    /// The persisted revision is authoritative: a lower revision is refused
    /// rather than overwriting a durable checkpoint (a revision regression
    /// would make the republished final look stale at Core).
    pub fn record_final_checkpoint(
        &self,
        handle: &MessageHandle,
        event_id: &str,
        revision: u64,
        context: &FinalParseContext,
    ) -> Result<(), StoreError> {
        let message = self.inner.message(handle)?;
        let _admission = message.admission.lock().unwrap_or_else(|e| e.into_inner());
        if event_id.is_empty() {
            return Err(StoreError::new(StoreErrorKind::Invalid, "empty_event_id"));
        }
        {
            let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(persisted) = core.final_revision
                && revision < persisted
            {
                return Err(StoreError::new(
                    StoreErrorKind::Stale,
                    "checkpoint_revision_regression",
                ));
            }
        }
        let waiter = Arc::new(SealWaiter::default());
        self.enqueue(Job::Checkpoint {
            message: message.clone(),
            event_id: event_id.to_owned(),
            revision,
            context: context.to_persisted(),
            waiter: waiter.clone(),
        })?;
        waiter.wait().map(|_| ())
    }

    /// Hand already-removed victims to the worker for unlinking. Never does
    /// filesystem work on the caller's thread.
    pub(crate) fn queue_unlinks(&self, victims: Vec<Arc<MessageState>>) {
        if victims.is_empty() {
            return;
        }
        let mut queue = self
            .inner
            .unlink_queue
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let room = super::append::MAX_UNLINK_PENDING.saturating_sub(queue.len());
        queue.extend(victims.into_iter().take(room));
        drop(queue);
        self.inner.queue.notify();
    }

    fn enqueue(&self, job: Job) -> Result<(), StoreError> {
        #[cfg(test)]
        if matches!(&job, Job::Cleanup { pressure: true, .. })
            && self
                .inner
                .fail_pressure_enqueue
                .swap(false, Ordering::AcqRel)
        {
            return Err(StoreError::new(
                StoreErrorKind::Incomplete,
                "append_queue_full",
            ));
        }
        if self.inner.shutdown.load(Ordering::Acquire) {
            return Err(StoreError::new(StoreErrorKind::Closed, "store_closed"));
        }
        let pending = job.message().cloned();
        if let Some(message) = &pending {
            if message.evicted.load(Ordering::Acquire) {
                return Err(StoreError::new(StoreErrorKind::Evicted, "store_evicted"));
            }
            message.pending.fetch_add(1, Ordering::AcqRel);
        }
        match self.inner.queue.enqueue(job) {
            // The job was merged into a queued chunk: it will be processed as
            // part of that job, so its own pending count must be released now.
            Ok(true) => {
                if let Some(message) = &pending {
                    message.pending.fetch_sub(1, Ordering::AcqRel);
                }
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(_) => {
                if let Some(message) = &pending {
                    message.pending.fetch_sub(1, Ordering::AcqRel);
                }
                Err(StoreError::new(
                    StoreErrorKind::Incomplete,
                    "append_queue_full",
                ))
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn fail_next_fsync(&self, fail: bool) {
        self.inner.fail_fsync.store(fail, Ordering::Release);
    }

    /// Test hook: make the next spill rollback unprovable, modelling a
    /// truncate that cannot be verified.
    #[cfg(test)]
    pub(crate) fn fail_next_rollback(&self, fail: bool) {
        self.inner.fail_rollback.store(fail, Ordering::Release);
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
            self.inner.queue.notify();
        }
    }

    /// Test hook: run `f` while holding the message's admission lock, so
    /// eviction must treat an in-flight admission as in use.
    #[cfg(test)]
    pub(crate) fn with_admission_held<R>(
        &self,
        handle: &MessageHandle,
        f: impl FnOnce() -> R,
    ) -> Result<R, StoreError> {
        let message = self.inner.message(handle)?;
        let _guard = message.admission.lock().unwrap_or_else(|e| e.into_inner());
        Ok(f())
    }

    /// Test hook: park the worker inside the spill *after* the RAM prefix has
    /// moved into the frozen snapshot and before the disk write is published.
    /// The returned guard releases the gate on drop, so a panicking test cannot
    /// wedge shutdown.
    #[cfg(test)]
    pub(crate) fn arm_spill_gate_inflight(&self) -> super::append::SpillGateGuard<'_> {
        self.inner.spill_gate.arm_inflight()
    }

    /// The number of messages currently holding an active admission slot.
    #[allow(dead_code)] // Admission-slot gauge: the store tests assert slot release after terminal/eviction.
    pub fn active_slots(&self) -> u64 {
        self.inner.active_slots.load(Ordering::Acquire)
    }

    /// Test hook: make the next pressure-cleanup enqueue fail once.
    #[cfg(test)]
    pub(crate) fn fail_pressure_enqueue_for_test(&self, fail: bool) {
        self.inner
            .fail_pressure_enqueue
            .store(fail, Ordering::Release);
    }

    /// Test hook: is a pressure pass currently latched?
    #[cfg(test)]
    pub(crate) fn pressure_pending_for_test(&self) -> bool {
        self.inner.pressure_pending.load(Ordering::Acquire)
    }

    /// Test hook: the retained index cap.
    #[cfg(test)]
    pub(crate) fn retained_cap_for_test(&self) -> usize {
        self.inner.retained_cap()
    }

    /// Test hook: the active admission cap.
    #[cfg(test)]
    pub(crate) fn active_cap_for_test(&self) -> usize {
        self.inner.active_cap()
    }

    /// Test hook: the absolute retained-index ceiling.
    #[cfg(test)]
    pub(crate) fn retained_hard_ceiling_for_test(&self) -> usize {
        self.inner.retained_hard_ceiling()
    }

    /// Test hook: bound the retained cache index without changing the quota.
    #[cfg(test)]
    pub(crate) fn set_retained_cap_for_test(&self, cap: usize) {
        self.inner
            .retained_cap_override
            .store(cap as u64, Ordering::Release);
    }

    /// Test hook: number of over-quota cleanup passes the worker ran.
    #[cfg(test)]
    pub(crate) fn over_quota_passes(&self) -> u64 {
        self.inner.over_quota_passes.load(Ordering::Relaxed)
    }

    /// Test hook: number of retained-index pressure passes the worker ran.
    #[cfg(test)]
    pub(crate) fn pressure_passes(&self) -> u64 {
        self.inner.pressure_passes.load(Ordering::Relaxed)
    }

    /// Test hook: number of tracked messages.
    #[cfg(test)]
    pub(crate) fn active_messages(&self) -> usize {
        self.inner
            .messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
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
