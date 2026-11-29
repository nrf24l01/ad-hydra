//! Per-message capture state owned by the store worker.
//!
//! One [`MessageState`] exists per admitted message. It owns the RAM buffer and
//! its permits (RAM tier) or the open file handle and chunk index (disk tier),
//! plus terminal state, reason and the persisted final checkpoint.

use super::disk::DiskFile;
use super::format::{MessageMeta, now_ms, write_meta_atomic};
use super::ram::RamPermit;
use super::{CapturePlacement, CaptureState, MessageStatus, StoreInner};
use hydra_domain::capture::{CaptureMessageId, MAX_MESSAGE_BYTES};
use std::{
    fmt,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

#[derive(Clone)]
pub struct MessageHandle {
    pub store_id: String,
    pub id: CaptureMessageId,
    pub placement: CapturePlacement,
    pub generation: u64,
    pub(crate) inner: Arc<StoreInner>,
}

impl fmt::Debug for MessageHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MessageHandle")
            .field("store_id", &self.store_id)
            .field("id", &self.id)
            .field("placement", &self.placement)
            .field("generation", &self.generation)
            .finish()
    }
}

impl PartialEq for MessageHandle {
    fn eq(&self, other: &Self) -> bool {
        self.store_id == other.store_id
            && self.id == other.id
            && self.placement == other.placement
            && self.generation == other.generation
    }
}
impl Eq for MessageHandle {}

pub(crate) struct MsgCore {
    pub(crate) placement: CapturePlacement,
    pub(crate) state: CaptureState,
    pub(crate) reason: &'static str,
    pub(crate) broken: Option<&'static str>,
    /// A spill of the RAM prefix is queued or in flight. While set, new bytes
    /// go to the disk tier and `placement` stays `Ram` so the committed prefix
    /// remains readable.
    pub(crate) spilling: bool,
    /// The worker can no longer store this message's bytes (I/O, fsync or chunk
    /// limit). Queued chunks are dropped and the message is never `final`.
    pub(crate) stopped: bool,
    /// Frozen, shared view of the RAM prefix while a spill owns it. This is the
    /// *same* allocation as `ram` (moved into an `Arc`, never copied), so the
    /// prefix stays readable for the whole spill without an extra buffer. While
    /// it is set, `ram` is empty and no new RAM chunk may be admitted.
    pub(crate) spill_view: Option<Arc<Vec<u8>>>,
    pub(crate) ram: Vec<u8>,
    pub(crate) permits: Vec<RamPermit>,
    pub(crate) file: Option<DiskFile>,
    pub(crate) file_len: u64,
    pub(crate) meta_bytes: u64,
    pub(crate) chunk_ends: Vec<u64>,
    pub(crate) last_sync_len: u64,
    pub(crate) updated_ms: i64,
    pub(crate) final_event_id: Option<String>,
    pub(crate) final_revision: Option<u64>,
    /// Parse context that produced the persisted final (see
    /// `FinalParseContext`). Needed to reproduce a close-delimited or
    /// bodyless-`HEAD` final after a restart.
    pub(crate) final_context: Option<super::format::PersistedFinalContext>,
}

pub(crate) struct MessageState {
    pub(crate) key: String,
    pub(crate) id: CaptureMessageId,
    pub(crate) service_id: String,
    pub(crate) stem: String,
    pub(crate) directory: PathBuf,
    pub(crate) message_path: PathBuf,
    pub(crate) created_ms: i64,
    pub(crate) created_seq: u64,
    pub(crate) admitted_len: AtomicU64,
    pub(crate) committed_len: AtomicU64,
    pub(crate) durable_prefix: AtomicU64,
    pub(crate) readers: AtomicUsize,
    pub(crate) pending: AtomicU64,
    /// Set by eviction while it holds the map lock, so an in-flight admission
    /// observes the removal without taking the map lock again.
    pub(crate) evicted: AtomicBool,
    /// True while this message holds an active admission slot. Cleared exactly
    /// once when the message becomes terminal (or is evicted), so the active
    /// budget is released without waiting for retention cleanup.
    pub(crate) active_slot: AtomicBool,
    pub(crate) admission: Mutex<()>,
    pub(crate) core: Mutex<MsgCore>,
}

impl MessageState {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        id: CaptureMessageId,
        service_id: String,
        stem: String,
        directory: PathBuf,
        created_ms: i64,
        created_seq: u64,
        placement: CapturePlacement,
        state: CaptureState,
        reason: &'static str,
    ) -> Self {
        let message_path = directory.join(format!("{stem}.msg"));
        Self {
            key: id.as_string(),
            id,
            service_id,
            stem,
            directory,
            message_path,
            created_ms,
            created_seq,
            admitted_len: AtomicU64::new(0),
            committed_len: AtomicU64::new(0),
            durable_prefix: AtomicU64::new(0),
            readers: AtomicUsize::new(0),
            pending: AtomicU64::new(0),
            evicted: AtomicBool::new(false),
            active_slot: AtomicBool::new(true),
            admission: Mutex::new(()),
            core: Mutex::new(MsgCore {
                placement,
                state,
                reason,
                broken: None,
                spilling: false,
                stopped: false,
                spill_view: None,
                ram: Vec::new(),
                permits: Vec::new(),
                file: None,
                file_len: 0,
                meta_bytes: 0,
                chunk_ends: Vec::new(),
                last_sync_len: 0,
                updated_ms: created_ms,
                final_event_id: None,
                final_revision: None,
                final_context: None,
            }),
        }
    }

    pub(crate) fn status(&self) -> MessageStatus {
        let core = self.core.lock().unwrap_or_else(|e| e.into_inner());
        MessageStatus {
            state: core.state,
            reason: core.reason,
            prefix_len: self.admitted_len.load(Ordering::Relaxed),
            durable_prefix: self.durable_prefix.load(Ordering::Relaxed),
            placement: core.placement,
        }
    }

    pub(crate) fn disk_accounted(&self) -> u64 {
        let core = self.core.lock().unwrap_or_else(|e| e.into_inner());
        core.file_len.saturating_add(core.meta_bytes)
    }

    pub(crate) fn is_terminal(&self) -> bool {
        matches!(
            self.core.lock().unwrap_or_else(|e| e.into_inner()).state,
            CaptureState::Final
                | CaptureState::Aborted
                | CaptureState::Incomplete
                | CaptureState::Opaque
        )
    }

    /// Mark the message incomplete. The **first** failure reason wins: a later
    /// generic label (`append_queue_full`) must never mask the real cause
    /// (`ram_budget`, `message_cap`, `store_fsync_failed`).
    pub(crate) fn mark_broken(&self, reason: &'static str) {
        let mut core = self.core.lock().unwrap_or_else(|e| e.into_inner());
        if core.broken.is_none() {
            core.broken = Some(reason);
            core.reason = reason;
        }
        if !matches!(core.state, CaptureState::Final | CaptureState::Aborted) {
            core.state = CaptureState::Incomplete;
        }
        core.updated_ms = now_ms();
    }

    pub(crate) fn meta(&self) -> MessageMeta {
        let core = self.core.lock().unwrap_or_else(|e| e.into_inner());
        MessageMeta {
            flow_id: self.id.flow_id.clone(),
            message_id: self.key.clone(),
            service_id: self.service_id.clone(),
            direction: self.id.direction.code(),
            ordinal: self.id.ordinal,
            created_ms: self.created_ms,
            updated_ms: core.updated_ms,
            prefix_len: self.admitted_len.load(Ordering::Relaxed),
            max_bytes: MAX_MESSAGE_BYTES,
            placement: core.placement.as_str().to_owned(),
            state: core.state.as_str().to_owned(),
            reason: core.reason.to_owned(),
            generation: self.admitted_len.load(Ordering::Relaxed),
            durable_prefix: self.durable_prefix.load(Ordering::Relaxed),
            final_event_id: core.final_event_id.clone(),
            final_revision: core.final_revision,
            final_context: core.final_context.clone(),
        }
    }
}

/// Release the message's active admission slot once it is terminal (or gone).
///
/// Idempotent: the `active_slot` flag is cleared with a single atomic swap, so
/// concurrent worker/relay paths cannot double-decrement the budget.
pub(crate) fn release_active_slot(inner: &StoreInner, message: &MessageState) {
    // Every terminal transition funnels through here, including the relay-path
    // `mark_broken` calls that never queue a job. Close the admission handle as
    // soon as the message is terminal with nothing still queued, so the store's
    // FD bound follows *active* messages and not the retained index. Idempotent:
    // assigning `None` to an already-closed handle is a no-op.
    let terminal = {
        let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        let terminal = matches!(
            core.state,
            CaptureState::Final
                | CaptureState::Aborted
                | CaptureState::Incomplete
                | CaptureState::Opaque
        );
        if terminal && message.pending.load(Ordering::Acquire) == 0 {
            core.file = None;
        }
        terminal
    };
    if !message.active_slot.load(Ordering::Acquire) {
        return;
    }
    if !terminal && !message.evicted.load(Ordering::Acquire) {
        return;
    }
    if message.active_slot.swap(false, Ordering::AcqRel) {
        // Saturating decrement without the deprecated `fetch_update`: the same
        // compare-exchange loop it runs internally, with the same orderings
        // (AcqRel on success, Relaxed load/failure). This form is stable on
        // every toolchain the crate may be pinned to.
        let mut slots = inner.active_slots.load(Ordering::Relaxed);
        loop {
            let next = slots.saturating_sub(1);
            match inner.active_slots.compare_exchange_weak(
                slots,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => slots = observed,
            }
        }
    }
}

pub(crate) fn write_message_meta(message: &MessageState) -> anyhow::Result<u64> {
    let meta = message.meta();
    let bytes = write_meta_atomic(&message.directory, &message.stem, &meta)?;
    let mut core = message.core.lock().unwrap_or_else(|e| e.into_inner());
    core.meta_bytes = bytes;
    core.updated_ms = now_ms();
    Ok(bytes)
}
