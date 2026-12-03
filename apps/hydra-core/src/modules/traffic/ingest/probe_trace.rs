//! Opt-in, bounded, secret-free stage tracing for the Core side of capture ingest.
//!
//! The Proxy trace says when an event was published to the spool. This says when Core
//! made it durable and when it became readable, so a long publish latency can be split
//! into proxy-side and Core-side portions instead of inferred from global rates.
//!
//! ## Identity
//!
//! A commit can carry several flows *and* several messages of one flow: a request
//! (direction 1) and a response (direction 2), plus further ordinals. A row also carries
//! a `revision` and a `generation` that change as a message is reparsed, so the same
//! prefix length can appear under more than one revision — a non-final milestone and the
//! terminal commit are **not** the same observation.
//!
//! Stages are therefore keyed by the full [`MessageKey`] `(flow_id, direction, ordinal)`
//! and labelled with `generation`, `revision`, `terminal` and `parse_state`. Keying by
//! flow alone would let a response overwrite a request, and labelling by generation alone
//! would let a 32 KiB milestone be mistaken for the terminal row.
//!
//! ## Pin persistence
//!
//! Only a request row carries `http.path` (the framer writes it for
//! `ClientToServer` only), so a request pins its flow and later commits for that flow are
//! traced through the remembered pin. A response committed **before** its request is
//! unidentifiable: it is not traced and not claimed.
//!
//! ## Bounds
//!
//! At most [`MAX_FLOWS`] flows and [`MAX_MESSAGES`] messages per flow. Exhaustion
//! increments `overflowed` and never evicts a message already being traced. Disabled by
//! default; the environment is read once, and the hot path is one cached flag.

use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::Instant;

pub(crate) const MAX_FLOWS: usize = 8;
pub(crate) const MAX_MESSAGES: usize = 4;
pub(crate) const PATH_ENV: &str = "HYDRA_CAPTURE_PROBE_PATH";

/// `(receive, admission)` min/max microsecond bounds for a merged group. Each
/// side is `None` when the target range is not fully tiled by retained
/// observations or an overlapping constituent lacks that bound.
type MergedBounds = (Option<(u64, u64)>, Option<(u64, u64)>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    /// Network receive: the instant the capture stream yielded the batch. A
    /// merged batch carries the min/max of its constituent receives.
    BatchRecv,
    /// The reader finished byte accounting and is handing the batch to the
    /// bounded writer channel. Any mpsc capacity wait lands in
    /// `ChannelAdmit..ChannelDequeue`, still attributed to the queue.
    ChannelAdmit,
    /// The writer took the merged batch off the channel.
    ChannelDequeue,
    /// `commit_durable` entry, before projection.
    PrepareBegin,
    /// Projection finished, before the SQLite transaction opens.
    PrepareDone,
    CommitBegin,
    CommitEnd,
    IndexReady,
}

impl Stage {
    pub(crate) const COUNT: usize = 8;

    pub(crate) fn index(self) -> usize {
        match self {
            Self::BatchRecv => 0,
            Self::ChannelAdmit => 1,
            Self::ChannelDequeue => 2,
            Self::PrepareBegin => 3,
            Self::PrepareDone => 4,
            Self::CommitBegin => 5,
            Self::CommitEnd => 6,
            Self::IndexReady => 7,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::BatchRecv => "core_batch_recv",
            Self::ChannelAdmit => "core_channel_admit",
            Self::ChannelDequeue => "core_channel_dequeue",
            Self::PrepareBegin => "core_prepare_begin",
            Self::PrepareDone => "core_prepare_done",
            Self::CommitBegin => "core_commit_begin",
            Self::CommitEnd => "core_commit_end",
            Self::IndexReady => "core_index_ready",
        }
    }

    pub(crate) const ALL: [Self; Self::COUNT] = [
        Self::BatchRecv,
        Self::ChannelAdmit,
        Self::ChannelDequeue,
        Self::PrepareBegin,
        Self::PrepareDone,
        Self::CommitBegin,
        Self::CommitEnd,
        Self::IndexReady,
    ];
}

/// One fixed-size observation. No owned data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Entry {
    pub(crate) stage: Stage,
    pub(crate) offset_us: u64,
    /// Upper bound when the stage describes a merged group (`offset_us..offset_us_max`).
    /// Equal to `offset_us` for a single observation. Never invented: a missing
    /// bound is an absent stage, not this field.
    pub(crate) offset_us_max: u64,
    /// Events in the committed batch, so per-commit cost reads against batch size.
    pub(crate) events: u32,
    /// Parsed prefix length of this observation.
    pub(crate) generation: u32,
    /// Producer revision. A later revision of the same generation is a different
    /// observation — typically the terminal commit.
    pub(crate) revision: u64,
    /// Whether this row was the terminal one.
    pub(crate) terminal: bool,
}

/// Identity of one traced message, held in the slot table (never in `Entry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MessageKey {
    pub(crate) flow_id: String,
    pub(crate) direction: i32,
    pub(crate) ordinal: u32,
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    entries: [Option<Entry>; Stage::COUNT],
}

impl Default for Slot {
    fn default() -> Self {
        Self {
            entries: [None; Stage::COUNT],
        }
    }
}

/// One delivery as actually observed by the reader, keyed by its exact source
/// epoch and spool sequence range. This is the **only** ground truth for
/// coverage: derived merged/chunk groups can never substitute for a missing
/// constituent. `None` means "not measured" and is never rendered as 0.
#[derive(Clone, Debug, Default)]
struct Observed {
    epoch: String,
    first_seq: u64,
    last_seq: u64,
    recv_min_us: Option<u64>,
    recv_max_us: Option<u64>,
    admit_min_us: Option<u64>,
    admit_max_us: Option<u64>,
}

/// Bounded receive/queue/prepare group, keyed by the exact source epoch and the
/// spool sequence range it covers. A gRPC delivery can carry several events and
/// the writer can merge several deliveries, so the receive instant is a
/// **range** for a merged group, not a per-event fact.
#[derive(Clone, Debug, Default)]
struct Group {
    epoch: String,
    first_seq: u64,
    last_seq: u64,
    recv_min_us: Option<u64>,
    recv_max_us: Option<u64>,
    admit_min_us: Option<u64>,
    admit_max_us: Option<u64>,
    dequeue_us: Option<u64>,
    prepare_begin_us: Option<u64>,
    prepare_done_us: Option<u64>,
}

impl Group {
    /// Containment, not mere overlap: a chunk group must not be selected for a
    /// range it does not fully cover, or its bounds would be presented for
    /// sequences it never saw.
    fn covers(&self, first: u64, last: u64) -> bool {
        self.first_seq <= first && self.last_seq >= last
    }
}

/// Bounded derived-group table. One entry per merged/chunk group; the newest
/// covering group wins, so overflow reports itself instead of silently
/// rewriting an older observation.
const MAX_GROUPS: usize = 64;

/// Bounded delivery-metadata retention.
///
/// Proof for the default configuration: one writer merge can cover
/// `MAX_COALESCE_BATCHES` (64) deliveries; while it commits, the reader can
/// refill the default `queue_batches` (64) and hold one batch in hand, and the
/// writer can hold one pending batch. That is 64 + 64 + 1 + 1 + 1 = 131 live
/// deliveries. 256 retains them with margin. A larger configured queue can
/// exceed this bound; eviction is then counted and the affected bounds become
/// **unknown**, never a partial range presented as exact.
pub(crate) const MAX_OBSERVED: usize = 256;

struct Inner {
    started: Instant,
    prefix: String,
    /// Flows pinned by a request row, so later response commits are traceable.
    pinned: [Option<String>; MAX_FLOWS],
    keys: [Option<MessageKey>; MAX_FLOWS * MAX_MESSAGES],
    slots: [Slot; MAX_FLOWS * MAX_MESSAGES],
    /// Ground-truth deliveries, bounded by `MAX_OBSERVED`.
    observed: Vec<Observed>,
    /// Deliveries dropped from the front when `MAX_OBSERVED` was reached.
    observed_evicted: u64,
    /// Derived merged/chunk groups, bounded by `MAX_GROUPS`.
    groups: Vec<Group>,
    /// Groups dropped from the front when `MAX_GROUPS` was reached.
    group_evicted: u64,
    /// Commits refused because a bound was reached. Reported, never silent.
    overflowed: u64,
    /// Accepted fan-out rows examined (both End and Index stages count).
    rows_seen: u64,
}

pub(crate) struct IngestTrace {
    inner: Option<Mutex<Inner>>,
    flushed: AtomicBool,
}

static GLOBAL: OnceLock<IngestTrace> = OnceLock::new();

fn empty_inner(prefix: String) -> Inner {
    Inner {
        started: Instant::now(),
        prefix,
        pinned: std::array::from_fn(|_| None),
        keys: std::array::from_fn(|_| None),
        slots: [Slot::default(); MAX_FLOWS * MAX_MESSAGES],
        observed: Vec::new(),
        observed_evicted: 0,
        groups: Vec::new(),
        group_evicted: 0,
        overflowed: 0,
        rows_seen: 0,
    }
}

/// What one projected row says about the message it belongs to.
struct RowFacts {
    key: MessageKey,
    generation: u32,
    revision: u64,
    terminal: bool,
}

fn row_facts(row: &serde_json::Value) -> Option<RowFacts> {
    let flow_id = row.get("flow_id")?.as_str()?.to_owned();
    let direction = row.get("direction")?.as_i64()? as i32;
    // The production input is an accepted capture_frame, not a projected DB row.
    // Frames omit ordinal/terminal; message_id still carries the exact key.
    let ordinal = row.get("ordinal").and_then(|v| v.as_u64()).or_else(|| {
        let id = row.get("message_id")?.as_str()?;
        let suffix = id.strip_prefix(&format!("{flow_id}:{direction}:"))?;
        suffix.parse().ok()
    })?;
    let ordinal = u32::try_from(ordinal).ok()?;
    let generation = row
        .get("generation")
        .or_else(|| row.get("capture_generation"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let revision = row
        .get("revision")
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    let terminal = row
        .get("terminal")
        .and_then(|value| value.as_bool())
        .unwrap_or_else(|| {
            matches!(
                row.get("parse_state").and_then(|v| v.as_str()),
                Some("final" | "opaque" | "incomplete" | "aborted")
            )
        });
    Some(RowFacts {
        key: MessageKey {
            flow_id,
            direction,
            ordinal,
        },
        generation,
        revision,
        terminal,
    })
}

/// Newest derived group covering the committed chunk's spool range in `epoch`.
///
/// The published frames do not carry `capture_sequence` (it stays inside the
/// projected row), so the group is selected by the chunk range the transaction
/// actually committed, not by re-reading a field from the frame. The newest
/// group wins because a chunk group is pushed after its merged parent and
/// carries the parent's receive bounds. An unknown (empty) epoch is never
/// matched: two absent epochs must not be treated as the same source epoch.
fn group_for(inner: &Inner, epoch: &str, first: u64, last: u64) -> Option<Group> {
    if epoch.is_empty() || first == 0 || last < first {
        return None;
    }
    inner
        .groups
        .iter()
        .rev()
        .find(|group| group.epoch == epoch && group.covers(first, last))
        .cloned()
}

impl IngestTrace {
    /// The process-wide tracer. The environment is read on first use only.
    pub(crate) fn global() -> &'static Self {
        GLOBAL.get_or_init(|| match std::env::var(PATH_ENV) {
            Ok(prefix) if !prefix.is_empty() && prefix.len() <= 64 => Self {
                inner: Some(Mutex::new(empty_inner(prefix))),
                flushed: AtomicBool::new(false),
            },
            _ => Self {
                inner: None,
                flushed: AtomicBool::new(false),
            },
        })
    }

    #[cfg(test)]
    pub(crate) fn with_path(prefix: &str) -> Self {
        Self {
            inner: Some(Mutex::new(empty_inner(prefix.to_owned()))),
            flushed: AtomicBool::new(false),
        }
    }

    /// Cached predicate: one atomic load, no env read, no allocation.
    pub(crate) fn enabled(&self) -> bool {
        self.inner.is_some()
    }

    /// Batch-start offset in microseconds, for associating a Begin with the row that
    /// actually published. `None` when tracing is off.
    ///
    /// This is a real timestamp taken before the transaction; it is *associated*
    /// post-hoc with the accepted row, not fabricated afterwards.
    pub(crate) fn batch_start_us(&self) -> Option<u64> {
        let inner = self
            .inner
            .as_ref()?
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Some(inner.started.elapsed().as_micros().min(u64::MAX as u128) as u64)
    }

    /// Current trace-clock offset in microseconds. `None` when tracing is off, so
    /// a caller never reads a clock it will not use.
    pub(crate) fn now_us(&self) -> Option<u64> {
        let inner = self
            .inner
            .as_ref()?
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Some(inner.started.elapsed().as_micros().min(u64::MAX as u128) as u64)
    }

    fn push_observed(inner: &mut Inner, observed: Observed) {
        if inner.observed.len() >= MAX_OBSERVED {
            inner.observed.remove(0);
            inner.observed_evicted = inner.observed_evicted.saturating_add(1);
        }
        inner.observed.push(observed);
    }

    fn push_group(inner: &mut Inner, group: Group) {
        if inner.groups.len() >= MAX_GROUPS {
            inner.groups.remove(0);
            inner.group_evicted = inner.group_evicted.saturating_add(1);
        }
        inner.groups.push(group);
    }

    /// Whether `[first, last]` is fully tiled by the sorted intervals.
    ///
    /// Bounded interval union: one pass over the retained observations, no
    /// per-sequence loop. A gap, an empty set or a partially overlapping set is
    /// **incomplete**, never rounded up to an exact range.
    fn covers_interval(intervals: &mut [(u64, u64)], first: u64, last: u64) -> bool {
        if intervals.is_empty() {
            return false;
        }
        intervals.sort_unstable();
        let mut cursor = first;
        for (lo, hi) in intervals.iter().copied() {
            if hi < cursor {
                continue;
            }
            if lo > cursor {
                return false;
            }
            if hi >= last {
                return true;
            }
            // Saturating: a sequence at `u64::MAX` must not panic a diagnostic
            // path. Such a range is already unrealistic, but bounded code stays
            // bounded.
            cursor = hi.saturating_add(1);
        }
        false
    }

    /// Min/max receive and admission bounds for `[first, last]` in `epoch`.
    ///
    /// The bounds are returned only when every sequence in the target range is
    /// covered by at least one observed delivery **and** every overlapping
    /// delivery carries that bound. An evicted constituent therefore clears the
    /// bound instead of letting the survivors look exact.
    fn merged_bounds(observed: &[Observed], epoch: &str, first: u64, last: u64) -> MergedBounds {
        let mut intervals = Vec::new();
        let mut recv_min: Option<u64> = None;
        let mut recv_max: Option<u64> = None;
        let mut admit_min: Option<u64> = None;
        let mut admit_max: Option<u64> = None;
        let mut recv_complete = true;
        let mut admit_complete = true;
        for observation in observed
            .iter()
            .filter(|o| o.epoch == epoch && o.first_seq <= last && o.last_seq >= first)
        {
            intervals.push((
                observation.first_seq.max(first),
                observation.last_seq.min(last),
            ));
            match (observation.recv_min_us, observation.recv_max_us) {
                (Some(lo), Some(hi)) => {
                    recv_min = Some(recv_min.map_or(lo, |value| value.min(lo)));
                    recv_max = Some(recv_max.map_or(hi, |value| value.max(hi)));
                }
                _ => recv_complete = false,
            }
            match (observation.admit_min_us, observation.admit_max_us) {
                (Some(lo), Some(hi)) => {
                    admit_min = Some(admit_min.map_or(lo, |value| value.min(lo)));
                    admit_max = Some(admit_max.map_or(hi, |value| value.max(hi)));
                }
                _ => admit_complete = false,
            }
        }
        if !Self::covers_interval(&mut intervals, first, last) {
            return (None, None);
        }
        let recv = recv_complete.then(|| (recv_min.unwrap(), recv_max.unwrap()));
        let admit = admit_complete.then(|| (admit_min.unwrap(), admit_max.unwrap()));
        (recv, admit)
    }

    /// Record the network receive of one delivered batch under its exact source
    /// epoch. Both bounds are the same instant: the whole batch arrived together.
    /// An empty epoch is unknown and is never correlated with another batch.
    pub(crate) fn note_recv(&self, epoch: &str, first: u64, last: u64, us: u64) {
        let Some(ring) = &self.inner else { return };
        if epoch.is_empty() || first == 0 || last < first {
            return;
        }
        let mut inner = ring.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(observation) = inner
            .observed
            .iter_mut()
            .rev()
            .find(|o| o.epoch == epoch && o.first_seq == first && o.last_seq == last)
        {
            observation.recv_min_us =
                Some(observation.recv_min_us.map_or(us, |value| value.min(us)));
            observation.recv_max_us =
                Some(observation.recv_max_us.map_or(us, |value| value.max(us)));
            return;
        }
        Self::push_observed(
            &mut inner,
            Observed {
                epoch: epoch.to_owned(),
                first_seq: first,
                last_seq: last,
                recv_min_us: Some(us),
                recv_max_us: Some(us),
                ..Observed::default()
            },
        );
    }

    /// Record the reader-to-writer channel admission for a delivered batch.
    pub(crate) fn note_admit(&self, epoch: &str, first: u64, last: u64, us: u64) {
        let Some(ring) = &self.inner else { return };
        if epoch.is_empty() || first == 0 || last < first {
            return;
        }
        let mut inner = ring.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(observation) = inner
            .observed
            .iter_mut()
            .rev()
            .find(|o| o.epoch == epoch && o.first_seq == first && o.last_seq == last)
        {
            observation.admit_min_us =
                Some(observation.admit_min_us.map_or(us, |value| value.min(us)));
            observation.admit_max_us =
                Some(observation.admit_max_us.map_or(us, |value| value.max(us)));
            return;
        }
        // The receive observation was evicted (or never existed). Keep the
        // admission as an observed interval, so coverage can still be proven,
        // but its missing receive bound will clear receive for this range.
        Self::push_observed(
            &mut inner,
            Observed {
                epoch: epoch.to_owned(),
                first_seq: first,
                last_seq: last,
                admit_min_us: Some(us),
                admit_max_us: Some(us),
                ..Observed::default()
            },
        );
    }

    /// Create the merged group for a writer batch.
    ///
    /// The receive and admission bounds are the min/max over every observed
    /// constituent of the target range in the same epoch. If any constituent is
    /// missing (including an evicted one) or lacks a bound, the merged bound is
    /// **cleared**: a partial set cannot be presented as an exact range.
    pub(crate) fn merge_group(&self, epoch: &str, first: u64, last: u64) {
        let Some(ring) = &self.inner else { return };
        if epoch.is_empty() || first == 0 || last < first {
            return;
        }
        let mut inner = ring.lock().unwrap_or_else(|e| e.into_inner());
        let (recv, admit) = Self::merged_bounds(&inner.observed, epoch, first, last);
        Self::push_group(
            &mut inner,
            Group {
                epoch: epoch.to_owned(),
                first_seq: first,
                last_seq: last,
                recv_min_us: recv.map(|(lo, _)| lo),
                recv_max_us: recv.map(|(_, hi)| hi),
                admit_min_us: admit.map(|(lo, _)| lo),
                admit_max_us: admit.map(|(_, hi)| hi),
                ..Group::default()
            },
        );
    }

    /// Record the writer dequeue for a merged batch.
    ///
    /// Updated in place on the covering group rather than pushed as a new one:
    /// a fresh group would drop the receive/admit bounds the merged group
    /// already carries, and every later prepare stage copies from it.
    pub(crate) fn note_dequeue(&self, epoch: &str, first: u64, last: u64, us: u64) {
        let Some(ring) = &self.inner else { return };
        if epoch.is_empty() || first == 0 || last < first {
            return;
        }
        let mut inner = ring.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(group) = inner
            .groups
            .iter_mut()
            .rev()
            .find(|group| group.epoch == epoch && group.covers(first, last))
        {
            group.dequeue_us = Some(us);
        } else {
            Self::push_group(
                &mut inner,
                Group {
                    epoch: epoch.to_owned(),
                    first_seq: first,
                    last_seq: last,
                    dequeue_us: Some(us),
                    ..Group::default()
                },
            );
        }
    }

    /// Start a chunk group for one `commit_durable` call, copying the receive and
    /// queue bounds from the merged parent so the chunk keeps the same group
    /// provenance. A chunk split out of a merged batch must not invent a new
    /// receive instant.
    pub(crate) fn note_prepare_begin(&self, epoch: &str, first: u64, last: u64, us: u64) {
        let Some(ring) = &self.inner else { return };
        if epoch.is_empty() || first == 0 || last < first {
            return;
        }
        let mut inner = ring.lock().unwrap_or_else(|e| e.into_inner());
        let mut group = inner
            .groups
            .iter()
            .rev()
            .find(|group| group.epoch == epoch && group.covers(first, last))
            .cloned()
            .unwrap_or_default();
        group.epoch = epoch.to_owned();
        group.first_seq = first;
        group.last_seq = last;
        group.prepare_begin_us = Some(us);
        group.prepare_done_us = None;
        Self::push_group(&mut inner, group);
    }

    /// Finish the chunk group created by [`Self::note_prepare_begin`].
    pub(crate) fn note_prepare_done(&self, epoch: &str, first: u64, last: u64, us: u64) {
        let Some(ring) = &self.inner else { return };
        if epoch.is_empty() || first == 0 || last < first {
            return;
        }
        let mut inner = ring.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(group) = inner.groups.iter_mut().rev().find(|group| {
            group.epoch == epoch && group.covers(first, last) && group.prepare_begin_us.is_some()
        }) {
            group.prepare_done_us = Some(us);
        }
    }

    /// Record one stage for the probe message found in `rows`.
    ///
    /// `rows` is searched for a probe request (to pin its flow) and then for any row of a
    /// pinned flow, so a response in a later batch is traced. Never samples the front.
    #[cfg(test)]
    pub(crate) fn mark_rows(&self, rows: &[serde_json::Value], stage: Stage, events: u32) -> bool {
        self.mark_rows_at(rows, stage, events, None)
    }

    /// Record one stage, optionally seeding `CommitBegin` from a batch start captured
    /// *before* the transaction.
    ///
    /// A commit's accepted rows can carry a higher revision than the rows that were
    /// prepared, and a revision reset would otherwise discard the Begin timestamp. The
    /// saved start is the same batch's real start, attached to the row that actually
    /// published — not a clock invented at the end.
    #[cfg(test)]
    pub(crate) fn mark_rows_at(
        &self,
        rows: &[serde_json::Value],
        stage: Stage,
        events: u32,
        batch_start_us: Option<u64>,
    ) -> bool {
        self.mark_rows_at_range(rows, stage, events, batch_start_us, None, None)
    }

    /// Record one stage for rows committed from the spool range `committed` in
    /// the exact source `epoch`.
    ///
    /// The range is the chunk this `commit_durable` call actually committed, so
    /// the receive/queue/prepare group is selected by the committed position
    /// rather than by a field re-read from the published frame. An absent or
    /// empty epoch is unknown and never selects a group.
    pub(crate) fn mark_rows_at_range(
        &self,
        rows: &[serde_json::Value],
        stage: Stage,
        events: u32,
        batch_start_us: Option<u64>,
        committed: Option<(u64, u64)>,
        epoch: Option<&str>,
    ) -> bool {
        let Some(ring) = &self.inner else {
            return false;
        };
        let mut inner = ring.lock().unwrap_or_else(|e| e.into_inner());
        inner.rows_seen = inner.rows_seen.saturating_add(rows.len() as u64);

        // Pin from every row in this batch that carries the probe path, before selecting
        // which row to trace: a batch can contain both the request and its response.
        let path_flows: Vec<String> = rows
            .iter()
            .filter_map(|row| {
                let path = row
                    .get("fields")
                    .and_then(|fields| fields.get("http.path"))
                    .and_then(|field| field.get("value"))
                    .and_then(|value| value.as_str())?;
                if !path.starts_with(&inner.prefix) {
                    return None;
                }
                row.get("flow_id")?.as_str().map(str::to_owned)
            })
            .collect();
        for flow_id in path_flows {
            if inner
                .pinned
                .iter()
                .flatten()
                .any(|pinned| *pinned == flow_id)
            {
                continue;
            }
            match inner.pinned.iter().position(|pinned| pinned.is_none()) {
                Some(slot) => inner.pinned[slot] = Some(flow_id),
                None => inner.overflowed = inner.overflowed.saturating_add(1),
            }
        }

        // Reduce **per full MessageKey**, keeping the highest `(revision, terminal)`
        // candidate for each. Reducing globally would keep one row for the whole batch and
        // silently drop every other measured message: two probe attempts can coalesce
        // into one commit, a request and a response are both terminal rows, and their
        // revisions differ. Every retained pinned key is marked.
        //
        // Grouping is bounded by the batch itself (Core already caps it at 256 events).
        // The retained timeline slots, not this temporary group set, are capped at
        // MAX_FLOWS * MAX_MESSAGES.
        let mut groups: Vec<RowFacts> = Vec::new();
        for facts in rows.iter().filter_map(row_facts) {
            if !inner
                .pinned
                .iter()
                .flatten()
                .any(|pinned| *pinned == facts.key.flow_id)
            {
                continue;
            }
            match groups.iter_mut().find(|best| best.key == facts.key) {
                Some(best) => {
                    let best_rank = (best.revision, best.terminal);
                    let candidate_rank = (facts.revision, facts.terminal);
                    if candidate_rank > best_rank {
                        *best = facts;
                    }
                }
                None => groups.push(facts),
            }
        }
        if groups.is_empty() {
            return false;
        }

        let offset_us = inner.started.elapsed().as_micros().min(u64::MAX as u128) as u64;
        let mut marked = false;
        for facts in groups {
            let flow_id = facts.key.flow_id.clone();
            let Some(flow_slot) = inner
                .pinned
                .iter()
                .position(|pinned| pinned.as_deref() == Some(flow_id.as_str()))
            else {
                continue;
            };
            let base = flow_slot * MAX_MESSAGES;
            let index = {
                let window = &mut inner.keys[base..base + MAX_MESSAGES];
                match window
                    .iter()
                    .position(|slot| slot.as_ref() == Some(&facts.key))
                {
                    Some(index) => Some(index),
                    None => match window.iter().position(|slot| slot.is_none()) {
                        Some(index) => {
                            window[index] = Some(facts.key.clone());
                            inner.slots[base + index] = Slot::default();
                            Some(index)
                        }
                        None => None,
                    },
                }
            };
            let Some(index) = index else {
                // Bounded: report rather than evict a message already being traced.
                inner.overflowed = inner.overflowed.saturating_add(1);
                continue;
            };
            // Select the receive/queue/prepare group by the committed chunk
            // range and exact epoch, before taking the mutable slot borrow. A
            // commit without a range or epoch (unit test, live-only events,
            // unknown epoch) simply has no group.
            let group = match (committed, epoch) {
                (Some((first, last)), Some(epoch)) => group_for(&inner, epoch, first, last),
                _ => None,
            };
            let slot = &mut inner.slots[base + index];
            // A new revision of the same message is a new observation: clear the previous
            // stages so a 32 KiB milestone cannot be stitched onto the terminal commit.
            if slot
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.revision != facts.revision)
            {
                *slot = Slot::default();
            }
            // Attach the measured pre-commit hops to the row that actually
            // published. A missing bound stays absent; it is never rendered as 0.
            if let Some(group) = group {
                let mut put = |stage: Stage, lo: u64, hi: u64| {
                    slot.entries[stage.index()] = Some(Entry {
                        stage,
                        offset_us: lo,
                        offset_us_max: hi,
                        events,
                        generation: facts.generation,
                        revision: facts.revision,
                        terminal: facts.terminal,
                    });
                };
                if let (Some(lo), Some(hi)) = (group.recv_min_us, group.recv_max_us) {
                    put(Stage::BatchRecv, lo, hi);
                }
                if let (Some(lo), Some(hi)) = (group.admit_min_us, group.admit_max_us) {
                    put(Stage::ChannelAdmit, lo, hi);
                }
                if let Some(us) = group.dequeue_us {
                    put(Stage::ChannelDequeue, us, us);
                }
                if let Some(us) = group.prepare_begin_us {
                    put(Stage::PrepareBegin, us, us);
                }
                if let Some(us) = group.prepare_done_us {
                    put(Stage::PrepareDone, us, us);
                }
            }
            // A row that published without a recorded Begin is still a real commit: seed
            // the Begin from the batch start captured before the transaction, for *this*
            // key, generation and revision.
            if stage != Stage::CommitBegin
                && slot.entries[Stage::CommitBegin.index()].is_none()
                && let Some(start) = batch_start_us
            {
                slot.entries[Stage::CommitBegin.index()] = Some(Entry {
                    stage: Stage::CommitBegin,
                    offset_us: start,
                    offset_us_max: start,
                    events,
                    generation: facts.generation,
                    revision: facts.revision,
                    terminal: facts.terminal,
                });
            }
            slot.entries[stage.index()] = Some(Entry {
                stage,
                offset_us,
                offset_us_max: offset_us,
                events,
                generation: facts.generation,
                revision: facts.revision,
                terminal: facts.terminal,
            });
            marked = true;
        }
        marked
    }

    /// One bounded summary, including explicit empty coverage. None when off or
    /// already flushed. Never emit a URI, payload or arbitrary field content.
    pub(crate) fn flush(&self) -> Option<String> {
        let ring = self.inner.as_ref()?;
        if self.flushed.swap(true, Ordering::AcqRel) {
            return None;
        }
        let inner = ring.lock().unwrap_or_else(|e| e.into_inner());
        let mut parts = Vec::new();
        for (index, key) in inner.keys.iter().enumerate() {
            let Some(key) = key else { continue };
            let timeline = Stage::ALL
                .iter()
                .filter_map(|stage| {
                    inner.slots[index].entries[stage.index()].map(|entry| {
                        let span = if entry.offset_us_max > entry.offset_us {
                            format!("{}..{}", entry.offset_us, entry.offset_us_max)
                        } else {
                            format!("{}", entry.offset_us)
                        };
                        format!(
                            "{}@{}+gen{}rev{}t{}[n{}]",
                            entry.stage.as_str(),
                            span,
                            entry.generation,
                            entry.revision,
                            u8::from(entry.terminal),
                            entry.events
                        )
                    })
                })
                .collect::<Vec<_>>()
                .join(",");
            if !timeline.is_empty() {
                parts.push(format!(
                    "flow={} dir={} ord={}: {timeline}",
                    key.flow_id, key.direction, key.ordinal
                ));
            }
        }
        let overflowed = inner.overflowed;
        let pinned = inner.pinned.iter().flatten().count();
        let messages = parts.len();
        let rows_seen = inner.rows_seen;
        let group_evicted = inner.group_evicted;
        let observed_evicted = inner.observed_evicted;
        Some(format!(
            "core ingest probe trace (overflowed={overflowed} pinned={pinned} messages={messages} rows_seen={rows_seen} groups_evicted={group_evicted} observations_evicted={observed_evicted}): {}",
            parts.join(" | ")
        ))
    }

    #[cfg(test)]
    pub(crate) fn overflowed(&self) -> u64 {
        self.inner
            .as_ref()
            .map(|inner| inner.lock().unwrap_or_else(|e| e.into_inner()).overflowed)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabled_empty_flush_reports_no_pins_once() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        let summary = trace
            .flush()
            .expect("enabled trace must report even when empty");
        assert!(summary.contains("pinned=0"));
        assert!(summary.contains("messages=0"));
        assert!(summary.contains("rows_seen=0"));
        assert!(trace.flush().is_none());
    }

    #[test]
    fn a_published_update_uses_its_exact_message_key_and_capture_generation() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.mark_rows(&[request("flow-1")], Stage::CommitEnd, 1);
        let update = serde_json::json!({
            "flow_id": "flow-1", "message_id": "flow-1:2:7",
            "direction": 2, "capture_generation": 4096,
            "revision": 4, "parse_state": "partial"
        });
        assert!(trace.mark_rows(&[update], Stage::CommitEnd, 1));
        let summary = trace.flush().unwrap();
        assert!(summary.contains("dir=2 ord=7"));
        assert!(summary.contains("gen4096rev4t0"));
    }

    /// A projected row as `projection.rs` actually writes it.
    fn row(
        flow: &str,
        dir: i64,
        ord: u64,
        generation: u64,
        rev: u64,
        terminal: bool,
    ) -> serde_json::Value {
        serde_json::json!({
            "flow_id": flow,
            "direction": dir,
            "ordinal": ord,
            "generation": generation,
            "revision": rev,
            "terminal": terminal,
            "fields": {}
        })
    }

    fn request(flow: &str) -> serde_json::Value {
        let mut value = row(flow, 1, 1, 1024, 1, false);
        value["fields"] = serde_json::json!({"http.path": {"value": "/p/zzprobe1/fixed"}});
        value
    }

    #[test]
    fn a_disabled_tracer_is_inert() {
        let trace = IngestTrace {
            inner: None,
            flushed: AtomicBool::new(false),
        };
        assert!(!trace.enabled());
        assert!(!trace.mark_rows(&[request("f")], Stage::CommitEnd, 1));
        assert!(trace.flush().is_none());
    }

    #[test]
    fn request_and_response_have_separate_core_timelines() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        assert!(trace.mark_rows(&[request("flow-1")], Stage::CommitBegin, 1));
        // The response row has no path but belongs to the pinned flow.
        assert!(trace.mark_rows(&[row("flow-1", 2, 1, 2048, 2, true)], Stage::CommitEnd, 1));
        let summary = trace.flush().expect("summary");
        let req = summary
            .split('|')
            .find(|p| p.contains("dir=1 ord=1"))
            .expect("request line");
        let resp = summary
            .split('|')
            .find(|p| p.contains("dir=2 ord=1"))
            .expect("response line");
        assert!(req.contains("core_commit_begin@"), "{summary}");
        assert!(!req.contains("core_commit_end@"), "{summary}");
        assert!(resp.contains("core_commit_end@"), "{summary}");
        assert!(!resp.contains("core_commit_begin@"), "{summary}");
    }

    #[test]
    fn two_ordinals_are_distinct_in_core() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.mark_rows(&[request("flow-1")], Stage::CommitBegin, 1);
        trace.mark_rows(&[row("flow-1", 1, 2, 512, 1, false)], Stage::CommitEnd, 1);
        let summary = trace.flush().expect("summary");
        assert!(summary.contains("ord=1"), "{summary}");
        assert!(summary.contains("ord=2"), "{summary}");
    }

    #[test]
    fn a_later_terminal_revision_does_not_stitch_the_milestone() {
        // Same 32 KiB prefix, but the terminal commit carries a higher revision. The
        // milestone's stages must not be presented as the terminal row's stages.
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.mark_rows(&[request("flow-1")], Stage::CommitBegin, 1);
        // Milestone at generation 32768, revision 1, non-terminal.
        assert!(trace.mark_rows(&[row("flow-1", 1, 1, 32768, 1, false)], Stage::CommitEnd, 1));
        // Terminal commit, same generation, revision 2.
        assert!(trace.mark_rows(&[row("flow-1", 1, 1, 32768, 2, true)], Stage::IndexReady, 1));
        let summary = trace.flush().expect("summary");
        let line = summary
            .split('|')
            .find(|p| p.contains("dir=1 ord=1"))
            .expect("line");
        assert!(line.contains("core_index_ready@"), "{summary}");
        assert!(
            !line.contains("core_commit_end@"),
            "the milestone's commit must not be stitched onto the terminal revision: {summary}"
        );
        assert!(
            line.contains("rev2t1"),
            "the terminal revision must be labelled: {summary}"
        );
    }

    #[test]
    fn the_generation_and_revision_are_printed_for_harness_matching() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.mark_rows(&[request("flow-1")], Stage::CommitEnd, 3);
        let summary = trace.flush().expect("summary");
        assert!(summary.contains("gen1024"), "{summary}");
        assert!(summary.contains("rev1"), "{summary}");
        assert!(summary.contains("t0"), "{summary}");
        assert!(summary.contains("n3"), "{summary}");
    }

    #[test]
    fn a_response_committed_before_its_request_is_not_claimed() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        assert!(!trace.mark_rows(&[row("flow-1", 2, 1, 10, 1, true)], Stage::CommitBegin, 1));
        assert!(
            trace
                .inner
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .keys
                .iter()
                .all(Option::is_none),
            "response before pin must not acquire a message timeline"
        );
        assert!(trace.mark_rows(&[request("flow-1")], Stage::CommitEnd, 1));
        let summary = trace.flush().expect("summary");
        assert!(summary.contains("core_commit_end@"), "{summary}");
        assert!(!summary.contains("core_commit_begin@"), "{summary}");
    }

    #[test]
    fn an_unrelated_flow_is_never_traced() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.mark_rows(&[request("probe")], Stage::CommitBegin, 1);
        assert!(!trace.mark_rows(&[row("ordinary", 2, 1, 10, 1, true)], Stage::CommitEnd, 1));
    }

    #[test]
    fn the_probe_is_traced_when_it_is_not_the_first_row_of_the_batch() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        let rows = vec![
            row("ordinary-a", 1, 1, 10, 1, false),
            request("probe-b"),
            row("ordinary-c", 2, 1, 10, 1, true),
        ];
        assert!(trace.mark_rows(&rows, Stage::CommitBegin, 3));
        let summary = trace.flush().expect("summary");
        assert!(summary.contains("probe-b"), "{summary}");
        assert!(!summary.contains("ordinary-a"), "{summary}");
    }

    #[test]
    fn slots_are_bounded_and_never_steal_a_traced_probe() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.mark_rows(&[request("probe-0")], Stage::CommitEnd, 1);
        for index in 1..(MAX_FLOWS + 3) {
            let mut value = row(&format!("probe-{index}"), 1, 1, 10, 1, false);
            value["fields"] = serde_json::json!({"http.path": {"value": "/p/zzprobe/fixed"}});
            trace.mark_rows(&[value], Stage::CommitBegin, 1);
        }
        assert!(trace.overflowed() >= 3, "refused pins must be counted");
        assert!(
            trace.flush().expect("summary").contains("probe-0"),
            "the first probe must survive"
        );
    }

    #[test]
    fn messages_per_flow_are_bounded() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.mark_rows(&[request("flow-1")], Stage::CommitBegin, 1);
        for ordinal in 2..=(MAX_MESSAGES as u32 + 2) {
            trace.mark_rows(
                &[row("flow-1", 1, u64::from(ordinal), 10, 1, false)],
                Stage::CommitEnd,
                1,
            );
        }
        assert!(trace.overflowed() >= 2);
        assert!(trace.flush().expect("summary").contains("ord=1"));
    }

    #[test]
    fn a_merged_batch_traces_the_highest_revision_row_per_message() {
        // The real shape of a commit for one HTTP flow: the request row (which carries
        // the probe path and pins the flow), a non-final response at a lower revision,
        // unrelated traffic, and the terminal response at a higher revision. A `.find`
        // on the first matching row would trace the non-final revision and then reject
        // the terminal one as superseded.
        let trace = IngestTrace::with_path("/p/zzprobe");
        let batch = vec![
            request("flowA"),
            row("flowA", 2, 1, 2048, 1, false),
            row("unrelated", 1, 1, 10, 1, false),
            row("flowA", 2, 1, 2048, 2, true),
        ];
        assert!(trace.mark_rows(&batch, Stage::CommitEnd, 4));

        let summary = trace.flush().expect("summary");
        let response = summary
            .split('|')
            .find(|part| part.contains("dir=2 ord=1"))
            .expect("response timeline");
        assert!(
            response.contains("rev2"),
            "the terminal revision must be the one traced: {summary}"
        );
        assert!(
            response.contains("t1"),
            "the traced row must be the terminal one: {summary}"
        );
        assert!(
            !response.contains("rev1"),
            "a superseded revision must not appear: {summary}"
        );
    }

    #[test]
    fn begin_end_and_index_share_one_accepted_row_fact() {
        // Begin is recorded from the batch start, but End/Index must be attached to the
        // row that actually published — the same key, generation and revision.
        let trace = IngestTrace::with_path("/p/zzprobe");
        let request = request("flowA");
        assert!(trace.mark_rows(std::slice::from_ref(&request), Stage::CommitBegin, 1));
        let terminal = row("flowA", 1, 1, 1024, 3, true);
        // A batch start captured before the transaction seeds the Begin for the row that
        // actually published, even though its revision differs from the prepared row.
        assert!(trace.mark_rows_at(
            std::slice::from_ref(&terminal),
            Stage::CommitEnd,
            1,
            Some(0)
        ));
        assert!(trace.mark_rows(std::slice::from_ref(&terminal), Stage::IndexReady, 1));
        let summary = trace.flush().expect("summary");
        let line = summary.split('|').next().expect("line");
        assert!(line.contains("core_commit_end@"), "{summary}");
        assert!(line.contains("core_index_ready@"), "{summary}");
        assert!(line.contains("rev3"), "{summary}");
        assert!(
            line.contains("core_commit_begin@"),
            "the batch-start begin must still be present: {summary}"
        );
    }

    #[test]
    fn two_pinned_flows_in_one_batch_both_keep_full_timelines() {
        // The gate can run two probe attempts. Their terminal rows can coalesce into ONE
        // Core batch, with different revisions (and the request and the response are both
        // terminal rows of the same flow). A global reduce would keep only the single
        // highest-revision candidate and silently drop the other flow's measurement.
        let trace = IngestTrace::with_path("/p/zzprobe");
        // Both flows are pinned by their own request rows.
        let batch = vec![
            request("flowA"),
            request("flowB"),
            // Accepted rows: flowA's request at rev 1 and flowB's response at rev 9.
            row("flowA", 1, 1, 1024, 1, true),
            row("flowB", 2, 1, 2048, 9, true),
        ];
        assert!(trace.mark_rows_at(&batch, Stage::CommitEnd, 4, Some(0)));
        assert!(trace.mark_rows_at(&batch, Stage::IndexReady, 4, Some(0)));

        let summary = trace.flush().expect("summary");
        // Address the exact keys: flowA's request and flowB's response. Both must carry
        // all three stages, so a higher revision on one flow cannot suppress the other
        // flow's measurement.
        let a = summary
            .split('|')
            .find(|part| part.contains("flow=flowA") && part.contains("dir=1 ord=1"))
            .expect("flowA request timeline");
        let b = summary
            .split('|')
            .find(|part| part.contains("flow=flowB") && part.contains("dir=2 ord=1"))
            .expect("flowB response timeline");
        for line in [a, b] {
            assert!(line.contains("core_commit_begin@"), "{summary}");
            assert!(line.contains("core_commit_end@"), "{summary}");
            assert!(line.contains("core_index_ready@"), "{summary}");
        }
        assert!(a.contains("rev1"), "{summary}");
        assert!(b.contains("rev9"), "{summary}");
    }

    #[test]
    fn a_request_and_its_response_are_both_retained_in_one_batch() {
        // A request and a response of the same flow, both terminal rows, differing only by
        // direction. Both must keep their own timeline.
        let trace = IngestTrace::with_path("/p/zzprobe");
        let batch = vec![
            request("flowA"),
            row("flowA", 1, 1, 1024, 2, true),
            row("flowA", 2, 1, 2048, 3, true),
        ];
        assert!(trace.mark_rows_at(&batch, Stage::CommitEnd, 3, Some(0)));
        let summary = trace.flush().expect("summary");
        let req = summary
            .split('|')
            .find(|part| part.contains("dir=1 ord=1"))
            .expect("request timeline");
        let resp = summary
            .split('|')
            .find(|part| part.contains("dir=2 ord=1"))
            .expect("response timeline");
        assert!(req.contains("core_commit_end@"), "{summary}");
        assert!(resp.contains("core_commit_end@"), "{summary}");
        assert!(req.contains("rev2"), "{summary}");
        assert!(resp.contains("rev3"), "{summary}");
    }

    #[test]
    fn index_ready_is_only_recorded_for_rows_that_reached_the_fanout() {
        // `IndexReady` is called with the accepted rows only. A rejected or duplicate
        // candidate is never passed here, so it can never claim visibility.
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.mark_rows_at(&[request("flowA")], Stage::CommitEnd, 1, Some(0));
        // No accepted rows this time (everything was a duplicate): nothing is recorded.
        assert!(!trace.mark_rows_at(&[], Stage::IndexReady, 0, Some(0)));
        let summary = trace.flush().expect("summary");
        assert!(summary.contains("core_commit_end@"), "{summary}");
        assert!(
            !summary.contains("core_index_ready@"),
            "a commit with no accepted rows must not claim index readiness: {summary}"
        );
    }

    #[test]
    fn entries_stay_fixed_size_and_own_nothing() {
        assert!(
            std::mem::size_of::<Entry>() <= 40,
            "Entry grew to {} bytes",
            std::mem::size_of::<Entry>()
        );
        assert!(!std::mem::needs_drop::<Entry>(), "Entry must own nothing");
    }

    #[test]
    fn flush_is_idempotent() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.mark_rows(&[request("flow")], Stage::CommitEnd, 1);
        assert!(trace.flush().is_some());
        assert!(trace.flush().is_none());
    }

    #[test]
    fn stage_table_matches_the_durable_pipeline_order() {
        assert_eq!(Stage::ALL.len(), Stage::COUNT);
        for (index, stage) in Stage::ALL.iter().enumerate() {
            assert_eq!(stage.index(), index, "{}", stage.as_str());
        }
        // A duplicated name would render two stages as one unreadable hop.
        let mut names: Vec<&str> = Stage::ALL.iter().map(|stage| stage.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Stage::COUNT);
    }

    #[test]
    fn a_delivered_batch_reaches_the_row_that_published() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.note_recv("epoch-1", 10, 20, 100);
        trace.note_admit("epoch-1", 10, 20, 150);
        trace.merge_group("epoch-1", 10, 20);
        trace.note_dequeue("epoch-1", 10, 20, 200);
        trace.note_prepare_begin("epoch-1", 10, 20, 300);
        trace.note_prepare_done("epoch-1", 10, 20, 400);
        let batch = vec![request("flowA")];
        assert!(trace.mark_rows_at_range(
            &batch,
            Stage::CommitEnd,
            1,
            Some(450),
            Some((10, 20)),
            Some("epoch-1")
        ));
        let summary = trace.flush().expect("summary");
        let line = summary.split('|').next().expect("line");
        for expected in [
            "core_batch_recv@100",
            "core_channel_admit@150",
            "core_channel_dequeue@200",
            "core_prepare_begin@300",
            "core_prepare_done@400",
            "core_commit_end@",
        ] {
            assert!(line.contains(expected), "missing {expected}: {summary}");
        }
    }

    #[test]
    fn dequeue_keeps_the_receive_bounds_of_the_merged_group() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.note_recv("epoch-1", 10, 20, 100);
        trace.note_admit("epoch-1", 10, 20, 150);
        trace.merge_group("epoch-1", 10, 20);
        trace.note_dequeue("epoch-1", 10, 20, 200);
        let batch = vec![request("flowA")];
        assert!(trace.mark_rows_at_range(
            &batch,
            Stage::CommitEnd,
            1,
            Some(250),
            Some((10, 20)),
            Some("epoch-1")
        ));
        let summary = trace.flush().expect("summary");
        assert!(summary.contains("core_batch_recv@100"), "{summary}");
        assert!(summary.contains("core_channel_admit@150"), "{summary}");
        assert!(summary.contains("core_channel_dequeue@200"), "{summary}");
    }

    #[test]
    fn a_merged_batch_reports_min_max_receive_and_admit_bounds() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        // Two contiguous deliveries: a delivery range is a real contiguous
        // spool slice, so the merged range is tiled, not two sparse points.
        trace.note_recv("epoch-1", 10, 19, 100);
        trace.note_admit("epoch-1", 10, 19, 110);
        trace.note_recv("epoch-1", 20, 20, 140);
        trace.note_admit("epoch-1", 20, 20, 160);
        trace.merge_group("epoch-1", 10, 20);
        let batch = vec![request("flowA")];
        assert!(trace.mark_rows_at_range(
            &batch,
            Stage::CommitEnd,
            1,
            Some(200),
            Some((10, 20)),
            Some("epoch-1")
        ));
        let summary = trace.flush().expect("summary");
        // Honest bounds, not one constituent's instant presented as per-event.
        assert!(summary.contains("core_batch_recv@100..140"), "{summary}");
        assert!(summary.contains("core_channel_admit@110..160"), "{summary}");
    }

    #[test]
    fn a_merge_clears_only_the_bound_that_is_incomplete() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        // Both deliveries reported a receive instant, so the receive range is
        // exact. Only the first delivery reported an admission, so the admission
        // bound is partial and must be cleared, never presented as exact.
        trace.note_recv("epoch-1", 10, 19, 100);
        trace.note_admit("epoch-1", 10, 19, 110);
        trace.note_recv("epoch-1", 20, 20, 140);
        trace.merge_group("epoch-1", 10, 20);
        let batch = vec![request("flowA")];
        assert!(trace.mark_rows_at_range(
            &batch,
            Stage::CommitEnd,
            1,
            Some(1),
            Some((10, 20)),
            Some("epoch-1")
        ));
        let summary = trace.flush().expect("summary");
        assert!(summary.contains("core_batch_recv@100..140"), "{summary}");
        assert!(!summary.contains("core_channel_admit"), "{summary}");
    }

    #[test]
    fn a_merge_clears_the_receive_bound_too_when_a_member_lacks_it() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.note_recv("epoch-1", 10, 19, 100);
        trace.note_admit("epoch-1", 10, 19, 110);
        trace.note_recv("epoch-1", 20, 29, 140);
        trace.note_admit("epoch-1", 20, 29, 160);
        // A third contiguous constituent with no receive instant at all (only an
        // admission).
        trace.note_admit("epoch-1", 30, 30, 190);
        trace.merge_group("epoch-1", 10, 30);
        let batch = vec![request("flowA")];
        assert!(trace.mark_rows_at_range(
            &batch,
            Stage::CommitEnd,
            1,
            Some(1),
            Some((10, 30)),
            Some("epoch-1")
        ));
        let summary = trace.flush().expect("summary");
        // Receive is partial and therefore absent; admission covers every
        // constituent and remains an honest range.
        assert!(!summary.contains("core_batch_recv"), "{summary}");
        assert!(summary.contains("core_channel_admit@110..190"), "{summary}");
    }

    #[test]
    fn a_complete_ordered_set_reports_the_actual_min_and_max() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.note_recv("epoch-1", 1, 1, 100);
        trace.note_admit("epoch-1", 1, 1, 110);
        trace.note_recv("epoch-1", 2, 2, 140);
        trace.note_admit("epoch-1", 2, 2, 160);
        trace.note_recv("epoch-1", 3, 3, 180);
        trace.note_admit("epoch-1", 3, 3, 190);
        trace.merge_group("epoch-1", 1, 3);
        let batch = vec![request("flowA")];
        assert!(trace.mark_rows_at_range(
            &batch,
            Stage::CommitEnd,
            1,
            Some(200),
            Some((1, 3)),
            Some("epoch-1")
        ));
        let summary = trace.flush().expect("summary");
        // The whole set, not the first present constituent.
        assert!(summary.contains("core_batch_recv@100..180"), "{summary}");
        assert!(summary.contains("core_channel_admit@110..190"), "{summary}");
    }

    #[test]
    fn an_evicted_constituent_clears_the_merged_bounds() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        for sequence in 1..=(MAX_OBSERVED as u64 + 1) {
            trace.note_recv("epoch-1", sequence, sequence, sequence * 10);
            trace.note_admit("epoch-1", sequence, sequence, sequence * 10 + 1);
        }
        // The first delivery was evicted; the target still starts at sequence 1,
        // so the retained survivors cannot be presented as a complete range.
        trace.merge_group("epoch-1", 1, MAX_OBSERVED as u64 + 1);
        let batch = vec![request("flowA")];
        assert!(trace.mark_rows_at_range(
            &batch,
            Stage::CommitEnd,
            1,
            Some(1),
            Some((1, MAX_OBSERVED as u64 + 1)),
            Some("epoch-1")
        ));
        let summary = trace.flush().expect("summary");
        assert!(!summary.contains("core_batch_recv"), "{summary}");
        assert!(!summary.contains("core_channel_admit"), "{summary}");
        assert!(summary.contains("observations_evicted=1"), "{summary}");
    }

    #[test]
    fn the_default_backlog_retains_every_constituent() {
        // Default queue_batches=64 plus a reader in hand and a pending batch:
        // 130 deliveries are live at once. Every one must remain a constituent,
        // or the instrumentation would be unusable in the very backlog it
        // measures.
        let trace = IngestTrace::with_path("/p/zzprobe");
        for sequence in 1..=130u64 {
            trace.note_recv("epoch-1", sequence, sequence, sequence * 10);
            trace.note_admit("epoch-1", sequence, sequence, sequence * 10 + 1);
        }
        trace.merge_group("epoch-1", 1, 64);
        trace.merge_group("epoch-1", 65, 130);
        let batch = vec![request("flowA")];
        assert!(trace.mark_rows_at_range(
            &batch,
            Stage::CommitEnd,
            1,
            Some(1),
            Some((1, 64)),
            Some("epoch-1")
        ));
        let summary = trace.flush().expect("summary");
        assert!(summary.contains("core_batch_recv@10..640"), "{summary}");
        assert!(summary.contains("core_channel_admit@11..641"), "{summary}");
        assert!(summary.contains("observations_evicted=0"), "{summary}");
    }

    #[test]
    fn same_sequence_ranges_in_different_epochs_never_cross() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        // A resync restarts at sequence 1. Both epochs were recorded before the
        // writer applied its reset; keying by the exact epoch keeps them apart.
        trace.note_recv("epoch-A", 1, 10, 100);
        trace.note_admit("epoch-A", 1, 10, 110);
        trace.note_recv("epoch-B", 1, 10, 900);
        trace.note_admit("epoch-B", 1, 10, 950);
        trace.merge_group("epoch-A", 1, 10);
        trace.merge_group("epoch-B", 1, 10);

        let a = vec![request("flowA")];
        let b = vec![request("flowB")];
        assert!(trace.mark_rows_at_range(
            &a,
            Stage::CommitEnd,
            1,
            Some(1),
            Some((1, 10)),
            Some("epoch-A")
        ));
        assert!(trace.mark_rows_at_range(
            &b,
            Stage::CommitEnd,
            1,
            Some(1),
            Some((1, 10)),
            Some("epoch-B")
        ));
        let summary = trace.flush().expect("summary");
        let line_a = summary
            .split('|')
            .find(|part| part.contains("flow=flowA"))
            .expect("epoch A line");
        let line_b = summary
            .split('|')
            .find(|part| part.contains("flow=flowB"))
            .expect("epoch B line");
        assert!(line_a.contains("core_batch_recv@100"), "{summary}");
        assert!(line_a.contains("core_channel_admit@110"), "{summary}");
        assert!(!line_a.contains("900"), "{summary}");
        assert!(line_b.contains("core_batch_recv@900"), "{summary}");
        assert!(line_b.contains("core_channel_admit@950"), "{summary}");
        assert!(!line_b.contains("100"), "{summary}");
    }

    #[test]
    fn a_new_epoch_recorded_before_the_pending_merge_never_crosses() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        // The reader can deliver epoch B while epoch A's batch is still pending
        // in the writer. Record B first, then merge the pending A batch after it.
        trace.note_recv("epoch-B", 1, 10, 900);
        trace.note_admit("epoch-B", 1, 10, 950);
        trace.note_recv("epoch-A", 1, 10, 100);
        trace.note_admit("epoch-A", 1, 10, 110);
        trace.merge_group("epoch-A", 1, 10);
        trace.merge_group("epoch-B", 1, 10);

        let a = vec![request("flowA")];
        let b = vec![request("flowB")];
        assert!(trace.mark_rows_at_range(
            &a,
            Stage::CommitEnd,
            1,
            Some(1),
            Some((1, 10)),
            Some("epoch-A")
        ));
        assert!(trace.mark_rows_at_range(
            &b,
            Stage::CommitEnd,
            1,
            Some(1),
            Some((1, 10)),
            Some("epoch-B")
        ));
        let summary = trace.flush().expect("summary");
        let line_a = summary
            .split('|')
            .find(|part| part.contains("flow=flowA"))
            .expect("epoch A line");
        let line_b = summary
            .split('|')
            .find(|part| part.contains("flow=flowB"))
            .expect("epoch B line");
        assert!(line_a.contains("core_batch_recv@100"), "{summary}");
        assert!(line_a.contains("core_channel_admit@110"), "{summary}");
        assert!(!line_a.contains("900"), "{summary}");
        assert!(line_b.contains("core_batch_recv@900"), "{summary}");
        assert!(line_b.contains("core_channel_admit@950"), "{summary}");
        assert!(!line_b.contains("100"), "{summary}");
    }

    #[test]
    fn an_unknown_epoch_never_attaches_a_group() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        // An empty epoch is unknown: recording it under a shared empty key would
        // let two different epochs correlate after a resync.
        trace.note_recv("", 1, 10, 100);
        trace.note_admit("", 1, 10, 110);
        trace.merge_group("", 1, 10);
        let batch = vec![request("flowA")];
        assert!(trace.mark_rows_at_range(
            &batch,
            Stage::CommitEnd,
            1,
            Some(1),
            Some((1, 10)),
            Some("")
        ));
        let summary = trace.flush().expect("summary");
        assert!(!summary.contains("core_batch_recv"), "{summary}");
        assert!(!summary.contains("core_channel_admit"), "{summary}");
    }

    #[test]
    fn a_derived_group_cannot_substitute_for_an_evicted_observation() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.note_recv("epoch-1", 1, 2, 100);
        trace.note_admit("epoch-1", 1, 2, 110);
        trace.merge_group("epoch-1", 1, 2);
        // Evict the ground-truth observation with newer deliveries, then merge
        // the same range again. The earlier derived group must not make the
        // cleared range look complete.
        for sequence in 3..=(MAX_OBSERVED as u64 + 2) {
            trace.note_recv("epoch-1", sequence, sequence, sequence * 10);
        }
        trace.merge_group("epoch-1", 1, 2);
        let batch = vec![request("flowA")];
        assert!(trace.mark_rows_at_range(
            &batch,
            Stage::CommitEnd,
            1,
            Some(1),
            Some((1, 2)),
            Some("epoch-1")
        ));
        let summary = trace.flush().expect("summary");
        assert!(!summary.contains("core_batch_recv"), "{summary}");
        assert!(!summary.contains("core_channel_admit"), "{summary}");
    }

    #[test]
    fn a_commit_without_a_spool_range_gets_no_group_stages() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        trace.note_recv("epoch-1", 10, 20, 100);
        let batch = vec![request("flowA")];
        // Live-only commits (and unit tests) carry no durable range.
        assert!(trace.mark_rows_at(&batch, Stage::CommitEnd, 1, Some(200)));
        let summary = trace.flush().expect("summary");
        assert!(!summary.contains("core_batch_recv"), "{summary}");
    }

    #[test]
    fn groups_are_bounded_and_report_eviction() {
        let trace = IngestTrace::with_path("/p/zzprobe");
        for index in 0..(MAX_GROUPS as u64 + 3) {
            let sequence = index + 1;
            trace.note_recv("epoch-1", sequence, sequence, sequence * 10);
            trace.merge_group("epoch-1", sequence, sequence);
        }
        let summary = trace.flush().expect("summary");
        assert!(summary.contains("groups_evicted=3"), "{summary}");
    }

    #[test]
    fn a_disabled_tracer_records_no_groups_and_reads_no_clock() {
        let trace = IngestTrace {
            inner: None,
            flushed: AtomicBool::new(false),
        };
        assert!(trace.now_us().is_none());
        trace.note_recv("epoch-1", 1, 1, 1);
        trace.note_admit("epoch-1", 1, 1, 1);
        trace.note_dequeue("epoch-1", 1, 1, 1);
        trace.note_prepare_begin("epoch-1", 1, 1, 1);
        trace.note_prepare_done("epoch-1", 1, 1, 1);
        trace.merge_group("epoch-1", 1, 1);
        assert!(trace.flush().is_none());
    }
}
