//! Durable capture consumer: replay, continuous tail, definitive gaps, ACK.
//!
//! One ordered stream carries both replay and tail (design §9.10). The reader
//! validates the epoch and sequence, holds out-of-order events in a bounded
//! window, and hands **only** the contiguous run to the writer. The writer
//! commits the rows, the poison/gap aggregates and the `capture_ack` cursor in
//! one SQLite transaction, and only then asks for an ACK.
//!
//! Guarantees this module keeps:
//! - an ACK never covers a commit that did not succeed;
//! - `capture_sequence = 0` (live-only) can never advance the cursor;
//! - a duplicate `event_id` still advances the cursor (the sequence is committed,
//!   the row insert is a no-op) so a duplicate can never look like a gap;
//! - a gap is committed only on definitive spool proof, never inferred from a
//!   higher sequence arriving;
//! - a poison event is committed as a counted rejection and then ACKed, so it
//!   can never wedge the replay.

use crate::infrastructure::capture_session::CaptureSession;
use crate::modules::traffic::{
    CaptureSource, DurableBatch, LossRow, Traffic,
    ingest::{
        DEFAULT_MAX_BYTES, DEFAULT_MAX_EVENTS, ReorderOutcome, ReorderWindow,
        consumer_probe::{CommitSource, ConsumerProbe, CycleCounts, Phase, TARGET},
        probe_trace::IngestTrace,
    },
};
use hydra_wire::v1;
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_stream::{Stream, StreamExt};
use tokio_util::sync::CancellationToken;

mod live_batch;
use live_batch::LiveBatch;

/// Capture protocol version Core requires for the durable path.
///
/// Re-exported at this historical path; the constant now lives with the backend-neutral seam
/// because both data planes reuse the same canonical request shape.
pub use crate::infrastructure::capture_session::CAPTURE_PROTOCOL_VERSION;

/// The reorder window overflowed: the stream's own cursor has already passed the
/// sequences that were dropped, so continuing on the same stream would freeze the
/// durable cursor. The session must end and resume from the committed cursor,
/// which re-requests the unacked range.
#[derive(Debug)]
pub struct ResyncRequired {
    pub committed: u64,
    pub dropped: usize,
}

impl std::fmt::Display for ResyncRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "capture reorder window overflowed; resyncing from committed sequence {} (dropped {})",
            self.committed, self.dropped
        )
    }
}

impl std::error::Error for ResyncRequired {}
/// Pending definitive gap proofs held while the cursor catches up.
const MAX_PENDING_PROOFS: usize = 32;

/// How many already-admitted batches one durable transaction may cover.
///
/// This bounds the *commit's* SQL work, not memory: the receive queue is already
/// bounded by `ConsumerConfig::queue_batches`/`queue_bytes`, and a drained batch
/// releases its byte permit exactly as it did before.
const MAX_COALESCE_BATCHES: usize = 64;

/// Hard cap on events per durable commit, matching `commit_durable`'s own bound.
const MAX_EVENTS_PER_COMMIT: usize = 256;

/// Bounded receive queue (design §10.1: count *and* bytes).
#[derive(Clone, Copy, Debug)]
pub struct ConsumerConfig {
    /// Batches that may wait for the writer.
    pub queue_batches: usize,
    /// Bytes that may wait for the writer.
    pub queue_bytes: usize,
    /// Reorder window event bound.
    pub window_events: usize,
    /// Reorder window byte bound.
    pub window_bytes: usize,
    /// Maximum events accepted in one batch (protocol error above this).
    pub max_batch_events: usize,
    /// Reconnect backoff.
    pub retry: Duration,
}

impl Default for ConsumerConfig {
    fn default() -> Self {
        Self {
            queue_batches: 64,
            queue_bytes: 8 * 1024 * 1024,
            window_events: DEFAULT_MAX_EVENTS,
            window_bytes: DEFAULT_MAX_BYTES,
            max_batch_events: 128,
            retry: Duration::from_secs(1),
        }
    }
}

/// Boxed ACK future, so the consumer needs no async-trait dependency.
pub type AckFuture<'a> = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>>;

/// Sends the durable ACK watermark to the Proxy.
///
/// Implemented by the transport adapter once `AckCapture` exists in the proto
/// (see `/tmp/opencode/visible-traffic-ack-rpc-interface.md`). Tests inject a
/// recording implementation; nothing else in this module may ACK.
pub trait CaptureAck: Send + Sync {
    fn ack(&self, epoch: String, through_sequence: u64) -> AckFuture<'_>;
}

/// Counters a consumer exposes to status.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConsumerCounters {
    pub batches: u64,
    /// Durable transactions actually executed.
    ///
    /// Compared with `batches` this is the coalescing factor. With
    /// `synchronous=FULL` every commit is an fsync, so commits per second is the
    /// ceiling of this path; a live spool delivers roughly one event per `tail`,
    /// so a one-batch-per-commit writer can never outrun one event per fsync.
    pub commits: u64,
    pub committed_events: u64,
    pub duplicates: u64,
    pub rejected: u64,
    pub stale: u64,
    pub overflowed: u64,
    pub gaps: u64,
    pub epoch_resets: u64,
    pub live_only: u64,
    pub acks: u64,
    pub ack_failures: u64,
    pub commit_failures: u64,
    pub last_committed_sequence: u64,
}

/// One batch on the accounted queue; the permit bounds the queue's bytes.
struct Queued {
    batch: v1::EventBatch,
    _permit: OwnedSemaphorePermit,
}

/// Durable capture consumer.
pub struct CaptureConsumer {
    traffic: Traffic,
    /// The injected data-plane transport. The consumer never names a generated gRPC client, so a
    /// Guard socket can only be opened with the Guard contract and a Proxy socket with the Proxy
    /// contract.
    session: Arc<dyn CaptureSession>,
    ack: Arc<dyn CaptureAck>,
    shutdown: CancellationToken,
    config: ConsumerConfig,
    /// The process's one capture probe, installed by `app.rs` before this
    /// consumer was spawned. Cloned, so the writer can mark phases without
    /// borrowing `traffic` mutably.
    probe: ConsumerProbe,
}

impl CaptureConsumer {
    pub fn new(
        traffic: Traffic,
        session: Arc<dyn CaptureSession>,
        ack: Arc<dyn CaptureAck>,
        shutdown: CancellationToken,
        config: ConsumerConfig,
    ) -> Self {
        // No environment read here: `app.rs` installs the probe once for the
        // whole process, so a reconnect cannot re-read it or reset its counters.
        let probe = traffic.consumer_probe().clone();
        Self {
            traffic,
            session,
            ack,
            shutdown,
            config,
            probe,
        }
    }

    /// Supervise the stream until shutdown. Reconnects with a bounded backoff;
    /// a producer without durable capture capability is waited for, never busy-looped.
    ///
    /// The probe summary is finished **here**, after every session has ended, so a
    /// mid-run reconnect can never consume it early.
    pub async fn run(self) {
        self.run_inner().await;
        self.probe.finish();
    }

    async fn run_inner(&self) {
        // One WARN per consecutive failure streak, then debug. A silent ingest
        // failure is what made a real Guard run look like an idle system: the
        // first failure is now visible without turning a retry loop into log spam.
        let mut failures = 0u64;
        loop {
            if self.shutdown.is_cancelled() {
                return;
            }
            match self.session().await {
                Ok(()) => failures = 0,
                Err(error) => {
                    if warn_on_first_failure(failures) {
                        tracing::warn!(
                            %error,
                            "durable capture session failed; retrying (subsequent failures at debug)"
                        );
                    } else {
                        tracing::debug!(%error, "durable capture stream ended; retrying");
                    }
                    failures = failures.saturating_add(1);
                }
            }
            tokio::select! {
                _ = self.shutdown.cancelled() => return,
                _ = tokio::time::sleep(self.config.retry) => {}
            }
        }
    }

    /// One connection lifetime: resume from the committed cursor and consume.
    ///
    /// Crate-visible so an adapter's integration test can drive exactly one session
    /// deterministically (no polling, no reconnect race); production uses `run`.
    pub(crate) async fn session(&self) -> anyhow::Result<()> {
        let readiness = self.session.readiness().await?;
        if !readiness.ready {
            // The producer cannot serve the durable spool yet (Proxy without the
            // capture protocol, Guard without a spool epoch or while halted). Wait
            // instead of duplicating the lossy live stream.
            tokio::select! {
                _ = self.shutdown.cancelled() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_secs(30)) => return Ok(()),
            }
        }
        // The producer identity is resolved together with readiness, so a Guard consumer resumes
        // from the Guard's own committed epoch and never adopts the Proxy's (and vice versa). A
        // ready result always carries a source; treating its absence as an error keeps a broken
        // adapter from committing unattributed rows.
        let source = readiness.source.ok_or_else(|| {
            anyhow::anyhow!("capture session reported ready without a producer source")
        })?;
        let epoch = self.traffic.capture_epoch_for(source.kind).await?;
        let after = match &epoch {
            Some(epoch) => self
                .traffic
                .capture_cursor(epoch.clone())
                .await?
                .unwrap_or(0),
            None => 0,
        };
        let stream = self
            .session
            .open(epoch.clone(), after, self.config.max_batch_events as u32)
            .await?;
        let (sender, receiver) = mpsc::channel::<Queued>(self.config.queue_batches.max(1));
        let bytes = Arc::new(Semaphore::new(self.config.queue_bytes.max(1)));
        // The writer signals this when the stream must be restarted from the
        // committed cursor; the reader stops consuming the old stream so the
        // session can end and the supervisor reconnect.
        let resync = CancellationToken::new();
        let writer = tokio::spawn(
            Writer {
                traffic: self.traffic.clone(),
                ack: self.ack.clone(),
                window: ReorderWindow::new(
                    after,
                    self.config.window_events,
                    self.config.window_bytes,
                ),
                next_expected: after + 1,
                epoch: epoch.unwrap_or_default(),
                proofs: Vec::new(),
                counters: ConsumerCounters::default(),
                resync: resync.clone(),
                probe: self.probe.clone(),
                source,
            }
            .run(receiver),
        );
        let result = self.read(stream, sender, bytes, resync).await;
        // Dropping the sender closes the writer; wait for its final commit so a
        // shutdown never abandons a batch mid-transaction.
        let counters = writer
            .await
            .map_err(|error| anyhow::anyhow!("capture writer task: {error}"))?;
        tracing::debug!(
            batches = counters.batches,
            commits = counters.commits,
            committed_events = counters.committed_events,
            acks = counters.acks,
            commit_failures = counters.commit_failures,
            last_committed_sequence = counters.last_committed_sequence,
            "durable capture writer finished"
        );
        result
    }

    /// Reader half: validate, bound and enqueue. Never touches SQLite.
    async fn read<S>(
        &self,
        mut stream: S,
        sender: mpsc::Sender<Queued>,
        bytes: Arc<Semaphore>,
        resync: CancellationToken,
    ) -> anyhow::Result<()>
    where
        S: Stream<Item = Result<v1::EventBatch, tonic::Status>> + Unpin,
    {
        loop {
            let batch = tokio::select! {
                _ = self.shutdown.cancelled() => return Ok(()),
                // A required resync invalidates this stream's position.
                _ = resync.cancelled() => return Ok(()),
                next = stream.next() => match next {
                    Some(batch) => batch?,
                    None => return Ok(()),
                },
            };
            anyhow::ensure!(
                batch.events.len() <= self.config.max_batch_events,
                "capture batch exceeds the configured event cap"
            );
            // Network receive: recorded on the trace clock the instant the
            // stream yielded the batch, before any queue wait. A whole delivery
            // shares this instant, so its bounds are equal here. The exact
            // source epoch is captured now: the batch is moved into the queue
            // below, and an absent epoch stays unknown rather than matching
            // another absent epoch.
            let trace = IngestTrace::global();
            let tracing = trace.enabled();
            let epoch = if tracing {
                batch_epoch_id(&batch).map(str::to_owned)
            } else {
                None
            };
            let (first_seq, last_seq) = if tracing {
                seq_range(&batch.events)
            } else {
                (0, 0)
            };
            if first_seq > 0
                && let (Some(epoch), Some(us)) = (epoch.as_deref(), trace.now_us())
            {
                trace.note_recv(epoch, first_seq, last_seq, us);
            }
            let weight = batch.events.iter().map(weight).sum::<usize>().max(1);
            let wanted = weight.min(self.config.queue_bytes.max(1));
            // Byte-accounted backpressure: await capacity, never drop silently.
            let permit = tokio::select! {
                _ = self.shutdown.cancelled() => return Ok(()),
                _ = resync.cancelled() => return Ok(()),
                permit = bytes.clone().acquire_many_owned(wanted as u32) => permit?,
            };
            // The admission instant is recorded before the send so a fast writer
            // cannot merge the group before its admission exists. A cancelled
            // send never commits, so the stale group is harmless.
            if first_seq > 0
                && let (Some(epoch), Some(us)) = (epoch.as_deref(), trace.now_us())
            {
                trace.note_admit(epoch, first_seq, last_seq, us);
            }
            // Stop admitting on cancellation; dropping sender closes the writer
            // queue, whose already-admitted prefix still drains through FULL
            // commits. This batch has not been ACKed and remains replayable.
            let sent = tokio::select! {
                _ = self.shutdown.cancelled() => return Ok(()),
                _ = resync.cancelled() => return Ok(()),
                result = sender.send(Queued {
                    batch,
                    _permit: permit,
                }) => result,
            };
            if sent.is_err() {
                return Ok(());
            }
        }
    }
}

/// First and last non-live spool sequence in a delivered batch.
fn seq_range(events: &[v1::Event]) -> (u64, u64) {
    let mut first = 0u64;
    let mut last = 0u64;
    for sequence in events
        .iter()
        .map(|event| event.capture_sequence)
        .filter(|sequence| *sequence > 0)
    {
        first = if first == 0 {
            sequence
        } else {
            first.min(sequence)
        };
        last = last.max(sequence);
    }
    (first, last)
}

/// Writer half: reorder, commit, then ACK.
struct Writer {
    traffic: Traffic,
    ack: Arc<dyn CaptureAck>,
    window: ReorderWindow,
    next_expected: u64,
    epoch: String,
    /// Definitive gap proofs ahead of the cursor, bounded.
    proofs: Vec<(u64, u64, String)>,
    counters: ConsumerCounters,
    /// Cancelled when the session must restart from the committed cursor.
    resync: CancellationToken,
    /// The installed consumer probe, cloned so marking a phase never borrows
    /// `traffic` mutably alongside `apply(&mut self)`.
    probe: ConsumerProbe,
    /// Source data plane, stamped onto every committed batch so a mixed
    /// installation attributes rows and cursors to the correct producer.
    source: CaptureSource,
}

impl Writer {
    async fn run(mut self, mut receiver: mpsc::Receiver<Queued>) -> ConsumerCounters {
        // A batch that belongs to a different epoch is held back so the epoch reset
        // keeps its own durable statement.
        let mut pending: Option<v1::EventBatch> = None;
        let probe = self.probe.clone();
        loop {
            // One bounded snapshot attempt at the loop top, before `begin_cycle`,
            // so it never runs inside a phase and costs nothing on the fast path.
            // Consequence, stated rather than glossed: no cycle is open at this
            // point, so `open_phase` honestly reports `none`. An in-flight phase
            // is visible only through the cumulative totals and the final flush.
            if let Some(line) = probe.maybe_snapshot() {
                tracing::info!(target: TARGET, %line, "core consumer probe snapshot");
            }
            // The guard closes this cycle on every exit path, including the
            // `return` arms below and any `?` inside `apply`.
            let mut cycle = probe.begin_cycle();
            let first = match pending.take() {
                Some(batch) => batch,
                None => match receiver.recv().await {
                    Some(queued) => queued.batch,
                    None => return self.counters,
                },
            };
            cycle.phase(Phase::Merge);
            let (batch, batches) = self.drain_ready(first, &mut receiver, &mut pending);
            let events = batch.events.len().min(u32::MAX as usize) as u32;
            cycle.phase(Phase::ApplyLoop);
            self.counters.batches += batches;
            // The queue permits were released as the batches were taken, so the
            // writer holds decoded work for one commit at a time and the receive
            // queue stays bounded exactly as before.
            // Only a cycle whose work completed may report a residual. On error
            // the guard is dropped instead, which records the cycle as unfinished
            // and invents nothing for the time it did not account.
            if let Err(error) = self.apply(batch).await {
                drop(cycle);
                if error.downcast_ref::<ResyncRequired>().is_some() {
                    // The committable prefix is already durable and ACKed; the
                    // dropped tail can only be re-requested on a new stream.
                    tracing::info!(%error, "capture stream resync requested");
                    self.resync.cancel();
                    return self.counters;
                }
                // No ACK and no cursor move: the spool keeps the range and replay
                // retries from the last committed cursor.
                self.counters.commit_failures += 1;
                tracing::warn!(%error, "durable capture commit failed; not acknowledging");
                self.resync.cancel();
                return self.counters;
            }
            cycle.finish(CycleCounts {
                events,
                batches: batches.min(u32::MAX as u64) as u32,
            });
        }
    }

    /// Merge the batches that are **already admitted** into the first one.
    ///
    /// A live spool hands over roughly one event per `tail` call, and
    /// `synchronous=FULL` makes every durable commit an fsync. Committing per
    /// delivered batch therefore caps this path at one event per fsync (team1:
    /// ~96 fsync/s at ~2 events per batch). Draining what is already queued costs
    /// no extra memory and adds no latency to the first batch: `try_recv` never
    /// waits, so the first batch is committed as soon as it is delivered.
    ///
    /// Returns the merged batch and how many delivered batches it represents.
    fn drain_ready(
        &self,
        first: v1::EventBatch,
        receiver: &mut mpsc::Receiver<Queued>,
        pending: &mut Option<v1::EventBatch>,
    ) -> (v1::EventBatch, u64) {
        let mut batch = first;
        let mut batches = 1u64;
        let mut events = batch.events.len();
        let epoch = batch_epoch(&batch);
        // The merged batch is pushed into the reorder window, which is itself bounded.
        // Merging past the window's remaining capacity would overflow it on the first
        // push and force a resync for a shape that is perfectly valid — a full group
        // arriving while the next event is already buffered. Bound by whichever is
        // smaller: the commit's event cap, or the room left in the window.
        let budget = MAX_EVENTS_PER_COMMIT.min(self.window.free_events().max(1));
        while batches < MAX_COALESCE_BATCHES as u64 && events < budget {
            let next = match receiver.try_recv() {
                Ok(queued) => queued.batch,
                // Empty or disconnected: commit what we have, never wait.
                Err(_) => break,
            };
            let next_epoch = batch_epoch(&next);
            // An epoch change must not be coalesced: `apply` commits the reset as its
            // own statement so the loss row cannot be interleaved with rows from the
            // previous epoch.
            if !epoch.is_empty() && !next_epoch.is_empty() && next_epoch != epoch {
                *pending = Some(next);
                break;
            }
            if events + next.events.len() > budget {
                *pending = Some(next);
                break;
            }
            events += next.events.len();
            batches += 1;
            batch.events.extend(next.events);
        }
        // Merge the per-delivery receive/admit bounds into one group for this
        // writer batch, keyed by the merged batch's exact epoch. If any
        // constituent is missing or lacks a bound, the merge clears that bound
        // rather than presenting a partial set as exact.
        let trace = IngestTrace::global();
        if trace.enabled() {
            let (first, last) = seq_range(&batch.events);
            if first > 0
                && let Some(epoch) = batch_epoch_id(&batch)
            {
                trace.merge_group(epoch, first, last);
            }
        }
        (batch, batches)
    }

    /// Move every releasable event from the reorder window into `run`.
    ///
    /// Bounded by the commit cap, so the run never exceeds what `commit_durable`
    /// accepts: a surplus stays in the window and is committed by the next flush, with
    /// the cursor already advanced over what was committed.
    fn release_contiguous(&mut self, run: &mut Vec<v1::Event>, through: &mut u64) {
        while run.len() < MAX_EVENTS_PER_COMMIT {
            let Some(event) = self.window.take(*through + 1) else {
                break;
            };
            *through = (*through).max(event.capture_sequence);
            run.push(event);
        }
    }

    /// Apply one delivered batch: epoch check, reorder, commit, ACK.
    async fn apply(&mut self, batch: v1::EventBatch) -> anyhow::Result<()> {
        let batch_epoch = batch_epoch(&batch);
        if !batch_epoch.is_empty() {
            // The probe's epoch label follows the data actually delivered, so a
            // resync shows up as `epoch_changed` instead of merging two series.
            self.traffic.consumer_probe().set_epoch(&batch_epoch);
        }
        // The writer has taken the merged batch off the channel. This is the
        // dequeue instant for every event in the merged group. It is keyed by
        // the **incoming** batch epoch, not the writer's current epoch: the
        // epoch reset below must not relabel a dequeue from the new epoch.
        let trace = IngestTrace::global();
        if trace.enabled() {
            let (first, last) = seq_range(&batch.events);
            if first > 0
                && !batch_epoch.is_empty()
                && let Some(us) = trace.now_us()
            {
                trace.note_dequeue(&batch_epoch, first, last, us);
            }
        }
        if self.epoch.is_empty() && !batch_epoch.is_empty() {
            // A fresh Core has no committed epoch yet: adopt the spool's epoch
            // without inventing a loss, since nothing was dropped.
            self.epoch = batch_epoch;
        } else if !batch_epoch.is_empty() && batch_epoch != self.epoch {
            // Epoch change resets the cursor with an explicit loss row, never a
            // silent renumber (design §9.10).
            let dropped = self.window.reset(0);
            // This commit is a real transaction with its own failure class: a `?`
            // here would lose it before `commit_chunk` ever runs, so it is recorded
            // explicitly and the error is still propagated unchanged.
            let reset = self
                .traffic
                .commit_durable(DurableBatch {
                    source: self.source.clone(),
                    epoch: batch_epoch.clone(),
                    through_sequence: 0,
                    events: Vec::new(),
                    losses: vec![LossRow {
                        service_id: "unknown".into(),
                        epoch: batch_epoch.clone(),
                        reason: "spool_epoch_change".into(),
                        first_seq: 1,
                        last_seq: 1,
                        count: dropped.len() as u64,
                        bytes_rejected: 0,
                    }],
                })
                .await;
            match reset {
                Ok(_) => self
                    .traffic
                    .consumer_probe()
                    .note_commit(CommitSource::EpochReset, 0, 0),
                Err(error) => {
                    self.traffic.consumer_probe().note_commit_failure();
                    return Err(error);
                }
            }
            self.counters.epoch_resets += 1;
            self.epoch = batch_epoch;
            self.next_expected = 1;
            self.proofs.clear();
        }

        let mut losses: Vec<LossRow> = Vec::new();
        // The contiguous run is accumulated as events arrive so an overflow can
        // commit what is already committable instead of discarding it.
        let mut run: Vec<v1::Event> = Vec::new();
        // Live-only events in this delivered batch. The buffer is bounded by the
        // existing 256-event ingest cap and the 256 KiB input-weight bound, and is
        // flushed before any durable event and at the delivered-batch boundary.
        let mut live = LiveBatch::new(MAX_EVENTS_PER_COMMIT);
        let mut through = self.next_expected.saturating_sub(1);
        let mut resync: Option<usize> = None;
        for event in batch.events {
            let sequence = event.capture_sequence;
            if sequence == 0 {
                // Live-only: ingest for visibility, but it cannot advance ACK.
                self.counters.live_only += 1;
                let mut slot = Some(event);
                // `try_push` leaves the event in the slot when the buffer must
                // flush first. An empty buffer always accepts, so this cannot spin.
                while !live.try_push(&mut slot) {
                    self.flush_live(&mut live).await;
                }
                if live.is_full() {
                    self.flush_live(&mut live).await;
                }
                continue;
            }
            // A durable event must never be committed before live events that were
            // delivered ahead of it. This preserves the old per-event ordering.
            self.flush_live(&mut live).await;
            if let Some((first, last)) = loss_range(&event) {
                // A definitive spool proof must name a plausible range. The
                // spool's own `lost_range_after` never names a sequence beyond
                // what was ever durable, and this consumer has only ever
                // committed up to `next_expected`; a proof ending past the
                // guard bound (u64::MAX-style, e.g. a producer bug) would pin
                // the cursor at infinity permanently and wedge replay.
                const PROOF_LIMIT: u64 = u64::MAX / 4;
                if last >= PROOF_LIMIT || first >= PROOF_LIMIT {
                    self.counters.gaps += 1;
                    tracing::warn!(
                        first,
                        last,
                        "implausible EventLoss range ignored (producer bug)"
                    );
                    continue;
                }
                // Definitive spool proof. Never inferred from arrival order.
                self.proofs.push((first, last, loss_reason(&event)));
                if self.proofs.len() > MAX_PENDING_PROOFS {
                    self.proofs.remove(0);
                }
                continue;
            }
            // Make room before inserting when the window is at capacity.
            //
            // `apply` pushes the whole batch before it drains, so occupancy peaks at
            // `held + batch`. A batch that supplies the *expected head* is processable
            // and must not overflow: each such event becomes contiguous the moment it
            // lands, so releasing the head first keeps occupancy bounded without
            // widening the window. Genuinely out-of-order events still overflow.
            if self.window.free_events() == 0 {
                self.release_contiguous(&mut run, &mut through);
            }
            match self.window.push(sequence, event) {
                ReorderOutcome::Duplicate => self.counters.duplicates += 1,
                ReorderOutcome::Contiguous | ReorderOutcome::Held => {}
                ReorderOutcome::Overflow => {
                    // Bounded memory wins over completeness, but never at the cost
                    // of committable work or a false loss:
                    //  1. drain and commit the contiguous prefix that is already
                    //     eligible, so the cursor advances over real data;
                    //  2. drop only the not-yet-contiguous remainder, which no ACK
                    //     has covered, so the spool resends it.
                    // That is a bounded deferral, not a gap, so no loss row is
                    // written and the cursor is never left behind real rows.
                    self.counters.overflowed += 1;
                    while let Some(event) = self.window.take(through + 1) {
                        through = through.max(event.capture_sequence);
                        run.push(event);
                    }
                    // The incoming event itself was refused, plus whatever the
                    // window still held.
                    let dropped = 1 + self.window.overflow().len();
                    // The stream cursor is already past these sequences, so they
                    // can only come back on a new stream. Stop consuming this
                    // batch here: committing a later sequence would skip the
                    // dropped one and advance the cursor over a hole.
                    resync = Some(dropped);
                    break;
                }
            }
        }

        // Release the contiguous run, apply any proof the new position reaches, and
        // commit in **bounded chunks**. A drain is capped at `MAX_EVENTS_PER_COMMIT`
        // because `commit_durable` rejects more, so a batch that fills a large expected
        // gap needs several commits. Each chunk is committed (and only then ACKed) at
        // its own cursor, so a later failure can never acknowledge beyond the last
        // durable chunk: replay resumes there and duplicates are rejected by sequence.
        loop {
            self.release_contiguous(&mut run, &mut through);
            let mut progressed = false;
            let mut remaining = Vec::new();
            for (first, last, reason) in std::mem::take(&mut self.proofs) {
                // `last > through` is required: a range that merely ends at the
                // committed cursor was already covered, and replaying the same
                // proof must not inflate the loss count.
                if first <= through + 1 && last > through {
                    // Provably absent: the cursor may skip it, and the loss is
                    // recorded in the same transaction as the skip.
                    losses.push(LossRow {
                        service_id: "unknown".into(),
                        epoch: self.epoch.clone(),
                        reason,
                        first_seq: first,
                        last_seq: last,
                        count: last - first + 1,
                        bytes_rejected: 0,
                    });
                    self.counters.gaps += 1;
                    through = through.max(last);
                    progressed = true;
                } else {
                    remaining.push((first, last, reason));
                }
            }
            self.proofs = remaining;

            if run.is_empty() && losses.is_empty() {
                if progressed {
                    // A proven gap uncovered buffered events: drain again.
                    continue;
                }
                break;
            }
            if let Err(error) = self
                .commit_chunk(
                    std::mem::take(&mut run),
                    std::mem::take(&mut losses),
                    through,
                )
                .await
            {
                // A durable failure must not additionally drop live events that were
                // already delivered in this batch. They were ingested per event before
                // r13, so they are still ingested here, best-effort, before the error
                // propagates. Nothing durable is touched by this flush.
                self.flush_live(&mut live).await;
                return Err(error);
            }
        }

        // Delivered-batch boundary: flush any live events that followed the last
        // durable event. This runs after the durable chunks, so `[live A, live B,
        // durable C, live D]` keeps A/B before C and D after it. It also runs before
        // the resync return, so an overflow `break` never strands a live tail.
        self.flush_live(&mut live).await;

        if let Some(dropped) = resync {
            // Everything committable is durable (and ACKed chunk by chunk). The dropped
            // tail is only recoverable from a fresh stream at the committed cursor, so
            // end this session explicitly. This must be evaluated even after an ACK
            // failure: the reader would otherwise keep consuming a stream that has
            // already passed the discarded sequences, stalling until the window fills
            // again. On reconnect the cursor is committed and the ACK is retried.
            return Err(ResyncRequired {
                committed: self.next_expected.saturating_sub(1),
                dropped,
            }
            .into());
        }
        Ok(())
    }

    /// Ingest one bounded live run, best-effort, and never propagate an error.
    ///
    /// `Phase::Live` wraps the whole flush, so its total remains comparable to the
    /// old per-event sum while its histogram is the new, separately named
    /// `live_batch[ms]`. `note_live` still fires once per event, so `live_events`
    /// and `live_ingested` stay true event counts; `note_live_batch` counts flushes.
    async fn flush_live(&mut self, live: &mut LiveBatch) -> bool {
        if live.is_empty() {
            return true;
        }
        let events = live.take();
        let count = events.len();
        let probe = self.probe.clone();
        probe.phase(Phase::Live);
        let ingested = self
            .traffic
            .ingest(v1::EventBatch {
                events,
                ..Default::default()
            })
            .await
            .is_ok();
        for _ in 0..count {
            probe.note_live(ingested);
        }
        probe.note_live_batch();
        probe.phase(Phase::ApplyLoop);
        ingested
    }

    /// Durably commit one bounded chunk, then ACK at its cursor.
    ///
    /// The ACK follows the commit unconditionally: a chunk that did not commit never
    /// advances the watermark, so replay resumes from the last durable prefix and the
    /// spool resends only what is missing.
    async fn commit_chunk(
        &mut self,
        run: Vec<v1::Event>,
        losses: Vec<LossRow>,
        through: u64,
    ) -> anyhow::Result<()> {
        let delivered = run.len().min(u32::MAX as usize) as u32;
        let outcome = match self
            .traffic
            .commit_durable(DurableBatch {
                source: self.source.clone(),
                epoch: self.epoch.clone(),
                through_sequence: through,
                events: run,
                losses,
            })
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                // A rolled-back transaction is not a commit and accepted no rows.
                self.traffic.consumer_probe().note_commit_failure();
                return Err(error);
            }
        };
        self.traffic.consumer_probe().note_commit(
            CommitSource::Chunk,
            delivered,
            outcome.accepted.min(u32::MAX as usize) as u32,
        );
        // Local ACK bookkeeping opens here, right after the commit returned and
        // before the counters/window/cursor block, so that block is attributed to
        // `ack_local` instead of inflating `index` (which closes inside
        // `commit_durable`).
        let probe = self.traffic.consumer_probe();
        probe.phase(Phase::AckLocal);
        self.counters.commits += 1;
        // Keep the window's duplicate floor in step with the committed cursor.
        self.window.drain_contiguous(through + 1);
        self.counters.committed_events += outcome.accepted as u64;
        self.counters.duplicates += outcome.duplicates as u64;
        self.counters.rejected += outcome.rejected as u64;
        self.counters.stale += outcome.stale as u64;
        self.next_expected = through + 1;
        self.counters.last_committed_sequence = through;
        // Only now, after the commit returned, may the watermark advance.
        probe.phase(Phase::AckRpc);
        let acked = self.ack.ack(self.epoch.clone(), through).await;
        probe.note_ack(acked.is_ok());
        match acked {
            Ok(()) => self.counters.acks += 1,
            Err(error) => {
                // A failed ACK costs a replay, never correctness: the cursor is
                // already durable, so the Proxy simply resends.
                self.counters.ack_failures += 1;
                tracing::debug!(%error, through, "capture ACK failed; replay will resend");
            }
        }
        probe.phase(Phase::ApplyLoop);
        Ok(())
    }
}

/// Spool epoch of a batch: the events own it, the batch id is the fallback.
fn batch_epoch(batch: &v1::EventBatch) -> String {
    batch_epoch_id(batch).unwrap_or_default().to_owned()
}

/// The exact source epoch, or `None` when both the events and the batch id are
/// empty. Tracing uses this form so two absent epochs are never treated as the
/// same epoch; the data path keeps the existing empty-string semantics.
fn batch_epoch_id(batch: &v1::EventBatch) -> Option<&str> {
    batch
        .events
        .iter()
        .find_map(|event| {
            (!event.spool_epoch_id.is_empty()).then_some(event.spool_epoch_id.as_str())
        })
        .or_else(|| (!batch.proxy_epoch_id.is_empty()).then_some(batch.proxy_epoch_id.as_str()))
}

/// A spool `EventLoss` that names a sequence range is definitive proof.
fn loss_range(event: &v1::Event) -> Option<(u64, u64)> {
    let v1::event::Payload::Loss(loss) = event.payload.as_ref()? else {
        return None;
    };
    (loss.first_sequence > 0 && loss.last_sequence >= loss.first_sequence)
        .then_some((loss.first_sequence, loss.last_sequence))
}

fn loss_reason(event: &v1::Event) -> String {
    match event.payload.as_ref() {
        Some(v1::event::Payload::Loss(loss)) if !loss.reason.is_empty() => loss.reason.clone(),
        _ => "spool_gap".into(),
    }
}

#[cfg(test)]
mod tests;

/// Whether a session failure is the first of its consecutive streak.
///
/// Exactly the first failure is logged at WARN; the rest stay at debug, so a persistent outage is
/// visible once without flooding the log, and a successful session resets the streak.
fn warn_on_first_failure(consecutive_failures: u64) -> bool {
    consecutive_failures == 0
}

/// Conservative event weight, mirroring the reorder window's accounting.
fn weight(event: &v1::Event) -> usize {
    use v1::event::Payload;
    let mut weight = 128
        + event.event_id.len()
        + event.service_id.len()
        + event.flow_id.len()
        + event.spool_epoch_id.len();
    match &event.payload {
        Some(Payload::Capture(capture)) => {
            weight += capture.preview.len() + capture.reason.len();
            weight += capture
                .headers
                .iter()
                .chain(capture.trailers.iter())
                .map(|header| header.name.len() + header.value.len() + 8)
                .sum::<usize>();
        }
        Some(Payload::Message(message)) => {
            weight += message.message_id.len() + message.protocol_id.len();
        }
        _ => {}
    }
    weight
}
