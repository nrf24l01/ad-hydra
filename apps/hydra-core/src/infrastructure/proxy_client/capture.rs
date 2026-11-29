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

use super::request;
use crate::modules::traffic::{
    DurableBatch, LossRow, Traffic,
    ingest::{DEFAULT_MAX_BYTES, DEFAULT_MAX_EVENTS, ReorderOutcome, ReorderWindow},
};
use hydra_wire::v1;
use std::{future::Future, path::PathBuf, pin::Pin, sync::Arc, time::Duration};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

/// Capture protocol version Core requires for the durable path.
pub const CAPTURE_PROTOCOL_VERSION: u32 = 1;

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
    socket: PathBuf,
    ack: Arc<dyn CaptureAck>,
    shutdown: CancellationToken,
    config: ConsumerConfig,
}

impl CaptureConsumer {
    pub fn new(
        traffic: Traffic,
        socket: PathBuf,
        ack: Arc<dyn CaptureAck>,
        shutdown: CancellationToken,
        config: ConsumerConfig,
    ) -> Self {
        Self {
            traffic,
            socket,
            ack,
            shutdown,
            config,
        }
    }

    /// Supervise the stream until shutdown. Reconnects with a bounded backoff;
    /// a Proxy without capture capability is waited for, never busy-looped.
    pub async fn run(self) {
        loop {
            if self.shutdown.is_cancelled() {
                return;
            }
            if let Err(error) = self.session().await {
                tracing::debug!(%error, "durable capture stream ended; retrying");
            }
            tokio::select! {
                _ = self.shutdown.cancelled() => return,
                _ = tokio::time::sleep(self.config.retry) => {}
            }
        }
    }

    /// One connection lifetime: resume from the committed cursor and consume.
    async fn session(&self) -> anyhow::Result<()> {
        let channel = super::connect(&self.socket).await?;
        let status = super::status(channel.clone()).await?;
        if status.capture_protocol_version < CAPTURE_PROTOCOL_VERSION {
            // The Proxy cannot serve the durable spool yet. Wait instead of
            // duplicating the lossy live stream.
            tokio::select! {
                _ = self.shutdown.cancelled() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_secs(30)) => return Ok(()),
            }
        }
        // Resume from the epoch Core last committed. An empty epoch means "adopt
        // whatever the spool is serving"; Core never guesses a sequence there.
        let epoch = self.traffic.capture_epoch().await?;
        let after = match &epoch {
            Some(epoch) => self
                .traffic
                .capture_cursor(epoch.clone())
                .await?
                .unwrap_or(0),
            None => 0,
        };
        let stream = hydra_wire::v1::proxy_telemetry_client::ProxyTelemetryClient::new(channel)
            .stream_telemetry(request(v1::StreamTelemetryRequest {
                max_events_per_batch: self.config.max_batch_events as u32,
                capture_protocol_version: CAPTURE_PROTOCOL_VERSION,
                spool_epoch_id: epoch.clone().unwrap_or_default(),
                after_sequence: after,
            }))
            .await?
            .into_inner();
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
            }
            .run(receiver),
        );
        let result = self.read(stream, sender, bytes, resync).await;
        // Dropping the sender closes the writer; wait for its final commit so a
        // shutdown never abandons a batch mid-transaction.
        writer
            .await
            .map_err(|error| anyhow::anyhow!("capture writer task: {error}"))?;
        result
    }

    /// Reader half: validate, bound and enqueue. Never touches SQLite.
    async fn read(
        &self,
        mut stream: tonic::Streaming<v1::EventBatch>,
        sender: mpsc::Sender<Queued>,
        bytes: Arc<Semaphore>,
        resync: CancellationToken,
    ) -> anyhow::Result<()> {
        loop {
            let batch = tokio::select! {
                _ = self.shutdown.cancelled() => return Ok(()),
                // A required resync invalidates this stream's position.
                _ = resync.cancelled() => return Ok(()),
                next = stream.message() => match next? {
                    Some(batch) => batch,
                    None => return Ok(()),
                },
            };
            anyhow::ensure!(
                batch.events.len() <= self.config.max_batch_events,
                "capture batch exceeds the configured event cap"
            );
            let weight = batch.events.iter().map(weight).sum::<usize>().max(1);
            let wanted = weight.min(self.config.queue_bytes.max(1));
            // Byte-accounted backpressure: await capacity, never drop silently.
            let permit = tokio::select! {
                _ = self.shutdown.cancelled() => return Ok(()),
                permit = bytes.clone().acquire_many_owned(wanted as u32) => permit?,
            };
            if sender
                .send(Queued {
                    batch,
                    _permit: permit,
                })
                .await
                .is_err()
            {
                return Ok(());
            }
        }
    }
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
}

impl Writer {
    async fn run(mut self, mut receiver: mpsc::Receiver<Queued>) {
        while let Some(queued) = receiver.recv().await {
            self.counters.batches += 1;
            // The queue permit is released when `queued` drops: the writer holds
            // at most one batch of decoded work at a time.
            if let Err(error) = self.apply(queued.batch).await {
                if error.downcast_ref::<ResyncRequired>().is_some() {
                    // The committable prefix is already durable and ACKed; the
                    // dropped tail can only be re-requested on a new stream.
                    tracing::info!(%error, "capture stream resync requested");
                    self.resync.cancel();
                    return;
                }
                // No ACK and no cursor move: the spool keeps the range and replay
                // retries from the last committed cursor.
                self.counters.commit_failures += 1;
                tracing::warn!(%error, "durable capture commit failed; not acknowledging");
                self.resync.cancel();
                return;
            }
        }
    }

    /// Apply one delivered batch: epoch check, reorder, commit, ACK.
    async fn apply(&mut self, batch: v1::EventBatch) -> anyhow::Result<()> {
        let batch_epoch = batch_epoch(&batch);
        if self.epoch.is_empty() && !batch_epoch.is_empty() {
            // A fresh Core has no committed epoch yet: adopt the spool's epoch
            // without inventing a loss, since nothing was dropped.
            self.epoch = batch_epoch;
        } else if !batch_epoch.is_empty() && batch_epoch != self.epoch {
            // Epoch change resets the cursor with an explicit loss row, never a
            // silent renumber (design §9.10).
            let dropped = self.window.reset(0);
            self.traffic
                .commit_durable(DurableBatch {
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
                .await?;
            self.counters.epoch_resets += 1;
            self.epoch = batch_epoch;
            self.next_expected = 1;
            self.proofs.clear();
        }

        let mut losses: Vec<LossRow> = Vec::new();
        // The contiguous run is accumulated as events arrive so an overflow can
        // commit what is already committable instead of discarding it.
        let mut run: Vec<v1::Event> = Vec::new();
        let mut through = self.next_expected.saturating_sub(1);
        let mut resync: Option<usize> = None;
        for event in batch.events {
            let sequence = event.capture_sequence;
            if sequence == 0 {
                // Live-only: ingest for visibility, but it cannot advance ACK.
                self.counters.live_only += 1;
                let _ = self
                    .traffic
                    .ingest(v1::EventBatch {
                        events: vec![event],
                        ..Default::default()
                    })
                    .await;
                continue;
            }
            if let Some((first, last)) = loss_range(&event) {
                // Definitive spool proof. Never inferred from arrival order.
                self.proofs.push((first, last, loss_reason(&event)));
                if self.proofs.len() > MAX_PENDING_PROOFS {
                    self.proofs.remove(0);
                }
                continue;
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

        // Release the rest of the contiguous run, then apply any proof the new
        // position reaches, and drain again: a proven gap can uncover buffered
        // events that become contiguous.
        loop {
            while let Some(event) = self.window.take(through + 1) {
                through = through.max(event.capture_sequence);
                run.push(event);
            }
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
            if !progressed {
                break;
            }
        }

        if run.is_empty() && losses.is_empty() {
            if let Some(dropped) = resync {
                return Err(ResyncRequired {
                    committed: self.next_expected.saturating_sub(1),
                    dropped,
                }
                .into());
            }
            return Ok(());
        }
        let outcome = self
            .traffic
            .commit_durable(DurableBatch {
                epoch: self.epoch.clone(),
                through_sequence: through,
                events: run,
                losses,
            })
            .await?;
        // Keep the window's duplicate floor in step with the committed cursor.
        self.window.drain_contiguous(through + 1);
        self.counters.committed_events += outcome.accepted as u64;
        self.counters.duplicates += outcome.duplicates as u64;
        self.counters.rejected += outcome.rejected as u64;
        self.counters.stale += outcome.stale as u64;
        self.next_expected = through + 1;
        self.counters.last_committed_sequence = through;
        // Only now, after the commit returned, may the watermark advance.
        match self.ack.ack(self.epoch.clone(), through).await {
            Ok(()) => self.counters.acks += 1,
            Err(error) => {
                // A failed ACK costs a replay, never correctness: the cursor is
                // already durable, so the Proxy simply resends.
                self.counters.ack_failures += 1;
                tracing::debug!(%error, through, "capture ACK failed; replay will resend");
            }
        }
        if let Some(dropped) = resync {
            // Everything committable is durable (and ACKed when the transport
            // allowed it). The dropped tail is only recoverable from a fresh
            // stream at the committed cursor, so end this session explicitly.
            // This must be evaluated even after an ACK failure: the reader would
            // otherwise keep consuming a stream that has already passed the
            // discarded sequences, stalling until the window fills again. On
            // reconnect the cursor is committed and the ACK is retried.
            return Err(ResyncRequired {
                committed: self.next_expected.saturating_sub(1),
                dropped,
            }
            .into());
        }
        Ok(())
    }
}

/// Spool epoch of a batch: the events own it, the batch id is the fallback.
fn batch_epoch(batch: &v1::EventBatch) -> String {
    batch
        .events
        .iter()
        .find_map(|event| (!event.spool_epoch_id.is_empty()).then(|| event.spool_epoch_id.clone()))
        .unwrap_or_else(|| batch.proxy_epoch_id.clone())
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
