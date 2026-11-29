use super::Rpc;
use crate::telemetry::Telemetry;
use crate::telemetry::capture_spool::{CaptureSpool, state::RangeState};
use hydra_wire::v1::{self, event::Payload, proxy_telemetry_server::ProxyTelemetry};
use prost::Message;
use std::sync::{Arc, atomic::Ordering};
use tokio::sync::{
    broadcast::error::{RecvError, TryRecvError},
    mpsc,
};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status};

pub(crate) const MAX_BATCH_EVENTS: u32 = 128;
/// Same bound as the diagnostics encoding cap; 1/16 of tonic's 4 MiB receive default.
pub(crate) const MAX_BATCH_BYTES: usize = 256 * 1024;
/// Core's per-event *field budget* (`traffic::repository::field`), not its 64 KiB
/// JSON-row limit: `encoded_len` bounds field bytes but not JSON escaping or
/// bytes-array expansion, so a JSON row can still be rejected as a whole batch.
pub(crate) const CORE_EVENT_BUDGET: usize = 49_152;

/// Reason codes for a proven missing durable range (design §9.10).
const GAP_TRIMMED: &str = "spool_trimmed";
const GAP_LOST: &str = "spool_gap";

fn loss_event(n: u64) -> v1::Event {
    v1::Event {
        event_id: uuid::Uuid::new_v4().to_string(),
        occurred_at: Some(crate::telemetry::timestamp()),
        payload: Some(Payload::Loss(v1::EventLoss {
            count: n,
            reason: "subscriber_lag".into(),
            ..Default::default()
        })),
        ..Default::default()
    }
}

/// A definitive missing-range marker.
///
/// Core advances its durable cursor past missing sequences **only** for a `Loss`
/// that names a range, and only after the spool proved the range absent. The
/// marker carries exactly the proto fields (`first_sequence`, `last_sequence`,
/// `spool_epoch_id`, `count`, `reason`); nothing is inferred from arrival order
/// or delay. `capture_sequence` is positive so Core cannot mistake it for a
/// live-only event, and it is consumed as a proof before the reorder window.
fn gap_event(epoch: &str, first: u64, last: u64, reason: &str) -> v1::Event {
    v1::Event {
        event_id: uuid::Uuid::new_v4().to_string(),
        occurred_at: Some(crate::telemetry::timestamp()),
        // A missing range can span services; no single service owns it. Core
        // records the aggregate under its own attribution.
        service_id: "unknown".into(),
        capture_sequence: first,
        spool_epoch_id: epoch.to_owned(),
        payload: Some(Payload::Loss(v1::EventLoss {
            count: last.saturating_sub(first).saturating_add(1),
            reason: reason.into(),
            first_sequence: first,
            last_sequence: last,
            spool_epoch_id: epoch.to_owned(),
        })),
        ..Default::default()
    }
}

fn gap_batch(epoch: &str, first: u64, last: u64, reason: &str) -> v1::EventBatch {
    v1::EventBatch {
        proxy_epoch_id: epoch.to_owned(),
        first_sequence: first,
        critical: false,
        events: vec![gap_event(epoch, first, last, reason)],
    }
}

/// Classify a range the spool has already shown to be absent.
///
/// Only `Trimmed` and `Lost` are proofs. `Present` means the records exist (so
/// skipping them would lose data), `NeverDurable` means they were never
/// assigned, and `Unknown` means the spool cannot prove one category — none of
/// those may produce a marker, and none may move the cursor.
fn gap_reason(spool: &CaptureSpool, first: u64, last: u64) -> Option<&'static str> {
    match spool.range_state(first, last) {
        RangeState::Trimmed => Some(GAP_TRIMMED),
        RangeState::Lost => Some(GAP_LOST),
        RangeState::Present | RangeState::NeverDurable | RangeState::Unknown => None,
    }
}

/// One thing to put on the wire, in stream order.
enum Out {
    /// A durable record with a positive `capture_sequence`.
    Event(Box<v1::Event>),
    /// A proven missing range, emitted before the record that follows it.
    Gap {
        first: u64,
        last: u64,
        reason: &'static str,
    },
}

/// Exact encoded size of `EventBatch.events` entries plus the sealed batch
/// header (epoch, `first_sequence`, `critical`).
fn batch_len(epoch_base: usize, first: u64, events_sum: usize) -> usize {
    // `first_sequence` (field 2, varint) and `critical` are only emitted when set;
    // `first_sequence > 0` always holds for a durable batch.
    let first_field = if first > 0 {
        1 + prost::encoding::encoded_len_varint(first)
    } else {
        0
    };
    epoch_base + first_field + events_sum
}

fn epoch_base(epoch: &str) -> usize {
    v1::EventBatch {
        proxy_epoch_id: epoch.to_owned(),
        ..Default::default()
    }
    .encoded_len()
}

fn seal(epoch: &str, events: Vec<v1::Event>) -> v1::EventBatch {
    let first = events.first().map_or(0, |event| event.capture_sequence);
    v1::EventBatch {
        proxy_epoch_id: epoch.to_owned(),
        first_sequence: first,
        critical: false,
        events,
    }
}

/// Shape ordered durable items into wire batches bounded by count **and** exact
/// encoded bytes.
///
/// - a proven gap is always its own single-event batch, emitted in place, so the
///   record after it is never delivered without its proof;
/// - an event above `CORE_EVENT_BUDGET` travels **alone**, including against a
///   healthy successor, so one oversized message cannot poison its neighbours;
/// - the byte accounting includes the sealed `first_sequence` field, so a
///   boundary batch cannot exceed the documented cap.
fn shape(epoch: &str, items: Vec<Out>, max_events: usize) -> Vec<v1::EventBatch> {
    let base = epoch_base(epoch);
    let max_events = max_events.clamp(1, MAX_BATCH_EVENTS as usize);
    let mut out = Vec::new();
    let mut batch: Vec<v1::Event> = Vec::new();
    let mut events_sum = 0usize;
    let flush = |batch: &mut Vec<v1::Event>, events_sum: &mut usize, out: &mut Vec<_>| {
        if !batch.is_empty() {
            out.push(seal(epoch, std::mem::take(batch)));
        }
        *events_sum = 0;
    };
    for item in items {
        match item {
            Out::Gap {
                first,
                last,
                reason,
            } => {
                flush(&mut batch, &mut events_sum, &mut out);
                out.push(gap_batch(epoch, first, last, reason));
            }
            Out::Event(event) => {
                let event = *event;
                let size = event_field_len(&event);
                let solo = event.encoded_len() > CORE_EVENT_BUDGET;
                if solo {
                    // Always alone, on both sides.
                    flush(&mut batch, &mut events_sum, &mut out);
                    out.push(seal(epoch, vec![event]));
                    continue;
                }
                let first = batch
                    .first()
                    .map_or(event.capture_sequence, |head| head.capture_sequence);
                let full = !batch.is_empty()
                    && (batch.len() >= max_events
                        || batch_len(base, first, events_sum.saturating_add(size))
                            > MAX_BATCH_BYTES);
                if full {
                    flush(&mut batch, &mut events_sum, &mut out);
                }
                events_sum = events_sum.saturating_add(size);
                batch.push(event);
            }
        }
    }
    flush(&mut batch, &mut events_sum, &mut out);
    out
}

/// A live event is best-effort: it carries no durable position, so it can never
/// advance Core's ACK cursor or enter its gap detection.
fn live_only(mut event: v1::Event) -> v1::Event {
    event.capture_sequence = 0;
    event.spool_epoch_id.clear();
    event
}

/// Send one frame, aborting if the client is gone, the stream is shutting down or
/// the peer lane failed. Every durable send goes through this, so a full 16-slot
/// channel can never pin the permit/claim past shutdown.
async fn send_frame(
    sender: &mpsc::Sender<Result<v1::EventBatch, Status>>,
    frame: v1::EventBatch,
    shutdown: &CancellationToken,
    cancel: &CancellationToken,
) -> bool {
    tokio::select! {
        _ = shutdown.cancelled() => false,
        _ = cancel.cancelled() => false,
        _ = sender.closed() => false,
        result = sender.send(Ok(frame)) => result.is_ok(),
    }
}

/// Durable lane: replay and tail are the same ordered stream.
///
/// Invariants this loop keeps, in order of importance:
///
/// 1. The cursor moves **only** after a record was actually sent, or after a
///    proven gap marker (`Trimmed`/`Lost`) was sent. A timeout, a `Present`
///    range, a `NeverDurable` range or an `Unknown` answer never moves it.
/// 2. Every returned record is checked for continuity. A hole *inside* the
///    returned run is proven and marked before the record that follows it, so
///    Core's reorder window can never hold a sequence that will not arrive.
/// 3. A hole above the valid records (torn tail) is reported from the spool's
///    authoritative hole index, so it is delivered even when nothing new is
///    appended.
/// 4. Any failure ends the whole stream (see `cancel`), so Core reconnects
///    instead of consuming a stream whose durable half is dead.
async fn durable_lane(
    spool: Arc<CaptureSpool>,
    sender: mpsc::Sender<Result<v1::EventBatch, Status>>,
    shutdown: CancellationToken,
    cancel: CancellationToken,
    mut epoch: String,
    mut after: u64,
    max_events: usize,
) {
    // Clamp a cursor the client claims beyond the spool: design §9.10 says the
    // missing range is a gap, not a false replay.
    let resolved = spool.resolved_through();
    if after > resolved {
        after = resolved;
    }
    loop {
        if shutdown.is_cancelled() || cancel.is_cancelled() || sender.is_closed() {
            return;
        }
        // (a) Cursor below the durable ACK floor: those sequences were committed
        // by an earlier Core and trimmed. That is a real loss for *this* consumer,
        // so it is proven and marked before anything else is sent.
        let acked = spool.status().acked_floor;
        if after < acked {
            let first = after.saturating_add(1);
            if !send_frame(
                &sender,
                gap_batch(&epoch, first, acked, GAP_TRIMMED),
                &shutdown,
                &cancel,
            )
            .await
            {
                return;
            }
            after = acked;
            continue;
        }
        // (b) Tail the ordered stream. `tail` waits (bounded) on the spool's
        // `Notify`, never a sleep poll.
        let batches = tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = cancel.cancelled() => return,
            result = spool.tail(&epoch, after, max_events) => match result {
                Ok(batches) => batches,
                // Durability is uncertain (poisoned spool) or the spool is gone.
                Err(_) => return fatal(&sender, &cancel).await,
            },
        };
        if batches.is_empty() {
            // Nothing is deliverable above the cursor. If the spool has an
            // authoritative hole there (a torn tail with no new append, or a hole
            // whose predecessors were already delivered), report it: Core's
            // reorder window must never wait for a sequence that cannot arrive.
            if let Some((first, last)) = spool.lost_range_after(after) {
                match gap_reason(&spool, first, last) {
                    Some(reason) => {
                        if !send_frame(
                            &sender,
                            gap_batch(&epoch, first, last, reason),
                            &shutdown,
                            &cancel,
                        )
                        .await
                        {
                            return;
                        }
                        after = last;
                        continue;
                    }
                    // `Present` would mean the records exist but replay did not
                    // return them; `Unknown` means the spool cannot prove one
                    // category. Neither may advance the cursor: end the stream so
                    // Core reconnects and asks again.
                    None => return fatal(&sender, &cancel).await,
                }
            }
            continue;
        }
        // (c) Walk every returned record with an expected-sequence check, carrying
        // `expected` across spool batches so a hole on a batch boundary is caught
        // too. Nothing is sent for a range the spool cannot prove.
        let mut items: Vec<Out> = Vec::new();
        let mut expected = after;
        // Set when a returned record sits behind a range the spool cannot prove.
        // The records *before* it are still delivered; nothing at or after it is.
        let mut unprovable = false;
        'batches: for batch in batches {
            epoch = batch.proxy_epoch_id.clone();
            for event in batch.events {
                let seq = event.capture_sequence;
                if seq == 0 || seq <= expected {
                    // Duplicate/stale: never move the cursor backwards.
                    continue;
                }
                if seq > expected.saturating_add(1) {
                    let first = expected.saturating_add(1);
                    let last = seq - 1;
                    match gap_reason(&spool, first, last) {
                        Some(reason) => items.push(Out::Gap {
                            first,
                            last,
                            reason,
                        }),
                        None => {
                            unprovable = true;
                            break 'batches;
                        }
                    }
                }
                expected = seq;
                items.push(Out::Event(Box::new(event)));
            }
        }
        for frame in shape(&epoch, items, max_events) {
            // A frame may carry the gap marker plus records: the cursor only
            // advances when the whole frame was accepted.
            let first = frame.events.first().map(|event| event.capture_sequence);
            let last = frame.events.last().map(|event| event.capture_sequence);
            if !send_frame(&sender, frame, &shutdown, &cancel).await {
                return;
            }
            if let (Some(first), Some(last)) = (first, last)
                && first > 0
            {
                after = after.max(last);
            }
        }
        if unprovable {
            // Everything before the unproven range was delivered and its cursor
            // advanced; the range itself is never skipped. End the stream so Core
            // reconnects and asks again.
            return fatal(&sender, &cancel).await;
        }
    }
}

/// Terminate both lanes: cancel the peer and surface a typed stream error so Core
/// reconnects instead of consuming a stream whose durable half has failed.
async fn fatal(sender: &mpsc::Sender<Result<v1::EventBatch, Status>>, cancel: &CancellationToken) {
    cancel.cancel();
    let _ = sender
        .send(Err(Status::unavailable("capture spool unavailable")))
        .await;
}

/// Live lane: lifecycle, rule, flag, parsed-message and loss events.
///
/// It is a separate task so durable replay can never be starved by live traffic
/// (or the reverse), and it forwards **no** capture events: those are delivered
/// once, by sequence, from the spool. Batches carry the spool epoch so Core's
/// epoch check does not treat a live batch as a spool reset.
async fn live_lane(
    telemetry: Arc<Telemetry>,
    epoch: String,
    mut events: tokio::sync::broadcast::Receiver<v1::Event>,
    sender: mpsc::Sender<Result<v1::EventBatch, Status>>,
    shutdown: CancellationToken,
    cancel: CancellationToken,
    max_events: usize,
) {
    let base_bytes = v1::EventBatch {
        proxy_epoch_id: epoch.clone(),
        ..Default::default()
    }
    .encoded_len();
    let max_events = max_events.clamp(1, MAX_BATCH_EVENTS as usize);
    let mut carry: Option<v1::Event> = None;
    loop {
        // One awaited receive starts the batch; no timer, so a lone event still
        // ships immediately. A carried event keeps FIFO order.
        let first = match carry.take() {
            Some(event) => event,
            None => {
                let next = tokio::select! {
                    _ = shutdown.cancelled() => return,
                    // The durable half failed: stop so the stream really ends.
                    _ = cancel.cancelled() => return,
                    // The client disconnected: stop and release the permit.
                    _ = sender.closed() => return,
                    event = events.recv() => event,
                };
                match next {
                    Ok(event) => event,
                    Err(RecvError::Lagged(n)) => {
                        telemetry.dropped.fetch_add(n, Ordering::Relaxed);
                        loss_event(n)
                    }
                    Err(RecvError::Closed) => return,
                }
            }
        };
        if matches!(first.payload, Some(Payload::Capture(_))) {
            continue;
        }
        let mut batch = vec![live_only(first)];
        let mut bytes = base_bytes + event_field_len(&batch[0]);
        let mut closed = false;
        // Drain only already-ready events, bounded by count and encoded bytes.
        // An event above Core's field budget travels alone so it cannot poison
        // up to 127 healthy neighbours through Core's all-or-nothing batch.
        if batch[0].encoded_len() <= CORE_EVENT_BUDGET {
            while batch.len() < max_events && bytes < MAX_BATCH_BYTES {
                if shutdown.is_cancelled() {
                    break;
                }
                match events.try_recv() {
                    Ok(event) => {
                        if matches!(event.payload, Some(Payload::Capture(_))) {
                            continue;
                        }
                        let event = live_only(event);
                        let size = event_field_len(&event);
                        // An event above Core's budget is carried alone, on both
                        // sides, so it cannot poison a healthy neighbour.
                        if event.encoded_len() > CORE_EVENT_BUDGET
                            || bytes.saturating_add(size) > MAX_BATCH_BYTES
                        {
                            carry = Some(event);
                            break;
                        }
                        bytes += size;
                        batch.push(event);
                    }
                    Err(TryRecvError::Lagged(n)) => {
                        // counted exactly once, where the gap is observed
                        telemetry.dropped.fetch_add(n, Ordering::Relaxed);
                        let marker = live_only(loss_event(n));
                        let size = event_field_len(&marker);
                        if bytes.saturating_add(size) > MAX_BATCH_BYTES {
                            carry = Some(marker);
                            break;
                        }
                        bytes += size;
                        batch.push(marker);
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Closed) => {
                        closed = true;
                        break;
                    }
                }
            }
        }
        let out = v1::EventBatch {
            proxy_epoch_id: epoch.clone(),
            first_sequence: 0,
            critical: false,
            events: batch,
        };
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = cancel.cancelled() => return,
            result = sender.send(Ok(out)) => if result.is_err() { return; }
        }
        if closed {
            return;
        }
    }
}

/// Releases the capture capability claim when the last lane exits, so a later
/// non-capturing Core is never told capture is supported.
struct CaptureSubscriber {
    telemetry: Arc<Telemetry>,
    active: bool,
}

impl Drop for CaptureSubscriber {
    fn drop(&mut self) {
        if self.active {
            self.telemetry.capture_stream_closed();
        }
    }
}

/// Encoded size of one `EventBatch.events` entry: tag (field 4, one byte) + length + body.
fn event_field_len(event: &v1::Event) -> usize {
    let body = event.encoded_len();
    1 + prost::encoding::encoded_len_varint(body as u64) + body
}

#[tonic::async_trait]
impl ProxyTelemetry for Rpc {
    type StreamTelemetryStream = ReceiverStream<Result<v1::EventBatch, Status>>;
    async fn stream_telemetry(
        &self,
        request: Request<v1::StreamTelemetryRequest>,
    ) -> Result<Response<Self::StreamTelemetryStream>, Status> {
        let request = request.into_inner();
        let requested = request.max_events_per_batch;
        if requested > MAX_BATCH_EVENTS {
            return Err(Status::invalid_argument("batch cap is 128"));
        }
        // Capture protocol version 0 is the legacy Core: it never parses capture
        // events, so the Proxy must not pretend they are delivered.
        let capture_capable = request.capture_protocol_version >= 1;
        let t = self.state.telemetry.clone();
        let permit = t
            .subscribers
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("at most four telemetry subscribers"))?;
        let mut events = t.events.subscribe();
        let (sender, receiver) = mpsc::channel(16);
        let shutdown = self.shutdown.clone();
        // A v1 consumer must not silently fall back to the lossy live path: it
        // would never ACK and would believe capture is durable. Refuse explicitly,
        // exactly like `AckCapture`, and make no capture-capability claim.
        let spool = if capture_capable {
            match t.capture_spool() {
                Some(spool) => Some(spool),
                None => {
                    return Err(Status::unavailable("capture spool unavailable"));
                }
            }
        } else {
            None
        };
        if capture_capable {
            t.capture_stream_opened();
        }
        // A capture-capable subscriber with the durable spool running consumes
        // capture by sequence from the spool (replay and tail are one ordered
        // stream, so there is no handoff gap and no duplicate live copy) while a
        // separate lane keeps the lossy live telemetry flowing.
        if let Some(spool) = spool {
            let max_events = (requested.max(1) as usize).min(MAX_BATCH_EVENTS as usize);
            let epoch = spool.epoch().to_owned();
            let mut after = request.after_sequence;
            if !request.spool_epoch_id.is_empty() && request.spool_epoch_id != epoch {
                // A different epoch cannot be resumed. Start at the new spool's
                // earliest retained record and let the spool prove the missing
                // prefix instead of replaying a stale cursor.
                after = 0;
            }
            // One cancellation token per stream: a fatal durable-lane error ends
            // the live lane too, so the gRPC stream actually terminates, Core
            // reconnects, and the permit/claim are released promptly.
            let cancel = CancellationToken::new();
            // Both lanes must exit before the subscriber slot and the capture
            // capability claim are released, so both hold a clone of each.
            let permit = Arc::new(permit);
            let guard = Arc::new(CaptureSubscriber {
                telemetry: t.clone(),
                active: true,
            });
            {
                let spool = spool.clone();
                let sender = sender.clone();
                let shutdown = shutdown.clone();
                let permit = permit.clone();
                let guard = guard.clone();
                let epoch = epoch.clone();
                let cancel = cancel.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = guard;
                    durable_lane(spool, sender, shutdown, cancel, epoch, after, max_events).await;
                });
            }
            {
                let telemetry = t.clone();
                let sender = sender.clone();
                let shutdown = shutdown.clone();
                let permit = permit.clone();
                let guard = guard.clone();
                let cancel = cancel.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = guard;
                    live_lane(
                        telemetry, epoch, events, sender, shutdown, cancel, max_events,
                    )
                    .await;
                });
            }
            drop(sender);
            return Ok(Response::new(ReceiverStream::new(receiver)));
        }
        tokio::spawn(async move {
            let _permit = permit;
            let _capture = CaptureSubscriber {
                telemetry: t.clone(),
                active: capture_capable,
            };
            // proto3 default 0 keeps the legacy one-event-per-batch behaviour.
            let max_events = requested.max(1) as usize;
            let base_bytes = v1::EventBatch {
                proxy_epoch_id: t.epoch.clone(),
                ..Default::default()
            }
            .encoded_len();
            let mut carry: Option<v1::Event> = None;
            loop {
                // One awaited receive starts the batch; no timer, so a lone event
                // still ships immediately. A carried event keeps FIFO order.
                let first = match carry.take() {
                    Some(event) => event,
                    None => {
                        let next = tokio::select! {
                            _ = shutdown.cancelled() => break,
                            _ = sender.closed() => break,
                            event = events.recv() => event,
                        };
                        match next {
                            Ok(event) => event,
                            Err(RecvError::Lagged(n)) => {
                                t.dropped.fetch_add(n, Ordering::Relaxed);
                                loss_event(n)
                            }
                            Err(RecvError::Closed) => break,
                        }
                    }
                };
                let mut batch = vec![first];
                let mut bytes = base_bytes + event_field_len(&batch[0]);
                let mut closed = false;
                // Drain only already-ready events, bounded by count and encoded bytes.
                // An event above Core's field budget travels alone so it cannot poison
                // up to 127 healthy neighbours through Core's all-or-nothing batch.
                // Residual: Core also rejects any event whose JSON row exceeds 64 KiB
                // (escaping / bytes-array expansion), which this guard does not bound.
                if batch[0].encoded_len() <= CORE_EVENT_BUDGET {
                    while batch.len() < max_events && bytes < MAX_BATCH_BYTES {
                        if shutdown.is_cancelled() {
                            break;
                        }
                        match events.try_recv() {
                            Ok(event) => {
                                let size = event_field_len(&event);
                                if event.encoded_len() > CORE_EVENT_BUDGET
                                    || bytes.saturating_add(size) > MAX_BATCH_BYTES
                                {
                                    carry = Some(event);
                                    break;
                                }
                                bytes += size;
                                batch.push(event);
                            }
                            Err(TryRecvError::Lagged(n)) => {
                                // counted exactly once, where the gap is observed
                                t.dropped.fetch_add(n, Ordering::Relaxed);
                                let marker = loss_event(n);
                                let size = event_field_len(&marker);
                                if bytes.saturating_add(size) > MAX_BATCH_BYTES {
                                    carry = Some(marker);
                                    break;
                                }
                                bytes += size;
                                batch.push(marker);
                            }
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Closed) => {
                                closed = true;
                                break;
                            }
                        }
                    }
                }
                let out = v1::EventBatch {
                    proxy_epoch_id: t.epoch.clone(),
                    events: batch,
                    ..Default::default()
                };
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    result = sender.send(Ok(out)) => if result.is_err() { break; }
                }
                if closed {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(receiver)))
    }
    type StreamCriticalStream = ReceiverStream<Result<v1::EventBatch, Status>>;
    async fn stream_critical(
        &self,
        request: Request<v1::StreamCriticalRequest>,
    ) -> Result<Response<Self::StreamCriticalStream>, Status> {
        let request = request.into_inner();
        if request.proxy_epoch_id.len() > 64 {
            return Err(Status::invalid_argument("invalid epoch"));
        }
        let t = self.state.telemetry.clone();
        let permit = t
            .subscribers
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("subscriber limit"))?;
        let spool = t
            .critical
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| Status::unavailable("critical spool unavailable"))?;
        let (sender, receiver) = mpsc::channel(16);
        let shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut epoch = request.proxy_epoch_id;
            let mut after = request.after_sequence;
            loop {
                let batches = match spool.replay(&epoch, after, 16).await {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = sender.send(Err(Status::unavailable(e.to_string()))).await;
                        break;
                    }
                };
                for batch in batches {
                    epoch = batch.proxy_epoch_id.clone();
                    after = batch.first_sequence + batch.events.len() as u64 - 1;
                    tokio::select! {_=shutdown.cancelled()=>return,result=sender.send(Ok(batch))=>if result.is_err(){return}}
                }
                tokio::select! {_=shutdown.cancelled()=>break,_=sender.closed()=>break,_=tokio::time::sleep(std::time::Duration::from_millis(100))=>{}}
            }
        });
        Ok(Response::new(ReceiverStream::new(receiver)))
    }
    async fn ack_critical(
        &self,
        request: Request<v1::AckCriticalRequest>,
    ) -> Result<Response<v1::AckCriticalReply>, Status> {
        let request = request.into_inner();
        let spool = self
            .state
            .telemetry
            .critical
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| Status::unavailable("critical spool unavailable"))?;
        let acknowledged_through = spool
            .ack(&request.proxy_epoch_id, request.through_sequence)
            .await
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        Ok(Response::new(v1::AckCriticalReply {
            acknowledged_through,
        }))
    }
}
