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
/// `Present`/`NeverDurable` return `None`: the caller then emits no marker, so a
/// delay or an out-of-order event can never be turned into a gap.
fn gap_reason(spool: &CaptureSpool, first: u64, last: u64) -> Option<&'static str> {
    match spool.range_state(first, last) {
        RangeState::Trimmed => Some(GAP_TRIMMED),
        // `Lost` is a recovered hole; `Unknown` means the bounded hole list
        // overflowed, but the record is still absent from the durable index.
        RangeState::Lost | RangeState::Unknown => Some(GAP_LOST),
        RangeState::Present | RangeState::NeverDurable => None,
    }
}

/// Wrap durable events into wire batches bounded by count **and** encoded bytes.
///
/// The spool already batches at 128 events / 256 KiB, but its accounting is the
/// sum of event bodies; this is the exact `EventBatch` bound Core enforces. An
/// event above Core's per-event budget travels alone so one oversized message
/// cannot poison its healthy neighbours.
fn shape(epoch: &str, events: Vec<v1::Event>, max_events: usize) -> Vec<v1::EventBatch> {
    let base = v1::EventBatch {
        proxy_epoch_id: epoch.to_owned(),
        ..Default::default()
    }
    .encoded_len();
    let max_events = max_events.clamp(1, MAX_BATCH_EVENTS as usize);
    let mut out = Vec::new();
    let mut batch: Vec<v1::Event> = Vec::new();
    let mut bytes = base;
    for event in events {
        let size = event_field_len(&event);
        let solo = event.encoded_len() > CORE_EVENT_BUDGET;
        let flush = !batch.is_empty()
            && (solo || batch.len() >= max_events || bytes.saturating_add(size) > MAX_BATCH_BYTES);
        if flush {
            out.push(seal(epoch, std::mem::take(&mut batch)));
            bytes = base;
        }
        bytes = bytes.saturating_add(size);
        batch.push(event);
    }
    if !batch.is_empty() {
        out.push(seal(epoch, batch));
    }
    out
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

/// A live event is best-effort: it carries no durable position, so it can never
/// advance Core's ACK cursor or enter its gap detection.
fn live_only(mut event: v1::Event) -> v1::Event {
    event.capture_sequence = 0;
    event.spool_epoch_id.clear();
    event
}

/// Durable lane: replay and tail are the same ordered stream.
///
/// One worker owns the durable cursor. It never blocks a socket on the spool
/// (the spool is an in-process channel + bounded `Notify` wait), never sleeps to
/// poll, and exits as soon as the client channel closes.
async fn durable_lane(
    spool: Arc<CaptureSpool>,
    sender: mpsc::Sender<Result<v1::EventBatch, Status>>,
    shutdown: CancellationToken,
    mut epoch: String,
    mut after: u64,
    max_events: usize,
) {
    loop {
        if shutdown.is_cancelled() || sender.is_closed() {
            return;
        }
        // The cursor is below the earliest retained record: those sequences were
        // trimmed after Core committed them (or lost before it did). The spool
        // proves which; a delayed event never produces a marker.
        if after > 0 {
            let earliest = spool.earliest_seq();
            if earliest > after.saturating_add(1) {
                let first = after + 1;
                let last = earliest - 1;
                if let Some(reason) = gap_reason(&spool, first, last)
                    && sender
                        .send(Ok(gap_batch(&epoch, first, last, reason)))
                        .await
                        .is_err()
                {
                    return;
                }
                after = last;
            }
        }
        let batches = tokio::select! {
            _ = shutdown.cancelled() => return,
            result = spool.tail(&epoch, after, max_events) => match result {
                Ok(batches) => batches,
                // Durability is uncertain (poisoned spool) or the spool is
                // gone. End the stream instead of serving a stream that looks
                // contiguous but is not; Core reconnects.
                Err(_) => return,
            },
        };
        if batches.is_empty() {
            // Nothing durable above the cursor. If the spool proves the rest of
            // the durable range absent, say so: Core's reorder window must never
            // wait for a sequence that can never arrive.
            let durable = spool.status().durable_seq;
            if after < durable {
                let first = after + 1;
                if let Some(reason) = gap_reason(&spool, first, durable)
                    && sender
                        .send(Ok(gap_batch(&epoch, first, durable, reason)))
                        .await
                        .is_err()
                {
                    return;
                }
                after = durable;
            }
            continue;
        }
        // The spool returns only valid durable records, in sequence order, so a
        // skip between the cursor and the first delivered record is a proven
        // hole — the single case where a gap marker is legitimate.
        let first_delivered = batches
            .first()
            .and_then(|batch| batch.events.first())
            .map_or(after.saturating_add(1), |event| event.capture_sequence);
        if first_delivered > after.saturating_add(1) {
            let first = after + 1;
            let last = first_delivered - 1;
            if let Some(reason) = gap_reason(&spool, first, last)
                && sender
                    .send(Ok(gap_batch(&epoch, first, last, reason)))
                    .await
                    .is_err()
            {
                return;
            }
            after = last;
        }
        for batch in batches {
            epoch = batch.proxy_epoch_id.clone();
            let events = batch.events;
            if let Some(last) = events.last() {
                after = after.max(last.capture_sequence);
            }
            for out in shape(&epoch, events, max_events) {
                if sender.send(Ok(out)).await.is_err() {
                    return;
                }
            }
        }
    }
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
        if capture_capable {
            t.capture_stream_opened();
        }
        // A capture-capable subscriber with the durable spool running consumes
        // capture by sequence from the spool (replay and tail are one ordered
        // stream, so there is no handoff gap and no duplicate live copy) while a
        // separate lane keeps the lossy live telemetry flowing.
        if capture_capable && let Some(spool) = t.capture_spool() {
            let max_events = (requested.max(1) as usize).min(MAX_BATCH_EVENTS as usize);
            let epoch = spool.epoch().to_owned();
            let mut after = request.after_sequence;
            if !request.spool_epoch_id.is_empty() && request.spool_epoch_id != epoch {
                // A different epoch cannot be resumed. Start at the new spool's
                // earliest retained record and let the spool prove the missing
                // prefix instead of replaying a stale cursor.
                after = 0;
            }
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
                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = guard;
                    durable_lane(spool, sender, shutdown, epoch, after, max_events).await;
                });
            }
            {
                let telemetry = t.clone();
                let sender = sender.clone();
                let shutdown = shutdown.clone();
                let permit = permit.clone();
                let guard = guard.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = guard;
                    live_lane(telemetry, epoch, events, sender, shutdown, max_events).await;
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
