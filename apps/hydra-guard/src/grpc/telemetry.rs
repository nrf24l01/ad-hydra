//! `GuardTelemetry` implementation.
//!
//! One bounded server-streaming consumer of the durable spool. Core sends its
//! last committed sequence, Guard tails from there, and Core ACKs only after its
//! SQLite commit. A second concurrent consumer is refused so the durable
//! timeline cannot be split into duplicate rows.

use super::{MAX_BATCH_EVENTS, MAX_TAIL_EVENTS, Rpc};
use hydra_wire::guard::guard_telemetry_server::GuardTelemetry;
use hydra_wire::v1::{Event, EventBatch, EventLoss, StreamTelemetryRequest};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

pub type TelemetryStream = ReceiverStream<Result<EventBatch, Status>>;

#[tonic::async_trait]
impl GuardTelemetry for Rpc {
    type StreamTelemetryStream = TelemetryStream;

    async fn stream_telemetry(
        &self,
        request: Request<StreamTelemetryRequest>,
    ) -> Result<Response<Self::StreamTelemetryStream>, Status> {
        let request = request.into_inner();
        let spool = self
            .spool
            .clone()
            .ok_or_else(|| Status::failed_precondition("guard capture spool is unavailable"))?;
        // One consumer: the durable timeline has a single ACK floor. A second
        // stream would double-deliver and make loss accounting ambiguous.
        let permit =
            self.telemetry.clone().try_acquire_owned().map_err(|_| {
                Status::already_exists("a guard telemetry consumer is already active")
            })?;
        // Reject an unsupported capture protocol version rather than serving a
        // shape the caller did not ask for. 0 is "unspecified/legacy" and is
        // accepted; any other value must match this build.
        if request.capture_protocol_version != 0
            && request.capture_protocol_version != crate::CAPTURE_PROTOCOL_VERSION
        {
            return Err(Status::failed_precondition(format!(
                "unsupported capture protocol version {}",
                request.capture_protocol_version
            )));
        }
        // A non-empty mismatch is a capture-epoch change, not a client error:
        // this Guard no longer owns the spool the caller committed against, so
        // its cursor cannot be resumed. Serve the current epoch from the start
        // (sequence 0) so Core's existing consumer records an explicit
        // `spool_epoch_change` + reset window instead of silently reusing a
        // stale cursor. This matches the Proxy data plane. ACK stays strict and
        // epoch-scoped: old data is never acknowledged against the new epoch.
        let mut after =
            if request.spool_epoch_id.is_empty() || request.spool_epoch_id == spool.epoch() {
                request.after_sequence
            } else {
                0
            };
        let batch_max = if request.max_events_per_batch == 0 {
            MAX_BATCH_EVENTS
        } else {
            request.max_events_per_batch.min(MAX_BATCH_EVENTS)
        };
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        let shutdown = self.shutdown.clone();
        let epoch = spool.epoch().to_owned();
        tokio::spawn(async move {
            // Hold the permit for the whole stream lifetime.
            let _permit = permit;
            loop {
                if shutdown.is_cancelled() {
                    break;
                }
                // Core only moves its cursor over contiguous records or an
                // explicit loss, so every proven absence must be reported
                // before tailing, or replay wedges forever behind the hole.
                let proofs = [
                    spool
                        .floor_gap_after(&epoch, after)
                        .map(|(first, last)| (first, last, "spool_floor_advanced")),
                    spool
                        .lost_range_after(after)
                        .map(|(first, last)| (first, last, "spool_hole")),
                ];
                if let Some((first, last, reason)) = proofs.into_iter().flatten().next() {
                    let batch = EventBatch {
                        proxy_epoch_id: epoch.clone(),
                        first_sequence: first,
                        critical: false,
                        events: vec![Event {
                            event_id: format!("spool-loss-{first}-{last}"),
                            capture_sequence: first,
                            spool_epoch_id: epoch.clone(),
                            payload: Some(hydra_wire::v1::event::Payload::Loss(EventLoss {
                                count: last - first + 1,
                                reason: reason.to_owned(),
                                first_sequence: first,
                                last_sequence: last,
                                spool_epoch_id: epoch.clone(),
                            })),
                            ..Default::default()
                        }],
                    };
                    if sender.send(Ok(batch)).await.is_err() {
                        return;
                    }
                    after = last.max(after);
                    continue;
                }
                let batches = match spool.tail(&epoch, after, MAX_TAIL_EVENTS).await {
                    Ok(batches) => batches,
                    Err(_) => break,
                };
                if batches.is_empty() {
                    // The spool already waits internally; a short yield avoids
                    // a tight loop when it returns immediately.
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                    }
                    continue;
                }
                for batch in batches {
                    // Split a durable batch into bounded wire batches; never
                    // discard the tail of one.
                    for chunk in batch.events.chunks(batch_max as usize) {
                        if chunk.is_empty() {
                            continue;
                        }
                        let first = chunk.first().map_or(after, |event| event.capture_sequence);
                        let last = chunk.last().map_or(first, |event| event.capture_sequence);
                        let batch = EventBatch {
                            proxy_epoch_id: epoch.clone(),
                            first_sequence: first,
                            critical: false,
                            events: chunk.to_vec(),
                        };
                        if sender.send(Ok(batch)).await.is_err() {
                            return;
                        }
                        after = last.max(after);
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(receiver)))
    }
}
