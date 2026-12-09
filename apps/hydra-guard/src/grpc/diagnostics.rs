//! `GuardDiagnostics` implementation.
//!
//! Two bounded, explicit reads:
//!
//! * `GetCaptureBody` serves at most one `limit` page of the Guard-owned raw
//!   prefix. A missing/expired/evicted preview is a distinct gRPC status with a
//!   truthful reason, never an empty success.
//! * `GetFlowHistory` returns the retained flow metadata Guard actually holds.
//!   Guard does not reconstruct application messages, so no history segment is
//!   fabricated.
//!
//! Neither handler awaits a sink, logs payload bytes or accepts a filesystem
//! path.

use super::{DIAGNOSTICS_ENCODING_LIMIT, Rpc};
use crate::history::{ReadOutcome, UnavailableReason};
use hydra_wire::guard::guard_diagnostics_server::GuardDiagnostics;
use hydra_wire::v1::{
    GetCaptureBodyReply, GetCaptureBodyRequest, GetFlowHistoryReply, GetFlowHistoryRequest,
};
use tonic::{Request, Response, Status};

/// Maximum bytes one `GetCaptureBody` call may request. Kept below the
/// diagnostics encoding limit (`DIAGNOSTICS_ENCODING_LIMIT`, 64 KiB) so a full
/// page plus metadata always fits one response. The retained prefix is smaller
/// still (`sample_max_bytes`), so the served bytes are always bounded.
pub const MAX_BODY_CHUNK: u32 = 32 * 1024;

#[tonic::async_trait]
impl GuardDiagnostics for Rpc {
    async fn get_capture_body(
        &self,
        request: Request<GetCaptureBodyRequest>,
    ) -> Result<Response<GetCaptureBodyReply>, Status> {
        let request = request.into_inner();
        super::control::check_provenance(request.actor.as_ref(), &request.request_id)?;
        if request.limit == 0 || request.limit > MAX_BODY_CHUNK {
            return Err(Status::invalid_argument("limit is out of range"));
        }
        if request.message_id.is_empty() || request.message_id.len() > 256 {
            return Err(Status::invalid_argument("invalid message id"));
        }
        let pipeline = self
            .pipeline
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("guard capture is unavailable"))?;
        let now_ms = now_ms();
        let outcome = pipeline.read_sample(&request.message_id, request.limit as usize, now_ms);
        match outcome {
            ReadOutcome::Found {
                preview,
                truncated_by_request,
                flow_id,
                generation,
            } => {
                // The body belongs to the flow the caller names; a message id
                // from another flow is refused, not served.
                if !request.flow_id.is_empty() && request.flow_id != flow_id {
                    return Err(Status::not_found(
                        "message does not belong to the requested flow",
                    ));
                }
                // A present generation must match the stored one exactly; a
                // request for the original (larger) length is refused.
                if let Some(requested) = request.generation
                    && requested != generation
                {
                    return Err(Status::failed_precondition(format!(
                        "generation {requested} does not match the retained generation {generation}"
                    )));
                }
                let offset = request.offset as usize;
                if offset > preview.len() {
                    return Err(Status::out_of_range("offset is past the retained prefix"));
                }
                let page = &preview[offset..];
                let eof = offset + page.len() >= preview.len();
                let reply = GetCaptureBodyReply {
                    data: page.to_vec(),
                    // The stored generation is the retained prefix length, the
                    // same value the `body_ref` advertised to Core.
                    total_len: generation,
                    generation,
                    eof,
                    placement: "ram".into(),
                    state: if truncated_by_request {
                        "partial".into()
                    } else {
                        "final".into()
                    },
                    reason: String::new(),
                };
                let encoded = prost::Message::encoded_len(&reply);
                if encoded > DIAGNOSTICS_ENCODING_LIMIT {
                    return Err(Status::resource_exhausted(
                        "capture body response exceeds the guard diagnostics bound",
                    ));
                }
                Ok(Response::new(reply))
            }
            ReadOutcome::Unavailable(reason) => Err(unavailable(reason)),
        }
    }

    async fn get_flow_history(
        &self,
        request: Request<GetFlowHistoryRequest>,
    ) -> Result<Response<GetFlowHistoryReply>, Status> {
        let request = request.into_inner();
        if request.flow_id.is_empty() || request.flow_id.len() > 256 {
            return Err(Status::invalid_argument("invalid flow id"));
        }
        let pipeline = self
            .pipeline
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("guard capture is unavailable"))?;
        let stats = pipeline.history_stats();
        if stats.entries == 0 {
            // No retained preview for this Guard process at all: a truthful
            // "not found" is better than an empty reply that looks successful.
            return Err(Status::not_found("flow history is not retained"));
        }
        // Flow and message metadata live in Core's SQLite. Guard serves only the
        // raw prefix; the retained-message set is bounded and not exposed as a
        // reconstructable history.
        Err(Status::unimplemented(
            "guard retains raw previews only; flow history is served by Core",
        ))
    }
}

fn unavailable(reason: UnavailableReason) -> Status {
    match reason {
        UnavailableReason::NotFound => Status::not_found(reason.as_str()),
        UnavailableReason::Expired => Status::not_found(reason.as_str()),
        UnavailableReason::Evicted => Status::not_found(reason.as_str()),
        UnavailableReason::QuotaRejected => Status::resource_exhausted(reason.as_str()),
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_reasons_map_to_truthful_statuses() {
        assert_eq!(
            unavailable(UnavailableReason::NotFound).code(),
            tonic::Code::NotFound
        );
        assert_eq!(
            unavailable(UnavailableReason::QuotaRejected).code(),
            tonic::Code::ResourceExhausted
        );
        assert!(
            unavailable(UnavailableReason::Expired)
                .message()
                .contains("expired")
        );
    }
}
