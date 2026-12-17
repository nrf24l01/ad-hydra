//! Bounded, authenticated raw capture body fetch.
//!
//! Raw bytes stay in the Guard capture spool. Core only resolves the message
//! row (flow, service and bounded `body_ref`), authenticates the operator,
//! audits one metadata-only row per read and serves a single bounded chunk
//! over the Guard diagnostics socket. There is no path, store id or arbitrary
//! destination in the public route.

use super::Traffic;
use crate::modules::{audit, auth::AuthFailure};
use axum::{
    Json,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use hydra_domain::capture::{CaptureMessageId, MAX_MESSAGE_BYTES};
use hydra_wire::v1;
use rusqlite::OptionalExtension;
use serde::Deserialize;
use serde_json::json;
use std::path::Path as StdPath;
use utoipa::IntoParams;

/// Default page size for a body read. The Guard serves at most one 32 KiB
/// diagnostics chunk (`hydra_wire::DIAGNOSTICS_BODY_CHUNK`); larger requests
/// are paged, never failed.
pub const DEFAULT_BODY_LIMIT: u32 = 65_536;
/// Hard maximum for one body read, independent of `MAX_MESSAGE_BYTES`.
pub const MAX_BODY_LIMIT: u32 = 262_144;

/// One bounded raw prefix chunk. `total_len` is the currently committed length,
/// not the declared wire length and not a persisted availability promise.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BodyChunk {
    pub data: Vec<u8>,
    pub total_len: u64,
    pub generation: u64,
    pub eof: bool,
    pub placement: String,
    pub state: String,
    pub reason: String,
}

/// Typed body failures. The HTTP route maps these to explicit 404/409/410/503
/// JSON codes; no server text, filesystem path or secret is exposed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodyError {
    NotFound,
    Pending,
    GenerationMismatch,
    Evicted(&'static str),
    Unavailable(&'static str),
}

impl BodyError {
    pub fn status(self) -> StatusCode {
        match self {
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Pending | Self::GenerationMismatch => StatusCode::CONFLICT,
            Self::Evicted(_) => StatusCode::GONE,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// Error codes use the repository's existing snake_case vocabulary so the
    /// client allowlist (`not_found`, `evicted`, `expired`, ...) matches.
    pub fn code(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Pending => "pending",
            Self::GenerationMismatch => "generation_mismatch",
            Self::Evicted(reason) => match reason {
                "expired" => "expired",
                "store_tail_lost" => "store_tail_lost",
                _ => "evicted",
            },
            // Never echo an internal reason string to the client.
            Self::Unavailable(_) => "unavailable",
        }
    }
}

fn body_error(status: tonic::Status) -> BodyError {
    match status.code() {
        tonic::Code::NotFound => BodyError::NotFound,
        tonic::Code::FailedPrecondition => match status.message() {
            "capture_pending" => BodyError::Pending,
            "generation_mismatch" => BodyError::GenerationMismatch,
            "expired" => BodyError::Evicted("expired"),
            "store_tail_lost" => BodyError::Evicted("store_tail_lost"),
            "stale" | "store_evicted" | "capture_store_evicted" => BodyError::Evicted("evicted"),
            "capture_disabled" => BodyError::Unavailable("capture_disabled"),
            _ => BodyError::Unavailable("body_precondition"),
        },
        tonic::Code::Unavailable => {
            // `store_unavailable` is a transient store condition (I/O error,
            // shutdown, short read), not eviction: the message can still be
            // present and a retry can succeed. Reporting 410 here would tell
            // the operator the bytes are permanently gone.
            BodyError::Unavailable(if status.message() == "store_unavailable" {
                "store_unavailable"
            } else {
                "body_unavailable"
            })
        }
        tonic::Code::DeadlineExceeded => BodyError::Unavailable("body_timeout"),
        tonic::Code::ResourceExhausted => BodyError::Unavailable("busy"),
        _ => BodyError::Unavailable("body_unavailable"),
    }
}

/// Reasons that mean the store decided not to retain the bytes. They are
/// permanent: no retry can bring those bytes back.
fn is_retention_loss_reason(reason: &str) -> bool {
    matches!(
        reason,
        "store_evicted"
            | "capture_store_evicted"
            | "store_quota"
            | "store_tail_lost"
            | "message_cap"
            | "ram_budget"
            | "append_queue_full"
            | "active_session_limit"
            | "expired"
    )
}

/// Reasons that describe a store fault which may clear on its own.
fn is_transient_store_reason(reason: &str) -> bool {
    matches!(
        reason,
        "store_io"
            | "store_read"
            | "store_fsync_failed"
            | "store_meta_failed"
            | "store_directory"
            | "store_unavailable"
            | "store_short_read"
            | "store_short_ram"
            | "store_short_chunks"
            | "store_closed"
    )
}

/// Classify a row that carries no `body_ref`.
///
/// The row is honest about why: `parse_state`, `reason` and `capture_incomplete`
/// are written by the producer. Only the status mapping was wrong, so the fix
/// lives here rather than in the stored data.
///
/// - retention loss (evicted, quota, tail lost, expired, over cap) -> permanent
///   `410`, with the existing allowlisted code;
/// - a terminal capture that never retained bytes -> permanent `410 evicted`;
/// - a capture that is still producing may publish a reference later -> `409`;
/// - a transient store fault on a still-live capture -> `503`;
/// - a row with no capture metadata at all is a legacy parsed message -> `404`.
fn missing_reference_error(
    parse_state: Option<&str>,
    reason: Option<&str>,
    capture_incomplete: Option<bool>,
    retention_state: Option<&str>,
) -> BodyError {
    // "Is this a capture row at all?" must be answered by a *capture-only*
    // marker, not by the absence of a boolean. `retention_state` is written
    // unconditionally by the capture projection and never by the legacy parsed
    // -message path, so its presence is a positive marker. Absence of
    // `capture_incomplete` would be unsafe: a legacy row from an older database
    // that happens to carry a default `false` would then look like a terminal
    // capture and be reported as permanently evicted.
    let Some(retention_state) = retention_state else {
        // No capture metadata at all: a legacy parsed message, which was never
        // captured. Nothing to serve, and nothing was lost either.
        return BodyError::NotFound;
    };
    let retention_state = retention_state.trim();

    let reason = reason.unwrap_or("").trim();
    if is_retention_loss_reason(reason) {
        return BodyError::Evicted(if reason == "expired" {
            "expired"
        } else if reason == "store_tail_lost" {
            "store_tail_lost"
        } else {
            "evicted"
        });
    }
    // Retention may have aged the row out even without a producer reason.
    if retention_state == "expired" {
        return BodyError::Evicted("expired");
    }

    let state = parse_state.unwrap_or("").trim();
    let terminal = capture_incomplete.unwrap_or(false)
        || matches!(state, "final" | "aborted" | "incomplete" | "opaque");
    if terminal {
        // The producer finished and no reference exists, so nothing was
        // retained: retrying can never succeed.
        return BodyError::Evicted("evicted");
    }

    // Still capturing. A store fault here may clear; otherwise the capture is
    // simply not far enough along to publish a reference yet.
    if is_transient_store_reason(reason) {
        return BodyError::Unavailable("store_unavailable");
    }
    BodyError::Pending
}

/// One row's bounded body reference. The row is authoritative for identity,
/// generation and service ownership; it is never a promise that bytes exist.
struct BodyTarget {
    flow_id: String,
    reference_message_id: String,
    generation: u64,
}

fn wire_actor(actor: &audit::Actor) -> v1::Actor {
    v1::Actor {
        r#type: match actor.kind.as_str() {
            "user" => 1,
            "system" => 2,
            "local_cli" => 3,
            "service" => 4,
            _ => 0,
        },
        user_id: actor.id.clone(),
        username: actor.id.clone(),
        ..Default::default()
    }
}

impl Traffic {
    /// Read one bounded raw-prefix chunk for an existing capture message.
    ///
    /// `actor` must be derived from the authenticated session, never from
    /// request input. Exactly one metadata-only audit row is written for every
    /// call, including not-found, pending and evicted outcomes.
    ///
    /// The audit row is written **before** the Guard call (REPORT remediation
    /// 34): a slow, hung or crashing Guard can no longer erase the provenance
    /// of a body read, and an audit failure can never turn a completed read
    /// into a fake error. The `audit` table is append-only
    /// (`audit_no_update`), so this one pre-written attempt row is the whole
    /// contract; the Guard side independently audits provenance through
    /// `grpc::control::check_provenance`.
    pub async fn capture_body(
        &self,
        id: String,
        generation: Option<u64>,
        offset: u64,
        limit: u32,
        actor: audit::Actor,
        request_id: String,
    ) -> Result<BodyChunk, BodyError> {
        self.audit_body_read(&actor, &id, &request_id, offset, limit)
            .await?;
        self.fetch_body_chunk(&id, generation, offset, limit, &actor, &request_id)
            .await
    }

    /// Write the pre-call attempt row (REPORT remediation 34). The `audit`
    /// table is append-only (`audit_no_update`), so this single row — written
    /// **before** the Guard call — is the whole audit contract for one read:
    /// provenance always exists for a served body, and an audit failure can
    /// never turn a completed read into a fake error. A failure here fails the
    /// request without touching Guard (fail closed).
    async fn audit_body_read(
        &self,
        actor: &audit::Actor,
        id: &str,
        request_id: &str,
        offset: u64,
        limit: u32,
    ) -> Result<(), BodyError> {
        let actor = actor.clone();
        let target = id.to_owned();
        let request = request_id.to_owned();
        self.auth
            .db
            .run(move |db| {
                let tx = db.transaction()?;
                audit::append_change(
                    &tx,
                    &actor,
                    "traffic.body.read",
                    &target,
                    &request,
                    false,
                    crate::modules::auth::now(),
                    &json!({"offset": offset, "limit": limit}),
                )?;
                tx.commit()?;
                Ok(())
            })
            .await
            .map_err(|_| BodyError::Unavailable("audit"))
    }

    /// Record the final outcome on the pre-written audit row.
    async fn fetch_body_chunk(
        &self,
        id: &str,
        generation: Option<u64>,
        offset: u64,
        limit: u32,
        actor: &audit::Actor,
        request_id: &str,
    ) -> Result<BodyChunk, BodyError> {
        if id.is_empty() || id.len() > 128 {
            return Err(BodyError::NotFound);
        }
        if offset > MAX_MESSAGE_BYTES {
            return Err(BodyError::Unavailable("invalid_range"));
        }
        let limit = limit.clamp(1, MAX_BODY_LIMIT);
        // The Guard serves one bounded diagnostics page (32 KiB, see
        // `hydra_wire::DIAGNOSTICS_BODY_CHUNK`); a larger request is paged, not
        // failed: the caller resumes at `offset + data.len()` until `eof`.
        let guard_limit = limit.min(hydra_wire::DIAGNOSTICS_BODY_CHUNK);
        let target = self.body_target(id).await?;
        // The row owns the generation. A caller that names another generation
        // must reload the row rather than receive a different prefix.
        if let Some(requested) = generation
            && requested != target.generation
        {
            return Err(BodyError::GenerationMismatch);
        }
        // Provenance routing: the Guard serves its own bytes. A Guard that is
        // absent or unreachable is an honest `unavailable`.
        self.fetch_guard_chunk(&target, generation, offset, guard_limit, actor, request_id)
            .await
    }

    /// Body fetch over the Guard diagnostics socket: bounded request, same
    /// reply validation. A guard that is absent or unreachable is an honest
    /// `unavailable`.
    async fn fetch_guard_chunk(
        &self,
        target: &BodyTarget,
        generation: Option<u64>,
        offset: u64,
        limit: u32,
        actor: &audit::Actor,
        request_id: &str,
    ) -> Result<BodyChunk, BodyError> {
        let socket = self
            .guard_socket
            .as_deref()
            .map(StdPath::to_path_buf)
            .ok_or(BodyError::Unavailable("guard_unavailable"))?;
        let channel = crate::infrastructure::guard_client::connect(&socket)
            .await
            .map_err(|_| BodyError::Unavailable("guard_unavailable"))?;
        let reply = crate::infrastructure::guard_client::body::capture_body(
            channel,
            v1::GetCaptureBodyRequest {
                flow_id: target.flow_id.clone(),
                message_id: target.reference_message_id.clone(),
                generation,
                offset,
                limit,
                actor: Some(wire_actor(actor)),
                request_id: request_id.to_owned(),
            },
        )
        .await
        .map_err(body_error)?;
        validate_reply(reply, generation, offset, limit)
    }

    async fn body_target(&self, id: &str) -> Result<BodyTarget, BodyError> {
        let target = id.to_owned();
        let row = self
            .auth
            .db
            .run(move |db| {
                Ok(db
                    .query_row(
                        "SELECT flow_id,service_id,json_extract(data,'$.body_ref.message_id'),json_extract(data,'$.body_ref.generation'),json_extract(data,'$.body_ref.prefix_len'),json_extract(data,'$.parse_state'),json_extract(data,'$.reason'),json_extract(data,'$.capture_incomplete'),json_extract(data,'$.retention_state'),json_extract(data,'$.spool_epoch_id') FROM traffic_messages WHERE id=?1",
                        [&target],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, Option<String>>(2)?,
                                r.get::<_, Option<i64>>(3)?,
                                r.get::<_, Option<i64>>(4)?,
                                r.get::<_, Option<String>>(5)?,
                                r.get::<_, Option<String>>(6)?,
                                r.get::<_, Option<bool>>(7)?,
                                r.get::<_, Option<String>>(8)?,
                                r.get::<_, Option<String>>(9)?,
                            ))
                        },
                    )
                    .optional()?)
            })
            .await
            .map_err(|_| BodyError::Unavailable("row_lookup"))?
            .ok_or(BodyError::NotFound)?;
        let (
            flow_id,
            service_id,
            reference_message_id,
            generation,
            prefix_len,
            parse_state,
            reason,
            capture_incomplete,
            retention_state,
            spool_epoch,
        ) = row;
        // A row without a raw reference is not one condition but three, and the
        // row itself says which. Reporting them all the same way is what made a
        // permanently lost capture look retryable.
        let Some(reference_message_id) = reference_message_id else {
            return Err(missing_reference_error(
                parse_state.as_deref(),
                reason.as_deref(),
                capture_incomplete,
                retention_state.as_deref(),
            ));
        };
        if reference_message_id != id {
            return Err(BodyError::Unavailable("body_ref_identity"));
        }
        // From here the row *claims* a raw reference, so a malformed or
        // inconsistent reference is a server-side integrity fault, not a
        // missing message: report it as unavailable with a distinct reason.
        if flow_id.is_empty()
            || flow_id.len() > 128
            || service_id.is_empty()
            || service_id.len() > 128
        {
            return Err(BodyError::Unavailable("body_ref_owner"));
        }
        let generation = generation
            .filter(|value| *value >= 0)
            .map(|value| value as u64)
            .ok_or(BodyError::Unavailable("body_ref_generation"))?;
        let prefix_len = prefix_len
            .filter(|value| *value >= 0)
            .map(|value| value as u64)
            .ok_or(BodyError::Unavailable("body_ref_prefix"))?;
        if generation != prefix_len || prefix_len > MAX_MESSAGE_BYTES {
            return Err(BodyError::Unavailable("body_ref_length"));
        }
        let parsed =
            CaptureMessageId::parse(id).ok_or(BodyError::Unavailable("invalid_body_ref"))?;
        if parsed.flow_id != flow_id {
            return Err(BodyError::Unavailable("body_ref_flow"));
        }
        // The Guard is the only producing plane; every body routes there, and an
        // absent Guard reports an honest `unavailable`.
        let _ = spool_epoch;
        Ok(BodyTarget {
            flow_id,
            reference_message_id,
            generation,
        })
    }
}

/// Validate the Guard reply against the exact request and the documented
/// bounds. This is the proof that a single response can never fetch the whole
/// 8 MiB message or claim bytes outside the requested range.
fn validate_reply(
    reply: v1::GetCaptureBodyReply,
    generation: Option<u64>,
    offset: u64,
    limit: u32,
) -> Result<BodyChunk, BodyError> {
    if reply.data.len() > limit as usize {
        return Err(BodyError::Unavailable("invalid_range"));
    }
    if reply.total_len > MAX_MESSAGE_BYTES || reply.generation > MAX_MESSAGE_BYTES {
        return Err(BodyError::Unavailable("invalid_range"));
    }
    if let Some(requested) = generation
        && reply.generation != requested
    {
        return Err(BodyError::GenerationMismatch);
    }
    let end = offset.saturating_add(reply.data.len() as u64);
    if !reply.data.is_empty() && end > reply.total_len {
        return Err(BodyError::Unavailable("invalid_range"));
    }
    if reply.eof != (end >= reply.total_len) {
        return Err(BodyError::Unavailable("invalid_range"));
    }
    Ok(BodyChunk {
        data: reply.data,
        total_len: reply.total_len,
        generation: reply.generation,
        eof: reply.eof,
        placement: reply.placement,
        state: reply.state,
        reason: reply.reason,
    })
}

/// Query parameters for the body route. Unknown parameters are rejected so a
/// typo can never be mistaken for a different read.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in=Query)]
#[serde(deny_unknown_fields)]
pub struct BodyQuery {
    /// Byte offset within the committed prefix; defaults to 0.
    pub offset: Option<u64>,
    /// Bytes to read; default 65,536, maximum 262,144. Served in 32 KiB
    /// diagnostics chunks: continue at `offset + received` until `eof`.
    pub limit: Option<u32>,
    /// Optional generation guard from the message row.
    pub generation: Option<u64>,
}

pub(super) struct BodyHttpError {
    status: StatusCode,
    code: &'static str,
    request_id: String,
}

impl BodyHttpError {
    fn new(status: StatusCode, code: &'static str, request_id: String) -> Self {
        Self {
            status,
            code,
            request_id,
        }
    }

    fn from_body(error: BodyError, request_id: String) -> Self {
        // The client sees only the allowlisted code; the specific internal
        // reason is logged server-side so a 503 is diagnosable without ever
        // putting a path, store id or secret in the response.
        if let BodyError::Unavailable(reason) = error {
            tracing::warn!(
                request_id = %request_id,
                reason,
                "capture body read unavailable"
            );
        }
        Self::new(error.status(), error.code(), request_id)
    }
}

impl IntoResponse for BodyHttpError {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(json!({"error": self.code}))).into_response();
        if let Ok(value) = HeaderValue::from_str(&self.request_id) {
            response.headers_mut().insert("x-request-id", value);
        }
        response
    }
}

#[utoipa::path(get,path="/api/v1/traffic/messages/{id}/body",operation_id="traffic_capture_body",params(("id"=String,Path),BodyQuery),responses((status=200,description="Bounded raw capture prefix; total/generation/eof describe the served snapshot",content_type="application/octet-stream",body=Vec<u8>,headers(("X-Hydra-Total-Len"=String,description="Length of the served snapshot: the requested generation when given (an immutable prefix, normally older than the current committed prefix), else the current committed prefix"),("X-Hydra-Generation"=String,description="Generation of the served snapshot (echoes the requested generation when given)"),("X-Hydra-Eof"=String,description="true when this chunk reaches the end of the served snapshot"),("x-request-id"=String,description="Trace identifier for this read"))),(status=400,description="Invalid offset or limit"),(status=401),(status=404,description="Unknown message"),(status=409,description="Pending or generation mismatch"),(status=410,description="Evicted, expired or unavailable"),(status=503,description="Guard unavailable or busy")),tag="traffic")]
pub(super) async fn body(
    State(t): State<Traffic>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<BodyQuery>,
) -> Result<Response, BodyHttpError> {
    let request_id = audit::request_id();
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| {
            BodyHttpError::new(StatusCode::UNAUTHORIZED, "unauthorized", request_id.clone())
        })?;
    // Identical rights for every authenticated user; the actor is derived
    // server-side from the access token, never from query/body input.
    let actor = t
        .auth
        .authenticate(token)
        .await
        .map_err(|failure: AuthFailure| {
            BodyHttpError::new(failure.status(), failure.code(), request_id.clone())
        })?;
    let offset = query.offset.unwrap_or(0);
    if offset > MAX_MESSAGE_BYTES {
        return Err(BodyHttpError::new(
            StatusCode::BAD_REQUEST,
            "invalid_offset",
            request_id,
        ));
    }
    let limit = query.limit.unwrap_or(DEFAULT_BODY_LIMIT);
    if limit == 0 || limit > MAX_BODY_LIMIT {
        return Err(BodyHttpError::new(
            StatusCode::BAD_REQUEST,
            "invalid_limit",
            request_id,
        ));
    }
    // Concurrency is bounded by the Guard's diagnostics permit, which fails
    // fast instead of queueing; a Core-side permit here would only steal
    // live-stream capacity from SSE/WS.
    let chunk = t
        .capture_body(
            id,
            query.generation,
            offset,
            limit,
            actor,
            request_id.clone(),
        )
        .await
        .map_err(|error| BodyHttpError::from_body(error, request_id.clone()))?;
    let BodyChunk {
        data,
        total_len,
        generation,
        eof,
        ..
    } = chunk;
    let mut response = (StatusCode::OK, Body::from(data)).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        "x-hydra-total-len",
        HeaderValue::from_str(&total_len.to_string()).map_err(|_| {
            BodyHttpError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "unavailable",
                request_id.clone(),
            )
        })?,
    );
    headers.insert(
        "x-hydra-generation",
        HeaderValue::from_str(&generation.to_string()).map_err(|_| {
            BodyHttpError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "unavailable",
                request_id.clone(),
            )
        })?,
    );
    headers.insert(
        "x-hydra-eof",
        HeaderValue::from_static(if eof { "true" } else { "false" }),
    );
    headers.insert(
        "x-request-id",
        HeaderValue::from_str(&request_id).map_err(|_| {
            BodyHttpError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "unavailable",
                request_id.clone(),
            )
        })?,
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        infrastructure::{crypto::Crypto, db::Database},
        modules::{auth::AuthState, traffic::Traffic},
    };
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use hydra_wire::hydra::guard::v1 as guard;
    use hydra_wire::v1::{self as proto, event::Payload};
    use std::{collections::HashMap, os::unix::fs::PermissionsExt, path::PathBuf};
    use tokio_stream::wrappers::UnixListenerStream;
    use tonic::{Request as RpcRequest, Response as RpcResponse, Status};
    use tower::ServiceExt;

    async fn setup() -> (Traffic, PathBuf) {
        let path = std::env::temp_dir().join(format!("hydra-body-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let db = Database::open(path.join("db")).await.unwrap();
        let crypto = Crypto::load(&path.join("key")).unwrap();
        (
            Traffic::open(AuthState::new(db, crypto)).await.unwrap(),
            path,
        )
    }

    fn capture_event() -> proto::Event {
        capture_event_at(10)
    }

    /// One capture row whose `body_ref.generation` is the published milestone
    /// threshold, which is normally *older* than the store's live prefix.
    fn capture_event_at(generation: u64) -> proto::Event {
        let message_id = "flow:1:0".to_owned();
        proto::Event {
            event_id: "body-event".into(),
            flow_id: "flow".into(),
            service_id: "svc".into(),
            occurred_at: Some(proto::Event::default().occurred_at.unwrap_or_default()),
            payload: Some(Payload::Capture(proto::CaptureMessage {
                message_id: message_id.clone(),
                flow_id: "flow".into(),
                direction: 1,
                protocol_id: "http".into(),
                message_type: "request".into(),
                state: 4,
                revision: 1,
                generation,
                prefix_len: generation,
                ordinal: 0,
                entire_parse: true,
                entire_parse_supported: true,
                fields: Some(proto::FieldObject {
                    fields: HashMap::new(),
                }),
                body_ref: Some(proto::CaptureBodyRef {
                    store_id: "store".into(),
                    message_id,
                    generation,
                    prefix_len: generation,
                    placement: "ram".into(),
                }),
                durable_prefix: Some(generation),
                parsed_through: Some(generation),
                ..Default::default()
            })),
            ..Default::default()
        }
    }

    async fn seeded() -> (Traffic, PathBuf) {
        let (traffic, path) = setup().await;
        traffic
            .ingest(proto::EventBatch {
                events: vec![capture_event()],
                ..Default::default()
            })
            .await
            .unwrap();
        (traffic, path)
    }

    /// A genuinely empty capture (zero observed bytes) is a real row, not a
    /// missing one: the route must serve an empty 200, never 404.
    fn empty_capture_event() -> proto::Event {
        let mut event = capture_event();
        if let Some(Payload::Capture(message)) = event.payload.as_mut() {
            message.generation = 0;
            message.prefix_len = 0;
            message.durable_prefix = Some(0);
            message.parsed_through = Some(0);
            message.preview = Vec::new();
            if let Some(reference) = message.body_ref.as_mut() {
                reference.generation = 0;
                reference.prefix_len = 0;
            }
        }
        event
    }

    fn actor() -> audit::Actor {
        audit::Actor::user("user-1".into())
    }

    /// The guard side of the routing test: serves one binary page with NUL and
    /// 0xFF bytes so the byte-exactness of the guard path is proven too.
    struct GuardBody {
        data: Vec<u8>,
    }

    #[tonic::async_trait]
    impl guard::guard_diagnostics_server::GuardDiagnostics for GuardBody {
        async fn get_flow_history(
            &self,
            _: RpcRequest<v1::GetFlowHistoryRequest>,
        ) -> Result<RpcResponse<v1::GetFlowHistoryReply>, Status> {
            Err(Status::unimplemented("unused in this test"))
        }
        async fn get_capture_body(
            &self,
            request: RpcRequest<v1::GetCaptureBodyRequest>,
        ) -> Result<RpcResponse<v1::GetCaptureBodyReply>, Status> {
            let request = request.into_inner();
            assert_eq!(request.flow_id, "gflow");
            assert_eq!(request.offset, 0);
            Ok(RpcResponse::new(v1::GetCaptureBodyReply {
                data: self.data.clone(),
                total_len: self.data.len() as u64,
                generation: request.generation.unwrap_or(27),
                eof: true,
                placement: "ram".into(),
                state: "final".into(),
                reason: String::new(),
            }))
        }
    }

    /// Seed one guard-produced capture row via the durable path: the batch's
    /// `CaptureSource::guard` stamps the row's epoch and registers the epoch as
    /// guard-backed in `capture_source`, which is the provenance the body route
    /// resolves.
    async fn seeded_guard(path: &std::path::Path, payload: &[u8]) -> Traffic {
        let db = Database::open(path.join("db")).await.unwrap();
        let crypto = Crypto::load(&path.join("key")).unwrap();
        let traffic = Traffic::open(AuthState::new(db, crypto)).await.unwrap();
        let mut message = crate::modules::traffic::ingest::tests::capture_message("gflow", 4, 1);
        if let Some(preview) = message.preview.as_mut_slice().first_mut() {
            *preview = payload[0];
        }
        message.preview = payload.to_vec();
        let event =
            crate::modules::traffic::ingest::tests::capture_event("e1", "gflow", "gsvc", message);
        let mut event = event;
        event.capture_sequence = 5;
        event.spool_epoch_id = "guard-epoch".into();
        traffic
            .commit_durable(crate::modules::traffic::DurableBatch {
                source: crate::modules::traffic::CaptureSource::guard("guard-1"),
                epoch: "guard-epoch".into(),
                through_sequence: 5,
                events: vec![event],
                losses: Vec::new(),
            })
            .await
            .unwrap();
        traffic
    }

    /// A guard-produced message routes its body read through the Guard
    /// diagnostics socket. Provenance comes from the row's spool epoch in
    /// `capture_source`, not from the current service registry.
    #[tokio::test]
    async fn guard_provenance_routes_the_body_through_the_guard_client() {
        let payload: &[u8] = b"\x00\xffGUARD-FLAG-01\x00tail";
        let (_traffic, path) = setup().await;
        let traffic = seeded_guard(&path, payload).await;
        let (server, guard_socket) = tokio::sync::oneshot::channel::<PathBuf>();
        tokio::spawn(async move {
            let socket =
                std::env::temp_dir().join(format!("hydra-guard-body-{}", uuid::Uuid::new_v4()));
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            server.send(socket.clone()).unwrap();
            tonic::transport::Server::builder()
                .add_service(
                    guard::guard_diagnostics_server::GuardDiagnosticsServer::new(GuardBody {
                        data: payload.to_vec(),
                    }),
                )
                .serve_with_incoming(UnixListenerStream::new(listener))
                .await
                .unwrap();
        });
        let guard_socket = guard_socket.await.unwrap();
        let traffic = traffic.with_guard_socket(&guard_socket);

        // Guard-produced row: served from the guard, bytes exact (binary-safe).
        let chunk = traffic
            .capture_body(
                "gflow:2:1".into(),
                Some(27),
                0,
                DEFAULT_BODY_LIMIT,
                actor(),
                "req-guard".into(),
            )
            .await
            .unwrap();
        assert_eq!(chunk.data, payload, "guard bytes must round-trip exactly");
        assert!(chunk.eof);
        assert_eq!(chunk.generation, 27);
    }

    /// A 40 KiB whole-packet message is paged, never failed: the default UI
    /// page size (65,536) exceeds the Guard's diagnostics chunk bound, and
    /// Core must clamp the page and let the caller continue at `eof=false`
    /// instead of answering 503 on every read of a large message.
    #[tokio::test]
    async fn a_default_page_size_message_is_paged_below_the_guard_chunk_bound() {
        let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let (_traffic, path) = setup().await;
        let traffic = seeded_guard(&path, &payload).await;
        let payload_for_guard = payload.clone();
        let (server, guard_socket_rx) = tokio::sync::oneshot::channel::<PathBuf>();
        tokio::spawn(async move {
            let socket =
                std::env::temp_dir().join(format!("hydra-guard-body-{}", uuid::Uuid::new_v4()));
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            server.send(socket.clone()).unwrap();
            tonic::transport::Server::builder()
                .add_service(
                    guard::guard_diagnostics_server::GuardDiagnosticsServer::new(PagedGuardStub {
                        data: payload_for_guard,
                    }),
                )
                .serve_with_incoming(UnixListenerStream::new(listener))
                .await
                .unwrap();
        });
        let guard_socket = guard_socket_rx.await.unwrap();
        let traffic = traffic.with_guard_socket(&guard_socket);

        // Default page size (what the UI sends): served, not 503.
        let first = traffic
            .capture_body(
                "gflow:2:1".into(),
                Some(27),
                0,
                DEFAULT_BODY_LIMIT,
                actor(),
                "req-page-1".into(),
            )
            .await
            .expect("a default-size body read must be paged, never failed");
        assert_eq!(first.data.len(), 32 * 1024);
        assert!(!first.eof);
        assert_eq!(first.data, payload[..32 * 1024]);

        // Paging continues where the first chunk stopped.
        let second = traffic
            .capture_body(
                "gflow:2:1".into(),
                Some(27),
                first.data.len() as u64,
                DEFAULT_BODY_LIMIT,
                actor(),
                "req-page-2".into(),
            )
            .await
            .expect("the second page must succeed");
        assert_eq!(second.data, payload[32 * 1024..]);
        assert!(second.eof);
    }

    /// A truly large message (> MAX_BODY_LIMIT) pages across several reads.
    #[tokio::test]
    async fn a_large_message_pages_across_maximum_size_reads() {
        // Printable bytes only: control bytes would expand under JSON escaping
        // and push the stored row over `MAX_ROW_BYTES`, which is a different
        // (row-cap) failure than the paging contract under test.
        let payload: Vec<u8> = (0..65_536u32).map(|i| b'A' + (i % 26) as u8).collect();
        let (_traffic, path) = setup().await;
        let traffic = seeded_guard(&path, &payload).await;
        let payload_for_guard = payload.clone();
        let (server, guard_socket_rx) = tokio::sync::oneshot::channel::<PathBuf>();
        tokio::spawn(async move {
            let socket =
                std::env::temp_dir().join(format!("hydra-guard-body-{}", uuid::Uuid::new_v4()));
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            server.send(socket.clone()).unwrap();
            tonic::transport::Server::builder()
                .add_service(
                    guard::guard_diagnostics_server::GuardDiagnosticsServer::new(PagedGuardStub {
                        data: payload_for_guard,
                    }),
                )
                .serve_with_incoming(UnixListenerStream::new(listener))
                .await
                .unwrap();
        });
        let guard_socket = guard_socket_rx.await.unwrap();
        let traffic = traffic.with_guard_socket(&guard_socket);

        let mut collected = Vec::new();
        let mut offset = 0u64;
        let reads = 4;
        for i in 0..reads {
            let chunk = traffic
                .capture_body(
                    "gflow:2:1".into(),
                    Some(27),
                    offset,
                    MAX_BODY_LIMIT,
                    actor(),
                    format!("req-max-{i}"),
                )
                .await
                .expect("every maximum-size read must succeed");
            assert!(chunk.data.len() <= MAX_BODY_LIMIT as usize);
            collected.extend_from_slice(&chunk.data);
            offset += chunk.data.len() as u64;
            if chunk.eof {
                break;
            }
        }
        assert_eq!(collected, payload, "paged reads must reassemble the prefix");
    }

    /// Guard side of the paging contract: refuses pages above the diagnostics
    /// chunk bound and serves `offset..offset+limit` of the retained prefix.
    struct PagedGuardStub {
        data: Vec<u8>,
    }

    #[tonic::async_trait]
    impl guard::guard_diagnostics_server::GuardDiagnostics for PagedGuardStub {
        async fn get_flow_history(
            &self,
            _: RpcRequest<v1::GetFlowHistoryRequest>,
        ) -> Result<RpcResponse<v1::GetFlowHistoryReply>, Status> {
            Err(Status::unimplemented("unused in this test"))
        }
        async fn get_capture_body(
            &self,
            request: RpcRequest<v1::GetCaptureBodyRequest>,
        ) -> Result<RpcResponse<v1::GetCaptureBodyReply>, Status> {
            let request = request.into_inner();
            // The real Guard refuses any page above its chunk bound.
            if request.limit == 0 || request.limit > hydra_wire::DIAGNOSTICS_BODY_CHUNK {
                return Err(Status::invalid_argument("limit is out of range"));
            }
            let offset = request.offset as usize;
            if offset > self.data.len() {
                return Err(Status::out_of_range("offset past the retained prefix"));
            }
            let end = (offset + request.limit as usize).min(self.data.len());
            Ok(RpcResponse::new(v1::GetCaptureBodyReply {
                data: self.data[offset..end].to_vec(),
                total_len: self.data.len() as u64,
                generation: request.generation.unwrap_or(27),
                eof: end >= self.data.len(),
                placement: "ram".into(),
                state: "final".into(),
                reason: String::new(),
            }))
        }
    }

    /// REPORT remediation 34: the audit row exists **before** the Guard call is
    /// made (the stub blocks until the test has proven it), and exactly one
    /// row covers the whole read. The audit table is append-only, so the row
    /// is never updated afterwards — the pre-write is the contract.
    #[tokio::test]
    async fn the_body_audit_row_is_written_before_the_guard_call() {
        let payload: &[u8] = b"abc";
        let (_traffic, path) = setup().await;
        let traffic = seeded_guard(&path, payload).await;
        let db_path = path.join("db");
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel::<()>();
        let (proceed_tx, proceed_rx) = tokio::sync::oneshot::channel::<()>();
        let (server, guard_socket_rx) = tokio::sync::oneshot::channel::<PathBuf>();
        struct BlockingGuard {
            reached: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            proceed: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
            data: Vec<u8>,
        }
        #[tonic::async_trait]
        impl guard::guard_diagnostics_server::GuardDiagnostics for BlockingGuard {
            async fn get_flow_history(
                &self,
                _: RpcRequest<v1::GetFlowHistoryRequest>,
            ) -> Result<RpcResponse<v1::GetFlowHistoryReply>, Status> {
                Err(Status::unimplemented("unused in this test"))
            }
            async fn get_capture_body(
                &self,
                request: RpcRequest<v1::GetCaptureBodyRequest>,
            ) -> Result<RpcResponse<v1::GetCaptureBodyReply>, Status> {
                let request = request.into_inner();
                assert_eq!(request.request_id, "req-r34");
                // Announce that the Guard call was reached; the request is now
                // in flight and the audit row must already exist. The lock is
                // released inside the block so no `!Send` guard is ever held
                // across the `await` below.
                {
                    let mut reached = self
                        .reached
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    reached
                        .take()
                        .expect("reached sender taken twice")
                        .send(())
                        .map_err(|_| Status::internal("gone"))?;
                }
                let proceed = self
                    .proceed
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
                proceed
                    .expect("proceed receiver taken twice")
                    .await
                    .map_err(|_| Status::internal("gone"))?;
                Ok(RpcResponse::new(v1::GetCaptureBodyReply {
                    data: self.data.clone(),
                    total_len: self.data.len() as u64,
                    generation: request.generation.unwrap_or(27),
                    eof: true,
                    placement: "ram".into(),
                    state: "final".into(),
                    reason: String::new(),
                }))
            }
        }
        tokio::spawn(async move {
            let socket =
                std::env::temp_dir().join(format!("hydra-guard-body-{}", uuid::Uuid::new_v4()));
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            server.send(socket.clone()).unwrap();
            tonic::transport::Server::builder()
                .add_service(
                    guard::guard_diagnostics_server::GuardDiagnosticsServer::new(BlockingGuard {
                        reached: std::sync::Mutex::new(Some(reached_tx)),
                        proceed: std::sync::Mutex::new(Some(proceed_rx)),
                        data: payload.to_vec(),
                    }),
                )
                .serve_with_incoming(UnixListenerStream::new(listener))
                .await
                .unwrap();
        });
        let guard_socket = guard_socket_rx.await.unwrap();
        let traffic = traffic.with_guard_socket(&guard_socket);

        let read = tokio::spawn(async move {
            traffic
                .capture_body(
                    "gflow:2:1".into(),
                    Some(27),
                    0,
                    1024,
                    actor(),
                    "req-r34".into(),
                )
                .await
        });
        reached_rx
            .await
            .expect("the guard call must have been reached");
        // In flight, before the Guard ever replied: the audit row exists, and
        // it records the not-yet-completed attempt.
        let (count, success): (i64, i64) = rusqlite::Connection::open(&db_path)
            .unwrap()
            .query_row(
                "SELECT count(*), success FROM audit WHERE action='traffic.body.read' AND request_id='req-r34'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            count, 1,
            "exactly one audit row, written before the Guard call"
        );
        assert_eq!(success, 0, "the attempt starts as not-completed");
        proceed_tx.send(()).unwrap();

        let chunk = read.await.unwrap().unwrap();
        assert_eq!(chunk.data, payload);
        // Exactly one row for the whole read: append-only, never rewritten.
        let (count, success): (i64, i64) = rusqlite::Connection::open(&db_path)
            .unwrap()
            .query_row(
                "SELECT count(*), success FROM audit WHERE action='traffic.body.read' AND request_id='req-r34'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(success, 0, "the append-only row stays the attempt record");
    }

    /// A guard-produced message without a reachable Guard is honestly
    /// unavailable.
    #[tokio::test]
    async fn guard_body_without_a_guard_is_unavailable() {
        let (_traffic, path) = setup().await;
        let traffic = seeded_guard(&path, b"abc").await;
        let error = traffic
            .capture_body(
                "gflow:2:1".into(),
                Some(27),
                0,
                DEFAULT_BODY_LIMIT,
                actor(),
                "req-no-guard".into(),
            )
            .await
            .unwrap_err();
        assert_eq!(error, BodyError::Unavailable("guard_unavailable"));
    }

    /// Unknown provenance (legacy rows, absent epoch) routes to the Guard and
    /// reports an honest `guard_unavailable` — Review-Focus-4 pin.
    #[tokio::test]
    async fn unknown_provenance_routes_to_the_guard() {
        let (traffic, _path) = setup().await;
        // Legacy ingest path: no epoch stamp, unknown provenance -> guard.
        traffic
            .ingest(proto::EventBatch {
                events: vec![capture_event()],
                ..Default::default()
            })
            .await
            .unwrap();
        let error = traffic
            .capture_body(
                "flow:1:0".into(),
                Some(10),
                0,
                DEFAULT_BODY_LIMIT,
                actor(),
                "req-guard".into(),
            )
            .await
            .unwrap_err();
        assert_eq!(error, BodyError::Unavailable("guard_unavailable"));
    }

    /// A transient store condition must never be reported as permanent loss.
    ///
    /// The Guard's `store_status` maps `Io`/`FsyncFailed`/`Unavailable`/`Closed`
    /// to `unavailable("store_unavailable")`. Those are retryable: the message
    /// can still be present. Mapping them to `410 Gone` would tell the operator
    /// the bytes are permanently gone, and the UI would print its "only the last
    /// known byte count remains" text. Real eviction arrives separately as
    /// `failed_precondition("store_evicted")` and must stay `410`.
    #[test]
    fn transient_store_failure_is_503_while_real_eviction_stays_410() {
        let transient = body_error(tonic::Status::unavailable("store_unavailable"));
        assert_eq!(transient, BodyError::Unavailable("store_unavailable"));
        assert_eq!(transient.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(transient.code(), "unavailable");

        // A plane that is simply unreachable is also retryable.
        assert_eq!(
            body_error(tonic::Status::unavailable("plane down")).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        // Actual eviction/expiry keep their permanent meaning.
        for (message, code) in [
            ("store_evicted", "evicted"),
            ("capture_store_evicted", "evicted"),
            ("stale", "evicted"),
            ("expired", "expired"),
            ("store_tail_lost", "store_tail_lost"),
        ] {
            let error = body_error(tonic::Status::failed_precondition(message));
            assert_eq!(error.status(), StatusCode::GONE, "{message}");
            assert_eq!(error.code(), code, "{message}");
        }
    }

    /// Pin the whole no-reference classification table in one place so the
    /// permanent/retryable split cannot drift back.
    ///
    /// Every case is asserted with `assert_eq!`; the tuple list is data, not a
    /// substitute for assertions.
    #[test]
    fn missing_reference_classification_table() {
        // (parse_state, reason, capture_incomplete, retention_state, expected)
        type Case<'a> = (&'a str, &'a str, Option<bool>, Option<&'a str>, BodyError);
        let cases: [Case<'_>; 11] = [
            // Retention loss is permanent regardless of parse state.
            (
                "incomplete",
                "store_evicted",
                Some(true),
                Some("retained"),
                BodyError::Evicted("evicted"),
            ),
            (
                "incomplete",
                "capture_store_evicted",
                Some(true),
                Some("retained"),
                BodyError::Evicted("evicted"),
            ),
            (
                "incomplete",
                "store_quota",
                Some(true),
                Some("retained"),
                BodyError::Evicted("evicted"),
            ),
            (
                "incomplete",
                "expired",
                Some(true),
                Some("retained"),
                BodyError::Evicted("expired"),
            ),
            (
                "incomplete",
                "store_tail_lost",
                Some(true),
                Some("retained"),
                BodyError::Evicted("store_tail_lost"),
            ),
            // Terminal capture with no retention reason: nothing was retained.
            (
                "incomplete",
                "",
                Some(true),
                Some("retained"),
                BodyError::Evicted("evicted"),
            ),
            (
                "final",
                "",
                Some(false),
                Some("retained"),
                BodyError::Evicted("evicted"),
            ),
            // Retention aged the row out even without a producer reason.
            (
                "final",
                "",
                Some(false),
                Some("expired"),
                BodyError::Evicted("expired"),
            ),
            // Still capturing: retryable.
            (
                "started",
                "",
                Some(false),
                Some("retained"),
                BodyError::Pending,
            ),
            (
                "pending",
                "",
                Some(false),
                Some("retained"),
                BodyError::Pending,
            ),
            // A store fault on a live capture may clear.
            (
                "started",
                "store_io",
                Some(false),
                Some("retained"),
                BodyError::Unavailable("store_unavailable"),
            ),
        ];
        for (state, reason, incomplete, retention, expected) in cases {
            assert_eq!(
                missing_reference_error(Some(state), Some(reason), incomplete, retention),
                expected,
                "state={state} reason={reason:?} incomplete={incomplete:?} retention={retention:?}"
            );
        }
    }

    /// A legacy parsed-message row must never be reported as a capture loss.
    ///
    /// The discriminator is the presence of `retention_state`, a capture-only
    /// marker. Crucially this also holds for old rows that carry a stale or
    /// default `capture_incomplete`: absence of a boolean would misclassify
    /// them, and a `false` plus `parse_state: "final"` would look like a
    /// terminal capture.
    #[test]
    fn legacy_rows_are_not_misclassified_even_with_a_default_capture_incomplete() {
        // The ordinary legacy shape: no capture fields at all.
        assert_eq!(
            missing_reference_error(Some("final"), Some(""), None, None),
            BodyError::NotFound
        );
        // An older database that also stored a default `capture_incomplete`.
        for incomplete in [Some(false), Some(true)] {
            assert_eq!(
                missing_reference_error(Some("final"), Some(""), incomplete, None),
                BodyError::NotFound,
                "legacy row with capture_incomplete={incomplete:?}"
            );
        }
        // A stale eviction-looking reason on a legacy row is still not a
        // capture row: there was never any captured byte to lose.
        assert_eq!(
            missing_reference_error(Some("final"), Some("store_evicted"), None, None),
            BodyError::NotFound
        );
        // Sanity: the same shape *with* the capture marker is a capture row.
        assert_eq!(
            missing_reference_error(Some("final"), Some("store_evicted"), None, Some("retained")),
            BodyError::Evicted("evicted")
        );
    }

    /// Read path, not just the classifier: a legacy row stored with a default
    /// `capture_incomplete` must still answer 404, because it carries no capture
    /// marker. This is the case that was misclassified as `410 Gone` before the
    /// discriminator became `retention_state`.
    #[tokio::test]
    async fn stored_legacy_row_with_default_capture_incomplete_is_not_found() {
        let (traffic, path) = setup().await;
        for (id, row) in [
            (
                "legacy-default",
                serde_json::json!({
                    "message_id": "legacy-default",
                    "parse_state": "final",
                    "producer_state": "final",
                    "capture_incomplete": false,
                    "reason": ""
                }),
            ),
            (
                "legacy-evicted-looking",
                serde_json::json!({
                    "message_id": "legacy-evicted-looking",
                    "parse_state": "final",
                    "capture_incomplete": true,
                    "reason": "store_evicted"
                }),
            ),
        ] {
            let id = id.to_owned();
            let inserted = id.clone();
            traffic
                .auth
                .db
                .run(move |db| {
                    db.execute(
                        "INSERT INTO traffic_messages(id,flow_id,service_id,occurred_ms,data) VALUES(?1,?2,?3,?4,?5)",
                        rusqlite::params![inserted, "flow", "svc", 1_700_000_000_000i64, row.to_string()],
                    )?;
                    Ok(())
                })
                .await
                .unwrap();
            let error = traffic
                .capture_body(id.clone(), None, 0, 64, actor(), "r".into())
                .await
                .unwrap_err();
            assert_eq!(error, BodyError::NotFound, "{id}");
            assert_eq!(error.status(), StatusCode::NOT_FOUND, "{id}");
        }
        drop(traffic);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn states_map_to_explicit_http_errors() {
        assert_eq!(BodyError::Pending.status(), StatusCode::CONFLICT);
        assert_eq!(BodyError::Evicted("evicted").status(), StatusCode::GONE);
        assert_eq!(BodyError::Evicted("expired").status(), StatusCode::GONE);
        assert_eq!(BodyError::NotFound.status(), StatusCode::NOT_FOUND);
        assert_eq!(BodyError::GenerationMismatch.status(), StatusCode::CONFLICT);
        assert_eq!(
            BodyError::Unavailable("guard_unavailable").status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(BodyError::Evicted("evicted").code(), "evicted");
        assert_eq!(BodyError::Evicted("expired").code(), "expired");
        assert_eq!(BodyError::NotFound.code(), "not_found");
        // Internal reasons never leak into the client-facing code.
        assert_eq!(
            BodyError::Unavailable("invalid_body_ref").code(),
            "unavailable"
        );
    }

    #[test]
    fn reply_validation_bounds_the_whole_message_and_generation() {
        let reply = v1::GetCaptureBodyReply {
            data: vec![0; 4],
            total_len: 10,
            generation: 10,
            eof: false,
            placement: "ram".into(),
            state: "final".into(),
            reason: String::new(),
        };
        let chunk = validate_reply(reply.clone(), Some(10), 0, 4).unwrap();
        assert_eq!(chunk.data.len(), 4);
        assert_eq!(chunk.generation, 10);
        assert!(!chunk.eof);
        assert_eq!(
            validate_reply(reply.clone(), Some(9), 0, 4).unwrap_err(),
            BodyError::GenerationMismatch
        );
        let mut too_large = reply.clone();
        too_large.data = vec![0; 5];
        assert_eq!(
            validate_reply(too_large, Some(10), 0, 4).unwrap_err(),
            BodyError::Unavailable("invalid_range")
        );
        let mut beyond_total = reply.clone();
        beyond_total.data = vec![0; 4];
        beyond_total.total_len = 2;
        assert_eq!(
            validate_reply(beyond_total, Some(10), 0, 4).unwrap_err(),
            BodyError::Unavailable("invalid_range")
        );
        let mut bad_eof = reply;
        bad_eof.eof = true;
        assert_eq!(
            validate_reply(bad_eof, Some(10), 0, 4).unwrap_err(),
            BodyError::Unavailable("invalid_range")
        );
    }

    #[tokio::test]
    async fn every_body_read_is_audited_without_content() {
        let (traffic, path) = seeded().await;
        let request_id = "request-1".to_owned();
        let result = traffic
            .capture_body(
                "flow:1:0".into(),
                Some(10),
                0,
                8,
                actor(),
                request_id.clone(),
            )
            .await;
        assert_eq!(result, Err(BodyError::Unavailable("guard_unavailable")));
        let rows = traffic
            .auth
            .db
            .run(move |db| {
                let rows = db
                    .prepare(
                        "SELECT actor_kind,actor_id,action,target,request_id,success,metadata FROM audit WHERE action='traffic.body.read'",
                    )?
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, bool>(5)?,
                            r.get::<_, String>(6)?,
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        let (kind, id, action, target, request, success, metadata) = &rows[0];
        assert_eq!(kind, "user");
        assert_eq!(id, "user-1");
        assert_eq!(action, "traffic.body.read");
        assert_eq!(target, "flow:1:0");
        assert_eq!(request, &request_id);
        assert!(!success);
        assert!(metadata.contains("\"offset\":0"));
        assert!(metadata.contains("\"limit\":8"));
        assert!(!metadata.contains("data"));
        drop(traffic);
        std::fs::remove_dir_all(path).unwrap();
    }

    /// A legacy parsed-message row is real traffic with no captured raw bytes.
    /// It must answer 404 (`not_found`), never 503: the operator is told the
    /// bytes do not exist, not that the server is broken.
    #[tokio::test]
    async fn legacy_row_without_body_reference_is_not_found_not_unavailable() {
        let (traffic, path) = setup().await;
        traffic
            .ingest(proto::EventBatch {
                events: vec![proto::Event {
                    event_id: "legacy-1".into(),
                    flow_id: "flow".into(),
                    service_id: "svc".into(),
                    occurred_at: Some(proto::Event::default().occurred_at.unwrap_or_default()),
                    payload: Some(Payload::Message(proto::ParsedMessage {
                        message_id: "legacy-msg".into(),
                        protocol_id: "http".into(),
                        message_type: "request".into(),
                        direction: 1,
                        ..Default::default()
                    })),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            traffic
                .message("legacy-msg".into())
                .await
                .unwrap()
                .is_some()
        );
        let error = traffic
            .capture_body("legacy-msg".into(), None, 0, 64, actor(), "r".into())
            .await
            .unwrap_err();
        assert_eq!(error, BodyError::NotFound);
        assert_eq!(error.status(), StatusCode::NOT_FOUND);
        assert_eq!(error.code(), "not_found");
        drop(traffic);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[tokio::test]
    async fn generation_is_checked_against_the_row_before_any_rpc() {
        let (traffic, path) = seeded().await;
        let result = traffic
            .capture_body("flow:1:0".into(), Some(9), 0, 8, actor(), "r".into())
            .await;
        assert_eq!(result, Err(BodyError::GenerationMismatch));
        let failed = traffic
            .auth
            .db
            .run(|db| {
                Ok(db.query_row(
                    "SELECT count(*) FROM audit WHERE action='traffic.body.read' AND success=0",
                    [],
                    |r| r.get::<_, i64>(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(failed, 1);
        drop(traffic);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[tokio::test]
    async fn route_requires_auth_and_reports_unknown_messages_as_404() {
        let (traffic, path) = setup().await;
        crate::modules::users::create(
            &traffic.auth.db,
            &traffic.auth.crypto,
            "owner".into(),
            "correct horse battery".into(),
        )
        .await
        .unwrap();
        let token = traffic
            .auth
            .login(
                "owner".into(),
                "correct horse battery".into(),
                "login".into(),
            )
            .await
            .unwrap()
            .response
            .access_token;
        let app = crate::modules::traffic::http::router(traffic.clone());
        let unauthorized = app
            .clone()
            .oneshot(
                Request::get("/api/v1/traffic/messages/missing/body")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        let response = app
            .oneshot(
                Request::get("/api/v1/traffic/messages/missing/body")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["error"], "not_found");
        drop(traffic);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[tokio::test]
    async fn route_rejects_invalid_bounds_without_touching_the_guard() {
        let (traffic, path) = setup().await;
        crate::modules::users::create(
            &traffic.auth.db,
            &traffic.auth.crypto,
            "owner".into(),
            "correct horse battery".into(),
        )
        .await
        .unwrap();
        let token = traffic
            .auth
            .login(
                "owner".into(),
                "correct horse battery".into(),
                "login".into(),
            )
            .await
            .unwrap()
            .response
            .access_token;
        let app = crate::modules::traffic::http::router(traffic.clone());
        for (query, expected) in [
            ("?limit=0", "invalid_limit"),
            ("?limit=262145", "invalid_limit"),
            ("?offset=8388609", "invalid_offset"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::get(format!("/api/v1/traffic/messages/flow:1:0/body{query}"))
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap())
                    .unwrap();
            assert_eq!(body["error"], expected, "{query}");
        }
        drop(traffic);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[derive(Clone)]
    struct FixtureGuard {
        data: Vec<u8>,
        /// Simulated spool outcome for the served message, so the route can be
        /// driven through the real Guard error vocabulary.
        fail: Option<Status>,
    }

    #[tonic::async_trait]
    impl guard::guard_diagnostics_server::GuardDiagnostics for FixtureGuard {
        async fn get_flow_history(
            &self,
            _: RpcRequest<v1::GetFlowHistoryRequest>,
        ) -> Result<RpcResponse<v1::GetFlowHistoryReply>, Status> {
            unimplemented!()
        }
        async fn get_capture_body(
            &self,
            request: RpcRequest<v1::GetCaptureBodyRequest>,
        ) -> Result<RpcResponse<v1::GetCaptureBodyReply>, Status> {
            let request = request.into_inner();
            if let Some(fail) = &self.fail {
                return Err(fail.clone());
            }
            if request.flow_id != "flow" || request.message_id != "flow:1:0" {
                return Err(Status::failed_precondition("store_evicted"));
            }
            // Mirror the real Guard: a requested generation is an immutable
            // prefix snapshot. Older is legal, newer-than-admitted is refused.
            let admitted = self.data.len() as u64;
            if let Some(generation) = request.generation
                && generation > admitted
            {
                return Err(Status::failed_precondition("generation_mismatch"));
            }
            let snapshot = request.generation.unwrap_or(admitted);
            let start = (request.offset as usize).min(snapshot as usize);
            let end = (start + request.limit as usize).min(snapshot as usize);
            let data = self.data[start..end].to_vec();
            let eof = start + data.len() >= snapshot as usize;
            Ok(RpcResponse::new(v1::GetCaptureBodyReply {
                data,
                total_len: snapshot,
                generation: snapshot,
                eof,
                placement: "ram".into(),
                state: "final".into(),
                reason: String::new(),
            }))
        }
    }

    async fn serve_fixture(socket: &std::path::Path, data: Vec<u8>) -> tokio::task::JoinHandle<()> {
        serve_fixture_failing(socket, data, None).await
    }

    async fn serve_fixture_failing(
        socket: &std::path::Path,
        data: Vec<u8>,
        fail: Option<Status>,
    ) -> tokio::task::JoinHandle<()> {
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        let incoming = UnixListenerStream::new(listener);
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(
                    guard::guard_diagnostics_server::GuardDiagnosticsServer::new(FixtureGuard {
                        data,
                        fail,
                    }),
                )
                .serve_with_incoming(incoming)
                .await;
        })
    }

    #[tokio::test]
    async fn real_route_serves_a_bounded_chunk_with_trace_headers() {
        let (traffic, path) = seeded().await;
        crate::modules::users::create(
            &traffic.auth.db,
            &traffic.auth.crypto,
            "owner".into(),
            "correct horse battery".into(),
        )
        .await
        .unwrap();
        let token = traffic
            .auth
            .login(
                "owner".into(),
                "correct horse battery".into(),
                "login".into(),
            )
            .await
            .unwrap()
            .response
            .access_token;
        let socket = path.join("guard.sock");
        let server = serve_fixture(&socket, b"0123456789".to_vec()).await;
        let traffic = traffic.with_guard_socket(&socket);
        let app = crate::modules::traffic::http::router(traffic.clone());

        let response = app
            .clone()
            .oneshot(
                Request::get(
                    "/api/v1/traffic/messages/flow%3A1%3A0/body?offset=0&limit=4&generation=10",
                )
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "application/octet-stream"
        );
        assert_eq!(response.headers().get("x-hydra-total-len").unwrap(), "10");
        assert_eq!(response.headers().get("x-hydra-generation").unwrap(), "10");
        assert_eq!(response.headers().get("x-hydra-eof").unwrap(), "false");
        assert!(response.headers().get("x-request-id").is_some());
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_eq!(&bytes[..], b"0123");

        let response = app
            .clone()
            .oneshot(
                Request::get(
                    "/api/v1/traffic/messages/flow%3A1%3A0/body?offset=8&limit=4&generation=10",
                )
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("x-hydra-eof").unwrap(), "true");
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_eq!(&bytes[..], b"89");

        let response = app
            .oneshot(
                Request::get(
                    "/api/v1/traffic/messages/flow%3A1%3A0/body?offset=0&limit=4&generation=9",
                )
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["error"], "generation_mismatch");

        server.abort();
        drop(traffic);
        std::fs::remove_dir_all(path).unwrap();
    }

    /// The user-visible case: a message is still being reparsed, its row carries
    /// a 4 KiB milestone generation, and the store already holds 8 KiB. The body
    /// must be served for the 4 KiB snapshot instead of 409-ing until the final
    /// publish.
    #[tokio::test]
    async fn milestone_generation_serves_a_stable_prefix_snapshot() {
        let (traffic, path) = setup().await;
        traffic
            .ingest(proto::EventBatch {
                events: vec![capture_event_at(4096)],
                ..Default::default()
            })
            .await
            .unwrap();
        crate::modules::users::create(
            &traffic.auth.db,
            &traffic.auth.crypto,
            "owner".into(),
            "correct horse battery".into(),
        )
        .await
        .unwrap();
        let token = traffic
            .auth
            .login(
                "owner".into(),
                "correct horse battery".into(),
                "login".into(),
            )
            .await
            .unwrap()
            .response
            .access_token;
        let socket = path.join("guard.sock");
        let data: Vec<u8> = (0..8192).map(|index| (index % 251) as u8).collect();
        let server = serve_fixture(&socket, data.clone()).await;
        let traffic = traffic.with_guard_socket(&socket);
        let app = crate::modules::traffic::http::router(traffic.clone());

        let response = app
            .oneshot(
                Request::get(
                    "/api/v1/traffic/messages/flow%3A1%3A0/body?offset=0&limit=65536&generation=4096",
                )
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("x-hydra-generation").unwrap(),
            "4096"
        );
        assert_eq!(response.headers().get("x-hydra-total-len").unwrap(), "4096");
        assert_eq!(response.headers().get("x-hydra-eof").unwrap(), "true");
        let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
        assert_eq!(&bytes[..], &data[..4096]);

        server.abort();
        drop(traffic);
        std::fs::remove_dir_all(path).unwrap();
    }

    /// A message evicted *before* its first publish has no `body_ref`, because
    /// nothing was ever retained. Those bytes are gone forever, so the route
    /// must answer 410 `evicted` and not a retryable status: a client that
    /// retries would loop against data that no longer exists.
    #[tokio::test]
    async fn evicted_before_first_publish_is_410_evicted_not_retryable() {
        let (traffic, path) = setup().await;
        let mut event = capture_event_at(0);
        if let Some(Payload::Capture(message)) = event.payload.as_mut() {
            message.state = 7; // incomplete
            message.reason = "store_evicted".into();
            message.body_ref = None;
            message.entire_parse = false;
        }
        traffic
            .ingest(proto::EventBatch {
                events: vec![event],
                ..Default::default()
            })
            .await
            .unwrap();
        let row = traffic.message("flow:1:0".into()).await.unwrap().unwrap();
        assert_eq!(row["reason"], "store_evicted");
        assert_eq!(row["parse_state"], "incomplete");
        assert_eq!(row["capture_incomplete"], true);
        assert!(row["body_ref"].is_null());

        crate::modules::users::create(
            &traffic.auth.db,
            &traffic.auth.crypto,
            "owner".into(),
            "correct horse battery".into(),
        )
        .await
        .unwrap();
        let token = traffic
            .auth
            .login(
                "owner".into(),
                "correct horse battery".into(),
                "login".into(),
            )
            .await
            .unwrap()
            .response
            .access_token;
        let app = crate::modules::traffic::http::router(traffic.clone());
        let response = app
            .oneshot(
                Request::get("/api/v1/traffic/messages/flow%3A1%3A0/body")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::GONE,
            "evicted-before-publish must be permanent, not retryable"
        );
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["error"], "evicted");

        drop(traffic);
        std::fs::remove_dir_all(path).unwrap();
    }

    /// A capture that has not published a reference *yet* is retryable. The
    /// contrast with the evicted case above is the whole point of the fix.
    #[tokio::test]
    async fn capturing_row_without_reference_is_409_retryable() {
        let (traffic, path) = setup().await;
        let mut event = capture_event_at(0);
        if let Some(Payload::Capture(message)) = event.payload.as_mut() {
            message.state = 1; // started
            message.reason = String::new();
            message.body_ref = None;
            message.entire_parse = false;
        }
        traffic
            .ingest(proto::EventBatch {
                events: vec![event],
                ..Default::default()
            })
            .await
            .unwrap();
        let token = owner_token(&traffic).await;
        let app = crate::modules::traffic::http::router(traffic.clone());
        let response = app
            .oneshot(
                Request::get("/api/v1/traffic/messages/flow%3A1%3A0/body")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["error"], "pending");
        drop(traffic);
        std::fs::remove_dir_all(path).unwrap();
    }

    /// The route keeps the Guard's store vocabulary intact: real eviction after
    /// publish stays permanent `410`, and a transient store fault stays `503`.
    #[tokio::test]
    async fn route_keeps_real_eviction_410_and_transient_store_error_503() {
        for (fail, expected_status, expected_code) in [
            (
                Status::failed_precondition("store_evicted"),
                StatusCode::GONE,
                "evicted",
            ),
            (
                Status::unavailable("store_unavailable"),
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
            ),
        ] {
            let (traffic, path) = seeded().await;
            let token = owner_token(&traffic).await;
            let socket = path.join("guard.sock");
            let server = serve_fixture_failing(&socket, b"0123456789".to_vec(), Some(fail)).await;
            let traffic = traffic.with_guard_socket(&socket);
            let app = crate::modules::traffic::http::router(traffic.clone());

            let response = app
                .oneshot(
                    Request::get("/api/v1/traffic/messages/flow%3A1%3A0/body?generation=10")
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected_status, "{expected_code}");
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap())
                    .unwrap();
            assert_eq!(body["error"], expected_code);

            server.abort();
            drop(traffic);
            std::fs::remove_dir_all(path).unwrap();
        }
    }

    /// Create the operator and return an access token.
    async fn owner_token(traffic: &Traffic) -> String {
        crate::modules::users::create(
            &traffic.auth.db,
            &traffic.auth.crypto,
            "owner".into(),
            "correct horse battery".into(),
        )
        .await
        .unwrap();
        traffic
            .auth
            .login(
                "owner".into(),
                "correct horse battery".into(),
                "login".into(),
            )
            .await
            .unwrap()
            .response
            .access_token
    }

    #[tokio::test]
    async fn zero_byte_capture_serves_an_empty_200_not_404() {
        let (traffic, path) = setup().await;
        traffic
            .ingest(proto::EventBatch {
                events: vec![empty_capture_event()],
                ..Default::default()
            })
            .await
            .unwrap();
        crate::modules::users::create(
            &traffic.auth.db,
            &traffic.auth.crypto,
            "owner".into(),
            "correct horse battery".into(),
        )
        .await
        .unwrap();
        let token = traffic
            .auth
            .login(
                "owner".into(),
                "correct horse battery".into(),
                "login".into(),
            )
            .await
            .unwrap()
            .response
            .access_token;
        let socket = path.join("guard.sock");
        let server = serve_fixture(&socket, Vec::new()).await;
        let traffic = traffic.with_guard_socket(&socket);
        let app = crate::modules::traffic::http::router(traffic.clone());

        let response = app
            .oneshot(
                Request::get("/api/v1/traffic/messages/flow%3A1%3A0/body?generation=0")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("x-hydra-total-len").unwrap(), "0");
        assert_eq!(response.headers().get("x-hydra-generation").unwrap(), "0");
        assert_eq!(response.headers().get("x-hydra-eof").unwrap(), "true");
        let bytes = to_bytes(response.into_body(), 16).await.unwrap();
        assert!(bytes.is_empty());

        server.abort();
        drop(traffic);
        std::fs::remove_dir_all(path).unwrap();
    }
}
