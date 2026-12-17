//! Mirroring REST endpoints.
//!
//! Real, authenticated CRUD (no mock endpoints), reusing the project's existing error envelope,
//! request-id and audit conventions. The frontend uses public HTTP only; it never reaches a data
//! plane's gRPC socket.
//!
//! Routes:
//!   GET    /api/v1/mirroring/status
//!   GET    /api/v1/mirroring/destinations
//!   POST   /api/v1/mirroring/destinations
//!   PUT    /api/v1/mirroring/destinations/{id}
//!   DELETE /api/v1/mirroring/destinations/{id}
//!   GET    /api/v1/mirroring/policies
//!   POST   /api/v1/mirroring/policies
//!   PUT    /api/v1/mirroring/policies/{id}
//!   DELETE /api/v1/mirroring/policies/{id}
//!   POST   /api/v1/mirroring/policies/{id}/toggle
//!   POST   /api/v1/mirroring/policies/{id}/raw-approval
//!   GET    /api/v1/mirroring/history

use super::Mirroring;
use super::dto::{
    DestinationInput, DestinationView, LimitsView, MirrorStatusView, PolicyInput, PolicyView,
    RawApprovalInput, ToggleInput,
};
use super::repository::StatusEntry;
use super::service::Error;
use crate::modules::audit::Actor;
use crate::modules::auth::AuthFailure;
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use utoipa::{OpenApi, ToSchema};

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Error::Auth(failure) => (
                failure.status(),
                failure.code().to_owned(),
                failure.message().to_owned(),
            ),
            Error::NotFound => (
                StatusCode::NOT_FOUND,
                "mirror_not_found".to_owned(),
                "Mirror record not found".to_owned(),
            ),
            Error::Conflict { current } => (
                StatusCode::CONFLICT,
                "mirror_revision_conflict".to_owned(),
                format!("expected revision does not match the stored revision {current}"),
            ),
            Error::Invalid(error) => (
                StatusCode::BAD_REQUEST,
                error.code.as_str().to_owned(),
                error.message.clone(),
            ),
            Error::UnknownDestination(id) => (
                StatusCode::BAD_REQUEST,
                "mirror_unknown_destination".to_owned(),
                format!("destination {id:?} is unknown or disabled"),
            ),
            Error::DestinationInUse(ids) => (
                StatusCode::CONFLICT,
                "mirror_destination_in_use".to_owned(),
                format!(
                    "destination is still referenced by {} policy(ies): {}",
                    ids.len(),
                    ids.join(", ")
                ),
            ),
            Error::Internal(error) => {
                tracing::warn!(%error, "mirroring request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "mirror_request_failed".to_owned(),
                    "Mirror operation failed".to_owned(),
                )
            }
        };
        (
            status,
            Json(serde_json::json!({"error":{"code":code,"message":message}})),
        )
            .into_response()
    }
}

async fn actor(mirroring: &Mirroring, headers: &HeaderMap, mutation: bool) -> Result<Actor, Error> {
    let _ = mutation;
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(Error::Auth(AuthFailure::Unauthenticated))?;
    mirroring
        .auth
        .authenticate(token)
        .await
        .map_err(Error::Auth)
}

pub(super) fn request() -> String {
    crate::modules::audit::request_id()
}

#[derive(Serialize, ToSchema)]
pub struct DestinationsResponse {
    pub destinations: Vec<DestinationView>,
}

#[derive(Serialize, ToSchema)]
pub struct PoliciesResponse {
    pub desired_revision: u64,
    pub applied_revision: u64,
    pub policies: Vec<PolicyView>,
}

#[derive(Serialize, ToSchema)]
pub struct HistoryResponse {
    pub entries: Vec<HistoryEntryView>,
}

#[derive(Serialize, ToSchema)]
pub struct HistoryEntryView {
    pub revision: u64,
    pub applied: bool,
    pub error_code: String,
    pub error_message: String,
    pub at_ms: i64,
    /// Identical consecutive rejections update one history row: how many
    /// attempts that row represents (1 for successes and fresh rejections).
    pub attempts: u64,
}

impl From<StatusEntry> for HistoryEntryView {
    fn from(entry: StatusEntry) -> Self {
        Self {
            revision: entry.revision,
            applied: entry.applied,
            error_code: entry.error_code,
            error_message: entry.error_message,
            at_ms: entry.at_ms,
            attempts: entry.attempts,
        }
    }
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in=Query)]
pub struct HistoryQuery {
    #[serde(default)]
    pub limit: Option<u32>,
}

#[utoipa::path(get, path = "/api/v1/mirroring/status", responses((status = 200, body = MirrorStatusView), (status = 401)), tag = "mirroring")]
async fn status(
    State(m): State<Mirroring>,
    headers: HeaderMap,
) -> Result<Json<MirrorStatusView>, Error> {
    actor(&m, &headers, false).await?;
    let revision = m.revision().await.map_err(Error::Internal)?;
    let policies = m.policies().await.map_err(Error::Internal)?;
    let destinations = m.destinations().await.map_err(Error::Internal)?;
    Ok(Json(MirrorStatusView {
        desired_revision: revision.desired,
        applied_revision: revision.applied,
        has_enabled_policy: revision.mirror_enabled,
        policies: policies.into_iter().map(PolicyView::from).collect(),
        destinations: destinations
            .into_iter()
            .map(DestinationView::from)
            .collect(),
    }))
}

#[utoipa::path(get, path = "/api/v1/mirroring/destinations", responses((status = 200, body = DestinationsResponse), (status = 401)), tag = "mirroring")]
async fn list_destinations(
    State(m): State<Mirroring>,
    headers: HeaderMap,
) -> Result<Json<DestinationsResponse>, Error> {
    actor(&m, &headers, false).await?;
    Ok(Json(DestinationsResponse {
        destinations: m
            .destinations()
            .await
            .map_err(Error::Internal)?
            .into_iter()
            .map(DestinationView::from)
            .collect(),
    }))
}

#[utoipa::path(post, path = "/api/v1/mirroring/destinations", request_body = DestinationInput, responses((status = 200, body = DestinationView), (status = 400), (status = 401), (status = 403)), tag = "mirroring")]
async fn create_destination(
    State(m): State<Mirroring>,
    headers: HeaderMap,
    Json(body): Json<DestinationInput>,
) -> Result<Json<DestinationView>, Error> {
    let a = actor(&m, &headers, true).await?;
    m.create_destination(body, a, request())
        .await
        .map(|d| Json(DestinationView::from(d)))
}

#[utoipa::path(put, path = "/api/v1/mirroring/destinations/{id}", params(("id" = String, Path)), request_body = DestinationInput, responses((status = 200, body = DestinationView), (status = 400), (status = 401), (status = 403), (status = 404), (status = 409)), tag = "mirroring")]
async fn update_destination(
    State(m): State<Mirroring>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<DestinationInput>,
) -> Result<Json<DestinationView>, Error> {
    let a = actor(&m, &headers, true).await?;
    m.update_destination(id, body, a, request())
        .await
        .map(|d| Json(DestinationView::from(d)))
}

#[utoipa::path(delete, path = "/api/v1/mirroring/destinations/{id}", params(("id" = String, Path)), responses((status = 204), (status = 401), (status = 403), (status = 404), (status = 409)), tag = "mirroring")]
async fn delete_destination(
    State(m): State<Mirroring>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, Error> {
    let a = actor(&m, &headers, true).await?;
    m.delete_destination(id, a, request()).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/mirroring/policies", responses((status = 200, body = PoliciesResponse), (status = 401)), tag = "mirroring")]
async fn list_policies(
    State(m): State<Mirroring>,
    headers: HeaderMap,
) -> Result<Json<PoliciesResponse>, Error> {
    actor(&m, &headers, false).await?;
    let revision = m.revision().await.map_err(Error::Internal)?;
    Ok(Json(PoliciesResponse {
        desired_revision: revision.desired,
        applied_revision: revision.applied,
        policies: m
            .policies()
            .await
            .map_err(Error::Internal)?
            .into_iter()
            .map(PolicyView::from)
            .collect(),
    }))
}

#[utoipa::path(post, path = "/api/v1/mirroring/policies", request_body = PolicyInput, responses((status = 200, body = PolicyView), (status = 400), (status = 401), (status = 403)), tag = "mirroring")]
async fn create_policy(
    State(m): State<Mirroring>,
    headers: HeaderMap,
    Json(body): Json<PolicyInput>,
) -> Result<Json<PolicyView>, Error> {
    let a = actor(&m, &headers, true).await?;
    m.create_policy(body, a, request())
        .await
        .map(|p| Json(PolicyView::from(p)))
}

#[utoipa::path(put, path = "/api/v1/mirroring/policies/{id}", params(("id" = String, Path)), request_body = PolicyInput, responses((status = 200, body = PolicyView), (status = 400), (status = 401), (status = 403), (status = 404), (status = 409)), tag = "mirroring")]
async fn update_policy(
    State(m): State<Mirroring>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<PolicyInput>,
) -> Result<Json<PolicyView>, Error> {
    let a = actor(&m, &headers, true).await?;
    let expected = body.expected_revision;
    m.update_policy(id, body, expected, a, request())
        .await
        .map(|p| Json(PolicyView::from(p)))
}

#[utoipa::path(delete, path = "/api/v1/mirroring/policies/{id}", params(("id" = String, Path)), responses((status = 204), (status = 401), (status = 403), (status = 404)), tag = "mirroring")]
async fn delete_policy(
    State(m): State<Mirroring>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, Error> {
    let a = actor(&m, &headers, true).await?;
    m.delete_policy(id, a, request()).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/mirroring/policies/{id}/toggle", params(("id" = String, Path)), request_body = ToggleInput, responses((status = 200, body = PolicyView), (status = 400), (status = 401), (status = 403), (status = 404), (status = 409)), tag = "mirroring")]
async fn toggle_policy(
    State(m): State<Mirroring>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<ToggleInput>,
) -> Result<Json<PolicyView>, Error> {
    let a = actor(&m, &headers, true).await?;
    m.set_enabled(id, body.enabled, body.expected_revision, a, request())
        .await
        .map(|p| Json(PolicyView::from(p)))
}

#[utoipa::path(post, path = "/api/v1/mirroring/policies/{id}/raw-approval", params(("id" = String, Path)), request_body = RawApprovalInput, responses((status = 200, body = PolicyView), (status = 400), (status = 401), (status = 403), (status = 404), (status = 409)), tag = "mirroring")]
async fn raw_approval(
    State(m): State<Mirroring>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<RawApprovalInput>,
) -> Result<Json<PolicyView>, Error> {
    let a = actor(&m, &headers, true).await?;
    m.set_raw_approval(id, body.approved, a, request())
        .await
        .map(|p| Json(PolicyView::from(p)))
}

#[utoipa::path(get, path = "/api/v1/mirroring/history", params(HistoryQuery), responses((status = 200, body = HistoryResponse), (status = 401)), tag = "mirroring")]
async fn history(
    State(m): State<Mirroring>,
    headers: HeaderMap,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<HistoryResponse>, Error> {
    actor(&m, &headers, false).await?;
    Ok(Json(HistoryResponse {
        entries: m
            .status_history(query.limit.unwrap_or(50))
            .await
            .map_err(Error::Internal)?
            .into_iter()
            .map(HistoryEntryView::from)
            .collect(),
    }))
}

#[derive(OpenApi)]
#[openapi(
    paths(
        status,
        list_destinations,
        create_destination,
        update_destination,
        delete_destination,
        list_policies,
        create_policy,
        update_policy,
        delete_policy,
        toggle_policy,
        raw_approval,
        history,
    ),
    components(schemas(
        DestinationInput,
        DestinationView,
        DestinationsResponse,
        PolicyInput,
        PolicyView,
        LimitsView,
        PoliciesResponse,
        MirrorStatusView,
        ToggleInput,
        RawApprovalInput,
        HistoryResponse,
        HistoryEntryView,
    ))
)]
pub struct MirroringApi;

pub fn router(m: Mirroring) -> Router {
    Router::new()
        .route("/api/v1/mirroring/status", get(status))
        .route(
            "/api/v1/mirroring/destinations",
            get(list_destinations).post(create_destination),
        )
        .route(
            "/api/v1/mirroring/destinations/{id}",
            axum::routing::put(update_destination).delete(delete_destination),
        )
        .route(
            "/api/v1/mirroring/policies",
            get(list_policies).post(create_policy),
        )
        .route(
            "/api/v1/mirroring/policies/{id}",
            axum::routing::put(update_policy).delete(delete_policy),
        )
        .route(
            "/api/v1/mirroring/policies/{id}/toggle",
            post(toggle_policy),
        )
        .route(
            "/api/v1/mirroring/policies/{id}/raw-approval",
            post(raw_approval),
        )
        .route("/api/v1/mirroring/history", get(history))
        .with_state(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::crypto::Crypto;
    use crate::infrastructure::db::Database;
    use crate::modules::auth::AuthState;

    /// Non-network unit fixture: real temporary SQLite, no sockets or live processes.
    async fn mirroring() -> (Mirroring, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("hydra-mirror-http-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let db = Database::open(path.join("db")).await.unwrap();
        let crypto = Crypto::load(&path.join("key")).unwrap();
        let auth = AuthState::new(db, crypto);
        let mirroring = Mirroring::open(
            auth,
            hydra_domain::mirroring::ApprovedCollectorAllowlist::default(),
        )
        .await
        .unwrap();
        (mirroring, path)
    }

    fn headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_str("Bearer x").unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn an_invalid_token_fails_as_auth_even_for_mutations() {
        let (m, path) = mirroring().await;
        let err = actor(&m, &headers(), true).await.unwrap_err();
        assert!(matches!(err, Error::Auth(_)));
        let err = actor(&m, &headers(), false).await.unwrap_err();
        assert!(matches!(err, Error::Auth(_)));
        std::fs::remove_dir_all(path).unwrap();
    }
}
