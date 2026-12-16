use super::{Page, Query as TrafficQuery, Traffic};
use crate::modules::auth::AuthFailure;
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response, Sse, sse::Event},
    routing::{get, post},
};
use serde_json::Value;
use std::{convert::Infallible, time::Duration};
use tokio::sync::{broadcast::error::RecvError, mpsc};
use tokio_stream::{StreamExt, wrappers::ReceiverStream};
struct Error(StatusCode);
fn query_error(operation: &'static str, error: anyhow::Error) -> Error {
    tracing::warn!(
        request_id = %crate::modules::audit::request_id(),
        operation,
        error = %error,
        "Traffic query failed"
    );
    Error(StatusCode::BAD_REQUEST)
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (code, message) = match self.0 {
            StatusCode::NOT_FOUND => (
                "traffic_not_retained",
                "This traffic item is no longer retained or does not exist. Refresh Traffic and select a current stream. Save streams as favourites to preserve them during rotation.",
            ),
            StatusCode::UNAUTHORIZED => ("authentication_failed", "Authentication failed"),
            StatusCode::SERVICE_UNAVAILABLE => (
                "authentication_unavailable",
                "Authentication temporarily unavailable",
            ),
            _ => ("traffic_request_failed", "Traffic request failed"),
        };
        (
            self.0,
            Json(serde_json::json!({"error":{"code":code,"message":message}})),
        )
            .into_response()
    }
}
async fn authorize(t: &Traffic, h: &HeaderMap) -> Result<String, Error> {
    let token = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(Error(StatusCode::UNAUTHORIZED))?;
    t.auth
        .authenticate(token)
        .await
        .map_err(|failure| Error(failure.status()))?;
    Ok(token.into())
}
#[utoipa::path(get,path="/api/v1/traffic/flows",params(TrafficQuery),responses((status=200,body=Page),(status=401)),tag="traffic")]
async fn flows(
    State(t): State<Traffic>,
    h: HeaderMap,
    Query(q): Query<TrafficQuery>,
) -> Result<Json<Page>, Error> {
    authorize(&t, &h).await?;
    t.flows(q)
        .await
        .map(Json)
        .map_err(|error| query_error("flows", error))
}
#[utoipa::path(get,path="/api/v1/traffic/flows/{id}",params(("id"=String,Path)),responses((status=200,body=Object),(status=404)),tag="traffic")]
async fn flow(
    State(t): State<Traffic>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Error> {
    authorize(&t, &h).await?;
    t.flow(id)
        .await
        .map_err(|error| query_error("flow", error))?
        .map(Json)
        .ok_or(Error(StatusCode::NOT_FOUND))
}
#[utoipa::path(get,path="/api/v1/traffic/flows/{id}/messages",params(("id"=String,Path),TrafficQuery),responses((status=200,body=Page),(status=401)),tag="traffic")]
async fn messages(
    State(t): State<Traffic>,
    h: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<TrafficQuery>,
) -> Result<Json<Page>, Error> {
    authorize(&t, &h).await?;
    t.messages(id, q)
        .await
        .map(Json)
        .map_err(|error| query_error("messages", error))
}
#[utoipa::path(get,path="/api/v1/traffic/messages/{id}",params(("id"=String,Path)),responses((status=200,body=Object),(status=404)),tag="traffic")]
async fn message(
    State(t): State<Traffic>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Error> {
    authorize(&t, &h).await?;
    t.message(id)
        .await
        .map_err(|error| query_error("message", error))?
        .map(Json)
        .ok_or(Error(StatusCode::NOT_FOUND))
}
#[utoipa::path(get,path="/api/v1/traffic/events/stream",responses((status=200,description="Bounded parsed SSE; closes on access expiry",content_type="text/event-stream",body=String),(status=401)),tag="traffic")]
async fn stream(State(t): State<Traffic>, h: HeaderMap) -> Result<Response, Error> {
    let token = authorize(&t, &h).await?;
    let claims = t
        .auth
        .decode_at(&token, "access", crate::modules::auth::now())
        .map_err(|_| Error(StatusCode::UNAUTHORIZED))?;
    let permit = t
        .streams
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error(StatusCode::TOO_MANY_REQUESTS))?;
    let mut events = t.events.subscribe();
    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(16);
    tokio::spawn(async move {
        let _permit = permit;
        let expiry = tokio::time::sleep(Duration::from_secs(
            (claims.exp - crate::modules::auth::now()).max(0) as u64,
        ));
        tokio::pin!(expiry);
        let mut verify = tokio::time::interval(Duration::from_secs(5));
        loop {
            let event = tokio::select! {_= &mut expiry=>break,_=tx.closed()=>break,_=verify.tick()=>{if matches!(t.auth.authenticate(&token).await, Err(AuthFailure::Unauthenticated)){break}continue},next=events.recv()=>match next{Ok(v)=>Event::default().event("traffic").json_data(v).unwrap_or_else(|_|Event::default().event("loss").data("serialization")),Err(RecvError::Lagged(n))=>Event::default().event("loss").data(n.to_string()),Err(RecvError::Closed)=>break}};
            tokio::select! {_= &mut expiry=>break,result=tx.send(Ok(event))=>if result.is_err(){break}}
        }
    });
    let mut response = Sse::new(
        tokio_stream::once(Ok(Event::default().event("ready").data("{}")))
            .chain(ReceiverStream::new(rx)),
    )
    .keep_alive(axum::response::sse::KeepAlive::new().interval(Duration::from_secs(10)))
    .into_response();
    response.headers_mut().insert(
        "x-accel-buffering",
        axum::http::HeaderValue::from_static("no"),
    );
    Ok(response)
}
#[utoipa::path(
    post,
    path = "/api/v1/traffic/flows/{id}/exploit",
    params(("id" = String, Path)),
    responses(
        (status = 200, body = super::exploit::ExploitView),
        (status = 401),
        (status = 404),
        (status = 422)
    ),
    tag = "traffic"
)]
/// Generate a Python exploit that repeats this stream's requests against
/// another team.
async fn generate_exploit(
    State(t): State<Traffic>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<super::exploit::ExploitView>, ExploitError> {
    let token = match authorize(&t, &h).await {
        Ok(token) => token,
        Err(error) => return Err(ExploitError::Auth(error.0)),
    };
    let actor = t
        .auth
        .authenticate(&token)
        .await
        .map_err(|_| ExploitError::Unauthorized)?;
    let request_id = crate::modules::audit::request_id();
    let flow = t
        .flow(id.clone())
        .await
        .map_err(|_| ExploitError::Unavailable)?
        .ok_or(ExploitError::NotFound)?;
    let rows = t
        .stream_messages(id, actor, request_id)
        .await
        .map_err(|_| ExploitError::Unavailable)?;
    let captured = super::exploit::captured_messages(&rows);
    let client = flow["client"]["ip"].as_str().unwrap_or_default();
    let service = flow["upstream"]["ip"].as_str().unwrap_or_default();
    // Checked after the stream is found, so a missing stream is reported as missing.
    let flag_pattern = t.flag_pattern().ok_or(ExploitError::NoFlagPattern)?;
    super::exploit::generate(&captured, &flag_pattern, client, service)
        .map(|exploit| Json(super::exploit::ExploitView::from(exploit)))
        .map_err(ExploitError::Refused)
}

/// Failures of the exploit endpoint, each with its own error code.
enum ExploitError {
    Unauthorized,
    Auth(StatusCode),
    NotFound,
    Unavailable,
    NoFlagPattern,
    Refused(super::exploit::Error),
}

impl IntoResponse for ExploitError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "authentication_failed",
                "Authentication failed",
            ),
            Self::Auth(status) => (
                status,
                if status == StatusCode::UNAUTHORIZED {
                    "authentication_failed"
                } else {
                    "traffic_request_failed"
                },
                "The request could not be authorized.",
            ),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "exploitgen_not_found",
                "This stream is not available. Refresh Traffic and select a current stream.",
            ),
            Self::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "exploitgen_unavailable",
                "The stream could not be read. The Guard may be unreachable or its capture has expired. Try again.",
            ),
            Self::NoFlagPattern => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "exploitgen_no_flag_pattern",
                "No flag pattern is configured, so the script could not recognise a flag. Set a flag pattern in Settings first.",
            ),
            Self::Refused(reason) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                reason.code(),
                reason.message(),
            ),
        };
        (
            status,
            Json(serde_json::json!({"error":{"code":code,"message":message}})),
        )
            .into_response()
    }
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        flows,
        flow,
        messages,
        message,
        super::capture_body::body,
        stream,
        generate_exploit
    ),
    components(schemas(Page, super::exploit::ExploitView))
)]
pub struct TrafficApi;
pub fn router(t: Traffic) -> Router {
    Router::new()
        .route("/api/v1/traffic/flows", get(flows))
        .route("/api/v1/traffic/flows/{id}", get(flow))
        .route("/api/v1/traffic/flows/{id}/messages", get(messages))
        .route("/api/v1/traffic/messages/{id}", get(message))
        .route(
            "/api/v1/traffic/messages/{id}/body",
            get(super::capture_body::body),
        )
        .route("/api/v1/traffic/events/stream", get(stream))
        .route("/api/v1/traffic/flows/{id}/exploit", post(generate_exploit))
        .with_state(t)
}
