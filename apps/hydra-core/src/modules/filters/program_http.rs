use super::program;
use crate::{
    infrastructure::guard_client::{self, programs},
    modules::services::{
        Control,
        http::{Error, actor, request},
    },
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use utoipa::ToSchema;

#[derive(serde::Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProgramInput {
    /// UTF-8 module, at most 65536 bytes.
    source: String,
    /// Previous saved digest. Empty means create only.
    expected_sha256: Option<String>,
}

#[derive(serde::Serialize, ToSchema)]
pub struct ProgramReceipt {
    sha256: String,
    applied: bool,
}

#[utoipa::path(get,path="/api/v1/filters/{id}/program",params(("id"=String,Path)),responses((status=200,body=program::Program),(status=401),(status=404)),tag="filters")]
pub async fn get_program(
    State(c): State<Control>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, Error> {
    let a = actor(&c, &headers).await?;
    let row = program::get(&c, a, id).await?.ok_or(Error::Missing)?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(row)).into_response())
}

fn failure(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({"error":{"code":code,"message":message}})),
    )
        .into_response()
}

#[utoipa::path(put,path="/api/v1/filters/{id}/program",params(("id"=String,Path)),request_body=ProgramInput,
    responses((status=200,body=ProgramReceipt),(status=202,body=ProgramReceipt,description="Saved, Guard retry pending"),
    (status=400,description="Invalid Python program"),(status=401),(status=409,description="Program changed"),(status=503,description="Guard validation unavailable")),tag="filters")]
pub async fn put_program(
    State(c): State<Control>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<ProgramInput>,
) -> Result<Response, Error> {
    let a = actor(&c, &headers).await?;
    program::validate(&input.source)?;
    let Ok(_lock) = c.program_lock.try_lock() else {
        return Ok(failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "python_program_busy",
            "Another Python program is being saved. Retry shortly.",
        ));
    };
    let req = request();
    let wire_actor = hydra_wire::v1::Actor {
        r#type: 1,
        user_id: a.id.clone(),
        ..Default::default()
    };
    let unavailable = || {
        failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "python_program_unavailable",
            "Guard cannot validate Python. Check the Guard connection and [capture.python] settings.",
        )
    };
    let Ok(channel) = guard_client::connect(&c.guard_socket).await else {
        return Ok(unavailable());
    };
    let Ok(result) = programs::store(
        channel.clone(),
        &id,
        &input.source,
        true,
        wire_actor.clone(),
        req.clone(),
    )
    .await
    else {
        return Ok(unavailable());
    };
    if !result.error_code.is_empty() {
        let status = if result.error_code == "python_program_invalid" {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        return Ok(failure(status, &result.error_code, &result.error_message));
    }
    let source = input.source;
    let sha256 = program::change(
        &c,
        a,
        id.clone(),
        Some(source.clone()),
        input.expected_sha256,
        req.clone(),
    )
    .await?;
    let applied = programs::store(channel, &id, &source, false, wire_actor, req)
        .await
        .is_ok_and(|r| r.applied && r.sha256 == sha256);
    if !applied {
        c.changed.notify_one();
    }
    Ok((
        if applied {
            StatusCode::OK
        } else {
            StatusCode::ACCEPTED
        },
        Json(ProgramReceipt { sha256, applied }),
    )
        .into_response())
}

#[utoipa::path(delete,path="/api/v1/filters/{id}/program",params(("id"=String,Path)),responses((status=202,description="Removal queued"),(status=401),(status=400),(status=409)),tag="filters")]
pub async fn delete_program(
    State(c): State<Control>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, Error> {
    let a = actor(&c, &headers).await?;
    let _lock = c
        .program_lock
        .try_lock()
        .map_err(|_| Error::Invalid(crate::modules::services::Conflict.into()))?;
    program::change(&c, a, id, None, None, request()).await?;
    c.changed.notify_one();
    Ok(StatusCode::ACCEPTED)
}
