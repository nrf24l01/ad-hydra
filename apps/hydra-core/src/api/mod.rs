pub mod acceptor;
mod guard;
mod request_audit;
mod static_files;
use crate::modules::{
    auth::{AuthError, AuthState, IdentityApi},
    services::{Control, ControlApi},
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    routing::get,
};
pub use guard::{GuardAttachmentView, GuardCaptureStatusView, GuardLossEntry, GuardView};
use std::sync::Arc;
use tokio::sync::RwLock;
use utoipa::OpenApi;

/// Guard status. A missing or unconfigured Guard is reported as `installed: false`, never as a
/// fabricated connected backend; the applied revision is always the Guard's own.
#[derive(Clone)]
struct GuardApiState {
    view: Arc<RwLock<GuardView>>,
    auth: AuthState,
}
#[utoipa::path(get, path = "/api/v1/system/guard", responses((status = 200, description = "Cached Guard status; not installed is explicit", body = GuardView)))]
async fn guard_status(
    State(state): State<GuardApiState>,
    headers: HeaderMap,
) -> Result<Json<GuardView>, AuthError> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .ok_or(AuthError::Unauthenticated)?;
    state
        .auth
        .authenticate(bearer)
        .await
        .map_err(AuthError::from)?;
    Ok(Json(state.view.read().await.clone()))
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Hydra Core REST API",
        version = "0.1.0",
        description = "Authenticated Hydra control plane. Documentation is served only on trusted loopback management interface."
    ),
    paths(guard_status),
    components(schemas(GuardView, GuardCaptureStatusView, GuardAttachmentView, GuardLossEntry))
)]
pub struct ApiDoc;

pub fn openapi_document() -> utoipa::openapi::OpenApi {
    let mut api = ApiDoc::openapi();
    api.info.license = None;
    api.merge(IdentityApi::openapi());
    api.merge(crate::modules::settings::SettingsApi::openapi());
    api.merge(ControlApi::openapi());
    api.merge(crate::modules::traffic::TrafficApi::openapi());
    api.merge(crate::modules::flags::FlagsApi::openapi());
    api.merge(crate::modules::farm::FarmApi::openapi());
    api.merge(crate::modules::filters::FilterApi::openapi());
    api.merge(crate::modules::mirroring::MirroringApi::openapi());
    let components = api.components.get_or_insert_with(Default::default);
    components.add_security_scheme(
        "AccessJWT",
        utoipa::openapi::security::SecurityScheme::Http(utoipa::openapi::security::Http::new(
            utoipa::openapi::security::HttpAuthScheme::Bearer,
        )),
    );
    api.security = Some(vec![utoipa::openapi::security::SecurityRequirement::new(
        "AccessJWT",
        std::iter::empty::<String>(),
    )]);
    for path in ["/api/v1/auth/login", "/api/v1/auth/refresh"] {
        if let Some(operation) = api
            .paths
            .paths
            .get_mut(path)
            .and_then(|item| item.post.as_mut())
        {
            operation.security = Some(vec![]);
        }
    }
    api
}
pub fn openapi_yaml() -> anyhow::Result<String> {
    Ok(serde_yaml::to_string(&openapi_document())?)
}
pub struct Modules {
    pub auth: AuthState,
    pub control: Control,
    pub traffic: crate::modules::traffic::Traffic,
    pub flags: crate::modules::flags::Flags,
    pub farm: crate::modules::farm::Farm,
    pub settings: crate::modules::settings::Settings,
    pub guard: Arc<RwLock<GuardView>>,
    pub mirroring: crate::modules::mirroring::Mirroring,
}
pub fn router(modules: Modules) -> Router {
    let Modules {
        auth,
        control,
        traffic,
        flags,
        farm,
        settings,
        guard,
        mirroring,
        ..
    } = modules;
    let concurrency = Arc::new(tokio::sync::Semaphore::new(32));
    let audit_auth = auth.clone();
    let router = Router::new()
        .merge(
            Router::new()
                .route("/api/v1/system/guard", get(guard_status))
                .with_state(GuardApiState {
                    view: guard,
                    auth: auth.clone(),
                }),
        )
        .merge(static_files::router())
        .merge(crate::modules::settings::router(settings))
        .merge(crate::modules::auth::router(auth))
        .merge(crate::modules::services::router(control))
        .merge(crate::modules::mirroring::router(mirroring))
        .merge(crate::modules::traffic::router(traffic))
        .merge(crate::modules::flags::router(flags))
        .merge(crate::modules::farm::router(farm))
        .route(
            "/openapi.yaml",
            get(|| async {
                (
                    [("content-type", "application/yaml")],
                    openapi_yaml().expect("static schema"),
                )
            }),
        );
    // The human-facing Swagger UI (and its ~11 MB of embedded assets) is an
    // opt-in build feature. The machine-readable schema endpoints above and
    // below are always served; when the UI is enabled it also registers the
    // JSON schema route, so it must not be registered twice.
    #[cfg(feature = "docs-ui")]
    let router = router.merge(
        utoipa_swagger_ui::SwaggerUi::new("/docs")
            .url("/api-docs/openapi.json", openapi_document()),
    );
    #[cfg(not(feature = "docs-ui"))]
    let router = router.route(
        "/api-docs/openapi.json",
        get(|| async { Json(openapi_document()) }),
    );
    router
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            audit_auth,
            request_audit::middleware,
        ))
        .layer(axum::middleware::from_fn(
            move |mut request: axum::extract::Request, next: axum::middleware::Next| {
                let concurrency = concurrency.clone();
                async move {
                    let id = uuid::Uuid::new_v4().to_string();
                    request
                        .extensions_mut()
                        .insert(request_audit::RequestId(id.clone()));
                    let Ok(_permit) = concurrency.try_acquire_owned() else {
                        return request_audit::failure(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "concurrency_limit",
                            "Too many concurrent requests",
                            &id,
                        );
                    };
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(30),
                        next.run(request),
                    )
                    .await
                    {
                        Ok(response) => response,
                        Err(_) => request_audit::failure(
                            StatusCode::REQUEST_TIMEOUT,
                            "request_timeout",
                            "Request timed out; check operation state",
                            &id,
                        ),
                    }
                }
            },
        ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn schema_contains_real_identity_and_control() {
        let yaml = openapi_yaml().unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(parsed["openapi"].as_str(), Some("3.1.0"));
        assert!(parsed["paths"]["/api/v1/auth/login"].is_mapping());
        assert!(parsed["paths"]["/api/v1/filters"].is_mapping());
        let mut ids = std::collections::BTreeSet::new();
        for path in parsed["paths"].as_mapping().unwrap().values() {
            for op in path.as_mapping().unwrap().values() {
                if let Some(id) = op["operationId"].as_str() {
                    assert!(ids.insert(id.to_owned()), "duplicate operation id {id}");
                }
            }
        }
    }
}
