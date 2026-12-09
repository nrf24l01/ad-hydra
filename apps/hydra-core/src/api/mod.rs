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
use hydra_wire::v1;
use serde::Serialize;
use std::sync::Arc;
use tokio::sync::RwLock;
use utoipa::{OpenApi, ToSchema};

#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct ServiceMetrics {
    pub service_id: String,
    pub active_flows: u64,
    pub accepted_flows: u64,
    pub rejected_flows: u64,
    pub bytes_client_to_server: u64,
    pub bytes_server_to_client: u64,
    pub dropped_datagrams: u64,
    pub rate_limited: u64,
}
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct ForwardingStats {
    pub mappings: u64,
    pub reused: u64,
    pub restored: u64,
    pub errors: u64,
}
/// Capture and spool status, copied verbatim from `ProxyStatus` fields 21–35.
///
/// Every field is a *measurement*, never a derived guess. `capture_protocol_version`
/// is the Proxy's implemented protocol capability (`1` for a build that supports
/// the durable spool), so it stays `1` while the store/spool counters are `0`
/// because capture is disabled at runtime: a zero counter is not "unsupported".
///
/// The whole block is `None` only for an old Proxy that does not send these
/// fields at all, so a missing measurement is never reported as a zero.
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct CaptureStatus {
    /// Raw bytes held by the capture store.
    pub store_bytes: u64,
    /// Messages currently held by the capture store.
    pub store_messages: u64,
    /// Messages the capture store has evicted.
    pub store_evicted: u64,
    /// SHA-256 of the spool path. The path itself is never published.
    pub spool_path_hash: String,
    /// Highest durably written spool sequence.
    pub spool_durable_sequence: u64,
    /// Highest sequence the Proxy has trimmed after Core's ACK.
    pub spool_acked_floor: u64,
    /// True when the spool is running degraded (write/IO failure, quota).
    pub spool_degraded: bool,
    /// True while spool admission is stopped after a persistent write failure.
    /// This is the "capture is halted" signal an operator needs.
    pub spool_halted: bool,
    /// Admissions the spool refused because it was halted (lifetime).
    pub spool_halt_rejections: u64,
    /// Times spool admission re-opened after a halt (lifetime).
    pub spool_resumes: u64,
    /// Healthy -> degraded transitions of the spool (lifetime).
    pub spool_degraded_events: u64,
    /// Total time the spool spent halted in milliseconds, every episode
    /// including the current one.
    pub spool_halted_ms: u64,
    /// Reparse jobs waiting in the bounded worker queue.
    pub worker_queue_depth: u64,
    /// Reparse jobs the bounded queue could not keep (honest lag signal).
    pub reparse_lag: u64,
    /// Capture protocol version this Proxy implements.
    pub protocol_version: u32,
}

#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct ProxyView {
    pub request_checker_errors: u64,
    pub last_request_checker_error: String,
    pub forwarding_stats: Option<ForwardingStats>,
    pub service_metrics: Vec<ServiceMetrics>,
    pub connected: bool,
    pub history_per_service_bytes: u64,
    pub history_compression_level: Option<i32>,
    pub history_dropped: u64,
    pub proxy_epoch_id: String,
    pub active_flows: u32,
    pub applied_services_revision: u64,
    pub applied_rules_revision: u64,
    pub telemetry_dropped: u64,
    pub critical_spool_bytes: u64,
    pub critical_dropped: u64,
    pub sample_dropped: u64,
    pub rejected_flows: u64,
    pub dropped_udp_datagrams: u64,
    pub events_received: u64,
    pub indexing_dropped: u64,
    /// Present only when the Proxy reports the additive capture fields.
    pub capture: Option<CaptureStatus>,
}
impl ProxyView {
    pub fn from_status(s: v1::ProxyStatus) -> Self {
        Self {
            request_checker_errors: s.request_checker_errors,
            last_request_checker_error: s.last_request_checker_error,
            forwarding_stats: s.forwarding_stats.map(|m| ForwardingStats {
                mappings: m.mappings,
                reused: m.reused,
                restored: m.restored,
                errors: m.errors,
            }),
            service_metrics: s
                .service_metrics
                .into_iter()
                .map(|m| ServiceMetrics {
                    service_id: m.service_id,
                    active_flows: m.active_flows,
                    accepted_flows: m.accepted_flows,
                    rejected_flows: m.rejected_flows,
                    bytes_client_to_server: m.bytes_client_to_server,
                    bytes_server_to_client: m.bytes_server_to_client,
                    dropped_datagrams: m.dropped_datagrams,
                    rate_limited: m.rate_limited,
                })
                .collect(),
            connected: true,
            history_per_service_bytes: s.history_per_service_bytes,
            history_compression_level: (s.history_compression_level > 0)
                .then_some(s.history_compression_level),
            history_dropped: s.history_dropped,
            proxy_epoch_id: s.proxy_epoch_id,
            active_flows: s.active_flows,
            applied_services_revision: s.applied_services_revision,
            applied_rules_revision: s.applied_rules_revision,
            telemetry_dropped: s.dropped_telemetry_events,
            critical_spool_bytes: s.critical_spool_bytes,
            critical_dropped: s.critical_dropped,
            sample_dropped: s.sample_dropped,
            rejected_flows: s.rejected_flows,
            dropped_udp_datagrams: s.dropped_udp_datagrams,
            events_received: 0,
            indexing_dropped: 0,
            // `capture_protocol_version` is the presence signal: proto3 has no
            // field presence, and a Proxy that implements the durable spool
            // always advertises >= 1, so `0` means an older wire that never sent
            // this block. Reporting `None` there keeps "no measurement" distinct
            // from "measured zero" (capture disabled at runtime).
            capture: (s.capture_protocol_version >= 1).then(|| CaptureStatus {
                store_bytes: s.capture_store_bytes,
                store_messages: s.capture_store_messages,
                store_evicted: s.capture_store_evicted,
                // A hash is 64 hex chars; cap defensively so a misbehaving Proxy
                // cannot turn this display-only field into an unbounded string.
                spool_path_hash: s.capture_spool_path_hash.chars().take(64).collect(),
                spool_durable_sequence: s.capture_spool_durable_sequence,
                spool_acked_floor: s.capture_spool_acked_floor,
                spool_degraded: s.capture_spool_degraded,
                spool_halted: s.capture_spool_halted,
                spool_halt_rejections: s.capture_halt_rejections,
                spool_resumes: s.capture_spool_resumes,
                spool_degraded_events: s.capture_degraded_events,
                spool_halted_ms: s.capture_halted_ms,
                worker_queue_depth: s.capture_worker_queue_depth,
                reparse_lag: s.capture_reparse_lag,
                protocol_version: s.capture_protocol_version,
            }),
        }
    }
}
pub type SharedView = Arc<RwLock<ProxyView>>;

#[derive(Clone)]
struct ApiState {
    view: SharedView,
    auth: AuthState,
}
#[utoipa::path(get, path = "/api/v1/system/proxy", responses((status = 200, description = "Cached Proxy status; disconnected is explicit", body = ProxyView)))]
async fn proxy(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Json<ProxyView>, AuthError> {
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
    paths(proxy, guard_status),
    components(schemas(
        ProxyView,
        GuardView,
        GuardCaptureStatusView,
        GuardAttachmentView,
        GuardLossEntry
    ))
)]
pub struct ApiDoc;

pub fn openapi_document() -> utoipa::openapi::OpenApi {
    let mut api = ApiDoc::openapi();
    api.info.license = None;
    api.merge(IdentityApi::openapi());
    api.merge(crate::modules::settings::SettingsApi::openapi());
    api.merge(ControlApi::openapi());
    api.merge(crate::modules::traffic::TrafficApi::openapi());
    api.merge(crate::modules::traffic::diagnostics::DiagnosticsApi::openapi());
    api.merge(crate::modules::protocols::ProtocolApi::openapi());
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
    pub protocols: crate::modules::protocols::Protocols,
    pub flags: crate::modules::flags::Flags,
    pub farm: crate::modules::farm::Farm,
    pub diagnostics: crate::modules::traffic::diagnostics::Diagnostics,
    pub settings: crate::modules::settings::Settings,
    pub guard: Arc<RwLock<GuardView>>,
    pub mirroring: crate::modules::mirroring::Mirroring,
}
pub fn router(view: SharedView, modules: Modules) -> Router {
    let Modules {
        auth,
        control,
        traffic,
        protocols,
        flags,
        farm,
        diagnostics,
        settings,
        guard,
        mirroring,
    } = modules;
    let concurrency = Arc::new(tokio::sync::Semaphore::new(32));
    let preview_control = control.clone();
    let preview_socket = protocols.socket_path().to_path_buf();
    let audit_auth = auth.clone();
    let router = Router::new()
        .route("/api/v1/system/proxy", get(proxy))
        .with_state(ApiState {
            view,
            auth: auth.clone(),
        })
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
        .merge(crate::modules::filters::preview_router(
            preview_control,
            preview_socket,
        ))
        .merge(crate::modules::mirroring::router(mirroring))
        .merge(crate::modules::traffic::router(traffic))
        .merge(crate::modules::traffic::diagnostics::router(diagnostics))
        .merge(crate::modules::protocols::router(protocols))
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
mod history_audit_tests;
#[cfg(test)]
mod tests {
    use super::*;
    /// Every additive capture field the Proxy reports must reach the HTTP status
    /// view with its real value. A missing mapping silently reports capture as
    /// zero bytes / zero messages, which is exactly what made the load numbers
    /// unmeasurable.
    #[test]
    fn proxy_view_copies_every_capture_status_field() {
        let status = v1::ProxyStatus {
            capture_store_bytes: 184_000_000,
            capture_store_messages: 4_242,
            capture_store_evicted: 17,
            capture_spool_path_hash: "a".repeat(64),
            capture_spool_durable_sequence: 90_001,
            capture_spool_acked_floor: 89_500,
            capture_spool_degraded: true,
            capture_spool_halted: true,
            capture_halt_rejections: 1_234,
            capture_spool_resumes: 7,
            capture_degraded_events: 9,
            capture_halted_ms: 45_678,
            capture_worker_queue_depth: 3,
            capture_reparse_lag: 11,
            capture_protocol_version: 1,
            ..Default::default()
        };
        let view = ProxyView::from_status(status);
        let capture = view
            .capture
            .clone()
            .expect("a v1 Proxy reports the capture block");
        assert_eq!(capture.store_bytes, 184_000_000);
        assert_eq!(capture.store_messages, 4_242);
        assert_eq!(capture.store_evicted, 17);
        assert_eq!(capture.spool_path_hash, "a".repeat(64));
        assert_eq!(capture.spool_durable_sequence, 90_001);
        assert_eq!(capture.spool_acked_floor, 89_500);
        assert!(capture.spool_degraded);
        assert!(capture.spool_halted);
        assert_eq!(capture.spool_halt_rejections, 1_234);
        assert_eq!(capture.spool_resumes, 7);
        assert_eq!(capture.spool_degraded_events, 9);
        assert_eq!(capture.spool_halted_ms, 45_678);
        assert_eq!(capture.worker_queue_depth, 3);
        assert_eq!(capture.reparse_lag, 11);
        assert_eq!(capture.protocol_version, 1);

        // The HTTP contract carries them, not zeros.
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["capture"]["store_bytes"], 184_000_000);
        assert_eq!(json["capture"]["store_messages"], 4_242);
        assert_eq!(json["capture"]["store_evicted"], 17);
        assert_eq!(json["capture"]["spool_durable_sequence"], 90_001);
        assert_eq!(json["capture"]["spool_acked_floor"], 89_500);
        assert_eq!(json["capture"]["spool_degraded"], true);
        // "Capture halted" must be visible to an operator, not just inferable
        // from missing events.
        assert_eq!(json["capture"]["spool_halted"], true);
        assert_eq!(json["capture"]["spool_halt_rejections"], 1_234);
        assert_eq!(json["capture"]["spool_resumes"], 7);
        assert_eq!(json["capture"]["spool_degraded_events"], 9);
        assert_eq!(json["capture"]["spool_halted_ms"], 45_678);
        assert_eq!(json["capture"]["worker_queue_depth"], 3);
        assert_eq!(json["capture"]["reparse_lag"], 11);
        assert_eq!(json["capture"]["protocol_version"], 1);
        assert_eq!(
            json["capture"]["spool_path_hash"].as_str().unwrap().len(),
            64
        );

        // The schema exposes the block so the API is discoverable.
        let yaml = openapi_yaml().unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert!(
            parsed["components"]["schemas"]["CaptureStatus"].is_mapping(),
            "CaptureStatus must be in the OpenAPI components"
        );
    }

    /// A capability-advertising Proxy with capture disabled at runtime reports
    /// zeros for the counters but still version 1. That is accurate, and the two
    /// facts must not be conflated.
    #[test]
    fn capture_capability_is_not_confused_with_runtime_activity() {
        let status = v1::ProxyStatus {
            capture_protocol_version: 1,
            ..Default::default()
        };
        let capture = ProxyView::from_status(status)
            .capture
            .expect("capability is still reported");
        assert_eq!(capture.protocol_version, 1);
        assert_eq!(capture.store_bytes, 0);
        assert_eq!(capture.spool_durable_sequence, 0);
        assert!(!capture.spool_degraded);
    }

    /// An older Proxy that never sends the block leaves it absent rather than
    /// reporting every counter as a measured zero. Even non-zero halt counters
    /// must not leak through when the version says "old wire": proto3 cannot
    /// distinguish "not sent" from zero, so the version is the presence signal.
    #[test]
    fn an_old_wire_reports_no_capture_block() {
        let view = ProxyView::from_status(v1::ProxyStatus {
            capture_protocol_version: 0,
            capture_spool_halted: true,
            capture_halt_rejections: 99,
            capture_halted_ms: 5_000,
            ..Default::default()
        });
        assert!(view.capture.is_none());
        let json = serde_json::to_value(&view).unwrap();
        assert!(json["capture"].is_null());
    }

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
