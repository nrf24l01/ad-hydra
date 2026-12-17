//! A redacted view of the actual operator configuration; credentials never leave Core.
use crate::{
    infrastructure::operations,
    modules::{
        audit,
        auth::{AuthState, Authenticated},
    },
};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Mutex;
mod config;
mod file;
pub use config::{CheckerConfig, EditableConfig, SecretUpdate};
use utoipa::{OpenApi, ToSchema};
#[derive(Clone, Serialize, ToSchema)]
pub struct SettingsView {
    pub editable_config: EditableConfig,
    pub core_compression_level_applied: i32,
    /// The compressed bytes currently held by the stored traffic rows across
    /// all services (`traffic_budget`): the same accounting the storage limit
    /// evicts against. Cheap and bounded — one indexed row read.
    pub traffic_storage_used_bytes: u64,
    pub saved_revision: Option<String>,
    pub restart_required: bool,
    pub configuration_editable: bool,
    pub readonly_reason: Option<String>,
    pub flag_pattern: Option<String>,
    pub automatic_submission: bool,
    pub checker_adapter: Option<String>,
    pub checker_batch_size: usize,
    pub host_runtime_configured: bool,
    pub worker_concurrency: usize,
    pub supported_worker_networks: Vec<String>,
    pub access_lifetime_seconds: u32,
    pub refresh_absolute_lifetime_seconds: u32,
}
impl SettingsView {
    pub fn from_settings(settings: &operations::Settings) -> Self {
        let (kind, batch) = match settings.checker.as_ref() {
            Some(operations::Checker::Http { .. }) => (Some("http"), 1),
            Some(operations::Checker::Https { .. }) => (Some("https"), 1),
            Some(operations::Checker::Tcp { .. }) => (Some("tcp"), 1),
            Some(operations::Checker::CustomTcp { batch_size, .. }) => {
                (Some("custom_tcp"), *batch_size)
            }
            None => (None, 1),
        };
        Self {
            editable_config: EditableConfig::redacted(settings)
                .expect("serializable operations config"),
            core_compression_level_applied: settings.traffic_history_compression_level,
            traffic_storage_used_bytes: 0,
            saved_revision: None,
            restart_required: false,
            configuration_editable: false,
            readonly_reason: None,
            flag_pattern: settings.flag_pattern.clone(),
            automatic_submission: settings.auto_submit_captured,
            checker_adapter: kind.map(str::to_owned),
            checker_batch_size: batch,
            host_runtime_configured: settings.host_runtime.is_some(),
            worker_concurrency: 1,
            supported_worker_networks: vec!["IPv4 TCP".into(), "IPv4 UDP".into()],
            access_lifetime_seconds: 60,
            refresh_absolute_lifetime_seconds: 36000,
        }
    }
}
#[derive(Clone)]
pub struct Settings {
    pub auth: AuthState,
    pub view: SettingsView,
    pub file: Arc<Mutex<file::ConfigFile>>,
    /// Live traffic state that caches the highlight pattern; refreshed on save
    /// so a `flag_pattern` change applies without a Core restart.
    traffic: Option<crate::modules::traffic::Traffic>,
    /// Additive (DECISIONS065): the Flags module handle. Saving Settings
    /// replaces the live Farm/submission regex with the saved system pattern
    /// (the one source of truth) using the same bounded compile as startup.
    flags: Option<crate::modules::flags::Flags>,
    /// Additive (DECISIONS065): the Guard reconcile loop's flag-pattern
    /// channel. Saving Settings pushes the system pattern to the Guard's relay
    /// immediately, at an unchanged services revision.
    guard_pattern: Option<Arc<tokio::sync::watch::Sender<Option<String>>>>,
}
#[utoipa::path(get,path="/api/v1/system/settings",responses((status=200,body=SettingsView),(status=401)),tag="system")]
async fn settings(
    State(state): State<Settings>,
    Authenticated(actor): Authenticated,
) -> Result<Json<SettingsView>, StatusCode> {
    let request = audit::request_id();
    state
        .auth
        .db
        .run(move |db| {
            let tx = db.transaction()?;
            audit::append(
                &tx,
                &actor,
                "settings.read",
                "settings",
                &request,
                true,
                crate::modules::auth::now(),
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    state.current_view().await.map(Json)
}
// Authenticated's extractor uses AuthState, so authenticate through a small state adapter.
impl axum::extract::FromRef<Settings> for AuthState {
    fn from_ref(state: &Settings) -> Self {
        state.auth.clone()
    }
}
#[derive(OpenApi)]
#[openapi(
    paths(settings, update_settings),
    components(schemas(
        SettingsView,
        UpdateSettingsRequest,
        EditableConfig,
        CheckerConfig,
        SecretUpdate
    ))
)]
pub struct SettingsApi;
pub fn router(state: Settings) -> Router {
    Router::new()
        .route(
            "/api/v1/system/settings",
            get(settings).put(update_settings),
        )
        .layer(axum::extract::DefaultBodyLimit::max(65536))
        .with_state(state)
}

impl Settings {
    pub fn new(
        auth: AuthState,
        view: SettingsView,
        path: Option<std::path::PathBuf>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            auth,
            view,
            file: Arc::new(Mutex::new(file::ConfigFile::new(path)?)),
            flags: None,
            traffic: None,
            guard_pattern: None,
        })
    }
    /// Attach the Guard reconcile flag-pattern channel so saving the system
    /// pattern pushes it to the Guard's relay without waiting for a restart.
    pub fn with_guard_pattern(
        mut self,
        sender: Arc<tokio::sync::watch::Sender<Option<String>>>,
    ) -> Self {
        self.guard_pattern = Some(sender);
        self
    }
    /// Attach the Flags module so saving the system pattern recompiles the
    /// live Farm/submission regex immediately.
    pub fn with_flags(mut self, flags: crate::modules::flags::Flags) -> Self {
        self.flags = Some(flags);
        self
    }
    /// Attach the traffic runtime so saved highlight patterns take effect live.
    pub fn with_traffic(mut self, traffic: crate::modules::traffic::Traffic) -> Self {
        self.traffic = Some(traffic);
        self
    }
    /// Test accessor: the storage counter the Settings view reports.
    #[cfg(test)]
    pub(crate) async fn storage_used_bytes_for_test(&self) -> u64 {
        self.current_view()
            .await
            .unwrap()
            .traffic_storage_used_bytes
    }
    async fn current_view(&self) -> Result<SettingsView, StatusCode> {
        let file = self.file.lock().await.clone();
        let mut view = self.view.clone();
        view.core_compression_level_applied = hydra_compression::level();
        // The same bounded accounting retention evicts against: one row read.
        view.traffic_storage_used_bytes = self
            .auth
            .db
            .run(|db| {
                Ok(
                    db.query_row("SELECT bytes FROM traffic_budget WHERE id=1", [], |r| {
                        r.get::<_, i64>(0)
                    })?,
                )
            })
            .await
            .unwrap_or(0)
            .max(0) as u64;
        let (saved, reason) = tokio::task::spawn_blocking(move || {
            let reason = file.readonly_reason();
            file.read().map(|saved| {
                (
                    saved.map(|s| {
                        let restart = Some(s.revision.clone()) != file.running_revision
                            && Some(file::restart_revision(&s.settings))
                                != file.running_restart_revision;
                        (s.settings, s.revision.clone(), restart)
                    }),
                    reason,
                )
            })
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if let Some((settings, revision, restart)) = saved {
            view.editable_config =
                EditableConfig::redacted(&settings).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            view.saved_revision = Some(revision);
            view.restart_required = restart;
            // The live pattern was refreshed at save time (see below); the
            // view must say so, not keep the startup value until restart
            // (audit #52).
            view.flag_pattern = view.editable_config.flag_pattern.clone();
        }
        view.configuration_editable = reason.is_none();
        view.readonly_reason = reason;
        Ok(view)
    }
}
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSettingsRequest {
    pub saved_revision: String,
    pub editable_config: EditableConfig,
}
#[derive(Debug, Serialize, ToSchema)]
pub struct SettingsError {
    pub error: String,
}
type ErrorResponse = (StatusCode, Json<SettingsError>);
fn error(status: StatusCode, text: &str) -> ErrorResponse {
    (status, Json(SettingsError { error: text.into() }))
}
async fn record(
    state: &Settings,
    actor: audit::Actor,
    action: &'static str,
    success: bool,
    metadata: serde_json::Value,
) -> Result<(), ErrorResponse> {
    let request = audit::request_id();
    state
        .auth
        .db
        .run(move |db| {
            let tx = db.transaction()?;
            audit::append_change(
                &tx,
                &actor,
                action,
                "settings",
                &request,
                success,
                crate::modules::auth::now(),
                &metadata,
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
        .map_err(|_| {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Settings audit unavailable",
            )
        })
}
#[utoipa::path(put,path="/api/v1/system/settings",request_body=UpdateSettingsRequest,responses((status=200,body=SettingsView),(status=400,body=SettingsError),(status=401),(status=403,body=SettingsError),(status=409,body=SettingsError),(status=503,body=SettingsError)),tag="system")]
async fn update_settings(
    State(state): State<Settings>,
    Authenticated(actor): Authenticated,
    _headers: HeaderMap,
    Json(input): Json<UpdateSettingsRequest>,
) -> Result<Json<SettingsView>, ErrorResponse> {
    // Serialize API writers across revision check, audit intent, and atomic replacement.
    let file = state.file.lock().await;
    let storage_mib = input.editable_config.traffic_storage_mib;
    let compression_level = input.editable_config.traffic_history_compression_level;
    let metadata = serde_json::json!({"source":"operations_file","apply_on":"storage_live_other_settings_core_restart","traffic_storage_mib":storage_mib,"traffic_history_compression_level":compression_level});
    record(
        &state,
        actor.clone(),
        "settings.update.intent",
        true,
        metadata.clone(),
    )
    .await?;
    let result = if file.readonly_reason().is_some() {
        Err(error(
            StatusCode::FORBIDDEN,
            "Configuration file is read-only; see readonly_reason",
        ))
    } else {
        let file = file.clone();
        match tokio::task::spawn_blocking(move || {
            file.save(&input.saved_revision, &input.editable_config)
        })
        .await
        {
            Ok(Ok(saved)) => Ok((
                u64::from(saved.settings.traffic_storage_mib) * hydra_domain::history::MIB,
                saved.settings.traffic_history_compression_level,
                saved.settings.flag_pattern,
            )),
            Ok(Err(file::SaveError::Conflict)) => Err(error(
                StatusCode::CONFLICT,
                "Configuration changed; reload Settings before saving",
            )),
            Ok(Err(file::SaveError::Invalid(message))) => {
                Err(error(StatusCode::BAD_REQUEST, &message))
            }
            _ => Err(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Configuration could not be saved; reload Settings to check saved state",
            )),
        }
    };
    let outcome = serde_json::json!({"source":"operations_file","traffic_storage_mib":storage_mib,"traffic_history_compression_level":compression_level,"after":{"http_status":result.as_ref().map(|_|200).unwrap_or_else(|(code,_)|code.as_u16())}});
    record(
        &state,
        actor,
        "settings.update.result",
        result.is_ok(),
        outcome,
    )
    .await?;
    let (storage_bytes, compression_level, flag_pattern) = result?;
    hydra_compression::set_level(compression_level)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "Invalid zstd compression level"))?;
    // The total storage limit applies live: the next bounded maintenance pass
    // evicts against the new limit (same pattern as the zstd level above).
    crate::modules::traffic::set_storage_limit_bytes(storage_bytes);
    // Highlight pattern is owned by settings; recompile it for live Streams
    // frames instead of keeping the startup value until restart.
    if let Some(traffic) = &state.traffic {
        traffic.refresh_flag_pattern(flag_pattern.as_deref());
    }
    // DECISIONS065: the system pattern is the one source of truth for all of
    // Hydra. Recompile the live Farm/submission regex with the same bounded
    // compile used at startup — an invalid pattern never replaces a working
    // one (the save itself already validated the pattern).
    if let Some(flags) = &state.flags
        && let Err(failure) = flags.replace_system_pattern(flag_pattern.as_deref())
    {
        return Err(error(
            StatusCode::BAD_REQUEST,
            &format!("flag pattern not applied: {failure}"),
        ));
    }
    // Push the system pattern to the Guard's relay (DECISIONS065): the
    // reconcile loop wakes and re-sends the services snapshot at an unchanged
    // revision. An invalid pattern is rejected by Guard without touching its
    // running plan; Settings save already validates the pattern here.
    if let Some(sender) = &state.guard_pattern {
        let _ = sender.send(flag_pattern.clone());
    }
    drop(file);
    state.current_view().await.map(Json).map_err(|status| {
        error(
            status,
            "Configuration saved; reload Settings to read saved state",
        )
    })
}

#[cfg(test)]
mod tests;
