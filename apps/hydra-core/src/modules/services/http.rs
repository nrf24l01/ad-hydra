use super::{Conflict, Control};
use crate::modules::{audit::Actor, auth::AuthFailure};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use hydra_domain::{Backend, GuardBackend, InspectionMode, Service, Transport, UnavailablePolicy};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use utoipa::ToSchema;

/// Requested inspection mode. `strict_response` is accepted by the schema so an operator's
/// intent can be refused with a clear reason instead of a generic parse failure.
/// `inline` (NFQUEUE packet enforcement) is accepted the same way: the Guard
/// applies it only when its build advertises the mode.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InspectionModeInput {
    Observe,
    Inline,
    Shadow,
    Fast,
    StrictResponse,
}

impl From<InspectionModeInput> for InspectionMode {
    fn from(value: InspectionModeInput) -> Self {
        match value {
            InspectionModeInput::Observe => Self::Observe,
            InspectionModeInput::Inline => Self::Inline,
            InspectionModeInput::Shadow => Self::Shadow,
            InspectionModeInput::Fast => Self::Fast,
            InspectionModeInput::StrictResponse => Self::StrictResponse,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnavailablePolicyInput {
    #[default]
    Allow,
    Deny,
}

impl From<UnavailablePolicyInput> for UnavailablePolicy {
    fn from(value: UnavailablePolicyInput) -> Self {
        match value {
            UnavailablePolicyInput::Allow => Self::Allow,
            UnavailablePolicyInput::Deny => Self::Deny,
        }
    }
}

/// Backend selector for a service.
///
/// The tagged shape keeps `backend_kind` separate from `inspection_mode`; capability validation
/// happens on the domain model, not here. The proxy variant is gone: a request naming it fails
/// `deny_unknown_fields`/enum matching.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BackendInput {
    /// In-place observation/enforcement on a configured interface.
    Guard {
        #[schema(value_type = Vec<String>)]
        interfaces: Vec<String>,
        #[schema(value_type = Vec<String>)]
        local_addresses: Vec<IpAddr>,
        #[schema(value_type = Vec<u32>, minimum = 1, maximum = 65535)]
        service_ports: Vec<u16>,
        /// Required: there is no implicit guard mode.
        inspection_mode: InspectionModeInput,
        #[serde(default)]
        on_unavailable: UnavailablePolicyInput,
    },
}

impl From<BackendInput> for Backend {
    fn from(value: BackendInput) -> Self {
        match value {
            BackendInput::Guard {
                interfaces,
                local_addresses,
                service_ports,
                inspection_mode,
                on_unavailable,
            } => Self::Guard(GuardBackend {
                interfaces,
                local_addresses,
                service_ports,
                inspection_mode: Some(inspection_mode.into()),
                on_unavailable: on_unavailable.into(),
            }),
        }
    }
}
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelaySubstitutionInput {
    None,
    #[default]
    Responses,
    Both,
}

/// Additive (relay with fake flags, DECISIONS065): the operator-named relay
/// destination. Presence selects `Relay to another host` in the traffic-handling
/// dropdown; absence keeps capture-in-place. Validation happens on the domain
/// model (`hydra_domain::Service::validate`) so Core and Guard enforce the same
/// limits.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RelayInput {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub substitute: RelaySubstitutionInput,
}

impl From<RelayInput> for hydra_domain::RelayConfig {
    fn from(value: RelayInput) -> Self {
        Self {
            host: value.host,
            port: value.port,
            substitute: match value.substitute {
                RelaySubstitutionInput::None => hydra_domain::RelaySubstitution::None,
                RelaySubstitutionInput::Responses => hydra_domain::RelaySubstitution::Responses,
                RelaySubstitutionInput::Both => hydra_domain::RelaySubstitution::Both,
            },
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Auth(AuthFailure),
    Missing,
    Invalid(anyhow::Error),
}
impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        Self::Invalid(e)
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::Auth(failure) => (failure.status(), failure.code(), failure.message().into()),
            Self::Missing => (
                StatusCode::NOT_FOUND,
                "not_found",
                "Record not found".into(),
            ),
            Self::Invalid(e) => {
                if e.downcast_ref::<Conflict>().is_some() {
                    (StatusCode::CONFLICT, "revision_conflict", e.to_string())
                } else {
                    (StatusCode::BAD_REQUEST, "invalid_request", e.to_string())
                }
            }
        };
        (
            status,
            Json(serde_json::json!({"error":{"code":code,"message":message}})),
        )
            .into_response()
    }
}
pub(crate) async fn actor(control: &Control, headers: &HeaderMap) -> Result<Actor, Error> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(Error::Auth(AuthFailure::Unauthenticated))?;
    control.auth.authenticate(token).await.map_err(Error::Auth)
}
pub(crate) fn request() -> String {
    crate::modules::audit::request_id()
}
fn history_enabled() -> bool {
    true
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceInput {
    /// Optional display name; omitted on update preserves the current name.
    pub name: Option<String>,
    /// Required: the proxy backend is gone, so there is no legacy default.
    pub backend: BackendInput,
    pub expected_revision: u64,
    #[schema(value_type=String)]
    pub transport: Transport,
    pub protocol_id: String,
    pub enabled: bool,
    #[serde(default = "history_enabled")]
    pub retain_history: bool,
    /// Additive (DECISIONS064): framing parameters for the `delimiter`,
    /// `fixed_size` and `length_prefix` decoder ids; absent for `raw`, `utf8`
    /// and `http`. Validated by the domain snapshot validator on save, so an
    /// inconsistent id/parameter pair or an over-limit value is a typed 400.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Object)]
    pub framing: Option<hydra_domain::FramingProfile>,
    /// Additive (DECISIONS065): optional relay destination. Absent keeps
    /// capture-in-place; invalid values are a typed 400 through the domain
    /// snapshot validator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Object)]
    pub relay: Option<RelayInput>,
}
/// Convert an internal desired snapshot to its public HTTP representation.
pub(crate) fn public_desired(desired: super::Desired) -> serde_json::Value {
    serde_json::to_value(desired).expect("desired snapshot is serializable")
}

impl ServiceInput {
    fn into_service(self, id: String) -> Result<Service, Error> {
        Ok(Service {
            backend: self.backend.into(),
            id,
            transport: self.transport,
            protocol_id: self.protocol_id,
            enabled: self.enabled,
            retain_history: self.retain_history,
            framing: self.framing,
            relay: self.relay.map(Into::into),
        })
    }
}
#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    #[serde(default)]
    pub after: String,
    pub q: Option<String>,
    pub limit: Option<usize>,
}
#[derive(Deserialize)]
pub struct Revision {
    expected_revision: u64,
}
#[derive(Serialize, ToSchema)]
pub struct ListResponse {
    pub revision: u64,
    pub applied_revision: u64,
    pub apply_status: String,
    pub apply_error: Option<String>,
    #[schema(value_type=Vec<Object>)]
    pub items: Vec<serde_json::Value>,
    pub next_cursor: Option<String>,
}
pub(crate) async fn list(
    control: &Control,
    _actor: Actor,
    query: ListQuery,
    kind: &str,
) -> anyhow::Result<ListResponse> {
    let desired = control.desired().await?;
    let records = control.attribution().await?;
    let names = if kind == "service" {
        control.service_names().await?
    } else {
        Default::default()
    };
    let colors = if kind == "service" {
        control.service_colors().await?
    } else {
        Default::default()
    };
    let mut items = Vec::new();
    let revision = desired.services.revision;
    let applied = if kind == "service" {
        desired.services_applied_revision
    } else {
        desired.rules_applied_revision
    };
    // Applied state is per backend: the Guard ACK advances both the backend row and the
    // shared applied columns (ack_revisions).
    let backends = crate::infrastructure::backends::Registry::attach(control.db.clone())
        .status()
        .await?;
    let applied_for = |backend: hydra_domain::BackendKind| {
        backends
            .iter()
            .find(|status| status.kind == backend)
            .map_or(0, |status| status.applied_revision)
    };
    let every_service_applied = desired
        .services
        .services
        .iter()
        .all(|service| applied_for(service.backend_kind()) >= revision);
    let fully_applied = applied >= revision && every_service_applied;
    let q = query.q.unwrap_or_default();
    anyhow::ensure!(q.len() <= 256 && query.after.len() <= 128, "query too long");
    let values: Vec<serde_json::Value> = if kind == "service" {
        desired
            .services
            .services
            .into_iter()
            .map(serde_json::to_value)
            .collect::<Result<_, _>>()?
    } else {
        desired
            .rules
            .rules
            .into_iter()
            .map(serde_json::to_value)
            .collect::<Result<_, _>>()?
    };
    for mut value in values {
        let id = value["id"].as_str().unwrap_or_default().to_owned();
        if kind == "service" {
            value["color"] = colors.get(&id).cloned().into();
            value["name"] = names.get(&id).cloned().unwrap_or_else(|| id.clone()).into();
            value["backend_kind"] = value
                .get("backend")
                .and_then(|backend| backend.get("kind"))
                .and_then(|kind| kind.as_str())
                .unwrap_or("guard")
                .to_owned()
                .into();
            value["inspection_mode"] = value
                .get("backend")
                .and_then(|backend| backend.get("inspection_mode"))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
        }
        if id <= query.after || (!q.is_empty() && !value.to_string().contains(&q)) {
            continue;
        }
        if let Some(record) = records.iter().find(|r| r.id == id && r.kind == kind) {
            let object = value
                .as_object_mut()
                .ok_or_else(|| anyhow::anyhow!("invalid stored record"))?;
            let attribution = serde_json::to_value(record)?;
            for field in [
                "created_by",
                "updated_by",
                "created_at",
                "updated_at",
                "hit_count",
            ] {
                object.insert(field.into(), attribution[field].clone());
            }
            let item_applied = if kind == "service" {
                applied_for(hydra_domain::BackendKind::Guard)
            } else {
                applied
            };
            object.insert("desired_revision".into(), revision.into());
            object.insert("applied_revision".into(), item_applied.into());
            object.insert("desired_enabled".into(), object["enabled"].clone());
            object.insert(
                "applied_enabled".into(),
                if item_applied >= revision {
                    object["enabled"].clone()
                } else {
                    serde_json::Value::Null
                },
            );
        }
        items.push(value)
    }
    items.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    let limit = query.limit.unwrap_or(100).clamp(1, 100);
    let next_cursor = if items.len() > limit {
        items[limit - 1]["id"].as_str().map(str::to_owned)
    } else {
        None
    };
    items.truncate(limit);
    // A read of configuration is not audited: every listing would add one row
    // per page view to a ledger whose rows cannot be deleted (the growth was
    // unbounded and the signal-to-noise poor). Mutations are audited below.
    Ok(ListResponse {
        revision,
        applied_revision: applied,
        apply_status: if desired.apply_error.is_some() {
            "error"
        } else if fully_applied {
            "applied"
        } else {
            "pending"
        }
        .into(),
        apply_error: desired.apply_error,
        items,
        next_cursor,
    })
}
#[utoipa::path(get,path="/api/v1/services",params(ListQuery),responses((status=200,body=ListResponse),(status=401)),tag="services")]
pub async fn services(
    State(c): State<Control>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Result<Json<ListResponse>, Error> {
    let a = actor(&c, &headers).await?;
    list(&c, a, q, "service")
        .await
        .map(Json)
        .map_err(Error::from)
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceColorInput {
    /// Hex #RRGGBB, or null to restore the default palette color.
    color: Option<String>,
}
#[utoipa::path(put,path="/api/v1/services/{id}/color",params(("id"=String,Path)),request_body=ServiceColorInput,responses((status=200,body=ServiceColorInput),(status=400),(status=401)),tag="services")]
pub async fn service_color(
    State(c): State<Control>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<ServiceColorInput>,
) -> Result<Json<ServiceColorInput>, Error> {
    let actor = actor(&c, &headers).await?;
    c.set_service_color(actor, id, input.color.clone(), request())
        .await
        .map_err(Error::from)?;
    Ok(Json(input))
}
#[derive(Serialize)]
struct CreatedServiceResponse {
    id: String,
    #[serde(flatten)]
    desired: super::Desired,
}
#[utoipa::path(post,path="/api/v1/services",request_body=ServiceInput,responses((status=202,description="Created service snapshot; id identifies the newly created service",body=Object),(status=409)),tag="services")]
pub async fn create_service(
    State(c): State<Control>,
    headers: HeaderMap,
    Json(input): Json<ServiceInput>,
) -> Result<Response, Error> {
    let a = actor(&c, &headers).await?;
    let revision = input.expected_revision;
    let name = input.name.clone();
    let service = input.into_service(uuid::Uuid::new_v4().to_string())?;
    let id = service.id.clone();
    c.put_named_service(a, revision, service, true, name, request())
        .await
        .map(|desired| {
            let value =
                serde_json::to_value(CreatedServiceResponse { id, desired }).unwrap_or_default();
            (StatusCode::ACCEPTED, Json(value)).into_response()
        })
        .map_err(Error::from)
}
#[utoipa::path(patch,path="/api/v1/services/{id}",params(("id"=String,Path)),request_body=ServiceInput,responses((status=202,body=Object),(status=409)),tag="services")]
pub async fn update_service(
    State(c): State<Control>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<ServiceInput>,
) -> Result<Response, Error> {
    let a = actor(&c, &headers).await?;
    let revision = input.expected_revision;
    let name = input.name.clone();
    let service = input.into_service(id)?;
    c.put_named_service(a, revision, service, false, name, request())
        .await
        .map(|desired| {
            let value = serde_json::to_value(desired).unwrap_or_default();
            (StatusCode::ACCEPTED, Json(value)).into_response()
        })
        .map_err(Error::from)
}
pub(crate) async fn remove(
    c: Control,
    headers: HeaderMap,
    id: String,
    q: Revision,
    kind: &'static str,
) -> Result<Response, Error> {
    let a = actor(&c, &headers).await?;
    c.delete(a, q.expected_revision, kind, id, request())
        .await
        .map(|v| (StatusCode::ACCEPTED, Json(public_desired(v))).into_response())
        .map_err(Error::from)
}
#[utoipa::path(delete,path="/api/v1/services/{id}",params(("id"=String,Path),("expected_revision"=u64,Query)),responses((status=202,body=Object),(status=409)),tag="services")]
pub async fn delete_service(
    State(c): State<Control>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<Revision>,
) -> Result<Response, Error> {
    remove(c, headers, id, q, "service").await
}
#[utoipa::path(get,path="/api/v1/config/export",responses((status=200,body=Object),(status=401)),tag="system")]
async fn export_configuration(
    State(c): State<Control>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, Error> {
    let a = actor(&c, &headers).await?;
    let desired = c.desired().await.map_err(Error::from)?;
    let revision = desired.services.revision;
    let request_id = request();
    c.db.run(move |db| {
        let tx = db.transaction()?;
        crate::modules::audit::append_change(
            &tx,
            &a,
            "configuration.export",
            "configuration",
            &request_id,
            true,
            crate::modules::auth::now(),
            &serde_json::json!({"revision":revision,"source":"http"}),
        )?;
        tx.commit()?;
        Ok(())
    })
    .await
    .map_err(Error::from)?;
    let snapshot =
        serde_json::json!({"schema_version":1,"services":desired.services,"filters":desired.rules});
    Ok(Json(snapshot))
}
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        services,
        create_service,
        service_color,
        update_service,
        delete_service,
        export_configuration
    ),
    components(schemas(
        ServiceInput,
        BackendInput,
        InspectionModeInput,
        UnavailablePolicyInput,
        ServiceColorInput,
        ListResponse
    ))
)]
struct ServiceApi;
pub struct ControlApi;
impl utoipa::OpenApi for ControlApi {
    fn openapi() -> utoipa::openapi::OpenApi {
        let mut doc = ServiceApi::openapi();
        doc.merge(crate::modules::filters::FilterApi::openapi());
        doc.merge(super::retry::RetryApi::openapi());
        doc
    }
}
pub fn router(control: Control) -> Router {
    Router::new()
        .route("/api/v1/config/export", get(export_configuration))
        .route("/api/v1/services", get(services).post(create_service))
        .route(
            "/api/v1/services/{id}/color",
            axum::routing::put(service_color),
        )
        .route(
            "/api/v1/services/{id}",
            axum::routing::patch(update_service).delete(delete_service),
        )
        .with_state(control.clone())
        .merge(super::retry::router(control.clone()))
        .merge(crate::modules::filters::router(control))
}

#[cfg(test)]
mod history_input_tests {
    use super::*;

    fn guard_body() -> serde_json::Value {
        serde_json::json!({
            "expected_revision": 0,
            "transport": "tcp",
            "protocol_id": "raw",
            "enabled": true,
            "backend": {
                "kind": "guard",
                "interfaces": ["lab0"],
                "local_addresses": ["192.0.2.10"],
                "service_ports": [8080],
                "inspection_mode": "observe",
                "on_unavailable": "allow"
            }
        })
    }

    #[tokio::test]
    async fn service_api_input_defaults_and_preserves_history_retention() {
        let (control, path) = crate::modules::services::tests::setup().await;
        let defaults: ServiceInput = serde_json::from_value(guard_body()).unwrap();
        assert_eq!(
            serde_json::to_value(defaults.into_service("svc".into()).unwrap()).unwrap()["retain_history"],
            true
        );

        let mut disabled_body = guard_body();
        disabled_body["retain_history"] = false.into();
        let disabled: ServiceInput = serde_json::from_value(disabled_body).unwrap();
        assert_eq!(
            serde_json::to_value(disabled.into_service("svc".into()).unwrap()).unwrap()["retain_history"],
            false
        );
        drop(control);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[cfg(test)]
mod backend_input_tests {
    use super::*;
    use hydra_domain::{BackendKind, ServiceSnapshot};

    fn guard_body() -> serde_json::Value {
        serde_json::json!({
            "expected_revision": 0,
            "transport": "tcp",
            "protocol_id": "raw",
            "enabled": true,
            "backend": {
                "kind": "guard",
                "interfaces": ["lab0"],
                "local_addresses": ["192.0.2.10"],
                "service_ports": [8080],
                "inspection_mode": "observe",
                "on_unavailable": "allow"
            }
        })
    }

    fn build(body: serde_json::Value) -> Result<Service, String> {
        let input: ServiceInput =
            serde_json::from_value(body).map_err(|error| error.to_string())?;
        input
            .into_service("svc".into())
            .map_err(|error| format!("{error:?}"))
    }

    /// RED (task 12 / DECISIONS064): the service API accepts the additive
    /// framing parameters for the framing decoder ids, keeps legacy bodies
    /// (no `framing` field) exactly as before, and the snapshot validator
    /// rejects inconsistent id/parameter pairs with a typed reason.
    #[test]
    fn framing_input_is_accepted_legacy_bodies_unchanged_and_invalid_pairs_refused() {
        // Legacy body: no `framing` field at all — byte-for-byte the previous
        // behaviour.
        let legacy = build(guard_body()).unwrap();
        assert_eq!(legacy.framing, None);
        assert_eq!(legacy.protocol_id, "raw");

        // delimiter decoder with matching parameters: accepted and validated.
        // Delimiter `bytes` deserialize as a byte array.
        let mut delimiter_body = guard_body();
        delimiter_body["protocol_id"] = "delimiter".into();
        delimiter_body["framing"] = serde_json::json!({
            "framing": {"kind": "delimiter", "delimiter": [13, 10]},
            "max_frame": 8192
        });
        let service = build(delimiter_body).unwrap();
        assert_eq!(service.protocol_id, "delimiter");
        assert!(service.framing.is_some());
        assert!(
            ServiceSnapshot {
                revision: 1,
                services: vec![service]
            }
            .validate()
            .is_ok()
        );

        // utf8 with framing parameters: refused by the snapshot validator.
        let mut utf8_body = guard_body();
        utf8_body["protocol_id"] = "utf8".into();
        utf8_body["framing"] = serde_json::json!({
            "framing": {"kind": "fixed_size", "size": 64},
            "max_frame": 1024
        });
        let service = build(utf8_body).unwrap();
        let error = ServiceSnapshot {
            revision: 1,
            services: vec![service],
        }
        .validate()
        .unwrap_err();
        assert!(error.contains("utf8"), "{error}");

        // length_prefix without parameters: refused.
        let mut bare = guard_body();
        bare["protocol_id"] = "length_prefix".into();
        let service = build(bare).unwrap();
        let error = ServiceSnapshot {
            revision: 1,
            services: vec![service],
        }
        .validate()
        .unwrap_err();
        assert!(error.contains("length_prefix"), "{error}");
    }

    #[test]
    fn absent_backend_is_refused_there_is_no_legacy_default() {
        let mut body = guard_body();
        body.as_object_mut().unwrap().remove("backend");
        let error = build(body).unwrap_err();
        assert!(error.contains("backend"), "{error}");
    }

    /// RED (DECISIONS065): the service form can send an optional relay
    /// destination; a legacy body without the field keeps working; invalid
    /// values reach the typed 400 path via the domain validator.
    #[test]
    fn relay_input_is_accepted_validated_and_optional() {
        // Legacy body: no relay field at all.
        let legacy = build(guard_body()).unwrap();
        assert_eq!(legacy.relay, None);
        assert!(
            ServiceSnapshot {
                revision: 1,
                services: vec![legacy]
            }
            .validate()
            .is_ok()
        );

        // A valid relay destination survives the DTO boundary.
        let mut relayed = guard_body();
        relayed["relay"] = serde_json::json!({
            "host": "10.213.77.9",
            "port": 21080,
            "substitute": "both"
        });
        let service = build(relayed).unwrap();
        assert_eq!(
            service.relay,
            Some(hydra_domain::RelayConfig {
                host: "10.213.77.9".into(),
                port: 21080,
                substitute: hydra_domain::RelaySubstitution::Both,
            })
        );
        assert!(
            ServiceSnapshot {
                revision: 1,
                services: vec![service]
            }
            .validate()
            .is_ok()
        );

        // The substitution default is `responses` when the field is omitted.
        let mut default_sub = guard_body();
        default_sub["relay"] = serde_json::json!({"host": "dest.example", "port": 9999});
        let service = build(default_sub).unwrap();
        assert_eq!(
            service.relay.as_ref().unwrap().substitute,
            hydra_domain::RelaySubstitution::Responses
        );

        // Invalid values are typed 400s through the domain validator.
        for (host, port) in [("", 80u16), ("a".repeat(254).as_str(), 80), ("dest", 0)] {
            let mut bad = guard_body();
            bad["relay"] = serde_json::json!({"host": host, "port": port});
            let service = build(bad).unwrap();
            let error = ServiceSnapshot {
                revision: 1,
                services: vec![service],
            }
            .validate()
            .unwrap_err();
            assert!(error.contains("relay"), "{host}:{port}: {error}");
        }

        // An unknown substitution value fails deserialization (typed 400).
        let mut unknown = guard_body();
        unknown["relay"] =
            serde_json::json!({"host": "dest", "port": 80, "substitute": "both_ways"});
        assert!(serde_json::from_value::<ServiceInput>(unknown).is_err());
    }

    #[test]
    fn guard_request_body_validates() {
        let service = build(guard_body()).unwrap();
        assert_eq!(service.backend_kind(), BackendKind::Guard);
        assert_eq!(
            service.guard().unwrap().service_ports,
            vec![8080],
            "the guard scope must survive the DTO boundary"
        );
        assert!(
            ServiceSnapshot {
                revision: 1,
                services: vec![service]
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn a_guard_body_with_removed_proxy_fields_is_refused_at_deserialization() {
        for (field, value) in [
            ("listen_address", serde_json::json!("127.0.0.1:21001")),
            ("upstream_address", serde_json::json!("127.0.0.1:21002")),
            ("forwarding", serde_json::json!({})),
            ("protection", serde_json::json!({})),
            ("tls", serde_json::json!({})),
        ] {
            let mut body = guard_body();
            body[field] = value;
            assert!(
                serde_json::from_value::<ServiceInput>(body).is_err(),
                "{field} must not be accepted"
            );
        }
    }

    #[test]
    fn strict_response_request_body_is_refused_with_a_clear_reason() {
        let mut body = guard_body();
        body["backend"]["inspection_mode"] = "strict_response".into();
        let service = build(body).unwrap();
        let error = ServiceSnapshot {
            revision: 1,
            services: vec![service],
        }
        .validate()
        .unwrap_err();
        assert!(
            error.contains("strict_response") && error.contains("unavailable"),
            "{error}"
        );
    }

    #[test]
    fn the_openapi_schema_documents_the_backend_discriminator() {
        let document = serde_json::to_value(crate::api::openapi_document()).unwrap();
        let schemas = &document["components"]["schemas"];
        let input = &schemas["ServiceInput"]["properties"];
        assert!(
            input.get("backend").is_some(),
            "ServiceInput must document the backend field: {input}"
        );
        // The `$ref` in ServiceInput is only resolvable for a client when the referenced
        // schemas are actually registered in components.
        for required in [
            "BackendInput",
            "InspectionModeInput",
            "UnavailablePolicyInput",
        ] {
            assert!(
                schemas.get(required).is_some(),
                "{required} must be registered, not only referenced"
            );
        }
        let guard = &schemas["BackendInput"];
        let variants = guard.to_string();
        let kind_enum = &guard["oneOf"][0]["properties"]["kind"]["enum"];
        assert_eq!(kind_enum, &serde_json::json!(["guard"]), "{variants}");
        // The unavailable mode is still visible to a client so it can be shown as unavailable,
        // and the schema must not claim it works.
        assert!(
            schemas["InspectionModeInput"]
                .to_string()
                .contains("strict_response"),
            "strict_response must be expressible so it can be refused explicitly"
        );
    }
}
