//! Only this crate compiles the canonical protobuf contract.
//!
//! The single canonical package (`hydra.guard.v1`) is included at the module nesting its
//! `package` statement names. 2026-12-12: the proxy data plane was removed and the shared
//! types moved into `guard.proto`; the flat `v1` re-export keeps every existing
//! `hydra_wire::v1::…` call site working.
#[allow(clippy::result_large_err)] // tonic 0.12 generated signatures use tonic::Status.
#[allow(clippy::large_enum_variant)] // generated Event.payload gains the bounded CaptureMessage
pub mod hydra {
    #[allow(clippy::result_large_err)]
    pub mod guard {
        pub mod v1 {
            tonic::include_proto!("hydra.guard.v1");
        }
    }
}

/// Canonical package, re-exported at the historical flat path (`hydra_wire::v1`).
pub use hydra::guard::v1;
/// Guard package, re-exported for convenience.
pub use hydra::guard::v1 as guard;

pub mod capture;
pub mod mirror;
use hydra_domain::{
    Backend, BackendKind, GuardBackend, InspectionMode, Service, ServiceSnapshot, Transport,
    UnavailablePolicy,
};

impl From<&Backend> for v1::ServiceBackend {
    fn from(backend: &Backend) -> Self {
        let mode = |mode: Option<InspectionMode>| match mode {
            None => v1::InspectionMode::Unspecified as i32,
            Some(InspectionMode::Observe) => v1::InspectionMode::Observe as i32,
            Some(InspectionMode::Shadow) => v1::InspectionMode::Shadow as i32,
            Some(InspectionMode::Fast) => v1::InspectionMode::Fast as i32,
            Some(InspectionMode::StrictResponse) => v1::InspectionMode::StrictResponse as i32,
            Some(InspectionMode::Inline) => v1::InspectionMode::Inline as i32,
        };
        Self {
            kind: match backend.kind() {
                BackendKind::Guard => v1::BackendKind::Guard as i32,
            },
            inspection_mode: mode(backend.inspection_mode()),
            guard: backend.guard().map(|guard| v1::GuardScope {
                interfaces: guard.interfaces.clone(),
                local_addresses: guard
                    .local_addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                service_ports: guard.service_ports.iter().map(|p| u32::from(*p)).collect(),
                on_unavailable: match guard.on_unavailable {
                    UnavailablePolicy::Allow => v1::UnavailablePolicy::Allow as i32,
                    UnavailablePolicy::Deny => v1::UnavailablePolicy::Deny as i32,
                },
            }),
        }
    }
}

impl TryFrom<&v1::ServiceBackend> for Backend {
    type Error = String;
    fn try_from(backend: &v1::ServiceBackend) -> Result<Self, String> {
        let mode = match v1::InspectionMode::try_from(backend.inspection_mode) {
            Ok(v1::InspectionMode::Unspecified) => None,
            Ok(v1::InspectionMode::Observe) => Some(InspectionMode::Observe),
            Ok(v1::InspectionMode::Shadow) => Some(InspectionMode::Shadow),
            Ok(v1::InspectionMode::Fast) => Some(InspectionMode::Fast),
            Ok(v1::InspectionMode::StrictResponse) => Some(InspectionMode::StrictResponse),
            Ok(v1::InspectionMode::Inline) => Some(InspectionMode::Inline),
            Err(_) => return Err("invalid inspection mode".into()),
        };
        match v1::BackendKind::try_from(backend.kind) {
            // An absent kind used to mean the legacy proxy backend; the strict
            // contract requires the backend, so absence is a refusal.
            Ok(v1::BackendKind::Unspecified) => Err("service backend is required".into()),
            Ok(v1::BackendKind::Guard) => {
                let scope = backend
                    .guard
                    .as_ref()
                    .ok_or("guard backend requires a guard scope")?;
                let mut local_addresses = Vec::with_capacity(scope.local_addresses.len());
                for address in &scope.local_addresses {
                    local_addresses.push(
                        address
                            .parse()
                            .map_err(|_| "invalid guard local address".to_string())?,
                    );
                }
                let mut service_ports = Vec::with_capacity(scope.service_ports.len());
                for port in &scope.service_ports {
                    service_ports.push(
                        u16::try_from(*port)
                            .map_err(|_| "invalid guard service port".to_string())?,
                    );
                }
                Ok(Backend::Guard(GuardBackend {
                    interfaces: scope.interfaces.clone(),
                    local_addresses,
                    service_ports,
                    inspection_mode: mode,
                    on_unavailable: match v1::UnavailablePolicy::try_from(scope.on_unavailable) {
                        Ok(v1::UnavailablePolicy::Unspecified | v1::UnavailablePolicy::Allow) => {
                            UnavailablePolicy::Allow
                        }
                        Ok(v1::UnavailablePolicy::Deny) => UnavailablePolicy::Deny,
                        Err(_) => return Err("invalid guard unavailable policy".into()),
                    },
                }))
            }
            Err(_) => Err("invalid backend kind".into()),
        }
    }
}

impl From<&ServiceSnapshot> for v1::ApplyServiceSnapshotRequest {
    fn from(s: &ServiceSnapshot) -> Self {
        Self {
            revision: s.revision,
            services: s
                .services
                .iter()
                .map(|s| v1::ServiceConfig {
                    id: s.id.clone(),
                    transport: match s.transport {
                        Transport::Tcp => 1,
                        Transport::Udp => 2,
                    },
                    protocol_id: s.protocol_id.clone(),
                    enabled: s.enabled,
                    retain_history: s.retain_history,
                    backend: Some((&s.backend).into()),
                })
                .collect(),
            ..Default::default()
        }
    }
}
impl TryFrom<&v1::ApplyServiceSnapshotRequest> for ServiceSnapshot {
    type Error = String;
    fn try_from(r: &v1::ApplyServiceSnapshotRequest) -> Result<Self, String> {
        let services = r
            .services
            .iter()
            .map(|s| {
                Ok(Service {
                    backend: match s.backend.as_ref() {
                        Some(backend) => Backend::try_from(backend)?,
                        None => return Err("service backend is required".into()),
                    },
                    id: s.id.clone(),
                    transport: match s.transport {
                        1 => Transport::Tcp,
                        2 => Transport::Udp,
                        _ => return Err("invalid transport".into()),
                    },
                    protocol_id: s.protocol_id.clone(),
                    enabled: s.enabled,
                    retain_history: s.retain_history,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let snapshot = Self {
            revision: r.revision,
            services,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unknown_transport() {
        let r = v1::ApplyServiceSnapshotRequest {
            services: vec![v1::ServiceConfig {
                transport: 99,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(ServiceSnapshot::try_from(&r).is_err());
    }
    #[test]
    fn missing_backend_is_refused() {
        let wire = v1::ApplyServiceSnapshotRequest {
            revision: 1,
            services: vec![v1::ServiceConfig {
                id: "svc".into(),
                transport: 1,
                protocol_id: "raw".into(),
                enabled: true,
                retain_history: true,
                backend: None,
            }],
            ..Default::default()
        };
        let error = ServiceSnapshot::try_from(&wire).unwrap_err();
        assert!(error.contains("backend is required"), "{error}");
    }
    #[test]
    fn snapshot_round_trip() {
        let snapshot = ServiceSnapshot::default();
        assert_eq!(
            ServiceSnapshot::try_from(&v1::ApplyServiceSnapshotRequest::from(&snapshot)).unwrap(),
            snapshot
        );
    }

    #[test]
    fn service_history_setting_survives_protobuf_snapshot_round_trip() {
        let snapshot: ServiceSnapshot = serde_json::from_value(serde_json::json!({
            "revision": 7,
            "services": [{
                "id": "svc",
                "transport": "tcp",
                "protocol_id": "raw",
                "enabled": true,
                "retain_history": false,
                "backend": {
                    "kind": "guard",
                    "interfaces": ["lab0"],
                    "local_addresses": ["192.0.2.10"],
                    "service_ports": [8080],
                    "inspection_mode": "observe"
                }
            }]
        }))
        .unwrap();
        let wire = v1::ApplyServiceSnapshotRequest::from(&snapshot);
        let decoded = ServiceSnapshot::try_from(&wire).unwrap();
        assert_eq!(decoded, snapshot);
    }

    #[test]
    fn absent_backend_field_is_refused_on_the_wire() {
        let wire = v1::ApplyServiceSnapshotRequest {
            revision: 1,
            services: vec![v1::ServiceConfig {
                id: "svc".into(),
                transport: 1,
                protocol_id: "raw".into(),
                enabled: true,
                retain_history: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(
            wire.services[0].backend.is_none(),
            "proto default is absent"
        );
        let error = ServiceSnapshot::try_from(&wire).unwrap_err();
        assert!(error.contains("backend is required"), "{error}");
    }

    #[test]
    fn guard_backend_round_trips() {
        let wire = v1::ApplyServiceSnapshotRequest {
            revision: 1,
            services: vec![v1::ServiceConfig {
                id: "game".into(),
                transport: 1,
                protocol_id: "raw".into(),
                enabled: true,
                retain_history: true,
                backend: Some(v1::ServiceBackend {
                    kind: v1::BackendKind::Guard as i32,
                    inspection_mode: v1::InspectionMode::Observe as i32,
                    guard: Some(v1::GuardScope {
                        interfaces: vec!["lab0".into()],
                        local_addresses: vec!["192.0.2.10".into()],
                        service_ports: vec![8080],
                        on_unavailable: v1::UnavailablePolicy::Allow as i32,
                    }),
                }),
            }],
            ..Default::default()
        };
        let decoded = ServiceSnapshot::try_from(&wire).unwrap();
        assert_eq!(
            decoded.services[0].backend_kind(),
            hydra_domain::BackendKind::Guard
        );
        assert_eq!(
            v1::ApplyServiceSnapshotRequest::from(&decoded),
            wire,
            "guard scope must survive the wire round trip"
        );
    }

    #[test]
    fn strict_response_is_refused_on_the_wire() {
        let wire = v1::ApplyServiceSnapshotRequest {
            revision: 1,
            services: vec![v1::ServiceConfig {
                id: "game".into(),
                transport: 1,
                protocol_id: "raw".into(),
                enabled: true,
                retain_history: true,
                backend: Some(v1::ServiceBackend {
                    kind: v1::BackendKind::Guard as i32,
                    inspection_mode: v1::InspectionMode::StrictResponse as i32,
                    guard: Some(v1::GuardScope {
                        interfaces: vec!["lab0".into()],
                        local_addresses: vec!["192.0.2.10".into()],
                        service_ports: vec![8080],
                        on_unavailable: v1::UnavailablePolicy::Allow as i32,
                    }),
                }),
            }],
            ..Default::default()
        };
        let error = ServiceSnapshot::try_from(&wire).unwrap_err();
        assert!(error.contains("unavailable"), "unhelpful error: {error}");
    }
}

pub mod rules;
