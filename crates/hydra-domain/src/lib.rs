//! Pure, framework-independent service configuration shared by both applications.
pub mod backend;
pub mod capture;
pub mod history;
pub mod mirroring;
pub use backend::{
    Backend, BackendKind, Capability, GuardBackend, InspectionMode, UnavailablePolicy,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// Backend configuration. Required: the legacy proxy backend is gone, and the
    /// startup migration deletes the service documents that still name it.
    pub backend: Backend,
    pub id: String,
    pub transport: Transport,
    #[serde(default = "raw")]
    pub protocol_id: String,
    pub enabled: bool,
    #[serde(default = "history_enabled")]
    pub retain_history: bool,
}
fn raw() -> String {
    "raw".into()
}
fn history_enabled() -> bool {
    true
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceSnapshot {
    pub revision: u64,
    pub services: Vec<Service>,
}

impl Service {
    pub fn backend_kind(&self) -> BackendKind {
        self.backend.kind()
    }

    pub fn guard(&self) -> Option<&GuardBackend> {
        self.backend.guard()
    }

    pub fn inspection_mode(&self) -> Option<InspectionMode> {
        self.backend.inspection_mode()
    }
}

impl ServiceSnapshot {
    pub fn validate(&self) -> Result<(), String> {
        if self.services.len() > 128 {
            return Err("at most 128 services are allowed".into());
        }
        let mut ids = HashSet::new();
        for s in &self.services {
            s.backend.validate()?;
            validate_guard_service(s)?;
            if s.id.is_empty() || s.id.len() > 128 || !ids.insert(&s.id) {
                return Err("service IDs must be unique, nonempty, and at most 128 bytes".into());
            }
            if !matches!(s.protocol_id.as_str(), "raw" | "utf8" | "http") {
                return Err("only raw, utf8, and http profiles are built in".into());
            }
            if s.protocol_id == "http" && s.transport != Transport::Tcp {
                return Err("HTTP profile requires TCP".into());
            }
        }
        // A Guard scope may not be claimed twice: two services on the same interface+port would
        // observe or enforce the same packets twice. Source labelling/deduplication is not
        // implemented yet, so this is a deterministic rejection rather than a silent overlap.
        let mut guard_scopes: HashSet<(String, u16)> = HashSet::new();
        for s in self
            .services
            .iter()
            .filter(|s| s.backend_kind() == BackendKind::Guard)
        {
            let Some(guard) = s.guard() else { continue };
            for interface in &guard.interfaces {
                for port in &guard.service_ports {
                    if !guard_scopes.insert((interface.clone(), *port)) {
                        return Err(format!(
                            "duplicate guard scope: interface {} port {} is claimed by more than \
                             one service, and duplicate observation is not deduplicated yet",
                            interface, port
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// A guard-backed service declares in-place scope; the strict shape has no proxy
/// fields left to reject, and an unknown field fails `deny_unknown_fields` at the
/// deserializer instead.
fn validate_guard_service(s: &Service) -> Result<(), String> {
    let guard = s.guard().ok_or("guard backend configuration is missing")?;
    if !guard.transport_ok(s.transport) {
        return Err(format!(
            "guard backend does not support transport {:?}",
            s.transport
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn service() -> Service {
        Service {
            backend: Backend::Guard(GuardBackend {
                interfaces: vec!["lab0".into()],
                local_addresses: vec!["192.0.2.10".parse().unwrap()],
                service_ports: vec![8080],
                inspection_mode: Some(InspectionMode::Observe),
                on_unavailable: UnavailablePolicy::Allow,
            }),
            id: "one".into(),
            transport: Transport::Tcp,
            protocol_id: "raw".into(),
            enabled: true,
            retain_history: true,
        }
    }
    #[test]
    fn rejects_duplicate_ids() {
        let s = service();
        let mut snapshot = ServiceSnapshot {
            revision: 1,
            services: vec![s.clone()],
        };
        assert!(snapshot.validate().is_ok());
        snapshot.services.push(s);
        assert!(snapshot.validate().is_err());
        snapshot.services[1].id = "two".into();
        assert!(snapshot.validate().is_err());
    }
    #[test]
    fn duplicate_guard_scope_addresses_are_rejected() {
        let mut s = service();
        s.id = "two".into();
        assert!(
            ServiceSnapshot {
                revision: 1,
                services: vec![service(), s]
            }
            .validate()
            .is_err()
        );
    }
    #[test]
    fn utf8_is_a_builtin_profile_on_tcp_and_udp() {
        let mut utf8_service = service();
        utf8_service.protocol_id = "utf8".into();
        let tcp = ServiceSnapshot {
            revision: 1,
            services: vec![utf8_service.clone()],
        };
        assert!(tcp.validate().is_ok());
        utf8_service.transport = Transport::Udp;
        assert!(
            ServiceSnapshot {
                revision: 1,
                services: vec![utf8_service]
            }
            .validate()
            .is_ok()
        );
        let mut unknown = service();
        unknown.protocol_id = "unknown-profile".into();
        assert!(
            ServiceSnapshot {
                revision: 1,
                services: vec![unknown]
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn explicit_history_retention_survives_service_json_round_trip() {
        let service: Service = serde_json::from_value(serde_json::json!({
            "id": "guard",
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
        }))
        .unwrap();
        assert_eq!(
            serde_json::to_value(service).unwrap()["retain_history"],
            false
        );
    }
}

mod decimal;
mod rules;
pub use rules::*;

pub mod protocols;
