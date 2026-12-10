//! Pure, framework-independent service configuration shared by both applications.
pub mod backend;
pub mod capture;
mod forwarding;
pub mod history;
pub mod mirroring;
pub use backend::{
    Backend, BackendKind, Capability, GuardBackend, InspectionMode, ProxyEndpoints,
    UnavailablePolicy,
};
pub use forwarding::{ForwardFraming, ForwardUnavailable, Forwarding};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::SocketAddr};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// Backend configuration. Absent means the legacy proxy service, so every pre-existing
    /// document keeps its meaning. Serialized only when it is not a plain proxy.
    #[serde(default, skip_serializing_if = "Backend::is_plain_proxy")]
    pub backend: Backend,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarding: Option<Forwarding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<ServiceTls>,
    pub id: String,
    pub transport: Transport,
    /// Proxy listener. Required for `Backend::Proxy`, absent for `Backend::Guard`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_address: Option<SocketAddr>,
    /// Proxy upstream. Required for `Backend::Proxy`, absent for `Backend::Guard`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_address: Option<SocketAddr>,
    #[serde(default = "raw")]
    pub protocol_id: String,
    pub enabled: bool,
    #[serde(default = "history_enabled")]
    pub retain_history: bool,
    #[serde(default)]
    pub protection: Option<ServiceProtection>,
}
/// Aggregate service budgets; zero disables only a rate.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceProtection {
    pub max_active_flows: u64,
    pub tcp_connections_per_second: u64,
    pub udp_datagrams_per_second: u64,
    pub bytes_per_second: u64,
    pub idle_timeout_ms: u64,
}
fn raw() -> String {
    "raw".into()
}
fn history_enabled() -> bool {
    true
}

/// TLS for one service. The Proxy terminates client TLS and/or speaks TLS upstream.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct ServiceTls {
    /// Terminate TLS on the listener with `certificate_pem`/`private_key_pem`.
    #[serde(default)]
    pub terminate: bool,
    /// Connect to the upstream over TLS.
    #[serde(default)]
    pub upstream: bool,
    /// Skip upstream certificate verification (self-signed competition backends).
    #[serde(default)]
    pub insecure: bool,
    /// PEM chain the Proxy presents to clients when `terminate` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    /// PEM private key matching `certificate_pem`. Never returned by the API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_pem: Option<String>,
    /// Upstream SNI and verification name; defaults to the upstream IP address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}
impl ServiceTls {
    /// Reject a configuration the Proxy could not honour, before it reaches the Proxy.
    pub fn validate(&self) -> Result<(), String> {
        if !self.terminate && !self.upstream {
            return Err("TLS must terminate, connect upstream, or both".into());
        }
        if self.terminate {
            let certificate = self
                .certificate_pem
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .ok_or("TLS termination needs a PEM certificate chain")?;
            let key = self
                .private_key_pem
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .ok_or("TLS termination needs a PEM private key")?;
            if certificate.len() > 64 * 1024 || key.len() > 64 * 1024 {
                return Err("TLS certificate and key must be at most 64 KiB each".into());
            }
            if !certificate.contains("-----BEGIN CERTIFICATE-----") {
                return Err("TLS certificate must be a PEM certificate chain".into());
            }
            if !key.contains("-----BEGIN") || !key.contains("PRIVATE KEY-----") {
                return Err("TLS private key must be a PEM private key".into());
            }
        }
        if let Some(name) = &self.server_name
            && (name.is_empty() || name.len() > 253 || name.contains('/'))
        {
            return Err("invalid TLS server name".into());
        }
        Ok(())
    }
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

    /// Proxy listener, present only for a proxy-backed service.
    pub fn proxy_listen(&self) -> Option<SocketAddr> {
        self.listen_address
    }

    /// Proxy upstream, present only for a proxy-backed service.
    pub fn proxy_upstream(&self) -> Option<SocketAddr> {
        self.upstream_address
    }

    /// Both proxy endpoints, or `None` for a guard service.
    pub fn proxy_endpoints(&self) -> Option<ProxyEndpoints> {
        ProxyEndpoints::from_optional(self.listen_address, self.upstream_address)
    }

    /// The address the proxy connects to, honouring framed forwarding.
    ///
    /// `None` means this service has no proxy upstream, which is only valid for a guard backend.
    pub fn effective_upstream(&self) -> Option<SocketAddr> {
        match (&self.forwarding, self.upstream_address) {
            (Some(f), _) => Some(f.target_address),
            (None, upstream) => upstream,
        }
    }

    /// The upstream the proxy must use, with a structured reason when there is none.
    pub fn require_upstream(&self) -> Result<SocketAddr, String> {
        self.effective_upstream().ok_or_else(|| {
            format!(
                "service {} has no proxy upstream; only a proxy-backed service can be relayed",
                self.id
            )
        })
    }
}

impl ServiceSnapshot {
    pub fn validate(&self) -> Result<(), String> {
        if self.services.len() > 128 {
            return Err("at most 128 services are allowed".into());
        }
        let mut ids = HashSet::new();
        let mut endpoints = HashSet::new();
        for s in &self.services {
            s.backend.validate()?;
            if s.backend_kind() == BackendKind::Guard {
                validate_guard_service(s)?;
            } else {
                validate_proxy_service(s)?;
            }
            if let Some(p) = &s.protection
                && (p.max_active_flows == 0 || p.idle_timeout_ms == 0)
            {
                return Err(
                    "protection active-flow limit and idle timeout must be positive".into(),
                );
            }
            if let Some(tls) = &s.tls {
                tls.validate()?;
                if s.transport != Transport::Tcp {
                    return Err("TLS requires TCP transport".into());
                }
            }
            if s.id.is_empty() || s.id.len() > 128 || !ids.insert(&s.id) {
                return Err("service IDs must be unique, nonempty, and at most 128 bytes".into());
            }
            if !matches!(s.protocol_id.as_str(), "raw" | "utf8" | "http") {
                return Err("only raw, utf8, and http profiles are built in".into());
            }
            if s.protocol_id == "http" && s.transport != Transport::Tcp {
                return Err("HTTP profile requires TCP".into());
            }
            if s.enabled
                && let Some(endpoints_key) = s.proxy_listen()
                && !endpoints.insert((s.transport, endpoints_key))
            {
                return Err("duplicate listener".into());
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
        // Reject known direct relay loops. A wildcard listener is local, not every remote host.
        for s in self.services.iter().filter(|s| s.enabled) {
            if self.services.iter().any(|other| {
                let (Some(listen), Some(target)) = (other.listen_address, s.effective_upstream())
                else {
                    return false;
                };
                other.enabled
                    && other.backend_kind() == BackendKind::Proxy
                    && other.transport == s.transport
                    && listen.port() == target.port()
                    && (listen.ip() == target.ip()
                        || (listen.ip().is_unspecified() && target.ip().is_loopback()))
            }) {
                return Err("upstream points to a Hydra listener".into());
            }
        }
        Ok(())
    }
}

/// A proxy-backed service keeps every pre-existing rejection and additionally must not carry guard
/// settings that the relay cannot honour.
fn validate_proxy_service(s: &Service) -> Result<(), String> {
    let listen = s.listen_address.ok_or_else(|| {
        format!(
            "proxy service {} requires a listen_address; only a guard backend omits it",
            s.id
        )
    })?;
    let upstream = s.upstream_address.ok_or_else(|| {
        format!(
            "proxy service {} requires an upstream_address; only a guard backend omits it",
            s.id
        )
    })?;
    if let Some(f) = &s.forwarding {
        if f.team_id.is_empty()
            || f.team_id.len() > 128
            || f.flag_pattern.is_empty()
            || f.flag_pattern.len() > 4096
            || f.target_address.port() == 0
            || f.target_address.ip().is_unspecified()
            || f.target_address.ip().is_multicast()
            || f.target_address == listen
        {
            return Err("invalid forwarding configuration".into());
        }
        if (s.transport == Transport::Udp) != matches!(f.framing, ForwardFraming::Datagram) {
            return Err("UDP requires datagram forwarding; TCP requires message framing".into());
        }
    }
    if listen.port() == 0
        || upstream.port() == 0
        || upstream.ip().is_unspecified()
        || upstream.ip().is_multicast()
        || listen == upstream
    {
        return Err("invalid or self-referential service endpoint".into());
    }
    Ok(())
}

/// A guard-backed service declares in-place scope instead of a listener, so the proxy-only
/// features are rejected rather than ignored.
fn validate_guard_service(s: &Service) -> Result<(), String> {
    let guard = s.guard().ok_or("guard backend configuration is missing")?;
    if !guard.transport_ok(s.transport) {
        return Err(format!(
            "guard backend does not support transport {:?}",
            s.transport
        ));
    }
    if s.listen_address.is_some() || s.upstream_address.is_some() {
        return Err(format!(
            "guard service {} must not declare a proxy listener or upstream: guard observes the \
             service in place",
            s.id
        ));
    }
    if s.forwarding.is_some() {
        return Err(format!(
            "guard service {} cannot use proxy flag forwarding; that is a proxy-only feature",
            s.id
        ));
    }
    if s.tls.is_some() {
        return Err(format!(
            "guard service {} cannot terminate or originate TLS; guard observes packets",
            s.id
        ));
    }
    if s.protection.is_some() {
        return Err(format!(
            "guard service {} cannot use proxy relay protection budgets",
            s.id
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn service() -> Service {
        Service {
            backend: Backend::default(),
            forwarding: None,
            id: "one".into(),
            transport: Transport::Tcp,
            listen_address: Some("127.0.0.1:2001".parse().unwrap()),
            upstream_address: Some("127.0.0.1:2002".parse().unwrap()),
            protocol_id: "raw".into(),
            enabled: true,
            retain_history: true,
            protection: None,
            tls: None,
        }
    }
    #[test]
    fn rejects_duplicate_ids_listeners_and_loops() {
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
        snapshot.services[1].listen_address = Some("127.0.0.1:2002".parse().unwrap());
        assert!(snapshot.validate().is_err());
    }
    #[test]
    fn wildcard_listener_can_use_remote_same_port_upstream() {
        let mut s = service();
        s.listen_address = Some("0.0.0.0:2001".parse().unwrap());
        s.upstream_address = Some("203.0.113.10:2001".parse().unwrap());
        assert!(
            ServiceSnapshot {
                revision: 1,
                services: vec![s]
            }
            .validate()
            .is_ok()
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
    fn legacy_service_json_defaults_history_retention_to_true() {
        let service: Service = serde_json::from_value(serde_json::json!({
            "id": "legacy",
            "transport": "tcp",
            "listen_address": "127.0.0.1:2001",
            "upstream_address": "127.0.0.1:2002",
            "protocol_id": "raw",
            "enabled": true
        }))
        .unwrap();
        assert_eq!(
            serde_json::to_value(service).unwrap()["retain_history"],
            true
        );
    }

    #[test]
    fn explicit_history_retention_survives_service_json_round_trip() {
        let service: Service = serde_json::from_value(serde_json::json!({
            "id": "legacy",
            "transport": "tcp",
            "listen_address": "127.0.0.1:2001",
            "upstream_address": "127.0.0.1:2002",
            "protocol_id": "raw",
            "enabled": true,
            "retain_history": false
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
