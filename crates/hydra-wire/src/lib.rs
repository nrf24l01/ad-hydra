//! Only this crate compiles the canonical protobuf contract.
//!
//! Each canonical package is included at the module nesting its `package` statement names
//! (`hydra.proxy.v1`, `hydra.guard.v1`). Tonic's generated cross-package references assume that
//! nesting — `guard.proto` imports proxy types, so its module refers to `super::super::super::proxy::v1`
//! — and re-exporting the flat names keeps every existing `hydra_wire::v1::…` call site working.
#[allow(clippy::result_large_err)] // tonic 0.12 generated signatures use tonic::Status.
#[allow(clippy::large_enum_variant)] // generated Event.payload gains the bounded CaptureMessage
pub mod hydra {
    #[allow(clippy::result_large_err)]
    pub mod proxy {
        pub mod v1 {
            tonic::include_proto!("hydra.proxy.v1");
        }
    }

    /// Guard-specific operations, compiled from `contracts/hydra/guard/v1/guard.proto` by the same
    /// build script into the same generated directory. This module **imports** the canonical proxy
    /// types; it never re-declares them.
    #[allow(clippy::result_large_err)]
    pub mod guard {
        pub mod v1 {
            tonic::include_proto!("hydra.guard.v1");
        }
    }
}

/// Guard package, re-exported for convenience.
pub use hydra::guard::v1 as guard;
/// Canonical proxy package, re-exported at the historical flat path.
pub use hydra::proxy::v1;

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
                BackendKind::Proxy => v1::BackendKind::Proxy as i32,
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
            // An absent kind is the legacy proxy backend; a guard scope in that shape is
            // contradictory and refused rather than guessed.
            Ok(v1::BackendKind::Unspecified) => {
                if backend.guard.is_some() {
                    return Err("guard scope without an explicit guard backend kind".into());
                }
                Ok(Backend::Proxy {
                    inspection_mode: mode,
                })
            }
            Ok(v1::BackendKind::Proxy) => {
                if backend.guard.is_some() {
                    return Err("a proxy backend must not carry a guard scope".into());
                }
                Ok(Backend::Proxy {
                    inspection_mode: mode,
                })
            }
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
                    forwarding: s.forwarding.as_ref().map(Into::into),
                    tls: s.tls.as_ref().map(|t| v1::ServiceTls {
                        terminate: t.terminate,
                        upstream: t.upstream,
                        insecure: t.insecure,
                        certificate_pem: t.certificate_pem.clone().unwrap_or_default(),
                        private_key_pem: t.private_key_pem.clone().unwrap_or_default(),
                        server_name: t.server_name.clone().unwrap_or_default(),
                    }),
                    id: s.id.clone(),
                    transport: match s.transport {
                        Transport::Tcp => 1,
                        Transport::Udp => 2,
                    },
                    listen_address: s.listen_address.map(|a| a.to_string()).unwrap_or_default(),
                    upstream_address: s
                        .upstream_address
                        .map(|a| a.to_string())
                        .unwrap_or_default(),
                    protocol_id: s.protocol_id.clone(),
                    enabled: s.enabled,
                    retain_history: s.retain_history,
                    protection: s.protection.as_ref().map(|p| v1::ServiceProtection {
                        max_active_flows: p.max_active_flows,
                        tcp_connections_per_second: p.tcp_connections_per_second,
                        udp_datagrams_per_second: p.udp_datagrams_per_second,
                        bytes_per_second: p.bytes_per_second,
                        idle_timeout_ms: p.idle_timeout_ms,
                    }),
                    // A plain proxy service keeps the field absent so the wire form is
                    // byte-identical to what an older Core produced.
                    backend: if s.backend.is_plain_proxy() {
                        None
                    } else {
                        Some((&s.backend).into())
                    },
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
                        None => Backend::default(),
                    },
                    forwarding: s.forwarding.as_ref().map(TryInto::try_into).transpose()?,
                    tls: s.tls.as_ref().map(|t| hydra_domain::ServiceTls {
                        terminate: t.terminate,
                        upstream: t.upstream,
                        insecure: t.insecure,
                        certificate_pem: Some(t.certificate_pem.clone()).filter(|v| !v.is_empty()),
                        private_key_pem: Some(t.private_key_pem.clone()).filter(|v| !v.is_empty()),
                        server_name: Some(t.server_name.clone()).filter(|v| !v.is_empty()),
                    }),
                    id: s.id.clone(),
                    transport: match s.transport {
                        1 => Transport::Tcp,
                        2 => Transport::Udp,
                        _ => return Err("invalid transport".into()),
                    },
                    // An empty endpoint is how a guard service says "no proxy listener".
                    listen_address: Some(s.listen_address.clone())
                        .filter(|v| !v.is_empty())
                        .map(|v| {
                            v.parse()
                                .map_err(|_| "invalid numeric listen endpoint".to_string())
                        })
                        .transpose()?,
                    upstream_address: Some(s.upstream_address.clone())
                        .filter(|v| !v.is_empty())
                        .map(|v| {
                            v.parse()
                                .map_err(|_| "invalid numeric upstream endpoint".to_string())
                        })
                        .transpose()?,
                    protocol_id: s.protocol_id.clone(),
                    enabled: s.enabled,
                    retain_history: s.retain_history,
                    protection: s
                        .protection
                        .as_ref()
                        .map(|p| hydra_domain::ServiceProtection {
                            max_active_flows: p.max_active_flows,
                            tcp_connections_per_second: p.tcp_connections_per_second,
                            udp_datagrams_per_second: p.udp_datagrams_per_second,
                            bytes_per_second: p.bytes_per_second,
                            idle_timeout_ms: p.idle_timeout_ms,
                        }),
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
                forwarding: None,
                transport: 99,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(ServiceSnapshot::try_from(&r).is_err());
    }
    #[test]
    fn protection_round_trip_and_validation() {
        let mut wire = v1::ApplyServiceSnapshotRequest {
            revision: 1,
            services: vec![v1::ServiceConfig {
                forwarding: None,
                id: "svc".into(),
                transport: 1,
                listen_address: "127.0.0.1:2001".into(),
                upstream_address: "127.0.0.1:2002".into(),
                protocol_id: "raw".into(),
                enabled: true,
                retain_history: true,
                protection: Some(v1::ServiceProtection {
                    max_active_flows: 128,
                    tcp_connections_per_second: 50,
                    udp_datagrams_per_second: 1000,
                    bytes_per_second: 8388608,
                    idle_timeout_ms: 30000,
                }),
                tls: None,
                backend: None,
            }],
            ..Default::default()
        };
        let decoded = ServiceSnapshot::try_from(&wire).unwrap();
        assert_eq!(v1::ApplyServiceSnapshotRequest::from(&decoded), wire);
        wire.services[0]
            .protection
            .as_mut()
            .unwrap()
            .max_active_flows = 0;
        assert!(ServiceSnapshot::try_from(&wire).is_err());
        wire.services[0]
            .protection
            .as_mut()
            .unwrap()
            .max_active_flows = 1;
        wire.services[0]
            .protection
            .as_mut()
            .unwrap()
            .idle_timeout_ms = 0;
        assert!(ServiceSnapshot::try_from(&wire).is_err());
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
                "listen_address": "127.0.0.1:2001",
                "upstream_address": "127.0.0.1:2002",
                "protocol_id": "raw",
                "enabled": true,
                "retain_history": false
            }]
        }))
        .unwrap();
        let wire = v1::ApplyServiceSnapshotRequest::from(&snapshot);
        let decoded = ServiceSnapshot::try_from(&wire).unwrap();
        assert_eq!(decoded, snapshot);
    }

    /// An older Core that omits the new field must still produce a working proxy service, and a
    /// new Core must not grow the field for a plain proxy service.
    #[test]
    fn absent_backend_field_means_proxy_and_stays_absent() {
        let wire = v1::ApplyServiceSnapshotRequest {
            revision: 1,
            services: vec![v1::ServiceConfig {
                id: "svc".into(),
                transport: 1,
                listen_address: "127.0.0.1:2001".into(),
                upstream_address: "127.0.0.1:2002".into(),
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
        let decoded = ServiceSnapshot::try_from(&wire).unwrap();
        assert_eq!(
            decoded.services[0].backend_kind(),
            hydra_domain::BackendKind::Proxy
        );
        assert_eq!(
            v1::ApplyServiceSnapshotRequest::from(&decoded),
            wire,
            "a plain proxy service must round-trip without a backend message"
        );
    }

    #[test]
    fn guard_backend_round_trips_without_proxy_endpoints() {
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
                ..Default::default()
            }],
            ..Default::default()
        };
        let decoded = ServiceSnapshot::try_from(&wire).unwrap();
        assert_eq!(
            decoded.services[0].backend_kind(),
            hydra_domain::BackendKind::Guard
        );
        assert!(decoded.services[0].proxy_listen().is_none());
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
                ..Default::default()
            }],
            ..Default::default()
        };
        let error = ServiceSnapshot::try_from(&wire).unwrap_err();
        assert!(error.contains("unavailable"), "unhelpful error: {error}");
    }

    #[test]
    fn guard_with_a_proxy_listener_is_refused_on_the_wire() {
        let wire = v1::ApplyServiceSnapshotRequest {
            revision: 1,
            services: vec![v1::ServiceConfig {
                id: "game".into(),
                transport: 1,
                listen_address: "127.0.0.1:2001".into(),
                upstream_address: "127.0.0.1:2002".into(),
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
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(ServiceSnapshot::try_from(&wire).is_err());
    }

    #[test]
    fn proxy_backend_with_a_guard_mode_is_refused_on_the_wire() {
        let wire = v1::ApplyServiceSnapshotRequest {
            revision: 1,
            services: vec![v1::ServiceConfig {
                id: "svc".into(),
                transport: 1,
                listen_address: "127.0.0.1:2001".into(),
                upstream_address: "127.0.0.1:2002".into(),
                protocol_id: "raw".into(),
                enabled: true,
                retain_history: true,
                backend: Some(v1::ServiceBackend {
                    kind: v1::BackendKind::Proxy as i32,
                    inspection_mode: v1::InspectionMode::Fast as i32,
                    guard: None,
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(ServiceSnapshot::try_from(&wire).is_err());
    }
}

pub mod rules;

impl From<&hydra_domain::Forwarding> for v1::ForwardingConfig {
    fn from(f: &hydra_domain::Forwarding) -> Self {
        use hydra_domain::ForwardFraming as D;
        use v1::forwarding_config::Framing as W;
        Self {
            team_id: f.team_id.clone(),
            target_address: f.target_address.to_string(),
            flag_pattern: f.flag_pattern.clone(),
            framing: Some(match &f.framing {
                D::Http1 => W::Http1(true),
                D::Datagram => W::Datagram(true),
                D::Delimited { delimiter } => W::Delimiter(delimiter.clone()),
                D::LengthPrefixed {
                    offset,
                    width,
                    little_endian,
                    length_includes_header,
                } => W::LengthPrefix(v1::ForwardLengthPrefix {
                    offset: (*offset).into(),
                    width: (*width).into(),
                    little_endian: *little_endian,
                    length_includes_header: *length_includes_header,
                }),
            }),
            on_unavailable: match f.on_unavailable {
                hydra_domain::ForwardUnavailable::Deny => v1::ForwardUnavailable::Deny as i32,
                hydra_domain::ForwardUnavailable::FallbackLocal => {
                    v1::ForwardUnavailable::FallbackLocal as i32
                }
            },
        }
    }
}
impl TryFrom<&v1::ForwardingConfig> for hydra_domain::Forwarding {
    type Error = String;
    fn try_from(f: &v1::ForwardingConfig) -> Result<Self, String> {
        use hydra_domain::ForwardFraming as D;
        use v1::forwarding_config::Framing as W;
        let framing = match f.framing.as_ref() {
            Some(W::Http1(true)) => D::Http1,
            Some(W::Datagram(true)) => D::Datagram,
            Some(W::Delimiter(delimiter)) => D::Delimited {
                delimiter: delimiter.clone(),
            },
            Some(W::LengthPrefix(p)) => D::LengthPrefixed {
                offset: p.offset.try_into().map_err(|_| "invalid prefix offset")?,
                width: p.width.try_into().map_err(|_| "invalid prefix width")?,
                little_endian: p.little_endian,
                length_includes_header: p.length_includes_header,
            },
            _ => return Err("invalid forwarding framing".into()),
        };
        Ok(Self {
            team_id: f.team_id.clone(),
            target_address: f
                .target_address
                .parse()
                .map_err(|_| "invalid forwarding target")?,
            flag_pattern: f.flag_pattern.clone(),
            framing,
            // An unknown enum value is a peer that means something this build does
            // not implement; refuse instead of guessing a failure policy.
            on_unavailable: match v1::ForwardUnavailable::try_from(f.on_unavailable) {
                Ok(v1::ForwardUnavailable::Deny) => hydra_domain::ForwardUnavailable::Deny,
                Ok(v1::ForwardUnavailable::FallbackLocal) => {
                    hydra_domain::ForwardUnavailable::FallbackLocal
                }
                Err(_) => return Err("unknown forwarding unavailability policy".into()),
            },
        })
    }
}

#[cfg(test)]
mod forwarding_tests {
    use super::*;
    #[test]
    fn forwarding_contract_round_trips_all_framing_kinds() {
        for framing in [
            hydra_domain::ForwardFraming::Http1,
            hydra_domain::ForwardFraming::Datagram,
            hydra_domain::ForwardFraming::Delimited {
                delimiter: "\r\n".into(),
            },
            hydra_domain::ForwardFraming::LengthPrefixed {
                offset: 1,
                width: 4,
                little_endian: false,
                length_includes_header: false,
            },
        ] {
            let config = hydra_domain::Forwarding {
                team_id: "two".into(),
                target_address: "192.0.2.3:9000".parse().unwrap(),
                flag_pattern: "FLAG[A-Z0-9]{8}".into(),
                framing,
                on_unavailable: hydra_domain::ForwardUnavailable::Deny,
            };
            assert_eq!(
                hydra_domain::Forwarding::try_from(&v1::ForwardingConfig::from(&config)).unwrap(),
                config
            );
        }
    }

    #[test]
    fn forwarding_contract_round_trips_the_fallback_policy() {
        let config = hydra_domain::Forwarding {
            team_id: "two".into(),
            target_address: "192.0.2.3:9000".parse().unwrap(),
            flag_pattern: "FLAG[A-Z0-9]{8}".into(),
            framing: hydra_domain::ForwardFraming::Http1,
            on_unavailable: hydra_domain::ForwardUnavailable::FallbackLocal,
        };
        let wire = v1::ForwardingConfig::from(&config);
        assert_eq!(
            wire.on_unavailable,
            v1::ForwardUnavailable::FallbackLocal as i32
        );
        assert_eq!(hydra_domain::Forwarding::try_from(&wire).unwrap(), config);
    }

    #[test]
    fn an_unknown_unavailability_policy_is_refused() {
        let mut wire = v1::ForwardingConfig::from(&hydra_domain::Forwarding {
            team_id: "two".into(),
            target_address: "192.0.2.3:9000".parse().unwrap(),
            flag_pattern: "FLAG[A-Z0-9]{8}".into(),
            framing: hydra_domain::ForwardFraming::Http1,
            on_unavailable: hydra_domain::ForwardUnavailable::Deny,
        });
        wire.on_unavailable = 7;
        assert!(hydra_domain::Forwarding::try_from(&wire).is_err());
    }
}
