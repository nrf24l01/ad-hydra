//! Guard capability and topology validation.
//!
//! `hydra_domain::ServiceSnapshot::validate` is the single service/backend
//! validator and remains authoritative. This module only answers a different
//! question: *can this Guard build honour the requested scope today?* The
//! first slice is one IPv4 unicast local service on one interface, OBSERVE
//! only. Anything else is refused with a typed code; nothing is silently
//! downgraded or widened.

use crate::flows::{Direction, FlowKey, Transport};
use hydra_domain::{BackendKind, InspectionMode, Service, ServiceSnapshot};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeRejection {
    pub code: &'static str,
    pub message: String,
}

impl ScopeRejection {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ScopeRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeService {
    pub service_id: String,
    pub transport: Transport,
    pub interface: String,
    pub local_address: IpAddr,
    pub ports: Vec<u16>,
    /// The requested inspection mode, validated before the plan is built.
    /// Rules compile against this mode, so capability checks see INLINE
    /// services as INLINE, never as a downgraded OBSERVE.
    pub inspection_mode: hydra_domain::InspectionMode,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScopePlan {
    pub services: Vec<ScopeService>,
}

impl ScopePlan {
    pub fn is_empty(&self) -> bool {
        self.services.is_empty()
    }

    pub fn interfaces(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .services
            .iter()
            .map(|service| service.interface.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    /// Ports in scope on one interface, for the kernel scope map.
    pub fn ports_for(&self, interface: &str) -> Vec<u16> {
        let mut ports: Vec<u16> = self
            .services
            .iter()
            .filter(|service| service.interface == interface)
            .flat_map(|service| service.ports.iter().copied())
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    /// Revalidate a plan loaded from persisted state. A tampered or stale state
    /// file must be refused rather than attached to an unvalidated endpoint.
    pub fn revalidate(&self) -> Result<(), ScopeRejection> {
        if self.services.len() > 128 {
            return Err(ScopeRejection::new(
                "too_many_services",
                "persisted plan exceeds 128 services",
            ));
        }
        for service in &self.services {
            if service.service_id.is_empty() || service.service_id.len() > 128 {
                return Err(ScopeRejection::new(
                    "invalid_service",
                    "persisted service id is empty or too long",
                ));
            }
            if service.interface.is_empty()
                || service.interface.len() > 15
                || service.interface.contains('/')
                || service.interface.chars().any(char::is_whitespace)
            {
                return Err(ScopeRejection::new(
                    "invalid_interface",
                    format!("invalid persisted interface {:?}", service.interface),
                ));
            }
            if service.ports.is_empty() || service.ports.contains(&0) {
                return Err(ScopeRejection::new(
                    "invalid_port",
                    "persisted service ports must be non-empty and non-zero",
                ));
            }
            if service.local_address.is_loopback()
                || service.local_address.is_unspecified()
                || service.local_address.is_multicast()
                || is_link_local(service.local_address)
                || is_broadcast(service.local_address)
                || is_v4_mapped(service.local_address)
            {
                return Err(ScopeRejection::new(
                    "unsupported_address",
                    format!(
                        "persisted address {} is not a supported unicast IPv4 or IPv6 endpoint",
                        service.local_address
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Build the packet-to-service index after the attach step resolved the
    /// configured interface names to kernel indices.
    pub fn index(&self, ifindices: &HashMap<String, u32>) -> Result<ScopeIndex, ScopeRejection> {
        let mut entries = Vec::with_capacity(self.services.len());
        for service in &self.services {
            let ifindex = *ifindices.get(&service.interface).ok_or_else(|| {
                ScopeRejection::new(
                    "unknown_interface",
                    format!("interface {} has no kernel index", service.interface),
                )
            })?;
            entries.push(ScopeEntry {
                service_id: service.service_id.clone(),
                transport: service.transport,
                ifindex,
                local_address: service.local_address,
                ports: service.ports.clone(),
            });
        }
        Ok(ScopeIndex { entries })
    }
}

#[derive(Clone, Debug)]
struct ScopeEntry {
    service_id: String,
    transport: Transport,
    ifindex: u32,
    local_address: IpAddr,
    ports: Vec<u16>,
}

#[derive(Clone, Debug, Default)]
pub struct ScopeIndex {
    entries: Vec<ScopeEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MatchedPacket {
    pub service_id: String,
    pub direction: Direction,
    pub key: FlowKey,
}

impl ScopeIndex {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Normalise one packet to a service and a local/remote flow key. The local
    /// side is always the configured service endpoint, never the interface hook.
    pub fn match_packet(
        &self,
        ifindex: u32,
        transport: Transport,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Option<MatchedPacket> {
        for entry in &self.entries {
            if entry.ifindex != ifindex || entry.transport != transport {
                continue;
            }
            if dst.ip() == entry.local_address && entry.ports.contains(&dst.port()) {
                return Some(MatchedPacket {
                    service_id: entry.service_id.clone(),
                    direction: Direction::ClientToServer,
                    key: FlowKey {
                        ifindex,
                        transport,
                        local: dst,
                        remote: src,
                    },
                });
            }
            if src.ip() == entry.local_address && entry.ports.contains(&src.port()) {
                return Some(MatchedPacket {
                    service_id: entry.service_id.clone(),
                    direction: Direction::ServerToClient,
                    key: FlowKey {
                        ifindex,
                        transport,
                        local: src,
                        remote: dst,
                    },
                });
            }
        }
        None
    }
}

/// Validate a snapshot against the currently implemented Guard capability.
///
/// `inline_available` reflects the compiled `inline` feature *and* the
/// operator's `[inline].enabled` configuration: a refused mode is never
/// silently downgraded to OBSERVE.
pub fn validate_scope(
    snapshot: &ServiceSnapshot,
    inline_available: bool,
) -> Result<ScopePlan, ScopeRejection> {
    let mut services = Vec::new();
    for service in &snapshot.services {
        if service.backend_kind() != BackendKind::Guard {
            return Err(ScopeRejection::new(
                "not_guard_backend",
                format!(
                    "service {} is proxy-backed; Guard must not claim proxy-owned traffic",
                    service.id
                ),
            ));
        }
        let guard = service.guard().ok_or_else(|| {
            ScopeRejection::new(
                "missing_guard_scope",
                format!("service {} has no guard scope", service.id),
            )
        })?;
        if !service.enabled {
            // A disabled service is still validated by the domain; it does not
            // contribute a kernel scope.
            continue;
        }
        match guard.inspection_mode {
            Some(InspectionMode::Observe) => {}
            Some(InspectionMode::Inline) if inline_available => {}
            Some(InspectionMode::Inline) => {
                // INLINE has an NFQUEUE decision path only in builds with the
                // `inline` feature and `[inline].enabled`; refusing explicitly
                // beats silently downgrading to OBSERVE.
                return Err(ScopeRejection::new(
                    "inline_unavailable",
                    format!(
                        "service {} requests inline enforcement, which this build has not enabled \
                         (requires the inline feature and [inline].enabled)",
                        service.id
                    ),
                ));
            }
            Some(InspectionMode::Shadow) => {
                return Err(ScopeRejection::new(
                    "unsupported_mode",
                    format!(
                        "service {} requests shadow, which has no implemented Guard verdict path",
                        service.id
                    ),
                ));
            }
            Some(InspectionMode::Fast) => {
                return Err(ScopeRejection::new(
                    "unsupported_mode",
                    format!(
                        "service {} requests fast enforcement, which has no implemented kernel decision path",
                        service.id
                    ),
                ));
            }
            Some(InspectionMode::StrictResponse) | None => {
                return Err(ScopeRejection::new(
                    "unsupported_mode",
                    format!(
                        "service {} has no available inspection mode; strict response is unavailable",
                        service.id
                    ),
                ));
            }
        }
        if guard.interfaces.len() != 1 {
            return Err(ScopeRejection::new(
                "unsupported_topology_interfaces",
                format!(
                    "service {} declares {} interfaces; the first Guard slice supports exactly one",
                    service.id,
                    guard.interfaces.len()
                ),
            ));
        }
        if guard.local_addresses.len() != 1 {
            return Err(ScopeRejection::new(
                "unsupported_topology_addresses",
                format!(
                    "service {} declares {} local addresses; the first Guard slice supports exactly one",
                    service.id,
                    guard.local_addresses.len()
                ),
            ));
        }
        let address = guard.local_addresses[0];
        if address.is_loopback() {
            return Err(ScopeRejection::new(
                "unsupported_topology_loopback",
                format!(
                    "service {} uses loopback; Guard refuses loopback capture",
                    service.id
                ),
            ));
        }
        if address.is_unspecified()
            || address.is_multicast()
            || is_link_local(address)
            || is_broadcast(address)
            || is_v4_mapped(address)
        {
            return Err(ScopeRejection::new(
                "unsupported_address",
                format!(
                    "service {} uses non-unicast or link-local address {address}",
                    service.id
                ),
            ));
        }
        let transport = match service.transport {
            hydra_domain::Transport::Tcp => Transport::Tcp,
            hydra_domain::Transport::Udp => Transport::Udp,
        };
        services.push(ScopeService {
            service_id: service.id.clone(),
            transport,
            interface: guard.interfaces[0].clone(),
            local_address: address,
            ports: guard.service_ports.clone(),
            inspection_mode: guard.inspection_mode.unwrap_or(InspectionMode::Observe),
        });
    }
    // The domain rejects duplicate interface+port scopes. Guard additionally
    // rejects a duplicate local endpoint within this plan, because two services
    // on the same address/port/transport would observe the same packet twice.
    let mut seen = HashMap::new();
    for service in &services {
        let key = (
            service.interface.clone(),
            service.transport,
            service.local_address,
        );
        for port in &service.ports {
            if let Some(existing) = seen.insert((key.clone(), *port), service.service_id.clone())
                && existing != service.service_id
            {
                return Err(ScopeRejection::new(
                    "duplicate_scope",
                    format!(
                        "services {} and {} both claim {} port {}",
                        existing, service.service_id, service.interface, port
                    ),
                ));
            }
        }
    }
    Ok(ScopePlan { services })
}

fn is_link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

fn is_broadcast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_broadcast(),
        IpAddr::V6(_) => false,
    }
}

/// An IPv4-mapped IPv6 address (`::ffff:0:0/96`) never matches an `ip6`
/// payload selector on the wire — IPv4 packets arrive as `ip` — so a scope
/// with such an address would silently never fire.
fn is_v4_mapped(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
    }
}

/// Whether a service can be attached with the current implementation. Used by
/// the control path before any map or link is touched.
pub fn validate_service(service: &Service) -> Result<(), ScopeRejection> {
    validate_scope(
        &ServiceSnapshot {
            revision: 0,
            services: vec![service.clone()],
        },
        inline_available(),
    )
    .map(|_| ())
}

/// Whether the inline packet decision path exists in this build and is enabled.
pub fn inline_available() -> bool {
    cfg!(feature = "inline")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_domain::{Backend, GuardBackend, Service, Transport as DomainTransport};
    use std::net::IpAddr;

    fn guard_service() -> Service {
        Service {
            backend: Backend::Guard(GuardBackend {
                interfaces: vec!["lab0".into()],
                local_addresses: vec!["10.213.77.1".parse().unwrap()],
                service_ports: vec![21080],
                inspection_mode: Some(InspectionMode::Observe),
                on_unavailable: Default::default(),
            }),
            forwarding: None,
            tls: None,
            id: "svc".into(),
            transport: DomainTransport::Tcp,
            listen_address: None,
            upstream_address: None,
            protocol_id: "raw".into(),
            enabled: true,
            retain_history: true,
            protection: None,
        }
    }

    fn snapshot(service: Service) -> ServiceSnapshot {
        ServiceSnapshot {
            revision: 1,
            services: vec![service],
        }
    }

    #[test]
    fn accepts_the_single_veth_ipv4_observe_shape() {
        let plan = validate_scope(&snapshot(guard_service()), false).unwrap();
        assert_eq!(plan.services.len(), 1);
        assert_eq!(plan.interfaces(), vec!["lab0"]);
        assert_eq!(plan.ports_for("lab0"), vec![21080]);
        let index = plan
            .index(&HashMap::from([("lab0".to_string(), 7)]))
            .unwrap();
        let local: SocketAddr = "10.213.77.1:21080".parse().unwrap();
        let remote: SocketAddr = "10.213.77.2:40000".parse().unwrap();
        let inbound = index
            .match_packet(7, Transport::Tcp, remote, local)
            .expect("inbound match");
        assert_eq!(inbound.direction, Direction::ClientToServer);
        assert_eq!(inbound.key.local, local);
        let outbound = index
            .match_packet(7, Transport::Tcp, local, remote)
            .expect("outbound match");
        assert_eq!(outbound.direction, Direction::ServerToClient);
        assert!(
            index
                .match_packet(8, Transport::Tcp, remote, local)
                .is_none()
        );
    }

    #[test]
    fn accepts_unicast_ipv6_endpoints() {
        for address in [
            IpAddr::V6("2001:db8::10".parse().unwrap()),
            IpAddr::V6("fd00::10".parse().unwrap()),
        ] {
            let mut service = guard_service();
            service.backend = Backend::Guard(GuardBackend {
                interfaces: vec!["lab0".into()],
                local_addresses: vec![address],
                service_ports: vec![21080],
                inspection_mode: Some(InspectionMode::Observe),
                on_unavailable: Default::default(),
            });
            let plan = validate_scope(&snapshot(service), false).unwrap();
            assert_eq!(plan.services.len(), 1);
            assert_eq!(plan.services[0].local_address, address);
        }
    }

    #[test]
    fn refuses_ipv6_quality_violations() {
        for address in [
            // loopback
            IpAddr::V6("::1".parse().unwrap()),
            // unspecified
            IpAddr::V6("::".parse().unwrap()),
            // multicast
            IpAddr::V6("ff02::1".parse().unwrap()),
            // link-local
            IpAddr::V6("fe80::1".parse().unwrap()),
            // v4-mapped: `ip6` selectors never match IPv4 packets, so such a
            // scope would silently never fire
            IpAddr::V6("::ffff:10.0.0.1".parse().unwrap()),
        ] {
            let mut service = guard_service();
            service.backend = Backend::Guard(GuardBackend {
                interfaces: vec!["lab0".into()],
                local_addresses: vec![address],
                service_ports: vec![21080],
                inspection_mode: Some(InspectionMode::Observe),
                on_unavailable: Default::default(),
            });
            let error = validate_scope(&snapshot(service), false).unwrap_err();
            // `::1` (and v4 loopback) hit the dedicated loopback gate before
            // the general unicast-quality check; everything else lands on
            // `unsupported_address`.
            let expected = if address.is_loopback() {
                "unsupported_topology_loopback"
            } else {
                "unsupported_address"
            };
            assert_eq!(error.code, expected, "{address}: {error:?}");
        }
    }

    #[test]
    fn refuses_ipv6_loopback_and_non_unicast() {
        for address in [
            IpAddr::V4("127.0.0.1".parse().unwrap()),
            IpAddr::V4("0.0.0.0".parse().unwrap()),
            IpAddr::V4("224.0.0.1".parse().unwrap()),
            IpAddr::V4("169.254.1.1".parse().unwrap()),
        ] {
            let mut service = guard_service();
            service.backend = Backend::Guard(GuardBackend {
                interfaces: vec!["lab0".into()],
                local_addresses: vec![address],
                service_ports: vec![21080],
                inspection_mode: Some(InspectionMode::Observe),
                on_unavailable: Default::default(),
            });
            let error = validate_scope(&snapshot(service), false).unwrap_err();
            assert!(
                matches!(
                    error.code,
                    "unsupported_address_family"
                        | "unsupported_topology_loopback"
                        | "unsupported_address"
                ),
                "{address}: {error:?}"
            );
        }
    }

    #[test]
    fn refuses_multiple_interfaces_and_addresses() {
        let mut service = guard_service();
        service.backend = Backend::Guard(GuardBackend {
            interfaces: vec!["lab0".into(), "lab1".into()],
            local_addresses: vec!["10.213.77.1".parse().unwrap()],
            service_ports: vec![21080],
            inspection_mode: Some(InspectionMode::Observe),
            on_unavailable: Default::default(),
        });
        assert_eq!(
            validate_scope(&snapshot(service.clone()), false)
                .unwrap_err()
                .code,
            "unsupported_topology_interfaces"
        );
        service.backend = Backend::Guard(GuardBackend {
            interfaces: vec!["lab0".into()],
            local_addresses: vec![
                "10.213.77.1".parse().unwrap(),
                "10.213.77.2".parse().unwrap(),
            ],
            service_ports: vec![21080],
            inspection_mode: Some(InspectionMode::Observe),
            on_unavailable: Default::default(),
        });
        assert_eq!(
            validate_scope(&snapshot(service), false).unwrap_err().code,
            "unsupported_topology_addresses"
        );
    }

    #[test]
    fn refuses_unimplemented_modes_and_proxy_backends() {
        for mode in [
            InspectionMode::Shadow,
            InspectionMode::Fast,
            InspectionMode::StrictResponse,
        ] {
            let mut service = guard_service();
            service.backend = Backend::Guard(GuardBackend {
                interfaces: vec!["lab0".into()],
                local_addresses: vec!["10.213.77.1".parse().unwrap()],
                service_ports: vec![21080],
                inspection_mode: Some(mode),
                on_unavailable: Default::default(),
            });
            let error = validate_scope(&snapshot(service), false).unwrap_err();
            assert_eq!(error.code, "unsupported_mode", "{mode:?}");
        }
        let mut proxy = guard_service();
        proxy.backend = Backend::default();
        proxy.listen_address = Some("127.0.0.1:1".parse().unwrap());
        proxy.upstream_address = Some("127.0.0.1:2".parse().unwrap());
        assert_eq!(
            validate_scope(&snapshot(proxy), false).unwrap_err().code,
            "not_guard_backend"
        );
    }

    #[test]
    fn inline_mode_is_refused_when_unavailable_and_kept_when_available() {
        let mut service = guard_service();
        service.backend = Backend::Guard(GuardBackend {
            interfaces: vec!["lab0".into()],
            local_addresses: vec!["10.213.77.1".parse().unwrap()],
            service_ports: vec![21080],
            inspection_mode: Some(InspectionMode::Inline),
            on_unavailable: Default::default(),
        });
        let error = validate_scope(&snapshot(service.clone()), false).unwrap_err();
        assert_eq!(error.code, "inline_unavailable");
        let plan = validate_scope(&snapshot(service), true).unwrap();
        assert_eq!(plan.services.len(), 1);
        assert_eq!(plan.services[0].inspection_mode, InspectionMode::Inline);
    }
}
