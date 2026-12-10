//! M1 compatibility: the request Core actually sends to `hydra-proxy`.
//!
//! These tests exercise the real conversion path, not a helper that only the test uses: the same
//! function `apply_config` calls builds the request, and the request is then parsed back through the
//! pre-M1 `ServiceSnapshot::try_from` parser that an older Proxy deployment still uses.

use super::*;
use hydra_domain::{
    Backend, Comparison, Expression, FieldValue, GuardBackend, InspectionMode, Mode, Rule,
    RuleSnapshot, Service, ServiceSnapshot, Transport, UnavailablePolicy,
};

fn proxy_service(id: &str, port: u16) -> Service {
    Service {
        backend: Backend::default(),
        forwarding: None,
        id: id.into(),
        transport: Transport::Tcp,
        listen_address: Some(format!("127.0.0.1:{port}").parse().unwrap()),
        upstream_address: Some(format!("127.0.0.1:{}", port + 1000).parse().unwrap()),
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: true,
        protection: None,
        tls: None,
    }
}

fn guard_service(id: &str, port: u16) -> Service {
    Service {
        backend: Backend::Guard(GuardBackend {
            interfaces: vec!["lab0".into()],
            local_addresses: vec!["192.0.2.10".parse().unwrap()],
            service_ports: vec![port],
            inspection_mode: Some(InspectionMode::Observe),
            on_unavailable: UnavailablePolicy::Allow,
        }),
        forwarding: None,
        id: id.into(),
        transport: Transport::Tcp,
        listen_address: None,
        upstream_address: None,
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: true,
        protection: None,
        tls: None,
    }
}

fn rule(id: &str, service_id: &str) -> Rule {
    Rule {
        id: id.into(),
        service_id: service_id.into(),
        additional_service_ids: Vec::new(),
        name: id.into(),
        description: String::new(),
        enabled: true,
        mode: Mode::Enforce,
        priority: 1,
        expression: Expression::Predicate {
            field: "protocol.command".into(),
            op: Comparison::Eq,
            value: FieldValue::String("GET".into()),
        },
        action: hydra_domain::Action::Alert,
        backend: "userspace".into(),
        expires_at_ms: None,
        filter_type: Default::default(),
        inspection: None,
    }
}

fn mixed() -> (ServiceSnapshot, RuleSnapshot) {
    (
        ServiceSnapshot {
            revision: 9,
            services: vec![proxy_service("web", 21001), guard_service("game", 8080)],
        },
        RuleSnapshot {
            revision: 9,
            rules: vec![rule("proxy-rule", "web"), rule("guard-rule", "game")],
        },
    )
}

#[test]
fn the_proxy_request_carries_no_guard_service() {
    let (services, rules) = mixed();
    let (request, _) = proxy_request(&services, &rules);
    let ids: Vec<_> = request.services.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, vec!["web"], "guard config must never reach the proxy");
    assert_eq!(
        request.revision, 9,
        "the revision is preserved so the ACK still means revision 9"
    );
    assert!(
        request
            .services
            .iter()
            .all(|s| !s.listen_address.is_empty() && !s.upstream_address.is_empty()),
        "every proxy service keeps real endpoints"
    );
}

#[test]
fn the_proxy_request_carries_only_proxy_scoped_rules() {
    let (services, rules) = mixed();
    let (_, request) = proxy_request(&services, &rules);
    let ids: Vec<_> = request.rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["proxy-rule"],
        "a guard-scoped rule would fail the proxy's unknown-service check"
    );
    assert_eq!(request.revision, 9);
}

#[test]
fn an_old_proxy_parser_accepts_the_request_from_a_mixed_snapshot() {
    // This is the real pre-M1 parser: it has no `backend` field and requires both endpoints.
    // Before the fix it received `""` endpoints for the guard service and rejected the snapshot.
    let (services, rules) = mixed();
    let (request, _) = proxy_request(&services, &rules);
    let parsed = ServiceSnapshot::try_from(&request)
        .expect("a pre-M1 proxy must parse what a mixed snapshot sends it");
    assert_eq!(parsed.revision, 9);
    assert_eq!(parsed.services.len(), 1);
    assert_eq!(parsed.services[0].id, "web");
    assert_eq!(
        parsed.services[0].backend_kind(),
        hydra_domain::BackendKind::Proxy
    );
}

#[test]
fn a_proxy_only_snapshot_is_sent_unchanged() {
    let services = ServiceSnapshot {
        revision: 3,
        services: vec![proxy_service("web", 21001), proxy_service("db", 21002)],
    };
    let rules = RuleSnapshot {
        revision: 3,
        rules: vec![rule("r", "web")],
    };
    let (request, rule_request) = proxy_request(&services, &rules);
    assert_eq!(
        v1::ApplyServiceSnapshotRequest::from(&services),
        request,
        "a proxy-only snapshot must produce the same request as before"
    );
    assert_eq!(
        v1::ApplyRuleSnapshotRequest::from(&rules),
        rule_request,
        "a proxy-only rule set must produce the same request as before"
    );
}
