//! Milestone M1: capability validation for a service/backend/action tuple.
//!
//! A backend string is not proof that an action is enforceable. These tests pin that an
//! unsupported combination is refused with a reason rather than silently reordered or weakened,
//! and that the existing userspace/Proxy semantics are untouched.

use hydra_domain::{
    Action, Backend, Comparison, Expression, FieldValue, GuardBackend, InspectionMode, Mode, Rule,
    RuleSnapshot, Service, ServiceSnapshot, Transport, UnavailablePolicy,
};
use hydra_filter_engine::*;

fn guard_service(id: &str, mode: InspectionMode) -> Service {
    guard_service_on(id, "lab0", mode)
}

fn guard_service_on(id: &str, interface: &str, mode: InspectionMode) -> Service {
    Service {
        backend: Backend::Guard(GuardBackend {
            interfaces: vec![interface.into()],
            local_addresses: vec!["192.0.2.10".parse().unwrap()],
            service_ports: vec![8080],
            inspection_mode: Some(mode),
            on_unavailable: UnavailablePolicy::Allow,
        }),
        id: id.into(),
        transport: Transport::Tcp,
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: true,
    }
}

fn rule(service_id: &str, action: Action) -> Rule {
    Rule {
        id: "r1".into(),
        service_id: service_id.into(),
        name: "r1".into(),
        description: String::new(),
        enabled: true,
        mode: Mode::Enforce,
        priority: 1,
        expression: Expression::Predicate {
            field: "protocol.command".into(),
            op: Comparison::Eq,
            value: FieldValue::String("GET".into()),
        },
        action,
        backend: "userspace".into(),
        additional_service_ids: Vec::new(),
        expires_at_ms: None,
        filter_type: Default::default(),
        inspection: None,
    }
}

fn compile(services: &[Service], rules: Vec<Rule>) -> Result<CompiledSnapshot, CompileError> {
    CompiledSnapshot::compile(RuleSnapshot { revision: 1, rules }, services)
}

#[test]
fn a_synthetic_http_status_is_refused_on_observe() {
    let services = vec![guard_service("game", InspectionMode::Observe)];
    let error = compile(
        &services,
        vec![rule("game", Action::Block { http_status: 403 })],
    )
    .expect_err("observe mode cannot synthesize a response");
    assert!(
        error.to_string().contains("synthetic_http_status")
            && error.to_string().contains("observe"),
        "unhelpful error: {error}"
    );
}

#[test]
fn observe_mode_refuses_enforcement_actions_but_allows_diagnostics() {
    let services = vec![guard_service("game", InspectionMode::Observe)];
    for action in [Action::DropConnection, Action::DropDatagram] {
        let label = format!("{action:?}");
        assert!(
            compile(&services, vec![rule("game", action)]).is_err(),
            "observe must refuse {label}"
        );
    }
    assert!(compile(&services, vec![rule("game", Action::Alert)]).is_ok());
    assert!(
        compile(
            &services,
            vec![rule("game", Action::Tag { tag: "t".into() })]
        )
        .is_ok()
    );
}

#[test]
fn fast_mode_allows_packet_local_enforcement() {
    let services = vec![guard_service("game", InspectionMode::Fast)];
    let mut packet_rule = rule("game", Action::DropConnection);
    packet_rule.expression = Expression::Predicate {
        field: "network.src_ip".into(),
        op: Comparison::Eq,
        value: FieldValue::String("192.0.2.50".into()),
    };
    assert!(compile(&services, vec![packet_rule]).is_ok());
}

#[test]
fn fast_mode_refuses_enforcement_on_a_decoded_field() {
    // Guard FAST has no synchronous parsed-stream guarantee, so an enforcing rule over a decoded
    // field must be refused rather than silently applied asynchronously.
    let services = vec![guard_service("game", InspectionMode::Fast)];
    assert!(compile(&services, vec![rule("game", Action::DropConnection)]).is_err());
}

#[test]
fn a_stream_regex_rule_is_refused_where_it_cannot_be_synchronous() {
    let services = vec![guard_service("game", InspectionMode::Fast)];
    let mut regex_rule = rule("game", Action::DropConnection);
    regex_rule.expression = Expression::Predicate {
        field: "protocol.body".into(),
        op: Comparison::Regex,
        value: FieldValue::String("flag\\{.*\\}".into()),
    };
    let error = compile(&services, vec![regex_rule]).expect_err("no synchronous stream regex");
    assert!(
        error.to_string().contains("stream_regex"),
        "unhelpful error: {error}"
    );
}

#[test]
fn strict_response_is_refused_before_it_reaches_a_backend() {
    let services = vec![guard_service("game", InspectionMode::StrictResponse)];
    let error = compile(&services, vec![rule("game", Action::DropConnection)])
        .expect_err("strict_response is unavailable");
    assert!(
        error.to_string().contains("strict_response") && error.to_string().contains("unavailable"),
        "unhelpful error: {error}"
    );
}

#[test]
fn the_capability_matrix_is_exposed_for_the_ui() {
    let observe = Capability::for_backend(
        hydra_domain::BackendKind::Guard,
        Some(InspectionMode::Observe),
    );
    let fast =
        Capability::for_backend(hydra_domain::BackendKind::Guard, Some(InspectionMode::Fast));
    assert!(observe.contains(&Capability::CaptureCompleteness));
    assert!(!observe.contains(&Capability::SynchronousEnforcement));
    assert!(fast.contains(&Capability::SynchronousEnforcement));
    assert!(!fast.contains(&Capability::StreamRegex));
}

#[test]
fn a_service_that_does_not_exist_is_still_refused() {
    let services = vec![guard_service("game", InspectionMode::Fast)];
    assert!(compile(&services, vec![rule("missing", Action::Alert)]).is_err());
}

#[test]
fn the_snapshot_reports_the_backend_it_validated_against() {
    let services = vec![
        guard_service("game", InspectionMode::Fast),
        guard_service_on("web", "lab1", InspectionMode::Shadow),
    ];
    let snapshot = ServiceSnapshot {
        revision: 1,
        services: services.clone(),
    };
    assert!(snapshot.validate().is_ok());
    assert!(compile(&services, vec![rule("web", Action::Alert)]).is_ok());
}

/// A rule whose expression is packet-local and whose action is diagnostic: valid on every backend,
/// so a rejection can only come from the service-scope rule under test.
fn packet_local_rule(service_id: &str) -> Rule {
    let mut rule = rule(service_id, Action::Alert);
    rule.expression = Expression::Predicate {
        field: "network.src_ip".into(),
        op: Comparison::Eq,
        value: FieldValue::String("192.0.2.50".into()),
    };
    rule
}

#[test]
fn a_rule_shared_between_two_guard_services_is_still_accepted() {
    let services = vec![
        guard_service("game", InspectionMode::Fast),
        guard_service("game-two", InspectionMode::Fast),
    ];
    let mut shared = packet_local_rule("game");
    shared.additional_service_ids = vec!["game-two".into()];
    assert!(
        compile(&services, vec![shared]).is_ok(),
        "guard-only shared rules remain expressible"
    );
}

// --- Task 2: DropPacket is Guard-only synchronous enforcement (2026-12-10) ---

#[test]
fn drop_packet_requires_a_synchronous_backend() {
    // Observe advertises no enforcement capability, so a DropPacket rule is refused.
    let observe_service = guard_service("p", InspectionMode::Observe);
    let snapshot = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![rule("p", hydra_domain::Action::DropPacket)],
        },
        &[observe_service],
    );
    assert!(
        snapshot.is_err(),
        "observe cannot synchronously drop packets"
    );
}
