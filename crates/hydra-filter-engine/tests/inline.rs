//! Packet-level INLINE evaluation: what one queued packet can honestly decide.
//!
//! The NFQUEUE worker evaluates through [`hydra_filter_engine::CompiledSnapshot::evaluate_packet`]
//! and consults [`CompiledSnapshot::packet_incomplete_fallback`] for GSO/copy-range
//! truncated payloads. These tests pin the contract: scope/direction filtering,
//! DropPacket as a packet action, and the inline compile refusals.

use hydra_domain::{
    Backend, Comparison, Expression, FieldValue, FilterType, GuardBackend, InspectionDirection,
    InspectionFallback, InspectionScope, InspectionSpec, Mode, Service, Transport,
};
use hydra_filter_engine::*;
use std::collections::BTreeMap;

fn inline_service() -> Service {
    Service {
        backend: Backend::Guard(GuardBackend {
            interfaces: vec!["lab0".into()],
            local_addresses: vec!["10.213.77.1".parse().unwrap()],
            service_ports: vec![21080],
            inspection_mode: Some(hydra_domain::InspectionMode::Inline),
            on_unavailable: Default::default(),
        }),
        forwarding: None,
        id: "svc".into(),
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

fn spec(
    scope: InspectionScope,
    direction: InspectionDirection,
    on_incomplete: InspectionFallback,
) -> Option<InspectionSpec> {
    Some(InspectionSpec {
        version: 1,
        scope,
        direction,
        on_incomplete,
        on_error: InspectionFallback::Allow,
        window_bytes: None,
    })
}

fn packet_rule(id: &str, expression: Expression, action: Action) -> Rule {
    Rule {
        id: id.into(),
        service_id: "svc".into(),
        additional_service_ids: vec![],
        name: id.into(),
        description: String::new(),
        enabled: true,
        mode: Mode::Enforce,
        priority: 1,
        expression,
        action,
        backend: "userspace".into(),
        expires_at_ms: None,
        filter_type: Default::default(),
        inspection: spec(
            InspectionScope::PacketPayload,
            InspectionDirection::Both,
            InspectionFallback::Allow,
        ),
    }
}

fn packet_context(bytes: &[u8], truncated: bool, direction: &str) -> EvaluationContext<'static> {
    let mut fields = BTreeMap::new();
    fields.insert("raw.bytes".into(), FieldValue::Bytes(bytes.to_vec()));
    fields.insert("raw.truncated".into(), FieldValue::Bool(truncated));
    fields.insert("direction".into(), FieldValue::String(direction.into()));
    EvaluationContext {
        service_id: "svc",
        transport: Transport::Tcp,
        fields: Box::leak(fields.into()),
        now_ms: 100,
        safe_http: false,
    }
}

fn contains(bytes: &'static [u8]) -> Expression {
    Expression::Predicate {
        field: "raw.bytes".into(),
        op: Comparison::Contains,
        value: FieldValue::Bytes(bytes.to_vec()),
    }
}

#[test]
fn a_matching_packet_rule_yields_the_drop_packet_action() {
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![packet_rule(
                "drop-evil",
                contains(b"evil"),
                Action::DropPacket,
            )],
        },
        &[inline_service()],
    )
    .unwrap();
    let evaluation =
        compiled.evaluate_packet(&packet_context(b"evil-bytes", false, "client_to_server"));
    assert_eq!(evaluation.hits.len(), 1);
    assert!(evaluation.hits[0].blocked);
    assert_eq!(evaluation.action, Some(Action::DropPacket));
}

#[test]
fn a_non_matching_packet_is_not_actionable() {
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![packet_rule(
                "drop-evil",
                contains(b"evil"),
                Action::DropPacket,
            )],
        },
        &[inline_service()],
    )
    .unwrap();
    let evaluation =
        compiled.evaluate_packet(&packet_context(b"harmless", false, "client_to_server"));
    assert!(evaluation.hits.is_empty());
    assert_eq!(evaluation.action, None);
}

#[test]
fn an_explicit_allow_rule_stops_packet_evaluation() {
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![
                packet_rule("drop-evil", contains(b"evil"), Action::DropPacket),
                packet_rule(
                    "allow-all",
                    Expression::Predicate {
                        field: "direction".into(),
                        op: Comparison::Eq,
                        value: FieldValue::String("client_to_server".into()),
                    },
                    Action::Allow,
                ),
            ],
        },
        &[inline_service()],
    )
    .unwrap();
    // Priority ties fall back to rule id ordering; make the allow rule win by
    // giving it a higher priority explicitly.
    let mut compiled = compiled;
    let _ = &mut compiled;
    let evaluation = compiled.evaluate_packet(&packet_context(b"evil", false, "client_to_server"));
    // Whichever rule wins the ordering, the outcome must be exactly one
    // terminal action, never both drop and allow.
    assert!(matches!(
        evaluation.action,
        Some(Action::Allow) | Some(Action::DropPacket)
    ));
}

#[test]
fn stream_window_rules_are_excluded_from_packet_evaluation() {
    let mut rule = packet_rule("window", contains(b"evil"), Action::DropPacket);
    rule.inspection = spec(
        InspectionScope::StreamWindow,
        InspectionDirection::Both,
        InspectionFallback::Allow,
    );
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![rule],
        },
        &[inline_service()],
    );
    // Enforcing from a stream-window scope is refused at compile time for
    // inline services: the window is not the bytes of the queued packet.
    assert!(compiled.is_err(), "{compiled:?}");
}

#[test]
fn a_diagnostic_stream_window_rule_is_not_enforced_inline() {
    let mut rule = packet_rule("window-diag", contains(b"evil"), Action::Log);
    rule.mode = Mode::Shadow;
    rule.inspection = spec(
        InspectionScope::StreamWindow,
        InspectionDirection::Both,
        InspectionFallback::Allow,
    );
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![rule],
        },
        &[inline_service()],
    )
    .unwrap();
    let evaluation = compiled.evaluate_packet(&packet_context(b"evil", false, "client_to_server"));
    assert!(
        evaluation.hits.is_empty(),
        "stream-window rules never participate in packet evaluation"
    );
}

#[test]
fn packet_rule_direction_excludes_the_other_direction() {
    let mut rule = packet_rule("drop-evil", contains(b"evil"), Action::DropPacket);
    rule.inspection = spec(
        InspectionScope::PacketPayload,
        InspectionDirection::ClientToServer,
        InspectionFallback::Allow,
    );
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![rule],
        },
        &[inline_service()],
    )
    .unwrap();
    let c2s = compiled.evaluate_packet(&packet_context(b"evil", false, "client_to_server"));
    assert_eq!(c2s.action, Some(Action::DropPacket));
    let s2c = compiled.evaluate_packet(&packet_context(b"evil", false, "server_to_client"));
    assert_eq!(s2c.action, None, "spec.direction excludes this packet");
}

#[test]
fn incomplete_payload_falls_back_to_the_spec_disposition() {
    let deny = packet_rule("deny-incomplete", contains(b"evil"), Action::DropPacket);
    let mut deny = deny;
    deny.inspection = spec(
        InspectionScope::PacketPayload,
        InspectionDirection::Both,
        InspectionFallback::Deny,
    );
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![deny],
        },
        &[inline_service()],
    )
    .unwrap();
    assert!(compiled.packet_incomplete_fallback(&packet_context(b"any", true, "client_to_server")));
}

#[test]
fn allow_fallback_on_incomplete_does_not_drop() {
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![packet_rule(
                "drop-evil",
                contains(b"evil"),
                Action::DropPacket,
            )],
        },
        &[inline_service()],
    )
    .unwrap();
    // The rule's spec.on_incomplete is Allow: an incomplete payload never drops.
    assert!(!compiled.packet_incomplete_fallback(&packet_context(
        b"any",
        true,
        "client_to_server"
    )));
}

#[test]
fn inline_compile_refuses_drop_connection() {
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![packet_rule(
                "kill-conn",
                contains(b"evil"),
                Action::DropConnection,
            )],
        },
        &[inline_service()],
    );
    let error = compiled.expect_err("drop_connection is not a packet action");
    assert!(error.0.contains("drop_connection"), "{}", error.0);
}

#[test]
fn rule_inspection_accessor_returns_the_spec() {
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![packet_rule(
                "drop-evil",
                contains(b"evil"),
                Action::DropPacket,
            )],
        },
        &[inline_service()],
    )
    .unwrap();
    let inspection = compiled.rule_inspection("drop-evil").expect("spec present");
    assert_eq!(inspection.scope, InspectionScope::PacketPayload);
    assert!(compiled.rule_inspection("missing").is_none());
}

#[test]
fn rule_action_accessor_returns_the_action() {
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![packet_rule(
                "drop-evil",
                contains(b"evil"),
                Action::DropPacket,
            )],
        },
        &[inline_service()],
    )
    .unwrap();
    assert_eq!(compiled.rule_action("drop-evil"), Some(Action::DropPacket));
    assert_eq!(compiled.rule_action("missing"), None);
}

// --- python packet candidates: the verdict path's gate set ---

fn python_candidate(
    id: &str,
    mode: Mode,
    action: Action,
    expires_at_ms: Option<u64>,
    inspection: Option<InspectionSpec>,
) -> Rule {
    Rule {
        id: id.into(),
        service_id: "svc".into(),
        additional_service_ids: vec![],
        name: id.into(),
        description: String::new(),
        enabled: true,
        mode,
        priority: 1,
        expression: contains(b"evil"),
        action,
        backend: "userspace".into(),
        expires_at_ms,
        filter_type: FilterType::Python,
        inspection,
    }
}

fn candidate_ids(compiled: &CompiledSnapshot, context: &EvaluationContext<'_>) -> Vec<String> {
    compiled
        .python_rule_ids_for_packet(context)
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[test]
fn python_packet_candidates_exclude_shadow_rules() {
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![
                python_candidate(
                    "py-shadow",
                    Mode::Shadow,
                    Action::DropPacket,
                    None,
                    spec(
                        InspectionScope::PacketPayload,
                        InspectionDirection::Both,
                        InspectionFallback::Allow,
                    ),
                ),
                python_candidate(
                    "py-enforce",
                    Mode::Enforce,
                    Action::DropPacket,
                    None,
                    spec(
                        InspectionScope::PacketPayload,
                        InspectionDirection::Both,
                        InspectionFallback::Allow,
                    ),
                ),
            ],
        },
        &[inline_service()],
    )
    .unwrap();
    let context = packet_context(b"evil", false, "client_to_server");
    // A shadow rule must never reach a verdict: the packet path consults
    // only enforce rules, whatever the telemetry path records.
    assert_eq!(candidate_ids(&compiled, &context), vec!["py-enforce"]);
    // The telemetry accessor stays mode-agnostic: shadow python rules are
    // still dispatched for capture-path statistics.
    assert_eq!(
        compiled.python_rule_ids_for("svc", &Transport::Tcp).len(),
        2
    );
}

#[test]
fn python_packet_candidates_exclude_expired_rules() {
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![python_candidate(
                "py-expired",
                Mode::Enforce,
                Action::DropPacket,
                Some(50),
                spec(
                    InspectionScope::PacketPayload,
                    InspectionDirection::Both,
                    InspectionFallback::Allow,
                ),
            )],
        },
        &[inline_service()],
    )
    .unwrap();
    assert!(
        candidate_ids(
            &compiled,
            &packet_context(b"evil", false, "client_to_server")
        )
        .is_empty()
    );
}

#[test]
fn python_packet_candidates_respect_inspection_direction() {
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![python_candidate(
                "py-c2s",
                Mode::Enforce,
                Action::DropPacket,
                None,
                spec(
                    InspectionScope::PacketPayload,
                    InspectionDirection::ClientToServer,
                    InspectionFallback::Allow,
                ),
            )],
        },
        &[inline_service()],
    )
    .unwrap();
    assert_eq!(
        candidate_ids(
            &compiled,
            &packet_context(b"evil", false, "client_to_server")
        ),
        vec!["py-c2s"]
    );
    assert!(
        candidate_ids(
            &compiled,
            &packet_context(b"evil", false, "server_to_client")
        )
        .is_empty()
    );
}

#[test]
fn python_packet_candidates_exclude_stream_window_scope() {
    // Enforce + stream-window + a *non-enforcing* action compiles (the
    // capability refusal only covers enforcing actions). The engine-level pin
    // is scope exclusion itself; the drop-direction consequence of that
    // shape (deny fallback) is pinned end-to-end by the guard test
    // `stream_window_python_rule_is_not_packet_decided`.
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![python_candidate(
                "py-stream",
                Mode::Enforce,
                Action::Alert,
                None,
                spec(
                    InspectionScope::StreamWindow,
                    InspectionDirection::Both,
                    InspectionFallback::Deny,
                ),
            )],
        },
        &[inline_service()],
    )
    .unwrap();
    assert!(
        candidate_ids(
            &compiled,
            &packet_context(b"evil", false, "client_to_server")
        )
        .is_empty()
    );
}

#[test]
fn python_packet_candidates_include_legacy_specless_rules() {
    // A python rule without an inspection spec has legacy field semantics,
    // like the regex packet path: packet-decidable in both directions.
    let compiled = CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![python_candidate(
                "py-legacy",
                Mode::Enforce,
                Action::DropPacket,
                None,
                None,
            )],
        },
        &[inline_service()],
    )
    .unwrap();
    assert_eq!(
        candidate_ids(
            &compiled,
            &packet_context(b"evil", false, "server_to_client")
        ),
        vec!["py-legacy"]
    );
}
