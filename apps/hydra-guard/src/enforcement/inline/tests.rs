//! Task 6 tests: INLINE engine, queue parser, selector plan and lifecycle.
//!
//! Every test here runs without root, nft or a kernel queue: the engine is
//! exercised through the fake backend, the selector plan through its
//! deterministic JSON output, and the lifecycle through its injected factory.

use super::backend::fake::FakeBackend;
use super::backend::{InlineBackend, InlineVerdict, QueueFacts};
use super::lifecycle::InlineLifecycle;
use super::queue::{ParseError, QueuedPacket, parse_envelope};
use super::ruleset::{SelectorPlan, plan_batch, remove_batch};
use super::{InlineEngine, InlineEngineConfig, InlineScope};
use crate::config::{InlineConfig, scope::ScopeService};
use crate::flows::Transport;
use hydra_domain::{
    Backend, Comparison, Expression, FieldValue, GuardBackend, InspectionDirection,
    InspectionFallback, InspectionMode, InspectionScope, InspectionSpec, Mode, Rule, RuleSnapshot,
};
use std::sync::Arc;

fn inline_scope() -> InlineScope {
    InlineScope {
        service_id: "svc".into(),
        transport: Transport::Tcp,
        local: "10.213.77.1".parse().unwrap(),
        ports: vec![21080],
    }
}

fn inline_config() -> InlineConfig {
    InlineConfig {
        enabled: true,
        ..InlineConfig::default()
    }
}

fn scope_service(mode: InspectionMode) -> ScopeService {
    ScopeService {
        service_id: "svc".into(),
        transport: Transport::Tcp,
        interface: "lab0".into(),
        local_address: "10.213.77.1".parse().unwrap(),
        ports: vec![21080],
        inspection_mode: mode,
    }
}

/// A drop rule over raw packet bytes for the inline scope, with the given
/// completeness fallback.
fn drop_rule(on_incomplete: InspectionFallback) -> Rule {
    Rule {
        id: "drop-flag".into(),
        service_id: "svc".into(),
        additional_service_ids: vec![],
        name: "drop flag".into(),
        description: String::new(),
        enabled: true,
        mode: Mode::Enforce,
        priority: 1,
        expression: Expression::Predicate {
            field: "raw.bytes".into(),
            op: Comparison::Contains,
            value: FieldValue::Bytes(b"EVILPATTERN".to_vec()),
        },
        action: hydra_domain::Action::DropPacket,
        backend: "userspace".into(),
        expires_at_ms: None,
        filter_type: Default::default(),
        inspection: Some(InspectionSpec {
            version: 1,
            scope: InspectionScope::PacketPayload,
            direction: InspectionDirection::Both,
            on_incomplete,
            on_error: InspectionFallback::Allow,
            window_bytes: None,
        }),
    }
}

fn compile_rules(rules: Vec<Rule>) -> Arc<hydra_filter_engine::CompiledSnapshot> {
    let snapshot = RuleSnapshot { revision: 1, rules };
    let service = hydra_domain::Service {
        backend: Backend::Guard(GuardBackend {
            interfaces: vec!["lab0".into()],
            local_addresses: vec!["10.213.77.1".parse().unwrap()],
            service_ports: vec![21080],
            inspection_mode: Some(InspectionMode::Inline),
            on_unavailable: Default::default(),
        }),
        id: "svc".into(),
        transport: hydra_domain::Transport::Tcp,
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: true,
    };
    Arc::new(
        hydra_filter_engine::CompiledSnapshot::compile(snapshot, &[service])
            .expect("inline rules compile"),
    )
}

fn engine_with(
    backend: FakeBackend,
    rules: Option<Arc<hydra_filter_engine::CompiledSnapshot>>,
) -> InlineEngine {
    InlineEngine::new(
        Box::new(backend),
        rules.map(|snapshot| {
            let coordinator = crate::inspection::rules::RuleCoordinator::new();
            coordinator.apply_for_test(snapshot);
            Arc::new(coordinator)
        }),
        vec![inline_scope()],
        InlineEngineConfig::from_config(&inline_config()),
    )
}

/// A minimal IPv4 TCP packet addressed to the scope's local endpoint.
fn tcp_packet(payload: &[u8], truncated: bool, to_local: bool) -> QueuedPacket {
    let mut skb = Vec::new();
    // IPv4 header: 20 bytes, protocol 6.
    let total_len = 20 + 20 + payload.len();
    skb.push(0x45);
    skb.push(0);
    skb.extend_from_slice(&(total_len as u16).to_be_bytes());
    skb.extend_from_slice(&[0, 0, 0, 0, 64, 6, 0, 0]);
    let (src, dst) = if to_local {
        ("10.213.77.9", "10.213.77.1")
    } else {
        ("10.213.77.1", "10.213.77.9")
    };
    for part in src.split('.') {
        skb.push(part.parse().unwrap());
    }
    for part in dst.split('.') {
        skb.push(part.parse().unwrap());
    }
    // TCP header: 20 bytes (data offset 5), ports 55555 -> 21080.
    skb.extend_from_slice(&55555u16.to_be_bytes());
    skb.extend_from_slice(&21080u16.to_be_bytes());
    skb.extend_from_slice(&[0, 0, 0, 0]); // seq
    skb.extend_from_slice(&[0, 0, 0, 0]); // ack
    skb.extend_from_slice(&[0x50, 0x02]); // data offset 5, SYN
    skb.extend_from_slice(&[200, 0]); // window
    skb.extend_from_slice(&[0, 0]); // checksum
    skb.extend_from_slice(&[0, 0]); // urgent
    skb.extend_from_slice(payload);
    let original_len = if truncated {
        total_len as u32 + 512
    } else {
        total_len as u32
    };
    QueuedPacket {
        ticket: 7,
        // Primary (client-to-service) queue; `inline.queue_start` default.
        queue_num: 100,
        skb,
        original_len,
        gso: false,
    }
}

/// A service-to-client packet as the reply-direction selectors queue it:
/// the source is the service endpoint and it arrives on the reply queue.
/// The nft rule already scoped it, so the envelope addresses may be
/// anything (here the container's bridge address).
fn reply_packet(payload: &[u8]) -> QueuedPacket {
    let mut packet = tcp_packet(payload, false, false);
    packet.queue_num = 101;
    packet
}

fn verdicts(backend: &FakeBackend) -> Vec<(u32, InlineVerdict)> {
    backend.state.lock().unwrap().verdicts.clone()
}

// --- (a) selector plan: prerouting (pre-DNAT) + output, two directions ---

#[test]
fn a_selector_plan_queues_prerouting_and_output_with_two_direction_queues() {
    let plan = SelectorPlan::build(&[inline_scope()], 100, "inst1");
    assert_eq!(plan.required_chains(), vec!["prerouting", "output"]);
    assert_eq!(plan.reply_queue_num, 101);
    let batch = plan_batch(&plan);
    // One client-to-service, one conntrack-reply, one local service-reply rule.
    let rules: Vec<&serde_json::Value> = batch["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|op| op.get("add").and_then(|a| a.get("rule")).is_some())
        .collect();
    assert_eq!(rules.len(), 3, "{batch:#?}");
    let queue_num = |rule: &serde_json::Value| {
        rule["add"]["rule"]["expr"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["queue"]["num"]
            .clone()
    };
    for rule in &rules {
        assert_eq!(
            rule["add"]["rule"]["expr"]
                .as_array()
                .unwrap()
                .last()
                .unwrap()["queue"]["flags"],
            serde_json::json!(["bypass"]),
            "{rule:#?}"
        );
    }
    // Direction attribution by queue identity: client-to-service on the
    // primary queue, both reply-direction rules on the reply queue.
    assert_eq!(queue_num(rules[0]), 100);
    assert_eq!(queue_num(rules[1]), 101);
    assert_eq!(queue_num(rules[2]), 101);
    // The prerouting chain is pre-DNAT: before Docker's dstnat (-100) and
    // after conntrack (-200); output stays below the standard filter hooks.
    let chains: Vec<&serde_json::Value> = batch["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|op| op.get("add").and_then(|a| a.get("chain")).is_some())
        .collect();
    let priority = |name: &str| {
        chains
            .iter()
            .find(|c| c["add"]["chain"]["name"] == name)
            .expect("chain present")["add"]["chain"]["prio"]
            .as_i64()
            .unwrap()
    };
    assert_eq!(priority("prerouting"), -110);
    assert_eq!(priority("output"), 10);
    // The reply rule keys on conntrack, not on any container address. nft
    // JSON encodes the original-tuple port as `{"key": "proto-dst", "dir":
    // "original"}` — the CLI spelling `ct original proto-dst` is rejected by
    // the JSON parser (nftables 1.0.9). `ct status` is a *bitmask*: a JSON
    // `op ==` against `dnat` compiles to an equality test on the whole status
    // word and never matches a live connection, so the rule must use the
    // bitwise AND-then-equal form (`ct status & dnat == dnat`); verified
    // live with per-rule counters (equality 0 hits, bitmask 3/3).
    let reply = &rules[1];
    let reply_text = serde_json::to_string(reply).unwrap();
    assert!(
        reply_text.contains(r#""left":{"&":[{"ct":{"key":"status"}},"dnat"]}"#),
        "reply rule must use the ct status bitmask form: {reply_text}"
    );
    assert!(
        !reply_text.contains(r#""left":{"ct":{"key":"status"}}"#),
        "plain equality on the ct status bitmask never matches: {reply_text}"
    );
    assert!(reply_text.contains("\"reply\""), "{reply:#?}");
    assert!(reply_text.contains("proto-dst"), "{reply:#?}");
    // The table is the owned one and nothing else.
    assert_eq!(plan.table_name(), "hydra_inline_inst1");
    assert!(
        remove_batch("inst1")["nftables"][0]["delete"]["table"]["name"]
            .as_str()
            .unwrap()
            .starts_with("hydra_inline_")
    );
}

#[test]
fn a_selector_plan_scope_matches_a_docker_published_service() {
    // The operator configures exactly what docker -p publishes: the host
    // address and the published port. No container knowledge anywhere.
    let mut scope = inline_scope();
    scope.local = "10.58.57.1".parse().unwrap();
    scope.ports = vec![49374];
    let plan = SelectorPlan::build(&[scope], 100, "inst1");
    let batch = plan_batch(&plan);
    let text = serde_json::to_string(&batch).unwrap();
    assert!(text.contains("10.58.57.1"));
    assert!(text.contains("49374"));
    // No container address and no forward/input chain appears.
    assert!(!text.contains("\"forward\""));
    assert!(!text.contains("\"input\""));
}

// --- (b) matching payload -> drop, exactly one verdict per ticket ---

#[test]
fn b_matching_payload_drops_with_one_verdict_per_ticket() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(
        backend.clone(),
        Some(compile_rules(vec![drop_rule(InspectionFallback::Allow)])),
    );
    let verdict = engine.process_packet(tcp_packet(b"has EVILPATTERN inside", false, true));
    assert_eq!(verdict, InlineVerdict::Drop);
    let verdicts = verdicts(&backend);
    assert_eq!(verdicts, vec![(7, InlineVerdict::Drop)]);
    let counters = engine.counters().snapshot();
    assert_eq!(counters["dropped"], 1);
    assert_eq!(counters["submitted"], 1);
    assert_eq!(counters["received"], 1);
}

// --- (c) non-matching payload -> accept ---

#[test]
fn c_non_matching_payload_accepts() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(
        backend.clone(),
        Some(compile_rules(vec![drop_rule(InspectionFallback::Allow)])),
    );
    let verdict = engine.process_packet(tcp_packet(b"harmless bytes", false, true));
    assert_eq!(verdict, InlineVerdict::Accept);
    assert_eq!(verdicts(&backend), vec![(7, InlineVerdict::Accept)]);
}

// --- (d) engine rules unavailable -> accept + unavailable_allow ---

#[test]
fn d_without_applied_rules_fails_open_with_counter() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(backend.clone(), None);
    let verdict = engine.process_packet(tcp_packet(b"anything EVILPATTERN", false, true));
    assert_eq!(verdict, InlineVerdict::Accept);
    let counters = engine.counters().snapshot();
    assert_eq!(counters["unavailable_allow"], 1);
    assert_eq!(counters["dropped"], 0);
}

// --- (e) admission full -> immediate fail-open disposition ---

#[test]
fn e_oversized_payload_releases_without_evaluation() {
    let backend = FakeBackend::new();
    // A 32-byte payload budget: the synthetic packet's 51 bytes exceed it.
    let config = InlineEngineConfig {
        queue_num: 100,
        reply_queue_num: 101,
        payload_budget_bytes: 32,
    };
    let mut engine = InlineEngine::new(
        Box::new(backend.clone()),
        None,
        vec![inline_scope()],
        config,
    );
    let verdict = engine.process_packet(tcp_packet(b"EVILPATTERN", false, true));
    assert_eq!(verdict, InlineVerdict::Accept);
    let counters = engine.counters().snapshot();
    assert_eq!(counters["admission_full"], 1);
    assert_eq!(counters["received"], 1);
    // No verdict path ran: the fail-open release is the whole disposition.
    assert_eq!(counters["submitted"], 1);
}

// --- (f) on_incomplete=deny + truncated payload -> drop ---

#[test]
fn f_truncated_payload_follows_on_incomplete_deny() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(
        backend.clone(),
        Some(compile_rules(vec![drop_rule(InspectionFallback::Deny)])),
    );
    // Truncated (original_len exceeds skb) and GSO variants both deny.
    let truncated = tcp_packet(b"EVILPATTERN", true, true);
    let gso = QueuedPacket {
        ticket: 9,
        queue_num: 100,
        skb: tcp_packet(b"anything", false, true).skb,
        original_len: 10_000,
        gso: true,
    };
    for packet in [truncated, gso] {
        let verdict = engine.process_packet(packet);
        assert_eq!(verdict, InlineVerdict::Drop);
    }
    let counters = engine.counters().snapshot();
    assert_eq!(counters["incomplete_deny"], 2);
}

#[test]
fn f_truncated_payload_with_allow_fallback_accepts() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(
        backend.clone(),
        Some(compile_rules(vec![drop_rule(InspectionFallback::Allow)])),
    );
    let verdict = engine.process_packet(tcp_packet(b"EVILPATTERN", true, true));
    assert_eq!(verdict, InlineVerdict::Accept);
    assert_eq!(engine.counters().snapshot()["incomplete_allow"], 1);
}

// --- (g) lifecycle: update installs, empty update removes, idempotent ---

#[test]
fn g_lifecycle_refuses_more_than_one_inline_scope() {
    let backend = FakeBackend::new();
    let lifecycle = InlineLifecycle::with_factory(
        "inst1",
        inline_config(),
        Box::new({
            let backend = backend.clone();
            move || Box::new(backend.clone()) as Box<dyn InlineBackend>
        }),
    );
    let mut second = inline_scope();
    second.service_id = "svc2".into();
    let error = lifecycle
        .update(&[inline_scope(), second])
        .expect_err("reply-direction attribution needs exactly one scope");
    assert_eq!(error.code, "too_many_inline_scopes");
    // Nothing was installed: the refusal precedes any backend touch.
    assert!(backend.state.lock().unwrap().installed_plans.is_empty());
}

#[test]
fn g_lifecycle_install_teardown_and_idempotent_remove() {
    let backend = FakeBackend::with_facts(QueueFacts {
        queue_num: 100,
        reply_queue_num: 101,
        bound: true,
        queue_max_len: 128,
        copy_range_bytes: 4096,
    });
    let lifecycle = InlineLifecycle::with_factory(
        "inst1",
        inline_config(),
        Box::new({
            let backend = backend.clone();
            move || Box::new(backend.clone()) as Box<dyn InlineBackend>
        }),
    );
    // Install one scope.
    let facts = lifecycle.update(&[inline_scope()]).expect("install");
    assert!(facts.bound);
    assert_eq!(backend.state.lock().unwrap().installed_plans.len(), 1);
    // Deactivate: remove_all ran, plans cleared.
    lifecycle.deactivate();
    let state = backend.state.lock().unwrap();
    assert_eq!(state.removed, 1);
    assert!(state.installed_plans.is_empty());
    drop(state);
    // Idempotent: deactivating again neither errors nor double-counts beyond
    // the best-effort remove (the fake still counts, but update/teardown is
    // also safe to repeat through update with an empty plan).
    lifecycle.deactivate();
    // Empty update is a no-op install and a valid post-teardown state.
    lifecycle.update(&[]).expect("empty update");
    assert!(backend.state.lock().unwrap().installed_plans.is_empty());
}

#[test]
fn g_scope_selection_only_takes_inline_services() {
    let services = vec![
        scope_service(InspectionMode::Observe),
        scope_service(InspectionMode::Inline),
    ];
    let scopes = InlineScope::from_plan(&services);
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].service_id, "svc");
    assert_eq!(scopes[0].ports, vec![21080]);
}

// --- (h) compile refusals for inline-hostile rules ---

#[test]
fn h_inline_service_refuses_drop_connection_rule() {
    let mut rule = drop_rule(InspectionFallback::Allow);
    rule.action = hydra_domain::Action::DropConnection;
    let service = hydra_domain::Service {
        backend: Backend::Guard(GuardBackend {
            interfaces: vec!["lab0".into()],
            local_addresses: vec!["10.213.77.1".parse().unwrap()],
            service_ports: vec![21080],
            inspection_mode: Some(InspectionMode::Inline),
            on_unavailable: Default::default(),
        }),
        id: "svc".into(),
        transport: hydra_domain::Transport::Tcp,
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: true,
    };
    let compiled = hydra_filter_engine::CompiledSnapshot::compile(
        RuleSnapshot {
            revision: 1,
            rules: vec![rule],
        },
        &[service],
    );
    assert!(compiled.is_err(), "drop_connection must be refused inline");
}

// --- queue parser ---

#[test]
fn queue_parser_extracts_tcp_payload_and_direction() {
    let packet = tcp_packet(b"payload!", false, true);
    let envelope = parse_envelope(&packet.skb).unwrap();
    assert_eq!(envelope.transport_kind, "tcp");
    assert_eq!(envelope.dst_port, 21080);
    assert_eq!(envelope.payload_bytes(), b"payload!");
    assert!(!envelope.incomplete);
}

#[test]
fn queue_parser_refuses_non_first_fragment() {
    let mut packet = tcp_packet(b"x", false, true);
    // Set fragment offset != 0 in the IPv4 header.
    packet.skb[6] = 0x20;
    packet.skb[7] = 0x01;
    assert!(matches!(
        parse_envelope(&packet.skb),
        Err(ParseError::NonFirstFragment)
    ));
}

#[test]
fn queue_parser_refuses_truncated_headers() {
    let packet = tcp_packet(b"payload", false, true);
    for cut in [0usize, 10, 19, 30, 35, 39] {
        assert!(
            parse_envelope(&packet.skb[..cut]).is_err(),
            "cut at {cut} must not parse"
        );
    }
}

#[test]
fn queue_parser_marks_more_fragments_incomplete() {
    let mut packet = tcp_packet(b"part", false, true);
    packet.skb[6] = 0x20; // MF set, offset 0
    let envelope = parse_envelope(&packet.skb).unwrap();
    assert!(envelope.incomplete);
}

// --- scope miss ---

#[test]
fn out_of_scope_traffic_is_accepted_with_counter() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(
        backend.clone(),
        Some(compile_rules(vec![drop_rule(InspectionFallback::Allow)])),
    );
    // Destination is not the service endpoint: scope miss, accept.
    let mut packet = tcp_packet(b"EVILPATTERN", false, true);
    packet.skb[19] = 200; // dst 10.213.77.200
    let verdict = engine.process_packet(packet);
    assert_eq!(verdict, InlineVerdict::Accept);
    assert_eq!(engine.counters().snapshot()["scope_miss"], 1);
    let _ = backend;
}

// --- direction attribution by queue identity ---

#[test]
fn reply_queue_packet_is_attributed_without_address_matching() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(
        backend.clone(),
        Some(compile_rules(vec![drop_rule(InspectionFallback::Allow)])),
    );
    // A docker container's reply: its source is the container's bridge
    // address, which no configured scope contains. The nft reply selector
    // already scoped the packet, so the engine must evaluate it for the
    // single active scope instead of dropping it as a scope miss.
    let verdict = engine.process_packet(reply_packet(b"EVILPATTERN response"));
    assert_eq!(verdict, InlineVerdict::Drop);
    assert_eq!(engine.counters().snapshot()["scope_miss"], 0);
}

#[test]
fn reply_queue_packet_with_multiple_scopes_is_a_scope_miss() {
    // Defence in depth: without the single-scope activation invariant the
    // engine must still never guess a scope for reply-direction packets.
    let backend = FakeBackend::new();
    let mut second = inline_scope();
    second.service_id = "svc2".into();
    let mut engine = InlineEngine::new(
        Box::new(backend.clone()),
        None,
        vec![inline_scope(), second],
        InlineEngineConfig::from_config(&inline_config()),
    );
    let verdict = engine.process_packet(reply_packet(b"EVILPATTERN"));
    assert_eq!(verdict, InlineVerdict::Accept);
    assert_eq!(engine.counters().snapshot()["scope_miss"], 1);
}

/// Guard against accidental double-submission through the fake: exactly one
/// verdict entry per received ticket.
#[test]
fn every_received_ticket_is_verdicted_exactly_once() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(
        backend.clone(),
        Some(compile_rules(vec![drop_rule(InspectionFallback::Allow)])),
    );
    for ticket in 1..=10u32 {
        let mut packet = tcp_packet(b"EVILPATTERN", false, true);
        packet.ticket = ticket;
        engine.process_packet(packet);
    }
    let verdicts = verdicts(&backend);
    assert_eq!(verdicts.len(), 10);
    let mut tickets: Vec<u32> = verdicts.iter().map(|(t, _)| *t).collect();
    tickets.sort_unstable();
    tickets.dedup();
    assert_eq!(tickets.len(), 10, "no ticket may be verdicted twice");
}

// --- live UDP regression probe (temporary) ---
fn udp_skb(dst_ip: &str, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut skb = Vec::new();
    let total_len = 20 + 8 + payload.len();
    skb.push(0x45);
    skb.push(0);
    skb.extend_from_slice(&(total_len as u16).to_be_bytes());
    skb.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
    for part in "172.17.0.5".split('.') {
        skb.push(part.parse().unwrap());
    }
    for part in dst_ip.split('.') {
        skb.push(part.parse().unwrap());
    }
    skb.extend_from_slice(&src_port.to_be_bytes());
    skb.extend_from_slice(&dst_port.to_be_bytes());
    skb.extend_from_slice(&(8 + payload.len() as u16).to_be_bytes());
    skb.extend_from_slice(&[0, 0]); // checksum
    skb.extend_from_slice(payload);
    skb
}

fn udp_rule() -> Rule {
    Rule {
        id: "drop-marker-udp".into(),
        service_id: "svc".into(),
        additional_service_ids: vec![],
        name: "drop marker udp".into(),
        description: String::new(),
        enabled: true,
        mode: Mode::Enforce,
        priority: 1,
        expression: Expression::Predicate {
            field: "raw.bytes".into(),
            op: Comparison::Regex,
            value: FieldValue::String("DROPMARKER[0-9]+".into()),
        },
        action: hydra_domain::Action::DropPacket,
        backend: "userspace".into(),
        expires_at_ms: None,
        filter_type: Default::default(),
        inspection: Some(InspectionSpec {
            version: 1,
            scope: InspectionScope::PacketPayload,
            direction: InspectionDirection::Both,
            on_incomplete: InspectionFallback::Deny,
            on_error: InspectionFallback::Allow,
            window_bytes: None,
        }),
    }
}

fn udp_engine() -> InlineEngine {
    udp_engine_with(vec![udp_rule()]).0
}

fn udp_engine_with(
    rules: Vec<Rule>,
) -> (
    InlineEngine,
    std::sync::Arc<crate::inspection::rules::RuleCoordinator>,
) {
    let snapshot = RuleSnapshot { revision: 1, rules };
    let service = hydra_domain::Service {
        backend: Backend::Guard(GuardBackend {
            interfaces: vec!["ens18".into()],
            local_addresses: vec!["10.58.57.1".parse().unwrap()],
            service_ports: vec![49422, 49423],
            inspection_mode: Some(InspectionMode::Inline),
            on_unavailable: Default::default(),
        }),
        id: "svc".into(),
        transport: hydra_domain::Transport::Udp,
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: true,
    };
    let compiled = Arc::new(
        hydra_filter_engine::CompiledSnapshot::compile(snapshot, &[service])
            .expect("udp rules compile"),
    );
    let coordinator = std::sync::Arc::new(crate::inspection::rules::RuleCoordinator::new());
    coordinator.apply_for_test(compiled);
    let engine = InlineEngine::new(
        Box::new(FakeBackend::new()),
        Some(Arc::clone(&coordinator)),
        vec![InlineScope {
            service_id: "svc".into(),
            transport: Transport::Udp,
            local: "10.58.57.1".parse().unwrap(),
            ports: vec![49422, 49423],
        }],
        InlineEngineConfig::from_config(&inline_config()),
    );
    (engine, coordinator)
}

#[test]
fn probe_udp_c2s_marker_dropped() {
    let mut engine = udp_engine();
    let payload = b"py DROPMARKER555\n";
    let packet = QueuedPacket {
        ticket: 1,
        queue_num: 100,
        skb: udp_skb("10.58.57.1", 34567, 49422, payload),
        original_len: (20 + 8 + payload.len()) as u32,
        gso: false,
    };
    assert_eq!(engine.process_packet(packet), InlineVerdict::Drop);
    let counters = engine.counters().snapshot();
    assert_eq!(counters["incomplete_deny"], 0);
    assert_eq!(counters["dropped"], 1);
}

#[test]
fn probe_udp_s2c_marker_dropped() {
    let mut engine = udp_engine();
    // Reply-direction: container 172.17.0.5:49423 -> client 10.58.57.0:34567,
    // queued on the reply queue (queue identity decides the direction). The
    // length must match the skb exactly: a shorter-than-claimed packet is
    // typed incomplete and would take the on_incomplete path instead of the
    // regex deciding (review finding on the v6 delivery).
    let payload = b"DROPMARKER888-iso-mark-1\n";
    let packet = QueuedPacket {
        ticket: 2,
        queue_num: 101,
        skb: udp_skb("10.58.57.0", 49423, 34567, payload),
        original_len: (20 + 8 + payload.len()) as u32,
        gso: false,
    };
    assert_eq!(engine.process_packet(packet), InlineVerdict::Drop);
    let counters = engine.counters().snapshot();
    assert_eq!(
        counters["incomplete_deny"], 0,
        "must drop via the regex, not on_incomplete"
    );
    assert_eq!(counters["dropped"], 1);
}

#[test]
fn python_rule_governs_udp_datagrams_with_deny_fallback() {
    // The verdict path is transport-generic: a python rule attached to a UDP
    // service decides datagrams exactly like TCP packets. With no pool the
    // Unknown folds into the rule's own disposition, proving the python rule
    // (not the regex engine, not the incomplete path) governed the datagram.
    let (mut engine, coordinator) = udp_engine_with(vec![python_rule(
        "py-udp",
        1,
        hydra_domain::Action::DropPacket,
        InspectionFallback::Deny,
    )]);
    let payload = b"any datagram payload\n";
    let packet = QueuedPacket {
        ticket: 3,
        queue_num: 100,
        skb: udp_skb("10.58.57.1", 34567, 49422, payload),
        original_len: (20 + 8 + payload.len()) as u32,
        gso: false,
    };
    assert_eq!(engine.process_packet(packet), InlineVerdict::Drop);
    let counters = engine.counters().snapshot();
    assert_eq!(counters["dropped"], 1);
    assert_eq!(counters["incomplete_deny"], 0);
    assert_eq!(counters["checker_fail_deny"], 1);
    assert_eq!(
        coordinator.stats().to_maps().1.get("py-udp:no_pool"),
        Some(&1)
    );
}

#[test]
fn python_rule_governs_udp_datagrams_with_allow_fallback() {
    let (mut engine, coordinator) = udp_engine_with(vec![python_rule(
        "py-udp",
        1,
        hydra_domain::Action::DropPacket,
        InspectionFallback::Allow,
    )]);
    let payload = b"any datagram payload\n";
    let packet = QueuedPacket {
        ticket: 4,
        queue_num: 100,
        skb: udp_skb("10.58.57.1", 34567, 49422, payload),
        original_len: (20 + 8 + payload.len()) as u32,
        gso: false,
    };
    assert_eq!(engine.process_packet(packet), InlineVerdict::Accept);
    let counters = engine.counters().snapshot();
    assert_eq!(counters["accepted"], 1);
    assert_eq!(counters["dropped"], 0);
    assert_eq!(counters["checker_fail_allow"], 1);
    assert_eq!(
        coordinator.stats().to_maps().1.get("py-udp:no_pool"),
        Some(&1)
    );
}

// --- IPv6: selector rendering and engine verdicts must be family-agnostic ---

/// A minimal IPv6 UDP packet (40-byte fixed header + 8-byte UDP header).
fn udp6_skb(dst_ip: &str, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut skb = Vec::new();
    let payload_len = 8 + payload.len();
    skb.extend_from_slice(&[0x60, 0, 0, 0]); // version 6, no flow label
    skb.extend_from_slice(&(payload_len as u16).to_be_bytes());
    skb.push(17); // next header: UDP
    skb.push(64); // hop limit
    let src: std::net::Ipv6Addr = "2001:db8::20".parse().unwrap();
    let dst: std::net::Ipv6Addr = dst_ip.parse().unwrap();
    skb.extend_from_slice(&src.octets());
    skb.extend_from_slice(&dst.octets());
    skb.extend_from_slice(&src_port.to_be_bytes());
    skb.extend_from_slice(&dst_port.to_be_bytes());
    skb.extend_from_slice(&(payload_len as u16).to_be_bytes());
    skb.extend_from_slice(&[0, 0]); // checksum (engine does not verify)
    skb.extend_from_slice(payload);
    skb
}

fn udp6_engine(local: &str) -> InlineEngine {
    let snapshot = RuleSnapshot {
        revision: 1,
        rules: vec![udp_rule()],
    };
    let service = hydra_domain::Service {
        backend: Backend::Guard(GuardBackend {
            interfaces: vec!["ens18".into()],
            local_addresses: vec![local.parse().unwrap()],
            service_ports: vec![49422, 49423],
            inspection_mode: Some(InspectionMode::Inline),
            on_unavailable: Default::default(),
        }),
        id: "svc".into(),
        transport: hydra_domain::Transport::Udp,
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: true,
    };
    let compiled = Arc::new(
        hydra_filter_engine::CompiledSnapshot::compile(snapshot, &[service])
            .expect("udp rules compile"),
    );
    let coordinator = crate::inspection::rules::RuleCoordinator::new();
    coordinator.apply_for_test(compiled);
    InlineEngine::new(
        Box::new(FakeBackend::new()),
        Some(Arc::new(coordinator)),
        vec![InlineScope {
            service_id: "svc".into(),
            transport: Transport::Udp,
            local: local.parse().unwrap(),
            ports: vec![49422, 49423],
        }],
        InlineEngineConfig::from_config(&inline_config()),
    )
}

#[test]
fn ipv6_scope_renders_ip6_payload_selectors_in_both_chains() {
    let scopes = vec![InlineScope {
        service_id: "svc6".into(),
        transport: Transport::Udp,
        local: "fd00::10".parse().unwrap(),
        ports: vec![49422, 49423],
    }];
    let plan = SelectorPlan::build(&scopes, 100, "inst6");
    let batch = plan_batch(&plan);
    let rules: Vec<&serde_json::Value> = batch["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|op| op.get("add").and_then(|a| a.get("rule")).is_some())
        .collect();
    let prerouting = rules
        .iter()
        .find(|r| r["add"]["rule"]["chain"] == "prerouting")
        .expect("prerouting selector");
    let text = serde_json::to_string(prerouting).unwrap();
    assert!(text.contains(r#""protocol":"ip6""#), "{text}");
    assert!(text.contains(r#""field":"daddr""#), "{text}");
    let output = rules
        .iter()
        .find(|r| r["add"]["rule"]["chain"] == "output")
        .expect("output selector");
    let text = serde_json::to_string(output).unwrap();
    assert!(text.contains(r#""protocol":"ip6""#), "{text}");
    assert!(text.contains(r#""field":"saddr""#), "{text}");
    // The conntrack reply rule stays family-agnostic (no ip/ip6 payload match).
    let reply = rules
        .iter()
        .find(|r| {
            serde_json::to_string(r)
                .unwrap()
                .contains("reply-direction")
        })
        .expect("reply selector");
    let text = serde_json::to_string(reply).unwrap();
    assert!(!text.contains(r#""protocol":"ip6""#), "{text}");
    assert!(text.contains("proto-dst"), "{text}");
}

#[test]
fn probe_udp6_c2s_marker_dropped() {
    let mut engine = udp6_engine("fd00::10");
    let payload = b"py DROPMARKER555\n";
    let packet = QueuedPacket {
        ticket: 1,
        queue_num: 100,
        skb: udp6_skb("fd00::10", 34567, 49422, payload),
        original_len: (40 + 8 + payload.len()) as u32,
        gso: false,
    };
    assert_eq!(engine.process_packet(packet), InlineVerdict::Drop);
    let counters = engine.counters().snapshot();
    assert_eq!(counters["incomplete_deny"], 0);
    assert_eq!(counters["dropped"], 1);
}

#[test]
fn probe_udp6_s2c_marker_dropped() {
    let mut engine = udp6_engine("fd00::10");
    // Reply-direction on queue identity: the envelope's addresses are the
    // service and the client, attributed without address matching. Exact
    // lengths so the regex decides, not the incomplete path.
    let payload = b"DROPMARKER888-iso-mark-1\n";
    let packet = QueuedPacket {
        ticket: 2,
        queue_num: 101,
        skb: udp6_skb("2001:db8::20", 49423, 34567, payload),
        original_len: (40 + 8 + payload.len()) as u32,
        gso: false,
    };
    assert_eq!(engine.process_packet(packet), InlineVerdict::Drop);
    let counters = engine.counters().snapshot();
    assert_eq!(
        counters["incomplete_deny"], 0,
        "must drop via the regex, not on_incomplete"
    );
    assert_eq!(counters["dropped"], 1);
}

// --- Python-decided inline drop (held verdict) ---
//
// Python rules are skipped by the pure engine; the INLINE path consults the
// bounded checker pool for them. A checker Match maps onto the rule's action,
// a NoMatch continues, and any Unknown (timeout, no program, no pool, spawn
// failure) applies the rule's `inspection.on_error` disposition and is always
// counted: `checker_fail_allow` / `checker_fail_deny` — a fail-open is never
// silent.

const PYMARKER: &[u8] = b"PYMARKER-777";

fn flag_program() -> &'static str {
    "def raw_filter(p): return 'drop' if b'PYMARKER-777' in p.data else 'accept'"
}

fn slow_program() -> &'static str {
    "import time\ndef raw_filter(p):\n    time.sleep(1)\n    return 'accept'\n"
}

/// A python rule for the inline scope. The expression is never evaluated by
/// the pure engine; it only has to compile.
fn python_rule(
    id: &str,
    priority: u32,
    action: hydra_domain::Action,
    on_error: InspectionFallback,
) -> Rule {
    Rule {
        id: id.into(),
        service_id: "svc".into(),
        additional_service_ids: vec![],
        name: "python rule".into(),
        description: String::new(),
        enabled: true,
        mode: Mode::Enforce,
        priority,
        expression: Expression::Predicate {
            field: "raw.bytes".into(),
            op: Comparison::Contains,
            value: FieldValue::Bytes(PYMARKER.to_vec()),
        },
        action,
        backend: "userspace".into(),
        expires_at_ms: None,
        filter_type: hydra_domain::FilterType::Python,
        inspection: Some(InspectionSpec {
            version: 1,
            scope: InspectionScope::PacketPayload,
            direction: InspectionDirection::Both,
            on_incomplete: InspectionFallback::Allow,
            on_error,
            window_bytes: None,
        }),
    }
}

/// An allow rule whose predicate matches the marker, mirroring `drop_rule`.
fn allow_rule() -> Rule {
    let mut rule = drop_rule(InspectionFallback::Allow);
    rule.id = "allow-flag".into();
    rule.action = hydra_domain::Action::Allow;
    if let Expression::Predicate { value, .. } = &mut rule.expression {
        *value = FieldValue::Bytes(PYMARKER.to_vec());
    }
    rule
}

/// Everything a pool-backed python test must keep alive and clean up: the
/// engine, the coordinator (for stats assertions) and the runtime keeper.
type PyFixture = (
    InlineEngine,
    Arc<crate::inspection::rules::RuleCoordinator>,
    std::sync::mpsc::Sender<()>,
    std::path::PathBuf,
);

/// An engine over the given rules with an attached checker pool whose runtime
/// handle is captured inside a live multi-thread runtime — the production
/// shape (the app's runtime lives for the whole process; the plain-thread
/// worker blocks on its handle). Dropping the receiver releases the keeper.
fn py_engine(rules: Vec<Rule>, program: Option<&str>, deadline_ms: u64) -> PyFixture {
    let root = std::env::temp_dir().join(format!("hydra-inline-py-{}", uuid::Uuid::new_v4()));
    crate::inspection::python::prepare_program_root(&root).unwrap();
    if let Some(source) = program {
        // The same source serves every rule in these tests; each rule id gets
        // its own program file, as Core's provisioning does.
        for rule in &rules {
            std::fs::write(root.join(format!("{}.py", rule.id)), source).unwrap();
        }
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let coordinator = Arc::new(crate::inspection::rules::RuleCoordinator::new());
    let pool = Arc::new(
        crate::inspection::python::PythonPool::new(crate::inspection::python::PythonPoolConfig {
            program_root: root.clone(),
            deadline_ms,
        })
        .unwrap(),
    );
    // Attach from inside the runtime so the blocking-checker handle carries
    // the runtime handle, exactly like the app's construction in app.rs.
    runtime.block_on(async {
        coordinator.set_python_pool(pool);
    });
    coordinator.apply_for_test(compile_rules(rules));
    let engine = InlineEngine::new(
        Box::new(FakeBackend::new()),
        Some(Arc::clone(&coordinator)),
        vec![inline_scope()],
        InlineEngineConfig::from_config(&inline_config()),
    );
    // Keep the runtime (and its blocking-pool workers) alive until the test
    // drops the sender: the keeper's blocking task parks on recv() until
    // every sender is gone, then block_on returns and the runtime retires.
    let (release_tx, keeper_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        runtime.block_on(async move {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = keeper_rx.recv();
            })
            .await;
        });
    });
    (engine, coordinator, release_tx, root)
}

/// An engine whose coordinator has NO checker pool: python rules must still
/// produce counted verdicts via the rule's own disposition.
fn py_engine_no_pool(
    rules: Vec<Rule>,
) -> (InlineEngine, Arc<crate::inspection::rules::RuleCoordinator>) {
    let coordinator = Arc::new(crate::inspection::rules::RuleCoordinator::new());
    coordinator.apply_for_test(compile_rules(rules));
    let engine = InlineEngine::new(
        Box::new(FakeBackend::new()),
        Some(Arc::clone(&coordinator)),
        vec![inline_scope()],
        InlineEngineConfig::from_config(&inline_config()),
    );
    (engine, coordinator)
}

fn marker_packet(ticket: u32) -> QueuedPacket {
    let mut packet = tcp_packet(PYMARKER, false, true);
    packet.ticket = ticket;
    packet
}

#[test]
fn python_raw_filter_drops_only_outgoing_direction() {
    if !std::path::Path::new("/usr/bin/bwrap").is_file() {
        return;
    }
    let (mut engine, _, release, root) = py_engine(
        vec![python_rule(
            "py-out",
            1,
            hydra_domain::Action::DropPacket,
            InspectionFallback::Allow,
        )],
        Some(
            "def raw_filter(p): return 'drop' if p.is_input is False and p.transport == 'tcp' and not p.truncated else 'accept'",
        ),
        500,
    );
    assert_eq!(
        engine.process_packet(marker_packet(1)),
        InlineVerdict::Accept
    );
    assert_eq!(
        engine.process_packet(reply_packet(PYMARKER)),
        InlineVerdict::Drop
    );
    assert_eq!(engine.counters().snapshot()["checker_fail_allow"], 0);
    drop(release);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn python_match_with_drop_packet_drops_and_records_the_hit() {
    if !std::path::Path::new("/usr/bin/bwrap").is_file()
        || !std::path::Path::new("/usr/bin/python3").is_file()
    {
        eprintln!("Skipping: sandbox unavailable.");
        return;
    }
    let (mut engine, coordinator, release, root) = py_engine(
        vec![python_rule(
            "py-drop",
            1,
            hydra_domain::Action::DropPacket,
            InspectionFallback::Allow,
        )],
        Some(flag_program()),
        500,
    );
    assert_eq!(engine.process_packet(marker_packet(1)), InlineVerdict::Drop);
    let counters = engine.counters().snapshot();
    assert_eq!(counters["dropped"], 1);
    assert_eq!(counters["checker_fail_allow"], 0);
    assert_eq!(counters["checker_fail_deny"], 0);
    assert_eq!(coordinator.stats().to_maps().0.get("py-drop"), Some(&1));
    drop(release);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn python_no_match_accepts_and_counts_nothing() {
    if !std::path::Path::new("/usr/bin/bwrap").is_file()
        || !std::path::Path::new("/usr/bin/python3").is_file()
    {
        eprintln!("Skipping: sandbox unavailable.");
        return;
    }
    let (mut engine, coordinator, release, root) = py_engine(
        vec![python_rule(
            "py-drop",
            1,
            hydra_domain::Action::DropPacket,
            InspectionFallback::Deny,
        )],
        Some(flag_program()),
        500,
    );
    // A payload without the marker: the program says NoMatch -> Accept even
    // though the rule's fail disposition is deny.
    let mut packet = tcp_packet(b"benign payload bytes", false, true);
    packet.ticket = 2;
    assert_eq!(engine.process_packet(packet), InlineVerdict::Accept);
    let counters = engine.counters().snapshot();
    assert_eq!(counters["accepted"], 1);
    assert_eq!(counters["checker_fail_deny"], 0);
    assert_eq!(coordinator.stats().to_maps().0.get("py-drop"), None);
    drop(release);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn python_unknown_with_allow_fallback_accepts_and_counts() {
    // No program provisioned: the pool answers Unknown("no_program") without
    // spawning anything, so this runs everywhere.
    let (mut engine, coordinator, release, root) = py_engine(
        vec![python_rule(
            "py-drop",
            1,
            hydra_domain::Action::DropPacket,
            InspectionFallback::Allow,
        )],
        None,
        500,
    );
    assert_eq!(
        engine.process_packet(marker_packet(3)),
        InlineVerdict::Accept
    );
    let counters = engine.counters().snapshot();
    assert_eq!(counters["accepted"], 1);
    assert_eq!(counters["checker_fail_allow"], 1);
    assert_eq!(counters["checker_fail_deny"], 0);
    assert_eq!(
        coordinator.stats().to_maps().1.get("py-drop:no_program"),
        Some(&1)
    );
    drop(release);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn python_unknown_with_deny_fallback_drops_and_counts() {
    let (mut engine, _coordinator, release, root) = py_engine(
        vec![python_rule(
            "py-drop",
            1,
            hydra_domain::Action::DropPacket,
            InspectionFallback::Deny,
        )],
        None,
        500,
    );
    assert_eq!(engine.process_packet(marker_packet(4)), InlineVerdict::Drop);
    let counters = engine.counters().snapshot();
    assert_eq!(counters["dropped"], 1);
    assert_eq!(counters["checker_fail_deny"], 1);
    assert_eq!(counters["checker_fail_allow"], 0);
    drop(release);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn regex_drop_wins_before_python_is_consulted() {
    // A matching regex DropPacket rule decides on its own; the python rule
    // (deny disposition, would drop too) must never even be consulted.
    let rules = vec![
        drop_rule(InspectionFallback::Allow),
        python_rule(
            "py-drop",
            2,
            hydra_domain::Action::DropPacket,
            InspectionFallback::Deny,
        ),
    ];
    let (mut engine, _coordinator) = py_engine_no_pool(rules);
    // A payload the regex rule matches (the python predicate would not).
    let mut packet = tcp_packet(b"xx EVILPATTERN yy", false, true);
    packet.ticket = 5;
    assert_eq!(engine.process_packet(packet), InlineVerdict::Drop);
    let counters = engine.counters().snapshot();
    assert_eq!(counters["dropped"], 1);
    assert_eq!(counters["checker_fail_deny"], 0);
    assert_eq!(counters["checker_fail_allow"], 0);
}

#[test]
fn python_match_with_a_non_drop_action_accepts() {
    if !std::path::Path::new("/usr/bin/bwrap").is_file()
        || !std::path::Path::new("/usr/bin/python3").is_file()
    {
        eprintln!("Skipping: sandbox unavailable.");
        return;
    }
    let (mut engine, coordinator, release, root) = py_engine(
        vec![python_rule(
            "py-alert",
            1,
            hydra_domain::Action::Alert,
            InspectionFallback::Allow,
        )],
        Some(flag_program()),
        500,
    );
    assert_eq!(
        engine.process_packet(marker_packet(6)),
        InlineVerdict::Accept
    );
    let counters = engine.counters().snapshot();
    assert_eq!(counters["accepted"], 1);
    assert_eq!(counters["dropped"], 0);
    // The match is still recorded, like the capture path records it.
    assert_eq!(coordinator.stats().to_maps().0.get("py-alert"), Some(&1));
    drop(release);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn python_rules_without_a_pool_apply_the_rule_disposition() {
    // Allow disposition: the packet is released, but never silently.
    let (mut engine, _) = py_engine_no_pool(vec![python_rule(
        "py-drop",
        1,
        hydra_domain::Action::DropPacket,
        InspectionFallback::Allow,
    )]);
    assert_eq!(
        engine.process_packet(marker_packet(7)),
        InlineVerdict::Accept
    );
    let counters = engine.counters().snapshot();
    assert_eq!(counters["accepted"], 1);
    assert_eq!(counters["checker_fail_allow"], 1);
    // Deny disposition: fail closed.
    let (mut engine, _) = py_engine_no_pool(vec![python_rule(
        "py-drop",
        1,
        hydra_domain::Action::DropPacket,
        InspectionFallback::Deny,
    )]);
    assert_eq!(engine.process_packet(marker_packet(8)), InlineVerdict::Drop);
    let counters = engine.counters().snapshot();
    assert_eq!(counters["dropped"], 1);
    assert_eq!(counters["checker_fail_deny"], 1);
}

#[test]
fn regex_explicit_allow_stops_python_evaluation() {
    if !std::path::Path::new("/usr/bin/bwrap").is_file()
        || !std::path::Path::new("/usr/bin/python3").is_file()
    {
        eprintln!("Skipping: sandbox unavailable.");
        return;
    }
    // A matching enforce Allow rule is terminal in the pure engine; the
    // python rule must not run afterwards (a matching program would record a
    // hit — assert it stays unrecorded).
    let rules = vec![
        allow_rule(),
        python_rule(
            "py-drop",
            2,
            hydra_domain::Action::DropPacket,
            InspectionFallback::Deny,
        ),
    ];
    let (mut engine, coordinator, release, root) = py_engine(rules, Some(flag_program()), 500);
    assert_eq!(
        engine.process_packet(marker_packet(9)),
        InlineVerdict::Accept
    );
    let counters = engine.counters().snapshot();
    assert_eq!(counters["accepted"], 1);
    assert_eq!(counters["checker_fail_deny"], 0);
    assert_eq!(coordinator.stats().to_maps().0.get("py-drop"), None);
    drop(release);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn python_timeout_is_unknown_and_takes_the_rule_disposition() {
    if !std::path::Path::new("/usr/bin/bwrap").is_file()
        || !std::path::Path::new("/usr/bin/python3").is_file()
    {
        eprintln!("Skipping: sandbox unavailable.");
        return;
    }
    // The program sleeps past the deadline: the pool folds that into a typed
    // Unknown("timeout") and the rule's deny disposition drops the packet.
    let (mut engine, coordinator, release, root) = py_engine(
        vec![python_rule(
            "py-slow",
            1,
            hydra_domain::Action::DropPacket,
            InspectionFallback::Deny,
        )],
        Some(slow_program()),
        200,
    );
    assert_eq!(
        engine.process_packet(marker_packet(10)),
        InlineVerdict::Drop
    );
    let counters = engine.counters().snapshot();
    assert_eq!(counters["dropped"], 1);
    assert_eq!(counters["checker_fail_deny"], 1);
    let (_, unknown) = coordinator.stats().to_maps();
    assert!(
        unknown.keys().any(|key| key.starts_with("py-slow:")),
        "timeout must be recorded as a rule unknown: {unknown:?}"
    );
    drop(release);
    std::fs::remove_dir_all(root).unwrap();
}

/// A python rule with explicit mode/expiry/scope/direction overrides; the
/// `python_rule` helper above pins the common enforce/both/packet shape.
#[allow(clippy::too_many_arguments)]
fn python_rule_variant(
    id: &str,
    mode: hydra_domain::Mode,
    action: hydra_domain::Action,
    on_error: InspectionFallback,
    expires_at_ms: Option<u64>,
    scope: InspectionScope,
    direction: InspectionDirection,
) -> Rule {
    let mut rule = python_rule(id, 1, action, on_error);
    rule.mode = mode;
    rule.expires_at_ms = expires_at_ms;
    if let Some(spec) = rule.inspection.as_mut() {
        spec.scope = scope;
        spec.direction = direction;
    }
    rule
}

#[test]
fn shadow_python_rule_never_reaches_a_verdict() {
    if !std::path::Path::new("/usr/bin/bwrap").is_file()
        || !std::path::Path::new("/usr/bin/python3").is_file()
    {
        eprintln!("Skipping: sandbox unavailable.");
        return;
    }
    // A shadow rule labelled observe-only with a matching program: the held
    // packet must never be dropped (or hit-counted) by the verdict path —
    // with the deny fallback it would fail closed if consulted.
    let (mut engine, coordinator, release, root) = py_engine(
        vec![python_rule_variant(
            "py-shadow",
            hydra_domain::Mode::Shadow,
            hydra_domain::Action::DropPacket,
            InspectionFallback::Deny,
            None,
            InspectionScope::PacketPayload,
            InspectionDirection::Both,
        )],
        Some(flag_program()),
        500,
    );
    assert_eq!(
        engine.process_packet(marker_packet(11)),
        InlineVerdict::Accept
    );
    let counters = engine.counters().snapshot();
    assert_eq!(counters["accepted"], 1);
    assert_eq!(counters["dropped"], 0);
    assert_eq!(counters["checker_fail_deny"], 0);
    assert_eq!(coordinator.stats().to_maps().0.get("py-shadow"), None);
    drop(release);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn expired_python_rule_does_not_enforce() {
    if !std::path::Path::new("/usr/bin/bwrap").is_file()
        || !std::path::Path::new("/usr/bin/python3").is_file()
    {
        eprintln!("Skipping: sandbox unavailable.");
        return;
    }
    // An expired enforce rule with a matching program and deny fallback: the
    // regex path honours expiry; the python verdict path must too.
    let (mut engine, coordinator, release, root) = py_engine(
        vec![python_rule_variant(
            "py-expired",
            hydra_domain::Mode::Enforce,
            hydra_domain::Action::DropPacket,
            InspectionFallback::Deny,
            Some(1),
            InspectionScope::PacketPayload,
            InspectionDirection::Both,
        )],
        Some(flag_program()),
        500,
    );
    assert_eq!(
        engine.process_packet(marker_packet(12)),
        InlineVerdict::Accept
    );
    let counters = engine.counters().snapshot();
    assert_eq!(counters["accepted"], 1);
    assert_eq!(counters["dropped"], 0);
    assert_eq!(coordinator.stats().to_maps().0.get("py-expired"), None);
    drop(release);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn python_rule_respects_inspection_direction() {
    if !std::path::Path::new("/usr/bin/bwrap").is_file()
        || !std::path::Path::new("/usr/bin/python3").is_file()
    {
        eprintln!("Skipping: sandbox unavailable.");
        return;
    }
    // A client-to-server-only python rule must not decide a reply-queue
    // (server-to-client) packet, exactly like the regex packet path.
    let (mut engine, coordinator, release, root) = py_engine(
        vec![python_rule_variant(
            "py-c2s",
            hydra_domain::Mode::Enforce,
            hydra_domain::Action::DropPacket,
            InspectionFallback::Deny,
            None,
            InspectionScope::PacketPayload,
            InspectionDirection::ClientToServer,
        )],
        Some(flag_program()),
        500,
    );
    assert_eq!(
        engine.process_packet(reply_packet(PYMARKER)),
        InlineVerdict::Accept
    );
    let counters = engine.counters().snapshot();
    assert_eq!(counters["accepted"], 1);
    assert_eq!(counters["dropped"], 0);
    assert_eq!(coordinator.stats().to_maps().0.get("py-c2s"), None);
    drop(release);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn stream_window_python_rule_is_not_packet_decided() {
    // Enforce + stream-window + a non-enforcing action compiles, but one
    // queued packet is not the window's bytes: the verdict path must not
    // consult it, so its deny fallback can never drop a packet.
    let (mut engine, coordinator) = py_engine_no_pool(vec![python_rule_variant(
        "py-stream",
        hydra_domain::Mode::Enforce,
        hydra_domain::Action::Alert,
        InspectionFallback::Deny,
        None,
        InspectionScope::StreamWindow,
        InspectionDirection::Both,
    )]);
    assert_eq!(
        engine.process_packet(marker_packet(13)),
        InlineVerdict::Accept
    );
    let counters = engine.counters().snapshot();
    assert_eq!(counters["accepted"], 1);
    assert_eq!(counters["dropped"], 0);
    assert_eq!(counters["checker_fail_deny"], 0);
    assert_eq!(
        coordinator.stats().to_maps().1.get("py-stream:no_pool"),
        None
    );
}
