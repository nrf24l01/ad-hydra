//! Milestone M1: typed service backend model.
//!
//! The contract these tests pin:
//!
//! * every existing Proxy service document still deserializes and validates
//!   exactly as before, with `backend_kind` defaulting to `proxy`;
//! * a Guard service is expressible without a meaningless listener/upstream;
//! * incompatible combinations are rejected with a structured error and never
//!   silently downgraded (notably `strict_response`, which is unavailable);
//! * capability questions are answered per service/backend/action tuple.

use hydra_domain::{
    BackendKind, Capability, GuardBackend, InspectionMode, Service, ServiceSnapshot, Transport,
    UnavailablePolicy,
};

fn proxy_json() -> serde_json::Value {
    serde_json::json!({
        "id": "web",
        "transport": "tcp",
        "listen_address": "127.0.0.1:2001",
        "upstream_address": "127.0.0.1:2002",
        "protocol_id": "http",
        "enabled": true
    })
}

fn guard_json() -> serde_json::Value {
    serde_json::json!({
        "id": "game",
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

fn snapshot(services: Vec<serde_json::Value>) -> ServiceSnapshot {
    serde_json::from_value(serde_json::json!({ "revision": 1, "services": services })).unwrap()
}

#[test]
fn legacy_proxy_document_defaults_to_the_proxy_backend() {
    let service: Service = serde_json::from_value(proxy_json()).unwrap();
    assert_eq!(service.backend_kind(), BackendKind::Proxy);
    assert_eq!(
        service.proxy_listen().map(|a| a.to_string()).as_deref(),
        Some("127.0.0.1:2001")
    );
    assert!(snapshot(vec![proxy_json()]).validate().is_ok());
}

#[test]
fn proxy_serialization_keeps_the_legacy_field_set() {
    // An older Core or Proxy must still read what a new one writes.
    let service: Service = serde_json::from_value(proxy_json()).unwrap();
    let value = serde_json::to_value(&service).unwrap();
    assert!(value.get("listen_address").is_some());
    assert!(value.get("upstream_address").is_some());
    assert!(
        value.get("backend").is_none(),
        "a proxy service must not grow a backend object: {value}"
    );
}

#[test]
fn guard_document_needs_no_listener_or_upstream_and_validates() {
    let service: Service = serde_json::from_value(guard_json()).unwrap();
    assert_eq!(service.backend_kind(), BackendKind::Guard);
    assert!(service.proxy_listen().is_none());
    assert!(service.proxy_upstream().is_none());
    let guard = service.guard().expect("guard backend");
    assert_eq!(guard.interfaces, vec!["lab0".to_string()]);
    assert_eq!(guard.service_ports, vec![8080]);
    assert_eq!(guard.inspection_mode, Some(InspectionMode::Observe));
    assert_eq!(guard.on_unavailable, UnavailablePolicy::Allow);
    assert!(snapshot(vec![guard_json()]).validate().is_ok());
}

#[test]
fn guard_round_trips_through_json() {
    let service: Service = serde_json::from_value(guard_json()).unwrap();
    let encoded = serde_json::to_value(&service).unwrap();
    let decoded: Service = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded, service);
}

#[test]
fn guard_with_a_listener_is_rejected_instead_of_ignored() {
    let mut json = guard_json();
    json["listen_address"] = "127.0.0.1:2001".into();
    let service: Service = serde_json::from_value(json).unwrap();
    let error = snapshot(vec![serde_json::to_value(service).unwrap()])
        .validate()
        .expect_err("a guard service must not declare a proxy listener");
    assert!(
        error.contains("guard") && error.contains("listener"),
        "unhelpful error: {error}"
    );
}

#[test]
fn strict_response_is_unavailable_rather_than_silently_weakened() {
    let mut json = guard_json();
    json["backend"]["inspection_mode"] = "strict_response".into();
    let service: Service = serde_json::from_value(json).unwrap();
    let error = snapshot(vec![serde_json::to_value(service).unwrap()])
        .validate()
        .expect_err("strict response must not be accepted");
    assert!(
        error.contains("strict_response") && error.contains("unavailable"),
        "unhelpful error: {error}"
    );
}

#[test]
fn guard_requires_an_explicit_inspection_mode() {
    let mut json = guard_json();
    json["backend"]
        .as_object_mut()
        .unwrap()
        .remove("inspection_mode");
    let service: Service = serde_json::from_value(json).unwrap();
    let error = snapshot(vec![serde_json::to_value(service).unwrap()])
        .validate()
        .expect_err("an implicit guard mode would be a silent default");
    assert!(
        error.contains("inspection_mode"),
        "unhelpful error: {error}"
    );
}

#[test]
fn proxy_rejects_guard_only_modes() {
    let mut json = proxy_json();
    json["backend"] = serde_json::json!({"kind": "proxy", "inspection_mode": "fast"});
    let service: Service = serde_json::from_value(json).unwrap();
    let error = snapshot(vec![serde_json::to_value(service).unwrap()])
        .validate()
        .expect_err("the proxy has no FAST mode");
    assert!(error.contains("proxy"), "unhelpful error: {error}");
}

#[test]
fn proxy_still_requires_both_endpoints() {
    let mut json = proxy_json();
    json.as_object_mut().unwrap().remove("upstream_address");
    let service: Service = serde_json::from_value(json).unwrap();
    let error = snapshot(vec![serde_json::to_value(service).unwrap()])
        .validate()
        .expect_err("a proxy service without an upstream is not usable");
    assert!(error.contains("upstream"), "unhelpful error: {error}");
}

#[test]
fn guard_configuration_is_bounded() {
    let mut json = guard_json();
    json["backend"]["service_ports"] = serde_json::json!([
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32, 33
    ]);
    let service: Service = serde_json::from_value(json).unwrap();
    assert!(
        snapshot(vec![serde_json::to_value(service).unwrap()])
            .validate()
            .is_err()
    );

    let mut json = guard_json();
    json["backend"]["interfaces"] = serde_json::json!([]);
    let service: Service = serde_json::from_value(json).unwrap();
    assert!(
        snapshot(vec![serde_json::to_value(service).unwrap()])
            .validate()
            .is_err()
    );

    let mut json = guard_json();
    json["backend"]["service_ports"] = serde_json::json!([0]);
    let service: Service = serde_json::from_value(json).unwrap();
    assert!(
        snapshot(vec![serde_json::to_value(service).unwrap()])
            .validate()
            .is_err()
    );

    let mut json = guard_json();
    json["backend"]["interfaces"] =
        serde_json::json!(["this-interface-name-is-far-too-long-for-a-linux-device"]);
    let service: Service = serde_json::from_value(json).unwrap();
    assert!(
        snapshot(vec![serde_json::to_value(service).unwrap()])
            .validate()
            .is_err()
    );
}

#[test]
fn guard_rejects_proxy_only_features() {
    for (field, value) in [
        (
            "tls",
            serde_json::json!({"terminate": false, "upstream": true}),
        ),
        (
            "forwarding",
            serde_json::json!({
                "team_id": "t",
                "target_address": "192.0.2.1:9000",
                "flag_pattern": "FLAG[A-Z0-9]{8}",
                "framing": {"type": "http1"}
            }),
        ),
    ] {
        let mut json = guard_json();
        json[field] = value;
        let service: Service = serde_json::from_value(json).unwrap();
        assert!(
            snapshot(vec![serde_json::to_value(service).unwrap()])
                .validate()
                .is_err(),
            "{field} must not be accepted on a guard service"
        );
    }
}

#[test]
fn proxy_and_guard_services_coexist_in_one_snapshot() {
    assert!(
        snapshot(vec![proxy_json(), guard_json()])
            .validate()
            .is_ok()
    );
}

#[test]
fn capabilities_are_reported_per_backend_and_mode() {
    // The proxy keeps its existing buffered enforcement.
    let proxy = Capability::for_backend(BackendKind::Proxy, None);
    assert!(proxy.contains(&Capability::SyntheticHttpStatus));
    assert!(proxy.contains(&Capability::StreamRegex));
    assert!(proxy.contains(&Capability::PythonChecker));

    // Observation never claims enforcement.
    let observe = Capability::for_backend(BackendKind::Guard, Some(InspectionMode::Observe));
    assert!(!observe.contains(&Capability::SynchronousEnforcement));
    assert!(observe.contains(&Capability::PacketMetadata));
    assert!(observe.contains(&Capability::CaptureCompleteness));

    // FAST is a real, bounded claim: packet-local only.
    let fast = Capability::for_backend(BackendKind::Guard, Some(InspectionMode::Fast));
    assert!(fast.contains(&Capability::SynchronousEnforcement));
    assert!(fast.contains(&Capability::PacketMetadata));
    assert!(
        !fast.contains(&Capability::StreamRegex),
        "FAST cannot promise arbitrary stream regex"
    );
    assert!(
        !fast.contains(&Capability::PythonChecker),
        "a userspace checker is never synchronous"
    );

    // STRICT_RESPONSE is not advertised at all yet.
    let strict = Capability::for_backend(BackendKind::Guard, Some(InspectionMode::StrictResponse));
    assert!(!strict.contains(&Capability::ResponseSuppression));
}

#[test]
fn guard_backend_parses_the_documented_example_shape() {
    let guard: GuardBackend = serde_json::from_value(serde_json::json!({
        "interfaces": ["lab0"],
        "local_addresses": ["192.0.2.10"],
        "service_ports": [8080],
        "inspection_mode": "shadow",
        "on_unavailable": "allow"
    }))
    .unwrap();
    assert_eq!(guard.inspection_mode, Some(InspectionMode::Shadow));
    assert!(guard.transport_ok(Transport::Tcp));
    assert!(guard.transport_ok(Transport::Udp));
}

#[test]
fn guard_local_addresses_reject_wildcard_and_multicast() {
    // IPv4 and IPv6, unspecified and multicast: a Guard scope must name concrete local
    // addresses, exactly like the proxy path rejects an unspecified/multicast upstream.
    for address in ["0.0.0.0", "::", "239.1.1.1", "ff02::1"] {
        let mut json = guard_json();
        json["backend"]["local_addresses"] = serde_json::json!([address]);
        let service: Service = serde_json::from_value(json).unwrap();
        let error = snapshot(vec![serde_json::to_value(service).unwrap()])
            .validate()
            .expect_err(&format!("{address} must be rejected"));
        assert!(
            error.contains("local address"),
            "unhelpful error for {address}: {error}"
        );
    }
    // A concrete unicast address on both families stays valid.
    for address in ["192.0.2.10", "2001:db8::10"] {
        let mut json = guard_json();
        json["backend"]["local_addresses"] = serde_json::json!([address]);
        let service: Service = serde_json::from_value(json).unwrap();
        assert!(
            snapshot(vec![serde_json::to_value(service).unwrap()])
                .validate()
                .is_ok(),
            "{address} must be accepted"
        );
    }
}

#[test]
fn duplicate_guard_scope_is_rejected_because_deduplication_is_not_implemented() {
    // Two guard services claiming the same interface+port would observe (or enforce on) the same
    // packets twice. Source labelling/deduplication does not exist yet, so this is refused
    // deterministically instead of being silently accepted.
    let mut second = guard_json();
    second["id"] = "game-two".into();
    let error = snapshot(vec![guard_json(), second])
        .validate()
        .expect_err("duplicate guard scope must be rejected");
    assert!(
        error.contains("guard") && error.contains("scope"),
        "unhelpful error: {error}"
    );
}

#[test]
fn guard_services_on_distinct_scopes_coexist() {
    let mut second = guard_json();
    second["id"] = "game-two".into();
    second["backend"]["service_ports"] = serde_json::json!([8081]);
    assert!(snapshot(vec![guard_json(), second]).validate().is_ok());

    // Same port on a different interface is a different scope.
    let mut third = guard_json();
    third["id"] = "game-three".into();
    third["backend"]["interfaces"] = serde_json::json!(["lab1"]);
    assert!(snapshot(vec![guard_json(), third]).validate().is_ok());
}
