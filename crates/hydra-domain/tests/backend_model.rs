//! Typed service backend model, post proxy removal.
//!
//! The contract these tests pin:
//!
//! * a Guard service is expressible without a meaningless listener/upstream and
//!   is the only backend;
//! * a proxy-shaped document (or an absent `backend`) fails the strict shape;
//! * incompatible combinations are rejected with a structured error and never
//!   silently downgraded (notably `strict_response`, which is unavailable);
//! * capability questions are answered per service/backend/action tuple.

use hydra_domain::{
    BackendKind, Capability, GuardBackend, InspectionMode, Service, ServiceSnapshot, Transport,
    UnavailablePolicy,
};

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
fn absent_backend_is_rejected_by_the_strict_shape() {
    // Omission used to mean the legacy proxy backend; the strict shape requires
    // the field, and the startup migration deletes such documents.
    let raw = serde_json::json!({
        "id": "web",
        "transport": "tcp",
        "protocol_id": "http",
        "enabled": true
    });
    let error = serde_json::from_value::<Service>(raw)
        .expect_err("missing backend must fail")
        .to_string();
    assert!(error.contains("backend"), "unhelpful error: {error}");
}

#[test]
fn explicit_proxy_backend_is_rejected_by_the_strict_shape() {
    let raw = serde_json::json!({
        "id": "web",
        "transport": "tcp",
        "protocol_id": "http",
        "enabled": true,
        "backend": {"kind": "proxy"}
    });
    let error = serde_json::from_value::<Service>(raw)
        .expect_err("proxy backend must fail")
        .to_string();
    assert!(error.contains("proxy"), "unhelpful error: {error}");
}

#[test]
fn guard_document_needs_no_listener_or_upstream_and_validates() {
    let service: Service = serde_json::from_value(guard_json()).unwrap();
    assert_eq!(service.backend_kind(), BackendKind::Guard);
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
    // The strict shape has no listener field at all: deny_unknown_fields refuses it
    // at deserialization, which is stricter than validation.
    let mut json = guard_json();
    json["listen_address"] = "127.0.0.1:2001".into();
    let error = serde_json::from_value::<Service>(json)
        .expect_err("a guard service must not declare a proxy listener")
        .to_string();
    assert!(error.contains("listen_address"), "unhelpful error: {error}");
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
fn guard_rejects_removed_proxy_only_features() {
    // The fields no longer exist in the strict shape: deny_unknown_fields rejects
    // them at deserialization, which is stricter than validation.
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
        ("listen_address", serde_json::json!("127.0.0.1:2001")),
    ] {
        let mut json = guard_json();
        json[field] = value;
        assert!(
            serde_json::from_value::<Service>(json).is_err(),
            "{field} must not deserialize onto a guard service"
        );
    }
}

#[test]
fn capabilities_are_reported_per_backend_and_mode() {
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
