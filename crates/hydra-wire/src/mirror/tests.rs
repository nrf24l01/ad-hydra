//! Round-trip and rejection tests for the Guard mirror wire conversion.
//!
//! These are pure tests: no socket, no database, no kernel. They prove that a Core-built policy
//! snapshot survives the wire and that a malformed or unknown-variant message is rejected rather
//! than defaulted into a weaker (or wider) policy.

use super::*;
use hydra_domain::mirroring::{MirrorPolicyLimits, PREVIEW_CAPTURE_BYTES};

fn actor(kind: MirrorActorKind, id: &str) -> MirrorActor {
    MirrorActor {
        kind,
        id: id.into(),
    }
}

fn selection() -> MirrorSelection {
    MirrorSelection {
        service_ids: vec!["svc".into()],
        directions: vec![CaptureDirection::ClientToServer],
        transport: Some(Transport::Tcp),
        local_ports: vec![8080],
        remote_ports: vec![],
    }
}

fn destination() -> MirrorDestination {
    MirrorDestination {
        id: "dst".into(),
        name: "collector".into(),
        kind: MirrorDestinationKind::ManagedArchive {
            archive_id: "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab".into(),
        },
        enabled: true,
        credential_ref: None,
        owner: actor(MirrorActorKind::User, "alice"),
        created_at_ms: 1,
        updated_at_ms: 2,
    }
}

fn policy() -> MirrorPolicy {
    MirrorPolicy {
        id: "pol".into(),
        spec: MirrorPolicySpec {
            name: "policy".into(),
            enabled: false,
            selection: selection(),
            capture_level: MirrorCaptureLevel::Preview,
            redaction: MirrorRedaction::CapturedPrefix {
                max_bytes: PREVIEW_CAPTURE_BYTES,
            },
            destination_id: "dst".into(),
            limits: MirrorPolicyLimits::default(),
        },
        desired_revision: 3,
        applied_revision: Some(2),
        raw_content_approved: false,
        created_by: actor(MirrorActorKind::User, "alice"),
        updated_by: actor(MirrorActorKind::LocalCli, "0"),
        created_at_ms: 10,
        updated_at_ms: 20,
    }
}

fn snapshot() -> MirrorSnapshot {
    MirrorSnapshot {
        revision: 5,
        policies: vec![policy()],
        destinations: vec![destination()],
        allowlist: ApprovedCollectorAllowlist {
            lab_mode: true,
            collectors: vec![ApprovedCollector {
                collector_id: "lab".into(),
                endpoint: CollectorEndpoint::Unix {
                    path: "/run/hydra/mirror.sock".into(),
                },
                auth: CollectorAuth::UnixLocalSocket {
                    expected_uid: Some(1000),
                },
                enabled: true,
            }],
        },
    }
}

#[test]
fn snapshot_round_trips_through_guard_wire() {
    let snapshot = snapshot();
    let wire = snapshot_to_wire(&snapshot);
    let back = snapshot_from_wire(&wire).unwrap();
    assert_eq!(back, snapshot);
}

#[test]
fn actor_kinds_round_trip_and_unspecified_is_refused() {
    for kind in [
        MirrorActorKind::User,
        MirrorActorKind::LocalCli,
        MirrorActorKind::System,
    ] {
        let round = actor_from_wire(&actor_to_wire(&actor(kind, "x"))).unwrap();
        assert_eq!(round.kind, kind);
    }
    let unspecified = guard::MirrorActor {
        kind: guard::MirrorActorKind::Unspecified as i32,
        id: "x".into(),
    };
    assert!(matches!(
        actor_from_wire(&unspecified),
        Err(MirrorConversionError::InvalidActor(_))
    ));
    let unknown = guard::MirrorActor {
        kind: 99,
        id: "x".into(),
    };
    assert_eq!(
        actor_from_wire(&unknown),
        Err(MirrorConversionError::InvalidActorKind(99))
    );
}

#[test]
fn redaction_variants_round_trip_and_empty_is_refused() {
    for redaction in [
        MirrorRedaction::MetadataOnly,
        MirrorRedaction::CapturedPrefix { max_bytes: 128 },
        MirrorRedaction::RawCaptured,
    ] {
        assert_eq!(
            redaction_from_wire(&redaction_to_wire(&redaction)).unwrap(),
            redaction
        );
    }
    assert_eq!(
        redaction_from_wire(&guard::MirrorRedaction { kind: None }),
        Err(MirrorConversionError::InvalidRedaction)
    );
    // A false boolean in the oneof is not a valid "metadata only" selection.
    let empty = guard::MirrorRedaction {
        kind: Some(guard::mirror_redaction::Kind::MetadataOnly(false)),
    };
    assert_eq!(
        redaction_from_wire(&empty),
        Err(MirrorConversionError::InvalidRedaction)
    );
}

#[test]
fn selection_ports_are_bounds_checked() {
    let wire = guard::MirrorSelection {
        service_ids: vec!["svc".into()],
        directions: vec![crate::v1::Direction::ClientToServer as i32],
        transport: crate::v1::Transport::Unspecified as i32,
        local_ports: vec![70_000],
        remote_ports: vec![],
    };
    assert_eq!(
        selection_from_wire(&wire),
        Err(MirrorConversionError::InvalidPort(70_000))
    );
}

#[test]
fn unknown_capture_level_and_direction_are_refused() {
    assert_eq!(
        capture_level_from_wire(99),
        Err(MirrorConversionError::InvalidCaptureLevel(99))
    );
    let wire = guard::MirrorSelection {
        service_ids: vec!["svc".into()],
        directions: vec![99],
        ..Default::default()
    };
    assert_eq!(
        selection_from_wire(&wire),
        Err(MirrorConversionError::InvalidDirection(99))
    );
}

#[test]
fn destination_kinds_round_trip() {
    for kind in [
        MirrorDestinationKind::ManagedArchive {
            archive_id: "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab".into(),
        },
        MirrorDestinationKind::ApprovedCollector {
            collector_id: "lab".into(),
        },
    ] {
        let back = destination_kind_from_wire(&destination_kind_to_wire(&kind)).unwrap();
        assert_eq!(back, kind);
    }
}

#[test]
fn credential_reference_survives_the_wire_but_not_in_debug() {
    let mut destination = destination();
    destination.kind = MirrorDestinationKind::ApprovedCollector {
        collector_id: "lab".into(),
    };
    destination.credential_ref = Some(MirrorCredentialRef::parse("env:HYDRA_MIRROR").unwrap());
    let wire = destination_to_wire(&destination);
    assert_eq!(wire.credential_ref.as_deref(), Some("env:HYDRA_MIRROR"));
    let back = destination_from_wire(&wire).unwrap();
    assert_eq!(back, destination);
    // The secret-bearing value is redacted in Debug.
    assert!(!format!("{back:?}").contains("HYDRA_MIRROR"));
}

#[test]
fn collector_auth_and_allowlist_round_trip() {
    let snapshot = snapshot();
    let wire = snapshot_to_wire(&snapshot);
    let allowlist = allowlist_from_wire(wire.allowlist.as_ref().unwrap()).unwrap();
    assert_eq!(allowlist, snapshot.allowlist);
    // HMAC is modelled but its round-trip must preserve the reference unchanged.
    let hmac = CollectorAuth::HmacSharedSecret {
        credential_ref: MirrorCredentialRef::parse("env:SECRET").unwrap(),
    };
    let back = collector_auth_from_wire(&collector_auth_to_wire(&hmac)).unwrap();
    assert_eq!(back, hmac);
}

#[test]
fn tcp_collector_endpoint_round_trips() {
    let endpoint = CollectorEndpoint::Tcp {
        address: "127.0.0.1:9999".parse().unwrap(),
    };
    let back = collector_endpoint_from_wire(&collector_endpoint_to_wire(&endpoint)).unwrap();
    assert_eq!(back, endpoint);
}

#[test]
fn missing_required_variant_is_refused() {
    // `policy_spec_from_wire` validates the name before reaching the missing selection.
    assert_eq!(
        policy_spec_from_wire(&guard::MirrorPolicySpec::default()),
        Err(MirrorConversionError::InvalidName)
    );
    let named = guard::MirrorPolicySpec {
        name: "policy".into(),
        ..Default::default()
    };
    assert_eq!(
        policy_spec_from_wire(&named),
        Err(MirrorConversionError::UnknownVariant("selection"))
    );
    assert_eq!(
        snapshot_from_wire(&guard::MirrorSnapshot::default()),
        Err(MirrorConversionError::UnknownVariant("allowlist"))
    );
    assert_eq!(
        destination_from_wire(&guard::MirrorDestination::default()),
        Err(MirrorConversionError::InvalidId("destination"))
    );
}
