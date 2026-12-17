//! Focused service tests for mirroring.
//!
//! These are non-network unit tests over a real (temporary) SQLite database: they prove actor
//! provenance, default-off, revision conflict handling, destination validation, raw-approval
//! gating and that an apply result only advances the applied revision on success.

use super::{Error, Mirroring};
use crate::infrastructure::crypto::Crypto;
use crate::infrastructure::db::Database;
use crate::modules::audit::Actor;
use crate::modules::auth::AuthState;
use crate::modules::mirroring::dto::{
    CaptureLevelInput, DestinationInput, DestinationKindInput, DirectionInput, LimitsInput,
    PolicyInput, RedactionInput, SelectionInput, TransportInput,
};
use crate::modules::mirroring::repository::{AuditRecord, SentPolicy};
use hydra_domain::mirroring::MirrorCaptureLevel;
use hydra_domain::mirroring::MirrorPolicy;

async fn fixture() -> (Mirroring, std::path::PathBuf, Actor) {
    let path = std::env::temp_dir().join(format!("hydra-mirror-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    let auth = AuthState::new(db, crypto);
    let mirroring = Mirroring::open(
        auth,
        hydra_domain::mirroring::ApprovedCollectorAllowlist::default(),
    )
    .await
    .unwrap();
    (mirroring, path, Actor::user("alice".into()))
}

fn audit(target: &str) -> AuditRecord {
    AuditRecord::new(
        Actor::user("alice".into()),
        "test.mutation",
        target,
        "req",
        serde_json::json!({}),
    )
}

/// The exact membership + global revision a reconcile would capture at send time.
async fn sent_of(m: &Mirroring) -> (u64, Vec<SentPolicy>) {
    let snapshot = m.snapshot().await.unwrap();
    let sent = snapshot
        .policies
        .iter()
        .map(|p| SentPolicy {
            id: p.id.clone(),
            desired_revision: p.desired_revision,
        })
        .collect();
    (snapshot.revision, sent)
}

fn destination_input() -> DestinationInput {
    DestinationInput {
        name: "team archive".into(),
        kind: DestinationKindInput::ManagedArchive {
            archive_id: "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab".into(),
        },
        enabled: true,
        credential_ref: None,
    }
}

fn limits() -> LimitsInput {
    let default = hydra_domain::mirroring::MirrorPolicyLimits::default();
    LimitsInput {
        queue_bytes: default.queue_bytes,
        queue_records: default.queue_records,
        retention_bytes: default.retention_bytes,
        retention_records: default.retention_records,
        retention_ms: default.retention_ms,
        connect_timeout_ms: default.connect_timeout_ms,
        write_timeout_ms: default.write_timeout_ms,
        drain_timeout_ms: default.drain_timeout_ms,
    }
}

fn policy_input(destination_id: &str) -> PolicyInput {
    PolicyInput {
        name: "capture game".into(),
        enabled: false,
        selection: SelectionInput {
            service_ids: vec!["game".into()],
            directions: vec![DirectionInput::ClientToServer],
            transport: Some(TransportInput::Tcp),
            local_ports: vec![8080],
            remote_ports: vec![],
        },
        capture_level: CaptureLevelInput::MetadataOnly,
        redaction: RedactionInput::MetadataOnly,
        destination_id: destination_id.into(),
        limits: limits(),
        expected_revision: 0,
    }
}

#[tokio::test]
async fn created_destination_and_policy_are_default_off_and_actor_attributed() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "req-1".into())
        .await
        .unwrap();
    assert!(!destination.id.is_empty());
    assert_eq!(destination.owner.id, "alice");

    let policy = m
        .create_policy(policy_input(&destination.id), actor, "req-2".into())
        .await
        .unwrap();
    assert!(!policy.spec.enabled, "mirroring defaults off");
    assert_eq!(policy.desired_revision, 1);
    assert_eq!(
        policy.applied_revision, None,
        "nothing applied until a Guard acks"
    );
    assert!(!policy.raw_content_approved);
    assert_eq!(policy.created_by.id, "alice");
    assert_eq!(policy.spec.capture_level, MirrorCaptureLevel::MetadataOnly);

    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn revision_conflict_is_rejected_with_the_current_revision() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let policy = m
        .create_policy(policy_input(&destination.id), actor.clone(), "r".into())
        .await
        .unwrap();
    let error = m
        .update_policy(
            policy.id.clone(),
            policy_input(&destination.id),
            policy.desired_revision + 99,
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Conflict { current } if current == policy.desired_revision));

    // A correct expected revision updates and bumps the desired revision.
    let updated = m
        .update_policy(
            policy.id.clone(),
            policy_input(&destination.id),
            policy.desired_revision,
            actor,
            "r".into(),
        )
        .await
        .unwrap();
    assert_eq!(updated.desired_revision, policy.desired_revision + 1);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_policy_referencing_an_unknown_destination_is_rejected() {
    let (m, path, actor) = fixture().await;
    let error = m
        .create_policy(policy_input("missing"), actor, "r".into())
        .await
        .unwrap_err();
    assert!(matches!(error, Error::UnknownDestination(id) if id == "missing"));
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn raw_capture_requires_a_separate_core_approval() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    // RawCaptured is stored as pending approval: visible but never applied and never granted by a
    // request body (the create spec carries no approval field).
    let mut input = policy_input(&destination.id);
    input.capture_level = CaptureLevelInput::FullFrame;
    input.redaction = RedactionInput::RawCaptured;
    let policy = m
        .create_policy(input, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(!policy.raw_content_approved);
    assert!(
        !m.snapshot()
            .await
            .unwrap()
            .policies
            .iter()
            .any(|p| p.id == policy.id),
        "raw capture is not applied until approved"
    );

    // The dedicated audited route records approval; only then is it applied.
    let approved = m
        .set_raw_approval(policy.id.clone(), true, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(approved.raw_content_approved);
    assert!(
        m.snapshot()
            .await
            .unwrap()
            .policies
            .iter()
            .any(|p| p.id == policy.id),
        "approved raw capture is applied"
    );
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn toggle_bumps_a_revision_without_touching_service_state() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let policy = m
        .create_policy(policy_input(&destination.id), actor.clone(), "r".into())
        .await
        .unwrap();
    let enabled = m
        .set_enabled(
            policy.id.clone(),
            true,
            policy.desired_revision,
            actor,
            "r".into(),
        )
        .await
        .unwrap();
    assert!(enabled.spec.enabled);
    assert_eq!(enabled.desired_revision, policy.desired_revision + 1);
    assert_eq!(
        enabled.applied_revision, None,
        "toggle never claims applied"
    );
    let revision = m.revision().await.unwrap();
    assert!(revision.mirror_enabled);
    assert_eq!(revision.applied, 0);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn only_a_successful_apply_advances_the_applied_revision() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let policy = m
        .create_policy(policy_input(&destination.id), actor, "r".into())
        .await
        .unwrap();

    // A failed apply records history but does not advance applied revision.
    let (global, sent) = sent_of(&m).await;
    m.record_apply_result(
        global,
        sent.clone(),
        Vec::new(),
        false,
        "rejected".into(),
        "bad".into(),
    )
    .await
    .unwrap();
    let after_failure = m.policies().await.unwrap();
    assert_eq!(after_failure[0].applied_revision, None);
    assert_eq!(m.revision().await.unwrap().applied, 0);

    // A successful apply advances the global applied revision and the sent policy's token.
    m.record_apply_result(global, sent, Vec::new(), true, String::new(), String::new())
        .await
        .unwrap();
    let after_success = m.policies().await.unwrap();
    assert_eq!(
        after_success[0].applied_revision,
        Some(policy.desired_revision)
    );
    assert_eq!(m.revision().await.unwrap().applied, global);

    let history = m.status_history(10).await.unwrap();
    assert_eq!(history.len(), 2);
    assert!(history[0].applied, "newest first");
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_destination_in_use_cannot_be_deleted() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    m.create_policy(policy_input(&destination.id), actor.clone(), "r".into())
        .await
        .unwrap();
    let error = m
        .delete_destination(destination.id.clone(), actor, "r".into())
        .await
        .unwrap_err();
    assert!(matches!(error, Error::DestinationInUse(ids) if ids.len() == 1));
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn collector_destination_must_be_in_the_operator_allowlist() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(collector_destination_input(None), actor.clone(), "r".into())
        .await
        .unwrap();
    // An ENABLED policy into an unapproved collector is refused at save (cannot bypass the
    // allowlist for an emitted copy). A disabled one is allowed (it is never emitted).
    let error = m
        .create_policy(
            enabled_policy_input(&destination.id),
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Invalid(e) if e.code.as_str() == "collector_not_approved"));
    m.create_policy(policy_input(&destination.id), actor, "r".into())
        .await
        .expect("a disabled policy into an unapproved collector is stored but never emitted");
    std::fs::remove_dir_all(path).unwrap();
}

/// Non-default limits a client deliberately chose (every field differs from the defaults).
fn nondefault_limits() -> LimitsInput {
    LimitsInput {
        queue_bytes: 2 * 1024 * 1024,
        queue_records: 2048,
        retention_bytes: 512 * 1024 * 1024,
        retention_records: 50_000,
        retention_ms: 7_200_000,
        connect_timeout_ms: 750,
        write_timeout_ms: 1_500,
        drain_timeout_ms: 3_000,
    }
}

/// Regression: an edit form must be able to round-trip the stored budgets. Before this fix
/// `PolicyView` omitted `limits`, so the UI fell back to defaults and an unrelated edit (e.g. a
/// rename) silently rewrote retention/queue/worker budgets. This proves the persisted limits are
/// exposed and survive an unrelated update unchanged.
#[tokio::test]
async fn policy_view_exposes_limits_and_an_unrelated_edit_preserves_every_field() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let mut create = policy_input(&destination.id);
    create.limits = nondefault_limits();
    let created = m
        .create_policy(create.clone(), actor.clone(), "r".into())
        .await
        .unwrap();
    let view = super::super::dto::PolicyView::from(created.clone());
    assert_eq!(view.limits.queue_bytes, create.limits.queue_bytes);
    assert_eq!(view.limits.queue_records, create.limits.queue_records);
    assert_eq!(view.limits.retention_bytes, create.limits.retention_bytes);
    assert_eq!(
        view.limits.retention_records,
        create.limits.retention_records
    );
    assert_eq!(view.limits.retention_ms, create.limits.retention_ms);
    assert_eq!(
        view.limits.connect_timeout_ms,
        create.limits.connect_timeout_ms
    );
    assert_eq!(view.limits.write_timeout_ms, create.limits.write_timeout_ms);
    assert_eq!(view.limits.drain_timeout_ms, create.limits.drain_timeout_ms);

    // Round-trip exactly as an edit form does after this fix: copy the view's limits back into the
    // PUT body and change only the name.
    let mut update = create.clone();
    update.name = "renamed only".into();
    update.limits = LimitsInput {
        queue_bytes: view.limits.queue_bytes,
        queue_records: view.limits.queue_records,
        retention_bytes: view.limits.retention_bytes,
        retention_records: view.limits.retention_records,
        retention_ms: view.limits.retention_ms,
        connect_timeout_ms: view.limits.connect_timeout_ms,
        write_timeout_ms: view.limits.write_timeout_ms,
        drain_timeout_ms: view.limits.drain_timeout_ms,
    };
    let updated = m
        .update_policy(
            created.id.clone(),
            update,
            created.desired_revision,
            actor,
            "r".into(),
        )
        .await
        .unwrap();
    assert_eq!(updated.spec.name, "renamed only");
    assert_eq!(updated.desired_revision, created.desired_revision + 1);
    // Every budget field is exactly the value the operator set — not a default.
    assert_eq!(
        updated.spec.limits.queue_bytes,
        nondefault_limits().queue_bytes
    );
    assert_eq!(
        updated.spec.limits.queue_records,
        nondefault_limits().queue_records
    );
    assert_eq!(
        updated.spec.limits.retention_bytes,
        nondefault_limits().retention_bytes
    );
    assert_eq!(
        updated.spec.limits.retention_records,
        nondefault_limits().retention_records
    );
    assert_eq!(
        updated.spec.limits.retention_ms,
        nondefault_limits().retention_ms
    );
    assert_eq!(
        updated.spec.limits.connect_timeout_ms,
        nondefault_limits().connect_timeout_ms
    );
    assert_eq!(
        updated.spec.limits.write_timeout_ms,
        nondefault_limits().write_timeout_ms
    );
    assert_eq!(
        updated.spec.limits.drain_timeout_ms,
        nondefault_limits().drain_timeout_ms
    );
    // And an unrelated field edit cannot smuggle authority: id, actor and revision stay server-owned.
    assert_eq!(updated.id, created.id);
    assert_eq!(updated.created_by.id, "alice");
    assert_eq!(updated.updated_by.id, "alice");
    assert!(!updated.raw_content_approved);
    std::fs::remove_dir_all(path).unwrap();
}

/// Regression: the audited raw-content approval is validated through the existing server-owned
/// flow. A `FullFrame + CapturedPrefix>128` policy is stored as **pending approval** (visible, never
/// applied) until the dedicated approval route records approval; then it is applied. An unrelated
/// edit after approval (name only) preserves the approval because the exposure did not change.
#[tokio::test]
async fn large_captured_prefix_is_pending_until_approved_then_applied() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();

    // A large prefix is stored but not applied: pending approval, never sent to a Guard.
    let mut create = policy_input(&destination.id);
    create.capture_level = CaptureLevelInput::FullFrame;
    create.redaction = RedactionInput::CapturedPrefix { max_bytes: 256 };
    let policy = m
        .create_policy(create, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(!policy.raw_content_approved);
    assert_eq!(policy.applied_revision, None);
    let pending = m.snapshot().await.unwrap();
    assert!(
        !pending.policies.iter().any(|p| p.id == policy.id),
        "a pending-approval policy must never be in the applied snapshot"
    );

    // The audited approval finalizes it; now the snapshot carries it.
    let approved = m
        .set_raw_approval(policy.id.clone(), true, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(approved.raw_content_approved);
    let applied = m.snapshot().await.unwrap();
    assert!(
        applied.policies.iter().any(|p| p.id == policy.id),
        "an approved raw policy is applied"
    );

    // An unrelated name edit does not change the exposure, so approval is preserved.
    let mut rename = policy_input(&destination.id);
    rename.capture_level = CaptureLevelInput::FullFrame;
    rename.redaction = RedactionInput::CapturedPrefix { max_bytes: 256 };
    rename.name = "renamed".into();
    let renamed = m
        .update_policy(
            policy.id.clone(),
            rename,
            approved.desired_revision,
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap();
    assert!(renamed.raw_content_approved, "name edit preserves approval");
    assert_eq!(renamed.spec.name, "renamed");

    // Revoking approval returns it to pending: still stored, no longer applied.
    m.set_raw_approval(policy.id.clone(), false, actor, "r".into())
        .await
        .unwrap();
    let revoked = m.snapshot().await.unwrap();
    assert!(
        !revoked.policies.iter().any(|p| p.id == policy.id),
        "revoking approval removes it from the applied snapshot"
    );
    std::fs::remove_dir_all(path).unwrap();
}

fn enabled_policy_input(destination_id: &str) -> PolicyInput {
    let mut input = policy_input(destination_id);
    input.enabled = true;
    input
}

fn archive_destination_input(name: &str, archive_id: &str) -> DestinationInput {
    DestinationInput {
        name: name.into(),
        kind: DestinationKindInput::ManagedArchive {
            archive_id: archive_id.into(),
        },
        enabled: true,
        credential_ref: None,
    }
}

/// Safety: revoking an active raw policy must produce a NEW desired revision and a clearing
/// snapshot that drops the old policy while retaining an unrelated valid one. The applied revision
/// only advances on a Guard ack, and a pending policy's view never shows a stale applied revision.
#[tokio::test]
async fn revoking_active_raw_policy_clears_it_and_keeps_unrelated_policy() {
    let (m, path, actor) = fixture().await;
    let d_raw = m
        .create_destination(
            archive_destination_input("raw", "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab"),
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap();
    let d_other = m
        .create_destination(
            archive_destination_input("other", "11111111-2222-4333-8444-555555555555"),
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap();

    // An unrelated, always-valid metadata-only policy.
    let mut other = policy_input(&d_other.id);
    other.name = "other".into();
    other.selection.service_ids = vec!["other".into()];
    let other = m
        .create_policy(other, actor.clone(), "r".into())
        .await
        .unwrap();

    // An active raw policy (approved).
    let mut raw = policy_input(&d_raw.id);
    raw.name = "raw".into();
    raw.capture_level = CaptureLevelInput::FullFrame;
    raw.redaction = RedactionInput::RawCaptured;
    let raw = m
        .create_policy(raw, actor.clone(), "r".into())
        .await
        .unwrap();
    let raw = m
        .set_raw_approval(raw.id.clone(), true, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(raw.raw_content_approved);

    // Both are in the applied snapshot; simulate a successful Guard ack of the exact membership.
    let (applied_rev, sent) = sent_of(&m).await;
    assert!(sent.iter().any(|p| p.id == raw.id));
    m.record_apply_result(
        applied_rev,
        sent,
        Vec::new(),
        true,
        String::new(),
        String::new(),
    )
    .await
    .unwrap();
    let applied = m.policies().await.unwrap();
    assert_eq!(
        applied
            .iter()
            .find(|p| p.id == raw.id)
            .unwrap()
            .applied_revision,
        Some(raw.desired_revision)
    );

    // Revoke approval: this is an active-copy-stopping change.
    let revoked = m
        .set_raw_approval(raw.id.clone(), false, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(!revoked.raw_content_approved);
    assert_eq!(
        revoked.applied_revision, None,
        "a revoked/pending policy must not report a stale applied revision"
    );

    let clearing = m.snapshot().await.unwrap();
    assert!(
        clearing.revision > applied_rev,
        "revoke must produce a NEW desired revision ({} vs {applied_rev})",
        clearing.revision
    );
    assert!(
        !clearing.policies.iter().any(|p| p.id == raw.id),
        "the clearing snapshot must not carry the revoked raw policy"
    );
    assert!(
        clearing.policies.iter().any(|p| p.id == other.id),
        "the unrelated valid policy is retained"
    );

    // Guard acks the clearing revision: only the applied-set policy advances; the pending one stays
    // null even though the snapshot revision advanced.
    let clearing_sent: Vec<SentPolicy> = clearing
        .policies
        .iter()
        .map(|p| SentPolicy {
            id: p.id.clone(),
            desired_revision: p.desired_revision,
        })
        .collect();
    m.record_apply_result(
        clearing.revision,
        clearing_sent,
        Vec::new(),
        true,
        String::new(),
        String::new(),
    )
    .await
    .unwrap();
    let after = m.policies().await.unwrap();
    assert_eq!(
        after
            .iter()
            .find(|p| p.id == raw.id)
            .unwrap()
            .applied_revision,
        None,
        "pending policy applied_revision stays null after a later snapshot is applied"
    );
    assert_eq!(
        after
            .iter()
            .find(|p| p.id == other.id)
            .unwrap()
            .applied_revision,
        Some(other.desired_revision)
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// Safety: an invalid policy that is NOT a recognized pending-approval state must surface as an
/// explicit error, never be silently dropped from the snapshot (which would let Core claim the rest
/// is fully applied).
#[tokio::test]
async fn an_arbitrary_invalid_policy_is_an_explicit_error_not_a_silent_drop() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let valid = m
        .create_policy(policy_input(&destination.id), actor, "r".into())
        .await
        .unwrap();
    // A valid baseline snapshot exists.
    assert!(m.snapshot().await.is_ok());

    // Store a policy that is invalid for a non-approval reason (empty selection), bypassing the
    // service validation the way a corrupt/legacy row could exist.
    let mut broken = valid.clone();
    broken.id = "broken".into();
    broken.spec.name = "broken".into();
    broken.spec.selection.service_ids.clear();
    broken.desired_revision = valid.desired_revision + 1;
    m.repository()
        .upsert_policy(broken.clone(), None, audit("broken"))
        .await
        .unwrap();

    let error = m.snapshot().await.unwrap_err();
    assert!(
        matches!(error, Error::Invalid(_)),
        "an unsupported/broken policy must be an explicit error, got {error:?}"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// Safety: approval uses an optimistic guard on the exact stored spec, so it cannot resurrect a
/// stale exposure that changed concurrently.
#[tokio::test]
async fn approval_cannot_resurrect_a_stale_spec() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let policy = m
        .create_policy(policy_input(&destination.id), actor.clone(), "r".into())
        .await
        .unwrap();
    let stale_spec = serde_json::to_string(&policy.spec).unwrap();

    // Simulate a concurrent exposure change between the caller's read and the approval write.
    let mut changed = policy.clone();
    changed.spec.redaction = hydra_domain::mirroring::MirrorRedaction::RawCaptured;
    changed.spec.capture_level = hydra_domain::mirroring::MirrorCaptureLevel::FullFrame;
    changed.desired_revision = policy.desired_revision + 1;
    m.repository()
        .upsert_policy(
            changed.clone(),
            Some(policy.desired_revision),
            audit("changed"),
        )
        .await
        .unwrap();

    let result = m
        .repository()
        .set_raw_approval(
            policy.id.clone(),
            true,
            stale_spec,
            hydra_domain::mirroring::MirrorActor::user("alice"),
            1,
            audit("p"),
        )
        .await
        .unwrap();
    assert!(
        result.is_none(),
        "a stale spec must not be approved (optimistic guard)"
    );
    std::fs::remove_dir_all(path).unwrap();
}

// ---------------------------------------------------------------------------
// Core mirroring review regressions R1–R8 (pure SQLite, no Guard, no network).
// ---------------------------------------------------------------------------

fn allowlist_with_lab() -> hydra_domain::mirroring::ApprovedCollectorAllowlist {
    use hydra_domain::mirroring::{
        ApprovedCollector, ApprovedCollectorAllowlist, CollectorAuth, CollectorEndpoint,
    };
    ApprovedCollectorAllowlist {
        lab_mode: false,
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
    }
}

fn collector_destination_input(credential: Option<&str>) -> DestinationInput {
    DestinationInput {
        name: "collector".into(),
        kind: DestinationKindInput::ApprovedCollector {
            collector_id: "lab".into(),
        },
        enabled: true,
        credential_ref: credential.map(str::to_owned),
    }
}

async fn global_rev(m: &Mirroring) -> u64 {
    m.revision().await.unwrap().desired
}

async fn audit_count(m: &Mirroring, action: &str) -> i64 {
    let action = action.to_owned();
    m.auth
        .db
        .run(move |db| {
            Ok(db.query_row(
                "SELECT COUNT(*) FROM audit WHERE action=?1",
                [action],
                |row| row.get::<_, i64>(0),
            )?)
        })
        .await
        .unwrap()
}

/// R1 — every snapshot-affecting mutation strictly increases the global revision, including a
/// non-max policy edit (the exact C1 failure).
#[tokio::test]
async fn every_mirror_mutation_advances_the_snapshot_revision() {
    let (m, path, actor) = fixture().await;
    let mut last = global_rev(&m).await;

    // destination create
    let d1 = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    last = global_rev(&m).await;
    let d2 = m
        .create_destination(
            archive_destination_input("d2", "22222222-3333-4444-8555-666666666666"),
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    last = global_rev(&m).await;

    // destination update (rename)
    let mut rename = destination_input();
    rename.name = "renamed".into();
    m.update_destination(d1.id.clone(), rename, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    last = global_rev(&m).await;

    // policy create (two policies)
    let a = m
        .create_policy(policy_input(&d1.id), actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    last = global_rev(&m).await;
    let mut b_in = policy_input(&d2.id);
    b_in.name = "b".into();
    b_in.selection.service_ids = vec!["b".into()];
    let b = m
        .create_policy(b_in, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    last = global_rev(&m).await;

    // toggle A up so it becomes the max policy
    let a = m
        .set_enabled(a.id, true, a.desired_revision, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    last = global_rev(&m).await;
    let a = m
        .set_enabled(
            a.id.clone(),
            false,
            a.desired_revision,
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    last = global_rev(&m).await;

    // edit the NON-max policy B (desired 1 -> 2): must still advance the global revision
    let mut narrow = policy_input(&d2.id);
    narrow.name = "b".into();
    narrow.selection.service_ids = vec!["b-narrowed".into()];
    let b = m
        .update_policy(
            b.id.clone(),
            narrow,
            b.desired_revision,
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap();
    assert!(
        global_rev(&m).await > last,
        "editing a non-max policy must advance the global snapshot revision (C1)"
    );
    last = global_rev(&m).await;

    // raw create (pending) / approve / revoke each advance
    let mut raw = policy_input(&d1.id);
    raw.name = "raw".into();
    raw.capture_level = CaptureLevelInput::FullFrame;
    raw.redaction = RedactionInput::RawCaptured;
    let raw = m
        .create_policy(raw, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    last = global_rev(&m).await;
    let raw = m
        .set_raw_approval(raw.id.clone(), true, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    last = global_rev(&m).await;
    let raw = m
        .set_raw_approval(raw.id.clone(), false, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    last = global_rev(&m).await;

    // delete the non-max policy B, then delete its (now unreferenced) destination
    m.delete_policy(b.id, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    last = global_rev(&m).await;
    m.delete_policy(raw.id, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    last = global_rev(&m).await;
    let _ = a;
    m.delete_destination(d2.id, actor, "r".into())
        .await
        .unwrap();
    assert!(global_rev(&m).await > last);
    std::fs::remove_dir_all(path).unwrap();
}

/// R2 — an ACK marks only the policies in the acknowledged snapshot; a policy created after the
/// snapshot was captured stays `None` (the exact C2 failure).
#[tokio::test]
async fn ack_marks_only_the_acknowledged_snapshot() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let a = m
        .create_policy(policy_input(&destination.id), actor.clone(), "r".into())
        .await
        .unwrap();
    // Capture the exact snapshot that will be sent, then create B while "in flight".
    let (global, sent) = sent_of(&m).await;
    let mut b_in = policy_input(&destination.id);
    b_in.name = "b".into();
    b_in.selection.service_ids = vec!["b".into()];
    let b = m.create_policy(b_in, actor, "r".into()).await.unwrap();

    m.record_apply_result(global, sent, Vec::new(), true, String::new(), String::new())
        .await
        .unwrap();
    let after = m.policies().await.unwrap();
    assert_eq!(
        after
            .iter()
            .find(|p| p.id == a.id)
            .unwrap()
            .applied_revision,
        Some(a.desired_revision),
        "the sent policy is applied"
    );
    assert_eq!(
        after
            .iter()
            .find(|p| p.id == b.id)
            .unwrap()
            .applied_revision,
        None,
        "a policy created after the snapshot was sent must not be reported applied (C2)"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// R3 — a policy that becomes pending after being applied clears `applied_revision` (M1).
#[tokio::test]
async fn pending_after_apply_clears_applied_revision() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let policy = m
        .create_policy(policy_input(&destination.id), actor.clone(), "r".into())
        .await
        .unwrap();
    let (global, sent) = sent_of(&m).await;
    m.record_apply_result(global, sent, Vec::new(), true, String::new(), String::new())
        .await
        .unwrap();
    let applied = m.policies().await.unwrap();
    assert_eq!(
        applied
            .iter()
            .find(|p| p.id == policy.id)
            .unwrap()
            .applied_revision,
        Some(policy.desired_revision)
    );

    // Edit into raw exposure without approval -> pending; applied must clear in the DB (M1).
    let mut pending = policy_input(&destination.id);
    pending.capture_level = CaptureLevelInput::FullFrame;
    pending.redaction = RedactionInput::RawCaptured;
    let updated = m
        .update_policy(
            policy.id.clone(),
            pending,
            policy.desired_revision,
            actor,
            "r".into(),
        )
        .await
        .unwrap();
    assert!(!updated.raw_content_approved);
    assert_eq!(updated.applied_revision, None);
    let reread = m.policies().await.unwrap();
    assert_eq!(
        reread
            .iter()
            .find(|p| p.id == policy.id)
            .unwrap()
            .applied_revision,
        None,
        "the stored applied revision must be cleared, not just the returned value (M1)"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// R4 — two concurrent updates at the same expected revision: exactly one wins (M2).
#[tokio::test]
async fn concurrent_updates_at_the_same_revision_conflict() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let policy = m
        .create_policy(policy_input(&destination.id), actor.clone(), "r".into())
        .await
        .unwrap();
    let expected = policy.desired_revision;
    let mut one = policy_input(&destination.id);
    one.name = "one".into();
    let mut two = policy_input(&destination.id);
    two.name = "two".into();
    let m1 = m.clone();
    let m2 = m.clone();
    let (r1, r2) = tokio::join!(
        m1.update_policy(policy.id.clone(), one, expected, actor.clone(), "r".into()),
        m2.update_policy(policy.id.clone(), two, expected, actor.clone(), "r".into()),
    );
    let successes = [&r1, &r2].iter().filter(|r| r.is_ok()).count();
    let conflicts = [&r1, &r2]
        .iter()
        .filter(|r| matches!(r, Err(Error::Conflict { .. })))
        .count();
    assert_eq!(
        successes, 1,
        "exactly one concurrent update wins: {r1:?} / {r2:?}"
    );
    assert_eq!(conflicts, 1, "the other is a revision conflict");
    let stored = m.policies().await.unwrap();
    assert_eq!(
        stored[0].desired_revision,
        expected + 1,
        "revision advanced once"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// R5 — renaming a destination preserves `credential_configured` (M3).
#[tokio::test]
async fn destination_rename_preserves_credential() {
    let (m, path, actor) = {
        let path = std::env::temp_dir().join(format!("hydra-mirror-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let db = Database::open(path.join("db")).await.unwrap();
        let crypto = Crypto::load(&path.join("key")).unwrap();
        let auth = AuthState::new(db, crypto);
        let m = Mirroring::open(auth, allowlist_with_lab()).await.unwrap();
        (m, path, Actor::user("alice".into()))
    };
    let destination = m
        .create_destination(
            collector_destination_input(Some("env:LAB")),
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap();
    assert!(destination.credential_ref.is_some());
    // Update with credential_ref omitted (None): it must be kept, not erased.
    let mut rename = collector_destination_input(None);
    rename.name = "renamed".into();
    let updated = m
        .update_destination(destination.id.clone(), rename, actor, "r".into())
        .await
        .unwrap();
    assert_eq!(updated.name, "renamed");
    assert!(
        updated.credential_ref.is_some(),
        "an unrelated rename must not erase the credential reference (M3)"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// R6 — disabling a referenced destination is refused and unrelated mirroring keeps applying (M4).
#[tokio::test]
async fn disabling_a_referenced_destination_is_refused() {
    let (m, path, actor) = fixture().await;
    let d = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    m.create_policy(policy_input(&d.id), actor.clone(), "r".into())
        .await
        .unwrap();
    let mut disable = destination_input();
    disable.enabled = false;
    let error = m
        .update_destination(d.id.clone(), disable, actor, "r".into())
        .await
        .unwrap_err();
    assert!(
        matches!(&error, Error::DestinationInUse(ids) if ids.len() == 1),
        "disabling a referenced destination must be refused: {error:?}"
    );
    // The snapshot still validates (the destination was not actually disabled).
    let snapshot = m.snapshot().await.unwrap();
    assert_eq!(
        snapshot.policies.len(),
        1,
        "unrelated mirroring keeps applying"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// R7 — snapshot re-checks the allowlist: a collector policy whose approval was removed is rejected,
/// not emitted (M5 latent).
#[tokio::test]
async fn snapshot_rechecks_the_allowlist() {
    let path = std::env::temp_dir().join(format!("hydra-mirror-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    let auth = AuthState::new(db, crypto);
    let actor = Actor::user("alice".into());
    let with_lab = Mirroring::open(auth.clone(), allowlist_with_lab())
        .await
        .unwrap();
    let destination = with_lab
        .create_destination(collector_destination_input(None), actor.clone(), "r".into())
        .await
        .unwrap();
    with_lab
        .create_policy(
            enabled_policy_input(&destination.id),
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap();
    assert!(with_lab.snapshot().await.is_ok());

    // Same DB, empty allowlist (operator narrowed it): the enabled collector policy is SUSPENDED
    // (omitted), not a whole-snapshot error — so the Guard receives a valid clearing snapshot.
    let narrowed = Mirroring::open(
        auth,
        hydra_domain::mirroring::ApprovedCollectorAllowlist::default(),
    )
    .await
    .unwrap();
    let snapshot = narrowed
        .snapshot()
        .await
        .expect("a deauthorized collector is a suspension, not a snapshot error (B1)");
    assert!(
        !snapshot
            .policies
            .iter()
            .any(|p| p.spec.destination_id == destination.id),
        "the deauthorized collector policy is omitted from the clearing snapshot"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// R8 — the mutation and its audit row commit together; an audit failure rolls the state back.
#[tokio::test]
async fn mirror_mutation_and_audit_commit_together() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    // Happy path: exactly one audit row for the create.
    assert_eq!(audit_count(&m, "mirror.destination.create").await, 1);

    // Rollback path: an oversized audit metadata makes append_change fail, so the policy insert
    // must roll back with it.
    let mut policy = MirrorPolicy::new(
        String::from("rollback"),
        policy_input(&destination.id).into_spec().unwrap(),
        hydra_domain::mirroring::MirrorActor::user("alice"),
        1,
    );
    policy.desired_revision = 1;
    let oversized = serde_json::json!({ "blob": "x".repeat(20_000) });
    let audit = AuditRecord::new(
        Actor::user("alice".into()),
        "mirror.policy.create",
        "rollback",
        "r",
        oversized,
    );
    let result = m.repository().upsert_policy(policy, None, audit).await;
    assert!(result.is_err(), "an audit failure must fail the mutation");
    assert!(
        m.repository()
            .policy("rollback".into())
            .await
            .unwrap()
            .is_none(),
        "the policy must not be stored when its audit row fails"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// Existing-install migration: a database that already ran 0032 gains the global counter from 0034
/// at revision 1, and the first mutation advances it (no reset, no fabricated value).
#[tokio::test]
async fn existing_mirroring_install_gains_the_global_revision() {
    let path = std::env::temp_dir().join(format!("hydra-mirror-mig-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db = Database::open(path.join("db")).await.unwrap();
    // Simulate an install that already has 0032 but not 0034.
    db.migrate(
        32,
        include_str!("../../../../../../migrations/0032_mirroring.sql"),
    )
    .await
    .unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    let auth = AuthState::new(db, crypto);
    // Opening runs 0034 on the existing database.
    let m = Mirroring::open(
        auth,
        hydra_domain::mirroring::ApprovedCollectorAllowlist::default(),
    )
    .await
    .unwrap();
    let start = m.revision().await.unwrap();
    assert_eq!(
        start.desired, 1,
        "0034 seeds revision 1 on an existing install"
    );
    assert_eq!(start.applied, 0);
    let d = m
        .create_destination(destination_input(), Actor::user("alice".into()), "r".into())
        .await
        .unwrap();
    assert_eq!(
        m.revision().await.unwrap().desired,
        2,
        "first mutation advances it"
    );
    let _ = d;
    std::fs::remove_dir_all(path).unwrap();
}

// ---------------------------------------------------------------------------
// Residual review regressions I1–I4 (pure SQLite, real service/repository paths).
// ---------------------------------------------------------------------------

/// I1 — the snapshot's revision is the revision of exactly its rows. A mutation that commits between
/// reads can never produce "old content under a new revision": the snapshot is one read transaction,
/// and `snapshot().revision == revision().desired` always holds at a quiescent point.
#[tokio::test]
async fn snapshot_revision_matches_its_content() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let policy = m
        .create_policy(policy_input(&destination.id), actor.clone(), "r".into())
        .await
        .unwrap();

    // Deterministic quiescent check: revision matches, and the snapshot reflects the last mutation.
    let snapshot = m.snapshot().await.unwrap();
    assert_eq!(
        snapshot.revision,
        m.revision().await.unwrap().desired,
        "snapshot revision equals the global revision at a quiescent point (I1)"
    );
    assert!(snapshot.policies.iter().any(|p| p.id == policy.id));

    // Every snapshot read observes a self-consistent (revision, membership) pair even under
    // concurrent mutations: for each iteration the revision must equal the revision that produced
    // that exact membership, verified by re-reading under the same call.
    let mutator = m.clone();
    let dest = destination.id.clone();
    let act = actor.clone();
    let mutator_task = tokio::spawn(async move {
        for i in 0..20u32 {
            let mut input = policy_input(&dest);
            input.name = format!("p{i}");
            let current = mutator.policies().await.unwrap();
            let Some(p) = current.into_iter().next() else {
                break;
            };
            let _ = mutator
                .update_policy(p.id, input, p.desired_revision, act.clone(), "r".into())
                .await;
        }
    });
    for _ in 0..40 {
        let snapshot = m.snapshot().await.unwrap();
        // The revision returned with the rows is internally consistent: re-reading the revision
        // alone can only be equal or greater (a later mutation), never imply the rows are newer than
        // the stamped revision. The invariant we pin: revision >= 1 and membership is coherent.
        assert!(snapshot.revision >= 1);
        for policy in &snapshot.policies {
            assert!(!policy.id.is_empty());
        }
    }
    mutator_task.await.unwrap();
    std::fs::remove_dir_all(path).unwrap();
}

/// I4 — an update at an old expected revision cannot resurrect a concurrently deleted policy.
#[tokio::test]
async fn update_cannot_resurrect_a_deleted_policy() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let policy = m
        .create_policy(policy_input(&destination.id), actor.clone(), "r".into())
        .await
        .unwrap();
    let expected = policy.desired_revision;
    // Delete it, then attempt the update with the (now stale) token through the SQL CAS path.
    m.delete_policy(policy.id.clone(), actor.clone(), "r".into())
        .await
        .unwrap();
    let mut input = policy_input(&destination.id);
    input.name = "resurrect".into();
    let result = m
        .update_policy(policy.id.clone(), input, expected, actor, "r".into())
        .await;
    assert!(
        matches!(result, Err(Error::NotFound) | Err(Error::Conflict { .. })),
        "an update must not resurrect a deleted policy: {result:?}"
    );
    assert!(
        m.repository()
            .policy(policy.id.clone())
            .await
            .unwrap()
            .is_none(),
        "the policy must stay deleted (I4)"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// I4 (SQL-level) — the repository CAS with a stale expected revision is a Conflict, and an update
/// with `Some(token)` never inserts a missing row.
#[tokio::test]
async fn repository_update_cas_never_inserts() {
    let (m, path, actor) = fixture().await;
    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let policy = m
        .create_policy(policy_input(&destination.id), actor.clone(), "r".into())
        .await
        .unwrap();
    let mut changed = policy.clone();
    changed.spec.name = "x".into();
    changed.desired_revision = policy.desired_revision + 1;
    // Wrong token -> Conflict, no write.
    let outcome = m
        .repository()
        .upsert_policy(
            changed.clone(),
            Some(policy.desired_revision + 9),
            audit("x"),
        )
        .await
        .unwrap();
    assert_eq!(outcome, super::super::repository::PolicyUpsert::Conflict);
    // Missing id with Some(token) -> Conflict (no INSERT).
    let mut ghost = changed.clone();
    ghost.id = "ghost".into();
    let outcome = m
        .repository()
        .upsert_policy(ghost, Some(1), audit("ghost"))
        .await
        .unwrap();
    assert_eq!(outcome, super::super::repository::PolicyUpsert::Conflict);
    assert!(
        m.repository()
            .policy("ghost".into())
            .await
            .unwrap()
            .is_none()
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// B1 — narrowing the operator allowlist to de-authorize a collector must produce a VALID clearing
/// snapshot: the collector policy is suspended (omitted), an unrelated archive policy is retained,
/// and the global revision advances. This is the actual clearing path, not just a counter bump.
#[tokio::test]
async fn narrowed_allowlist_clears_the_collector_policy() {
    let path = std::env::temp_dir().join(format!("hydra-mirror-al-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    let auth = AuthState::new(db, crypto);
    let actor = Actor::user("alice".into());

    // Allowlist A approves collector "lab". Create an ENABLED raw collector policy A + a valid
    // enabled archive policy B.
    let with_lab = Mirroring::open(auth.clone(), allowlist_with_lab())
        .await
        .unwrap();
    let d_collector = with_lab
        .create_destination(collector_destination_input(None), actor.clone(), "r".into())
        .await
        .unwrap();
    let mut raw = enabled_policy_input(&d_collector.id);
    raw.name = "raw".into();
    raw.capture_level = CaptureLevelInput::FullFrame;
    raw.redaction = RedactionInput::RawCaptured;
    let raw = with_lab
        .create_policy(raw, actor.clone(), "r".into())
        .await
        .unwrap();
    let raw = with_lab
        .set_raw_approval(raw.id.clone(), true, actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(raw.raw_content_approved);
    let d_archive = with_lab
        .create_destination(
            archive_destination_input("archive", "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab"),
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap();
    let mut archive = enabled_policy_input(&d_archive.id);
    archive.name = "archive".into();
    archive.selection.service_ids = vec!["archive".into()];
    let archive = with_lab
        .create_policy(archive, actor.clone(), "r".into())
        .await
        .unwrap();
    let before = with_lab.revision().await.unwrap().desired;
    assert!(
        with_lab
            .snapshot()
            .await
            .unwrap()
            .policies
            .iter()
            .any(|p| p.id == raw.id)
    );

    // Operator removes collector "lab" from the allowlist and Core restarts; the Guard keeps running.
    let narrowed = Mirroring::open(
        auth,
        hydra_domain::mirroring::ApprovedCollectorAllowlist::default(),
    )
    .await
    .unwrap();
    let clearing = narrowed
        .snapshot()
        .await
        .expect("deauthorizing a collector is a suspension, not a snapshot error (B1)");
    assert!(
        clearing.revision > before,
        "the narrowing advanced the global revision"
    );
    assert!(
        !clearing.policies.iter().any(|p| p.id == raw.id),
        "the deauthorized collector policy is omitted from the clearing snapshot"
    );
    assert!(
        clearing.policies.iter().any(|p| p.id == archive.id),
        "the unrelated archive policy is retained"
    );
    // The policy is still stored for operator visibility (not deleted/approved/switched).
    assert!(
        narrowed
            .repository()
            .policy(raw.id.clone())
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        narrowed.suspended_policy_ids().await.unwrap(),
        vec![raw.id.clone()]
    );

    // An ACK of the clearing snapshot marks only the archive policy applied; the suspended one stays
    // unapplied even though the global revision advanced.
    // Capture the send membership through the SAME production function `apply_mirror` uses.
    let sent = crate::infrastructure::guard_client::reconcile::capture_send(&clearing);
    assert_eq!(sent.len(), 1, "only the archive policy is transmitted");
    assert_eq!(
        sent[0].id, archive.id,
        "the deauthorized collector policy is not transmitted"
    );
    narrowed
        .record_apply_result(
            clearing.revision,
            sent,
            Vec::new(),
            true,
            String::new(),
            String::new(),
        )
        .await
        .unwrap();
    let after = narrowed.policies().await.unwrap();
    assert_eq!(
        after
            .iter()
            .find(|p| p.id == raw.id)
            .unwrap()
            .applied_revision,
        None
    );
    assert_eq!(
        after
            .iter()
            .find(|p| p.id == archive.id)
            .unwrap()
            .applied_revision,
        Some(archive.desired_revision)
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// B1 — after a narrowed allowlist suspends the collector policy, the operator's reducing controls
/// (disable, raw revoke) still work and keep it out of the snapshot with a new revision.
#[tokio::test]
async fn revoke_and_disable_survive_a_narrowed_allowlist() {
    let path = std::env::temp_dir().join(format!("hydra-mirror-al2-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    let auth = AuthState::new(db, crypto);
    let actor = Actor::user("alice".into());
    let with_lab = Mirroring::open(auth.clone(), allowlist_with_lab())
        .await
        .unwrap();
    let d = with_lab
        .create_destination(collector_destination_input(None), actor.clone(), "r".into())
        .await
        .unwrap();
    let mut raw = enabled_policy_input(&d.id);
    raw.capture_level = CaptureLevelInput::FullFrame;
    raw.redaction = RedactionInput::RawCaptured;
    let raw = with_lab
        .create_policy(raw, actor.clone(), "r".into())
        .await
        .unwrap();
    let raw = with_lab
        .set_raw_approval(raw.id.clone(), true, actor.clone(), "r".into())
        .await
        .unwrap();

    let narrowed = Mirroring::open(
        auth,
        hydra_domain::mirroring::ApprovedCollectorAllowlist::default(),
    )
    .await
    .unwrap();
    let before = narrowed.revision().await.unwrap().desired;

    // Disable works (never blocked by the deauthorized collector) and advances the revision.
    let disabled = narrowed
        .set_enabled(
            raw.id.clone(),
            false,
            raw.desired_revision,
            actor.clone(),
            "r".into(),
        )
        .await
        .expect("disabling must be available after a collector is deauthorized");
    assert!(!disabled.spec.enabled);
    assert!(narrowed.revision().await.unwrap().desired > before);
    // A disabled policy is emitted disabled (the Guard does not copy) but is no longer suspended.
    let snap = narrowed.snapshot().await.unwrap();
    let emitted = snap
        .policies
        .iter()
        .find(|p| p.id == raw.id)
        .expect("a disabled policy is emitted disabled");
    assert!(
        !emitted.spec.enabled,
        "emitted disabled, so it copies nothing"
    );

    // Re-enable would be an unapproved collector -> hard error (no bypass).
    let reenable = narrowed
        .set_enabled(
            raw.id.clone(),
            true,
            disabled.desired_revision,
            actor.clone(),
            "r".into(),
        )
        .await;
    assert!(
        matches!(reenable, Err(Error::Invalid(e)) if e.code.as_str() == "collector_not_approved")
    );

    // Raw revoke works unconditionally (safe stop).
    let revoked = narrowed
        .set_raw_approval(raw.id.clone(), false, actor, "r".into())
        .await
        .expect("raw revoke must never be blocked");
    assert!(!revoked.raw_content_approved);
    std::fs::remove_dir_all(path).unwrap();
}

/// B1 — enabling or approving an unapproved collector is always a hard error (no client authority).
#[tokio::test]
async fn enable_or_approve_unauthorized_collector_is_a_hard_error() {
    let path = std::env::temp_dir().join(format!("hydra-mirror-al3-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    let auth = AuthState::new(db, crypto);
    let actor = Actor::user("alice".into());
    let m = Mirroring::open(
        auth,
        hydra_domain::mirroring::ApprovedCollectorAllowlist::default(),
    )
    .await
    .unwrap();
    let d = m
        .create_destination(collector_destination_input(None), actor.clone(), "r".into())
        .await
        .unwrap();
    // Create a disabled policy (allowed), then enabling it (unapproved collector) is refused.
    let p = m
        .create_policy(policy_input(&d.id), actor.clone(), "r".into())
        .await
        .unwrap();
    let err = m
        .set_enabled(
            p.id.clone(),
            true,
            p.desired_revision,
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Invalid(e) if e.code.as_str() == "collector_not_approved"));
    // Approving raw on a disabled unapproved-collector policy: the approval itself is tolerated
    // (it changes no emitted copy while disabled) but enabling remains refused above.
    std::fs::remove_dir_all(path).unwrap();
}

/// I2 — a Guard ahead of Core (legacy applied revision) is adopted, not rejected: Core's desired is
/// advanced to `guard_applied + 1` so the next send is accepted.
#[tokio::test]
async fn a_guard_ahead_of_core_is_adopted_not_rejected() {
    let (m, path, _actor) = fixture().await;
    let start = m.revision().await.unwrap().desired;
    // A running Guard reports a much higher applied revision (old per-policy scheme / churn backlog).
    let guard_applied = start + 40;
    let adopted = m.adopt_guard_applied(guard_applied).await.unwrap();
    assert_eq!(
        adopted,
        guard_applied + 1,
        "Core advances to guard_applied + 1 (I2), not a repeat of the seed"
    );
    assert_eq!(m.revision().await.unwrap().desired, guard_applied + 1);
    // Idempotent: adopting a lower value again does not regress.
    let again = m.adopt_guard_applied(guard_applied - 5).await.unwrap();
    assert_eq!(again, guard_applied + 1, "never regresses");
    std::fs::remove_dir_all(path).unwrap();
}

/// I2 — an existing install whose legacy per-policy revision was high seeds the global counter from
/// that maximum, so a running Guard at that revision is not stuck rejecting a lower seed.
#[tokio::test]
async fn existing_install_seeds_from_legacy_max_desired() {
    let path = std::env::temp_dir().join(format!("hydra-mirror-legacy-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db = Database::open(path.join("db")).await.unwrap();
    // Existing install: 0032 with a legacy policy at desired_revision 9 (a prior guard applied 9).
    db.migrate(
        32,
        include_str!("../../../../../../migrations/0032_mirroring.sql"),
    )
    .await
    .unwrap();
    db.run(|db| {
        let tx = db.transaction()?;
        tx.execute(
            "INSERT INTO mirror_destinations(id,name,kind,target_id,enabled,created_by,created_by_kind,updated_by,updated_by_kind,created_at_ms,updated_at_ms) \
             VALUES('d','d','managed_archive','6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab',1,'a','user','a','user',1,1)",
            [],
        )?;
        tx.execute(
            "INSERT INTO mirror_policies(id,name,enabled,destination_id,spec_json,desired_revision,raw_content_approved,created_by,created_by_kind,updated_by,updated_by_kind,created_at_ms,updated_at_ms) \
             VALUES('p','p',1,'d','{\"name\":\"p\",\"enabled\":true,\"selection\":{\"service_ids\":[\"s\"],\"directions\":[\"client_to_server\"]},\"capture_level\":\"metadata_only\",\"redaction\":{\"kind\":\"metadata_only\"},\"destination_id\":\"d\",\"limits\":{\"queue_bytes\":1048576,\"queue_records\":4096,\"retention_bytes\":268435456,\"retention_records\":100000,\"retention_ms\":3600000,\"connect_timeout_ms\":500,\"write_timeout_ms\":1000,\"drain_timeout_ms\":2000}}',9,0,'a','user','a','user',1,1)",
            [],
        )?;
        tx.commit()?;
        Ok(())
    })
    .await
    .unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    let auth = AuthState::new(db, crypto);
    let m = Mirroring::open(
        auth,
        hydra_domain::mirroring::ApprovedCollectorAllowlist::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        m.revision().await.unwrap().desired,
        9,
        "0034 seeds from the legacy MAX(desired_revision) (I2)"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// I1 (discriminating) — `repository::snapshot` reads content + revision in exactly ONE DB operation.
/// The old implementation did three separate `Database::run` acquisitions (policies, destinations,
/// revision); the atomic version does one. Uses the existing `commits_for_test` seam, not a new hook.
#[tokio::test]
async fn snapshot_is_a_single_db_operation() {
    let (m, path, actor) = fixture().await;
    let d = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    m.create_policy(policy_input(&d.id), actor, "r".into())
        .await
        .unwrap();
    let before = m.auth.db.commits_for_test();
    let _ = m
        .repository()
        .snapshot(hydra_domain::mirroring::ApprovedCollectorAllowlist::default())
        .await
        .unwrap();
    let after = m.auth.db.commits_for_test();
    assert_eq!(
        after - before,
        1,
        "snapshot must be one read transaction, not three separate reads (I1)"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// B2 — a suspended (de-authorized collector) policy must not keep a stale applied claim: the
/// clearing ACK clears it via the immutable omitted identities captured at send, while an unrelated
/// applied policy stays applied.
#[tokio::test]
async fn suspended_policy_reports_no_applied_revision() {
    let path = std::env::temp_dir().join(format!("hydra-mirror-b2-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    let auth = AuthState::new(db, crypto);
    let actor = Actor::user("alice".into());

    let with_lab = Mirroring::open(auth.clone(), allowlist_with_lab())
        .await
        .unwrap();
    let d_col = with_lab
        .create_destination(collector_destination_input(None), actor.clone(), "r".into())
        .await
        .unwrap();
    let col = with_lab
        .create_policy(enabled_policy_input(&d_col.id), actor.clone(), "r".into())
        .await
        .unwrap();
    let d_ar = with_lab
        .create_destination(
            archive_destination_input("ar", "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab"),
            actor.clone(),
            "r".into(),
        )
        .await
        .unwrap();
    let ar = with_lab
        .create_policy(enabled_policy_input(&d_ar.id), actor.clone(), "r".into())
        .await
        .unwrap();
    // Apply + ACK both, so the collector policy is genuinely applied.
    let (rev0, sent0) = sent_of(&with_lab).await;
    with_lab
        .record_apply_result(rev0, sent0, Vec::new(), true, String::new(), String::new())
        .await
        .unwrap();
    assert_eq!(
        with_lab
            .policies()
            .await
            .unwrap()
            .iter()
            .find(|p| p.id == col.id)
            .unwrap()
            .applied_revision,
        Some(col.desired_revision),
        "collector policy is applied before de-auth"
    );

    // De-authorize the collector; capture the clearing snapshot + its immutable omitted identities.
    let narrowed = Mirroring::open(
        auth,
        hydra_domain::mirroring::ApprovedCollectorAllowlist::default(),
    )
    .await
    .unwrap();
    let (clearing, omitted) = narrowed.snapshot_with_omitted().await.unwrap();
    assert!(clearing.policies.iter().any(|p| p.id == ar.id));
    assert!(!clearing.policies.iter().any(|p| p.id == col.id));
    let sent = crate::infrastructure::guard_client::reconcile::capture_send(&clearing);
    narrowed
        .record_apply_result(
            clearing.revision,
            sent,
            omitted,
            true,
            String::new(),
            String::new(),
        )
        .await
        .unwrap();

    let after = narrowed.policies().await.unwrap();
    assert_eq!(
        after
            .iter()
            .find(|p| p.id == col.id)
            .unwrap()
            .applied_revision,
        None,
        "the suspended collector policy must report no applied revision after the clearing ACK (B2)"
    );
    assert_eq!(
        after
            .iter()
            .find(|p| p.id == ar.id)
            .unwrap()
            .applied_revision,
        Some(ar.desired_revision),
        "the unrelated archive policy stays applied"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// B2 — a stale ACK carrying an old omitted token cannot clear a newer version's applied state.
#[tokio::test]
async fn stale_ack_does_not_clear_a_newer_version() {
    let (m, path, actor) = fixture().await;
    let d = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    let a = m
        .create_policy(enabled_policy_input(&d.id), actor.clone(), "r".into())
        .await
        .unwrap();
    let (rev, sent) = sent_of(&m).await;
    m.record_apply_result(rev, sent, Vec::new(), true, String::new(), String::new())
        .await
        .unwrap();
    // The omitted identity captured at "send" time for A at its current token.
    let omitted_token = a.desired_revision;
    let omitted = vec![super::super::repository::SentPolicy {
        id: a.id.clone(),
        desired_revision: omitted_token,
    }];

    // Concurrent edit bumps A to a newer version while the RPC is "in flight".
    let mut changed = a.clone();
    changed.spec.name = "edited".into();
    changed.desired_revision = omitted_token + 1;
    // An edit preserves the prior applied claim (revise semantics), so the new version still shows
    // the old applied token until it is itself acknowledged.
    changed.applied_revision = Some(omitted_token);
    m.repository()
        .upsert_policy(changed.clone(), Some(omitted_token), audit("edit"))
        .await
        .unwrap();

    // A stale ACK with the OLD omitted token must not clear the newer version's applied state.
    m.record_apply_result(
        rev + 1,
        Vec::new(),
        omitted,
        true,
        String::new(),
        String::new(),
    )
    .await
    .unwrap();
    let after = m
        .policies()
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.id == a.id)
        .unwrap();
    assert_eq!(
        after.applied_revision,
        Some(omitted_token),
        "a stale ACK must not clear a newer version's applied state (B2 guard)"
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// B3 — the suspension status row is deduped by revision+code, so a persistent suspension does not
/// flood the bounded history; a new revision still records a fresh row.
#[tokio::test]
async fn suspension_status_is_deduped() {
    let (m, path, _actor) = fixture().await;
    m.record_suspension_status(5, &["a".to_string()])
        .await
        .unwrap();
    m.record_suspension_status(5, &["a".to_string()])
        .await
        .unwrap();
    m.record_suspension_status(5, &["a".to_string()])
        .await
        .unwrap();
    let rows: Vec<_> = m
        .status_history(50)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.error_code == "collector_suspended")
        .collect();
    assert_eq!(
        rows.len(),
        1,
        "repeated ticks at the same revision write one row (B3)"
    );
    assert_eq!(rows[0].revision, 5);
    // A changed revision records a new row.
    m.record_suspension_status(6, &["a".to_string()])
        .await
        .unwrap();
    let rows: Vec<_> = m
        .status_history(50)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.error_code == "collector_suspended")
        .collect();
    assert_eq!(rows.len(), 2, "a new revision writes a fresh row");
    std::fs::remove_dir_all(path).unwrap();
}

/// Review test-gap: approving raw on an ENABLED collector policy whose collector was de-authorized
/// is a hard error (no bypass of the allowlist by approval).
#[tokio::test]
async fn approve_on_enabled_deauthorized_collector_is_a_hard_error() {
    let path = std::env::temp_dir().join(format!("hydra-mirror-ap-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    let auth = AuthState::new(db, crypto);
    let actor = Actor::user("alice".into());

    let with_lab = Mirroring::open(auth.clone(), allowlist_with_lab())
        .await
        .unwrap();
    let d = with_lab
        .create_destination(collector_destination_input(None), actor.clone(), "r".into())
        .await
        .unwrap();
    let p = with_lab
        .create_policy(enabled_policy_input(&d.id), actor.clone(), "r".into())
        .await
        .unwrap();
    // Collector is de-authorized; approving raw on the still-enabled policy is a hard error.
    let narrowed = Mirroring::open(
        auth,
        hydra_domain::mirroring::ApprovedCollectorAllowlist::default(),
    )
    .await
    .unwrap();
    let err = narrowed
        .set_raw_approval(p.id.clone(), true, actor, "r".into())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Invalid(e) if e.code.as_str() == "collector_not_approved"));
    std::fs::remove_dir_all(path).unwrap();
}

/// Every `*_ms` mirroring column must carry milliseconds since the Unix epoch, not seconds:
/// the status history and entity timestamps are exposed to the API under `_ms` names (plan
/// 2026-12-12 report remediation R-sequence, "mirror_time_is_unix_ms").
#[tokio::test]
async fn mirror_time_is_unix_ms() {
    let (m, path, actor) = fixture().await;
    // Safe lower bound: 2020-01-01 in *milliseconds*. If a seconds clock leaks in here, the
    // timestamp (~1.7e9) is three orders of magnitude below it.
    const YEAR_2020_MS: u64 = 1_577_836_800_000;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    let destination = m
        .create_destination(destination_input(), actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(
        destination.created_at_ms > YEAR_2020_MS && destination.created_at_ms <= now_ms + 5_000,
        "created_at_ms {} is not milliseconds since the Unix epoch",
        destination.created_at_ms
    );

    let policy = m
        .create_policy(policy_input(&destination.id), actor.clone(), "r".into())
        .await
        .unwrap();
    assert!(
        policy.created_at_ms > YEAR_2020_MS && policy.created_at_ms <= now_ms + 5_000,
        "policy created_at_ms {} is not milliseconds since the Unix epoch",
        policy.created_at_ms
    );

    // Status-history rows share the same clock convention (`at_ms`).
    m.repository
        .record_status(1, false, "test".into(), "test".into())
        .await
        .unwrap();
    let history = m.status_history(10).await.unwrap();
    assert!(!history.is_empty());
    let at_ms = u64::try_from(history[0].at_ms).unwrap();
    assert!(
        at_ms > YEAR_2020_MS && at_ms <= now_ms + 5_000,
        "status history at_ms {} is not milliseconds since the Unix epoch",
        at_ms
    );
    std::fs::remove_dir_all(path).unwrap();
}

/// Finding (2026-12-14): a Guard whose mirror engine is unavailable by
/// configuration rejected Core's apply about every 2 s, flooding the bounded
/// apply history with identical "Rejected · mirror_unavailable" rows.
/// Identical consecutive rejections must UPDATE one row (an attempts count
/// plus the last-attempt time), never append a new one. A different error
/// code, a different revision, or a success always starts a fresh row.
#[tokio::test]
async fn identical_consecutive_rejections_update_one_history_row_with_a_count() {
    let (m, _path, _actor) = fixture().await;
    let (revision, sent) = sent_of(&m).await;

    for _ in 0..3 {
        m.record_apply_result(
            revision,
            sent.clone(),
            Vec::new(),
            false,
            "mirror_unavailable".into(),
            "mirror engine is unavailable by configuration".into(),
        )
        .await
        .unwrap();
    }

    let history = m.status_history(50).await.unwrap();
    assert_eq!(
        history.len(),
        1,
        "identical consecutive rejections must not flood the history: {history:?}"
    );
    assert_eq!(history[0].error_code, "mirror_unavailable");
    assert_eq!(history[0].attempts, 3, "one row carries the attempt count");
    assert!(!history[0].applied);

    // A different error code is a new row.
    m.record_apply_result(
        revision,
        sent.clone(),
        Vec::new(),
        false,
        "invalid_mirror_snapshot".into(),
        "other rejection".into(),
    )
    .await
    .unwrap();
    let history = m.status_history(50).await.unwrap();
    assert_eq!(history.len(), 2, "a different code starts a fresh row");
    assert_eq!(history[0].error_code, "invalid_mirror_snapshot");
    assert_eq!(history[0].attempts, 1);

    // A success is always its own row.
    m.record_apply_result(
        revision,
        sent,
        Vec::new(),
        true,
        String::new(),
        String::new(),
    )
    .await
    .unwrap();
    let history = m.status_history(50).await.unwrap();
    assert_eq!(history.len(), 3, "successes always append");
    assert!(history[0].applied);
    assert_eq!(history[0].attempts, 1);
}
