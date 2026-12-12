//! Focused unit tests for the Core-side Guard adapter.
//!
//! These are pure: no Guard process, no socket, no kernel. They pin the two contracts that matter
//! most — a Guard request carries only Guard services at the shared revision, and an unreachable
//! Guard is recorded honestly (never as an applied/connected backend).

use super::*;
use crate::infrastructure::db::Database;
use hydra_domain::{Backend, BackendKind, GuardBackend, InspectionMode, Service, ServiceSnapshot};

async fn database() -> (std::path::PathBuf, Database) {
    let directory = std::env::temp_dir().join(format!("hydra-guard-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db = Database::open(directory.join("db")).await.unwrap();
    (directory, db)
}

/// A database with the traffic schema (capture_ack/capture_source) the source-selection test needs.
async fn traffic_database() -> (std::path::PathBuf, Database) {
    let (directory, db) = database().await;
    for (version, migration) in [
        (
            28,
            include_str!("../../../../../migrations/0028_capture_spool_state.sql"),
        ),
        (
            31,
            include_str!("../../../../../migrations/0031_capture_source.sql"),
        ),
    ] {
        db.migrate(version, migration).await.unwrap();
    }
    (directory, db)
}

fn guard_service(id: &str) -> Service {
    Service {
        backend: Backend::Guard(GuardBackend {
            interfaces: vec!["lab0".into()],
            local_addresses: vec!["192.0.2.10".parse().unwrap()],
            service_ports: vec![8080],
            inspection_mode: Some(InspectionMode::Observe),
            on_unavailable: hydra_domain::UnavailablePolicy::Allow,
        }),
        id: id.into(),
        transport: hydra_domain::Transport::Tcp,
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: true,
    }
}

#[test]
fn guard_request_carries_guard_services_at_the_shared_revision() {
    let snapshot = ServiceSnapshot {
        revision: 42,
        services: vec![guard_service("g1")],
    };
    let request = guard_request(&snapshot);
    assert_eq!(request.revision, 42, "the shared revision is preserved");
    assert_eq!(request.services.len(), 1);
    assert_eq!(request.services[0].id, "g1");
}

#[test]
fn guard_request_is_empty_when_no_guard_service_is_configured() {
    let snapshot = ServiceSnapshot {
        revision: 3,
        services: vec![],
    };
    let request = guard_request(&snapshot);
    assert!(request.services.is_empty());
    assert_eq!(request.revision, 3, "still names the revision to apply");
}

#[test]
fn an_absent_guard_is_never_recorded_as_connected() {
    // Probe a path that does not exist: the honest result is `None`, not a fabricated source.
    let missing = std::env::temp_dir().join(format!("no-guard-{}", uuid::Uuid::new_v4()));
    let result = futures_lite_block_on(probe(&missing)).unwrap();
    assert!(result.is_none(), "an absent Guard socket is not installed");
}

/// Minimal blocking helper so this test module needs no extra runtime dependency.
fn futures_lite_block_on<T: std::future::Future>(future: T) -> T::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

#[tokio::test]
async fn unreachable_guard_with_a_guard_service_records_a_failure_not_an_apply() {
    let (_dir, db) = database().await;
    let registry = crate::infrastructure::backends::Registry::new(db.clone())
        .await
        .unwrap();
    // No Guard row exists yet (the registry may hold only the proxy row).
    assert!(
        registry
            .status()
            .await
            .unwrap()
            .iter()
            .all(|row| row.kind != BackendKind::Guard)
    );

    let outcome = crate::infrastructure::backends::record_desired_failure(
        &db,
        BackendKind::Guard,
        7,
        "guard backend is not connected",
    )
    .await;
    assert_eq!(
        outcome.applied_revision, 0,
        "no applied revision is invented"
    );

    let status = registry.status().await.unwrap();
    let guard = status
        .iter()
        .find(|row| row.kind == BackendKind::Guard)
        .expect("a configured Guard service records its desired state");
    assert_eq!(guard.desired_revision, 7);
    assert_eq!(guard.applied_revision, 0);
    assert!(!guard.connected, "an unreachable Guard is not connected");
    assert!(
        guard
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("not connected")
    );
}

#[tokio::test]
async fn a_live_guard_apply_advances_applied_and_records_the_instance() {
    let (_dir, db) = database().await;
    let registry = crate::infrastructure::backends::Registry::new(db.clone())
        .await
        .unwrap();
    let outcome = crate::infrastructure::backends::record_applied(
        &db,
        BackendKind::Guard,
        11,
        "guard-instance-1",
    )
    .await;
    assert_eq!(outcome.applied_revision, 11);
    let status = registry.status().await.unwrap();
    let guard = status
        .iter()
        .find(|row| row.kind == BackendKind::Guard)
        .unwrap();
    assert_eq!(guard.desired_revision, 11);
    assert_eq!(guard.applied_revision, 11);
    assert!(guard.connected);
    assert!(guard.last_error.is_none());
}

#[test]
fn default_socket_matches_the_deployment_convention() {
    assert_eq!(
        default_socket(),
        std::path::PathBuf::from("/run/hydra-guard/guard.sock")
    );
}

#[tokio::test]
async fn source_epochs_are_selected_per_backend() {
    // Two producers committed to different epochs: each backend resumes from its own cursor.
    let (directory, db) = traffic_database().await;
    let _registry = crate::infrastructure::backends::Registry::new(db.clone())
        .await
        .unwrap();
    // Directly seed two capture_ack rows and their sources (the durable commit path writes
    // these; here we prove the read selection, not the write).
    db.run(|db| {
        let tx = db.transaction()?;
        tx.execute(
            "INSERT INTO capture_ack(spool_epoch_id,last_committed_sequence,updated_ms) VALUES('proxy-epoch',10,1),('guard-epoch',20,2)",
            [],
        )?;
        tx.execute(
            "INSERT INTO capture_source(epoch,backend_kind,instance_id,first_seen_ms,last_seen_ms) VALUES('proxy-epoch','proxy','',1,1),('guard-epoch','guard','g',2,2)",
            [],
        )?;
        tx.commit()?;
        Ok(())
    })
    .await
    .unwrap();
    let crypto = crate::infrastructure::crypto::Crypto::load(&directory.join("key")).unwrap();
    let traffic = crate::modules::traffic::Traffic::open(crate::modules::auth::AuthState::new(
        db.clone(),
        crypto,
        "https://hydra.test".into(),
    ))
    .await
    .unwrap();
    assert_eq!(
        traffic
            .capture_epoch_for(crate::modules::traffic::CaptureSourceKind::Proxy)
            .await
            .unwrap(),
        Some("proxy-epoch".into())
    );
    assert_eq!(
        traffic
            .capture_epoch_for(crate::modules::traffic::CaptureSourceKind::Guard)
            .await
            .unwrap(),
        Some("guard-epoch".into())
    );
}

#[tokio::test]
async fn capture_source_backfills_old_epochs_as_proxy_and_is_empty_on_fresh_install() {
    // Fresh install: the migration creates an empty table (no fabricated source).
    let (_fresh_dir, fresh) = traffic_database().await;
    let fresh_count: i64 = fresh
        .run(|db| Ok(db.query_row("SELECT COUNT(*) FROM capture_source", [], |row| row.get(0))?))
        .await
        .unwrap();
    assert_eq!(fresh_count, 0, "a fresh install has no source rows yet");

    // An existing installation: run the pre-M2 capture schema, seed a committed epoch, then run
    // 0031 and prove the epoch backfills as `proxy` without data loss.
    let (_old_dir, db) = database().await;
    db.migrate(
        28,
        include_str!("../../../../../migrations/0028_capture_spool_state.sql"),
    )
    .await
    .unwrap();
    db.run(|db| {
        db.execute(
            "INSERT INTO capture_ack(spool_epoch_id,last_committed_sequence,updated_ms) VALUES('legacy-epoch',77,1000)",
            [],
        )?;
        Ok(())
    })
    .await
    .unwrap();
    db.migrate(
        31,
        include_str!("../../../../../migrations/0031_capture_source.sql"),
    )
    .await
    .unwrap();
    let (kind, instance, last): (String, String, i64) = db
        .run(|db| {
            Ok(db.query_row(
                "SELECT backend_kind,instance_id,last_seen_ms FROM capture_source WHERE epoch='legacy-epoch'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(kind, "proxy", "old epochs backfill as proxy-backed");
    assert_eq!(instance, "");
    assert_eq!(last, 1000);
}

/// R9 — a fresh/empty mirror configuration has a stable global revision and needs exactly one apply
/// (no per-tick churn; review m2).
#[tokio::test]
async fn empty_mirror_config_has_a_stable_revision_and_needs_one_apply() {
    let (_dir, db) = database().await;
    let repository = crate::modules::mirroring::repository::Repository::open(db)
        .await
        .unwrap();
    let first = repository.revision().await.unwrap();
    let second = repository.revision().await.unwrap();
    assert_eq!(first.desired, 1, "fresh config starts at a valid revision");
    assert_eq!(
        second.desired, first.desired,
        "the global revision is stable across reads (no wall-clock/churn)"
    );
    assert_eq!(first.applied, 0);
    // One apply is needed until acknowledged, then none.
    assert!(crate::infrastructure::guard_client::reconcile::needs_apply(
        first.applied,
        first.desired
    ));
    assert!(!crate::infrastructure::guard_client::reconcile::needs_apply(1, 1));
}

#[tokio::test]
async fn a_steady_state_guard_status_advances_filter_hit_attribution() {
    // The Filters "Hits" column is fed by the Guard's own rule-hit counters,
    // folded on EVERY tick with a live status — steady state included (review:
    // the fold previously sat only in the apply arm, so hits accrued between
    // config edits were never persisted).
    let (dir, db) = database().await;
    // control_attribution lives in the services schema; open the Control aggregate.
    let control = crate::modules::services::Control::open(crate::modules::auth::AuthState::new(
        db.clone(),
        crate::infrastructure::crypto::Crypto::load(&dir.join("key")).unwrap(),
        "https://hydra.test".into(),
    ))
    .await
    .unwrap();
    // A service and a filter exist so the attribution row is addressable.
    control
        .put_service(
            crate::modules::audit::Actor::user("tester".into()),
            0,
            guard_service("svc"),
            true,
            "create".into(),
        )
        .await
        .unwrap();
    control
        .put_rule(
            crate::modules::audit::Actor::user("tester".into()),
            1,
            hydra_domain::Rule {
                id: "rule".into(),
                service_id: "svc".into(),
                additional_service_ids: vec![],
                name: "rule".into(),
                description: String::new(),
                enabled: true,
                mode: hydra_domain::Mode::Shadow,
                priority: 1,
                expression: hydra_domain::Expression::Predicate {
                    field: "http.path".into(),
                    op: hydra_domain::Comparison::Eq,
                    value: hydra_domain::FieldValue::String("/x".into()),
                },
                action: hydra_domain::Action::Alert,
                backend: "userspace".into(),
                expires_at_ms: None,
                filter_type: Default::default(),
                inspection: None,
            },
            true,
            "create".into(),
        )
        .await
        .unwrap();

    // First tick with hits: 5 recorded against the filter.
    control
        .observe_counters(
            "epoch-1".into(),
            std::collections::HashMap::from([("rule".to_string(), 5u64)]),
        )
        .await
        .unwrap();
    let hits = |control: &crate::modules::services::Control| {
        let db = control.db.clone();
        async move {
            db.run(move |db| {
                Ok(db.query_row(
                    "SELECT hit_count FROM control_attribution WHERE kind='filter' AND id='rule'",
                    [],
                    |r| r.get::<_, i64>(0),
                )?)
            })
            .await
            .unwrap()
        }
    };
    assert_eq!(hits(&control).await, 5, "first fold records the hits");

    // Steady state with the same epoch: unchanged counters are a no-op.
    control
        .observe_counters(
            "epoch-1".into(),
            std::collections::HashMap::from([("rule".to_string(), 5u64)]),
        )
        .await
        .unwrap();
    assert_eq!(hits(&control).await, 5);

    // The Guard's counter advanced to 9: delta 4 folds.
    control
        .observe_counters(
            "epoch-1".into(),
            std::collections::HashMap::from([("rule".to_string(), 9u64)]),
        )
        .await
        .unwrap();
    assert_eq!(hits(&control).await, 9, "steady-state delta folds");
}
#[test]
fn filters_reconcile_ships_drift_and_removes_orphans() {
    use std::collections::HashMap;
    let desired = HashMap::from([("one".into(), "a".into()), ("two".into(), "b".into())]);
    let live = HashMap::from([("one".into(), "a".into()), ("three".into(), "c".into())]);
    let (ship, remove) = super::programs::diff(&desired, &live);
    assert_eq!(ship, ["two"]);
    assert_eq!(remove, ["three"]);
    let (ship, _) = super::programs::diff(&desired, &HashMap::new());
    assert_eq!(ship.len(), 2);
}
