//! Core backend registry and routing seams, post proxy removal.
//!
//! These tests cover the functions production actually calls: the shared `record_*` writers used by
//! the Guard acknowledgement path, the `status` reader used by the services/filters list, and the
//! routing seam used by the Guard request builder. The registry's proxy row is deleted by the
//! single-plane migration, so an installed system reports the guard row only.

use super::*;
use crate::infrastructure::db::Database;
use hydra_domain::{
    Backend, Comparison, Expression, FieldValue, GuardBackend, InspectionMode, Mode, Rule,
    RuleSnapshot, Service, ServiceSnapshot, Transport, UnavailablePolicy,
};

async fn database() -> (Database, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("hydra-backends-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    (Database::open(path.join("db")).await.unwrap(), path)
}

fn guard(id: &str, port: u16) -> Service {
    Service {
        backend: Backend::Guard(GuardBackend {
            interfaces: vec!["lab0".into()],
            local_addresses: vec!["192.0.2.10".parse().unwrap()],
            service_ports: vec![port],
            inspection_mode: Some(InspectionMode::Observe),
            on_unavailable: UnavailablePolicy::Allow,
        }),
        id: id.into(),
        transport: Transport::Tcp,
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: true,
    }
}

fn rule(id: &str, services: &[&str]) -> Rule {
    Rule {
        id: id.into(),
        service_id: services[0].into(),
        additional_service_ids: services[1..].iter().map(|s| (*s).to_string()).collect(),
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

#[tokio::test]
async fn the_single_plane_migration_deletes_the_proxy_row() {
    let (db, path) = database().await;
    // Simulate an install that already ran the pre-M1 services migration; the old
    // backend_instances migration backfills a proxy row, which migration 0035 deletes.
    db.migrate(
        2,
        include_str!("../../../../../migrations/0002_services_filters.sql"),
    )
    .await
    .unwrap();
    let _registry = Registry::new(db.clone()).await.unwrap();
    db.run(|db| {
        let mut statement = db.prepare("SELECT kind FROM backend_instances")?;
        let kinds: Vec<String> = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<_, _>>()?;
        assert!(
            !kinds.iter().any(|kind| kind == "proxy"),
            "the proxy row must be deleted: {kinds:?}"
        );
        Ok(())
    })
    .await
    .unwrap();
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn the_shared_writers_keep_applied_revisions_monotonic() {
    let (db, path) = database().await;
    let registry = Registry::new(db.clone()).await.unwrap();
    db.run(|db| {
        record_applied_tx(db, BackendKind::Guard, 9, 1)?;
        // A stale ACK must not regress, and a failure must not either.
        record_applied_tx(db, BackendKind::Guard, 4, 2)?;
        record_error(db, BackendKind::Guard, 9, "kernel attach failed", 3)?;
        Ok(())
    })
    .await
    .unwrap();
    let status = registry.status().await.unwrap();
    let guard = status
        .iter()
        .find(|b| b.kind == BackendKind::Guard)
        .unwrap();
    assert_eq!(guard.applied_revision, 9);
    assert_eq!(guard.last_error.as_deref(), Some("kernel attach failed"));
    assert!(!guard.connected);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_snapshot_routes_every_service_to_the_guard_plane() {
    let services = vec![guard("game", 8080), guard("web", 8443)];
    let snapshot = ServiceSnapshot {
        revision: 3,
        services,
    };
    let split = route(&snapshot);
    assert_eq!(split.guard, vec!["game", "web"]);
    assert_eq!(
        split.guard.len(),
        snapshot.services.len(),
        "routing must be exhaustive"
    );
    let guard_only = snapshot_for(&snapshot, BackendKind::Guard);
    assert_eq!(guard_only.revision, 3);
    assert_eq!(guard_only.services.len(), 2);
    assert!(guard_only.validate().is_ok());
}

#[test]
fn rules_are_scoped_to_the_services_the_plane_owns() {
    let snapshot = ServiceSnapshot {
        revision: 5,
        services: vec![guard("game", 8080), guard("web", 8443)],
    };
    let rules = RuleSnapshot {
        revision: 5,
        rules: vec![rule("game-only", &["game"]), rule("web-only", &["web"])],
    };
    let guard_rules = rules_for(&rules, &snapshot, BackendKind::Guard);
    assert_eq!(guard_rules.rules.len(), 2, "both rules name guard services");
    assert_eq!(guard_rules.revision, 5);
}

#[tokio::test]
async fn a_failure_advances_desired_without_touching_the_applied_revision() {
    // A failed apply means "this backend cannot serve revision N". The desired revision must move
    // forward to N (the operator asked for it) while the applied revision stays at the last one that
    // actually worked.
    let (db, path) = database().await;
    let registry = Registry::new(db.clone()).await.unwrap();
    db.run(|db| {
        record_applied_tx(db, BackendKind::Guard, 5, 1)?;
        record_error(db, BackendKind::Guard, 7, "kernel attach failed", 2)?;
        Ok(())
    })
    .await
    .unwrap();
    let status = registry.status().await.unwrap();
    let guard = status
        .iter()
        .find(|b| b.kind == BackendKind::Guard)
        .unwrap();
    assert_eq!(guard.desired_revision, 7);
    assert_eq!(
        guard.applied_revision, 5,
        "a failure must never advance or regress the applied revision"
    );
    assert_eq!(guard.last_error.as_deref(), Some("kernel attach failed"));
    assert!(!guard.connected);

    // A stale failure for an older revision cannot pull the desired revision backwards.
    db.run(|db| {
        record_error(db, BackendKind::Guard, 3, "stale failure", 3)?;
        Ok(())
    })
    .await
    .unwrap();
    let status = registry.status().await.unwrap();
    let guard = status
        .iter()
        .find(|b| b.kind == BackendKind::Guard)
        .unwrap();
    assert_eq!(guard.desired_revision, 7, "desired is monotonic");
    assert_eq!(guard.applied_revision, 5);
    std::fs::remove_dir_all(path).unwrap();
}
