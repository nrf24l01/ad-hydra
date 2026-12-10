//! Milestone M1: Core backend registry and routing seams.
//!
//! These tests cover the functions production actually calls: the shared `record_*` writers used by
//! the acknowledgement path (`modules::services::repository`), the `status` reader used by the
//! services/filters list, and the routing seam used by the Proxy request builder.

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

fn proxy(id: &str, port: u16) -> Service {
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

fn guard(id: &str, port: u16) -> Service {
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
async fn a_fresh_install_records_the_proxy_backend_and_no_guard_backend() {
    let (db, path) = database().await;
    let registry = Registry::new(db).await.unwrap();
    let status = registry.status().await.unwrap();
    let proxy = status
        .iter()
        .find(|b| b.kind == BackendKind::Proxy)
        .expect("a fresh install must record the proxy backend");
    assert_eq!(proxy.desired_revision, 0);
    assert_eq!(proxy.applied_revision, 0);
    assert!(proxy.configured);
    assert!(
        !status.iter().any(|b| b.kind == BackendKind::Guard),
        "guard must be absent, not a fake connected backend: {status:?}"
    );
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn an_existing_installation_backfills_as_proxy_backed() {
    let (db, path) = database().await;
    // Simulate an install that already ran the pre-M1 services migration with one proxy service
    // and an applied revision. `Registry::new` is what adds the backend table.
    db.migrate(
        2,
        include_str!("../../../../../migrations/0002_services_filters.sql"),
    )
    .await
    .unwrap();
    let snapshot = ServiceSnapshot {
        revision: 4,
        services: vec![proxy("legacy", 21001)],
    };
    let services = serde_json::to_string(&snapshot.services).unwrap();
    db.run(move |db| {
        db.execute(
            "UPDATE control_state SET revision=4, services_applied_revision=4, services=?1 WHERE id=1",
            [services],
        )?;
        Ok(())
    })
    .await
    .unwrap();

    let registry = Registry::new(db).await.unwrap();
    let status = registry.status().await.unwrap();
    let proxy = status
        .iter()
        .find(|b| b.kind == BackendKind::Proxy)
        .expect("the pre-existing install must be proxy-backed");
    assert_eq!(
        proxy.applied_revision, 4,
        "backfill must not discard the applied revision"
    );
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn the_shared_writers_keep_applied_revisions_monotonic_and_kind_scoped() {
    let (db, path) = database().await;
    let registry = Registry::new(db.clone()).await.unwrap();
    db.run(|db| {
        record_applied_tx(db, BackendKind::Proxy, 9, 1)?;
        // A stale ACK must not regress, and a failure must not either.
        record_applied_tx(db, BackendKind::Proxy, 4, 2)?;
        record_error(db, BackendKind::Proxy, 9, "listener bind failed", 3)?;
        Ok(())
    })
    .await
    .unwrap();
    let status = registry.status().await.unwrap();
    let proxy = status
        .iter()
        .find(|b| b.kind == BackendKind::Proxy)
        .unwrap();
    assert_eq!(proxy.applied_revision, 9);
    assert_eq!(proxy.last_error.as_deref(), Some("listener bind failed"));
    assert!(!proxy.connected);

    // An error for one backend never touches another backend's row.
    db.run(|db| {
        record_applied_tx(db, BackendKind::Proxy, 11, 4)?;
        record_unavailable(db, BackendKind::Guard, 11, "guard is not installed", 4)?;
        Ok(())
    })
    .await
    .unwrap();
    let status = registry.status().await.unwrap();
    let proxy = status
        .iter()
        .find(|b| b.kind == BackendKind::Proxy)
        .unwrap();
    let guard = status
        .iter()
        .find(|b| b.kind == BackendKind::Guard)
        .unwrap();
    assert_eq!(proxy.applied_revision, 11);
    assert_eq!(proxy.last_error, None);
    assert_eq!(guard.applied_revision, 0);
    assert_eq!(guard.desired_revision, 11);
    assert_eq!(guard.last_error.as_deref(), Some("guard is not installed"));
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_snapshot_partitions_without_losing_a_service() {
    let services = vec![proxy("web", 21001), guard("game", 8080), proxy("db", 21002)];
    let snapshot = ServiceSnapshot {
        revision: 3,
        services,
    };
    let split = route(&snapshot);
    assert_eq!(split.proxy, vec!["web", "db"]);
    assert_eq!(split.guard, vec!["game"]);
    assert_eq!(
        split.proxy.len() + split.guard.len(),
        snapshot.services.len(),
        "routing must be exhaustive"
    );
    assert!(!is_fully_proxy(&snapshot));
    let proxy_only = snapshot_for(&snapshot, BackendKind::Proxy);
    assert_eq!(proxy_only.revision, 3);
    assert_eq!(proxy_only.services.len(), 2);
    assert!(proxy_only.validate().is_ok());
}

#[test]
fn rules_are_scoped_to_the_backend_that_owns_every_named_service() {
    let snapshot = ServiceSnapshot {
        revision: 5,
        services: vec![proxy("web", 21001), proxy("db", 21002), guard("game", 8080)],
    };
    let rules = RuleSnapshot {
        revision: 5,
        rules: vec![
            rule("proxy-only", &["web"]),
            rule("proxy-both", &["web", "db"]),
            rule("guard-only", &["game"]),
            rule("mixed", &["web", "game"]),
        ],
    };
    let proxy_rules = rules_for(&rules, &snapshot, BackendKind::Proxy);
    let ids: Vec<_> = proxy_rules.rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["proxy-only", "proxy-both"],
        "a rule naming any guard service is excluded whole, never partially applied"
    );
    assert_eq!(proxy_rules.revision, 5);
    assert!(has_non_proxy_rule_scope(&rules, &snapshot));

    let guard_rules = rules_for(&rules, &snapshot, BackendKind::Guard);
    assert!(!guard_rules.rules.iter().any(|r| r.id == "proxy-only"));
    assert!(guard_rules.rules.iter().any(|r| r.id == "guard-only"));
    assert!(
        !guard_rules.rules.iter().any(|r| r.id == "mixed"),
        "a mixed-scope rule belongs to neither backend alone (defensive: the compile step now \
         rejects such a rule outright, so this path is unreachable for a stored filter)"
    );
}

#[test]
fn a_proxy_only_rule_set_has_no_non_proxy_scope() {
    let snapshot = ServiceSnapshot {
        revision: 2,
        services: vec![proxy("web", 21001)],
    };
    let rules = RuleSnapshot {
        revision: 2,
        rules: vec![rule("r", &["web"])],
    };
    assert!(!has_non_proxy_rule_scope(&rules, &snapshot));
}

#[tokio::test]
async fn a_failure_advances_desired_without_touching_the_applied_revision() {
    // A failed apply means "this backend cannot serve revision N". The desired revision must move
    // forward to N (the operator asked for it) while the applied revision stays at the last one that
    // actually worked. Leaving desired at 0 made the backend look like it had never been asked.
    let (db, path) = database().await;
    let registry = Registry::new(db.clone()).await.unwrap();
    db.run(|db| {
        record_applied_tx(db, BackendKind::Proxy, 5, 1)?;
        record_error(db, BackendKind::Proxy, 7, "listener bind failed", 2)?;
        Ok(())
    })
    .await
    .unwrap();
    let status = registry.status().await.unwrap();
    let proxy = status
        .iter()
        .find(|b| b.kind == BackendKind::Proxy)
        .unwrap();
    assert_eq!(proxy.desired_revision, 7);
    assert_eq!(
        proxy.applied_revision, 5,
        "a failure must never advance or regress the applied revision"
    );
    assert_eq!(proxy.last_error.as_deref(), Some("listener bind failed"));
    assert!(!proxy.connected);

    // A stale failure for an older revision cannot pull the desired revision backwards.
    db.run(|db| {
        record_error(db, BackendKind::Proxy, 3, "stale failure", 3)?;
        Ok(())
    })
    .await
    .unwrap();
    let status = registry.status().await.unwrap();
    let proxy = status
        .iter()
        .find(|b| b.kind == BackendKind::Proxy)
        .unwrap();
    assert_eq!(proxy.desired_revision, 7, "desired is monotonic");
    assert_eq!(proxy.applied_revision, 5);
    std::fs::remove_dir_all(path).unwrap();
}
