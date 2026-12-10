use super::*;
use crate::{
    infrastructure::{crypto::Crypto, db::Database},
    modules::{audit::Actor, auth::AuthState},
};
use hydra_domain::*;
pub(super) async fn setup() -> (Control, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("hydra-control-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = Database::open(path.join("db")).await.unwrap();
    let crypto = Crypto::load(&path.join("key")).unwrap();
    (
        Control::open(AuthState::new(db, crypto, "https://hydra.test".into()))
            .await
            .unwrap(),
        path,
    )
}
fn actor(id: &str) -> Actor {
    Actor::user(id.into())
}
fn service() -> Service {
    Service {
        backend: Backend::default(),
        forwarding: None,
        id: "service".into(),
        transport: Transport::Tcp,
        listen_address: Some("127.0.0.1:21001".parse().unwrap()),
        upstream_address: Some("127.0.0.1:21002".parse().unwrap()),
        protocol_id: "http".into(),
        enabled: true,
        retain_history: true,
        protection: None,
        tls: None,
    }
}

#[tokio::test]
async fn a_proxy_ack_records_the_per_backend_applied_revision() {
    let (control, path) = setup().await;
    control
        .put_service(actor("alice"), 0, service(), true, "create".into())
        .await
        .unwrap();
    control.mark_services(1, None).await.unwrap();
    let rows = |control: &Control| {
        let db = control.db.clone();
        async move {
            db.run(|db| {
                let mut statement = db.prepare(
                    "SELECT kind, applied_revision, connected, last_error FROM backend_instances ORDER BY kind",
                )?;
                let rows = statement
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, bool>(2)?,
                            row.get::<_, Option<String>>(3)?,
                        ))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
            .unwrap()
        }
    };
    let recorded = rows(&control).await;
    assert_eq!(recorded.len(), 1, "only proxy is configured: {recorded:?}");
    assert_eq!(recorded[0].0, "proxy");
    assert_eq!(recorded[0].1, 1);
    assert!(recorded[0].2);
    assert_eq!(recorded[0].3, None);

    control
        .mark_services(1, Some("listener bind failed".into()))
        .await
        .unwrap();
    let failed = rows(&control).await;
    assert_eq!(failed[0].3.as_deref(), Some("listener bind failed"));
    assert!(!failed[0].2, "a failed apply is not a connected backend");
    assert_eq!(
        failed[0].1, 1,
        "a failure must not regress the last applied revision"
    );
    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}

fn guard_service(id: &str) -> Service {
    Service {
        backend: Backend::Guard(GuardBackend {
            interfaces: vec!["lab0".into()],
            local_addresses: vec!["192.0.2.10".parse().unwrap()],
            service_ports: vec![8080],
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

async fn backend_rows(control: &Control) -> Vec<(String, i64, i64, bool, Option<String>)> {
    control
        .db
        .clone()
        .run(|db| {
            let mut statement = db.prepare(
                "SELECT kind, desired_revision, applied_revision, connected, last_error \
                 FROM backend_instances ORDER BY kind",
            )?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, bool>(3)?,
                        row.get::<_, Option<String>>(4)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn a_mixed_snapshot_ack_is_never_recorded_as_applied_for_guard() {
    let (control, path) = setup().await;
    control
        .put_service(actor("alice"), 0, service(), true, "create".into())
        .await
        .unwrap();
    control
        .put_service(
            actor("alice"),
            1,
            guard_service("game"),
            true,
            "create".into(),
        )
        .await
        .unwrap();
    let revision = control.desired().await.unwrap().services.revision;
    assert_eq!(revision, 2);
    control.mark_services(revision, None).await.unwrap();

    let rows = backend_rows(&control).await;
    let proxy = rows.iter().find(|r| r.0 == "proxy").unwrap();
    assert_eq!(
        proxy.2, revision as i64,
        "the proxy did acknowledge revision 2"
    );
    assert!(proxy.3);
    // Guard state is owned by the Guard reconcile loop, not by the Proxy ACK. A Proxy ACK must
    // never create, apply or mark the Guard row, so an unrun Guard reconcile leaves no guard row.
    assert!(
        !rows.iter().any(|r| r.0 == "guard"),
        "the proxy ACK must never create or touch the guard backend row: {rows:?}"
    );

    // The list is honest: proxy service applied, guard service pending, status pending.
    let listed = super::http::list(
        &control,
        actor("alice"),
        super::http::ListQuery {
            after: String::new(),
            q: None,
            limit: None,
        },
        "service",
    )
    .await
    .unwrap();
    assert_eq!(listed.apply_status, "pending");
    let items = listed.items;
    let web = items.iter().find(|i| i["id"] == "service").unwrap();
    let game = items.iter().find(|i| i["id"] == "game").unwrap();
    assert_eq!(
        web["applied_enabled"],
        serde_json::json!(true),
        "a proxy service is applied even in a mixed snapshot"
    );
    assert_eq!(
        game["applied_enabled"],
        serde_json::Value::Null,
        "a guard service must not claim to be applied"
    );

    // Dropping the guard service clears its row: guard is not a permanently configured backend.
    control
        .delete(
            actor("alice"),
            revision,
            "service",
            "game".into(),
            "delete".into(),
        )
        .await
        .unwrap();
    let revision = control.desired().await.unwrap().services.revision;
    control.mark_services(revision, None).await.unwrap();
    let rows = backend_rows(&control).await;
    assert!(
        !rows.iter().any(|r| r.0 == "guard"),
        "an unconfigured guard backend must not linger: {rows:?}"
    );
    let listed = super::http::list(
        &control,
        actor("alice"),
        super::http::ListQuery {
            after: String::new(),
            q: None,
            limit: None,
        },
        "service",
    )
    .await
    .unwrap();
    assert_eq!(listed.apply_status, "applied");
    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn the_services_list_exposes_the_backend_kind_additively() {
    // A client cannot tell a guard service from a proxy service without this: a plain proxy
    // service deliberately omits the `backend` object so the stored document stays legacy-shaped.
    // The response view therefore carries an explicit `backend_kind` (and the mode, when one
    // applies) without changing what is stored or sent over the wire.
    let (control, path) = setup().await;
    control
        .put_service(actor("alice"), 0, service(), true, "create".into())
        .await
        .unwrap();
    control
        .put_service(
            actor("alice"),
            1,
            guard_service("game"),
            true,
            "create".into(),
        )
        .await
        .unwrap();
    let listed = super::http::list(
        &control,
        actor("alice"),
        super::http::ListQuery {
            after: String::new(),
            q: None,
            limit: None,
        },
        "service",
    )
    .await
    .unwrap();
    let web = listed.items.iter().find(|i| i["id"] == "service").unwrap();
    let game = listed.items.iter().find(|i| i["id"] == "game").unwrap();
    assert_eq!(web["backend_kind"], serde_json::json!("proxy"));
    assert_eq!(
        web["inspection_mode"],
        serde_json::Value::Null,
        "the proxy has no inspection mode"
    );
    assert!(
        web.get("backend").is_none(),
        "the stored/viewed proxy document must stay legacy-shaped: {web}"
    );
    assert_eq!(game["backend_kind"], serde_json::json!("guard"));
    assert_eq!(game["inspection_mode"], serde_json::json!("observe"));
    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_proxy_failure_never_leaves_a_stale_guard_row() {
    // Guard bookkeeping must be independent of the Proxy outcome: if the Proxy rejects the
    // revision, a Guard-backed service still has to be recorded as unavailable at that revision
    // rather than keeping whatever stale state the previous ACK left behind.
    let (control, path) = setup().await;
    control
        .put_service(actor("alice"), 0, service(), true, "create".into())
        .await
        .unwrap();
    let revision = control.desired().await.unwrap().services.revision;
    control.mark_services(revision, None).await.unwrap();
    assert!(backend_rows(&control).await.iter().all(|r| r.0 != "guard"));

    // Add a guard service, then make the Proxy fail that revision.
    control
        .put_service(
            actor("alice"),
            revision,
            guard_service("game"),
            true,
            "create".into(),
        )
        .await
        .unwrap();
    let revision = control.desired().await.unwrap().services.revision;
    control
        .mark_services(revision, Some("listener bind failed".into()))
        .await
        .unwrap();

    let rows = backend_rows(&control).await;
    let proxy = rows.iter().find(|r| r.0 == "proxy").expect("proxy row");
    assert_eq!(
        proxy.1, revision as i64,
        "proxy desired advances on failure"
    );
    assert_eq!(
        proxy.2,
        revision as i64 - 1,
        "proxy applied keeps the last success"
    );
    assert!(!proxy.3);
    assert_eq!(proxy.4.as_deref(), Some("listener bind failed"));
    // The Guard row is owned by the Guard reconcile loop. A Proxy failure must neither create a
    // stale Guard row nor delete a real one; with no Guard reconcile running, there is no row.
    assert!(
        !rows.iter().any(|r| r.0 == "guard"),
        "the proxy failure must never create a guard row: {rows:?}"
    );

    // A stale ACK for the previous revision changes nothing, and still never creates a Guard row.
    control.mark_services(revision - 1, None).await.unwrap();
    let rows = backend_rows(&control).await;
    assert!(
        !rows.iter().any(|r| r.0 == "guard"),
        "a stale proxy ACK must still not touch the guard row: {rows:?}"
    );
    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_cross_backend_filter_is_rejected_at_the_api() {
    // The rule would be applied by neither plane, so the API must refuse it instead of storing a
    // filter that is pending forever and enforces nowhere.
    let (control, path) = setup().await;
    control
        .put_service(actor("alice"), 0, service(), true, "create".into())
        .await
        .unwrap();
    control
        .put_service(
            actor("alice"),
            1,
            guard_service("game"),
            true,
            "create".into(),
        )
        .await
        .unwrap();
    let revision = control.desired().await.unwrap().services.revision;
    let rule: hydra_domain::Rule = serde_json::from_value(serde_json::json!({
        "id": "spanning",
        "service_id": "service",
        "additional_service_ids": ["game"],
        "name": "spanning",
        "description": "",
        "enabled": true,
        "mode": "shadow",
        "priority": 1,
        "expression": {"field": "network.src_ip", "op": "eq", "value": {"type": "string", "value": "192.0.2.50"}},
        "action": {"type": "alert"},
        "backend": "userspace"
    }))
    .unwrap();
    let outcome = control
        .put_rule(actor("alice"), revision, rule, true, "create".into())
        .await;
    let error = match outcome {
        Ok(_) => panic!("a cross-backend filter scope must be refused"),
        Err(error) => format!("{error:#}"),
    };
    assert!(error.contains("two backends"), "unhelpful error: {error}");
    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_guard_scoped_rule_keeps_the_apply_status_pending() {
    let (control, path) = setup().await;
    control
        .put_service(actor("alice"), 0, service(), true, "create".into())
        .await
        .unwrap();
    control
        .put_service(
            actor("alice"),
            1,
            guard_service("game"),
            true,
            "create".into(),
        )
        .await
        .unwrap();
    let revision = control.desired().await.unwrap().services.revision;
    control.mark_services(revision, None).await.unwrap();
    control.mark_rules(revision, None).await.unwrap();

    // A rule whose scope is a guard service is excluded from the proxy request, so the proxy can
    // never report the complete rule set as applied.
    let rule: hydra_domain::Rule = serde_json::from_value(serde_json::json!({
        "id": "guard-alert",
        "service_id": "game",
        "name": "guard alert",
        "description": "",
        "enabled": true,
        "mode": "shadow",
        "priority": 1,
        "expression": {"field": "protocol.command", "op": "eq", "value": {"type": "string", "value": "GET"}},
        "action": {"type": "alert"},
        "backend": "userspace"
    }))
    .unwrap();
    control
        .put_rule(actor("alice"), revision, rule, true, "create".into())
        .await
        .unwrap();
    let revision = control.desired().await.unwrap().rules.revision;
    control.mark_services(revision, None).await.unwrap();
    control.mark_rules(revision, None).await.unwrap();
    let listed = super::http::list(
        &control,
        actor("alice"),
        super::http::ListQuery {
            after: String::new(),
            q: None,
            limit: None,
        },
        "filter",
    )
    .await
    .unwrap();
    assert_eq!(
        listed.apply_status, "pending",
        "a guard-scoped rule cannot be acknowledged by the proxy"
    );
    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn repeated_proxy_acknowledgements_do_not_write_duplicate_audit_rows() {
    let (control, path) = setup().await;
    control
        .seed_snapshot(ServiceSnapshot {
            revision: 1,
            services: vec![service()],
        })
        .await
        .unwrap();
    for _ in 0..3 {
        control.mark_services(1, None).await.unwrap();
        control.mark_rules(1, None).await.unwrap();
        control.mark_applied(1, None).await.unwrap();
    }
    let count = |control: &Control| {
        let db = control.db.clone();
        async move {
            db.run(|db| {
                Ok(db.query_row(
                    "SELECT count(*) FROM audit WHERE action='control.apply'",
                    [],
                    |r| r.get::<_, i64>(0),
                )?)
            })
            .await
            .unwrap()
        }
    };
    assert_eq!(count(&control).await, 2);
    for _ in 0..3 {
        control
            .mark_services(1, Some("upstream unavailable".into()))
            .await
            .unwrap();
    }
    assert_eq!(count(&control).await, 3);
    control
        .mark_services(0, Some("stale error".into()))
        .await
        .unwrap();
    control.mark_rules(2, None).await.unwrap();
    assert_eq!(count(&control).await, 3);
    assert_eq!(
        control.desired().await.unwrap().apply_error.as_deref(),
        Some("upstream unavailable")
    );
    control.mark_services(1, None).await.unwrap();
    assert_eq!(count(&control).await, 4);
    assert!(control.desired().await.unwrap().apply_error.is_none());
    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn retry_service_audits_and_wakes_sync_without_changing_snapshot() {
    let (control, path) = setup().await;
    control
        .put_service(actor("alice"), 0, service(), true, "create".into())
        .await
        .unwrap();
    control
        .mark_services(1, Some("Address already in use (os error 98)".into()))
        .await
        .unwrap();
    let before = control.desired().await.unwrap();
    let notified = control.changed.notified();
    assert_eq!(
        control
            .retry_service(actor("alice"), 1, "service".into(), "retry-request".into())
            .await
            .unwrap(),
        1
    );
    tokio::time::timeout(std::time::Duration::from_millis(50), notified)
        .await
        .expect("retry wakes the existing sync loop");
    let after = control.desired().await.unwrap();
    assert_eq!(
        serde_json::to_value(&after.services).unwrap(),
        serde_json::to_value(&before.services).unwrap()
    );
    assert_eq!(
        serde_json::to_value(&after.rules).unwrap(),
        serde_json::to_value(&before.rules).unwrap()
    );
    assert_eq!(after.services.revision, before.services.revision);
    assert_eq!(after.apply_error, before.apply_error);
    control
        .db
        .run(|db| {
            let (actor_id, target, metadata): (String, String, String) = db.query_row(
                "SELECT actor_id,target,metadata FROM audit WHERE action='service.retry'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            assert_eq!(actor_id, "alice");
            assert_eq!(target, "service");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&metadata)?["expected_revision"],
                1
            );
            Ok(())
        })
        .await
        .unwrap();
    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn retry_endpoint_is_authenticated_and_rejects_stale_revisions() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    let (control, path) = setup().await;
    crate::modules::users::create(
        &control.db,
        &control.auth.crypto,
        "retry-user".into(),
        "correct horse battery".into(),
    )
    .await
    .unwrap();
    let token = control
        .auth
        .login(
            "retry-user".into(),
            "correct horse battery".into(),
            "test".into(),
        )
        .await
        .unwrap()
        .response
        .access_token;
    control
        .put_service(actor("retry-user"), 0, service(), true, "create".into())
        .await
        .unwrap();
    control
        .mark_services(1, Some("Address already in use (os error 98)".into()))
        .await
        .unwrap();
    let app = super::router(control.clone());
    let request = |revision: u64| {
        Request::post("/api/v1/services/service/retry")
            .header("Authorization", format!("Bearer {token}"))
            .header("Content-Type", "application/json")
            .body(Body::from(
                serde_json::json!({"expected_revision":revision}).to_string(),
            ))
            .unwrap()
    };

    let response = app
        .clone()
        .oneshot(
            Request::post("/api/v1/services/service/retry")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"expected_revision":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let wake = control.changed.notified();
    let response = app.clone().oneshot(request(1)).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"revision":1,"status":"retry_requested"})
    );
    tokio::time::timeout(std::time::Duration::from_millis(50), wake)
        .await
        .expect("retry route wakes the existing sync loop");

    let snapshot_before = control.desired().await.unwrap();
    let stale = app.clone().oneshot(request(0)).await.unwrap();
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    let snapshot_after = control.desired().await.unwrap();
    assert_eq!(
        snapshot_before.services.revision,
        snapshot_after.services.revision
    );
    assert_eq!(snapshot_before.apply_error, snapshot_after.apply_error);
    let audits = control
        .db
        .run(|db| {
            Ok(db.query_row(
                "SELECT count(*) FROM audit WHERE action='service.retry'",
                [],
                |row| row.get::<_, i64>(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(audits, 1);
    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}
fn rule() -> Rule {
    Rule {
        id: "rule".into(),
        service_id: "service".into(),
        additional_service_ids: vec![],
        name: "test".into(),
        description: String::new(),
        enabled: true,
        mode: Mode::Shadow,
        priority: 1,
        expression: Expression::Predicate {
            field: "http.path".into(),
            op: Comparison::Eq,
            value: FieldValue::String("/secret".into()),
        },
        action: Action::Block { http_status: 403 },
        backend: "userspace".into(),
        expires_at_ms: None,
        filter_type: Default::default(),
        inspection: None,
    }
}
#[tokio::test]
async fn colors_are_persistent_audited_and_independent_of_proxy_revisions() {
    let (c, path) = setup().await;
    c.put_service(actor("alice"), 0, service(), true, "create".into())
        .await
        .unwrap();
    c.set_service_color(
        actor("bob"),
        "service".into(),
        Some("#AB12CD".into()),
        "color".into(),
    )
    .await
    .unwrap();
    assert_eq!(c.service_colors().await.unwrap()["service"], "#ab12cd");
    assert_eq!(c.desired().await.unwrap().services.revision, 1);
    let reopened = Control::open(c.auth.clone()).await.unwrap();
    assert_eq!(
        reopened.service_colors().await.unwrap()["service"],
        "#ab12cd"
    );
    for invalid in ["red", "#123", "#12345g", "url(example)"] {
        assert!(
            c.set_service_color(
                actor("bob"),
                "service".into(),
                Some(invalid.into()),
                "invalid".into()
            )
            .await
            .is_err()
        );
    }
    assert!(
        c.set_service_color(
            actor("bob"),
            "missing".into(),
            Some("#123456".into()),
            "missing".into()
        )
        .await
        .is_err()
    );
    let audited =
        c.db.run(|db| {
            Ok(db.query_row(
                "SELECT actor_id FROM audit WHERE action='service.color'",
                [],
                |r| r.get::<_, String>(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(audited, "bob");
    c.set_service_color(actor("bob"), "service".into(), None, "reset".into())
        .await
        .unwrap();
    assert!(c.service_colors().await.unwrap().is_empty());
    c.set_service_color(
        actor("bob"),
        "service".into(),
        Some("#123456".into()),
        "color".into(),
    )
    .await
    .unwrap();
    c.delete(
        actor("alice"),
        1,
        "service",
        "service".into(),
        "delete".into(),
    )
    .await
    .unwrap();
    assert!(c.service_colors().await.unwrap().is_empty());
    drop(reopened);
    drop(c);
    std::fs::remove_dir_all(path).unwrap();
}
#[tokio::test]
async fn revision_conflicts_atomic_reference_validation_and_real_ack() {
    let (c, path) = setup().await;
    c.put_service(actor("alice"), 0, service(), true, "test".into())
        .await
        .unwrap();
    let error = c
        .put_service(actor("bob"), 0, service(), false, "test".into())
        .await
        .err()
        .unwrap();
    assert!(error.downcast_ref::<Conflict>().is_some());
    c.put_rule(actor("bob"), 1, rule(), true, "test".into())
        .await
        .unwrap();
    assert!(
        c.delete(
            actor("alice"),
            2,
            "service",
            "service".into(),
            "test".into()
        )
        .await
        .is_err()
    );
    assert_eq!(c.desired().await.unwrap().services.revision, 2);
    c.mark_services(2, None).await.unwrap();
    let d = c.desired().await.unwrap();
    assert_eq!(d.services_applied_revision, 2);
    assert_eq!(d.rules_applied_revision, 0);
    assert_eq!(d.applied_revision, 0);
    c.mark_rules(2, None).await.unwrap();
    assert_eq!(c.desired().await.unwrap().applied_revision, 2);
    let records = c.attribution().await.unwrap();
    assert_eq!(
        records.iter().find(|r| r.id == "rule").unwrap().created_by,
        "bob"
    );
    drop(c);
    std::fs::remove_dir_all(path).unwrap();
}
#[tokio::test]
async fn enforce_create_edit_and_bulk_enable_do_not_require_rehearsal() {
    let (c, path) = setup().await;
    c.put_service(actor("alice"), 0, service(), true, "test".into())
        .await
        .unwrap();
    let mut enforce = rule();
    enforce.mode = Mode::Enforce;
    c.put_rule(actor("alice"), 1, enforce.clone(), true, "test".into())
        .await
        .unwrap();
    enforce.priority = 2;
    c.put_rule(actor("bob"), 2, enforce.clone(), false, "test".into())
        .await
        .unwrap();
    enforce.enabled = false;
    c.put_rule(actor("alice"), 3, enforce, false, "test".into())
        .await
        .unwrap();
    c.bulk_rule_state(actor("bob"), 4, vec!["rule".into()], true, "test".into())
        .await
        .unwrap();
    let desired = c.desired().await.unwrap();
    assert_eq!(desired.rules.revision, 5);
    assert!(desired.rules.rules[0].enabled);
    assert_eq!(desired.rules.rules[0].mode, Mode::Enforce);
    let tests: i64 =
        c.db.run(|db| Ok(db.query_row("SELECT count(*) FROM rule_tests", [], |r| r.get(0))?))
            .await
            .unwrap();
    assert_eq!(tests, 0);
    let fields = std::collections::BTreeMap::from([(
        "http.path".into(),
        FieldValue::String("/secret".into()),
    )]);
    assert_eq!(
        c.test_rule(
            actor("alice"),
            "rule".into(),
            "service".into(),
            fields,
            "test".into()
        )
        .await
        .unwrap()["matched"],
        true
    );
    assert_eq!(
        c.desired().await.unwrap().rules.rules[0].mode,
        Mode::Enforce
    );
    drop(c);
    std::fs::remove_dir_all(path).unwrap();
}
#[tokio::test]
async fn router_constructs_and_rejects_unauthenticated() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    let (c, path) = setup().await;
    let app = super::router(c.clone());
    let response = app
        .oneshot(
            Request::get("/api/v1/services")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    drop(c);
    std::fs::remove_dir_all(path).unwrap();
}
#[tokio::test]
async fn http_authorship_and_conflict_are_server_enforced() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode, header},
    };
    use tower::ServiceExt;
    let (c, path) = setup().await;
    let id = crate::modules::users::create(
        &c.db,
        &c.auth.crypto,
        "alice".into(),
        "correct horse battery".into(),
    )
    .await
    .unwrap();
    let tokens = c
        .auth
        .login(
            "alice".into(),
            "correct horse battery".into(),
            "test".into(),
        )
        .await
        .unwrap();
    let app = super::router(c.clone());
    let payload = serde_json::json!({"expected_revision":0,"transport":"tcp","listen_address":"127.0.0.1:21001","upstream_address":"127.0.0.1:21002","protocol_id":"http","enabled":true});
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/v1/services")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", tokens.response.access_token),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(body["services"]["revision"], 1);
    assert_eq!(body["id"], body["services"]["services"][0]["id"]);
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/v1/services")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", tokens.response.access_token),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let mut forged = payload;
    forged["created_by"] = "mallory".into();
    let response = app
        .oneshot(
            Request::post("/api/v1/services")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", tokens.response.access_token),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(forged.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(c.attribution().await.unwrap()[0].created_by, id);
    drop(c);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn cumulative_counters_are_durable_idempotent_and_epoch_aware() {
    let (control, path) = setup().await;
    control
        .put_service(actor("alice"), 0, service(), true, "test".into())
        .await
        .unwrap();
    control
        .put_rule(actor("alice"), 1, rule(), true, "test".into())
        .await
        .unwrap();
    for (epoch, n) in [("a", 2), ("a", 2), ("a", 5), ("b", 3)] {
        control
            .observe_counters(
                epoch.into(),
                std::collections::HashMap::from([("rule".into(), n)]),
            )
            .await
            .unwrap();
    }
    assert_eq!(
        control
            .attribution()
            .await
            .unwrap()
            .iter()
            .find(|r| r.kind == "filter")
            .unwrap()
            .hit_count,
        8
    );
    drop(control);
    let db = Database::open(path.join("db")).await.unwrap();
    let auth = AuthState::new(
        db,
        Crypto::load(&path.join("key")).unwrap(),
        "https://hydra.test".into(),
    );
    let control = Control::open(auth).await.unwrap();
    control
        .observe_counters(
            "b".into(),
            std::collections::HashMap::from([("rule".into(), 3)]),
        )
        .await
        .unwrap();
    assert_eq!(
        control
            .attribution()
            .await
            .unwrap()
            .iter()
            .find(|r| r.kind == "filter")
            .unwrap()
            .hit_count,
        8
    );
    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn maximum_bulk_is_atomic_audited_and_revision_checked() {
    let (c, path) = setup().await;
    c.put_service(actor("alice"), 0, service(), true, "service".into())
        .await
        .unwrap();
    let mut ids = Vec::new();
    let selected_id = "ffffffff-ffff-ffff-ffff-ffffffffffff";
    for index in 0..256 {
        let mut r = rule();
        r.id = if index == 255 {
            selected_id.into()
        } else {
            uuid::Uuid::new_v4().to_string()
        };
        r.name = selected_id.into();
        ids.push(r.id.clone());
        c.put_rule(actor("alice"), index + 1, r, true, "create".into())
            .await
            .unwrap();
    }
    let result = c
        .bulk_rule_state(actor("bob"), 257, ids.clone(), false, "maximum-bulk".into())
        .await
        .unwrap();
    assert_eq!(result.rules.revision, 258);
    assert!(result.rules.rules.iter().all(|r| !r.enabled));
    // An exact detail lookup must search beyond a page of textual ID matches.
    crate::modules::users::create(
        &c.db,
        &c.auth.crypto,
        "reader".into(),
        "correct horse battery".into(),
    )
    .await
    .unwrap();
    let token = c
        .auth
        .login(
            "reader".into(),
            "correct horse battery".into(),
            "test".into(),
        )
        .await
        .unwrap();
    use tower::ServiceExt;
    let response = crate::modules::filters::router(c.clone())
        .oneshot(
            axum::http::Request::get(format!("/api/v1/filters/{selected_id}"))
                .header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {}", token.response.access_token),
                )
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    assert!(
        c.bulk_rule_state(actor("bob"), 257, ids.clone(), true, "stale".into())
            .await
            .is_err()
    );
    ids[255] = "missing".into();
    assert!(
        c.bulk_rule_state(actor("bob"), 258, ids, true, "invalid-selection".into())
            .await
            .is_err()
    );
    assert_eq!(c.desired().await.unwrap().rules.revision, 258);
    assert!(
        c.desired()
            .await
            .unwrap()
            .rules
            .rules
            .iter()
            .all(|r| !r.enabled)
    );
    c.db.run(|db|{let n:i64=db.query_row("SELECT count(*) FROM audit WHERE action='filter.state' AND actor_id='bob' AND request_id='maximum-bulk'",[],|r|r.get(0))?;assert_eq!(n,256);Ok(())}).await.unwrap();
    drop(c);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn forwarding_resolves_only_enabled_catalog_teams_and_rejects_bad_formats() {
    let (control, path) = setup().await;
    let farm = crate::modules::farm::Farm::open(
        control.auth.clone(),
        path.join("uploads"),
        std::sync::Arc::new(crate::modules::farm::UnavailableRunner),
    )
    .await
    .unwrap();
    control.db.run(|db|{db.execute("INSERT INTO farm_teams(id,name,host,enabled,revision,created_at,updated_at,author_id) VALUES('two','Team two','127.0.0.3',1,1,0,0,'owner')",[])?;Ok(())}).await.unwrap();
    let input = |pattern: &str| super::forwarding::ForwardingInput {
        team_id: "two".into(),
        target_port: 9000,
        flag_pattern: pattern.into(),
        framing: hydra_domain::ForwardFraming::Http1,
        on_unavailable: super::forwarding::ForwardUnavailableInput::Deny,
    };
    assert_eq!(
        input("FLAG[A-Z0-9]{8}")
            .resolve(&control)
            .await
            .unwrap()
            .target_address,
        "127.0.0.3:9000".parse().unwrap()
    );
    assert!(input("FLAG.*").resolve(&control).await.is_err());
    // An omitted field means deny; an explicit value is carried through unchanged.
    let omitted: super::forwarding::ForwardingInput = serde_json::from_value(serde_json::json!({
        "team_id": "two",
        "target_port": 9000,
        "flag_pattern": "FLAG[A-Z0-9]{8}",
        "framing": {"type": "http1"}
    }))
    .unwrap();
    assert_eq!(
        omitted.resolve(&control).await.unwrap().on_unavailable,
        hydra_domain::ForwardUnavailable::Deny
    );
    let explicit: super::forwarding::ForwardingInput = serde_json::from_value(serde_json::json!({
        "team_id": "two",
        "target_port": 9000,
        "flag_pattern": "FLAG[A-Z0-9]{8}",
        "framing": {"type": "http1"},
        "on_unavailable": "fallback_local"
    }))
    .unwrap();
    assert_eq!(
        explicit.resolve(&control).await.unwrap().on_unavailable,
        hydra_domain::ForwardUnavailable::FallbackLocal
    );
    control
        .db
        .run(|db| {
            db.execute("UPDATE farm_teams SET enabled=0 WHERE id='two'", [])?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(input("FLAG[A-Z0-9]{8}").resolve(&control).await.is_err());
    drop(farm);
    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn service_name_is_atomic_persistent_searchable_and_server_audited() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    let (control, path) = setup().await;
    let user = crate::modules::users::create(
        &control.db,
        &control.auth.crypto,
        "named-operator".into(),
        "correct horse battery".into(),
    )
    .await
    .unwrap();
    let token = control
        .auth
        .login(
            "named-operator".into(),
            "correct horse battery".into(),
            "test".into(),
        )
        .await
        .unwrap()
        .response
        .access_token;
    let app = super::router(control.clone());
    let request = |method: &str, url: &str, body: serde_json::Value| {
        Request::builder()
            .method(method)
            .uri(url)
            .header("Authorization", format!("Bearer {token}"))
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let mut input = serde_json::json!({"name":"  Docs frontend  ","expected_revision":0,"transport":"tcp","listen_address":"127.0.0.1:21001","upstream_address":"127.0.0.1:21002","protocol_id":"http","enabled":true});
    let response = app
        .clone()
        .oneshot(request("POST", "/api/v1/services", input.clone()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
    let id = body["id"].as_str().unwrap().to_owned();
    let response = app
        .clone()
        .oneshot(request(
            "GET",
            "/api/v1/services?q=Docs",
            serde_json::Value::Null,
        ))
        .await
        .unwrap();
    let page: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(page["items"][0]["name"], "Docs frontend");
    input["name"] = "Renamed docs".into();
    input["expected_revision"] = 0.into();
    assert_eq!(
        app.clone()
            .oneshot(request(
                "PATCH",
                &format!("/api/v1/services/{id}"),
                input.clone()
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    input["expected_revision"] = 1.into();
    input["name"] = "\n\t".into();
    assert_eq!(
        app.clone()
            .oneshot(request(
                "PATCH",
                &format!("/api/v1/services/{id}"),
                input.clone()
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(control.desired().await.unwrap().services.revision, 1);
    input["name"] = "Renamed docs".into();
    assert_eq!(
        app.clone()
            .oneshot(request(
                "PATCH",
                &format!("/api/v1/services/{id}"),
                input.clone()
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::ACCEPTED
    );
    input["expected_revision"] = 2.into();
    input.as_object_mut().unwrap().remove("name");
    assert_eq!(
        app.clone()
            .oneshot(request(
                "PATCH",
                &format!("/api/v1/services/{id}"),
                input.clone()
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::ACCEPTED
    );
    let reopened = Control::open(control.auth.clone()).await.unwrap();
    assert_eq!(reopened.service_names().await.unwrap()[&id], "Renamed docs");
    assert!(
        serde_json::to_value(&reopened.desired().await.unwrap().services.services[0])
            .unwrap()
            .get("name")
            .is_none()
    );
    control
        .db
        .run(move |db| {
            assert_eq!(
                db.query_row(
                    "SELECT name FROM service_names WHERE service_id=?1",
                    [&id],
                    |r| r.get::<_, String>(0)
                )?,
                "Renamed docs"
            );
            assert_eq!(
                db.query_row(
                    "SELECT actor_id FROM audit WHERE action='service.name' AND target=?1",
                    [id],
                    |r| r.get::<_, String>(0)
                )?,
                user
            );
            Ok(())
        })
        .await
        .unwrap();
    drop(reopened);
    drop(app);
    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}
