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
        Control::open(AuthState::new(db, crypto)).await.unwrap(),
        path,
    )
}
fn actor(id: &str) -> Actor {
    Actor::user(id.into())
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
        id: id.into(),
        transport: Transport::Tcp,
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: true,
        framing: None,
        relay: None,
    }
}
fn service() -> Service {
    Service {
        backend: Backend::Guard(GuardBackend {
            interfaces: vec!["lab1".into()],
            local_addresses: vec!["192.0.2.20".parse().unwrap()],
            service_ports: vec![9090],
            inspection_mode: Some(InspectionMode::Observe),
            on_unavailable: UnavailablePolicy::Allow,
        }),
        id: "service".into(),
        transport: Transport::Tcp,
        protocol_id: "raw".into(),
        enabled: true,
        retain_history: true,
        framing: None,
        relay: None,
    }
}

#[tokio::test]
async fn the_services_list_exposes_the_backend_kind_additively() {
    // The response view carries an explicit `backend_kind` (and the mode, when one
    // applies) so a client never infers it from an absent field.
    let (control, path) = setup().await;
    control
        .put_service(actor("alice"), 0, service(), true, "create".into())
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
    assert_eq!(web["backend_kind"], serde_json::json!("guard"));
    assert_eq!(web["inspection_mode"], serde_json::json!("observe"));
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

    // A rule whose scope is a guard service keeps the apply status pending: nothing but the
    // Guard itself may acknowledge it, and its apply path is the Guard reconcile loop.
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
async fn retry_service_audits_and_wakes_sync_without_changing_snapshot() {
    let (control, path) = setup().await;
    control
        .put_service(actor("alice"), 0, service(), true, "create".into())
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
        action: Action::Alert,
        backend: "userspace".into(),
        expires_at_ms: None,
        filter_type: Default::default(),
        inspection: None,
    }
}
#[tokio::test]
async fn preview_checks_retained_bytes_for_draft_and_saved_rules_without_applying() {
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use serde_json::{Value, json};
    use tower::ServiceExt;
    let (c, path) = setup().await;
    let _traffic = crate::modules::traffic::Traffic::open(c.auth.clone())
        .await
        .unwrap();
    crate::modules::users::create(
        &c.db,
        &c.auth.crypto,
        "preview".into(),
        "correct horse battery".into(),
    )
    .await
    .unwrap();
    let token = c
        .auth
        .login(
            "preview".into(),
            "correct horse battery".into(),
            "test".into(),
        )
        .await
        .unwrap()
        .response
        .access_token;
    c.put_service(actor("alice"), 0, service(), true, "create".into())
        .await
        .unwrap();
    let mut r = rule();
    r.expression = Expression::Predicate {
        field: "stream.text".into(),
        op: Comparison::Regex,
        value: FieldValue::String("cart".into()),
    };
    r.inspection = Some(InspectionSpec {
        version: 1,
        scope: InspectionScope::PacketPayload,
        direction: InspectionDirection::Both,
        on_incomplete: InspectionFallback::Allow,
        on_error: InspectionFallback::Allow,
        window_bytes: None,
    });
    c.put_rule(actor("alice"), 1, r.clone(), true, "rule".into())
        .await
        .unwrap();
    c.db.run(|db|{
        for (id,service,coverage,bytes) in [
            ("yes","service","complete_for_scope","63617274"),
            ("no","service","complete_for_scope","626167"),
            ("gap","service","gap","626167"),
            ("missing","service","complete_for_scope",""),
            ("other","elsewhere","complete_for_scope","63617274"),
        ] {
            db.execute("INSERT INTO traffic_flows_zstd(id,service_id,occurred_ms,client_ip,data) VALUES(?1,?2,1,'',hydra_zstd(?3))",rusqlite::params![id,service,json!({"closed":{"history_truncated":false}}).to_string()])?;
            let mut row = json!({"direction":1,"coverage_state":coverage});
            if !bytes.is_empty() {
                row["preview_hex"] = bytes.into();
            }
            db.execute("INSERT INTO traffic_messages_zstd(id,flow_id,service_id,occurred_ms,data) VALUES(?1,?1,?2,1,hydra_zstd(?3))",rusqlite::params![id,service,row.to_string()])?;
        }
        db.execute("INSERT INTO traffic_flows_zstd(id,service_id,occurred_ms,client_ip,data) VALUES('live','service',1,'',hydra_zstd('{}'))",[])?;
        Ok(())
    }).await.unwrap();
    let app = super::router(c.clone());
    let post = |body: Value| {
        app.clone().oneshot(
            Request::post("/api/v1/filters/preview")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
    };
    let mut draft = json!(r);
    draft.as_object_mut().unwrap().remove("id");
    draft["expected_revision"] = json!(0);
    for mut body in [json!({"filter":draft}), json!({"filter_id":"rule"})] {
        body["flow_ids"] = json!(["yes", "no", "gap", "gone", "missing", "live"]);
        let response = post(body).await.unwrap();
        let status = response.status();
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap())
                .unwrap_or_default();
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows = &body["results"];
        assert_eq!(rows[0]["matched_messages"], 1);
        assert_eq!(rows[0]["would_block"], false);
        assert_eq!(rows[1]["matched"], false);
        assert_eq!(rows[1]["state"], "complete");
        assert_eq!(rows[2]["state"], "partial");
        assert_eq!(rows[3]["state"], "not_retained");
        assert_eq!(rows[4]["state"], "not_retained");
        assert_eq!(rows[5]["state"], "active");
    }
    // Payload bytes alone cannot answer a packet-size comparison: the
    // original packet may include headers that aren't in the saved payload.
    draft["expression"] = json!(Expression::Predicate {
        field: "packet.size".into(),
        op: Comparison::Gt,
        value: FieldValue::Uint(100),
    });
    let response = post(json!({"filter":draft,"flow_ids":["yes"]}))
        .await
        .unwrap();
    let status = response.status();
    let body: Value = serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap())
        .unwrap_or_default();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["results"][0]["state"], "partial");
    assert_eq!(
        post(json!({"filter_id":"rule","flow_ids":["other"]}))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(c.desired().await.unwrap().rules.revision, 2);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn filters_program_storage_audit_conflicts_and_cascade() {
    use crate::modules::filters::program;
    let (c, path) = setup().await;
    c.put_service(actor("alice"), 0, service(), true, "create".into())
        .await
        .unwrap();
    let mut r = rule();
    r.filter_type = FilterType::Python;
    r.enabled = false;
    c.put_rule(actor("alice"), 1, r, true, "rule".into())
        .await
        .unwrap();
    let write = async |user: &str, text: &str, hash: Option<String>| {
        program::change(
            &c,
            actor(user),
            "rule".into(),
            Some(text.into()),
            hash,
            "test".into(),
        )
        .await
    };
    assert!(write("alice", &"é".repeat(32769), None).await.is_err());
    write("alice", "first", None).await.unwrap();
    let a = program::get(&c, actor("alice"), "rule".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.source, "first");
    write("bob", "second", Some(a.sha256.clone()))
        .await
        .unwrap();
    assert!(write("alice", "stale", Some(a.sha256)).await.is_err());
    let b = program::get(&c, actor("bob"), "rule".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (b.source.as_str(), b.updated_by.as_str()),
        ("second", "bob")
    );
    let n: i64 =
        c.db.run(|db| {
            Ok(db.query_row(
                "SELECT COUNT(*) FROM audit WHERE action='filter.program.store' AND target='rule'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(n, 2);
    program::change(
        &c,
        actor("alice"),
        "rule".into(),
        None,
        None,
        "delete".into(),
    )
    .await
    .unwrap();
    assert!(program::inventory(&c).await.unwrap().is_empty());
    write("bob", "third", None).await.unwrap();
    c.delete(actor("alice"), 2, "filter", "rule".into(), "delete".into())
        .await
        .unwrap();
    assert!(program::inventory(&c).await.unwrap().is_empty());
    std::fs::remove_dir_all(path).unwrap();
}
/// The evaluator kind is fixed at creation: a PATCH may never retarget a
/// Python rule as Regex (or the reverse). Silent conversion would decide
/// packets on the python rule's inert gating expression and clear its
/// provisioned program.
#[tokio::test]
async fn rule_patch_cannot_change_the_evaluator_kind() {
    let (c, path) = setup().await;
    c.put_service(actor("alice"), 0, service(), true, "create".into())
        .await
        .unwrap();
    let mut python = rule();
    python.filter_type = FilterType::Python;
    python.enabled = false;
    c.put_rule(actor("alice"), 1, python.clone(), true, "create".into())
        .await
        .unwrap();
    let mut as_regex = python.clone();
    as_regex.filter_type = FilterType::Regex;
    let error = c
        .put_rule(actor("bob"), 2, as_regex, false, "patch".into())
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("filter_type cannot change"));
    // A same-kind edit still succeeds and keeps the python type.
    python.priority = 20;
    c.put_rule(actor("bob"), 2, python, false, "patch".into())
        .await
        .unwrap();
    let desired = c.desired().await.unwrap();
    let stored = desired.rules.rules.iter().find(|r| r.id == "rule").unwrap();
    assert_eq!(stored.filter_type, FilterType::Python);
    assert_eq!(stored.priority, 20);
    drop(c);
    std::fs::remove_dir_all(path).unwrap();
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
    let payload = serde_json::from_str::<serde_json::Value>(r#"{"expected_revision":0,"transport":"tcp","protocol_id":"http","enabled":true,"backend":{"kind":"guard","interfaces":["lab0"],"local_addresses":["192.0.2.10"],"service_ports":[8080],"inspection_mode":"observe"}}"#).unwrap();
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
    let auth = AuthState::new(db, Crypto::load(&path.join("key")).unwrap());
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
    let mut input = serde_json::from_str::<serde_json::Value>(r#"{"name":"  Docs frontend  ","expected_revision":0,"transport":"tcp","protocol_id":"http","enabled":true,"backend":{"kind":"guard","interfaces":["lab0"],"local_addresses":["192.0.2.10"],"service_ports":[8080],"inspection_mode":"observe"}}"#).unwrap();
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

#[tokio::test]
async fn startup_migration_drops_proxy_services_and_sanitizes_guard_remnants() {
    let (control, path) = setup().await;
    // Seed control_state with a legacy-tolerant snapshot: (a) an explicit proxy
    // service, (b) a backend-absent service (omission meant legacy proxy), and
    // (c) a guard service carrying forwarding/listen/upstream remnants that the
    // strict post-migration shape forbids.
    let legacy = serde_json::json!([
        {
            "id": "legacy-explicit",
            "transport": "tcp",
            "protocol_id": "raw",
            "enabled": true,
            "listen_address": "127.0.0.1:2001",
            "upstream_address": "127.0.0.1:2002",
            "backend": {"kind": "proxy"}
        },
        {
            "id": "legacy-absent",
            "transport": "udp",
            "protocol_id": "raw",
            "enabled": true,
            "listen_address": "127.0.0.1:2003",
            "upstream_address": "127.0.0.1:2004"
        },
        {
            "id": "guard-game",
            "transport": "tcp",
            "protocol_id": "raw",
            "enabled": true,
            "listen_address": "127.0.0.1:2005",
            "upstream_address": "127.0.0.1:2006",
            "forwarding": {
                "team_id": "team",
                "target_address": "192.0.2.9:9000",
                "flag_pattern": "FLAG",
                "framing": {"delimiter": "\n"}
            },
            "protection": {
                "max_active_flows": 16,
                "tcp_connections_per_second": 5,
                "udp_datagrams_per_second": 5,
                "bytes_per_second": 1024,
                "idle_timeout_ms": 1000
            },
            "tls": {"terminate": true, "certificate_pem": "x", "private_key_pem": "y"},
            "backend": {
                "kind": "guard",
                "interfaces": ["lab0"],
                "local_addresses": ["192.0.2.10"],
                "service_ports": [8080],
                "inspection_mode": "observe"
            }
        }
    ])
    .to_string();
    control
        .db
        .run(
            move |db| Ok(db.execute("UPDATE control_state SET services=?1 WHERE id=1", [&legacy])?),
        )
        .await
        .unwrap();

    let before_revision = control
        .db
        .run(|db| {
            Ok(
                db.query_row("SELECT revision FROM control_state WHERE id=1", [], |r| {
                    r.get::<_, i64>(0)
                })?,
            )
        })
        .await
        .unwrap() as u64;
    // The startup migration runs through Control::new; reopening applies it.
    drop(control);
    let reopened = Control::open(AuthState::new(
        Database::open(path.join("db")).await.unwrap(),
        Crypto::load(&path.join("key")).unwrap(),
    ))
    .await
    .unwrap();

    let desired = reopened.desired().await.unwrap();
    let ids: Vec<&str> = desired
        .services
        .services
        .iter()
        .map(|s| s.id.as_str())
        .collect();
    assert_eq!(
        ids,
        ["guard-game"],
        "proxy services (explicit or absent backend) are deleted"
    );
    let guard = desired.services.services[0]
        .guard()
        .expect("the surviving service is guard-shaped");
    assert_eq!(guard.interfaces, ["lab0"]);

    // The revision bumped so a running Guard re-applies the narrowed snapshot.
    let revision = reopened.desired().await.unwrap().services.revision;
    assert_eq!(
        revision,
        before_revision + 1,
        "revision bumped by the migration"
    );

    // One audit entry per deleted service, attributed to the migration itself.
    let audit = reopened
        .db
        .run(|db| {
            let mut statement = db.prepare(
                "SELECT target, action FROM audit WHERE action LIKE 'control.migrate%' ORDER BY target",
            )?;
            let rows = statement
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
        .unwrap();
    assert_eq!(
        audit,
        [
            (
                "legacy-absent".to_string(),
                "control.migrate.remove_proxy".to_string()
            ),
            (
                "legacy-explicit".to_string(),
                "control.migrate.remove_proxy".to_string()
            ),
        ]
    );
    drop(reopened);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn a_guard_ack_advances_the_shared_applied_revision_and_flips_apply_status() {
    // The Guard's apply_service_snapshot carries the shared revision: in the
    // single-plane product its ACK is the shared ACK. Deleting the proxy-ACK
    // writer must not leave the operator-visible list pending forever.
    let (control, path) = setup().await;
    control
        .put_service(actor("alice"), 0, service(), true, "create".into())
        .await
        .unwrap();
    let revision = control.desired().await.unwrap().services.revision;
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
    assert_eq!(listed.apply_status, "pending", "pending before any ack");

    // Mirror the guard reconcile's writer pair: the backend row plus the
    // shared-revision columns.
    control
        .db
        .run(move |db| {
            crate::infrastructure::backends::record_applied_tx(
                db,
                hydra_domain::BackendKind::Guard,
                revision as i64,
                crate::modules::auth::now(),
            )
        })
        .await
        .unwrap();
    control
        .ack_revisions(Some(revision), Some(revision), None)
        .await
        .unwrap();
    let desired = control.desired().await.unwrap();
    assert_eq!(desired.services_applied_revision, revision);
    assert_eq!(desired.rules_applied_revision, revision);
    assert_eq!(desired.apply_error, None);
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
    assert_eq!(listed.apply_status, "applied", "the Guard ACK applies");

    // A stale ACK never regresses.
    control.ack_revisions(Some(1), Some(1), None).await.unwrap();
    assert_eq!(
        control.desired().await.unwrap().services_applied_revision,
        revision
    );

    // A failure records the structured error without touching applied state
    // (the reconcile passes None acked revisions on a failure path).
    control
        .ack_revisions(None, None, Some("kernel lost".into()))
        .await
        .unwrap();
    let desired = control.desired().await.unwrap();
    assert_eq!(desired.apply_error.as_deref(), Some("kernel lost"));
    assert_eq!(desired.services_applied_revision, revision);

    drop(control);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn migrate_services_json_rejects_malformed_input_loudly() {
    use super::repository::migrate_services_json;
    for bad in [
        "not json",
        "{}",                                       // not an array
        r#"[42]"#,                                  // entry not an object
        r#"[{"id":"x","backend":{"kind":"wat"}}]"#, // unknown backend kind
        r#"[{"backend":{"kind":"guard"}}]"#,        // missing id is fine at Value level,
                                                    // but the strict parse rejects it
    ] {
        assert!(
            migrate_services_json(bad).is_err(),
            "malformed input must fail loudly: {bad}"
        );
    }
}

#[test]
fn migrate_services_json_sanitize_only_still_bumps_and_idempotent() {
    use super::repository::migrate_services_json;
    let guard_with_remnant = r#"[{"id":"g","transport":"tcp","protocol_id":"raw","enabled":true,
        "listen_address":"127.0.0.1:2001","upstream_address":"127.0.0.1:2002",
        "backend":{"kind":"guard","interfaces":["lab0"],"local_addresses":["192.0.2.10"],
        "service_ports":[8080],"inspection_mode":"observe"}}]"#;
    let (migrated, removed) = migrate_services_json(guard_with_remnant).unwrap();
    assert!(removed.is_empty(), "sanitize-only removes nothing");
    assert!(!migrated.contains("listen_address"), "remnants stripped");
    // The strict output re-parses and re-migrates identically: a second startup
    // with the migrated JSON must be a byte-for-byte no-op.
    let (second, removed2) = migrate_services_json(&migrated).unwrap();
    assert!(removed2.is_empty());
    assert_eq!(second, migrated, "second startup is a no-op");
}
