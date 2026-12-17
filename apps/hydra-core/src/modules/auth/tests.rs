use super::*;
use axum::{body::Body, http::Request, http::header};
use tower::ServiceExt;

async fn auth_state() -> (AuthState, std::path::PathBuf) {
    use std::os::unix::fs::DirBuilderExt;
    let dir = std::env::temp_dir().join(format!("hydra-auth-{}", uuid::Uuid::new_v4()));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let db = Database::open(dir.join("db")).await.unwrap();
    let state = AuthState::new(db, Crypto::load(&dir.join("key")).unwrap());
    (state, dir)
}

fn login_request(username: &str, password: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header(header::ORIGIN, "https://hydra.test")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({"username": username, "password": password}).to_string(),
        ))
        .unwrap()
}

async fn status_and_code(app: axum::Router, request: Request<Body>) -> (u16, String) {
    let response = app.oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    let code = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["error"]["code"].as_str().map(str::to_owned))
        .unwrap_or_default();
    (status, code)
}

/// Failures for one account must not consume the login budget of other
/// accounts, and the budget refusal must be a distinct 429, not a 401 that
/// looks identical to a wrong password.
#[tokio::test]
async fn login_budget_isolated() {
    let (state, dir) = auth_state().await;
    for name in ["victim", "other"] {
        crate::modules::users::create(
            &state.db,
            &state.crypto,
            name.into(),
            "correct-horse-battery".into(),
        )
        .await
        .unwrap();
    }
    let app = http::router(state.clone());
    for _ in 0..20 {
        let (status, code) =
            status_and_code(app.clone(), login_request("victim", "totally-wrong-pass")).await;
        assert_eq!(status, 401, "wrong password must fail as credentials");
        assert_eq!(code, "authentication_failed");
    }
    // The attacker's failures lock only the victim's account name.
    let (status, code) =
        status_and_code(app.clone(), login_request("victim", "totally-wrong-pass")).await;
    assert_eq!(status, 429, "budget refusal must be a distinct status");
    assert_eq!(code, "login_rate_limited");
    let (status, _) =
        status_and_code(app.clone(), login_request("other", "correct-horse-battery")).await;
    assert_eq!(status, 200, "another account must keep its own budget");
    // Drop both buckets and confirm the victim recovers after the window.
    {
        let old = now() - 60;
        let mut budget = state.budget.lock().unwrap();
        for entry in budget.entries.values_mut() {
            entry.0 = old;
        }
    }
    let (status, _) = status_and_code(app, login_request("victim", "correct-horse-battery")).await;
    assert_eq!(status, 200, "the victim must recover after the window");
    drop(state);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Successful logins must never consume the failure budget.
#[tokio::test]
async fn successful_logins_do_not_consume_budget() {
    let (state, dir) = auth_state().await;
    crate::modules::users::create(
        &state.db,
        &state.crypto,
        "user".into(),
        "correct-horse-battery".into(),
    )
    .await
    .unwrap();
    let app = http::router(state.clone());
    for _ in 0..30 {
        let (status, _) =
            status_and_code(app.clone(), login_request("user", "correct-horse-battery")).await;
        assert_eq!(status, 200, "successes must not exhaust the budget");
    }
    let (status, code) = status_and_code(app, login_request("user", "totally-wrong-pass")).await;
    assert_eq!(status, 401);
    assert_eq!(code, "authentication_failed");
    drop(state);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Unknown accounts must get equivalent Argon2 work so absence is not
/// observable through timing, and the refusal must stay a plain 401.
#[tokio::test]
async fn unknown_account_login_performs_equal_work() {
    let (state, dir) = auth_state().await;
    crate::modules::users::create(
        &state.db,
        &state.crypto,
        "known".into(),
        "correct-horse-battery".into(),
    )
    .await
    .unwrap();
    let app = http::router(state.clone());
    let started = std::time::Instant::now();
    let (status, code) = status_and_code(
        app.clone(),
        login_request("ghost-user", "correct-horse-battery"),
    )
    .await;
    let unknown_elapsed = started.elapsed();
    assert_eq!(status, 401);
    assert_eq!(code, "authentication_failed");
    let started = std::time::Instant::now();
    let (status, _) =
        status_and_code(app.clone(), login_request("known", "totally-wrong-pass")).await;
    let known_elapsed = started.elapsed();
    assert_eq!(status, 401);
    assert!(
        unknown_elapsed >= std::time::Duration::from_millis(5),
        "unknown accounts must perform equivalent password hashing work ({unknown_elapsed:?})"
    );
    assert!(
        known_elapsed >= std::time::Duration::from_millis(5),
        "known accounts hash too ({known_elapsed:?})"
    );
    // Unknown attempts count against their own bucket only.
    for _ in 0..20 {
        let _ = status_and_code(app.clone(), login_request("ghost-user", "x")).await;
    }
    let (status, _) = status_and_code(app, login_request("known", "correct-horse-battery")).await;
    assert_eq!(status, 200);
    drop(state);
    std::fs::remove_dir_all(dir).unwrap();
}

/// The per-account budget map must stay bounded: attacker-controlled distinct
/// usernames cannot grow it without limit.
#[test]
fn login_budget_map_is_bounded() {
    let mut budget = LoginBudget::default();
    for i in 0..(LOGIN_BUDGET_ACCOUNTS + 1000) {
        let name = format!("attacker-{i}");
        budget.allows(&name, now());
        budget.record_failure(&name, now());
    }
    assert_eq!(
        budget.entries.len(),
        LOGIN_BUDGET_ACCOUNTS,
        "tracked accounts must be capped by eviction"
    );
    assert_eq!(budget.order.len(), LOGIN_BUDGET_ACCOUNTS);
}
