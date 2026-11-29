//! Cascade and single-run delete coverage.
use super::tests::{exploit, setup, target};
use crate::modules::audit::Actor;
use rusqlite::params;

async fn blob_paths(farm: &super::Farm, exploit_id: &str) -> Vec<String> {
    let id = exploit_id.to_owned();
    farm.auth
        .db
        .run(move |db| {
            Ok(db
                .prepare("SELECT path FROM farm_versions WHERE exploit_id=?1")?
                .query_map([&id], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?)
        })
        .await
        .unwrap()
}

async fn count(farm: &super::Farm, sql: &'static str, id: &str) -> i64 {
    let id = id.to_owned();
    farm.auth
        .db
        .run(move |db| Ok(db.query_row(sql, [&id], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

async fn audit_rows(farm: &super::Farm, action: &'static str, target: &str) -> i64 {
    let target = target.to_owned();
    farm.auth
        .db
        .run(move |db| {
            Ok(db.query_row(
                "SELECT count(*) FROM audit WHERE action=?1 AND target=?2 AND success=1",
                params![action, target],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .await
        .unwrap()
}

async fn insert_run(farm: &super::Farm, id: &'static str, status: &'static str) {
    farm.auth
        .db
        .run(move |db| {
            db.execute(
                "INSERT INTO farm_runs(id,exploit_id,version,manifest,target_ids,initiated_by,status,created_at,finished_at) VALUES(?1,'toy','v1','{}','[]','owner',?2,10,10)",
                params![id, status],
            )?;
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn deleting_an_exploit_cascades_versions_and_blobs() {
    let (f, _dir) = setup().await;
    let a = Actor::user("operator".into());
    f.target(a.clone(), target()).await.unwrap();
    f.exploit(a.clone(), exploit()).await.unwrap();
    f.upload(a.clone(), "toy".into(), "v1".into(), b"exit 0".to_vec())
        .await
        .unwrap();
    f.upload(a.clone(), "toy".into(), "v2".into(), b"exit 1".to_vec())
        .await
        .unwrap();

    let paths = blob_paths(&f, "toy").await;
    assert_eq!(paths.len(), 2);
    for path in &paths {
        assert!(std::path::Path::new(path).is_file(), "{path}");
    }

    let deleted = f.delete_exploit(a.clone(), "toy".into(), 1).await.unwrap();
    assert_eq!(deleted.versions, 2);
    assert_eq!(deleted.blobs, 2);
    assert_eq!(deleted.runs_retained, 0);

    assert_eq!(
        count(&f, "SELECT count(*) FROM farm_exploits WHERE id=?1", "toy").await,
        0
    );
    assert_eq!(
        count(
            &f,
            "SELECT count(*) FROM farm_versions WHERE exploit_id=?1",
            "toy"
        )
        .await,
        0
    );
    for path in &paths {
        assert!(
            !std::path::Path::new(path).exists(),
            "blob survived: {path}"
        );
    }
    assert_eq!(audit_rows(&f, "farm.delete", "toy").await, 1);
}

#[tokio::test]
async fn deleting_an_exploit_keeps_runs_as_history() {
    let (f, _dir) = setup().await;
    let a = Actor::user("operator".into());
    f.target(a.clone(), target()).await.unwrap();
    f.exploit(a.clone(), exploit()).await.unwrap();
    insert_run(&f, "run-keep", "succeeded").await;

    let deleted = f.delete_exploit(a, "toy".into(), 1).await.unwrap();
    assert_eq!(deleted.runs_retained, 1);
    assert_eq!(
        count(&f, "SELECT count(*) FROM farm_runs WHERE id=?1", "run-keep").await,
        1,
        "runs are retained history, never silently dropped"
    );
}

#[tokio::test]
async fn exploit_delete_tolerates_a_missing_blob() {
    let (f, _dir) = setup().await;
    let a = Actor::user("operator".into());
    f.target(a.clone(), target()).await.unwrap();
    f.exploit(a.clone(), exploit()).await.unwrap();
    f.upload(a.clone(), "toy".into(), "v1".into(), b"exit 0".to_vec())
        .await
        .unwrap();
    for path in blob_paths(&f, "toy").await {
        std::fs::remove_file(path).unwrap();
    }
    // Idempotent: the row goes, the already-absent file is not an error.
    let deleted = f.delete_exploit(a.clone(), "toy".into(), 1).await.unwrap();
    assert_eq!(deleted.versions, 1);
    assert_eq!(deleted.blobs, 0);
    // Deleting again is a clean revision conflict, not a partial state.
    assert!(f.delete_exploit(a, "toy".into(), 1).await.is_err());
}

#[tokio::test]
async fn exploit_delete_requires_the_current_revision() {
    let (f, _dir) = setup().await;
    let a = Actor::user("operator".into());
    f.target(a.clone(), target()).await.unwrap();
    f.exploit(a.clone(), exploit()).await.unwrap();
    f.upload(a.clone(), "toy".into(), "v1".into(), b"exit 0".to_vec())
        .await
        .unwrap();
    assert!(f.delete_exploit(a.clone(), "toy".into(), 99).await.is_err());
    assert_eq!(
        count(&f, "SELECT count(*) FROM farm_exploits WHERE id=?1", "toy").await,
        1
    );
    assert_eq!(
        count(
            &f,
            "SELECT count(*) FROM farm_versions WHERE exploit_id=?1",
            "toy"
        )
        .await,
        1
    );
    f.delete_exploit(a, "toy".into(), 1).await.unwrap();
}

#[tokio::test]
async fn delete_run_route_is_reachable_through_the_router() {
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;
    let (f, dir) = setup().await;
    let a = Actor::user("operator".into());
    f.target(a.clone(), target()).await.unwrap();
    f.exploit(a.clone(), exploit()).await.unwrap();
    insert_run(&f, "run-http", "succeeded").await;
    insert_run(&f, "run-live-http", "running").await;

    crate::modules::users::create(
        &f.auth.db,
        &f.auth.crypto,
        "deleter".into(),
        "long-test-password".into(),
    )
    .await
    .unwrap();
    let token = f
        .auth
        .login("deleter".into(), "long-test-password".into(), "test".into())
        .await
        .unwrap()
        .response
        .access_token;

    let app = super::http::router(f.clone());

    // No token: authorization is unchanged, the route still requires it.
    assert_eq!(
        app.clone()
            .oneshot(
                Request::delete("/api/v1/farm/runs/run-http")
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        401
    );

    // A running run is a state conflict, not a malformed request.
    assert_eq!(
        app.clone()
            .oneshot(
                Request::delete("/api/v1/farm/runs/run-live-http")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        409
    );

    let response = app
        .clone()
        .oneshot(
            Request::delete("/api/v1/farm/runs/run-http")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let value: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(value["deleted"], true);
    assert_eq!(
        count(&f, "SELECT count(*) FROM farm_runs WHERE id=?1", "run-http").await,
        0
    );

    // Unknown run stays a plain 400 (no 409 leak for missing rows).
    assert_eq!(
        app.oneshot(
            Request::delete("/api/v1/farm/runs/missing")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        )
        .await
        .unwrap()
        .status(),
        400
    );

    drop(f);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn deleting_one_run_removes_only_its_children() {
    let (f, _dir) = setup().await;
    let a = Actor::user("operator".into());
    f.target(a.clone(), target()).await.unwrap();
    f.exploit(a.clone(), exploit()).await.unwrap();
    insert_run(&f, "run-one", "succeeded").await;
    insert_run(&f, "run-two", "succeeded").await;
    for run in ["run-one", "run-two"] {
        f.auth
            .db
            .run(move |db| {
                db.execute(
                    "INSERT INTO farm_log_chunks(run_id,stream,offset,raw_bytes,gzip) VALUES(?1,'stdout',0,6,X'1f8b')",
                    params![run],
                )?;
                db.execute(
                    "INSERT INTO farm_process_results(run_id,target_id,scope,status,started_at) VALUES(?1,'local','per_target','succeeded',1000)",
                    params![run],
                )?;
                Ok(())
            })
            .await
            .unwrap();
    }

    f.delete_run(a, "run-one".into()).await.unwrap();

    assert_eq!(
        count(&f, "SELECT count(*) FROM farm_runs WHERE id=?1", "run-one").await,
        0
    );
    assert_eq!(
        count(
            &f,
            "SELECT count(*) FROM farm_log_chunks WHERE run_id=?1",
            "run-one"
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &f,
            "SELECT count(*) FROM farm_process_results WHERE run_id=?1",
            "run-one"
        )
        .await,
        0
    );

    assert_eq!(
        count(&f, "SELECT count(*) FROM farm_runs WHERE id=?1", "run-two").await,
        1
    );
    assert_eq!(
        count(
            &f,
            "SELECT count(*) FROM farm_log_chunks WHERE run_id=?1",
            "run-two"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &f,
            "SELECT count(*) FROM farm_process_results WHERE run_id=?1",
            "run-two"
        )
        .await,
        1
    );
    assert_eq!(audit_rows(&f, "farm.run.delete", "run-one").await, 1);
}

#[tokio::test]
async fn running_and_retried_runs_report_a_conflict() {
    let (f, _dir) = setup().await;
    let a = Actor::user("operator".into());
    f.target(a.clone(), target()).await.unwrap();
    f.exploit(a.clone(), exploit()).await.unwrap();
    insert_run(&f, "run-live", "running").await;
    insert_run(&f, "run-done", "succeeded").await;
    f.auth
        .db
        .run(|db| {
            db.execute(
                "UPDATE farm_runs SET origin_run_id='run-done' WHERE id='run-live'",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();

    let live = f
        .delete_run(a.clone(), "run-live".into())
        .await
        .unwrap_err();
    assert!(
        live.downcast_ref::<super::Conflict>().is_some(),
        "running run must be a conflict: {live}"
    );
    let origin = f
        .delete_run(a.clone(), "run-done".into())
        .await
        .unwrap_err();
    assert!(
        origin.downcast_ref::<super::Conflict>().is_some(),
        "retry origin must be a conflict: {origin}"
    );
    assert_eq!(
        count(&f, "SELECT count(*) FROM farm_runs WHERE id=?1", "run-done").await,
        1
    );
}
