use super::*;
use crate::{
    infrastructure::{crypto::Crypto, db::Database},
    modules::{audit::Actor, auth::AuthState},
};
use std::{os::unix::fs::PermissionsExt, sync::Arc};
pub(super) async fn setup() -> (Farm, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("hydra-farm-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = Database::open(dir.join("db")).await.unwrap();
    let auth = AuthState::new(db, Crypto::load(&dir.join("key")).unwrap());
    (
        Farm::open(auth, dir.join("uploads"), Arc::new(UnavailableRunner))
            .await
            .unwrap(),
        dir,
    )
}
#[tokio::test]
async fn reuploading_a_live_version_never_deletes_its_blob() {
    let (farm, dir) = setup().await;
    let script = b"print('v1 script')";
    farm.upload(
        Actor::user("tester".into()),
        "shop".into(),
        "v1".into(),
        script.to_vec(),
    )
    .await
    .unwrap();
    farm.upload_library("shop".into(), "v1".into(), b"FLAG = 'x'\n".to_vec())
        .await
        .unwrap();
    // The same bytes again: refused as an immutable version, and the live
    // blob (deterministic path, same content hash) must stay intact.
    let blob = dir
        .join("uploads")
        .join(format!("shop-v1-{}", blob_hash(script)));
    assert!(blob.is_file());
    let err = farm
        .upload(
            Actor::user("tester".into()),
            "shop".into(),
            "v1".into(),
            script.to_vec(),
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("immutable version exists"),
        "{err}"
    );
    assert!(blob.is_file(), "the live blob was deleted by the re-upload");
    let library = dir
        .join("uploads")
        .join(crate::modules::farm::library_file_name("shop", "v1"));
    assert!(library.is_file());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn run_retention_never_claims_a_run_a_retry_references() {
    let (farm, dir) = setup().await;
    let actor = Actor::user("operator".into());
    farm.target(actor.clone(), target()).await.unwrap();
    farm.upload(actor.clone(), "toy".into(), "v1".into(), vec![1])
        .await
        .unwrap();
    farm.exploit(actor.clone(), exploit()).await.unwrap();
    let original = farm
        .enqueue(actor.clone(), "toy".into(), 1, "original".into())
        .await
        .unwrap();
    farm.cancel(actor.clone(), original.clone()).await.unwrap();
    let retry = farm
        .retry(actor.clone(), original.clone(), "retry".into())
        .await
        .unwrap();
    // Force the origin past any retention window without touching the retry.
    let origin_for_age = original.clone();
    farm.auth
        .db
        .run(move |db| {
            Ok(db.execute(
                "UPDATE farm_runs SET created_at=0,finished_at=0 WHERE id=?1",
                [&origin_for_age],
            )?)
        })
        .await
        .unwrap();
    // The cleanup keeps the referenced origin (its FK would fail the whole
    // statement, breaking every scheduling tick) and the retry survives.
    let deleted = farm
        .prune_runs(
            Actor {
                kind: "system".into(),
                id: "farm-retention".into(),
            },
            7,
        )
        .await
        .unwrap();
    assert_eq!(deleted, 0, "{deleted}");
    let states = farm
        .auth
        .db
        .run(move |db| {
            Ok(db
                .prepare("SELECT id,status FROM farm_runs ORDER BY id")?
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?)
        })
        .await
        .unwrap();
    assert!(
        states.iter().any(|(id, _)| id == &original),
        "the referenced origin survives: {states:?}"
    );
    assert!(
        states.iter().any(|(id, _)| id == &retry),
        "the retry survives: {states:?}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// The blob hash scheme of `Farm::upload`, for asserting the file name.
fn blob_hash(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

pub(super) fn target() -> Target {
    Target {
        id: "local".into(),
        name: "authorized toy target".into(),
        host: "127.0.0.1".into(),
        port: 9000,
        transport: "tcp".into(),
        enabled: true,
        revision: 0,
    }
}
pub(super) fn exploit() -> Exploit {
    Exploit {
        id: "toy".into(),
        name: "toy".into(),
        enabled: true,
        revision: 0,
        version: "v1".into(),
        manifest: Manifest {
            runtime: "shell".into(),
            mode: "batch".into(),
            timeout_seconds: 1,
            memory_mib: 32,
            cpu_percent: 10,
            python_packages: vec![],
            generated: false,
        },
        target_ids: vec!["local".into()],
        service_id: None,
        team_ids: vec![],
        interval_seconds: None,
    }
}
#[tokio::test]
async fn persisted_queue_audit_idempotency_and_fail_closed() {
    let (f, dir) = setup().await;
    let a = Actor::user("operator".into());
    let mut bad = target();
    bad.host = "example.com".into();
    assert!(f.target(a.clone(), bad).await.is_err());
    f.target(a.clone(), target()).await.unwrap();
    assert!(f.target(a.clone(), target()).await.is_err());
    f.upload(a.clone(), "toy".into(), "v1".into(), b"exit 0".to_vec())
        .await
        .unwrap();
    assert!(
        f.upload(a.clone(), "toy".into(), "v1".into(), vec![1])
            .await
            .is_err()
    );
    f.exploit(a.clone(), exploit()).await.unwrap();
    let id = f
        .enqueue(a.clone(), "toy".into(), 1, "one".into())
        .await
        .unwrap();
    assert_eq!(
        id,
        f.enqueue(a.clone(), "toy".into(), 1, "one".into())
            .await
            .unwrap()
    );
    assert!(
        f.enqueue(a.clone(), "toy".into(), 2, "one".into())
            .await
            .is_err()
    );
    let stop = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(f.clone().background(stop.clone()));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    stop.cancel();
    task.await.unwrap();
    f.auth
        .db
        .run(move |db| {
            let (status, err): (String, Vec<u8>) = db.query_row(
                "SELECT status,stderr_gzip FROM farm_runs WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            assert_eq!(status, "failed");
            assert!(String::from_utf8(super::runtimes::decode_log(&err)?).unwrap().contains("host runtime not configured"));
            let n: i64 = db.query_row(
                "SELECT count(*) FROM audit WHERE actor_id='operator' AND action LIKE 'farm.%'",
                [],
                |r| r.get(0),
            )?;
            assert!(n >= 4);
    // A generated exploit is marked so Farm writes adkit.py beside it. The
    // mark is not part of the immutable version binding.
    {
        let mut manifest = crate::modules::farm::Manifest {
            runtime: "python".into(),
            mode: "per_target".into(),
            timeout_seconds: 60,
            memory_mib: 64,
            cpu_percent: 50,
            python_packages: vec![],
            generated: true,
        };
        assert!(manifest.validate().is_ok());
        manifest.generated = false;
        assert!(!manifest.generated);
        let plain: crate::modules::farm::Manifest = serde_json::from_str(
            r#"{"runtime":"python","mode":"per_target","timeout_seconds":60,"memory_mib":64,"cpu_percent":50}"#,
        )
        .unwrap();
        assert!(!plain.generated, "an older exploit record defaults to false");
    }
            let system:i64=db.query_row("SELECT count(*) FROM audit WHERE actor_kind='system' AND actor_id='farm-scheduler' AND json_extract(metadata,'$.initiated_by')='operator'",[],|r|r.get(0))?;
            assert!(system>=2);
            Ok(())
        })
        .await
        .unwrap();
    drop(f);
    std::fs::remove_dir_all(dir).unwrap();
}
#[tokio::test]
async fn disabled_targets_rejected_and_cancel_persisted() {
    let (f, dir) = setup().await;
    let a = Actor::user("operator".into());
    f.target(a.clone(), target()).await.unwrap();
    f.upload(a.clone(), "toy".into(), "v1".into(), vec![1])
        .await
        .unwrap();
    f.exploit(a.clone(), exploit()).await.unwrap();
    let id = f
        .enqueue(a.clone(), "toy".into(), 1, "one".into())
        .await
        .unwrap();
    f.cancel(a.clone(), id.clone()).await.unwrap();
    assert!(f.cancel(a.clone(), id).await.is_err());
    let mut t = target();
    t.revision = 1;
    t.enabled = false;
    f.target(a.clone(), t).await.unwrap();
    assert!(f.enqueue(a, "toy".into(), 1, "two".into()).await.is_err());
    drop(f);
    std::fs::remove_dir_all(dir).unwrap();
}
#[tokio::test]
async fn schedules_keep_user_attribution_and_restart_does_not_replay_running() {
    let (f, dir) = setup().await;
    let a = Actor::user("scheduler-owner".into());
    f.target(a.clone(), target()).await.unwrap();
    f.upload(a.clone(), "toy".into(), "v1".into(), vec![1])
        .await
        .unwrap();
    let mut e = exploit();
    e.interval_seconds = Some(10);
    f.exploit(a.clone(), e).await.unwrap();
    f.auth
        .db
        .run(|db| {
            db.execute("UPDATE farm_exploits SET next_run=0", [])?;
            Ok(())
        })
        .await
        .unwrap();
    let stop = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(f.clone().background(stop.clone()));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    stop.cancel();
    task.await.unwrap();
    f.auth
        .db
        .run(|db| {
            let user: String =
                db.query_row("SELECT initiated_by FROM farm_runs", [], |r| r.get(0))?;
            assert_eq!(user, "scheduler-owner");
            let n:i64=db.query_row("SELECT count(*) FROM audit WHERE actor_kind='system' AND action='farm.run.enqueue' AND json_extract(metadata,'$.initiated_by')='scheduler-owner'",[],|r|r.get(0))?;
            assert_eq!(n,1);
            db.execute("UPDATE farm_runs SET status='running'", [])?;
            Ok(())
        })
        .await
        .unwrap();
    let auth = f.auth.clone();
    drop(f);
    let reopened = Farm::open(auth, dir.join("uploads"), Arc::new(UnavailableRunner))
        .await
        .unwrap();
    reopened
        .auth
        .db
        .run(|db| {
            let status: String = db.query_row("SELECT status FROM farm_runs", [], |r| r.get(0))?;
            assert_eq!(status, "interrupted");
            Ok(())
        })
        .await
        .unwrap();
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn retries_preserve_snapshot_and_are_idempotent_without_running_workers() {
    let (farm, dir) = setup().await;
    let actor = Actor::user("operator".into());
    farm.target(actor.clone(), target()).await.unwrap();
    farm.upload(actor.clone(), "toy".into(), "v1".into(), vec![1])
        .await
        .unwrap();
    farm.exploit(actor.clone(), exploit()).await.unwrap();
    let original = farm
        .enqueue(actor.clone(), "toy".into(), 1, "original".into())
        .await
        .unwrap();
    assert!(
        farm.retry(actor.clone(), original.clone(), "early".into())
            .await
            .is_err()
    );
    farm.cancel(actor.clone(), original.clone()).await.unwrap();
    let id = farm
        .retry(actor.clone(), original.clone(), "retry".into())
        .await
        .unwrap();
    assert_ne!(original, id);
    assert_eq!(
        id,
        farm.retry(actor.clone(), original.clone(), "retry".into())
            .await
            .unwrap()
    );
    assert!(
        farm.retry(
            Actor::user("another".into()),
            original.clone(),
            "retry".into()
        )
        .await
        .is_err()
    );
    farm.auth
        .db
        .run(move |db| {
            let (origin, initiated, version, status): (String, String, String, String) = db
                .query_row(
                    "SELECT origin_run_id,initiated_by,version,status FROM farm_runs WHERE id=?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )?;
            assert_eq!(origin, original);
            assert_eq!(initiated, "operator");
            assert_eq!(version, "v1");
            assert_eq!(status, "queued");
            Ok(())
        })
        .await
        .unwrap();
    drop(farm);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn batch_target_aliases_rejected_without_worker_execution() {
    let (farm, directory) = setup().await;
    let actor = Actor::user("operator".into());
    farm.target(actor.clone(), target()).await.unwrap();
    let mut alias = target();
    alias.id = "alias".into();
    farm.target(actor.clone(), alias).await.unwrap();
    let mut batch = exploit();
    batch.target_ids.push("alias".into());
    assert!(
        farm.exploit(actor.clone(), batch.clone())
            .await
            .unwrap_err()
            .to_string()
            .contains("duplicate batch target endpoint")
    );
    batch.manifest.mode = "per_target".into();
    farm.exploit(actor, batch).await.unwrap();
    drop(farm);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn python_package_pins_are_persisted_and_fixed_for_uploaded_version() {
    let (farm, directory) = setup().await;
    let actor = Actor::user("operator".into());
    farm.target(actor.clone(), target()).await.unwrap();
    farm.upload(
        actor.clone(),
        "toy".into(),
        "v1".into(),
        b"# benign fixture".to_vec(),
    )
    .await
    .unwrap();
    let mut configured = exploit();
    configured.manifest.runtime = "python".into();
    configured.manifest.python_packages = vec!["requests==2.32.5".into()];
    farm.exploit(actor.clone(), configured.clone())
        .await
        .unwrap();
    configured.revision = 1;
    configured.manifest.python_packages = vec!["requests==2.31.0".into()];
    assert!(
        farm.exploit(actor.clone(), configured.clone())
            .await
            .unwrap_err()
            .to_string()
            .contains("immutable version")
    );
    configured.manifest.python_packages = vec!["requests==2.32.5".into()];
    configured.name = "renamed".into();
    farm.exploit(actor.clone(), configured.clone())
        .await
        .unwrap();
    configured.revision = 2;
    configured.version = "v2".into();
    configured.manifest.python_packages = vec!["requests==2.31.0".into()];
    farm.exploit(actor.clone(), configured).await.unwrap();
    farm.upload(
        actor,
        "toy".into(),
        "v2".into(),
        b"# another benign fixture".to_vec(),
    )
    .await
    .unwrap();
    farm.auth
        .db
        .run(|db| {
            let binding: String = db.query_row(
                "SELECT runtime_binding FROM farm_versions WHERE version='v2'",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(binding, r#"["python",["requests==2.31.0"]]"#);
            Ok(())
        })
        .await
        .unwrap();
    drop(farm);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn packages_default_empty_and_non_python_packages_are_rejected() {
    let manifest: Manifest = serde_json::from_value(serde_json::json!({"runtime":"python","mode":"batch","timeout_seconds":1,"memory_mib":32,"cpu_percent":10})).unwrap();
    assert!(manifest.python_packages.is_empty());
    let mut manifest = manifest;
    manifest.runtime = "shell".into();
    manifest.python_packages.push("requests==2.32.5".into());
    assert!(manifest.validate().is_err());
}

#[tokio::test]
async fn scheduler_backs_off_when_scheduled_enqueue_fails() {
    let (f, dir) = setup().await;
    let a = Actor::user("operator".into());
    f.target(a.clone(), target()).await.unwrap();
    f.upload(a.clone(), "toy".into(), "v1".into(), vec![1])
        .await
        .unwrap();
    let mut e = exploit();
    e.interval_seconds = Some(10);
    f.exploit(a.clone(), e).await.unwrap();
    // The exploit row is due, but the artifact row is gone: the scheduled
    // enqueue fails every tick until the schedule advances.
    f.auth
        .db
        .run(|db| {
            db.execute("DELETE FROM farm_versions", [])?;
            db.execute("UPDATE farm_exploits SET next_run=0", [])?;
            Ok(())
        })
        .await
        .unwrap();
    let before: i64 = f
        .auth
        .db
        .run(|db| {
            Ok(db.query_row(
                "SELECT next_run FROM farm_exploits WHERE id='toy'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(before, 0);
    f.tick(&tokio_util::sync::CancellationToken::new())
        .await
        .unwrap();
    f.auth
        .db
        .run(|db| {
            let (next_run, interval): (i64, Option<i64>) = db.query_row(
                "SELECT next_run,interval_seconds FROM farm_exploits WHERE id='toy'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            assert_eq!(interval, Some(10));
            assert!(
                next_run > crate::modules::auth::now(),
                "a failed enqueue must advance next_run instead of retrying every second (was {next_run})"
            );
            assert!(
                next_run <= crate::modules::auth::now() + 300,
                "backoff must stay bounded (was {next_run})"
            );
            Ok(())
        })
        .await
        .unwrap();
    drop(f);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn failed_upload_removes_orphan_artifact_and_retry_succeeds() {
    let (f, dir) = setup().await;
    let a = Actor::user("operator".into());
    let bytes = b"exit 0".to_vec();
    // Force the INSERT to fail after the artifact file was created.
    f.auth
        .db
        .run(|db| {
            db.execute_batch(
                "CREATE TRIGGER block_version_insert BEFORE INSERT ON farm_versions \
                 BEGIN SELECT RAISE(ABORT, 'blocked'); END;",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(
        f.upload(a.clone(), "toy".into(), "v2".into(), bytes.clone())
            .await
            .is_err()
    );
    let orphans = std::fs::read_dir(dir.join("uploads"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("toy-v2-"))
        .count();
    assert_eq!(
        orphans, 0,
        "a failed upload must not leave an orphan artifact file"
    );
    f.auth
        .db
        .run(|db| {
            db.execute("DROP TRIGGER block_version_insert", [])?;
            Ok(())
        })
        .await
        .unwrap();
    // The same content must be uploadable again (previously EEXIST forever).
    f.upload(a.clone(), "toy".into(), "v2".into(), bytes)
        .await
        .unwrap();
    drop(f);
    std::fs::remove_dir_all(dir).unwrap();
}
