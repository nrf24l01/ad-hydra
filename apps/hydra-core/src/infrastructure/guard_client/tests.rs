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
        framing: None,
        relay: None,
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

/// Reconcile-loop apply-budget tests: a fake Guard server counts
/// `ApplyServiceSnapshot` calls while the real `run_loop` drives a real SQLite
/// Control. These pin the apply contract: at steady state Core sends NO applies;
/// one configuration change sends exactly one apply; a flag-pattern change sends
/// exactly one apply at the unchanged revision; a failed apply is retried with
/// bounded backoff, never once per tick; a reconnect sends exactly one resync apply.
mod loop_tests {
    use super::*;
    use hydra_wire::guard::guard_control_server::{GuardControl, GuardControlServer};
    use hydra_wire::hydra::guard::v1 as guard;
    use hydra_wire::v1;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio_stream::wrappers::UnixListenerStream;
    use tokio_util::sync::CancellationToken;
    use tonic::{Request, Response, Status};

    const RELAXED: Ordering = Ordering::SeqCst;

    /// A fake Guard: counts service-snapshot applies, reports a configurable
    /// applied-services revision, can refuse applies and can "lag" its status
    /// (report 0 even though it acked an apply) — the divergent status shape the
    /// live pair showed.
    #[derive(Clone)]
    struct LoopStub {
        applies: Arc<AtomicU64>,
        applied_services: Arc<AtomicU64>,
        fail: Arc<AtomicBool>,
        lag_status: Arc<AtomicBool>,
        last_pattern: Arc<Mutex<Option<String>>>,
        /// Mirror-apply attempts (the production loop retries bounded).
        mirror_applies: Arc<AtomicU64>,
        /// When set, the mirror apply is REJECTED with `mirror_unavailable` —
        /// the Guard mirror engine unavailable by configuration.
        mirror_reject: Arc<AtomicBool>,
        /// What GuardStatus reports: mirroring enabled on the Guard.
        mirror_enabled: Arc<AtomicBool>,
    }

    impl LoopStub {
        fn new() -> Self {
            Self {
                applies: Arc::new(AtomicU64::new(0)),
                applied_services: Arc::new(AtomicU64::new(0)),
                fail: Arc::new(AtomicBool::new(false)),
                lag_status: Arc::new(AtomicBool::new(false)),
                last_pattern: Arc::new(Mutex::new(None)),
                mirror_applies: Arc::new(AtomicU64::new(0)),
                mirror_reject: Arc::new(AtomicBool::new(false)),
                mirror_enabled: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    #[tonic::async_trait]
    impl GuardControl for LoopStub {
        async fn store_python_program(
            &self,
            _: Request<guard::StorePythonProgramRequest>,
        ) -> Result<Response<guard::PythonProgramResult>, Status> {
            Err(Status::unimplemented("programs"))
        }
        async fn remove_python_program(
            &self,
            _: Request<guard::RemovePythonProgramRequest>,
        ) -> Result<Response<guard::PythonProgramResult>, Status> {
            Err(Status::unimplemented("programs"))
        }
        async fn get_status(
            &self,
            _: Request<guard::GuardStatusRequest>,
        ) -> Result<Response<guard::GuardStatus>, Status> {
            let reported = if self.lag_status.load(RELAXED) {
                0
            } else {
                self.applied_services.load(RELAXED)
            };
            Ok(Response::new(guard::GuardStatus {
                instance_id: "loop-stub".into(),
                epoch_id: "loop-epoch".into(),
                applied_services_revision: reported,
                applied_rules_revision: u64::MAX,
                mirror_enabled: self.mirror_enabled.load(RELAXED),
                ..Default::default()
            }))
        }
        async fn apply_service_snapshot(
            &self,
            request: Request<v1::ApplyServiceSnapshotRequest>,
        ) -> Result<Response<v1::ApplyResult>, Status> {
            let request = request.into_inner();
            self.applies.fetch_add(1, RELAXED);
            *self.last_pattern.lock().unwrap() = Some(request.flag_pattern);
            if self.fail.load(RELAXED) {
                return Ok(Response::new(v1::ApplyResult {
                    applied: false,
                    error_code: "stub_refused".into(),
                    ..Default::default()
                }));
            }
            self.applied_services.store(request.revision, RELAXED);
            Ok(Response::new(v1::ApplyResult {
                applied: true,
                applied_revision: request.revision,
                ..Default::default()
            }))
        }
        async fn apply_rule_snapshot(
            &self,
            request: Request<v1::ApplyRuleSnapshotRequest>,
        ) -> Result<Response<v1::ApplyResult>, Status> {
            let request = request.into_inner();
            Ok(Response::new(v1::ApplyResult {
                applied: true,
                applied_revision: request.revision,
                ..Default::default()
            }))
        }
        async fn apply_mirror_snapshot(
            &self,
            request: Request<guard::MirrorApplyRequest>,
        ) -> Result<Response<v1::ApplyResult>, Status> {
            let request = request.into_inner();
            self.mirror_applies.fetch_add(1, RELAXED);
            if self.mirror_reject.load(RELAXED) {
                return Ok(Response::new(v1::ApplyResult {
                    applied: false,
                    error_code: "mirror_unavailable".into(),
                    error_message: "mirror engine is unavailable by configuration".into(),
                    ..Default::default()
                }));
            }
            Ok(Response::new(v1::ApplyResult {
                applied: true,
                applied_revision: request.revision,
                ..Default::default()
            }))
        }
        async fn get_mirror_status(
            &self,
            _: Request<guard::MirrorStatusRequest>,
        ) -> Result<Response<guard::MirrorStatus>, Status> {
            Err(Status::unimplemented("mirror"))
        }
        async fn ack_capture(
            &self,
            request: Request<v1::AckCaptureRequest>,
        ) -> Result<Response<v1::AckCaptureReply>, Status> {
            let request = request.into_inner();
            Ok(Response::new(v1::AckCaptureReply {
                acknowledged_through: request.through_sequence,
                proxy_epoch_id: request.proxy_epoch_id,
            }))
        }
    }

    #[tokio::test]
    async fn a_stale_higher_reported_revision_is_recorded_as_reported_not_kept() {
        // A Core database restored while the Guard ran ahead: the backend row must
        // name what the Guard actually reported (here a lower re-applied revision),
        // never the stale higher value, or the console shows "applied" for a plan
        // the Guard is not running.
        let (_dir, db) = database().await;
        let registry = crate::infrastructure::backends::Registry::new(db.clone())
            .await
            .unwrap();
        crate::infrastructure::backends::record_applied(
            &db,
            BackendKind::Guard,
            11,
            "guard-instance-1",
        )
        .await;
        crate::infrastructure::backends::record_connected(&db, BackendKind::Guard, 3, 3).await;
        let status = registry.status().await.unwrap();
        let guard = status
            .iter()
            .find(|row| row.kind == BackendKind::Guard)
            .unwrap();
        assert_eq!(guard.desired_revision, 3, "{guard:?}");
        assert_eq!(guard.applied_revision, 3, "the report is authoritative");
    }

    #[tokio::test]
    async fn gate_applies_when_the_guard_ran_ahead_of_the_restored_desired() {
        // tick_once's Gate decision must treat "Guard applied a higher revision"
        // (Core database restored) as a difference that re-applies the desired
        // plan, not as already-applied.
        let mut harness = harness().await;
        harness
            .control
            .seed_snapshot(ServiceSnapshot {
                revision: 3,
                services: vec![guard_service("svc-g")],
            })
            .await
            .unwrap();
        // The harness loop is running; let it settle, then make the Guard run
        // ahead (a Core database restored under it).
        tokio::time::sleep(Duration::from_millis(120)).await;
        harness.stub.applied_services.store(11, RELAXED);
        let outcome = super::reconcile::tick_once(
            &harness.socket,
            &harness.control,
            None,
            super::reconcile::ApplyDecision::Gate,
        )
        .await;
        harness.shutdown.cancel();
        assert!(outcome.applied_snapshot, "{outcome:?}");
        assert_eq!(outcome.desired_revision, 3);
        // The Gate re-applied the desired plan: the Guard reports 3 again.
        assert_eq!(
            harness.stub.applied_services.load(RELAXED),
            3,
            "the desired plan was re-applied over the stale higher revision"
        );
    }

    fn spawn_server(socket: &std::path::Path, stub: LoopStub) -> tokio::task::JoinHandle<()> {
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(GuardControlServer::new(stub))
                .serve_with_incoming(UnixListenerStream::new(listener))
                .await;
        })
    }

    type Shared<T> = std::sync::Arc<T>;

    struct Harness {
        directory: std::path::PathBuf,
        socket: std::path::PathBuf,
        control: crate::modules::services::Control,
        mirroring: crate::modules::mirroring::Mirroring,
        sender: Shared<tokio::sync::watch::Sender<Option<String>>>,
        view: Shared<tokio::sync::RwLock<crate::api::GuardView>>,
        stub: LoopStub,
        server: tokio::task::JoinHandle<()>,
        shutdown: CancellationToken,
    }

    /// One loop instance on a temporary socket with fast timings (20 ms ticks,
    /// 100 ms→400 ms backoff, 1 s mirror retry) so many reconcile ticks fit in
    /// a test.
    async fn harness() -> Harness {
        let (directory, db) = database().await;
        let crypto = crate::infrastructure::crypto::Crypto::load(&directory.join("key")).unwrap();
        let auth = crate::modules::auth::AuthState::new(db, crypto);
        let control = crate::modules::services::Control::open(auth.clone())
            .await
            .unwrap();
        let mirroring = crate::modules::mirroring::Mirroring::open(auth, Default::default())
            .await
            .unwrap();
        let socket = directory.join("guard.sock");
        let stub = LoopStub::new();
        let server = spawn_server(&socket, stub.clone());
        let (sender, receiver) = super::reconcile::flag_pattern_channel(None);
        let view = Shared::new(tokio::sync::RwLock::new(crate::api::GuardView::default()));
        let shutdown = CancellationToken::new();
        let config = super::reconcile::ReconcileConfig {
            tick: Duration::from_millis(20),
            backoff_initial: Duration::from_millis(100),
            backoff_max: Duration::from_millis(400),
            mirror_retry: Duration::from_secs(1),
        };
        tokio::spawn(super::reconcile::run_loop(
            socket.clone(),
            view.clone(),
            shutdown.clone(),
            control.clone(),
            mirroring.clone(),
            receiver,
            config,
        ));
        Harness {
            directory,
            socket,
            control,
            mirroring,
            sender,
            view,
            stub,
            server,
            shutdown,
        }
    }

    impl Harness {
        fn applies(&self) -> u64 {
            self.stub.applies.load(RELAXED)
        }
        fn mirror_applies(&self) -> u64 {
            self.stub.mirror_applies.load(RELAXED)
        }
        async fn desired_revision(&self) -> u64 {
            self.control.desired().await.unwrap().services.revision
        }
        async fn is_connected(&self) -> bool {
            self.view.read().await.connected
        }
        async fn shutdown(&self) {
            self.shutdown.cancel();
            self.server.abort();
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    /// Poll until the closure yields `Some`, or panic after the deadline.
    async fn until<T, F, Fut>(mut check: F, deadline: Duration) -> T
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Option<T>>,
    {
        let start = std::time::Instant::now();
        loop {
            if let Some(value) = check().await {
                return value;
            }
            assert!(
                start.elapsed() < deadline,
                "condition not met within {deadline:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Ten steady-state reconcile ticks.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    async fn create_service(harness: &Harness) {
        harness
            .control
            .put_service(
                crate::modules::audit::Actor::user("tester".into()),
                0,
                guard_service("svc"),
                true,
                "create".into(),
            )
            .await
            .unwrap();
    }

    fn actor() -> crate::modules::audit::Actor {
        crate::modules::audit::Actor::user("tester".into())
    }

    // (1) Steady state: after the first converged apply, many reconcile ticks send ZERO applies.
    #[tokio::test]
    async fn steady_state_for_many_ticks_sends_zero_applies() {
        let harness = harness().await;
        create_service(&harness).await;
        until(
            || async { (harness.applies() >= 1).then_some(harness.applies()) },
            Duration::from_secs(5),
        )
        .await;
        let converged = harness.applies();
        settle().await;
        assert_eq!(
            harness.applies(),
            converged,
            "steady state must send no apply requests"
        );
        harness.shutdown().await;
    }

    // (1b) The Guard ACKED applying revision R but its status keeps reporting an older
    // applied revision. Core must NOT re-apply: the ack is the contract, and re-applying
    // at wake cadence is exactly the hot loop the live pair showed.
    #[tokio::test]
    async fn an_acked_apply_is_not_repeated_even_when_status_lags() {
        let harness = harness().await;
        create_service(&harness).await;
        until(
            || async { (harness.applies() >= 1).then_some(harness.applies()) },
            Duration::from_secs(5),
        )
        .await;
        harness.stub.lag_status.store(true, RELAXED);
        let acked = harness.applies();
        settle().await;
        assert_eq!(
            harness.applies(),
            acked,
            "an acked apply must never be repeated, whatever the later status polls report"
        );
        harness.shutdown().await;
    }

    // (2) One configuration change sends exactly one apply and then stops.
    #[tokio::test]
    async fn one_configuration_change_sends_exactly_one_apply_then_stops() {
        let harness = harness().await;
        create_service(&harness).await;
        until(
            || async { (harness.applies() >= 1).then_some(harness.applies()) },
            Duration::from_secs(5),
        )
        .await;
        let before = harness.applies();
        let mut changed = guard_service("svc");
        let Backend::Guard(guard_backend) = &mut changed.backend;
        guard_backend.service_ports = vec![9090];
        harness
            .control
            .put_service(actor(), 1, changed, false, "update".into())
            .await
            .unwrap();
        until(
            || async { (harness.applies() > before).then_some(harness.applies()) },
            Duration::from_secs(5),
        )
        .await;
        let after = harness.applies();
        settle().await;
        assert_eq!(
            harness.applies(),
            after,
            "one configuration change sends exactly one apply, then nothing"
        );
        assert_eq!(after, before + 1, "no extra applies for one change");
        harness.shutdown().await;
    }

    // (3) A flag-pattern change pushes exactly one apply at the UNCHANGED revision.
    #[tokio::test]
    async fn a_flag_pattern_change_sends_exactly_one_apply_at_the_unchanged_revision() {
        let harness = harness().await;
        create_service(&harness).await;
        until(
            || async { (harness.applies() >= 1).then_some(harness.applies()) },
            Duration::from_secs(5),
        )
        .await;
        let revision = harness.desired_revision().await;
        let before = harness.applies();
        harness.sender.send(Some("FLAG{changed}".into())).unwrap();
        until(
            || async { (harness.applies() > before).then_some(harness.applies()) },
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(
            harness.desired_revision().await,
            revision,
            "a pattern change does not bump the services revision"
        );
        assert_eq!(
            harness.stub.last_pattern.lock().unwrap().clone(),
            Some("FLAG{changed}".into()),
            "the changed pattern rides with the apply"
        );
        let after = harness.applies();
        settle().await;
        assert_eq!(
            harness.applies(),
            after,
            "one pattern change sends exactly one apply, then nothing"
        );
        harness.shutdown().await;
    }

    // (4) A failed apply is retried with bounded backoff — never more than roughly once
    // per backoff window — and stops after success.
    #[tokio::test]
    async fn a_failed_apply_is_retried_with_bounded_backoff_and_stops_after_success() {
        let harness = harness().await;
        harness.stub.fail.store(true, RELAXED);
        create_service(&harness).await;
        until(
            || async { (harness.applies() >= 1).then_some(harness.applies()) },
            Duration::from_secs(5),
        )
        .await;
        // With 20 ms ticks, a hot loop would attempt ~12 applies in 250 ms; bounded
        // backoff (100 ms doubling) allows at most the attempts at 0/100/300 ms.
        let during_failures = harness.applies();
        tokio::time::sleep(Duration::from_millis(250)).await;
        let attempts_while_failing = harness.applies() - during_failures;
        assert!(
            attempts_while_failing <= 3,
            "a failing apply must back off, not hot-loop: {attempts_while_failing} attempts in 250 ms"
        );
        // Recovery: exactly one successful apply, then silence.
        harness.stub.fail.store(false, RELAXED);
        let desired = harness.desired_revision().await;
        until(
            || async {
                (harness.stub.applied_services.load(RELAXED) == desired)
                    .then_some(harness.applies())
            },
            Duration::from_secs(5),
        )
        .await;
        let after_success = harness.applies();
        settle().await;
        assert_eq!(
            harness.applies(),
            after_success,
            "after a successful apply the retry loop stops"
        );
        harness.shutdown().await;
    }

    // (5) After a disconnect and re-establishment, exactly one fresh resync apply is sent —
    // even though the returned Guard reports the desired revision as already applied.
    #[tokio::test]
    async fn after_a_reconnect_exactly_one_resync_apply_is_sent() {
        let harness = harness().await;
        create_service(&harness).await;
        until(
            || async { (harness.applies() >= 1).then_some(harness.applies()) },
            Duration::from_secs(5),
        )
        .await;
        let desired = harness.desired_revision().await;
        // Disconnect: kill the server, remove the socket, wait for the loop to observe it.
        harness.server.abort();
        let _ = std::fs::remove_file(&harness.socket);
        until(
            || async { (!harness.is_connected().await).then_some(()) },
            Duration::from_secs(5),
        )
        .await;
        // Re-establish: a fresh Guard that reports the desired revision as already applied.
        let stub2 = LoopStub::new();
        stub2.applied_services.store(desired, RELAXED);
        let applies2 = stub2.applies.clone();
        let server2 = spawn_server(&harness.socket, stub2.clone());
        until(
            || async { (applies2.load(RELAXED) >= 1).then_some(applies2.load(RELAXED)) },
            Duration::from_secs(5),
        )
        .await;
        settle().await;
        assert_eq!(
            applies2.load(RELAXED),
            1,
            "a reconnect sends exactly one resync apply, then nothing"
        );
        server2.abort();
        harness.shutdown().await;
    }

    // (6) The bounded-backoff curve itself: exponential from the initial delay, capped.
    #[test]
    fn backoff_delay_is_exponential_and_capped() {
        let config = super::reconcile::ReconcileConfig {
            tick: Duration::from_secs(2),
            backoff_initial: Duration::from_secs(2),
            backoff_max: Duration::from_secs(30),
            mirror_retry: Duration::from_secs(60),
        };
        assert_eq!(
            super::reconcile::backoff_delay(&config, 1),
            Duration::from_secs(2)
        );
        assert_eq!(
            super::reconcile::backoff_delay(&config, 2),
            Duration::from_secs(4)
        );
        assert_eq!(
            super::reconcile::backoff_delay(&config, 3),
            Duration::from_secs(8)
        );
        assert_eq!(
            super::reconcile::backoff_delay(&config, 10),
            Duration::from_secs(30)
        );
        assert_eq!(
            super::reconcile::backoff_delay(&config, u32::MAX),
            Duration::from_secs(30),
            "the cap survives overflow"
        );
    }

    /// The production default: a rejected mirror apply (Guard mirror engine
    /// unavailable by configuration) is never retried faster than every 60 s.
    #[test]
    fn the_production_mirror_retry_is_at_least_sixty_seconds() {
        let config = super::reconcile::ReconcileConfig::default();
        assert!(
            config.mirror_retry >= Duration::from_secs(60),
            "mirror retry interval must be at least 60 s, got {:?}",
            config.mirror_retry
        );
    }

    // (6) A rejected mirror apply (mirror_unavailable) is retried no faster
    // than the mirror retry interval, and not at all while the Guard reports
    // mirroring disabled in its status.
    #[tokio::test]
    async fn a_mirror_rejection_retries_bounded_and_never_while_mirroring_is_disabled() {
        let harness = harness().await;
        harness.stub.mirror_enabled.store(true, RELAXED);
        harness.stub.mirror_reject.store(true, RELAXED);
        until(
            || async { (harness.mirror_applies() >= 1).then_some(()) },
            Duration::from_secs(5),
        )
        .await;
        let after_first = harness.mirror_applies();
        settle().await;
        assert_eq!(
            harness.mirror_applies(),
            after_first,
            "a rejected mirror apply must not be retried per tick"
        );
        // After the mirror interval the bounded retry resumes (exactly one
        // attempt per interval, the rejection updates one history row).
        until(
            || async { (harness.mirror_applies() > after_first).then_some(()) },
            Duration::from_secs(5),
        )
        .await;
        // While Guard reports mirroring disabled: no attempts at all, even
        // after the retry interval has passed.
        harness.stub.mirror_enabled.store(false, RELAXED);
        let before_disable = harness.mirror_applies();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(
            harness.mirror_applies(),
            before_disable,
            "no mirror apply while the Guard reports mirroring disabled"
        );
        // Re-enabled: the bounded retry resumes.
        harness.stub.mirror_enabled.store(true, RELAXED);
        until(
            || async { (harness.mirror_applies() > before_disable).then_some(()) },
            Duration::from_secs(5),
        )
        .await;
        // The rejection attempts collapsed into ONE history row with an
        // attempts count — the bounded history never floods with one row per
        // 2 s retry.
        let history = harness.mirroring.status_history(10).await.unwrap();
        let rejection = history
            .iter()
            .find(|entry| entry.error_code == "mirror_unavailable")
            .expect("the rejection is recorded");
        assert!(!rejection.applied);
        assert_eq!(
            rejection.attempts, 3,
            "every retry updates the one row: {}",
            rejection.attempts
        );
        assert_eq!(
            history.len(),
            1,
            "one rejection row, never one row per retry: {history:?}"
        );
        harness.shutdown().await;
    }
}
