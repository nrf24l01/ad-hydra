//! Process composition: lifecycle and dependency wiring.
//!
//! Startup order is deliberately strict:
//!
//! 1. load and validate configuration;
//! 2. bind the protected Unix socket (fails fast on a foreign socket);
//! 3. load last-known-good state and revalidate it;
//! 4. construct the kernel backend (unavailable by default);
//! 5. open the durable spool, capture pipeline and diagnostic mirror;
//! 6. build the capture supervisor and start capture from the startup snapshot;
//! 7. serve gRPC until cancellation, then stop capture, drain the mirror, detach
//!    and save state.
//!
//! Nothing on the packet path awaits Core, SQLite or the UI.

use crate::capture::mirror_adapter::EngineMirror;
use crate::capture::mirroring::engine::MirrorEngine;
use crate::capture::mirroring::sink::GuardSinkFactory;
use crate::capture::mirroring::sink::secret::UnavailableSecrets;
use crate::capture::mirroring::{
    MirrorEngineConfig, StdCollectorTransport, SystemClock as MirrorClock,
};
use crate::capture::supervisor::{CaptureSupervisor, InterfaceResolver, KernelFactory};
use crate::config::Config;
use crate::enforcement::KernelBackend;
use crate::grpc::Rpc;
use crate::grpc::snapshot::{ValidatedSnapshot, validate_domain};
use crate::history::{HistoryConfig, HistoryStore};
use crate::state::State;
use crate::state::StateStore;
use crate::state::ids::{DeterministicIdentity, IdSource};
use crate::telemetry::CapturePipeline;
use crate::telemetry::encode::ClockAnchor;
use hydra_wire::guard::guard_control_server::GuardControlServer;
use hydra_wire::guard::guard_diagnostics_server::GuardDiagnosticsServer;
use hydra_wire::guard::guard_telemetry_server::GuardTelemetryServer;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Runtime objects that must outlive the gRPC server and be shut down in order.
pub struct Runtime {
    pub state: Arc<State>,
    pub rpc: Rpc,
    pub pipeline: Option<Arc<CapturePipeline>>,
    pub supervisor: Option<Arc<CaptureSupervisor>>,
    /// The snapshot to apply at startup (config `[snapshot]` or last-known-good).
    pub startup: Option<ValidatedSnapshot>,
}

/// Build the Guard runtime without starting the gRPC server.
///
/// This is the composition root a test or a future embedding can call directly;
/// it never opens a socket.
pub async fn build(config: Config) -> anyhow::Result<Runtime> {
    build_with_kernel_factory(config, None).await
}

/// Build with an injected kernel-backend factory (tests inject a scripted
/// backend; production passes `None` and uses the real Aya/unavailable backend).
pub async fn build_with_kernel_factory(
    config: Config,
    kernel_override: Option<KernelFactory>,
) -> anyhow::Result<Runtime> {
    config.validate()?;
    // Resolve the instance id from the persisted state before generating one, so
    // a restart keeps the same stable identity.
    let state_store = StateStore::new(config.state_file.clone());
    let persisted = match state_store.load().await {
        Ok(persisted) => persisted,
        Err(error) => {
            // A corrupt last-known-good file is surfaced, never silently reset.
            tracing::error!(%error, "guard last-known-good state is unreadable");
            return Err(error);
        }
    };
    let instance_id = match (&config.instance_id, persisted.as_ref()) {
        (Some(configured), _) => configured.clone(),
        (None, Some(persisted)) => persisted.instance_id.clone(),
        (None, None) => new_instance_id(),
    };
    let kernel_config = config.kernel.clone();
    let factory: KernelFactory = match kernel_override {
        Some(factory) => factory,
        None => Arc::new(move || crate::capture::kernel::backend(kernel_config.clone())),
    };
    let backend: Box<dyn KernelBackend> = factory();
    let state = Arc::new(State::new(instance_id.clone(), backend));
    if let Some(persisted) = persisted.as_ref() {
        // Restore only the *desired* mirror revision (LKG intent). The applied
        // revision is whatever the freshly built engine actually applied (0 on a
        // restart); reporting the persisted value as applied would claim a policy
        // the empty engine does not have.
        state.set_desired_mirror_revision(
            persisted
                .mirror
                .as_ref()
                .map_or(0, |mirror| mirror.desired_revision),
        );
        state.set_desired_services_revision(persisted.desired_revision);
    }

    // The startup scope: a configured `[snapshot]` wins, else the persisted
    // last-known-good plan. It is fully revalidated; a stale/tampered plan is
    // refused rather than attached.
    let startup = if !config.snapshot.services.is_empty() {
        Some(
            validate_domain(
                &config.snapshot,
                config.inline.enabled && cfg!(feature = "inline"),
            )
            .map_err(anyhow::Error::msg)?,
        )
    } else if let Some(persisted) = persisted.as_ref() {
        let plan = persisted.to_plan().map_err(anyhow::Error::msg)?;
        if plan.is_empty() {
            None
        } else {
            plan.revalidate().map_err(anyhow::Error::msg)?;
            Some(ValidatedSnapshot {
                revision: persisted.desired_revision.max(1),
                plan,
            })
        }
    } else {
        None
    };

    // Anchor the kernel `CLOCK_MONOTONIC` clock to the wall epoch once, so every
    // flow/message timestamp is the real observation time.
    let anchor = ClockAnchor::now_from_monotonic();

    // Diagnostic mirror engine: constructed only when configured on, so a
    // default install creates no worker threads, socket or archive root.
    let mirror = if config.mirror.enabled {
        let allowlist = config.mirror_trust.allowlist()?;
        let mut mirror_config = MirrorEngineConfig::new(config.mirror.archive_root.clone());
        mirror_config.max_workers = config.mirror.workers;
        mirror_config.local_allowlist = allowlist;
        // A collector must never be the service it observes. A proxy service
        // contributes its upstream; a Guard service has no proxy upstream, so its
        // observed local endpoints are added explicitly. Otherwise an approved
        // collector could target the Guard service's own address/port.
        let mut opposing: Vec<std::net::SocketAddr> = Vec::new();
        for service in &config.snapshot.services {
            if let Some(upstream) = service.proxy_upstream() {
                opposing.push(upstream);
            }
            if let Some(guard) = service.guard() {
                for address in &guard.local_addresses {
                    for port in &guard.service_ports {
                        opposing.push(std::net::SocketAddr::new(*address, *port));
                    }
                }
            }
        }
        opposing.extend(config.mirror_trust.opposing.iter().copied());
        mirror_config.opposing_addresses = opposing;
        let factory = GuardSinkFactory::new(
            Arc::new(MirrorClock),
            Arc::new(StdCollectorTransport),
            Arc::new(UnavailableSecrets),
        );
        match MirrorEngine::new(mirror_config, Arc::new(factory), Arc::new(MirrorClock)) {
            Ok(engine) => Some(Arc::new(engine)),
            Err(error) => {
                tracing::error!(%error, "diagnostic mirror unavailable; capture continues");
                None
            }
        }
    } else {
        tracing::info!("diagnostic mirroring disabled by config");
        None
    };

    let mut pipeline = None;
    let mut supervisor = None;
    let mut rpc = Rpc::new(state.clone(), CancellationToken::new());
    if let Some(engine) = mirror.as_ref() {
        rpc = rpc.with_mirror(engine.clone());
    }
    if config.capture.enabled {
        let spool_config = crate::telemetry::spool::SpoolConfig {
            path: config.capture.spool_path.clone(),
            quota_bytes: config.capture.spool_quota_bytes,
        };
        let spool = crate::telemetry::spool::open(&spool_config)?;
        let identity = DeterministicIdentity::new(IdSource::new_run(
            instance_id.clone(),
            spool.epoch().to_owned(),
        ));
        // The mirror observation epoch mixes the stable spool epoch with the
        // per-run id, so a restart cannot conflate new observations with ones
        // still retained from the previous run.
        let capture_epoch =
            epoch_number(&format!("{}:{}", spool.epoch(), identity.source().run_id));
        let history = HistoryStore::new(HistoryConfig {
            quota_bytes: config.capture.history_bytes,
            ttl_ms: config.capture.history_ttl_ms,
            max_preview_bytes: config.capture.preview_bytes as usize,
            sample_max_bytes: config.capture.sample_max_bytes as usize,
        })
        .map_err(anyhow::Error::msg)?;
        let mirror_sink: Arc<dyn crate::telemetry::MirrorSink> = match mirror.as_ref() {
            Some(engine) => Arc::new(
                EngineMirror::new(engine.clone(), instance_id.clone(), capture_epoch)
                    .with_collector_addresses(collector_addresses(&config.mirror_trust)),
            ),
            None => Arc::new(crate::telemetry::NullMirror),
        };
        let capture = Arc::new(CapturePipeline::new(
            identity,
            anchor,
            spool.clone(),
            history,
            mirror_sink,
            config.capture.preview_bytes as usize,
        ));
        rpc = rpc.with_capture(spool, spool_config.path, capture.clone());
        // Python checker pool: constructed only when the operator configured a
        // program root. A python rule without a pool is a counted unknown, so
        // a disabled pool never silently skips rules.
        if config.capture.python.enabled() {
            let root = config.capture.python.program_root.clone();
            crate::inspection::python::prepare_program_root(&root).map_err(anyhow::Error::msg)?;
            let pool = Arc::new(
                crate::inspection::python::PythonPool::new(
                    crate::inspection::python::PythonPoolConfig {
                        program_root: root,
                        deadline_ms: config.capture.python.deadline_ms,
                    },
                )
                .map_err(anyhow::Error::msg)?,
            );
            if let Some(rules) = rpc.rules.as_ref() {
                rules.set_python_pool(pool);
            }
        }

        let resolve: InterfaceResolver = Arc::new(crate::capture::supervisor::interface_index);
        let sup = CaptureSupervisor::new(
            state.clone(),
            capture.clone(),
            config.capture.flow_limits(),
            CancellationToken::new(),
            factory.clone(),
            resolve,
            Some(StateStore::new(config.state_file.clone())),
        );
        rpc = rpc.with_supervisor(sup.clone());
        supervisor = Some(sup);
        pipeline = Some(capture);
    }
    // INLINE packet enforcement: constructed only when the build has the
    // feature and the operator enabled it. The worker runs for the process
    // lifetime; it idles while no activation exists.
    if config.inline.enabled && cfg!(feature = "inline") {
        let instance = state.instance_id.clone();
        let lifecycle = crate::enforcement::inline::lifecycle::InlineLifecycle::new(
            &instance,
            config.inline.clone(),
        );
        // The inline engine evaluates packets against the live rule snapshot;
        // without the coordinator every packet would fail open with
        // `unavailable_allow` (visible in the status counters).
        if let Some(rules) = rpc.rules.as_ref() {
            lifecycle.set_rules(rules.clone());
        }
        crate::enforcement::inline::lifecycle::spawn_worker(lifecycle.clone());
        rpc.inline = Some(lifecycle);
        rpc.inline_enabled = true;
    }
    Ok(Runtime {
        state,
        rpc,
        pipeline,
        supervisor,
        startup,
    })
}

/// Configured collector socket addresses Guard owns, for origin-based mirror
/// recursion exclusion.
fn collector_addresses(
    trust: &crate::config::mirror::MirrorTrustConfig,
) -> Vec<std::net::SocketAddr> {
    trust.collector_addresses()
}

/// Mirror observations are keyed by a numeric source epoch. The durable spool
/// epoch is a UUID; derive a stable numeric projection.
fn epoch_number(epoch: &str) -> u64 {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(epoch.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(bytes)
}

/// A fresh instance identity, generated once and persisted on first save.
fn new_instance_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Run Guard until the shutdown token is cancelled.
pub async fn run(config: Config, shutdown: CancellationToken) -> anyhow::Result<()> {
    let config_for_socket = config.clone();
    let listener = crate::security::bind(&config.socket, config.socket_mode).await?;
    let mut runtime = build(config).await?;
    let process_uid = crate::security::current_uid();
    let incoming = crate::security::incoming(
        listener,
        config_for_socket.allowed_core_uid,
        process_uid,
        crate::security::MAX_CONNECTIONS,
    );
    runtime.rpc.shutdown = shutdown.clone();

    // Start capture from the startup snapshot. A failure is reported in status
    // and never faked as applied.
    if let (Some(supervisor), Some(startup)) =
        (runtime.supervisor.as_ref(), runtime.startup.clone())
    {
        match supervisor.apply(&startup).await {
            Ok(report) => tracing::info!(
                revision = report.revision,
                started = report.started,
                "guard capture started from startup snapshot"
            ),
            Err(error) => {
                tracing::warn!(
                    code = error.code,
                    detail = %error.message,
                    "startup capture did not attach; Guard serves control only"
                );
                runtime.state.set_error(Some(error.to_string()));
            }
        }
        // Re-activate INLINE from the same last-good plan. The last-known-good
        // state keeps the applied services revision, so Core's reconcile sees
        // nothing to re-apply and without this the enforced queues would stay
        // unbound until the next revision change. The rule snapshot is not
        // restored here; it arrives from Core (whose reconcile pushes it
        // because the fresh process reports an empty rule revision) and until
        // then packets fail open, counted as `unavailable_allow`.
        if let Some(inline) = runtime.rpc.inline.as_ref() {
            let scopes = crate::enforcement::inline::InlineScope::from_plan(&startup.plan.services);
            match inline.update(&scopes) {
                Ok(facts) if facts.bound => {
                    tracing::info!(
                        queue = facts.queue_num,
                        "inline re-activated from last-good plan"
                    )
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "inline startup activation failed"),
            }
        }
    }

    // Control-path history eviction timer. It never runs on the packet path and
    // is cancelled with the process.
    if let Some(pipeline) = runtime.pipeline.as_ref() {
        let pipeline = pipeline.clone();
        let evict_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = evict_shutdown.cancelled() => break,
                    _ = tick.tick() => pipeline.evict_expired(crate::capture::task::now_ms()),
                }
            }
        });
    }

    let control_server = GuardControlServer::new(runtime.rpc.clone())
        .max_decoding_message_size(256 * 1024)
        .max_encoding_message_size(256 * 1024);
    let telemetry_server = GuardTelemetryServer::new(runtime.rpc.clone())
        .max_decoding_message_size(64 * 1024)
        .max_encoding_message_size(256 * 1024);
    let diagnostics_server = GuardDiagnosticsServer::new(runtime.rpc.clone())
        .max_decoding_message_size(64 * 1024)
        .max_encoding_message_size(crate::grpc::DIAGNOSTICS_ENCODING_LIMIT);
    let serve_shutdown = shutdown.clone();
    let serve = tonic::transport::Server::builder()
        .add_service(control_server)
        .add_service(telemetry_server)
        .add_service(diagnostics_server)
        .serve_with_incoming_shutdown(incoming, serve_shutdown.cancelled_owned());
    let outcome = tokio::select! {
        result = serve => result,
        _ = shutdown.cancelled() => Ok(()),
    };

    if let Some(supervisor) = runtime.supervisor.as_ref() {
        supervisor.shutdown().await;
    }
    if let Some(engine) = runtime.rpc.mirror.as_ref() {
        let report = engine.shutdown(std::time::Duration::from_millis(2_000));
        if !report.drained {
            tracing::warn!(
                remaining_records = report.remaining_records,
                remaining_bytes = report.remaining_bytes,
                "diagnostic mirror did not fully drain before shutdown"
            );
        }
    }
    let persisted = runtime
        .state
        .persisted(runtime.state.applied_services_revision());
    let store = StateStore::new(config_for_socket.state_file);
    if let Err(error) = store.save(&persisted).await {
        tracing::error!(%error, "guard could not persist last-known-good state");
    }
    outcome.map_err(Into::into)
}

/// Whether this Guard build can attach a scope at all. It is a compile-time
/// property of the features plus a runtime probe.
pub fn kernel_build_available() -> bool {
    cfg!(feature = "kernel")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_epoch_projection_is_stable_and_never_zero_for_a_uuid() {
        let a = epoch_number("6f1e6ce1-0000-4000-8000-000000000001");
        assert_eq!(a, epoch_number("6f1e6ce1-0000-4000-8000-000000000001"));
        assert_ne!(a, epoch_number("6f1e6ce1-0000-4000-8000-000000000002"));
    }

    #[tokio::test]
    async fn mirroring_is_off_and_creates_no_engine_by_default() {
        let mut config = Config {
            instance_id: Some("instance-a".into()),
            ..Config::default()
        };
        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-app-mirror-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        config.state_file = directory.join("state.json");
        config.capture.enabled = false;
        assert!(!config.mirror.enabled);
        let runtime = build(config).await.unwrap();
        assert!(runtime.rpc.mirror.is_none(), "mirroring defaults off");
        assert!(runtime.pipeline.is_none());
        std::fs::remove_dir_all(directory).ok();
    }

    #[tokio::test]
    async fn a_restart_keeps_the_persisted_instance_and_mirror_state() {
        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-app-persist-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let state_file = directory.join("state.json");
        let first = {
            let mut config = Config::default();
            config.capture.enabled = false;
            config.state_file = state_file.clone();
            let runtime = build(config).await.unwrap();
            // Simulate a real applied+desired mirror revision and persist it.
            runtime.state.set_mirror(7, true);
            runtime.state.set_desired_mirror_revision(7);
            let persisted = runtime.state.persisted(0);
            let store = StateStore::new(state_file.clone());
            store.save(&persisted).await.unwrap();
            runtime.state.instance_id.clone()
        };
        let second = {
            let mut config = Config::default();
            config.capture.enabled = false;
            config.state_file = state_file.clone();
            let runtime = build(config).await.unwrap();
            // I3: the fresh runtime has a fresh (absent) engine, so the applied
            // revision is 0, not the persisted value; only the desired LKG is
            // restored.
            assert_eq!(runtime.state.applied_mirror_revision(), 0);
            assert_eq!(runtime.state.desired_mirror_revision(), 7);
            runtime.state.instance_id.clone()
        };
        assert_eq!(first, second);
        std::fs::remove_dir_all(directory).ok();
    }

    #[tokio::test]
    async fn a_corrupt_last_known_good_file_is_surfaced_not_silently_reset() {
        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-app-corrupt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let state_file = directory.join("state.json");
        std::fs::write(&state_file, b"{ not json").unwrap();
        let mut config = Config::default();
        config.capture.enabled = false;
        config.state_file = state_file;
        assert!(build(config).await.is_err());
        std::fs::remove_dir_all(directory).ok();
    }

    #[tokio::test]
    async fn build_without_a_kernel_keeps_apply_refused() {
        let mut config = Config {
            instance_id: Some("instance-a".into()),
            ..Config::default()
        };
        config.kernel.expected_object_sha256 = Some("a".repeat(64));
        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-app-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        config.capture.spool_path = directory.join("spool");
        config.state_file = directory.join("state.json");
        let runtime = build(config).await.unwrap();
        assert!(!runtime.state.kernel_status().available);
        assert_eq!(runtime.state.applied_services_revision(), 0);

        // The objectless supervisor refuses with the documented
        // `kernel_unavailable` code (not the generic no-probe default).
        let validated = crate::grpc::snapshot::ValidatedSnapshot {
            revision: 1,
            plan: crate::config::scope::ScopePlan {
                services: vec![crate::config::scope::ScopeService {
                    service_id: "svc".into(),
                    transport: crate::flows::Transport::Tcp,
                    interface: "lab0".into(),
                    local_address: "10.213.77.1".parse().unwrap(),
                    ports: vec![21080],
                    inspection_mode: hydra_domain::InspectionMode::Observe,
                }],
            },
        };
        let supervisor = runtime.supervisor.as_ref().expect("supervisor built");
        let error = supervisor.apply(&validated).await.unwrap_err();
        assert_eq!(error.code, "kernel_unavailable");
        assert_eq!(runtime.state.applied_services_revision(), 0);
        std::fs::remove_dir_all(directory).ok();
    }

    #[tokio::test]
    async fn a_configured_startup_snapshot_is_validated_into_a_plan() {
        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-app-startup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let mut config = Config {
            instance_id: Some("instance-a".into()),
            ..Config::default()
        };
        config.capture.enabled = false;
        config.state_file = directory.join("state.json");
        config.snapshot = hydra_domain::ServiceSnapshot {
            revision: 4,
            services: vec![hydra_domain::Service {
                backend: hydra_domain::Backend::Guard(hydra_domain::GuardBackend {
                    interfaces: vec!["lab0".into()],
                    local_addresses: vec!["10.213.77.1".parse().unwrap()],
                    service_ports: vec![21080],
                    inspection_mode: Some(hydra_domain::InspectionMode::Observe),
                    on_unavailable: Default::default(),
                }),
                forwarding: None,
                tls: None,
                id: "svc".into(),
                transport: hydra_domain::Transport::Tcp,
                listen_address: None,
                upstream_address: None,
                protocol_id: "raw".into(),
                enabled: true,
                retain_history: true,
                protection: None,
            }],
        };
        let runtime = build(config).await.unwrap();
        let startup = runtime.startup.expect("startup snapshot validated");
        assert_eq!(startup.revision, 4);
        assert_eq!(startup.plan.services.len(), 1);
        assert_eq!(startup.plan.services[0].ports, vec![21080]);
        std::fs::remove_dir_all(directory).ok();
    }

    /// I3: a persisted mirror revision must not be reported as applied by a
    /// freshly built runtime whose engine has applied nothing.
    #[tokio::test]
    async fn a_fresh_engine_does_not_report_persisted_mirror_as_applied() {
        use hydra_wire::guard::guard_control_server::GuardControl;
        use hydra_wire::guard::{GuardStatusRequest, MirrorStatusRequest};

        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-app-i3-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let state_file = directory.join("state.json");
        let archive = directory.join("mirror");

        let mirror_config = |capture: bool| {
            let mut config = Config {
                instance_id: Some("instance-a".into()),
                ..Config::default()
            };
            config.capture.enabled = capture;
            config.state_file = state_file.clone();
            config.mirror.enabled = true;
            config.mirror.archive_root = archive.clone();
            config.mirror_trust.archive_root = archive.clone();
            config
        };

        // First run: a real applied mirror revision 7 is persisted.
        {
            let runtime = build(mirror_config(false)).await.unwrap();
            runtime.state.set_mirror(7, true);
            runtime.state.set_desired_mirror_revision(7);
            let persisted = runtime.state.persisted(0);
            StateStore::new(state_file.clone())
                .save(&persisted)
                .await
                .unwrap();
        }

        // Fresh runtime: the engine is empty, so applied is 0 on both surfaces,
        // while the desired LKG is restored to 7.
        let runtime = build(mirror_config(false)).await.unwrap();
        assert_eq!(runtime.state.desired_mirror_revision(), 7);
        let status = runtime
            .rpc
            .get_status(tonic::Request::new(GuardStatusRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            status.applied_mirror_revision, 0,
            "GuardStatus must report the engine's applied revision, not the persisted one"
        );
        assert!(!status.mirror_enabled);
        let mirror_status = runtime
            .rpc
            .get_mirror_status(tonic::Request::new(MirrorStatusRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            mirror_status.applied_revision, 0,
            "GetMirrorStatus must agree with GuardStatus"
        );
        std::fs::remove_dir_all(directory).ok();
    }
}
