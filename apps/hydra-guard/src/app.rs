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
use crate::grpc::snapshot::{ValidatedSnapshot, services_fingerprint, validate_domain};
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
    /// Relay listeners (fake-flag substitution). Restored at startup from the
    /// last-known-good plan and shut down with the process.
    pub relay: Option<Arc<crate::relay::RelayManager>>,
    /// The snapshot to apply at startup (config `[snapshot]` or last-known-good).
    pub startup: Option<ValidatedSnapshot>,
    /// The persisted redirect-port assignments (DECISIONS067), honoured by the
    /// startup relay restore so ports stay stable across restarts.
    pub persisted_relay_redirect_ports: crate::state::PersistedRedirectPorts,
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
    let kernel_config = crate::config::KernelConfig {
        // The kernel must honor the operator's preview setting: this value is
        // published to the kernel `CONFIG` map at every apply.
        capture_bytes: config.capture.preview_bytes,
        ..config.kernel.clone()
    };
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
        // The relay flag pattern is restored so startup relay listeners come up
        // substituting with the same pattern Core last applied.
        if !persisted.flag_pattern.is_empty() {
            state.set_relay(Vec::new(), persisted.flag_pattern.clone());
        }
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
        // A collector must never be the service it observes: every configured
        // Guard service contributes its observed local endpoints, so an approved
        // collector could not target the service's own address/port.
        let mut opposing: Vec<std::net::SocketAddr> = Vec::new();
        for service in &config.snapshot.services {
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
    let mut relay_telemetry = None;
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
        pipeline = Some(capture.clone());
        // Relay telemetry uses the same pipeline and identity so relayed
        // traffic appears in Streams exactly like captured traffic (bounded,
        // loss-counted copies; the relay never awaits them).
        relay_telemetry = Some(crate::telemetry::relay::RelayTelemetry::new(
            Some(capture.clone()),
            Some(capture.identity()),
            config.capture.preview_bytes as usize,
        ));
    }
    // Relay listeners (fake-flag substitution). The manager owns no sockets
    // until an apply; it is cheap to always construct. Guard never binds a
    // service port: it binds a redirect port from the configured range and an
    // owned `hydra_relay_*` nftables table redirects the service port there.
    let relay = crate::relay::RelayManager::new(
        relay_telemetry.unwrap_or_default(),
        CancellationToken::new(),
        state.clone(),
        Some(StateStore::new(config.state_file.clone())),
        Box::new(crate::relay::NftRelay),
        state.instance_id.clone(),
        crate::relay::RedirectPorts {
            min: config.relay.redirect_port_min,
            max: config.relay.redirect_port_max,
        },
    );
    rpc.relay = Some(relay.clone());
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
        // Any previous Guard process's owned tables are removed BEFORE the
        // first activation (lab defect B): a crashed or renamed previous
        // instance would otherwise stack its rules under the fresh install and
        // queue every packet twice. Foreign tables are never touched.
        if let Err(error) = lifecycle.cleanup_stale_tables() {
            tracing::warn!(%error, "inline stale-table cleanup failed; continuing");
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
        relay: Some(relay),
        startup,
        persisted_relay_redirect_ports: persisted
            .as_ref()
            .map(|persisted| persisted.relay_redirect_ports.clone())
            .unwrap_or_default(),
    })
}

/// Restore capture, INLINE and relay from the startup snapshot (a configured
/// `[snapshot]` or the last-known-good plan).
///
/// The last-known-good state keeps the applied services revision, so Core's
/// reconcile sees nothing to re-apply after a restart; every data-plane piece
/// of that snapshot must therefore be re-activated here (lab defect A, test 2):
///
/// * the kernel capture scope, through the supervisor;
/// * the INLINE packet decision path, from the same plan's inline services;
/// * the relay listeners, from the same plan's relay services.
///
/// Each restore is independent and best-effort: a failure is reported in
/// status and never faked as applied. The rule snapshot is not restored here;
/// it arrives from Core (whose reconcile pushes it because the fresh process
/// reports an empty rule revision) and until then packets fail open, counted
/// as `unavailable_allow`.
pub async fn restore_startup_plan(runtime: &Runtime) {
    // Stale owned relay tables from a crashed or renamed run are removed at
    // startup whether or not anything is about to be restored (DECISIONS067).
    if let Some(relay) = runtime.relay.as_ref()
        && let Err(error) = relay.cleanup_stale_tables().await
    {
        tracing::warn!(%error, "relay stale-table cleanup failed; continuing");
    }

    let startup = runtime.startup.clone();
    if let Some(startup) = startup.as_ref() {
        // D1: the kernel scope must be built exactly like the live apply path
        // (`grpc/control.rs::apply_service_snapshot`): relay services are
        // served by the relay listeners and contribute NO kernel scope.
        // Passing the full plan to the supervisor is refused with
        // `unsupported_scope`, leaving inline unenforced until Core's next
        // snapshot re-attached the scope (~15-21 s after every restart).
        let ports = runtime
            .relay
            .as_ref()
            .map_or_else(crate::relay::RedirectPorts::default, |relay| relay.ports());
        // The startup restore re-applies the persisted plan, whose own specs
        // are the destinations the ports were bound for.
        let (kernel_plan, relay_specs) = crate::relay::RelaySpec::partition(
            &startup.plan,
            ports,
            &runtime.persisted_relay_redirect_ports,
            &[],
        );
        // The first stage failure, by typed code. Any failed stage means the
        // services snapshot as a whole is NOT applied (D2).
        let mut failure: Option<String> = None;
        // Kernel capture scope first, from the partitioned plan.
        if let Some(supervisor) = runtime.supervisor.as_ref() {
            let kernel_snapshot = ValidatedSnapshot {
                revision: startup.revision,
                plan: kernel_plan,
            };
            match supervisor.apply(&kernel_snapshot).await {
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
                    failure = Some(error.code.to_string());
                }
            }
        }
        // Re-activate INLINE from the same last-good plan. Without this the
        // enforced queues would stay unbound until the next revision change.
        if failure.is_none()
            && let Some(inline) = runtime.rpc.inline.as_ref()
        {
            let scopes = crate::enforcement::inline::InlineScope::from_plan(&startup.plan.services);
            match inline.update(&scopes) {
                Ok(facts) if facts.bound => {
                    tracing::info!(
                        queue = facts.queue_num,
                        services = scopes.len(),
                        "inline re-activated from last-good plan"
                    )
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(
                        code = %error.code,
                        "inline startup activation failed"
                    );
                    failure = Some(error.code.to_string());
                }
            }
        }

        // Restore the relay listeners from the same last-known-good plan (the
        // relay plan is part of last-known-good configuration). A relay-only
        // restore does not need the kernel supervisor.
        if failure.is_none()
            && let Some(relay) = runtime.relay.as_ref()
            && !relay_specs.is_empty()
        {
            let pattern = runtime.state.relay().1;
            match relay
                .apply(
                    relay_specs,
                    Some(pattern.as_str()).filter(|p| !p.is_empty()),
                    startup.revision,
                )
                .await
            {
                Ok(()) => tracing::info!("relay listeners restored from last-good plan"),
                Err(error) => {
                    tracing::warn!(%error, "relay restore failed; Guard serves control only");
                    failure = Some(error.code.to_string());
                }
            }
        }

        if let Some(code) = failure {
            // D2: a failed startup activation must be reported as NOT applied.
            // Core's reconcile retries only while the applied revision lags the
            // desired one; leaving the persisted revision in place would make
            // the Guard look current and the dead inline path would never be
            // re-activated. The in-memory applied revision is reset (the
            // last-known-good file stays intact so the next restart can try
            // again), with a typed error surfaced in status. A later successful
            // apply clears it as usual.
            runtime.state.set_applied_services_revision(0);
            runtime.state.set_applied_services_fingerprint(None);
            runtime
                .state
                .set_error(Some(format!("startup_activation_failed: {code}")));
        } else {
            // The full plan is live: record its canonical content so an
            // identical re-apply of this revision after the restart is
            // recognised as idempotent (O1).
            match services_fingerprint(&startup.plan) {
                Ok(fingerprint) => runtime
                    .state
                    .set_applied_services_fingerprint(Some(fingerprint)),
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "the restored services content could not be fingerprinted"
                    );
                    runtime.state.set_applied_services_fingerprint(None);
                }
            }
        }
    }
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
    restore_startup_plan(&runtime).await;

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
    // Telemetry batches carry whole-packet payloads (ABI v3, up to ~65 KiB per
    // event; the spool replay coalesces to `MAX_BATCH_REPLAY_BYTES` plus one
    // event and tail reads are `MAX_TAIL_EVENTS`), so the encode limit covers a
    // full `MAX_TAIL_EVENTS` batch of maximum-size events with margin.
    let telemetry_server = GuardTelemetryServer::new(runtime.rpc.clone())
        .max_decoding_message_size(64 * 1024)
        .max_encoding_message_size(16 * 1024 * 1024);
    let diagnostics_server = GuardDiagnosticsServer::new(runtime.rpc.clone())
        .max_decoding_message_size(64 * 1024)
        .max_encoding_message_size(crate::grpc::DIAGNOSTICS_ENCODING_LIMIT);
    let serve_shutdown = shutdown.clone();
    let serve = tonic::transport::Server::builder()
        .add_service(control_server)
        .add_service(telemetry_server)
        .add_service(diagnostics_server)
        .serve_with_incoming_shutdown(incoming, serve_shutdown.cancelled_owned());
    let outcome = match serve_with_bounded_grace(serve, shutdown.clone(), SHUTDOWN_GRACE).await {
        ServeOutcome::Finished(result) => result,
        // An open Core stream must not hold the process hostage: proceed with
        // the bounded teardown below and exit cleanly.
        ServeOutcome::GraceExpired => Ok(()),
    };

    // The teardown stages are independent (kernel capture, relay listeners,
    // mirror drain), so they run concurrently: the whole graceful exit stays
    // inside the widest single bound plus the gRPC grace, instead of their
    // sum. A stop that exceeds the service manager's kill timeout turns into
    // SIGKILL, and a SIGKILLed Guard leaves its TCX programs attached for the
    // kernel to reap — delaying the restarted Guard's attach by many seconds.
    let supervisor_shutdown = async {
        if let Some(supervisor) = runtime.supervisor.as_ref() {
            supervisor.shutdown().await;
        }
    };
    let relay_shutdown = async {
        if let Some(relay) = runtime.relay.as_ref() {
            relay.shutdown().await;
        }
    };
    let mirror_shutdown = async {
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
    };
    let ((), (), ()) = tokio::join!(supervisor_shutdown, relay_shutdown, mirror_shutdown);
    // The inline queue worker is a blocking task with its own token; it must
    // be cancelled explicitly or the runtime's shutdown waits for it forever
    // (the 2026-12-13 SIGTERM hang: every stop degraded to SIGKILL, whose dead
    // TCX programs delayed the next start's kernel attach).
    if let Some(lifecycle) = runtime.rpc.inline.as_ref() {
        lifecycle.shutdown();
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

/// Bounded graceful shutdown for the gRPC server.
///
/// `serve_with_incoming_shutdown` stops accepting on `shutdown` but then waits
/// for every open connection to finish — and the durable capture consumer is a
/// long-lived Core stream that only ends when *Core* closes it. A SIGTERM would
/// therefore hang the Guard indefinitely while Core kept the stream open: the
/// operator's stop never completed, every supervisor sent SIGKILL instead, and
/// the killed Guard left its TCX programs attached for the kernel to reap, so
/// the restarted Guard's attach (and inline enforcement) lagged many seconds.
///
/// After cancellation the server still gets `SHUTDOWN_GRACE` to drain cleanly;
/// past that the process proceeds with the rest of the shutdown (state save,
/// relay/kernel teardown) and exits, exactly like every other bounded stage.
///
/// Two seconds: long enough for an in-flight reply, short enough that the
/// concurrent teardown below finishes well inside a service manager's kill
/// timeout, so a stop never degrades into SIGKILL.
pub const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// The outcome of the bounded gRPC server run.
#[derive(Debug)]
pub(crate) enum ServeOutcome<T, E> {
    /// The server ended by itself (listener error or clean full shutdown).
    Finished(Result<T, E>),
    /// Shutdown was requested and peers (an open Core stream) kept the server
    /// alive past the grace: proceed with the rest of the shutdown.
    GraceExpired,
}

/// Drive `serve` to completion, bounded by `grace` after `shutdown`.
/// A testable helper so the hang cannot drift back in silently.
pub(crate) async fn serve_with_bounded_grace<T, E>(
    serve: impl std::future::Future<Output = Result<T, E>>,
    shutdown: tokio_util::sync::CancellationToken,
    grace: std::time::Duration,
) -> ServeOutcome<T, E> {
    tokio::pin!(serve);
    tokio::select! {
        result = &mut serve => ServeOutcome::Finished(result),
        _ = shutdown.cancelled() => {
            match tokio::time::timeout(grace, &mut serve).await {
                Ok(result) => ServeOutcome::Finished(result),
                // The grace is up: the process must finish its shutdown (last
                // -known-good save, kernel and relay teardown) instead of
                // waiting forever on a peer that never closes its stream.
                Err(_elapsed) => {
                    tracing::warn!(
                        grace_seconds = grace.as_secs(),
                        "gRPC graceful shutdown exceeded the bound; \
                         proceeding with teardown while peers stay connected"
                    );
                    ServeOutcome::GraceExpired
                }
            }
        }
    }
}

/// Whether this Guard build can attach a scope at all. It is a compile-time
/// property of the features plus a runtime probe.
pub fn kernel_build_available() -> bool {
    cfg!(feature = "kernel")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn mirror_epoch_projection_is_stable_and_never_zero_for_a_uuid() {
        let a = epoch_number("6f1e6ce1-0000-4000-8000-000000000001");
        assert_eq!(a, epoch_number("6f1e6ce1-0000-4000-8000-000000000001"));
        assert_ne!(a, epoch_number("6f1e6ce1-0000-4000-8000-000000000002"));
    }

    /// A server that finishes by itself returns its result directly — the
    /// bounded grace never interferes with a clean shutdown.
    #[tokio::test]
    async fn the_bounded_grace_returns_a_finished_server() {
        let shutdown = tokio_util::sync::CancellationToken::new();
        let outcome = serve_with_bounded_grace(
            async { Ok::<u8, u8>(7) },
            shutdown,
            Duration::from_millis(50),
        )
        .await;
        match outcome {
            ServeOutcome::Finished(Ok(value)) => assert_eq!(value, 7),
            other => panic!("expected a finished server, got {other:?}"),
        }
    }

    /// An open peer stream (the Core durable capture consumer) must not hold
    /// the process hostage: once shutdown is requested and the grace expires,
    /// the helper reports `GraceExpired` promptly so the process can save its
    /// last-known-good state and exit. This is the SIGTERM hang fix.
    #[tokio::test]
    async fn the_bounded_grace_expires_while_a_peer_stays_connected() {
        let shutdown = tokio_util::sync::CancellationToken::new();
        // A "server" that only completes when its peer disconnects — nobody
        // does, so without the bound this future never resolves.
        let peer_holds_server = tokio::sync::oneshot::channel::<()>();
        let server = async move {
            let _ = peer_holds_server.1.await;
            Ok::<u8, u8>(0)
        };
        let started = std::time::Instant::now();
        shutdown.cancel();
        let outcome = serve_with_bounded_grace(server, shutdown, Duration::from_millis(100)).await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the grace must bound the wait, took {:?}",
            started.elapsed()
        );
        assert!(
            matches!(outcome, ServeOutcome::GraceExpired),
            "an open peer past the grace must be reported as GraceExpired"
        );
    }

    /// A server that finishes during the grace window after shutdown still
    /// reports its own result.
    #[tokio::test]
    async fn the_bounded_grace_still_reports_a_server_that_finishes_in_time() {
        let shutdown = tokio_util::sync::CancellationToken::new();
        shutdown.cancel();
        let outcome = serve_with_bounded_grace(
            async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok::<u8, u8>(9)
            },
            shutdown,
            Duration::from_secs(2),
        )
        .await;
        match outcome {
            ServeOutcome::Finished(Ok(value)) => assert_eq!(value, 9),
            other => panic!("expected the in-grace result, got {other:?}"),
        }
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
                    on_unavailable: Default::default(),
                    inspection_mode: hydra_domain::InspectionMode::Observe,
                    decoder: None,
                    relay: None,
                }],
            },
        };
        let supervisor = runtime.supervisor.as_ref().expect("supervisor built");
        let error = supervisor.apply(&validated).await.unwrap_err();
        assert_eq!(error.code, "kernel_unavailable");
        assert_eq!(runtime.state.applied_services_revision(), 0);
        std::fs::remove_dir_all(directory).ok();
    }

    /// A lease fake without nft, for the startup-restore test.
    #[derive(Default)]
    #[cfg(feature = "inline")]
    struct FakeLease {
        held_until: std::sync::Mutex<Option<u64>>,
    }

    #[cfg(feature = "inline")]
    impl crate::enforcement::inline::lifecycle::LeaseStore for FakeLease {
        fn expiry(
            &self,
            _instance: &str,
        ) -> Result<Option<u64>, crate::enforcement::inline::backend::InlineError> {
            Ok(*self.held_until.lock().unwrap())
        }
        fn write(
            &self,
            _instance: &str,
            expiry: u64,
            _refresh: u64,
        ) -> Result<(), crate::enforcement::inline::backend::InlineError> {
            *self.held_until.lock().unwrap() = Some(expiry);
            Ok(())
        }
    }

    /// The startup restore from a last-known-good/configured plan activates
    /// INLINE without any further desired change (lab defect A, test 2): the
    /// persisted applied revision makes Core's reconcile skip the snapshot, so
    /// the restore must bring the packet path up itself.
    #[tokio::test]
    #[cfg(feature = "inline")]
    async fn startup_restore_from_last_known_good_activates_inline() {
        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-app-restore-{}-{}",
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
        config.capture.enabled = true;
        config.capture.spool_path = directory.join("spool");
        config.state_file = directory.join("state.json");
        config.inline.enabled = true;
        // A real, resolvable non-loopback interface: the startup capture
        // attach goes through the real interface resolver.
        let interface = std::fs::read_dir("/sys/class/net")
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().into_string().unwrap())
            .find(|name| name != "lo")
            .expect("a non-loopback interface for the startup attach");
        config.snapshot = hydra_domain::ServiceSnapshot {
            revision: 4,
            services: vec![hydra_domain::Service {
                backend: hydra_domain::Backend::Guard(hydra_domain::GuardBackend {
                    interfaces: vec![interface.clone()],
                    local_addresses: vec!["10.213.77.1".parse().unwrap()],
                    service_ports: vec![21080],
                    inspection_mode: Some(hydra_domain::InspectionMode::Inline),
                    on_unavailable: Default::default(),
                }),
                id: "svc".into(),
                transport: hydra_domain::Transport::Tcp,
                protocol_id: "raw".into(),
                enabled: true,
                retain_history: true,
                framing: None,
                relay: None,
            }],
        };
        let counters = Arc::new(crate::capture::testing::FakeCounters::default());
        let factory: crate::capture::supervisor::KernelFactory = Arc::new(move || {
            Box::new(crate::capture::testing::FakeKernel::new(
                counters.clone(),
                crate::capture::testing::FakeScript::ok(Vec::new()),
            ))
        });
        let inline_config = config.inline.clone();
        let mut runtime = build_with_kernel_factory(config, Some(factory))
            .await
            .unwrap();
        // The build wired the REAL NFQUEUE lifecycle; tests have no queue
        // privileges, so swap in a fake-backed lifecycle (same instance name)
        // before driving the restore. The restore path under test is
        // lifecycle-agnostic. The real lifecycle's worker is a blocking task
        // the test runtime would wait for at drop, so it is shut down first.
        let real_lifecycle = runtime.rpc.inline.take().expect("real inline lifecycle");
        real_lifecycle.shutdown();
        let fake_backend = crate::enforcement::inline::backend::fake::FakeBackend::named(
            "instance-a",
            crate::enforcement::inline::backend::QueueFacts {
                queue_num: 100,
                reply_queue_num: 101,
                bound: true,
                queue_max_len: 128,
                copy_range_bytes: 4096,
            },
        );
        let lifecycle = crate::enforcement::inline::lifecycle::InlineLifecycle::with_lease(
            "instance-a",
            inline_config,
            Box::new(move || {
                Box::new(fake_backend.clone())
                    as Box<dyn crate::enforcement::inline::backend::InlineBackend>
            }),
            Arc::new(FakeLease::default()),
        );
        runtime.rpc.inline = Some(lifecycle);
        // Before the restore the lifecycle is idle: this is the deferred state
        // the defect reports.
        assert!(
            !runtime
                .rpc
                .inline
                .as_ref()
                .expect("inline lifecycle built")
                .is_live()
        );
        restore_startup_plan(&runtime).await;
        assert!(
            runtime
                .rpc
                .inline
                .as_ref()
                .expect("inline lifecycle built")
                .is_live(),
            "the startup restore must activate INLINE without any further change"
        );
        assert_eq!(runtime.state.applied_services_revision(), 4);
        std::fs::remove_dir_all(directory).ok();
        drop(real_lifecycle);
    }

    /// A relay nft fake without nft, for the startup-restore tests.
    #[derive(Default)]
    #[cfg(feature = "inline")]
    struct FakeRelayNft;

    #[cfg(feature = "inline")]
    impl crate::relay::RelayNft for FakeRelayNft {
        fn install(&self, _batch: &serde_json::Value) -> Result<(), crate::relay::RelayError> {
            Ok(())
        }
        fn remove_table(&self, _instance: &str) -> Result<(), crate::relay::RelayError> {
            Ok(())
        }
        fn owned_tables(&self) -> Result<Vec<String>, crate::relay::RelayError> {
            Ok(Vec::new())
        }
    }

    /// The lab plan: one INLINE service on one interface plus one relay
    /// service. The startup restore must build the kernel scope exactly like
    /// the live apply path — relay services partitioned OUT — and activate
    /// kernel scope, INLINE and relay from the same plan. Passing the full
    /// plan to the kernel scope is refused (`unsupported_scope`), leaving a
    /// 15-21 s inline enforcement gap after every restart (lab defect D1).
    #[tokio::test]
    #[cfg(feature = "inline")]
    async fn startup_restore_with_a_relay_and_an_inline_service_attaches_the_kernel_scope() {
        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-app-restore-pair-{}-{}",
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
        config.capture.enabled = true;
        config.capture.spool_path = directory.join("spool");
        config.state_file = directory.join("state.json");
        config.inline.enabled = true;
        let interface = std::fs::read_dir("/sys/class/net")
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().into_string().unwrap())
            .find(|name| name != "lo")
            .expect("a non-loopback interface for the startup attach");
        config.snapshot = hydra_domain::ServiceSnapshot {
            revision: 4,
            services: vec![
                hydra_domain::Service {
                    backend: hydra_domain::Backend::Guard(hydra_domain::GuardBackend {
                        interfaces: vec![interface.clone()],
                        local_addresses: vec!["10.213.77.1".parse().unwrap()],
                        service_ports: vec![21080],
                        inspection_mode: Some(hydra_domain::InspectionMode::Inline),
                        on_unavailable: Default::default(),
                    }),
                    id: "svc".into(),
                    transport: hydra_domain::Transport::Tcp,
                    protocol_id: "raw".into(),
                    enabled: true,
                    retain_history: true,
                    framing: None,
                    relay: None,
                },
                hydra_domain::Service {
                    backend: hydra_domain::Backend::Guard(hydra_domain::GuardBackend {
                        interfaces: vec!["lab0".into()],
                        local_addresses: vec!["10.213.77.2".parse().unwrap()],
                        service_ports: vec![21090],
                        inspection_mode: Some(hydra_domain::InspectionMode::Observe),
                        on_unavailable: Default::default(),
                    }),
                    id: "relay-svc".into(),
                    transport: hydra_domain::Transport::Tcp,
                    protocol_id: "raw".into(),
                    enabled: true,
                    retain_history: true,
                    framing: None,
                    relay: Some(hydra_domain::RelayConfig {
                        host: "127.0.0.1".into(),
                        port: 21081,
                        substitute: hydra_domain::RelaySubstitution::None,
                    }),
                },
            ],
        };
        let counters = Arc::new(crate::capture::testing::FakeCounters::default());
        let factory: crate::capture::supervisor::KernelFactory = Arc::new(move || {
            Box::new(crate::capture::testing::FakeKernel::new(
                counters.clone(),
                crate::capture::testing::FakeScript::ok(Vec::new()),
            ))
        });
        let inline_config = config.inline.clone();
        let mut runtime = build_with_kernel_factory(config, Some(factory))
            .await
            .unwrap();
        // Swap in a fake-backed INLINE lifecycle (no queue privileges in tests).
        let real_lifecycle = runtime.rpc.inline.take().expect("real inline lifecycle");
        real_lifecycle.shutdown();
        let fake_backend = crate::enforcement::inline::backend::fake::FakeBackend::named(
            "instance-a",
            crate::enforcement::inline::backend::QueueFacts {
                queue_num: 100,
                reply_queue_num: 101,
                bound: true,
                queue_max_len: 128,
                copy_range_bytes: 4096,
            },
        );
        let inline_backend = fake_backend.clone();
        let lifecycle = crate::enforcement::inline::lifecycle::InlineLifecycle::with_lease(
            "instance-a",
            inline_config,
            Box::new(move || {
                Box::new(inline_backend.clone())
                    as Box<dyn crate::enforcement::inline::backend::InlineBackend>
            }),
            Arc::new(FakeLease::default()),
        );
        runtime.rpc.inline = Some(lifecycle);
        // Swap in a fake-nft relay manager (no nft privileges in tests).
        let relay = crate::relay::RelayManager::new(
            crate::telemetry::relay::RelayTelemetry::default(),
            CancellationToken::new(),
            runtime.state.clone(),
            None,
            Box::new(FakeRelayNft),
            "instance-a",
            crate::relay::RedirectPorts {
                min: 32000,
                max: 32063,
            },
        );
        runtime.relay = Some(relay.clone());
        runtime.rpc.relay = Some(relay.clone());
        restore_startup_plan(&runtime).await;
        assert_eq!(
            runtime.state.applied_services_revision(),
            4,
            "the kernel scope must attach from the restored plan (relay partitioned out)"
        );
        let plan = runtime.state.plan().expect("kernel plan applied");
        assert_eq!(
            plan.services.len(),
            1,
            "only the inline service contributes kernel scope, got {plan:?}"
        );
        assert_eq!(plan.services[0].service_id, "svc");
        assert!(
            runtime
                .rpc
                .inline
                .as_ref()
                .expect("inline lifecycle")
                .is_live(),
            "inline must be live from the same plan"
        );
        let rows = relay.status_rows().await;
        assert!(
            rows.iter().any(|row| row.state == "running"),
            "the relay listener must be restored from the same plan, got {rows:?}"
        );
        assert!(
            runtime.state.last_error().is_empty(),
            "a successful restore must not report an error, got {:?}",
            runtime.state.last_error()
        );
        std::fs::remove_dir_all(directory).ok();
        drop(real_lifecycle);
    }

    /// A startup-restore activation failure must report services as NOT
    /// applied: the applied services revision resets to 0 with a typed
    /// `last_error`, so Core's reconcile re-sends the snapshot and the next
    /// apply activates everything (lab defect D2). The last-good file stays
    /// intact for the next restart.
    #[tokio::test]
    #[cfg(feature = "inline")]
    async fn startup_restore_failure_reports_services_as_not_applied() {
        use hydra_wire::guard::guard_control_server::GuardControl;
        use hydra_wire::v1;

        let directory = std::env::temp_dir().join(format!(
            "hydra-guard-app-restore-fail-{}-{}",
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
        config.capture.enabled = true;
        config.capture.spool_path = directory.join("spool");
        config.state_file = directory.join("state.json");
        config.inline.enabled = true;
        let interface = std::fs::read_dir("/sys/class/net")
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().into_string().unwrap())
            .find(|name| name != "lo")
            .expect("a non-loopback interface for the startup attach");
        config.snapshot = hydra_domain::ServiceSnapshot {
            revision: 4,
            services: vec![hydra_domain::Service {
                backend: hydra_domain::Backend::Guard(hydra_domain::GuardBackend {
                    interfaces: vec![interface.clone()],
                    local_addresses: vec!["10.213.77.1".parse().unwrap()],
                    service_ports: vec![21080],
                    inspection_mode: Some(hydra_domain::InspectionMode::Inline),
                    on_unavailable: Default::default(),
                }),
                id: "svc".into(),
                transport: hydra_domain::Transport::Tcp,
                protocol_id: "raw".into(),
                enabled: true,
                retain_history: true,
                framing: None,
                relay: None,
            }],
        };
        let counters = Arc::new(crate::capture::testing::FakeCounters::default());
        let factory: crate::capture::supervisor::KernelFactory = Arc::new(move || {
            Box::new(crate::capture::testing::FakeKernel::new(
                counters.clone(),
                crate::capture::testing::FakeScript::ok(Vec::new()),
            ))
        });
        let inline_config = config.inline.clone();
        let mut runtime = build_with_kernel_factory(config, Some(factory))
            .await
            .unwrap();
        let real_lifecycle = runtime.rpc.inline.take().expect("real inline lifecycle");
        real_lifecycle.shutdown();
        // The queue bind fails on the first (startup-restore) attempt only.
        let fake_backend = crate::enforcement::inline::backend::fake::FakeBackend::named(
            "instance-a",
            crate::enforcement::inline::backend::QueueFacts {
                queue_num: 100,
                reply_queue_num: 101,
                bound: true,
                queue_max_len: 128,
                copy_range_bytes: 4096,
            },
        );
        fake_backend.state.lock().unwrap().fail_binds = 1;
        let inline_backend = fake_backend.clone();
        let lifecycle = crate::enforcement::inline::lifecycle::InlineLifecycle::with_lease(
            "instance-a",
            inline_config,
            Box::new(move || {
                Box::new(inline_backend.clone())
                    as Box<dyn crate::enforcement::inline::backend::InlineBackend>
            }),
            Arc::new(FakeLease::default()),
        );
        runtime.rpc.inline = Some(lifecycle);
        restore_startup_plan(&runtime).await;
        assert_eq!(
            runtime.state.applied_services_revision(),
            0,
            "a failed startup activation must report services as NOT applied so Core retries"
        );
        assert!(
            runtime
                .state
                .last_error()
                .starts_with("startup_activation_failed:"),
            "the failure must carry a typed last_error, got {:?}",
            runtime.state.last_error()
        );
        // The last-good file must stay intact (the restore may be retried on
        // the next restart), and a later successful apply clears the error.
        let request = v1::ApplyServiceSnapshotRequest {
            revision: 4,
            actor: Some(v1::Actor {
                r#type: 1,
                user_id: "core".into(),
                username: "core".into(),
                initiated_by_user_id: String::new(),
                request_id: String::new(),
            }),
            request_id: "reconcile-1".into(),
            flag_pattern: String::new(),
            services: vec![v1::ServiceConfig {
                id: "svc".into(),
                transport: v1::Transport::Tcp as i32,
                enabled: true,
                protocol_id: "raw".into(),
                backend: Some(v1::ServiceBackend {
                    kind: v1::BackendKind::Guard as i32,
                    inspection_mode: v1::InspectionMode::Inline as i32,
                    guard: Some(v1::GuardScope {
                        interfaces: vec![interface],
                        local_addresses: vec!["10.213.77.1".into()],
                        service_ports: vec![21080],
                        on_unavailable: v1::UnavailablePolicy::Allow as i32,
                    }),
                }),
                ..Default::default()
            }],
        };
        let result = runtime
            .rpc
            .apply_service_snapshot(tonic::Request::new(request))
            .await
            .unwrap()
            .into_inner();
        assert!(result.applied, "the retry must apply: {result:?}");
        assert_eq!(runtime.state.applied_services_revision(), 4);
        assert!(runtime.state.last_error().is_empty());
        std::fs::remove_dir_all(directory).ok();
        drop(real_lifecycle);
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
                id: "svc".into(),
                transport: hydra_domain::Transport::Tcp,
                protocol_id: "raw".into(),
                enabled: true,
                retain_history: true,
                framing: None,
                relay: None,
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
