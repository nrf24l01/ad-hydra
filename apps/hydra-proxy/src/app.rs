use crate::{Config, grpc::Rpc, security, state::State, telemetry::Telemetry, transport::Manager};
use hydra_wire::v1::{
    proxy_control_server::ProxyControlServer, proxy_diagnostics_server::ProxyDiagnosticsServer,
    proxy_telemetry_server::ProxyTelemetryServer,
};
use tokio_util::sync::CancellationToken;

pub async fn run(mut config: Config) -> anyhow::Result<()> {
    let shutdown = CancellationToken::new();
    // Acquire the exclusive management socket before opening shared state stores.
    let listener = security::bind(&config.socket, config.socket_mode).await?;
    let state_directory = config
        .state_file
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let request_checks = crate::request_checks::Checks::open(
        &state_directory.join("request-checkers"),
        std::mem::take(&mut config.request_checkers),
    )?;
    let telemetry = Telemetry::with_request_checks(config.limits.max_flows, request_checks);
    if let Some(pattern) = config.flag_pattern.as_ref() {
        *telemetry.scanner.write().unwrap_or_else(|e| e.into_inner()) = Some(std::sync::Arc::new(
            crate::inspection::flags::Scanner::new(pattern)?,
        ));
    }
    let spool = crate::telemetry::critical::CriticalSpool::open(
        config
            .state_file
            .parent()
            .unwrap_or(std::path::Path::new("."))
            .join("critical"),
    )?;
    tracing::info!(critical_epoch=%spool.epoch(),"critical spool loaded");
    *telemetry
        .critical
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some(spool);
    let sample_directory = config
        .state_file
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .join("samples");
    if !sample_directory.exists() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&sample_directory)?;
    }
    *telemetry.samples.write().unwrap_or_else(|e| e.into_inner()) =
        Some(crate::samples::SampleRing::open(sample_directory).await?);
    let history_directory = config
        .state_file
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .join("history");
    if !history_directory.exists() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&history_directory)?;
    }
    *telemetry.history.write().unwrap_or_else(|e| e.into_inner()) =
        Some(crate::history::HistoryStore::open(history_directory).await?);
    let plugin_directory = config
        .state_file
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("protocols");
    let protocols = crate::inspection::protocols::Protocols::open(plugin_directory).await?;
    *telemetry
        .protocols
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some(protocols.clone());
    *telemetry
        .forwarding
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some(
        crate::forwarding::Store::open(
            config
                .state_file
                .parent()
                .unwrap_or(std::path::Path::new("."))
                .join("forwarding-mappings.jsonl"),
        )
        .await?,
    );
    let manager = Manager::new(config.limits.clone(), telemetry.clone(), shutdown.clone());

    // Capture is off by the compiled default; a fresh install enables it
    // explicitly. When it is disabled nothing is opened and the relay behaves
    // exactly as before.
    let state_directory = config
        .state_file
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .to_path_buf();
    let mut capture = if config.capture.enabled {
        match open_capture(&config, &state_directory, &telemetry, &shutdown) {
            Ok(runtime) => Some(runtime),
            Err(error) => {
                // Capture is observational: a store that cannot be opened must not
                // take the relay down, but it must never look enabled either.
                telemetry.mark_capture_unavailable();
                tracing::error!(%error, "capture unavailable; relay continues without capture");
                None
            }
        }
    } else {
        tracing::info!("capture disabled by config");
        None
    };

    let state = State::start(
        config.state_file,
        config.snapshot,
        manager,
        telemetry.clone(),
    )
    .await?;
    // Capture retention is a control-path timer, never on the relay path.
    if let Some(runtime) = capture.as_ref() {
        let evict_store = runtime.store.clone();
        let capture_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = capture_shutdown.cancelled() => break,
                    _ = tick.tick() => {
                        let store = evict_store.clone();
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis()
                            .min(i64::MAX as u128) as i64;
                        // `evict_expired` waits for the store worker: keep it off
                        // the async runtime's worker threads.
                        let _ = tokio::task::spawn_blocking(move || store.evict_expired(now)).await;
                    }
                }
            }
        });
    }
    let rpc = Rpc {
        diagnostics: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        state: state.clone(),
        protocols,
        shutdown: shutdown.clone(),
    };
    let uid = config
        .allowed_core_uid
        .unwrap_or(nix::unistd::geteuid().as_raw());
    tracing::info!(socket = %config.socket.display(), allowed_core_uid = uid, "proxy ready");
    let signal = shutdown.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        signal.cancel();
    });
    let term = shutdown.clone();
    tokio::spawn(async move {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
            term.cancel();
        }
    });
    let result = tonic::transport::Server::builder()
        .concurrency_limit_per_connection(16)
        .max_concurrent_streams(16)
        .add_service(
            ProxyControlServer::new(rpc.clone()).max_decoding_message_size(4 * 1024 * 1024 + 65536),
        )
        .add_service(ProxyTelemetryServer::new(rpc.clone()).max_decoding_message_size(4096))
        .add_service(
            ProxyDiagnosticsServer::new(rpc)
                .max_decoding_message_size(16384)
                // Covers one full 256 KiB raw body page plus its bounded
                // protobuf metadata. A 256 KiB cap could not encode that page.
                .max_encoding_message_size(crate::grpc::DIAGNOSTICS_ENCODING_LIMIT),
        )
        .serve_with_incoming_shutdown(security::incoming(listener, uid), shutdown.cancelled())
        .await;
    shutdown.cancel();
    state.stop().await;
    if capture.is_some() {
        // Relay traffic has stopped. Every owning handle is moved out here — the
        // local runtime clone, the telemetry-owned runtime and the durable spool
        // — and dropped on a blocking thread, because each `Drop` joins a
        // thread (workers, store worker, spool writer). Joining any of them on a
        // Tokio worker could stall shutdown past the unit's stop timeout.
        let telemetry = telemetry.clone();
        let local = capture.take();
        let joined = tokio::task::spawn_blocking(move || {
            drop(telemetry.take_capture());
            drop(telemetry.take_capture_spool());
            drop(local);
        })
        .await;
        if joined.is_err() {
            tracing::warn!("capture shutdown task failed; threads join on process exit");
        }
    }
    let _ = tokio::fs::remove_file(&config.socket).await;
    result?;
    Ok(())
}

/// Compose the spool observer with the probe tracer.
///
/// The spool owns only primitives; this adapter is the single place where the
/// durable path learns about `ProbeTrace`. It is installed only when the tracer
/// is enabled, so the default path has no observer, no allocation and no call.
struct ProbeSpoolObserver;

impl crate::telemetry::capture_spool::SpoolObserver for ProbeSpoolObserver {
    fn wants(&self, flow_id: &str) -> bool {
        use crate::inspection::capture::probe_trace::ProbeTrace;
        let trace = ProbeTrace::global();
        trace.enabled() && trace.pinned(flow_id)
    }

    fn observe(&self, observation: crate::telemetry::capture_spool::SpoolObservation<'_>) {
        use crate::inspection::capture::probe_trace::{MessageKey, Pass, ProbeTrace, Stage};
        use crate::telemetry::capture_spool::SpoolStage;
        let trace = ProbeTrace::global();
        if !trace.enabled() || !trace.pinned(observation.flow_id) {
            return;
        }
        let stage = match observation.stage {
            SpoolStage::AdmitAttempt => Stage::SpoolAdmitAttempt,
            SpoolStage::Admitted => Stage::SpoolAdmitOk,
            SpoolStage::Dropped => Stage::SpoolAdmitDrop,
            SpoolStage::Assigned => Stage::SpoolAssigned,
            SpoolStage::Durable => Stage::SpoolDurable,
        };
        // CaptureState codes: final/aborted/opaque/incomplete are terminal.
        let pass = if matches!(observation.state, 4..=7) {
            Pass::Final
        } else {
            Pass::Milestone
        };
        let key = MessageKey {
            flow_id: observation.flow_id.to_owned(),
            direction: observation.direction,
            ordinal: observation.ordinal,
        };
        // The spool emits `AdmitAttempt` before its checks and `Admitted` only
        // after a successful `try_send`. `Assigned` may be observed before the
        // post-send `Admitted` callback because the writer races this thread;
        // the queue wait is therefore bracketed by `AdmitAttempt` and
        // `Admitted`, never computed as `Assigned - Admitted`.
        let _ = trace.mark_revision(
            stage,
            &key,
            pass,
            observation.generation,
            observation.sequence,
            Some(observation.revision),
        );
    }
}

/// Open the capture store, its reparse workers and the durable event spool.
///
/// Path resolution: the configured root wins, else the installed default
/// (`/var/lib/hydra-proxy/...`, inside the unit's `ReadWritePaths`). If that root
/// cannot be used (an unprivileged or uninstalled instance), the state directory
/// is used instead with an explicit warning. Capture never silently pretends to
/// be enabled: a failure here is reported to the caller, which disables capture
/// and marks the status.
fn open_capture(
    config: &Config,
    state_directory: &std::path::Path,
    telemetry: &std::sync::Arc<crate::telemetry::Telemetry>,
    shutdown: &CancellationToken,
) -> anyhow::Result<std::sync::Arc<crate::telemetry::CaptureRuntime>> {
    use crate::inspection::capture::store::CaptureStore;
    use crate::inspection::capture::workers::CaptureWorkers;
    use crate::telemetry::capture_spool::CaptureSpool;

    // The store creates its own root (0700, owned) so the privacy check is
    // satisfied; a root it cannot create falls back to the state directory.
    let store = with_fallback(
        &config.capture.store_path(),
        state_directory.join("capture"),
        "capture",
        |path| CaptureStore::open(&config.capture.store_config_at(path.to_path_buf())),
    )?;
    tracing::info!(path = %store.0.display(), "capture store opened");
    let store = store.1;

    let observer: Option<std::sync::Arc<dyn crate::telemetry::capture_spool::SpoolObserver>> =
        if crate::inspection::capture::probe_trace::ProbeTrace::global().enabled() {
            Some(std::sync::Arc::new(ProbeSpoolObserver))
        } else {
            None
        };
    let spool = with_fallback(
        &config.capture.spool_path(),
        state_directory.join("capture-spool"),
        "capture-spool",
        |path| {
            let config = config.capture.spool_config_at(path.to_path_buf());
            match &observer {
                Some(observer) => CaptureSpool::open_with_observer(&config, observer.clone()),
                None => CaptureSpool::open(&config),
            }
        },
    )?;
    tracing::info!(
        path = %spool.0.display(),
        epoch = %spool.1.epoch(),
        "capture spool opened"
    );
    telemetry.install_capture_spool(spool.1);

    let workers = CaptureWorkers::start(
        store.clone(),
        telemetry.capture_sink(),
        config.capture.workers_config(),
        shutdown.clone(),
    );
    let runtime = std::sync::Arc::new(crate::telemetry::CaptureRuntime { store, workers });
    telemetry.install_capture(runtime.clone());
    Ok(runtime)
}

/// Open `requested`, or `fallback` when the requested root is unusable.
///
/// The downgrade is logged, never silent: an operator must be able to see that
/// capture landed outside the installed path.
fn with_fallback<T>(
    requested: &std::path::Path,
    fallback: std::path::PathBuf,
    name: &str,
    open: impl Fn(&std::path::Path) -> anyhow::Result<T>,
) -> anyhow::Result<(std::path::PathBuf, T)> {
    match open(requested) {
        Ok(value) => Ok((requested.to_path_buf(), value)),
        Err(primary) => {
            tracing::warn!(
                error = %primary,
                requested = %requested.display(),
                fallback = %fallback.display(),
                "capture root is unusable; using the state directory"
            );
            let value = open(&fallback).map_err(|error| {
                anyhow::anyhow!(
                    "{name} failed at {} and at the fallback: {error}",
                    requested.display()
                )
            })?;
            Ok((fallback, value))
        }
    }
}
