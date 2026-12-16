use crate::{
    api,
    infrastructure::{crypto::Crypto, db::Database},
    modules::{auth::AuthState, services::Control, users},
};
use anyhow::ensure;
use clap::{Parser, Subcommand};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Mode {
    Full,
    Farm,
}
#[derive(Parser)]
#[command(version, about = "Hydra control plane; authenticated control plane")]
pub(crate) struct Args {
    /// Guard data-plane socket. Only used when a guard-backed service is configured; an absent
    /// socket is a reported "not installed" state, never a control-plane failure.
    #[arg(long, default_value = "/run/hydra-guard/guard.sock")]
    guard_socket: PathBuf,
    #[arg(
        long,
        global = true,
        default_value = "/var/lib/hydra/core/hydra.sqlite3"
    )]
    database: PathBuf,
    #[arg(long, global = true, default_value = "/var/lib/hydra/core/jwt.pem")]
    key: PathBuf,
    #[command(subcommand)]
    pub(crate) command: Command,
}
#[derive(Subcommand)]
pub(crate) enum Command {
    Create {
        #[command(subcommand)]
        command: CreateCommand,
    },
    Serve {
        #[arg(long)]
        operations: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
        #[arg(long)]
        snapshot: Option<PathBuf>,
        #[arg(long, default_value = "https://localhost:8080")]
        origin: String,
        #[arg(long, requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        #[arg(long, requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        /// Which modules to start. `farm` runs Farm without traffic, filters or Guard.
        #[arg(long, value_enum, default_value_t = Mode::Full)]
        mode: Mode,
    },
    Openapi,
}
#[derive(Subcommand)]
pub(crate) enum CreateCommand {
    User {
        username: String,
        password: Option<String>,
    },
}

/// Load and validate a snapshot file (bounded, schema-validated JSON).
async fn load_snapshot(path: &std::path::Path) -> anyhow::Result<hydra_domain::ServiceSnapshot> {
    anyhow::ensure!(
        tokio::fs::metadata(path).await?.len() <= 256 * 1024,
        "snapshot exceeds 256 KiB"
    );
    let snapshot: hydra_domain::ServiceSnapshot =
        serde_json::from_slice(&tokio::fs::read(path).await?)?;
    snapshot.validate().map_err(anyhow::Error::msg)?;
    Ok(snapshot)
}

/// Startup seeding (lab finding 4, 2026-12-13): the system flag pattern from
/// the operations settings is compiled with the same bounded compile the
/// settings save path uses and installed into Traffic **before** ingest
/// starts. A changed pattern still applies live on save
/// (`Traffic::refresh_flag_pattern`); an absent or invalid pattern means no
/// marking.
pub fn seed_startup_flag_pattern(
    traffic: crate::modules::traffic::Traffic,
    flag_pattern: Option<String>,
) -> crate::modules::traffic::Traffic {
    traffic.with_highlight_pattern(flag_pattern)
}

/// Open the modules of `--mode farm`, in the order their migrations need:
/// Flags first (it applies 0018), then Farm with the same runner as full mode,
/// then Settings. Traffic, filters, mirroring and Guard are deliberately absent.
pub async fn open_farm(
    auth: crate::modules::auth::AuthState,
    settings: &crate::infrastructure::operations::Settings,
    operations: Option<std::path::PathBuf>,
    database_dir: &std::path::Path,
) -> anyhow::Result<(
    crate::modules::farm::Farm,
    crate::modules::flags::Flags,
    crate::modules::settings::Settings,
)> {
    let flags = crate::modules::flags::Flags::open(auth.clone(), settings.flags()).await?;
    let farm = crate::modules::farm::Farm::open(
        auth.clone(),
        database_dir.join("exploits"),
        crate::infrastructure::operations::runner(
            settings.host_runtime.clone(),
            flags.clone(),
            auth.db.clone(),
        ),
    )
    .await?;
    let view = crate::modules::settings::SettingsView::from_settings(settings);
    let state =
        crate::modules::settings::Settings::new(auth, view, operations)?.with_flags(flags.clone());
    Ok((farm, flags, state))
}

/// `serve --mode farm`: the Farm console without traffic, filters, mirroring or
/// a Guard connection. Only the flag submitter and Farm's scheduler run beside
/// the server, and they are joined on shutdown in the same order as full mode.
async fn serve_farm(
    database: std::path::PathBuf,
    key: std::path::PathBuf,
    operations: Option<std::path::PathBuf>,
    listen: SocketAddr,
    origin: String,
    tls_cert: Option<std::path::PathBuf>,
    tls_key: Option<std::path::PathBuf>,
) -> anyhow::Result<()> {
    let db = Database::open(&database).await?;
    let crypto = Crypto::load(&key)?;
    let auth = AuthState::new(db, crypto, origin);
    let settings = crate::infrastructure::operations::Settings::load(operations.as_deref())?;
    hydra_compression::set_level(settings.traffic_history_compression_level)?;
    let database_dir = database
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .to_path_buf();
    let (farm, flags, settings_state) =
        open_farm(auth, &settings, operations, &database_dir).await?;
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let shutdown = CancellationToken::new();
    let submitter_flags = flags.clone();
    let submitter_shutdown = shutdown.child_token();
    let submitter_task =
        tokio::spawn(async move { submitter_flags.run_submitter(submitter_shutdown).await });
    let farm_task = tokio::spawn(farm.clone().background(shutdown.child_token()));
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
    tracing::info!(%listen, "core farm-only API ready");
    let handle = axum_server::Handle::new();
    let stopping = shutdown.clone();
    let server_handle = handle.clone();
    tokio::spawn(async move {
        stopping.cancelled().await;
        server_handle.graceful_shutdown(Some(std::time::Duration::from_secs(3)));
    });
    let router = api::farm_router(api::FarmModules {
        auth: farm.auth.clone(),
        flags,
        farm,
        settings: settings_state,
    });
    let listener = listener.into_std()?;
    let result = if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
        let mut server =
            axum_server::from_tcp_rustls(listener, config).map(api::acceptor::Limited::new);
        server
            .http_builder()
            .http1()
            .timer(hyper_util::rt::TokioTimer::new())
            .max_headers(64)
            .max_buf_size(32768)
            .header_read_timeout(std::time::Duration::from_secs(5));
        server.http_builder().http2().max_concurrent_streams(16);
        server
            .handle(handle)
            .serve(router.into_make_service())
            .await
    } else {
        let mut server = axum_server::from_tcp(listener).map(api::acceptor::Limited::new);
        server
            .http_builder()
            .http1()
            .timer(hyper_util::rt::TokioTimer::new())
            .max_headers(64)
            .max_buf_size(32768)
            .header_read_timeout(std::time::Duration::from_secs(5));
        server.http_builder().http2().max_concurrent_streams(16);
        server
            .handle(handle)
            .serve(router.into_make_service())
            .await
    };
    shutdown.cancel();
    submitter_task.await??;
    farm_task.await?;
    result?;
    Ok(())
}

pub async fn run() -> anyhow::Result<()> {
    let args = Args::parse();
    match args.command {
        Command::Create {
            command: CreateCommand::User { username, password },
        } => {
            let db = Database::open(&args.database).await?;
            let crypto = Crypto::load(&args.key)?;
            let id = if let Some(password) = password {
                eprintln!(
                    "Warning: password argv can be exposed through process listings and shell history; omit it for a hidden prompt."
                );
                users::create(&db, &crypto, username, password).await?
            } else {
                users::create_prompt(&db, &crypto, username).await?
            };
            println!("{id}");
        }
        Command::Openapi => print!("{}", api::openapi_yaml()?),
        Command::Serve {
            operations,
            listen,
            snapshot,
            origin,
            tls_cert,
            tls_key,
            mode,
        } => {
            ensure!(
                listen.ip().is_loopback(),
                "management API with trusted documentation must bind to loopback; use an HTTPS reverse proxy"
            );
            ensure!(
                origin.starts_with("https://") && !origin.ends_with('/'),
                "origin must be an HTTPS origin without trailing slash"
            );
            if mode == Mode::Farm {
                ensure!(
                    snapshot.is_none(),
                    "a service snapshot needs the traffic stack; it is not used in farm mode"
                );
                return serve_farm(
                    args.database,
                    args.key,
                    operations,
                    listen,
                    origin,
                    tls_cert,
                    tls_key,
                )
                .await;
            }
            let snapshot = match snapshot {
                Some(path) => Some(load_snapshot(&path).await?),
                None => None,
            };
            let db = Database::open(&args.database).await?;
            let crypto = Crypto::load(&args.key)?;
            let auth = AuthState::new(db, crypto, origin);
            let settings =
                crate::infrastructure::operations::Settings::load(operations.as_deref())?;
            hydra_compression::set_level(settings.traffic_history_compression_level)?;
            let guard_view = Arc::new(RwLock::new(crate::api::GuardView::default()));
            let settings_view = crate::modules::settings::SettingsView::from_settings(&settings);
            // The total stored-traffic limit applies live; seed the runtime
            // value the bounded retention pass reads before serving.
            crate::modules::traffic::set_storage_limit_bytes(
                u64::from(settings.traffic_storage_mib) * hydra_domain::history::MIB,
            );
            let settings_state =
                crate::modules::settings::Settings::new(auth.clone(), settings_view, operations)?;
            // Migration ordering is a product invariant, not an SQL workaround:
            // `Flags::open` applies 0018, which rebuilds `flag_events`. The
            // favorites triggers created by `Traffic::open` (0024/0025) reference
            // `flag_events`, so opening Traffic first leaves a fresh database
            // with triggers pointing at the table 0018 is about to drop/rename.
            // Keep Flags before Traffic on every serve/bootstrap path.
            let flags = crate::modules::flags::Flags::open(auth.clone(), settings.flags()).await?;
            let farm = crate::modules::farm::Farm::open(
                auth.clone(),
                args.database
                    .parent()
                    .unwrap_or(std::path::Path::new("."))
                    .join("exploits"),
                crate::infrastructure::operations::runner(
                    settings.host_runtime.clone(),
                    flags.clone(),
                    auth.db.clone(),
                ),
            )
            .await?;
            let mut control = Control::open(auth.clone()).await?;
            control.guard_socket = args.guard_socket.clone();
            let mirroring = crate::modules::mirroring::Mirroring::open(
                auth.clone(),
                settings.mirror_allowlist.clone(),
            )
            .await?;
            let traffic = crate::modules::traffic::Traffic::open(auth.clone())
                .await?
                .with_guard_socket(args.guard_socket.clone())
                .with_farm(farm.clone());
            // The operations file's flag pattern is active from the first
            // captured stream: seed it before any ingest starts (lab finding 4).
            // A settings save still refreshes the pattern live.
            let mut traffic = seed_startup_flag_pattern(traffic, settings.flag_pattern.clone());
            // r12: one bounded capture-consumer probe for the whole process, read
            // from `HYDRA_CONSUMER_PROBE` exactly once. Deliberately NOT the r11
            // `HYDRA_CAPTURE_PROBE_PATH` switch, which also enables `IngestTrace`
            // and would measure its own mutex and per-row scan as capture cost.
            let _ = traffic.install_consumer_probe(
                crate::modules::traffic::ingest::consumer_probe::ConsumerProbe::from_env(),
            );
            // Hold a handle: `traffic` itself is moved into the router below, but
            // the probe is a shared `Arc`, so the final flush still sees the same
            // state.
            let consumer_probe = traffic.consumer_probe().clone();
            if consumer_probe.enabled() {
                tracing::info!(
                    target: crate::modules::traffic::ingest::consumer_probe::TARGET,
                    probe = "core_consumer",
                    "core consumer probe enabled"
                );
            }
            // Attach live traffic after both modules have migrated so the
            // settings save path can refresh the highlight pattern in place.
            // The Flags handle lets a settings save recompile the live
            // Farm/submission regex immediately (DECISIONS065).
            let settings_state = settings_state
                .with_traffic(traffic.clone())
                .with_flags(flags.clone());
            if let Some(snapshot) = snapshot.as_ref() {
                control.seed_snapshot(snapshot.clone()).await?;
            }
            let listener = tokio::net::TcpListener::bind(listen).await?;
            let shutdown = CancellationToken::new();
            let submitter_flags = flags.clone();
            let submitter_shutdown = shutdown.child_token();
            let submitter_task =
                tokio::spawn(
                    async move { submitter_flags.run_submitter(submitter_shutdown).await },
                );
            let farm_task = tokio::spawn(farm.clone().background(shutdown.child_token()));
            // Guard is an independent data plane. A missing Guard socket is a reported degraded
            // state, never a control-plane failure, so these tasks run alone and never gate the
            // server below. The shared flag-pattern channel carries the one system pattern from
            // Settings saves to the reconcile loop (DECISIONS065).
            let (guard_pattern_sender, guard_pattern) =
                crate::infrastructure::guard_client::reconcile::flag_pattern_channel(
                    settings.flag_pattern.clone(),
                );
            let guard_pattern_for_settings = guard_pattern_sender.clone();
            let settings_state = settings_state.with_guard_pattern(guard_pattern_for_settings);
            let guard_task =
                tokio::spawn(crate::infrastructure::guard_client::reconcile::reconcile(
                    args.guard_socket.clone(),
                    guard_view.clone(),
                    shutdown.clone(),
                    control.clone(),
                    mirroring.clone(),
                    guard_pattern,
                ));
            let guard_capture_task =
                crate::infrastructure::guard_client::reconcile::spawn_capture_consumer(
                    args.guard_socket.clone(),
                    traffic.clone(),
                    shutdown.clone(),
                );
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
            tracing::info!(%listen, "core management API ready");
            let handle = axum_server::Handle::new();
            let stopping = shutdown.clone();
            let server_handle = handle.clone();
            tokio::spawn(async move {
                stopping.cancelled().await;
                server_handle.graceful_shutdown(Some(std::time::Duration::from_secs(3)));
            });
            let router = api::router(api::Modules {
                auth: auth.clone(),
                control,
                traffic,
                flags,
                farm,
                settings: settings_state,
                guard: guard_view.clone(),
                mirroring,
            });
            let listener = listener.into_std()?;
            let result = if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
                let _ = rustls::crypto::ring::default_provider().install_default();
                let config =
                    axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
                let mut server =
                    axum_server::from_tcp_rustls(listener, config).map(api::acceptor::Limited::new);
                server
                    .http_builder()
                    .http1()
                    .timer(hyper_util::rt::TokioTimer::new())
                    .max_headers(64)
                    .max_buf_size(32768)
                    .header_read_timeout(std::time::Duration::from_secs(5));
                server.http_builder().http2().max_concurrent_streams(16);
                server
                    .handle(handle)
                    .serve(router.into_make_service())
                    .await
            } else {
                let mut server = axum_server::from_tcp(listener).map(api::acceptor::Limited::new);
                server
                    .http_builder()
                    .http1()
                    .timer(hyper_util::rt::TokioTimer::new())
                    .max_headers(64)
                    .max_buf_size(32768)
                    .header_read_timeout(std::time::Duration::from_secs(5));
                server.http_builder().http2().max_concurrent_streams(16);
                server
                    .handle(handle)
                    .serve(router.into_make_service())
                    .await
            };
            shutdown.cancel();
            if crate::modules::traffic::ingest::probe_trace::IngestTrace::global().enabled() {
                tracing::info!(
                    "core shutdown started; joining reconciliation then capture then submitter then farm"
                );
            }
            // Preserve all join/error outcomes until the diagnostic flush. A failed
            // join/server must not silently skip the one enabled trace summary.
            let _guard_result = guard_task.await;
            let _guard_capture_result = guard_capture_task.await;
            let submitter_result = submitter_task.await;
            let farm_result = farm_task.await;
            // r12: the consumer probe's single final flush, after every capture
            // session has ended (`capture_task.await` above), so a reconnect can
            // never consume the summary early. `flush()` finishes the probe first,
            // so a capture task that panicked or was aborted before its own
            // `finish()` still produces the one final line.
            if let Some(summary) = consumer_probe.flush() {
                tracing::info!(
                    target: crate::modules::traffic::ingest::consumer_probe::TARGET,
                    %summary,
                    shutdown_joins_complete = true,
                    "core consumer probe summary"
                );
            }
            // One bounded probe-trace flush for the whole run. Idempotent, and a no-op
            // when tracing is off. SIGTERM reaches here through the normal shutdown path;
            // SIGKILL cannot, which is documented rather than worked around.
            if let Some(summary) =
                crate::modules::traffic::ingest::probe_trace::IngestTrace::global().flush()
            {
                tracing::info!(
                    %summary,
                    shutdown_joins_complete = true,
                    submitter_ok = matches!(&submitter_result, Ok(Ok(()))),
                    farm_ok = farm_result.is_ok(),
                    server_ok = result.is_ok(),
                    "core ingest probe trace"
                );
            }
            submitter_result??;
            farm_result?;
            result?;
        }
    }
    Ok(())
}
