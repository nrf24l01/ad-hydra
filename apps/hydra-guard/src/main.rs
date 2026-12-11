//! `hydra-guard` entry point.
//!
//! Parse arguments, configure logging, run the app and map its result to an exit
//! code. Everything testable lives in the library.

use clap::Parser;
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

#[derive(Parser, Debug)]
#[command(
    name = "hydra-guard",
    about = "Hydra optional Linux observation data plane (TCX capture)",
    version
)]
struct Args {
    /// Path to the guard TOML/JSON config. `HYDRA_GUARD_CONFIG` is read only
    /// when the flag is absent.
    #[arg(long, default_value = "/etc/hydra/guard.toml")]
    config: PathBuf,
    /// Validate the config and exit without binding a socket or attaching.
    #[arg(long)]
    check: bool,
}

fn main() -> std::process::ExitCode {
    let mut args = Args::parse();
    if args.config == *"/etc/hydra/guard.toml"
        && let Some(configured) = std::env::var_os("HYDRA_GUARD_CONFIG")
    {
        args.config = PathBuf::from(configured);
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("hydra-guard: runtime: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    if args.check {
        // Machine-readable capability line, printed before any config
        // validation so an installer can verify what the binary was built
        // with independently of the config it is about to receive. A guard
        // binary without kernel capture cannot observe, and one without the
        // inline feature cannot enforce; shipping either silently would make
        // an install finish without a working data plane.
        println!(
            "kernel_capture={} inline_enforcement={}",
            cfg!(feature = "kernel"),
            cfg!(feature = "inline")
        );
    }
    let outcome = runtime.block_on(async move {
        let config = hydra_guard::config::Config::load(&args.config).await?;
        if args.check {
            // `check` performs no privileged action: no socket, no attach.
            tracing::info!("guard config is valid");
            return Ok(());
        }
        let shutdown = CancellationToken::new();
        let signal = shutdown.clone();
        tokio::spawn(async move {
            // systemd sends SIGTERM; an interactive run sends SIGINT. Both must
            // reach the same bounded graceful path (stop capture, drain mirror,
            // save state), or a normal service stop would skip cleanup.
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal as unix_signal};
                match unix_signal(SignalKind::terminate()) {
                    Ok(mut term) => {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {}
                            _ = term.recv() => {}
                        }
                    }
                    Err(_) => {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
            signal.cancel();
        });
        hydra_guard::app::run(config, shutdown).await
    });
    match outcome {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "hydra-guard stopped");
            eprintln!("hydra-guard: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
