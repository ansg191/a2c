//! `a2c --config <file>`: runs the server until SIGINT or
//! SIGTERM.

use std::{error::Error, io::IsTerminal as _, path::PathBuf, process::ExitCode};

use a2c::{Server, ServerConfig};
use clap::Parser;
use mimalloc::MiMalloc;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::info;
use tracing_subscriber::EnvFilter;

// The container image links musl statically, whose allocator is slow under
// many threads.
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

/// An ACME (RFC 8555) server.
#[derive(Debug, Parser)]
#[command(version)]
struct Args {
    /// The configuration file. `A2C_` environment variables override its
    /// keys; see config.example.toml.
    #[arg(long)]
    config: PathBuf,
}

fn main() -> ExitCode {
    let args = Args::parse();
    // Before anything that uses TLS can pick another provider: the Postgres
    // driver installs ring if none is set.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // Read before the runtime starts: loading blocks on the file system.
    let config = match ServerConfig::load(&args.config, std::env::vars_os()) {
        Ok(config) => config,
        Err(error) => return fail(&error),
    };
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => return fail(&error),
    };
    match runtime.block_on(run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(&*error),
    }
}

async fn run(config: ServerConfig) -> Result<(), Box<dyn Error>> {
    let server = Server::start(&config).await?;
    let listener = TcpListener::bind(config.listen).await?;

    // Registered before "listening" is logged, so that a signal sent once
    // that line is seen is never missed.
    let shutdown = CancellationToken::new();
    let signals = shutdown_signals()?;
    tokio::spawn({
        let shutdown = shutdown.clone();
        async move {
            signals.await;
            info!("shutting down");
            shutdown.cancel();
        }
    });

    info!(address = %listener.local_addr()?, "listening");
    server.serve(listener, shutdown).await?;
    Ok(())
}

/// Completes on SIGINT or SIGTERM (Ctrl-C elsewhere).
#[cfg(unix)]
fn shutdown_signals() -> std::io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

#[cfg(not(unix))]
fn shutdown_signals() -> std::io::Result<impl Future<Output = ()>> {
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
}

/// Prints `error` and its causes, and fails.
fn fail(error: &dyn Error) -> ExitCode {
    let mut shown = error.to_string();
    eprintln!("error: {shown}");
    let mut source = error.source();
    while let Some(cause) = source {
        // Some errors, toasty's among them, already print their causes.
        let message = cause.to_string();
        if !shown.contains(&message) {
            eprintln!("  caused by: {message}");
            shown = message;
        }
        source = cause.source();
    }
    ExitCode::FAILURE
}
