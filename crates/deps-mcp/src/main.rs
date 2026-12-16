//! `deps-mcp`: a Model Context Protocol server over stdio for dependency-health checks.

#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;

use clap::Parser;
use deps_core::osv::OSV_BASE_URL_ENV;
use deps_mcp::cli::Cli;

fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .fmt_fields(deps_cli::runtime::sanitizing_field_format())
        .with_writer(std::io::stderr)
        .init();

    if std::env::var_os(OSV_BASE_URL_ENV).is_some() {
        tracing::warn!("{OSV_BASE_URL_ENV} is set: advisory data comes from that endpoint");
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(%error, "failed to start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(deps_mcp::serve(cli));
    // The stdin reader is a blocking read that would otherwise keep the runtime alive.
    runtime.shutdown_background();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error}");
            ExitCode::FAILURE
        }
    }
}
