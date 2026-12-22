//! `deps-mcp`: a Model Context Protocol server over stdio for dependency-health checks.

#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::process::ExitCode;

use clap::Parser;
use deps_core::osv::OSV_BASE_URL_ENV;
use deps_mcp::cli::Cli;
use tracing::{Level, Metadata, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Whether an event may be logged at all: `rmcp` writes whole messages, publisher text
/// included, at `TRACE`, which no `RUST_LOG` may turn on (spec 110, NFR-SEC-001).
fn carries_no_payload(metadata: &Metadata<'_>) -> bool {
    *metadata.level() != Level::TRACE || metadata.target().split("::").next() != Some("rmcp")
}

/// The server's log: what `filter` admits, written sanitised to `writer`.
fn logger<W>(filter: EnvFilter, writer: W) -> impl Subscriber + Send + Sync
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .fmt_fields(deps_cli::runtime::sanitizing_field_format())
        .with_writer(writer)
        .finish()
        .with(filter_fn(carries_no_payload))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    logger(filter, std::io::stderr).init();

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

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex, PoisonError};

    use super::*;

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let mut log = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            log.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// #2607
    #[test]
    fn no_filter_turns_on_the_rmcp_payload_log() {
        for directives in ["trace", "rmcp=trace", "rmcp::service=trace"] {
            let log = Log::default();
            let writer = log.clone();
            let subscriber = logger(EnvFilter::new(directives), move || writer.clone());

            tracing::subscriber::with_default(subscriber, || {
                tracing::trace!(target: "rmcp::service", "PAYLOAD");
                tracing::debug!(target: "rmcp::service", "rmcp-debug");
                tracing::trace!(target: "rmcp_other", "other-trace");
            });

            let bytes = log.0.lock().unwrap_or_else(PoisonError::into_inner);
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains("PAYLOAD"), "{directives}: {text}");
            assert!(text.contains("rmcp-debug"), "{directives}: {text}");
            if directives == "trace" {
                assert!(text.contains("other-trace"), "{text}");
            }
        }
    }
}
