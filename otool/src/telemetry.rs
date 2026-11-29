//! Process-wide setup shared by the apps' `main` functions.

use tracing_subscriber::EnvFilter;

/// Install a `tracing` subscriber that logs to stderr, filtered by
/// `RUST_LOG`, or by `default_filter` (e.g. `"info,ott=debug"`) when
/// `RUST_LOG` is unset or invalid.
pub fn init_tracing(default_filter: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

pub use oath_tracing::{TracingConfig, TracingGuard};

/// Install the subscriber described by `config` (console and optional
/// rotating log file). Keep the returned guard alive until exit so
/// buffered file output is flushed.
pub fn init(config: &TracingConfig) -> Result<TracingGuard, oath_tracing::Error> {
    config.init()
}
