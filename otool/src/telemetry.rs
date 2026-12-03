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

pub use oath_tracing::{Service, TracingConfig, TracingGuard};

/// Install the subscriber described by `config` (console, optional
/// rotating log file and optional OpenTelemetry export) for `service`.
/// Keep the returned guard alive until exit so buffered output is flushed.
pub fn init(config: &TracingConfig, service: Service) -> Result<TracingGuard, oath_tracing::Error> {
    config.init(service)
}
