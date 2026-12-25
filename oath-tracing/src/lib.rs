//! Serde-compatible configuration for `tracing`, with separate filters for
//! console and file output, a rotating log file, and OpenTelemetry trace export.
//!
//! ```toml
//! [tracing]
//! console = { filter = "info" }
//!
//! [tracing.file]
//! filter = "debug"
//! directory = "/var/log/app"
//! name = "app.log"
//! rotation = "daily"
//!
//! [tracing.opentelemetry]
//! endpoint = "http://localhost:4318/v1/traces"
//! filter = "info"
//! ```
//!
//! Under systemd, send logs to the journal and turn off stderr, which the
//! journal would otherwise capture a second time as unstructured text:
//!
//! ```toml
//! [tracing]
//! console = { enabled = false }
//!
//! [tracing.journald]
//! filter = "info"
//! ```
//!
//! Traces are sent with OTLP over HTTP. TLS is not supported, so point this at a
//! collector reachable over plain `http`.

use std::path::PathBuf;

use opentelemetry::{KeyValue, trace::TracerProvider as _};
use opentelemetry_otlp::{SpanExporter, WithExportConfig as _};
use opentelemetry_sdk::{Resource, trace::SdkTracerProvider};
use serde::{Deserialize, Serialize};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation as AppenderRotation};
use tracing_subscriber::{
    EnvFilter, Layer, filter::filter_fn, layer::SubscriberExt, util::SubscriberInitExt,
};

mod layer;
pub use layer::{HttpTrace, HttpTraceLayer, TraceBody, TraceFuture, TraceRequest, record_user_id};

/// Errors setting up tracing.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A filter directive could not be parsed.
    #[error("invalid tracing filter {filter:?}: {source}")]
    Filter {
        /// The offending filter string.
        filter: String,
        /// The parse error.
        #[source]
        source: tracing_subscriber::filter::ParseError,
    },

    /// The log file could not be set up.
    #[error("creating log file appender: {0}")]
    Appender(#[from] tracing_appender::rolling::InitError),

    /// The OpenTelemetry exporter could not be set up.
    #[error("creating OpenTelemetry exporter: {0}")]
    Exporter(#[from] opentelemetry_otlp::ExporterBuildError),

    /// The systemd journal could not be reached.
    #[error("connecting to the systemd journal: {0}")]
    Journald(#[source] std::io::Error),

    /// A global subscriber was already installed.
    #[error("installing tracing subscriber: {0}")]
    Init(#[from] tracing_subscriber::util::TryInitError),

    /// An error occured building the logrolling config
    #[error("building logrolling config: {0}")]
    Logrolling(#[from] logrolling::InitError),
}

/// How often the log file is rotated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Rotation {
    /// Start a new file every minute.
    Minutely,
    /// Start a new file every hour.
    Hourly,
    /// Start a new file every day.
    #[default]
    Daily,
    /// Never rotate.
    Never,
}

impl From<Rotation> for AppenderRotation {
    fn from(value: Rotation) -> Self {
        match value {
            Rotation::Minutely => AppenderRotation::MINUTELY,
            Rotation::Hourly => AppenderRotation::HOURLY,
            Rotation::Daily => AppenderRotation::DAILY,
            Rotation::Never => AppenderRotation::NEVER,
        }
    }
}

/// Console (stderr) output.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConsoleConfig {
    /// Whether to log to the console.
    pub enabled: bool,

    /// An `EnvFilter` directive string, e.g. `"info,my_crate=debug"`.
    /// `RUST_LOG`, when set and valid, takes precedence.
    pub filter: String,
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            filter: "info".into(),
        }
    }
}

/// Rotating log file output.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FileConfig {
    /// An `EnvFilter` directive string for file output.
    pub filter: String,

    /// Directory holding log files; created if missing.
    pub directory: PathBuf,

    /// Log file name, or prefix when rotating (the date is appended).
    pub name: String,

    /// How often to rotate.
    pub rotation: Rotation,

    /// Keep at most this many rotated files. Unlimited when unset.
    pub max_files: Option<usize>,

    /// Write ANSI color codes to the file.
    pub ansi: bool,
}

impl Default for FileConfig {
    fn default() -> Self {
        Self {
            filter: "info".into(),
            directory: PathBuf::from("."),
            name: "oath.log".into(),
            rotation: Rotation::default(),
            max_files: None,
            ansi: false,
        }
    }
}

/// Output to the systemd journal, with event fields kept as structured journal fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct JournaldConfig {
    /// An `EnvFilter` directive string for journal output.
    pub filter: String,

    /// The `SYSLOG_IDENTIFIER` to log under. Defaults to the service name.
    pub syslog_identifier: Option<String>,
}

impl Default for JournaldConfig {
    fn default() -> Self {
        Self {
            filter: "info".into(),
            syslog_identifier: None,
        }
    }
}

/// OpenTelemetry trace export.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenTelemetryConfig {
    /// An `EnvFilter` directive string for exported spans and events.
    pub filter: String,

    /// The full URL to send traces to. When unset, the standard
    /// `OTEL_EXPORTER_OTLP_*` environment variables apply, and then
    /// `http://localhost:4318/v1/traces`.
    pub endpoint: Option<String>,
}

impl Default for OpenTelemetryConfig {
    fn default() -> Self {
        Self {
            filter: "info".into(),
            endpoint: None,
        }
    }
}

/// The program being traced, as reported to OpenTelemetry.
#[derive(Debug, Clone, Copy)]
pub struct Service {
    /// Reported as `service.name`.
    pub name: &'static str,

    /// Reported as `service.version`.
    pub version: &'static str,

    /// The git commit the program was built from, reported as
    /// `vcs.ref.head.revision`.
    pub revision: &'static str,
}

impl Service {
    fn resource(&self) -> Resource {
        Resource::builder()
            .with_service_name(self.name)
            .with_attributes([
                KeyValue::new("service.version", self.version),
                KeyValue::new("vcs.ref.head.revision", self.revision),
            ])
            .build()
    }
}

/// Log rolling configuration, if any.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogRollingConfig {
    /// Whether log rolling is enabled.
    pub enabled: bool,
}

/// Tracing configuration. File output is off unless `[tracing.file]` is set,
/// journald output is off unless `[tracing.journald]` is set, and OpenTelemetry
/// export is off unless `[tracing.opentelemetry]` is set.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TracingConfig {
    /// Console output.
    pub console: ConsoleConfig,

    /// File output, if any.
    pub file: Option<FileConfig>,

    /// Systemd journal output, if any.
    pub journald: Option<JournaldConfig>,

    /// OpenTelemetry trace export, if any.
    pub opentelemetry: Option<OpenTelemetryConfig>,

    /// Log rolling configuration, if any.
    pub logrolling: Option<LogRollingConfig>,
}

/// Flushes buffered file output and unsent traces on drop. Keep it alive until exit.
#[must_use = "dropping the guard stops file logging and trace export"]
pub struct TracingGuard {
    _file: Option<WorkerGuard>,
    _logr: Option<logrolling::Guard>,
    traces: Option<SdkTracerProvider>,
}

impl Drop for TracingGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.traces.take()
            && let Err(error) = provider.shutdown()
        {
            // The subscriber may be unable to report this, so use stderr directly.
            eprintln!("failed to flush OpenTelemetry traces: {error}");
        }
    }
}

impl std::fmt::Debug for TracingGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TracingGuard")
            .field("file", &self._file.is_some())
            .field("opentelemetry", &self.traces.is_some())
            .finish()
    }
}

/// Whether an event may be recorded at all, whatever the configured filters say.
///
/// `toasty` writes whole database rows, keys and other secrets included, at `TRACE`.
pub fn is_safe_to_record(metadata: &tracing::Metadata<'_>) -> bool {
    !(metadata.target().starts_with("toasty") && *metadata.level() == tracing::Level::TRACE)
}

fn parse(filter: &str) -> Result<EnvFilter, Error> {
    EnvFilter::try_new(filter).map_err(|source| Error::Filter {
        filter: filter.into(),
        source,
    })
}

impl TracingConfig {
    /// Console-only config using `filter`.
    pub fn with_filter(filter: impl Into<String>) -> Self {
        Self {
            console: ConsoleConfig {
                filter: filter.into(),
                ..ConsoleConfig::default()
            },
            file: None,
            journald: None,
            opentelemetry: None,
            logrolling: None,
        }
    }

    /// Install this configuration as the global subscriber.
    pub fn init(&self, service: Service) -> Result<TracingGuard, Error> {
        let console_filter = match EnvFilter::try_from_default_env() {
            Ok(filter) => filter,
            Err(_) => parse(&self.console.filter)?,
        };
        let console = self.console.enabled.then(|| {
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_filter(console_filter)
        });

        let mut guard = None;
        let file = match &self.file {
            Some(file) => {
                let filter = parse(&file.filter)?;
                let mut builder = RollingFileAppender::builder()
                    .rotation(file.rotation.into())
                    .filename_prefix(&file.name);
                if let Some(max) = file.max_files {
                    builder = builder.max_log_files(max);
                }
                let appender = builder.build(&file.directory)?;
                let (writer, worker) = tracing_appender::non_blocking(appender);
                guard = Some(worker);
                Some(
                    tracing_subscriber::fmt::layer()
                        .with_writer(writer)
                        .with_ansi(file.ansi)
                        .with_filter(filter),
                )
            }
            None => None,
        };

        let journald = match &self.journald {
            Some(config) => {
                let filter = parse(&config.filter)?;
                let layer = tracing_journald::layer()
                    .map_err(Error::Journald)?
                    .with_syslog_identifier(
                        config
                            .syslog_identifier
                            .clone()
                            .unwrap_or_else(|| service.name.to_owned()),
                    );
                Some(layer.with_filter(filter))
            }
            None => None,
        };

        let mut traces = None;
        let opentelemetry = match &self.opentelemetry {
            Some(config) => {
                let filter = parse(&config.filter)?;
                let mut exporter = SpanExporter::builder().with_http();
                if let Some(endpoint) = &config.endpoint {
                    exporter = exporter.with_endpoint(endpoint);
                }
                let provider = SdkTracerProvider::builder()
                    .with_resource(service.resource())
                    .with_batch_exporter(exporter.build()?)
                    .build();
                let tracer = provider.tracer(service.name);
                traces = Some(provider);
                Some(
                    tracing_opentelemetry::layer()
                        .with_tracer(tracer)
                        .with_filter(filter),
                )
            }
            None => None,
        };

        let (logr, logr_guard) = if self.logrolling.as_ref().is_some_and(|cfg| cfg.enabled) {
            let (logr, guard) = logrolling::builder(service.name).build()?;
            (Some(logr), Some(guard))
        } else {
            (None, None)
        };

        tracing_subscriber::registry()
            .with(filter_fn(is_safe_to_record))
            .with(console)
            .with(file)
            .with(journald)
            .with(opentelemetry)
            .with(logr)
            .try_init()?;
        Ok(TracingGuard {
            _file: guard,
            _logr: logr_guard,
            traces,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_toml() {
        let config: TracingConfig = toml::from_str(
            r#"
            [console]
            filter = "warn"
            [file]
            filter = "debug"
            directory = "/tmp/x"
            name = "a.log"
            rotation = "hourly"
            "#,
        )
        .unwrap();
        assert_eq!(config.console.filter, "warn");
        let file = config.file.unwrap();
        assert_eq!(file.rotation, Rotation::Hourly);
        assert_eq!(file.name, "a.log");
    }

    #[test]
    fn defaults_are_console_only() {
        let config: TracingConfig = toml::from_str("").unwrap();
        assert!(config.console.enabled);
        assert!(config.file.is_none());
    }

    #[test]
    fn parses_journald() {
        let config: TracingConfig = toml::from_str(
            r#"
            console = { enabled = false }
            [journald]
            syslog_identifier = "svc"
            "#,
        )
        .unwrap();
        assert!(!config.console.enabled);
        let journald = config.journald.unwrap();
        assert_eq!(journald.filter, "info");
        assert_eq!(journald.syslog_identifier.as_deref(), Some("svc"));
    }

    #[test]
    fn bad_filter_is_an_error() {
        assert!(parse("=[").is_err());
    }

    #[test]
    fn writes_log_file() {
        let dir = tempfile::tempdir().unwrap();
        let config = TracingConfig {
            console: ConsoleConfig {
                enabled: false,
                ..Default::default()
            },
            file: Some(FileConfig {
                directory: dir.path().into(),
                name: "t.log".into(),
                rotation: Rotation::Never,
                ..Default::default()
            }),
            journald: None,
            opentelemetry: None,
            logrolling: None,
        };
        let guard = config
            .init(Service {
                name: "test",
                version: "0.0.0",
                revision: "abc1234",
            })
            .unwrap();
        tracing::info!("hello file");
        drop(guard);
        let content = std::fs::read_to_string(dir.path().join("t.log")).unwrap();
        assert!(content.contains("hello file"));
    }
}
