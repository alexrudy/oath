//! Serde-compatible configuration for `tracing`, with separate filters for
//! console and file output, and a rotating log file.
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
//! ```

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation as AppenderRotation};
use tracing_subscriber::{EnvFilter, Layer, layer::SubscriberExt, util::SubscriberInitExt};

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

    /// A global subscriber was already installed.
    #[error("installing tracing subscriber: {0}")]
    Init(#[from] tracing_subscriber::util::TryInitError),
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

/// Tracing configuration. File output is off unless `[tracing.file]` is set.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TracingConfig {
    /// Console output.
    pub console: ConsoleConfig,

    /// File output, if any.
    pub file: Option<FileConfig>,
}

/// Flushes buffered file output on drop. Keep it alive until exit.
#[must_use = "dropping the guard stops file logging"]
pub struct TracingGuard {
    _file: Option<WorkerGuard>,
}

impl std::fmt::Debug for TracingGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TracingGuard")
            .field("file", &self._file.is_some())
            .finish()
    }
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
        }
    }

    /// Install this configuration as the global subscriber.
    pub fn init(&self) -> Result<TracingGuard, Error> {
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

        tracing_subscriber::registry()
            .with(console)
            .with(file)
            .try_init()?;
        Ok(TracingGuard { _file: guard })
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
        };
        let guard = config.init().unwrap();
        tracing::info!("hello file");
        drop(guard);
        let content = std::fs::read_to_string(dir.path().join("t.log")).unwrap();
        assert!(content.contains("hello file"));
    }
}
