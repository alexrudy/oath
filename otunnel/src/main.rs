//! A reverse proxy with OAuth protection

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::Parser;
use http::{Uri, uri::Authority};
use service_config::Loaded;

use self::{config::Config, state::AppState};

mod app;
mod config;
mod identity;
mod proxy;
mod state;

#[cfg(test)]
mod tests;

/// The package version and the git commit it was built from.
///
/// Uncommitted changes are not reflected in the commit hash.
const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("VERGEN_GIT_SHA"), ")");

/// How long open connections may take to finish once the server is asked to stop.
const DRAIN: std::time::Duration = std::time::Duration::from_secs(30);

/// How this program identifies itself in exported traces.
const SERVICE: otool::telemetry::Service = otool::telemetry::Service {
    name: "otunnel",
    version: env!("CARGO_PKG_VERSION"),
    revision: env!("VERGEN_GIT_SHA"),
};

#[derive(Debug, clap::Parser)]
#[command(version = VERSION, subcommand_negates_reqs = true)]
struct Cli {
    /// Path to a configuration file
    #[clap(long)]
    config: Option<PathBuf>,

    /// Upstream authority
    #[arg(required = true)]
    upstream: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Inspect the configuration
    #[command(subcommand)]
    Config(service_config::ConfigCommand),
}

#[tokio::main]
async fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    oath_tls::install_default_provider();
    let args = Cli::parse();

    if let Some(Command::Config(command)) = args.command {
        let default = args.config.as_deref().unwrap_or(Path::new("config.toml"));
        return Ok(command.run(default, |path| Config::load(Some(path)))?);
    }

    let Loaded { config, unknown } = Config::load(args.config.as_deref())?;
    let _tracing = otool::telemetry::init(&config.tracing, SERVICE)?;
    unknown.warn();
    tracing::info!(version = VERSION, "Starting otunnel");

    tracing::debug!(?config, "loaded configuration");

    let upstream: Uri = parse_authority_or_uri(&args.upstream.unwrap_or_default())?;
    tracing::debug!(%upstream, "tunnel upstream");

    let state = AppState::new(config.clone()).await?;
    // `main` prints the error's `Debug` form, which for a string is the message itself.
    let router = app::build(&state, &config, upstream)
        .await
        .map_err(|error| error.to_string())?;

    let listener = config.server.bind().await?;
    let shutdown = web_server::shutdown_on_signal()?;
    web_server::serve(listener, router, shutdown, DRAIN).await?;

    Ok(ExitCode::SUCCESS)
}

fn parse_authority_or_uri(s: &str) -> Result<Uri, Box<dyn std::error::Error>> {
    match s.parse::<Uri>() {
        Ok(uri) => Ok(uri),
        Err(e) => {
            if let Ok(authority) = s.parse::<Authority>() {
                Ok(Uri::builder()
                    .scheme("http")
                    .authority(authority)
                    .path_and_query("/")
                    .build()
                    .unwrap())
            } else {
                Err(Box::new(e))
            }
        }
    }
}
