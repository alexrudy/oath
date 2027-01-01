//! ott — OAuth Test Tool.
//!
//! A reference axum application that exercises the
//! `oath::server` feature end-to-end. See `PLAN.md` and `README.md`
//! for setup.

use std::sync::Arc;
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

use axum::Router;
use axum::routing::get;
use clap::Parser;
use eyre::Context as _;
use otool::build_router_with;
use otool::state::AppState as OtoolState;
use rust_embed::Embed;
use service_config::Loaded;
use tower_embed::EmbedServer;

use crate::state::AppState;

mod auth;
mod config;
mod handlers;
mod state;
mod templates;
mod user;

use self::config::Config;
use self::handlers::render_errors;
use self::user::AppUser;

/// All files under `static/` are embedded into the binary and served
/// by the [`EmbedServer`] under `/static/`.
#[derive(Embed)]
#[folder = "static/"]
struct StaticAssets;

/// The package version and the git commit it was built from.
///
/// Uncommitted changes are not reflected in the commit hash.
const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("VERGEN_GIT_SHA"), ")");

/// How long open connections may take to finish once the server is asked to stop.
const DRAIN: std::time::Duration = std::time::Duration::from_secs(30);

/// How this program identifies itself in exported traces.
const SERVICE: otool::telemetry::Service = otool::telemetry::Service {
    name: "ott",
    version: env!("CARGO_PKG_VERSION"),
    revision: env!("VERGEN_GIT_SHA"),
};

#[derive(Debug, Parser)]
#[command(version = VERSION)]
struct Cli {
    /// Path to a configuration file. Without one, ott is configured from
    /// `OTT_*` environment variables alone.
    #[clap(long, short, env = "OTT_CONFIG")]
    config: Option<PathBuf>,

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
async fn main() -> eyre::Result<ExitCode> {
    oath_tls::install_default_provider();
    let args = Cli::parse();

    if let Some(Command::Config(command)) = args.command {
        let default = args.config.as_deref().unwrap_or(Path::new("config.toml"));
        return Ok(command.run(default, |path| Config::load(Some(path)))?);
    }
    let Loaded { config, unknown } =
        Config::load(args.config.as_deref()).wrap_err("loading configuration")?;
    let _tracing =
        otool::telemetry::init(&config.tracing, SERVICE).wrap_err("initializing tracing")?;
    unknown.warn();
    tracing::info!(version = VERSION, "Starting ott");
    tracing::debug!(?config, "loaded configuration");

    let providers = config.providers_config();
    let state = OtoolState::<AppUser>::new(config.oath, providers, config.sessions)
        .await
        .wrap_err("opening session stores")?;
    let oauth_router = build_router_with(&state, user::identity_resolver())
        .await?
        .into_router();

    let state = AppState {
        templates: Arc::new(templates::renderer().wrap_err("loading templates")?),
        state,
    };

    let static_server: EmbedServer<StaticAssets> = EmbedServer::with_prefix("static");

    let app = Router::new()
        .route("/", get(handlers::home))
        .route("/profile", get(handlers::profile))
        .route("/healthz", get(handlers::health))
        .route_service("/static/{*path}", static_server)
        // Bootstrap and htmx, which the shared page layout loads
        .merge(web_templates::assets())
        .merge(oauth_router)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            render_errors,
        ));
    let app = web_server::StandardLayers::new()
        .apply(app)
        .with_state(state);

    let listener = config.server.bind().await?;
    let shutdown = web_server::shutdown_on_signal().wrap_err("listening for shutdown")?;
    web_server::serve(listener, app, shutdown, DRAIN)
        .await
        .wrap_err("serving")?;
    Ok(ExitCode::SUCCESS)
}
