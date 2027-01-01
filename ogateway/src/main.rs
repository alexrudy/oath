//! OAuth client that works with the nginx-auth protocol

use std::{
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::net::UnixListener,
    },
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use clap::Parser;
use eyre::Context as _;
use oath_redirect::config::OriginExtractor;
use otool::{
    build_router,
    identity::{IdentityHeaderNames, IdentityHeaders},
    roles::Roles,
    router_with_chooser,
    state::AppState,
};
use service_config::Loaded;
use systemd_connector::sockets;

use self::config::Config;

/// How long open connections may take to finish once the server is asked to stop.
const DRAIN: std::time::Duration = std::time::Duration::from_secs(30);

mod config;
mod verify;

/// The package version and the git commit it was built from.
///
/// Uncommitted changes are not reflected in the commit hash.
const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("VERGEN_GIT_SHA"), ")");

/// How this program identifies itself in exported traces.
const SERVICE: otool::telemetry::Service = otool::telemetry::Service {
    name: "ogateway",
    version: env!("CARGO_PKG_VERSION"),
    revision: env!("VERGEN_GIT_SHA"),
};

#[derive(Debug, Parser)]
#[command(version = VERSION)]
struct Cli {
    /// Path to a configuration file
    #[clap(long)]
    config: Option<PathBuf>,

    /// Enable systemd socket activation
    #[clap(long)]
    systemd: bool,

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
async fn main() -> Result<ExitCode, Box<dyn std::error::Error + Send + Sync>> {
    oath_tls::install_default_provider();
    let args = Cli::parse();

    if let Some(Command::Config(command)) = args.command {
        let default = args.config.as_deref().unwrap_or(Path::new("config.toml"));
        return Ok(command.run(default, |path| Config::load(Some(path)))?);
    }

    let Loaded { config, unknown } = Config::load(args.config.as_deref())?;
    let _tracing = otool::telemetry::init(&config.tracing, SERVICE)?;
    unknown.warn();
    tracing::info!(version = VERSION, "Starting ogateway");

    for provider in config.check_origins()? {
        tracing::warn!(
            %provider,
            "external_origin is ignored: redirect URIs come from [server.origin]"
        );
    }

    let providers = config.providers_config();
    let identity = IdentityHeaders::new(
        IdentityHeaderNames {
            section: "server",
            identity: config.server.identity_header.as_deref(),
            provider: config.server.provider_header.as_deref(),
            name: config.server.name_header.as_deref(),
        },
        &providers,
    )?;
    let mut roles = Roles::new(&providers);
    if let Some(max_age) = config.server.role_cache {
        roles = roles.caching(max_age);
    }
    let state = AppState::new(config.oath, providers, config.sessions).await?;

    tracing::info!("Proxy verification at {}", config.server.verify_route);
    let oauth_router = build_router(&state).await?;
    let router = if let Some(origin) = config.server.origin()? {
        tracing::info!(?origin, "deriving redirect URIs from the request origin");
        router_with_chooser(oauth_router.redirect(Arc::new(OriginExtractor::try_from(&origin)?)))
    } else {
        router_with_chooser(oauth_router)
    };
    let router = router
        .merge(verify::routes(&config.server.verify_route, roles, identity))
        .with_state(state);
    let router = web_server::StandardLayers::new().apply(router);
    let shutdown = web_server::shutdown_on_signal().context("listening for shutdown")?;

    if args.systemd {
        let listener = systemd_listener()?;
        web_server::serve(listener, router, shutdown, DRAIN).await?;
    } else {
        let listener = otool::config::ServerConfig {
            bind_addr: config.server.bind_addr,
        }
        .bind()
        .await?;
        web_server::serve(listener, router, shutdown, DRAIN).await?;
    }

    Ok(ExitCode::SUCCESS)
}

/// The first socket systemd passed in, as a listener.
#[allow(unsafe_code)]
fn systemd_listener() -> eyre::Result<tokio::net::UnixListener> {
    let sockets = sockets().context("Unable to bind to systemd")?;
    let socket = sockets
        .into_iter()
        .next()
        .ok_or_else(|| eyre::eyre!("No systemd sockets available"))?;
    let listener_std = unsafe { UnixListener::from_raw_fd(socket.as_raw_fd()) };
    listener_std.set_nonblocking(true)?;
    let listener =
        tokio::net::UnixListener::from_std(listener_std).context("Converting to Tokio listener")?;
    tracing::info!("listening on systemd socket",);
    Ok(listener)
}
