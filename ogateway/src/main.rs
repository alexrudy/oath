//! OAuth client that works with the nginx-auth protocol

use std::{
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::net::UnixListener,
    },
    path::PathBuf,
    sync::Arc,
};

use axum::{response::IntoResponse, routing::get};
use clap::Parser;
use eyre::Context as _;
use http::StatusCode;
use hyperdriver::{
    Server,
    server::{ServerProtocolExt, conn::Acceptor},
};
use oath_redirect::config::OriginExtractor;
use otool::{
    auth::OptionalCurrentUser, build_router, middleware::standard_layers, router_with_chooser,
    state::AppState,
};
use systemd_connector::sockets;
use tower::ServiceExt;

use self::config::Config;

mod config;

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
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    oath_tls::install_default_provider();
    let args = Cli::parse();

    let config = Config::load(args.config.as_deref())?;
    let _tracing = otool::telemetry::init(&config.tracing, SERVICE)?;
    tracing::info!(version = VERSION, "Starting ogateway");

    for provider in config.check_origins()? {
        tracing::warn!(
            %provider,
            "external_origin is ignored: redirect URIs come from [server.origin]"
        );
    }

    let state = AppState::new(config.oath, config.providers, config.sessions).await?;

    tracing::info!("Proxy verification at {}", config.server.verify_route);
    let oauth_router = build_router(&state).await?;
    let router = if let Some(origin) = config.server.origin()? {
        tracing::info!(?origin, "deriving redirect URIs from the request origin");
        router_with_chooser(oauth_router.redirect(Arc::new(OriginExtractor::try_from(&origin)?)))
    } else {
        router_with_chooser(oauth_router)
    };
    let router = router
        .route(&config.server.verify_route, get(handle_verify))
        .with_state(state);
    let router = standard_layers(router);

    #[allow(unsafe_code)]
    let acceptor: Acceptor = if args.systemd {
        let sockets = sockets().context("Unable to bind to systemd")?;
        let socket = sockets
            .into_iter()
            .next()
            .ok_or_else(|| eyre::eyre!("No systemd sockets available"))?;
        let listener_std = unsafe { UnixListener::from_raw_fd(socket.as_raw_fd()) };
        listener_std.set_nonblocking(true)?;
        let listener = tokio::net::UnixListener::from_std(listener_std)
            .context("Converting to Tokio listener")?;
        tracing::info!("listening on systemd socket",);
        listener.into()
    } else {
        config.server.listen.bind().await?.into()
    };

    let server =
        Server::builder::<http::Request<hyperdriver::Body>>()
            .with_acceptor(acceptor)
            .with_shared_service(router.into_service().map_request(
                |req: http::Request<hyperdriver::Body>| req.map(axum::body::Body::new),
            ))
            .with_http1()
            .with_tokio();

    server.await?;

    Ok(())
}

async fn handle_verify(OptionalCurrentUser(user): OptionalCurrentUser) -> impl IntoResponse {
    if let Some(user) = user {
        tracing::debug!(provider = %user.provider, "verify");
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::FORBIDDEN.into_response()
    }
}
