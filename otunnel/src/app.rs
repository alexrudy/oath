//! The otunnel `axum::Router`: the OAuth2 routes under `/auth`, with every
//! other request forwarded to the upstream once the user is signed in.

use axum::Router;
use http::{HeaderName, StatusCode, Uri};
use hyperdriver::{
    client::conn::{
        ConnectionManagerLayer, service::ClientExecutorService, transport::tcp::TcpTransport,
    },
    service::OptionLayerExt,
};
use hyperdriver::{
    client::conn::{dns::GaiResolver, protocol::Http1Builder},
    service::Http1ChecksLayer,
};
use hyproxy::{
    headers::{
        ConnectionHeaders, ForwardedHeaderConfig, ForwardeeMode, SetForwardedHeaderLayer,
        SetViaHeaderLayer, StripHopByHopLayer,
        chain::AppendHeaderRecordMode,
        forward::{ConnectionInfoAdapterLayer, ObfuscatedName},
        via::ViaAddress,
    },
    upgrade::ProxyUpgradeLayer,
    uri::ProxyUriLayer,
};
use otool::identity::{IdentityHeaderNames, IdentityHeaders, IdentityHeadersError};
use otool::{build_router, router_with_chooser};
use tower_http::request_id::SetRequestIdLayer;

use crate::config::Config;
use crate::proxy::{AuthenticateProxyLayer, ProxyRequestId, RequiredRole, RequiredRoleError};
use crate::state::AppState;

/// Why the router could not be built.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error(transparent)]
    RequiredRole(#[from] RequiredRoleError),
    #[error(transparent)]
    IdentityHeaders(#[from] IdentityHeadersError),
    #[error(transparent)]
    Providers(#[from] otool::BuildError),
}

/// Build the complete otunnel router.
pub async fn build(state: &AppState, config: &Config, upstream: Uri) -> Result<Router, BuildError> {
    let identity = IdentityHeaders::new(
        IdentityHeaderNames {
            section: "proxy",
            identity: config.proxy.identity_header.as_deref(),
            provider: config.proxy.provider_header.as_deref(),
            name: config.proxy.name_header.as_deref(),
        },
        &config.providers_config(),
    )?;
    let role = RequiredRole::from_config(config)?;
    match &role {
        Some(role) => tracing::info!(role = role.name(), "only accounts with this role get in"),
        None => tracing::info!("anyone who can sign in gets in: proxy.required_role is not set"),
    }

    let parts = upstream.into_parts();
    let connection_headers = if config.proxy.allow_upgrades {
        ConnectionHeaders::PreserveUpgrade
    } else {
        ConnectionHeaders::Strip
    };

    let service = tower::ServiceBuilder::new()
        .layer(axum::error_handling::HandleErrorLayer::new(
            |error| async move {
                tracing::error!(%error, "internal server error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "An internal server error occured",
                )
            },
        ))
        // Outside every layer which adds headers, so only client-sent ones are
        // stripped: `Connection` can name any header, including the identity
        // ones. Connection-scoped headers go too. With `allow_upgrades`, those
        // an upgrade (e.g. WebSockets) needs are kept.
        .layer(StripHopByHopLayer::new().connection_headers(connection_headers))
        .layer(AuthenticateProxyLayer::new(state.clone(), role, identity))
        .layer(ProxyUriLayer::new(
            parts.scheme.unwrap_or(http::uri::Scheme::HTTP),
            parts.authority,
        ))
        .layer(SetViaHeaderLayer::new(
            ViaAddress::named("otunnel").expect("valid Via name"),
        ))
        .layer(ConnectionInfoAdapterLayer)
        .optional(
            (config.proxy.forwarded_header || config.proxy.x_forwarded_for).then(|| {
                SetForwardedHeaderLayer::new()
                    .append_forwarded_headers(AppendHeaderRecordMode::Append)
                    .config(ForwardedHeaderConfig {
                        by: ForwardeeMode::Obfuscated(
                            ObfuscatedName::new("_otunnel").expect("Valid obfuscated name"),
                        ),
                        r#for: ForwardeeMode::Address,
                        host: true,
                        proto: true,
                    })
                    .set_x_headers(config.proxy.x_forwarded_for)
            }),
        )
        .layer(ProxyUpgradeLayer::new())
        .layer(ConnectionManagerLayer::new(
            TcpTransport::new(GaiResolver::new(), config.tcp.clone().into()),
            Http1Builder::new(),
        ))
        .layer(Http1ChecksLayer::new())
        .service(ClientExecutorService::new());

    let router = router_with_chooser(build_router(&state.inner).await?)
        .fallback_service(service)
        .layer(SetRequestIdLayer::new(
            HeaderName::from_static("x-proxy-request-id"),
            ProxyRequestId,
        ));
    Ok(web_server::StandardLayers::new().apply(router))
}
