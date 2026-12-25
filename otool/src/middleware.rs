//! The tower middleware every app in this workspace puts around its
//! router.

use axum::Router;
use http::header;
use tower_http::{catch_panic::CatchPanicLayer, sensitive_headers::SetSensitiveHeadersLayer};

/// Wrap `router` (including its fallback) in the standard layers, from
/// the outside in:
///
/// - turn handler panics into 500 responses,
/// - mark credential-bearing headers (`Authorization`, `Cookie`,
///   `Set-Cookie`, and the proxy variants) sensitive, so they're redacted
///   from traces,
/// - trace requests and responses, giving each an `X-Request-Id`
///   ([`oath_tracing::HttpTraceLayer`]).
pub fn standard_layers<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router
        .layer(oath_tracing::HttpTraceLayer::new())
        .layer(SetSensitiveHeadersLayer::new([
            header::AUTHORIZATION,
            header::COOKIE,
            header::SET_COOKIE,
            header::PROXY_AUTHORIZATION,
            header::WWW_AUTHENTICATE,
            header::PROXY_AUTHENTICATE,
        ]))
        .layer(CatchPanicLayer::new())
}
