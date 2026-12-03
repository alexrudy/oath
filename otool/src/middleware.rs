//! The tower middleware every app in this workspace puts around its
//! router.

use axum::{Router, extract::MatchedPath};
use http::{HeaderName, header};
use tower_http::{
    catch_panic::CatchPanicLayer, propagate_header::PropagateHeaderLayer,
    sensitive_headers::SetSensitiveHeadersLayer, trace::TraceLayer,
};

/// Wrap `router` (including its fallback) in the standard layers, from
/// the outside in:
///
/// - turn handler panics into 500 responses,
/// - mark credential-bearing headers (`Authorization`, `Cookie`,
///   `Set-Cookie`, and the proxy variants) sensitive, so they're redacted
///   from traces,
/// - copy `X-Request-Id` from the request to the response,
/// - trace requests and responses.
pub fn standard_layers<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router
        .layer(TraceLayer::new_for_http().make_span_with(|req: &http::Request<axum::body::Body>| tracing::debug_span!("request", method=%req.method(), route=req.extensions().get::<MatchedPath>().map_or("<unmatched>", MatchedPath::as_str), version=?req.version())))
        .layer(PropagateHeaderLayer::new(HeaderName::from_static(
            "x-request-id",
        )))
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
