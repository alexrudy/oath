use std::time::Duration;

use axum::extract::MatchedPath;
use http::header;
use http::{Request, Response};
use tower_http::ServiceBuilderExt;
use tower_http::request_id::{MakeRequestUuid, RequestId};
use tower_http::trace::TraceLayer;
use tracing::{Span, debug, debug_span, field::Empty, info};

fn make_span<B>(req: &Request<B>) -> Span {
    debug_span!(
        target: "oath",
        "request",
        http.method = %req.method(),
        http.version = ?req.version(),
        route = req.extensions().get::<MatchedPath>()
            .map_or("<unmatched>", MatchedPath::as_str),
        htmx = req.headers().get("hx-request").is_some(),
        json = req.headers().get(header::ACCEPT).map_or(false, |v| v.to_str().unwrap_or("").contains("json")),
        http.request_id = req.extensions().get::<RequestId>()
            .and_then(|id| id.header_value().to_str().ok()),
        // Filled in later
        http.status = Empty,
        latency_ms = Empty,
        user_id = Empty,
    )
}

fn format_latency(latency: Duration) -> String {
    match latency.as_secs_f64().log10() {
        2.0.. => format!("{:.0}s", latency.as_secs_f64()),
        0.0..=2.0 => format!("{:.1}s", latency.as_secs_f64()),
        -3.0..=0.0 => format!("{:.1}ms", latency.as_secs_f64() * 1000.0),
        -6.0..=-3.0 => format!("{:.1}µs", latency.as_secs_f64() * 1_000_000.0),
        _ => format!("{}s", latency.as_secs_f64()),
    }
}

fn on_request<B>(req: &Request<B>, _span: &Span) {
    let header = |name| req.headers().get(name).and_then(|v| v.to_str().ok());

    debug!(
        http.user_agent = header(header::USER_AGENT),
        "request started"
    );
}

fn on_response<B>(res: &Response<B>, latency: Duration, span: &Span) {
    span.record("http.status", res.status().as_u16());
    span.record("latency_ms", format_latency(latency));
    info!("request completed");
}

/// Returns a [`TraceLayer`] that traces HTTP requests for the given request body type `B`.
pub fn trace_router<S>(router: axum::Router<S>) -> axum::Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(
        tower::ServiceBuilder::new()
            .set_x_request_id(MakeRequestUuid)
            .layer(
                TraceLayer::new_for_http()
                    .make_span_with(make_span::<axum::body::Body>)
                    .on_request(on_request::<axum::body::Body>)
                    .on_response(on_response::<axum::body::Body>),
            )
            .propagate_x_request_id(),
    )
}
