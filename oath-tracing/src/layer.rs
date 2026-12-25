//! Request tracing for HTTP services, as a [`tower`] layer.

use std::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use axum::extract::MatchedPath;
use http::{Method, Request, Response, Version, header};
use pin_project::pin_project;
use tower::{Layer, Service};
use tower_http::request_id::{
    MakeRequestUuid, PropagateRequestId, PropagateRequestIdLayer, RequestId, SetRequestId,
    SetRequestIdLayer,
};
use tracing::{Span, debug, debug_span, error, field::Empty, info};

/// Traces the requests of any HTTP [`Service`].
///
/// Each request gets an `X-Request-Id`, unless it arrives with one, and the
/// response carries the same id. When the response is ready, one event records
/// the method, route, status, latency and request id: at `ERROR` for a server
/// error or a failed service, and at `INFO` otherwise. Events emitted while the
/// request is handled are inside a `DEBUG` span named `request`.
///
/// The route is the template the request matched, such as `/register/{token}`,
/// because the path and query can carry secrets. It is only known to a layer
/// added with [`axum::Router::layer`]; elsewhere it is `<unmatched>`.
///
/// The latency is the time until the response is ready, not until its body has
/// been sent, and errors from the body are not logged.
#[derive(Debug, Clone, Copy, Default)]
pub struct HttpTraceLayer;

impl HttpTraceLayer {
    /// Create the layer.
    pub fn new() -> Self {
        Self
    }
}

/// The service which [`HttpTraceLayer`] wraps around `S`.
pub type HttpTrace<S> = SetRequestId<TraceRequest<PropagateRequestId<S>>, MakeRequestUuid>;

impl<S> Layer<S> for HttpTraceLayer {
    type Service = HttpTrace<S>;

    fn layer(&self, inner: S) -> Self::Service {
        // The id is set before the request is traced, so that the trace can name it.
        SetRequestIdLayer::x_request_id(MakeRequestUuid).layer(TraceRequest {
            inner: PropagateRequestIdLayer::x_request_id().layer(inner),
        })
    }
}

/// The part of [`HttpTrace`] which emits the span and events.
#[derive(Debug, Clone)]
pub struct TraceRequest<S> {
    inner: S,
}

impl<S, B, R> Service<Request<B>> for TraceRequest<S>
where
    S: Service<Request<B>, Response = Response<R>>,
    S::Error: fmt::Display,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = TraceFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let start = Instant::now();
        let details = Details::of(&req);
        let span = details.span(&req);
        let inner = span.in_scope(|| {
            let user_agent = req.headers().get(header::USER_AGENT);
            debug!(
                http.user_agent = user_agent.and_then(|value| value.to_str().ok()),
                "request started"
            );
            self.inner.call(req)
        });
        TraceFuture {
            inner,
            details,
            span,
            start,
        }
    }
}

/// What is kept of a request to describe its outcome.
#[derive(Debug)]
struct Details {
    method: Method,
    version: Version,
    route: Option<MatchedPath>,
    request_id: Option<RequestId>,
}

impl Details {
    fn of<B>(req: &Request<B>) -> Self {
        Self {
            method: req.method().clone(),
            version: req.version(),
            route: req.extensions().get::<MatchedPath>().cloned(),
            request_id: req.extensions().get::<RequestId>().cloned(),
        }
    }

    fn route(&self) -> &str {
        self.route
            .as_ref()
            .map_or("<unmatched>", MatchedPath::as_str)
    }

    fn request_id(&self) -> Option<&str> {
        self.request_id
            .as_ref()
            .and_then(|id| id.header_value().to_str().ok())
    }

    fn span<B>(&self, req: &Request<B>) -> Span {
        debug_span!(
            target: "oath",
            "request",
            http.method = %self.method,
            http.version = ?self.version,
            route = self.route(),
            htmx = req.headers().contains_key("hx-request"),
            json = req
                .headers()
                .get(header::ACCEPT)
                .is_some_and(|v| v.to_str().unwrap_or("").contains("json")),
            http.request_id = self.request_id(),
            // Filled in later
            http.status = Empty,
            latency = Empty,
            user_id = Empty,
        )
    }
}

/// The response future of [`TraceRequest`].
#[pin_project]
#[derive(Debug)]
pub struct TraceFuture<F> {
    #[pin]
    inner: F,
    details: Details,
    span: Span,
    start: Instant,
}

impl<F, R, E> Future for TraceFuture<F>
where
    F: Future<Output = Result<Response<R>, E>>,
    E: fmt::Display,
{
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let _entered = this.span.enter();
        let result = ready!(this.inner.poll(cx));

        let details = this.details;
        let latency = format_latency(this.start.elapsed());
        this.span.record("latency", latency.as_str());

        macro_rules! outcome {
            ($level:ident, $message:literal $(, $($field:tt)+)?) => {
                $level!(
                    http.method = %details.method,
                    route = details.route(),
                    latency = latency.as_str(),
                    http.request_id = details.request_id(),
                    $($($field)+,)?
                    $message
                )
            };
        }

        match &result {
            Ok(response) => {
                let status = response.status().as_u16();
                this.span.record("http.status", status);
                if response.status().is_server_error() {
                    outcome!(error, "request failed", http.status = status);
                } else {
                    outcome!(info, "request completed", http.status = status);
                }
            }
            Err(error) => outcome!(error, "request failed", error = %error),
        }

        Poll::Ready(result)
    }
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

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{Arc, Mutex},
    };

    use axum::{Router, body::Body, routing::get};
    use http::StatusCode;
    use tower::{ServiceExt, service_fn};

    use super::*;

    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Logs {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Send `req` to `service`, returning the response and what was logged at `INFO`.
    async fn send<S>(service: S, req: Request<Body>) -> (S::Response, String)
    where
        S: Service<Request<Body>>,
        S::Error: fmt::Debug,
    {
        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let response = service.oneshot(req).await.unwrap();
        let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        (response, logged)
    }

    fn request(path: &str) -> Request<Body> {
        Request::get(path).body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn the_outcome_is_described_without_the_debug_span() {
        let router = Router::new()
            .route("/register/{token}", get(|| async { StatusCode::NOT_FOUND }))
            .layer(HttpTraceLayer::new());

        let (_, logs) = send(router, request("/register/secret")).await;

        for expected in [
            "INFO",
            "request completed",
            "http.method=GET",
            "route=\"/register/{token}\"",
            "http.status=404",
            "latency=",
            "http.request_id=",
        ] {
            assert!(logs.contains(expected), "{expected} not in {logs}");
        }
        assert!(!logs.contains("secret"), "{logs}");
    }

    #[tokio::test]
    async fn a_server_error_is_logged_as_an_error() {
        let service = HttpTraceLayer::new().layer(service_fn(|_: Request<Body>| async {
            let mut response = Response::new(());
            *response.status_mut() = StatusCode::BAD_GATEWAY;
            Ok::<_, io::Error>(response)
        }));

        let (_, logs) = send(service, request("/")).await;

        assert!(logs.contains("ERROR"), "{logs}");
        assert!(logs.contains("http.status=502"), "{logs}");
        assert!(logs.contains("route=\"<unmatched>\""), "{logs}");
    }

    #[tokio::test]
    async fn the_request_id_is_kept_and_returned() {
        let router = Router::new()
            .route("/", get(|| async {}))
            .layer(HttpTraceLayer::new());
        let mut req = request("/");
        req.headers_mut()
            .insert("x-request-id", "abc-123".parse().unwrap());

        let (response, logs) = send(router, req).await;

        assert_eq!(response.headers()["x-request-id"], "abc-123");
        assert!(logs.contains("http.request_id=\"abc-123\""), "{logs}");
    }
}
