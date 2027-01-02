//! Reaching a server that is really listening, from a [`TestBrowser`](crate::browser::TestBrowser).
//!
//! [`Remote`] is a service that forwards each request over TCP to a socket address, so the
//! same browser that walks in-process routers can walk separate processes:
//!
//! ```no_run
//! use oath_testing::browser::TestBrowser;
//!
//! # async fn demo() {
//! let mut browser = TestBrowser::new();
//! // Requests for `localhost:3100` go to the server listening on 127.0.0.1:3100.
//! browser.mount_remote("localhost:3100", "127.0.0.1:3100".parse().unwrap());
//! let visit = browser.get("http://localhost:3100/healthz").await.unwrap();
//! # }
//! ```

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Body;
use http::{Request, Response, StatusCode};
use hyperdriver::client::SharedClientService;
use tower::ServiceExt as _;

/// Forwards requests to a server listening on a socket address, over plain HTTP.
///
/// A connection that can't be made, or that fails part way, is answered with a
/// `502 Bad Gateway` describing the error, so that callers see an HTTP response for every
/// request. That also makes polling a server that isn't up yet simple.
#[derive(Clone)]
pub struct Remote {
    addr: SocketAddr,
    client: SharedClientService<hyperdriver::Body, hyperdriver::Body>,
}

impl std::fmt::Debug for Remote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Remote").field("addr", &self.addr).finish()
    }
}

impl Remote {
    /// Forward to the server at `addr`.
    pub fn new(addr: SocketAddr) -> Self {
        oath_tls::install_default_provider();
        Self {
            addr,
            // The browser follows redirects, which may lead to hosts only it knows by name.
            client: hyperdriver::Client::build_tcp_http()
                .without_redirects()
                .build_service(),
        }
    }

    /// The address requests go to.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl tower::Service<Request<Body>> for Remote {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        let client = self.client.clone();
        let addr = self.addr;
        Box::pin(async move {
            let (mut parts, body) = request.into_parts();
            let target = parts
                .uri
                .path_and_query()
                .map_or("/", |target| target.as_str());
            parts.uri = format!("http://{addr}{target}")
                .parse()
                .expect("an address and a request target make a URI");
            // The client connects to the host it finds in the request, and the browser's
            // names are not resolvable: the address is where this request goes.
            parts.headers.remove(http::header::HOST);
            let request = Request::from_parts(parts, hyperdriver::Body::from(body));

            Ok(match client.oneshot(request).await {
                Ok(response) => response.map(Body::new),
                Err(error) => Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(Body::from(format!("{addr}: {error}")))
                    .expect("a status and a string make a response"),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::Router;
    use axum::response::Redirect;
    use axum::routing::get;
    use tokio::net::TcpListener;

    use crate::browser::TestBrowser;

    async fn serve(app: Router) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    #[tokio::test]
    async fn a_browser_walks_real_servers() {
        let idp = serve(Router::new().route(
            "/login",
            get(|| async {
                (
                    [(http::header::SET_COOKIE, "idp=1; Path=/")],
                    Redirect::to("http://app.test/back?code=abc"),
                )
            }),
        ))
        .await;
        let app = serve(Router::new().route(
            "/back",
            get(|headers: http::HeaderMap| async move {
                let cookie = headers.contains_key(http::header::COOKIE);
                format!("back, cookie sent: {cookie}")
            }),
        ))
        .await;

        let mut browser = TestBrowser::new();
        browser
            .mount_remote("idp.test", idp)
            .mount_remote("app.test", app);

        // Redirects across the two servers are followed, and cookies stay with their host.
        let visit = browser.get("http://idp.test/login").await.unwrap();
        assert_eq!(visit.response.body_as_str(), "back, cookie sent: false");
        assert_eq!(visit.hops.len(), 2);
        assert_eq!(browser.cookie("idp.test", "idp"), Some("1"));

        // And the same browser can stop at the redirect, as it does in process.
        let stopped = browser
            .get_until("http://idp.test/login", |next| {
                next.host() == Some("app.test")
            })
            .await
            .unwrap();
        assert_eq!(stopped.redirect_param("code").as_deref(), Some("abc"));
    }

    #[tokio::test]
    async fn a_server_that_is_not_there_is_a_bad_gateway() {
        // Bind and drop a listener to find a port nothing listens on.
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap()
        };
        let mut browser = TestBrowser::new();
        browser.mount_remote("gone.test", closed);

        let visit = browser.get("http://gone.test/").await.unwrap();
        assert_eq!(visit.response.status, http::StatusCode::BAD_GATEWAY);
        assert!(visit.response.body_as_str().contains(&closed.to_string()));
    }
}
