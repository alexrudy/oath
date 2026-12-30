//! A client of the `tailscaled` LocalAPI, for the one question we ask it.
//!
//! The LocalAPI is HTTP, over a unix socket or (for the macOS apps) a port of `127.0.0.1`
//! with a token, which only the local machine can reach. It expects a `Host` of
//! `local-tailscaled.sock`, and no `Origin` or `Referer`, whatever the transport.

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt as _, Limited};
use hyperdriver::Body;
use hyperdriver::client::SharedClientService;
use hyperdriver::client::conn::transport::unix::StaticAddressUnixTransport;
use hyperdriver::stream::unix::UnixStream;

use super::macos::{Credentials, Discovery, NotFound};
use super::whois::{Identity, Refused, WhoIsResponse};
use crate::Transport;

/// The `Host` that LocalAPI accepts.
const HOST: &str = "local-tailscaled.sock";

/// A `whois` answer is small. Refuse one that is not.
const MAX_BODY: usize = 64 * 1024;

/// How long `tailscaled` has to answer. It answers from memory.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Why the LocalAPI did not give us a person.
#[derive(Debug, thiserror::Error)]
pub enum LocalApiError {
    /// `tailscaled` could not be reached, or did not answer in time. That is the operator's
    /// problem, and is not the same as the address being nobody's.
    #[error("tailscaled is unavailable: {0}")]
    Unavailable(String),

    /// `tailscaled` did not accept our credentials.
    #[error("tailscaled refused our credentials ({0})")]
    Unauthorized(StatusCode),

    /// `tailscaled` does not know the address: it is not a tailnet address.
    #[error("tailscaled knows nothing of {0}")]
    Unknown(IpAddr),

    /// `tailscaled` refused the request, or answered something we cannot read.
    #[error("tailscaled answered {0}")]
    Unexpected(String),

    /// A person we do not accept.
    #[error(transparent)]
    Refused(#[from] Refused),
}

/// The part of `GET /localapi/v0/status` we read.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Status {
    /// This machine's addresses on the tailnet. `null` while it is not on one.
    #[serde(default, rename = "TailscaleIPs")]
    tailscale_ips: Option<Vec<IpAddr>>,
}

/// Where requests go.
#[derive(Clone)]
enum Target {
    /// A unix socket, which the transport of the client already knows.
    Socket,

    /// A macOS app: a port and a token, which change when the app restarts.
    App(Arc<App>),
}

struct App {
    discovery: Discovery,
    /// What was found last. Looked up again when it stops working.
    credentials: Mutex<Option<Credentials>>,
}

/// A connection to the LocalAPI.
#[derive(Clone)]
pub struct LocalApi {
    client: SharedClientService<Body, Body>,
    target: Target,
}

impl std::fmt::Debug for LocalApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalApi").finish_non_exhaustive()
    }
}

impl LocalApi {
    /// The LocalAPI reached by `transport`. `socket` is for [`Transport::Socket`].
    pub fn new(transport: Transport, socket: &Path) -> Self {
        match transport {
            Transport::Socket => Self::unix(socket),
            Transport::Macos => Self::app(Discovery::default()),
        }
    }

    /// The LocalAPI at a unix socket.
    pub fn unix(socket: &Path) -> Self {
        oath_tls::install_default_provider();
        let client = hyperdriver::Client::builder()
            .with_transport(StaticAddressUnixTransport::<UnixStream>::new(socket))
            .with_auto_http()
            .build_service();
        Self {
            client,
            target: Target::Socket,
        }
    }

    fn app(discovery: Discovery) -> Self {
        oath_tls::install_default_provider();
        Self {
            client: hyperdriver::Client::build_tcp_http().build_service(),
            target: Target::App(Arc::new(App {
                discovery,
                credentials: Mutex::new(None),
            })),
        }
    }

    /// The person at a tailnet address.
    #[tracing::instrument(skip_all)]
    pub async fn who_is(&self, address: IpAddr) -> Result<Identity, LocalApiError> {
        let (status, body) = self
            .get(&format!("/localapi/v0/whois?addr={address}"))
            .await?;
        match status {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Err(LocalApiError::Unknown(address)),
            status => return Err(LocalApiError::Unexpected(status.to_string())),
        }

        let response: WhoIsResponse = serde_json::from_slice(&body)
            .map_err(|error| LocalApiError::Unexpected(format!("an unreadable body: {error}")))?;
        Ok(response.identity()?)
    }

    /// This machine's own tailnet address, which `whois` answers for like any other: with
    /// the node, and the person who owns it.
    ///
    /// It is asked for each time, since it changes when the machine joins another tailnet.
    #[tracing::instrument(skip_all)]
    pub async fn self_address(&self) -> Result<IpAddr, LocalApiError> {
        // Without the peers: the answer is a list of every machine on the tailnet otherwise.
        let (status, body) = self.get("/localapi/v0/status?peers=false").await?;
        if status != StatusCode::OK {
            return Err(LocalApiError::Unexpected(status.to_string()));
        }
        let status: Status = serde_json::from_slice(&body)
            .map_err(|error| LocalApiError::Unexpected(format!("an unreadable body: {error}")))?;
        // IPv4 first, as it is what a tailnet is mostly addressed by.
        status
            .tailscale_ips
            .unwrap_or_default()
            .into_iter()
            .min_by_key(|address| address.is_ipv6())
            .ok_or_else(|| LocalApiError::Unavailable("this machine is not on a tailnet".into()))
    }

    /// `GET` a path of the LocalAPI.
    async fn get(&self, path: &str) -> Result<(StatusCode, bytes::Bytes), LocalApiError> {
        let result = self.get_once(path, false).await;
        // An app's port and token change when it restarts: look again, once.
        match (&self.target, &result) {
            (
                Target::App(_),
                Err(LocalApiError::Unavailable(_) | LocalApiError::Unauthorized(_)),
            ) => {
                tracing::debug!("The Tailscale app did not answer; looking for it again");
                self.get_once(path, true).await
            }
            _ => result,
        }
    }

    async fn get_once(
        &self,
        path: &str,
        rediscover: bool,
    ) -> Result<(StatusCode, bytes::Bytes), LocalApiError> {
        let request = Request::builder()
            .method(Method::GET)
            .header(header::HOST, HOST);
        let request = match &self.target {
            Target::Socket => request.uri(format!("http://{HOST}{path}")),
            Target::App(app) => {
                let credentials = app.credentials(rediscover).await?;
                request
                    .uri(format!("http://127.0.0.1:{}{path}", credentials.port))
                    .header(header::AUTHORIZATION, credentials.authorization())
            }
        }
        .body(Body::empty())
        .map_err(|error| LocalApiError::Unexpected(error.to_string()))?;

        let (status, body) = tokio::time::timeout(TIMEOUT, self.send(request))
            .await
            .map_err(|_| LocalApiError::Unavailable("it did not answer in time".into()))??;
        match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                Err(LocalApiError::Unauthorized(status))
            }
            _ => Ok((status, body)),
        }
    }

    async fn send(
        &self,
        request: Request<Body>,
    ) -> Result<(StatusCode, bytes::Bytes), LocalApiError> {
        use tower::ServiceExt as _;

        let response = self
            .client
            .clone()
            .oneshot(request)
            .await
            .map_err(|error| LocalApiError::Unavailable(error.to_string()))?;
        let status = response.status();
        let body = Limited::new(response.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|error| LocalApiError::Unexpected(format!("the body: {error}")))?
            .to_bytes();
        Ok((status, body))
    }
}

impl App {
    /// The port and token to use: what was found before, unless `rediscover`.
    async fn credentials(&self, rediscover: bool) -> Result<Credentials, LocalApiError> {
        if !rediscover && let Some(found) = self.credentials.lock().expect("not poisoned").clone() {
            return Ok(found);
        }
        let found = self
            .discovery
            .find()
            .await
            .map_err(|error: NotFound| LocalApiError::Unavailable(error.to_string()))?;
        *self.credentials.lock().expect("not poisoned") = Some(found.clone());
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::extract::Query;
    use axum::http::HeaderMap;
    use axum::response::IntoResponse as _;
    use axum::routing::get;
    use serde_json::json;
    use tokio::net::UnixListener;

    use super::*;

    const ALICE: &str = "100.64.0.1";

    /// The LocalAPI as `tailscaled` serves it: it knows `ALICE`, and a tagged server at
    /// `100.64.0.2`, and insists on the host LocalAPI does.
    fn whois() -> Router {
        Router::new()
            .route(
                "/localapi/v0/status",
                get(|| async {
                    // The IPv6 address first: this is the machine's, and IPv4 is what we use.
                    axum::Json(json!({ "TailscaleIPs": ["fd7a:115c:a1e0::1", ALICE] }))
                }),
            )
            .route(
            "/localapi/v0/whois",
            get(
                |headers: HeaderMap,
                 Query(query): Query<std::collections::HashMap<String, String>>| async move {
                    if headers.get(header::HOST).map(|h| h.as_bytes()) != Some(HOST.as_bytes())
                        || headers.contains_key(header::ORIGIN)
                        || headers.contains_key(header::REFERER)
                    {
                        return (StatusCode::FORBIDDEN, "invalid localapi request").into_response();
                    }
                    let tags = match query.get("addr").map(String::as_str) {
                        Some(ALICE) => json!([]),
                        Some("100.64.0.2") => json!(["tag:server"]),
                        Some("100.64.0.3") => return "not json".into_response(),
                        _ => {
                            return (StatusCode::NOT_FOUND, "no match for IP:port").into_response();
                        }
                    };
                    axum::Json(json!({
                        "Node": {
                            "StableID": "nLaptop1CNTRL",
                            "Name": "laptop.example.ts.net.",
                            "ComputedName": "laptop",
                            "Tags": tags,
                        },
                        "UserProfile": {
                            "ID": 42,
                            "LoginName": "alice@example.com",
                            "DisplayName": "Alice",
                        },
                    }))
                    .into_response()
                },
            ),
        )
    }

    async fn serve(dir: &Path) -> LocalApi {
        let path = dir.join("tailscaled.sock");
        let listener = UnixListener::bind(&path).unwrap();
        tokio::spawn(async move { axum::serve(listener, whois()).await });
        LocalApi::unix(&path)
    }

    #[tokio::test]
    async fn a_tailnet_address_is_a_person() {
        let dir = tempfile::tempdir().unwrap();
        let api = serve(dir.path()).await;

        let identity = api.who_is(ALICE.parse().unwrap()).await.unwrap();

        assert_eq!(identity.user, 42);
        assert_eq!(identity.tailnet, "example.ts.net");
        assert_eq!(identity.login_name, "alice@example.com");
    }

    #[tokio::test]
    async fn other_addresses_and_nodes_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let api = serve(dir.path()).await;

        assert!(matches!(
            api.who_is("203.0.113.5".parse().unwrap()).await,
            Err(LocalApiError::Unknown(_))
        ));
        assert!(matches!(
            api.who_is("100.64.0.2".parse().unwrap()).await,
            Err(LocalApiError::Refused(Refused::Tagged))
        ));
    }

    #[tokio::test]
    async fn an_unreadable_answer_is_not_a_person() {
        let dir = tempfile::tempdir().unwrap();
        let api = serve(dir.path()).await;

        assert!(matches!(
            api.who_is("100.64.0.3".parse().unwrap()).await,
            Err(LocalApiError::Unexpected(_))
        ));
    }

    #[tokio::test]
    async fn a_missing_daemon_is_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let api = LocalApi::unix(&dir.path().join("nothing.sock"));

        assert!(matches!(
            api.who_is(ALICE.parse().unwrap()).await,
            Err(LocalApiError::Unavailable(_))
        ));
    }

    /// An app's LocalAPI: a port of `127.0.0.1` that wants a token, which is read through
    /// `token` so that a test can change it as a restarted app would.
    async fn serve_app(token: Arc<Mutex<String>>) -> (u16, tokio::task::JoinHandle<()>) {
        use axum::extract::Request;
        use axum::middleware::{self, Next};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = whois().layer(middleware::from_fn(move |request: Request, next: Next| {
            let token = token.clone();
            async move {
                let expected = Credentials::new(0, token.lock().unwrap().clone()).authorization();
                match request.headers().get(header::AUTHORIZATION) {
                    Some(given) if given.as_bytes() == expected.as_bytes() => {
                        next.run(request).await
                    }
                    Some(_) => (StatusCode::FORBIDDEN, "bad password").into_response(),
                    None => (StatusCode::UNAUTHORIZED, "auth required").into_response(),
                }
            }
        }));
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (port, task)
    }

    /// What the standalone app writes for `port` and `token`.
    fn write_app_files(dir: &Path, port: u16, token: &str) {
        let _ = std::fs::remove_file(dir.join("ipnport"));
        std::os::unix::fs::symlink(port.to_string(), dir.join("ipnport")).unwrap();
        std::fs::write(dir.join(format!("sameuserproof-{port}")), token).unwrap();
    }

    #[tokio::test]
    async fn an_app_is_found_by_its_files_and_asked_with_its_token() {
        let dir = tempfile::tempdir().unwrap();
        let token = Arc::new(Mutex::new("feedface".to_owned()));
        let (port, _server) = serve_app(token).await;
        write_app_files(dir.path(), port, "feedface");
        let api = LocalApi::app(Discovery::in_directory(dir.path()));

        let identity = api.who_is(ALICE.parse().unwrap()).await.unwrap();

        assert_eq!(identity.user, 42);
    }

    #[tokio::test]
    async fn an_app_which_restarted_is_found_again() {
        let dir = tempfile::tempdir().unwrap();
        let token = Arc::new(Mutex::new("feedface".to_owned()));
        let (port, _server) = serve_app(token.clone()).await;
        write_app_files(dir.path(), port, "feedface");
        let api = LocalApi::app(Discovery::in_directory(dir.path()));
        api.who_is(ALICE.parse().unwrap()).await.unwrap();

        // A new token, as a restarted app has, on a new port.
        *token.lock().unwrap() = "0badc0de".to_owned();
        let (port, _restarted) = serve_app(token).await;
        write_app_files(dir.path(), port, "0badc0de");

        let identity = api.who_is(ALICE.parse().unwrap()).await.unwrap();
        assert_eq!(identity.user, 42);
    }

    #[tokio::test]
    async fn an_app_which_refuses_our_token_is_asked_once_more_and_then_refused() {
        let dir = tempfile::tempdir().unwrap();
        let token = Arc::new(Mutex::new("feedface".to_owned()));
        let (port, _server) = serve_app(token).await;
        write_app_files(dir.path(), port, "wrong");
        let api = LocalApi::app(Discovery::in_directory(dir.path()));

        let error = api.who_is(ALICE.parse().unwrap()).await.unwrap_err();

        assert!(matches!(error, LocalApiError::Unauthorized(_)), "{error}");
        assert!(!error.to_string().contains("wrong"));
    }

    #[tokio::test]
    async fn no_app_is_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        let api = LocalApi::app(Discovery::in_directory(dir.path()));

        let error = api.who_is(ALICE.parse().unwrap()).await.unwrap_err();

        assert!(matches!(error, LocalApiError::Unavailable(_)), "{error}");
        assert!(error.to_string().contains("Standalone app"), "{error}");
    }

    #[tokio::test]
    async fn this_machines_address_is_its_ipv4_tailnet_address() {
        let dir = tempfile::tempdir().unwrap();
        let api = serve(dir.path()).await;

        assert_eq!(
            api.self_address().await.unwrap(),
            ALICE.parse::<IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn a_machine_not_on_a_tailnet_has_no_address() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tailscaled.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let app = Router::new().route(
            "/localapi/v0/status",
            get(|| async { axum::Json(json!({ "TailscaleIPs": null })) }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await });

        let error = LocalApi::unix(&path).self_address().await.unwrap_err();

        assert!(matches!(error, LocalApiError::Unavailable(_)), "{error}");
    }
}
