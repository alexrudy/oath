//! A client of the `tailscaled` LocalAPI, for the one question we ask it.
//!
//! The LocalAPI is HTTP over a unix socket, which only the local machine can reach. It
//! expects a `Host` of `local-tailscaled.sock`, and no `Origin` or `Referer`, whatever the
//! transport.

use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt as _, Limited};
use hyperdriver::Body;
use hyperdriver::client::SharedClientService;
use hyperdriver::client::conn::transport::unix::StaticAddressUnixTransport;
use hyperdriver::stream::unix::UnixStream;

use super::whois::{Identity, Refused, WhoIsResponse};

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

/// A connection to the LocalAPI.
#[derive(Clone)]
pub struct LocalApi {
    client: SharedClientService<Body, Body>,
}

impl std::fmt::Debug for LocalApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalApi").finish_non_exhaustive()
    }
}

impl LocalApi {
    /// The LocalAPI at a unix socket.
    pub fn unix(socket: &Path) -> Self {
        let client = hyperdriver::Client::builder()
            .with_transport(StaticAddressUnixTransport::<UnixStream>::new(socket))
            .with_auto_http()
            .build_service();
        Self { client }
    }

    /// The person at a tailnet address.
    #[tracing::instrument(skip(self))]
    pub async fn who_is(&self, address: IpAddr) -> Result<Identity, LocalApiError> {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("http://{HOST}/localapi/v0/whois?addr={address}"))
            .header(header::HOST, HOST)
            .body(Body::empty())
            .map_err(|error| LocalApiError::Unexpected(error.to_string()))?;

        let (status, body) = tokio::time::timeout(TIMEOUT, self.send(request))
            .await
            .map_err(|_| LocalApiError::Unavailable("it did not answer in time".into()))??;

        match status {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Err(LocalApiError::Unknown(address)),
            status => return Err(LocalApiError::Unexpected(status.to_string())),
        }

        let response: WhoIsResponse = serde_json::from_slice(&body)
            .map_err(|error| LocalApiError::Unexpected(format!("an unreadable body: {error}")))?;
        Ok(response.identity()?)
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

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::extract::Query;
    use axum::http::HeaderMap;
    use axum::response::IntoResponse as _;
    use axum::routing::get;
    use serde_json::json;
    use tokio::net::UnixListener;

    use super::*;

    const ALICE: &str = "100.64.0.1";

    /// A LocalAPI that knows `ALICE`, and a tagged server at `100.64.0.2`, and insists on
    /// the host LocalAPI does.
    async fn serve(dir: &Path) -> LocalApi {
        let path = dir.join("tailscaled.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let app = Router::new().route(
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
        );
        tokio::spawn(async move { axum::serve(listener, app).await });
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
}
