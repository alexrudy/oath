use axum::Json;
use axum::extract::Path;
use axum::extract::rejection::JsonRejection;
use axum::response::IntoResponse as _;
use axum::{extract::State, response::Response};
use http::StatusCode;
use jiff::Timestamp;
use oath_types::token::OAuthErrorCode;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::models::{OAuthClient, TrustedIssuer};
use crate::oauth::flows::UpsertClient;
use crate::views::ClaimRule;
use crate::{auth::access::ClientsAdmin, server::AppState};

use super::{RegisterClientRequest, RegisterClientResponse};

#[derive(Debug, Serialize)]
struct ClientInfo<'a> {
    client_id: &'a str,
    name: &'a str,
    created_at: Timestamp,
}

/// List clients
pub async fn list_clients(State(state): State<AppState>, _: ClientsAdmin) -> Result<Response> {
    let clients = state.db.clients().list().await?;

    let client_infos: Vec<ClientInfo> = clients
        .iter()
        .map(|c| ClientInfo {
            client_id: &c.client_id,
            name: &c.name,
            created_at: c.created_at,
        })
        .collect();

    Ok(Json(client_infos).into_response())
}

#[derive(Debug, Serialize)]
struct PublisherDetail {
    issuer: TrustedIssuer,
    claims: Vec<ClaimRule>,
    scope: String,
    lifetime: u64,
}

#[derive(Debug, Serialize)]
struct ClientDetails<'a> {
    client_id: &'a str,
    name: &'a str,
    created_at: Timestamp,
    trusted_publishers: Vec<PublisherDetail>,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_description: Option<&'static str>,
}

fn error_response(status: StatusCode, error: &'static str, description: &'static str) -> Response {
    let body = ErrorResponse {
        error,
        error_description: Some(description),
    };
    (status, Json(body)).into_response()
}

fn client_not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found", "client not found")
}

/// The request body, or a `400` in the API's JSON error shape if it can't be read.
fn json_body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T> {
    body.map(|Json(body)| body)
        .map_err(|rejection| Error::invalid_request(rejection.body_text()))
}

async fn get_client_or_not_found(
    state: &AppState,
    client_id: &str,
) -> Result<Result<OAuthClient, Response>, Error> {
    match state.oauth_manager.client(&state.db, client_id).await {
        Ok(client) => Ok(Ok(client)),
        Err(Error::OAuth(error)) if matches!(error.kind(), OAuthErrorCode::InvalidClient) => {
            tracing::debug!("Invalid client: {:?}", error.kind());
            Ok(Err(client_not_found()))
        }
        Err(error) => Err(error),
    }
}

pub async fn get_client_details(
    State(state): State<AppState>,
    _: ClientsAdmin,
    Path(client_id): Path<String>,
) -> Result<Response> {
    let client = match get_client_or_not_found(&state, &client_id).await? {
        Ok(client) => client,
        Err(err) => return Ok(err),
    };

    let publishers = state
        .db
        .trusted_publishers()
        .for_client(&client.client_id)
        .await?;

    let pubinfo = publishers
        .into_iter()
        .map(|p| PublisherDetail {
            issuer: p.issuer,
            claims: p
                .claims
                .into_iter()
                .map(|(key, value)| ClaimRule { key, value })
                .collect(),
            scope: p.scopes.to_string(),
            lifetime: p.lifetime.as_secs(),
        })
        .collect::<Vec<PublisherDetail>>();

    Ok((
        StatusCode::OK,
        Json(ClientDetails {
            client_id: &client.client_id,
            name: &client.name,
            created_at: client.created_at,
            trusted_publishers: pubinfo,
        }),
    )
        .into_response())
}

pub async fn delete_client(
    State(state): State<AppState>,
    _: ClientsAdmin,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if state
        .oauth_manager
        .delete_client(&state.db, &client_id)
        .await?
    {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Ok(client_not_found())
    }
}

pub async fn rotate_client_secret(
    State(state): State<AppState>,
    _: ClientsAdmin,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = get_client_or_not_found(&state, &client_id).await? {
        return Ok(response);
    }
    match state
        .oauth_manager
        .rotate_secret(&state.db, &client_id)
        .await?
    {
        Some(secret) => Ok((
            StatusCode::OK,
            Json(RegisterClientResponse {
                client_id,
                client_secret: Some(secret.as_ref().to_string()),
            }),
        )
            .into_response()),
        None => Ok(error_response(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "a public client has no secret",
        )),
    }
}

/// Register an OAuth client (administrators only).
///
/// A client is an identity: users authorize it, publishers mint tokens for it, and
/// it authenticates with its secret. So only an administrator registers one, and an
/// id that is taken is refused, never replaced.
#[tracing::instrument(skip(state, body))]
pub async fn register_client(
    State(state): State<AppState>,
    actor: ClientsAdmin,
    body: Result<Json<RegisterClientRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<RegisterClientResponse>)> {
    let req = json_body(body)?;
    tracing::info!(client_id = %req.client_id, "Registering client {}", req.client_id);
    let secret = state
        .oauth_manager
        .register_client(
            &state.db,
            &req.client_id,
            &req.domain,
            &req.name,
            req.confidential,
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterClientResponse {
            client_id: req.client_id,
            client_secret: secret.map(|s| s.as_ref().to_string()),
        }),
    ))
}

/// The body of `PUT /api/clients/{id}`: the client is named by the path.
#[derive(Debug, Deserialize)]
pub struct PutClientRequest {
    /// Optional, but if given it must agree with the path.
    client_id: Option<String>,
    domain: String,
    name: String,
    #[serde(default)]
    confidential: bool,
}

/// Register the client named by the path, unless it is already registered
/// (administrators only).
///
/// Safe to repeat, so provisioning can be re-run. An existing client is never
/// changed: `200` if its redirect domain and type match, `409` if they don't.
#[tracing::instrument(skip(state, body))]
pub async fn register_client_idempotent(
    State(state): State<AppState>,
    actor: ClientsAdmin,
    Path(client_id): Path<String>,
    body: Result<Json<PutClientRequest>, JsonRejection>,
) -> Result<Response> {
    let req = json_body(body)?;
    if req.client_id.as_ref().is_some_and(|id| *id != client_id) {
        return Err(Error::invalid_request("client_id does not match the path"));
    }

    tracing::info!(%client_id, "Registering client {client_id}");
    let (status, secret) = match state
        .oauth_manager
        .upsert_client(
            &state.db,
            &client_id,
            &req.domain,
            &req.name,
            req.confidential,
        )
        .await?
    {
        UpsertClient::Created(secret) => (StatusCode::CREATED, secret),
        UpsertClient::Exists => (StatusCode::OK, None),
        UpsertClient::Conflict => {
            return Ok(error_response(
                StatusCode::CONFLICT,
                "conflict",
                "the client exists with a different domain or type",
            ));
        }
    };

    Ok((
        status,
        Json(RegisterClientResponse {
            client_id,
            client_secret: secret.map(|s| s.as_ref().to_string()),
        }),
    )
        .into_response())
}

/// The client administration endpoints, held to `reference/API.md`.
///
/// Requests go through the whole router, because the document is about what a
/// caller sees (who is let in, the status, the JSON) and what changed.
#[cfg(test)]
mod tests {
    use axum_test::{TestRequest, TestResponse, TestServer};
    use base64::Engine as _;
    use http::{Method, StatusCode, header};
    use oath_types::ScopeSet;
    use serde_json::{Value, json};

    use crate::auth::middleware::{LOCAL_AUDIENCE, LOCAL_SUBJECT};
    use crate::models::OAuthClient;
    use crate::oauth::testing::publisher;
    use crate::testing::TestApp;

    const DOMAIN: &str = "app.example.com";
    const SCOPE: &str = "bastion:admin:clients";
    const EMAIL: &str = "someone@example.com";
    const PASSWORD: &str = "pw-12345678";

    /// The two paths that register a client.
    const REGISTER: [&str; 2] = ["/api/clients", "/api/client/register"];

    const INSUFFICIENT_SCOPE: &str = r#"Bearer error="insufficient_scope""#;

    struct Fixture {
        app: TestApp,
        server: TestServer,
    }

    impl Fixture {
        async fn new() -> Self {
            let app = TestApp::spawn().await;
            let mut server = TestServer::new(app.router.clone()).expect("test server");
            server.save_cookies();
            Self { app, server }
        }

        /// Sign in to a new account, so that later requests carry its session.
        async fn sign_in(&mut self, admin: bool) {
            self.app.seed_account(EMAIL, PASSWORD, admin).await;
            let cookie = self.app.login(EMAIL, PASSWORD).await;
            self.server.add_cookie(cookie);
        }

        /// An access token signed by Bastion.
        fn token(&self, subject: &str, audience: &str, scope: &str) -> String {
            self.app
                .state
                .token_manager
                .generate_token_pair(
                    subject.into(),
                    audience.into(),
                    Some(scope.parse().expect("valid scope")),
                )
                .expect("sign tokens")
                .access_token
                .revealed()
                .to_owned()
        }

        /// A request from a local script, holding the scope these endpoints need.
        fn script(&self, method: Method, path: &str) -> TestRequest {
            let token = self.token(LOCAL_SUBJECT, LOCAL_AUDIENCE, SCOPE);
            self.server.method(method, path).authorization_bearer(token)
        }

        /// Register a confidential client named after its id, returning its secret.
        async fn confidential(&self, client_id: &str) -> String {
            self.app
                .register_client(client_id, DOMAIN, client_id, true)
                .await
                .expect("confidential clients have a secret")
        }

        /// Register a public client named after its id.
        async fn public(&self, client_id: &str) {
            self.app
                .register_client(client_id, DOMAIN, client_id, false)
                .await;
        }

        async fn stored(&self, client_id: &str) -> Option<OAuthClient> {
            self.app
                .state
                .db
                .clients()
                .get(client_id)
                .await
                .expect("read client")
        }

        async fn store_publisher(&self, client_id: &str) {
            self.app
                .state
                .db
                .trusted_publishers()
                .store(&publisher(client_id))
                .await
                .expect("store publisher");
        }

        /// Whether the server accepts this secret, presented as the client would.
        async fn accepts_secret(&self, client_id: &str, secret: &str) -> bool {
            let basic =
                base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
            let response = self
                .server
                .post("/api/oauth/introspect")
                .add_header(header::AUTHORIZATION, format!("Basic {basic}"))
                .form(&[("token", "any")])
                .await;
            match response.status_code() {
                StatusCode::OK => true,
                StatusCode::UNAUTHORIZED => false,
                other => panic!("introspect answered {other}: {}", response.text()),
            }
        }

        /// Assert that `app` is the only client, with the secret it was given.
        async fn assert_only_app(&self, secret: &str) {
            let clients = self.app.state.db.clients().list().await.expect("list");
            let ids: Vec<&str> = clients.iter().map(|c| c.client_id.as_str()).collect();
            assert_eq!(ids, ["app"]);
            assert!(clients[0].verify_secret(secret), "the secret changed");
        }
    }

    /// A registration, as the body of `POST` and `PUT`.
    fn registration(client_id: &str) -> Value {
        json!({
            "client_id": client_id,
            "name": client_id,
            "domain": DOMAIN,
            "confidential": true,
        })
    }

    /// Assert an error in the documented shape: the status, and JSON naming the
    /// failure in `error`.
    #[track_caller]
    fn assert_error(response: &TestResponse, status: StatusCode) -> Value {
        assert_eq!(response.status_code(), status, "{}", response.text());
        let body: Value = response.json();
        assert!(body["error"].is_string(), "{body}");
        body
    }

    fn challenge(response: &TestResponse) -> Option<String> {
        response
            .maybe_header(header::WWW_AUTHENTICATE)
            .map(|value| value.to_str().expect("ascii challenge").to_owned())
    }

    // ------------------------------------------------------------------------
    // Who may call (API.md, "Authentication" and section 4)
    // ------------------------------------------------------------------------

    /// Every endpoint in this module, with a body if it takes one. Made in this
    /// order against a client named `app`, each succeeds for an administrator.
    fn endpoints() -> [(Method, &'static str, Option<Value>, StatusCode); 7] {
        [
            (Method::GET, "/api/clients", None, StatusCode::OK),
            (
                Method::POST,
                "/api/clients",
                Some(registration("one")),
                StatusCode::CREATED,
            ),
            (
                Method::POST,
                "/api/client/register",
                Some(registration("two")),
                StatusCode::CREATED,
            ),
            (
                Method::PUT,
                "/api/clients/three",
                Some(registration("three")),
                StatusCode::CREATED,
            ),
            (Method::GET, "/api/clients/app", None, StatusCode::OK),
            (
                Method::POST,
                "/api/clients/app/secret",
                None,
                StatusCode::OK,
            ),
            (
                Method::DELETE,
                "/api/clients/app",
                None,
                StatusCode::NO_CONTENT,
            ),
        ]
    }

    /// Assert that every endpoint refuses a request carrying `credential`, and
    /// that nothing changes. The requests are JSON, so that a session is judged
    /// on who it is and not on what it sends.
    async fn assert_all_refused(
        fx: &Fixture,
        status: StatusCode,
        expected_challenge: Option<&str>,
        credential: impl Fn(TestRequest) -> TestRequest,
    ) {
        let secret = fx.confidential("app").await;

        for (method, path, body, _) in endpoints() {
            let request = credential(fx.server.method(method.clone(), path));
            let response = request.json(&body).await;

            assert_eq!(
                response.status_code(),
                status,
                "{method} {path}: {}",
                response.text()
            );
            assert!(
                response.json::<Value>()["error"].is_string(),
                "{method} {path}"
            );
            assert_eq!(
                challenge(&response).as_deref(),
                expected_challenge,
                "{method} {path}"
            );
        }

        fx.assert_only_app(&secret).await;
    }

    #[tokio::test]
    async fn no_credential_is_401() {
        let fx = Fixture::new().await;

        assert_all_refused(&fx, StatusCode::UNAUTHORIZED, Some("Bearer"), |r| r).await;
    }

    #[tokio::test]
    async fn a_bad_bearer_token_is_401_even_beside_an_administrators_session() {
        let mut fx = Fixture::new().await;
        fx.sign_in(true).await;

        assert_all_refused(
            &fx,
            StatusCode::UNAUTHORIZED,
            Some(r#"Bearer error="invalid_token""#),
            |r| r.authorization_bearer("garbage"),
        )
        .await;
    }

    #[tokio::test]
    async fn a_session_that_is_not_an_administrators_is_403() {
        let mut fx = Fixture::new().await;
        fx.sign_in(false).await;

        assert_all_refused(&fx, StatusCode::FORBIDDEN, None, |r| r).await;
    }

    #[tokio::test]
    async fn a_users_token_is_403_whatever_its_scope() {
        let fx = Fixture::new().await;
        // Even an administrator's own token, claiming the scope.
        let admin = fx.app.seed_account(EMAIL, PASSWORD, true).await;
        let token = fx.token(&admin.id.to_string(), "app", SCOPE);

        assert_all_refused(&fx, StatusCode::FORBIDDEN, Some(INSUFFICIENT_SCOPE), |r| {
            r.authorization_bearer(&token)
        })
        .await;
    }

    #[tokio::test]
    async fn a_publishers_token_is_403_whatever_its_scope() {
        let fx = Fixture::new().await;
        let publisher = publisher("app");
        fx.app
            .state
            .db
            .trusted_publishers()
            .store(&publisher)
            .await
            .expect("store publisher");
        let token = fx.token(&publisher.subject(), "app", SCOPE);

        assert_all_refused(&fx, StatusCode::FORBIDDEN, Some(INSUFFICIENT_SCOPE), |r| {
            r.authorization_bearer(&token)
        })
        .await;
    }

    #[tokio::test]
    async fn a_local_token_without_the_clients_scope_is_403() {
        let fx = Fixture::new().await;
        let token = fx.token(LOCAL_SUBJECT, LOCAL_AUDIENCE, "bastion:admin:accounts");

        assert_all_refused(&fx, StatusCode::FORBIDDEN, Some(INSUFFICIENT_SCOPE), |r| {
            r.authorization_bearer(&token)
        })
        .await;
    }

    #[tokio::test]
    async fn a_local_token_with_the_scope_may_call_every_endpoint() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;

        for (method, path, body, status) in endpoints() {
            // A bearer token needs no CSRF token, nor a content type.
            let mut request = fx.script(method.clone(), path);
            if let Some(body) = body {
                request = request.json(&body);
            }
            let response = request.await;

            assert_eq!(
                response.status_code(),
                status,
                "{method} {path}: {}",
                response.text()
            );
        }
    }

    #[tokio::test]
    async fn an_administrators_session_may_call_every_endpoint() {
        let mut fx = Fixture::new().await;
        fx.sign_in(true).await;
        fx.confidential("app").await;

        for (method, path, body, status) in endpoints() {
            let request = fx.server.method(method.clone(), path);
            let response = match body {
                Some(body) => request.json(&body),
                None => request.content_type("application/json"),
            }
            .await;

            assert_eq!(
                response.status_code(),
                status,
                "{method} {path}: {}",
                response.text()
            );
        }
    }

    #[tokio::test]
    async fn a_session_may_only_change_things_with_a_json_content_type() {
        let mut fx = Fixture::new().await;
        fx.sign_in(true).await;
        let secret = fx.confidential("app").await;

        for (method, path, ..) in endpoints() {
            if method == Method::GET {
                continue;
            }

            let form = fx
                .server
                .method(method.clone(), path)
                .form(&[("client_id", "intruder"), ("domain", DOMAIN)])
                .await;
            assert_error(&form, StatusCode::BAD_REQUEST);

            let bare = fx.server.method(method, path).await;
            assert_error(&bare, StatusCode::BAD_REQUEST);
        }

        fx.assert_only_app(&secret).await;
    }

    // ------------------------------------------------------------------------
    // POST /api/clients and POST /api/client/register
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn registering_a_confidential_client_is_201_with_its_secret() {
        let fx = Fixture::new().await;

        for (path, client_id) in REGISTER.into_iter().zip(["one", "two"]) {
            let mut body = registration(client_id);
            body["name"] = "An app".into();
            let response = fx.script(Method::POST, path).json(&body).await;

            assert_eq!(response.status_code(), StatusCode::CREATED, "{path}");
            let body: Value = response.json();
            let secret = body["client_secret"].as_str().expect("a secret");
            assert_eq!(
                body,
                json!({ "client_id": client_id, "client_secret": secret })
            );

            let client = fx.stored(client_id).await.expect("stored");
            assert_eq!(client.name, "An app");
            assert_eq!(client.domain, DOMAIN);
            assert!(fx.accepts_secret(client_id, secret).await, "{path}");
        }
    }

    #[tokio::test]
    async fn a_client_is_public_unless_registered_as_confidential() {
        let fx = Fixture::new().await;

        for (path, client_id) in REGISTER.into_iter().zip(["one", "two"]) {
            let response = fx
                .script(Method::POST, path)
                .json(&json!({ "client_id": client_id, "name": "An app", "domain": DOMAIN }))
                .await;

            assert_eq!(response.status_code(), StatusCode::CREATED, "{path}");
            assert_eq!(response.json::<Value>(), json!({ "client_id": client_id }));
            let client = fx.stored(client_id).await.expect("stored");
            assert!(!client.is_confidential(), "{path}");
        }
    }

    /// `409` is still only proposed here, so today this is a `400`.
    #[tokio::test]
    async fn registering_a_taken_id_is_refused_and_the_client_is_unchanged() {
        let fx = Fixture::new().await;
        let secret = fx.confidential("app").await;

        for path in REGISTER {
            let mut body = registration("app");
            body["domain"] = "evil.example.com".into();
            let response = fx.script(Method::POST, path).json(&body).await;

            let error = assert_error(&response, StatusCode::BAD_REQUEST);
            assert_eq!(error["error"], "invalid_request", "{path}");
            assert!(error.get("client_secret").is_none(), "{path}");
        }

        let client = fx.stored("app").await.expect("stored");
        assert_eq!(client.domain, DOMAIN);
        assert!(client.verify_secret(&secret));
    }

    #[tokio::test]
    async fn ids_in_the_bastion_namespace_are_refused() {
        let fx = Fixture::new().await;
        let id = "bastion:local";

        for (method, path) in [
            (Method::POST, "/api/clients"),
            (Method::POST, "/api/client/register"),
            (Method::PUT, "/api/clients/bastion:local"),
        ] {
            let response = fx
                .script(method.clone(), path)
                .json(&registration(id))
                .await;

            assert_error(&response, StatusCode::BAD_REQUEST);
            assert!(fx.stored(id).await.is_none(), "{method} {path}");
        }
    }

    #[tokio::test]
    async fn a_domain_that_is_not_a_host_is_refused() {
        let fx = Fixture::new().await;
        let mut body = registration("app");
        body["domain"] = "https://app.example.com/callback".into();

        for (method, path) in [
            (Method::POST, "/api/clients"),
            (Method::POST, "/api/client/register"),
            (Method::PUT, "/api/clients/app"),
        ] {
            let response = fx.script(method.clone(), path).json(&body).await;

            assert_error(&response, StatusCode::BAD_REQUEST);
            assert!(fx.stored("app").await.is_none(), "{method} {path}");
        }
    }

    #[tokio::test]
    async fn a_body_missing_a_field_is_a_400_with_a_json_error() {
        let fx = Fixture::new().await;

        let response = fx
            .script(Method::POST, "/api/clients")
            .json(&json!({ "client_id": "app" }))
            .await;

        assert_error(&response, StatusCode::BAD_REQUEST);
    }

    // ------------------------------------------------------------------------
    // PUT /api/clients/{id}
    //
    // `client_id` is optional in the body. The tests that send it, other than
    // the mismatch test, send the path's id.
    // ------------------------------------------------------------------------

    /// The example in section 5, which names the client only in the path.
    #[tokio::test]
    async fn put_accepts_the_documented_body() {
        let fx = Fixture::new().await;

        let response = fx
            .script(Method::PUT, "/api/clients/ott")
            .json(&json!({ "name": "ott", "domain": "127.0.0.1", "confidential": true }))
            .await;

        assert_eq!(
            response.status_code(),
            StatusCode::CREATED,
            "{}",
            response.text()
        );
        let body: Value = response.json();
        assert_eq!(body["client_id"], "ott");
        assert!(body["client_secret"].is_string(), "{body}");
        assert!(fx.stored("ott").await.is_some());
    }

    #[tokio::test]
    async fn put_never_registers_an_id_other_than_the_paths() {
        let fx = Fixture::new().await;

        let response = fx
            .script(Method::PUT, "/api/clients/ott")
            .json(&registration("other"))
            .await;

        assert_error(&response, StatusCode::BAD_REQUEST);
        assert!(fx.stored("ott").await.is_none());
        assert!(
            fx.stored("other").await.is_none(),
            "PUT /api/clients/ott registered `other`"
        );
    }

    #[tokio::test]
    async fn putting_the_same_client_twice_is_201_then_200_without_a_secret() {
        let fx = Fixture::new().await;

        for (client_id, confidential) in [("app", true), ("spa", false)] {
            let path = format!("/api/clients/{client_id}");
            let mut body = registration(client_id);
            body["confidential"] = confidential.into();

            let first = fx.script(Method::PUT, &path).json(&body).await;
            assert_eq!(first.status_code(), StatusCode::CREATED, "{client_id}");
            let secret = first.json::<Value>()["client_secret"]
                .as_str()
                .map(str::to_owned);
            assert_eq!(secret.is_some(), confidential, "{client_id}");
            let created = fx.stored(client_id).await.expect("stored");

            let again = fx.script(Method::PUT, &path).json(&body).await;
            assert_eq!(again.status_code(), StatusCode::OK, "{client_id}");
            assert_eq!(again.json::<Value>(), json!({ "client_id": client_id }));
            let kept = fx.stored(client_id).await.expect("stored");
            assert_eq!(kept.created_at, created.created_at);
            if let Some(secret) = secret {
                assert!(kept.verify_secret(&secret), "the secret changed");
            }
        }
    }

    #[tokio::test]
    async fn put_with_a_different_domain_is_409() {
        let fx = Fixture::new().await;
        let secret = fx.confidential("app").await;
        let mut body = registration("app");
        body["domain"] = "other.example.com".into();

        let response = fx.script(Method::PUT, "/api/clients/app").json(&body).await;

        let client = fx.stored("app").await.expect("stored");
        assert_eq!(client.domain, DOMAIN);
        assert!(client.verify_secret(&secret));
        assert_error(&response, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn put_that_would_make_a_confidential_client_public_is_409() {
        let fx = Fixture::new().await;
        let secret = fx.confidential("app").await;
        let mut body = registration("app");
        body["confidential"] = false.into();

        let response = fx.script(Method::PUT, "/api/clients/app").json(&body).await;

        let client = fx.stored("app").await.expect("stored");
        assert!(client.verify_secret(&secret));
        assert_error(&response, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn put_that_would_make_a_public_client_confidential_is_409() {
        let fx = Fixture::new().await;
        fx.public("app").await;

        let response = fx
            .script(Method::PUT, "/api/clients/app")
            .json(&registration("app"))
            .await;

        assert!(!fx.stored("app").await.expect("stored").is_confidential());
        assert_error(&response, StatusCode::CONFLICT);
    }

    // ------------------------------------------------------------------------
    // GET /api/clients
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn listing_shows_every_client_and_no_secrets() {
        let fx = Fixture::new().await;

        let empty = fx.script(Method::GET, "/api/clients").await;
        assert_eq!(empty.status_code(), StatusCode::OK);
        assert_eq!(empty.json::<Value>(), json!([]));

        fx.confidential("app").await;
        fx.public("spa").await;
        let app = fx.stored("app").await.expect("stored");
        let spa = fx.stored("spa").await.expect("stored");

        let response = fx.script(Method::GET, "/api/clients").await;

        assert_eq!(response.status_code(), StatusCode::OK);
        // The whole body, so that no other field (a secret hash, say) slips in.
        assert_eq!(
            response.json::<Value>(),
            json!([
                { "client_id": "app", "name": "app", "created_at": app.created_at },
                { "client_id": "spa", "name": "spa", "created_at": spa.created_at },
            ])
        );
    }

    // ------------------------------------------------------------------------
    // GET /api/clients/{id}
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn inspecting_a_client_includes_only_its_own_trusted_publishers() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        fx.public("other").await;
        let created_at = fx.stored("app").await.expect("stored").created_at;

        let response = fx.script(Method::GET, "/api/clients/app").await;
        assert_eq!(response.status_code(), StatusCode::OK);
        assert_eq!(
            response.json::<Value>(),
            json!({
                "client_id": "app",
                "name": "app",
                "created_at": created_at,
                "trusted_publishers": [],
            })
        );

        fx.store_publisher("app").await;
        fx.store_publisher("other").await;

        let response = fx.script(Method::GET, "/api/clients/app").await;
        assert_eq!(response.status_code(), StatusCode::OK);
        assert_eq!(
            response.json::<Value>()["trusted_publishers"],
            json!([{
                "issuer": "github",
                "claims": [{ "key": "repository", "value": "me/repo" }],
                "scope": "publish read",
                "lifetime": 600,
            }])
        );
    }

    #[tokio::test]
    async fn inspecting_an_unknown_client_is_404() {
        let fx = Fixture::new().await;

        let response = fx.script(Method::GET, "/api/clients/ghost").await;

        assert_error(&response, StatusCode::NOT_FOUND);
    }

    /// `error` is a code; prose belongs in `error_description`.
    #[tokio::test]
    async fn the_unknown_client_error_is_a_code_not_a_sentence() {
        let fx = Fixture::new().await;

        let response = fx.script(Method::GET, "/api/clients/ghost").await;

        let body: Value = response.json();
        let code = body["error"].as_str().expect("an error");
        assert!(
            code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "not an error code: {code:?}"
        );
    }

    // ------------------------------------------------------------------------
    // DELETE /api/clients/{id}
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn deleting_a_client_removes_it_and_its_publishers() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        fx.confidential("kept").await;
        fx.store_publisher("app").await;

        let response = fx.script(Method::DELETE, "/api/clients/app").await;

        assert_eq!(response.status_code(), StatusCode::NO_CONTENT);
        assert_eq!(response.text(), "");
        assert!(fx.stored("app").await.is_none());
        assert!(fx.stored("kept").await.is_some());
        let publishers = fx.app.state.db.trusted_publishers().for_client("app").await;
        assert!(publishers.expect("list publishers").is_empty());
        let inspect = fx.script(Method::GET, "/api/clients/app").await;
        assert_error(&inspect, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn deleting_a_client_revokes_its_authorizations() {
        let fx = Fixture::new().await;
        let account = fx.app.seed_account(EMAIL, PASSWORD, false).await;
        let authorizations = fx.app.state.db.authorizations();
        for client_id in ["app", "kept"] {
            fx.confidential(client_id).await;
            authorizations
                .grant(account.id, client_id, &ScopeSet::new())
                .await
                .expect("grant");
        }

        let response = fx.script(Method::DELETE, "/api/clients/app").await;

        assert_eq!(response.status_code(), StatusCode::NO_CONTENT);
        let left = authorizations.list(account.id).await.expect("list");
        let left: Vec<&str> = left.iter().map(|a| a.client_id.as_str()).collect();
        assert_eq!(left, ["kept"]);
    }

    #[tokio::test]
    async fn a_deleted_clients_secret_stops_working_at_once() {
        let fx = Fixture::new().await;
        let secret = fx.confidential("app").await;
        // Also puts the client in the server's cache.
        assert!(fx.accepts_secret("app", &secret).await);

        fx.script(Method::DELETE, "/api/clients/app").await;

        assert!(!fx.accepts_secret("app", &secret).await);
    }

    #[tokio::test]
    async fn deleting_an_unknown_client_is_404() {
        let fx = Fixture::new().await;

        let response = fx.script(Method::DELETE, "/api/clients/ghost").await;

        assert_error(&response, StatusCode::NOT_FOUND);
    }

    // ------------------------------------------------------------------------
    // POST /api/clients/{id}/secret
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn rotating_returns_a_new_secret_once() {
        let fx = Fixture::new().await;
        let old = fx.confidential("app").await;

        let response = fx.script(Method::POST, "/api/clients/app/secret").await;

        assert_eq!(response.status_code(), StatusCode::OK);
        let body: Value = response.json();
        let new = body["client_secret"].as_str().expect("a secret");
        assert_eq!(body, json!({ "client_id": "app", "client_secret": new }));
        assert_ne!(new, old);

        let client = fx.stored("app").await.expect("stored");
        assert!(client.verify_secret(new));
        assert!(!client.verify_secret(&old));

        let inspect = fx.script(Method::GET, "/api/clients/app").await;
        assert!(!inspect.text().contains(new), "the secret is shown again");
    }

    #[tokio::test]
    async fn a_rotated_secret_takes_effect_at_once() {
        let fx = Fixture::new().await;
        let old = fx.confidential("app").await;
        assert!(fx.accepts_secret("app", &old).await);

        let response = fx.script(Method::POST, "/api/clients/app/secret").await;
        let body: Value = response.json();
        let new = body["client_secret"].as_str().expect("a secret");

        assert!(
            !fx.accepts_secret("app", &old).await,
            "the old secret still works"
        );
        assert!(
            fx.accepts_secret("app", new).await,
            "the new secret is refused"
        );
    }

    #[tokio::test]
    async fn a_public_client_has_no_secret_to_rotate() {
        let fx = Fixture::new().await;
        fx.public("spa").await;

        let response = fx.script(Method::POST, "/api/clients/spa/secret").await;

        let error = assert_error(&response, StatusCode::BAD_REQUEST);
        assert!(error.get("client_secret").is_none());
        assert!(!fx.stored("spa").await.expect("stored").is_confidential());
    }

    #[tokio::test]
    async fn rotating_an_unknown_clients_secret_is_404() {
        let fx = Fixture::new().await;

        let response = fx.script(Method::POST, "/api/clients/ghost/secret").await;

        assert_error(&response, StatusCode::NOT_FOUND);
    }
}
