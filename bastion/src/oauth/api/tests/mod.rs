//! Requests go through the whole router, because the document is about what a
//! caller sees (who is let in, the status, the JSON) and what changed.

mod access;
mod activity;
mod ceiling;
mod clients;
mod grants;
mod managers;
mod publishers;

use std::time::Duration;

use axum_test::{TestRequest, TestResponse, TestServer};
use base64::Engine as _;
use http::{Method, StatusCode, header};
use oath_testing::jwt::KeySet;
use oath_types::ScopeSet;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::auth::middleware::{LOCAL_AUDIENCE, LOCAL_SUBJECT};
use crate::models::{OAuthClient, TrustedIssuer, TrustedPublisher};
use crate::oauth::testing::{TrustedKeySet as _, publisher};
use crate::testing::TestApp;

const DOMAIN: &str = "app.example.com";
const SCOPE: &str = "bastion:admin:clients";
const EMAIL: &str = "someone@example.com";
const PASSWORD: &str = "pw-12345678";

/// The id of the publisher the shared endpoint tests act on.
const TARGET: &str = "00000000-0000-7000-8000-000000000001";

/// The two paths that register a client.
const REGISTER: [&str; 2] = ["/api/clients", "/api/client/register"];

const INSUFFICIENT_SCOPE: &str = r#"Bearer error="insufficient_scope""#;

struct Fixture {
    app: TestApp,
    server: TestServer,
}

impl Fixture {
    /// A server which trusts GitHub.
    async fn new() -> Self {
        let app = TestApp::builder()
            .trust(KeySet::trusted().jwks())
            .build()
            .await;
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
    async fn token(&self, subject: &str, audience: &str, scope: &str) -> String {
        self.app
            .state
            .token_manager
            .generate_token_pair(
                &self.app.state.db,
                subject.into(),
                audience.into(),
                Some(scope.parse().expect("valid scope")),
            )
            .await
            .expect("sign tokens")
            .access_token
            .revealed()
            .to_owned()
    }

    /// A request from a local script, holding the scope these endpoints need.
    async fn script(&self, method: Method, path: &str) -> TestRequest {
        let token = self.token(LOCAL_SUBJECT, LOCAL_AUDIENCE, SCOPE).await;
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

    async fn publishers(&self, client_id: &str) -> Vec<TrustedPublisher> {
        self.app
            .state
            .db
            .trusted_publishers()
            .for_client(client_id)
            .await
            .expect("list publishers")
    }

    /// Store a publisher for `client_id` with the id [`TARGET`].
    async fn store_target(&self, client_id: &str) {
        let mut target = publisher(client_id);
        target.id = TARGET.parse().expect("valid id");
        self.app
            .state
            .db
            .trusted_publishers()
            .store(&target)
            .await
            .expect("store publisher");
    }

    async fn target(&self) -> Option<TrustedPublisher> {
        self.app
            .state
            .db
            .trusted_publishers()
            .get(TARGET.parse().expect("valid id"))
            .await
            .expect("read publisher")
    }

    /// Present a CI token to the token endpoint, for the client `app`.
    async fn exchange(&self, subject_token: &str, scope: Option<&str>) -> TestResponse {
        let mut form = vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", subject_token),
            ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
            ("resource", "app"),
        ];
        if let Some(scope) = scope {
            form.push(("scope", scope));
        }
        self.server.post("/api/oauth/token").form(&form).await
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
        assert!(clients[0].verify_secret(secret).await, "the secret changed");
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

/// The body of a request to create a trusted publisher.
fn new_publisher() -> Value {
    json!({
        "issuer": "github",
        "claims": [{ "key": "repository", "value": "me/repo" }],
        "scope": "publish read",
        "lifetime": 600,
    })
}

/// A ceiling that holds the publishers above: GitHub, repositories of `me/`, publish and read.
fn ceiling() -> Value {
    json!({
        "issuers": ["github"],
        "claims": [{ "key": "repository", "prefix": "me/" }],
        "max_lifetime": 600,
        "scopes": "publish read",
    })
}

/// A new publisher which is not the one `store_target` stores: it has other claims.
fn another_publisher() -> Value {
    json!({
        "issuer": "github",
        "claims": [{ "key": "repository", "value": "me/another" }],
        "scope": "publish read",
        "lifetime": 600,
    })
}

/// The body of a request to change a trusted publisher.
fn publisher_change() -> Value {
    json!({
        "claims": [{ "key": "environment", "value": "release" }],
        "scope": "publish",
        "lifetime": 300,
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
