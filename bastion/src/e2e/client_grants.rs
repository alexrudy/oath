//! What a client, acting as itself, may do in another, through the whole application.

use std::time::Duration;

use axum_test::{TestRequest, TestServer};
use base64::Engine as _;
use bastion_api::SubjectAccess;
use bastion_api::client::PeopleClient;
use http::{Method, StatusCode, header};
use secret::Secret;
use serde_json::{Value, json};

use crate::auth::middleware::{LOCAL_AUDIENCE, LOCAL_SUBJECT};
use crate::testing::TestApp;

struct Fixture {
    app: TestApp,
    server: TestServer,
    /// The secret of `registry`, which asks the questions.
    secret: String,
}

impl Fixture {
    /// A client `registry` with a schema, and a confidential client `agent`.
    async fn new() -> Self {
        let app = TestApp::spawn().await;
        let server = TestServer::new(app.router.clone()).expect("test server");
        let secret = app
            .register_client("registry", "registry.example.com", "Registry", true)
            .await
            .expect("a secret");
        app.register_client("agent", "agent.example.com", "Agent", true)
            .await
            .expect("a secret");
        let fx = Self {
            app,
            server,
            secret,
        };
        let set = fx
            .admin(Method::PUT, "/api/clients/registry/grants-schema")
            .await
            .json(&schema(&["pull", "push"]))
            .await;
        assert_eq!(set.status_code(), StatusCode::OK, "{}", set.text());
        fx
    }

    async fn admin(&self, method: Method, path: &str) -> TestRequest {
        let token = self
            .app
            .state
            .token_manager
            .generate_token_pair(
                &self.app.state.db,
                LOCAL_SUBJECT.into(),
                LOCAL_AUDIENCE.into(),
                Some("bastion:admin:clients".parse().expect("scopes")),
            )
            .await
            .expect("token")
            .access_token
            .revealed()
            .to_owned();
        self.server.method(method, path).authorization_bearer(token)
    }

    async fn put(&self, subject: &str, body: &Value) -> StatusCode {
        let path = format!("/api/clients/registry/client-grants/{subject}");
        self.admin(Method::PUT, &path)
            .await
            .json(body)
            .await
            .status_code()
    }

    /// The registry's question, as a service asks it.
    async fn ask(&self, subject: &str) -> SubjectAccess {
        PeopleClient::new(
            self.app.router.clone(),
            "http://localhost/".parse().expect("base URL"),
            "registry",
            Secret::from(self.secret.clone()),
        )
        .caching(Duration::from_secs(60))
        .client_access(subject)
        .await
        .expect("ask")
    }
}

fn schema(actions: &[&str]) -> Value {
    json!({
        "kinds": { "repository": { "pattern": "repository", "actions": actions } },
        "default_kind": "repository",
    })
}

fn grants() -> Value {
    json!({ "grants": [{ "type": "repository", "identifier": "me/*", "actions": ["pull"] }] })
}

#[tokio::test]
async fn a_service_asks_what_a_client_may_do() {
    let fx = Fixture::new().await;
    assert_eq!(fx.put("agent", &grants()).await, StatusCode::OK);

    let access = fx.ask("agent").await;
    assert!(access.active);
    assert_eq!(
        serde_json::to_value(&access.grants).unwrap(),
        grants()["grants"]
    );
    assert_eq!(fx.ask("nobody").await, SubjectAccess::inactive());

    let path = "/api/clients/registry/client-grants/agent";
    let deleted = fx.admin(Method::DELETE, path).await.await;
    assert_eq!(deleted.status_code(), StatusCode::NO_CONTENT);
    assert!(fx.ask("agent").await.grants.is_empty());
    let again = fx.admin(Method::DELETE, path).await.await;
    assert_eq!(again.status_code(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_the_client_itself_may_ask() {
    let fx = Fixture::new().await;
    for (credentials, expected) in [
        (format!("registry:{}", fx.secret), StatusCode::OK),
        ("registry:wrong".to_owned(), StatusCode::UNAUTHORIZED),
    ] {
        let basic = base64::engine::general_purpose::STANDARD.encode(credentials);
        let response = fx
            .server
            .get("/api/clients/registry/clients/agent/grants")
            .add_header(header::AUTHORIZATION, format!("Basic {basic}"))
            .await;
        assert_eq!(response.status_code(), expected);
    }
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("registry:{}", fx.secret));
    let response = fx
        .server
        .get("/api/clients/agent/clients/registry/grants")
        .add_header(header::AUTHORIZATION, format!("Basic {basic}"))
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn what_cannot_be_granted_is_refused() {
    let fx = Fixture::new().await;
    fx.app
        .register_client("browser", "browser.example.com", "Browser", false)
        .await;
    assert_eq!(fx.put("browser", &grants()).await, StatusCode::BAD_REQUEST);
    assert_eq!(fx.put("nobody", &grants()).await, StatusCode::NOT_FOUND);
    let admin = json!({
        "grants": [{ "type": "repository", "identifier": "me/*", "actions": ["admin"] }],
    });
    assert_eq!(fx.put("agent", &admin).await, StatusCode::BAD_REQUEST);

    // Nor may the schema change to one which the record does not fit.
    assert_eq!(fx.put("agent", &grants()).await, StatusCode::OK);
    let narrowed = fx
        .admin(Method::PUT, "/api/clients/registry/grants-schema")
        .await
        .json(&schema(&["push"]))
        .await;
    assert_eq!(narrowed.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn deleting_the_subject_deletes_what_it_held() {
    let fx = Fixture::new().await;
    assert_eq!(fx.put("agent", &grants()).await, StatusCode::OK);
    let deleted = fx.admin(Method::DELETE, "/api/clients/agent").await.await;
    assert!(deleted.status_code().is_success(), "{}", deleted.text());

    // A client made later with the same id starts with nothing.
    fx.app
        .register_client("agent", "agent.example.com", "Agent", true)
        .await;
    assert!(fx.ask("agent").await.grants.is_empty());
}

/// Grants which were given to an id before there was such a client are its own once there is, and
/// do nothing until then.
#[tokio::test]
async fn grants_wait_for_a_client_which_is_made_later() {
    let fx = Fixture::new().await;
    assert_eq!(
        fx.put("later", &grants()).await,
        StatusCode::NOT_FOUND,
        "an administrator sees every client, so this is a mistake"
    );
    let waiting = serde_json::from_value(grants()["grants"].clone()).unwrap();
    fx.app
        .state
        .db
        .client_grants()
        .set("registry", "later", &waiting, "a test")
        .await
        .unwrap();
    assert_eq!(fx.ask("later").await, SubjectAccess::inactive());

    fx.app
        .register_client("later", "later.example.com", "Later", true)
        .await
        .expect("a secret");
    let access = fx.ask("later").await;
    assert!(access.active);
    assert_eq!(access.grants, waiting);
}
