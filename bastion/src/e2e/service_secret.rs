//! A public client's service secret: see `reference/PEOPLE_GRANTS.md`.

use axum::body::Body;
use base64::Engine as _;
use http::{Method, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::auth::middleware::{LOCAL_AUDIENCE, LOCAL_SUBJECT};
use crate::auth::registrar;
use crate::models::{
    AccountId, Ceiling, Namespaces, Operation, Operations, RegisteredVia, Registrar, RegistrarId,
};
use crate::testing::TestApp;

const PATH: &str = "/api/clients/app/service-secret";

struct Fixture {
    app: TestApp,
    admin: String,
    account: AccountId,
}

impl Fixture {
    /// A public client `app`, and an account.
    async fn new() -> Self {
        let app = TestApp::builder().build().await;
        app.register_client("app", "app.example.com", "app", false)
            .await;
        let account = app
            .seed_account("a@example.com", "pw-12345678", false)
            .await
            .id;
        let admin = app
            .state
            .token_manager
            .generate_token_pair(
                &app.state.db,
                LOCAL_SUBJECT.into(),
                LOCAL_AUDIENCE.into(),
                Some("bastion:admin:clients".parse().unwrap()),
            )
            .await
            .unwrap()
            .access_token
            .revealed()
            .to_owned();
        Self {
            app,
            admin,
            account,
        }
    }

    async fn send(&self, request: http::request::Builder, body: Body) -> (StatusCode, Value) {
        let response = self
            .app
            .router
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// A request with a bearer credential, in the namespace `ns` for a registrar.
    async fn bearer(&self, token: &str, method: Method, path: &str) -> (StatusCode, Value) {
        let request = http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("bastion-namespace", "ns");
        self.send(request, Body::empty()).await
    }

    async fn admin(&self, method: Method, path: &str) -> (StatusCode, Value) {
        self.bearer(&self.admin, method, path).await
    }

    /// Make a service secret as an administrator.
    async fn secret(&self) -> String {
        let (status, body) = self.admin(Method::POST, PATH).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["service_secret"].as_str().unwrap().to_owned()
    }

    fn basic(client: &str, secret: &str) -> String {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{client}:{secret}"));
        format!("Basic {encoded}")
    }

    /// The service's question about the account.
    async fn ask(&self, client: &str, secret: &str) -> StatusCode {
        let request = http::Request::builder()
            .uri(format!(
                "/api/clients/{client}/accounts/{}/grants",
                self.account
            ))
            .header(header::AUTHORIZATION, Self::basic(client, secret));
        self.send(request, Body::empty()).await.0
    }

    /// A form post to an OAuth endpoint, with the secret by HTTP Basic.
    async fn oauth(&self, path: &str, secret: &str, form: &str) -> StatusCode {
        let request = http::Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, Self::basic("app", secret));
        self.send(request, Body::from(form.to_owned())).await.0
    }
}

#[tokio::test]
async fn a_public_client_asks_with_its_service_secret() {
    let fx = Fixture::new().await;
    assert_eq!(fx.ask("app", "guess").await, StatusCode::UNAUTHORIZED);

    let first = fx.secret().await;
    assert_eq!(fx.ask("app", &first).await, StatusCode::OK);
    assert_eq!(fx.ask("app", "guess").await, StatusCode::UNAUTHORIZED);

    let (_, details) = fx.admin(Method::GET, "/api/clients/app").await;
    assert_eq!(details["confidential"], json!(false));
    assert!(details["service_secret_set_at"].is_string(), "{details}");

    // Rotating ends the old one at once.
    let second = fx.secret().await;
    assert_eq!(fx.ask("app", &first).await, StatusCode::UNAUTHORIZED);
    assert_eq!(fx.ask("app", &second).await, StatusCode::OK);

    let (status, _) = fx.admin(Method::DELETE, PATH).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(fx.ask("app", &second).await, StatusCode::UNAUTHORIZED);
    let (status, _) = fx.admin(Method::DELETE, PATH).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_service_secret_asks_only_about_its_own_client() {
    let fx = Fixture::new().await;
    fx.app
        .register_client("other", "app.example.com", "other", false)
        .await;
    let secret = fx.secret().await;

    let request = http::Request::builder()
        .uri(format!("/api/clients/other/accounts/{}/grants", fx.account))
        .header(header::AUTHORIZATION, Fixture::basic("app", &secret));
    assert_eq!(
        fx.send(request, Body::empty()).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_service_secret_is_not_client_authentication() {
    let fx = Fixture::new().await;
    let secret = fx.secret().await;

    let status = fx
        .oauth("/api/oauth/introspect", &secret, "token=anything")
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let status = fx
        .oauth("/api/oauth/token", &secret, "grant_type=client_credentials")
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn only_a_public_client_an_administrator_provisioned_may_have_one() {
    let fx = Fixture::new().await;
    fx.app
        .register_client("web", "app.example.com", "web", true)
        .await;
    let (status, _) = fx
        .admin(Method::POST, "/api/clients/web/service-secret")
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut dynamic = fx.app.state.db.clients().get("app").await.unwrap().unwrap();
    dynamic.registered_via = RegisteredVia::Dynamic;
    fx.app.state.db.clients().save(&dynamic).await.unwrap();
    let (status, _) = fx.admin(Method::POST, PATH).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn enabling_a_client_rotates_its_service_secret() {
    let fx = Fixture::new().await;
    let secret = fx.secret().await;
    let manager = &fx.app.state.oauth_manager;

    let kept = manager
        .enable_client(&fx.app.state.db, "app", true)
        .await
        .unwrap()
        .unwrap();
    assert!(kept.is_none());
    assert_eq!(fx.ask("app", &secret).await, StatusCode::OK);

    let new = manager
        .enable_client(&fx.app.state.db, "app", false)
        .await
        .unwrap()
        .unwrap()
        .expect("a new service secret");
    assert_eq!(fx.ask("app", &secret).await, StatusCode::UNAUTHORIZED);
    assert_eq!(fx.ask("app", new.as_ref()).await, StatusCode::OK);
}

/// A registrar for the namespace `ns`, which may make public clients.
async fn registrar_token(
    app: &TestApp,
    name: &str,
    operations: &[Operation],
    service_secret: bool,
) -> String {
    let registrar = Registrar {
        id: RegistrarId::generate(),
        name: name.into(),
        namespaces: "ns".parse::<Namespaces>().unwrap(),
        ceiling: Ceiling {
            redirect_hosts: vec!["app.example.com".into()],
            public: true,
            service_secret,
            ..Ceiling::default()
        },
        operations: Operations::new(operations.iter().copied()),
        created_at: app.state.db.clock().now(),
        expires_at: None,
        revoked_at: None,
    };
    assert!(app.state.db.registrars().create(&registrar).await.unwrap());
    let (_, secret) = registrar::issue(&app.state.db, &registrar, "initial", None)
        .await
        .unwrap();
    secret.revealed().to_owned()
}

#[tokio::test]
async fn a_registrar_needs_its_ceiling_and_rotate_secret_to_replace_one() {
    let fx = Fixture::new().await;
    let without = registrar_token(&fx.app, "without", &Operation::ALL, false).await;
    let register_only = registrar_token(&fx.app, "register", &[], true).await;
    let rotates = registrar_token(&fx.app, "rotates", &[Operation::RotateSecret], true).await;

    let request = http::Request::builder()
        .method(Method::PUT)
        .uri("/api/clients/ns.app")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {register_only}"))
        .header("bastion-namespace", "ns");
    let body = json!({ "name": "App", "domains": ["app.example.com"] });
    let (status, body) = fx.send(request, Body::from(body.to_string())).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let path = "/api/clients/ns.app/service-secret";
    let (status, _) = fx.bearer(&without, Method::POST, path).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The first is made with `register` alone.
    let (status, body) = fx.bearer(&register_only, Method::POST, path).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = fx.bearer(&register_only, Method::POST, path).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = fx.bearer(&register_only, Method::DELETE, path).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = fx.bearer(&rotates, Method::POST, path).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = fx.bearer(&rotates, Method::DELETE, path).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}
