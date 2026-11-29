//! End-to-end tests for bearer-token authentication: the `Authenticated`,
//! `AuthenticatedActor` and `AuthenticatedUser` extractors, and the endpoints
//! (`userinfo`, `introspect`) that use them.
//!
//! The extractors are exercised on probe routes mounted beside the real
//! application, so each is tried against every kind of caller.

use axum::{Json, Router, http::StatusCode, routing::get};
use axum_test::TestServer;
use oath_testing::jwt::KeySet;
use oath_types::token::{AccessToken, TokenSet};
use oath_types::{Scope, ScopeSet};
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::auth::middleware::{Authenticated, AuthenticatedActor, AuthenticatedUser, SessionUser};
use crate::models::AccountStatus;
use crate::oauth::testing::{TrustedKeySet as _, publisher};
use crate::server::{AppState, create_router, render_errors};

use super::support::TestApp;

const PASSWORD: &str = "pw-12345678";

async fn whoami(who: Authenticated) -> Json<Value> {
    Json(match who {
        Authenticated::User(user) => json!({ "kind": "session", "account": user.id }),
        Authenticated::Actor(actor) => json!({
            "kind": "actor",
            "id": actor.id,
            "account": actor.account,
            "actor": actor.kind,
            "scope": actor.scope.to_string(),
            "audience": actor.audience,
        }),
    })
}

async fn actor_only(actor: AuthenticatedActor) -> Json<Value> {
    Json(json!({ "account": actor.account }))
}

async fn email(actor: AuthenticatedActor) -> Result<Json<Value>, crate::error::Error> {
    actor.require_scope(&Scope::EMAIL)?;
    Ok(Json(json!({ "emailed": true })))
}

async fn user_only(user: AuthenticatedUser) -> Json<Value> {
    Json(json!({ "account": user.id }))
}

async fn maybe(who: Option<Authenticated>) -> Json<Value> {
    Json(json!({ "known": who.is_some() }))
}

async fn maybe_actor(actor: Option<AuthenticatedActor>) -> Json<Value> {
    Json(json!({ "known": actor.is_some() }))
}

async fn session_only(SessionUser(user): SessionUser) -> Json<Value> {
    Json(json!({ "account": user.id }))
}

fn probes(state: AppState) -> Router {
    Router::new()
        .route("/api/probe/whoami", get(whoami))
        .route("/api/probe/actor", get(actor_only))
        .route("/api/probe/email", get(email))
        .route("/api/probe/user", get(user_only))
        .route("/api/probe/session", get(session_only))
        .route("/api/probe/maybe", get(maybe))
        .route("/api/probe/maybe-actor", get(maybe_actor))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            render_errors,
        ))
        .with_state(state)
}

/// The real application plus the probe routes, with cookies kept between requests.
struct Fixture {
    app: TestApp,
    server: TestServer,
}

impl Fixture {
    async fn new() -> Self {
        Self::trusting(None).await
    }

    async fn trusting(issuer: Option<&KeySet>) -> Self {
        let app = TestApp::spawn_trusting(issuer).await;
        let router = create_router(app.state.clone()).merge(probes(app.state.clone()));
        let mut server = TestServer::new(router).expect("build test server");
        server.save_cookies();
        Self { app, server }
    }

    /// An access token for `account`, as an OAuth client would hold.
    fn access_token(&self, account: Uuid, scope: Option<&str>) -> AccessToken {
        self.token_pair(account, scope).access_token
    }

    fn token_pair(&self, account: Uuid, scope: Option<&str>) -> TokenSet {
        self.app
            .state
            .token_manager
            .generate_token_pair(
                account.to_string(),
                "web-app".into(),
                scope.map(|s| s.parse().unwrap()),
            )
            .expect("generate tokens")
    }

    async fn login(&self, email: &str) {
        let login = self.server.post("/login").form(&Login {
            email,
            password: PASSWORD,
            via: "password",
            csrf: &self.app.csrf(),
        });
        assert!(login.await.status_code().is_redirection());
    }

    /// Register a confidential client, returning its secret.
    async fn client(&self, client_id: &str) -> String {
        self.app
            .register_client(client_id, "app.example.com", client_id, true)
            .await
            .expect("confidential clients have a secret")
    }

    /// A token minted for a trusted publisher of `client_id`, which is
    /// registered if it is not already.
    async fn publisher_token(&self, issuer: &KeySet, client_id: &str, scope: ScopeSet) -> String {
        if self
            .app
            .state
            .db
            .clients()
            .get(client_id)
            .await
            .unwrap()
            .is_none()
        {
            self.client(client_id).await;
        }
        let mut publisher = publisher(client_id);
        publisher.scopes = scope;
        self.app
            .state
            .db
            .trusted_publishers()
            .store(&publisher)
            .await
            .unwrap();

        let subject = issuer.token("http://localhost", &Uuid::now_v7().to_string());
        let response = self
            .server
            .post("/api/oauth/token")
            .form(&Exchange {
                grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
                subject_token: &subject,
                subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
                resource: client_id,
            })
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "{}",
            response.text()
        );
        response.json::<Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

/// HTTP Basic credentials for a client.
fn basic(client_id: &str, secret: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"))
    )
}

#[derive(Serialize)]
struct Login<'a> {
    email: &'a str,
    password: &'a str,
    via: &'a str,
    csrf: &'a str,
}

#[derive(Serialize)]
struct Exchange<'a> {
    grant_type: &'a str,
    subject_token: &'a str,
    subject_token_type: &'a str,
    resource: &'a str,
}

fn challenge(response: &axum_test::TestResponse) -> String {
    response
        .header(axum::http::header::WWW_AUTHENTICATE)
        .to_str()
        .unwrap()
        .to_owned()
}

// ----------------------------------------------------------------------------
// AuthenticatedActor
// ----------------------------------------------------------------------------

#[tokio::test]
async fn a_user_token_makes_an_actor_for_that_user() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;
    let token = fx.access_token(account.id, Some("openid email"));

    let response = fx
        .server
        .get("/api/probe/whoami")
        .authorization_bearer(token.revealed())
        .await;

    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>(),
        json!({
            "kind": "actor",
            "id": account.id,
            "account": account.id,
            "actor": "User",
            "scope": "openid email",
            "audience": "web-app",
        })
    );
}

#[tokio::test]
async fn a_publisher_token_makes_an_actor_for_its_client_and_no_account() {
    let issuer = KeySet::trusted();
    let fx = Fixture::trusting(Some(issuer)).await;
    let token = fx
        .publisher_token(issuer, "pkg", "publish read".parse().unwrap())
        .await;

    let response = fx
        .server
        .get("/api/probe/whoami")
        .authorization_bearer(token)
        .await;

    assert_eq!(response.status_code(), StatusCode::OK);
    let body: Value = response.json();
    assert_eq!(body["actor"], "Publisher");
    assert_eq!(
        body["account"],
        Value::Null,
        "a workload acts for no account"
    );
    assert_eq!(body["audience"], "pkg");
    assert_eq!(body["scope"], "publish read");
}

#[tokio::test]
async fn an_actor_needs_a_valid_bearer_token() {
    let fx = Fixture::new().await;

    let response = fx.server.get("/api/probe/actor").await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&response), "Bearer");

    for token in ["garbage", "a.b.c", "not even a jwt"] {
        let response = fx
            .server
            .get("/api/probe/actor")
            .authorization_bearer(token)
            .await;
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED, "{token}");
        assert_eq!(challenge(&response), r#"Bearer error="invalid_token""#);
    }
}

#[tokio::test]
async fn the_bearer_scheme_is_case_insensitive_and_other_schemes_are_not_bearer() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;
    let token = fx.access_token(account.id, None);

    let lowercase = fx
        .server
        .get("/api/probe/actor")
        .add_header("authorization", format!("bearer {}", token.revealed()))
        .await;
    assert_eq!(lowercase.status_code(), StatusCode::OK);

    let basic = fx
        .server
        .get("/api/probe/actor")
        .add_header("authorization", format!("Basic {}", token.revealed()))
        .await;
    assert_eq!(basic.status_code(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&basic), "Bearer", "no bearer token was presented");

    for empty in ["Bearer", "Bearer ", "Bearer    "] {
        let response = fx
            .server
            .get("/api/probe/actor")
            .add_header("authorization", empty)
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::UNAUTHORIZED,
            "{empty:?}"
        );
    }
}

#[tokio::test]
async fn a_refresh_token_does_not_authenticate_requests() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;
    let pair = fx.token_pair(account.id, Some("openid"));

    let response = fx
        .server
        .get("/api/probe/actor")
        .authorization_bearer(
            pair.refresh_token
                .map(|t| t.revealed().to_owned())
                .unwrap_or_default(),
        )
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_revoked_token_is_refused() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;
    let secret = fx
        .app
        .register_client("web-app", "app.test", "test web app", false)
        .await;
    assert_eq!(secret, None, "secret returned for public client");
    let token = fx.access_token(account.id, None);

    let ok = fx
        .server
        .get("/api/probe/actor")
        .authorization_bearer(token.revealed())
        .await;
    assert_eq!(ok.status_code(), StatusCode::OK);

    let revoked = fx
        .server
        .post("/api/oauth/revoke")
        .form(&json!({ "token": token.revealed(), "client_id": "web-app" }))
        .await;
    assert_eq!(revoked.status_code(), StatusCode::OK);

    let refused = fx
        .server
        .get("/api/probe/actor")
        .authorization_bearer(token.revealed())
        .await;
    assert_eq!(refused.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_does_not_outlive_its_account() {
    let fx = Fixture::new().await;
    let mut account = fx.app.seed_account("a@example.com", PASSWORD, false).await;
    let token = fx.access_token(account.id, None);

    account.status = AccountStatus::Disabled;
    fx.app
        .state
        .account_manager
        .save_account(&fx.app.state.db, &account)
        .await
        .unwrap();

    let response = fx
        .server
        .get("/api/probe/actor")
        .authorization_bearer(token.revealed())
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);

    // A token for an account that never existed is no better.
    let stranger = fx.access_token(Uuid::now_v7(), None);
    let response = fx
        .server
        .get("/api/probe/actor")
        .authorization_bearer(stranger.revealed())
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_publisher_token_does_not_outlive_its_publisher_or_its_client() {
    let issuer = KeySet::trusted();
    let fx = Fixture::trusting(Some(issuer)).await;
    let state = &fx.app.state;

    let probe = |token: String| {
        let fx = &fx;
        async move {
            fx.server
                .get("/api/probe/actor")
                .authorization_bearer(token)
                .await
                .status_code()
        }
    };

    let token = fx
        .publisher_token(issuer, "pkg", "publish".parse().unwrap())
        .await;
    assert_eq!(probe(token.clone()).await, StatusCode::OK);
    let publisher = state
        .db
        .trusted_publishers()
        .for_client("pkg")
        .await
        .unwrap();
    state
        .db
        .trusted_publishers()
        .delete(publisher[0].id)
        .await
        .unwrap();
    assert_eq!(
        probe(token).await,
        StatusCode::UNAUTHORIZED,
        "publisher deleted"
    );

    let token = fx
        .publisher_token(issuer, "pkg", "publish".parse().unwrap())
        .await;
    assert_eq!(probe(token.clone()).await, StatusCode::OK);
    state
        .oauth_manager
        .delete_client(&state.db, "pkg")
        .await
        .unwrap();
    assert_eq!(
        probe(token).await,
        StatusCode::UNAUTHORIZED,
        "client deleted"
    );
}

#[tokio::test]
async fn a_token_must_be_good_for_what_it_asks() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("o@example.com", PASSWORD, false).await;

    let allowed = fx.access_token(account.id, Some("openid email"));
    let response = fx
        .server
        .get("/api/probe/email")
        .authorization_bearer(allowed.revealed())
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);

    let denied = fx.access_token(account.id, Some("openid"));
    let response = fx
        .server
        .get("/api/probe/email")
        .authorization_bearer(denied.revealed())
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(challenge(&response), r#"Bearer error="insufficient_scope""#);
}

// ----------------------------------------------------------------------------
// AuthenticatedUser and Authenticated
// ----------------------------------------------------------------------------

#[tokio::test]
async fn a_user_is_a_session_and_never_a_bearer_token() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;
    let token = fx.access_token(account.id, Some("openid"));

    let response = fx
        .server
        .get("/api/probe/session")
        .authorization_bearer(token.revealed())
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);

    fx.login("a@example.com").await;
    let response = fx.server.get("/api/probe/session").await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(response.json::<Value>(), json!({ "account": account.id }));
}

#[tokio::test]
async fn an_actor_is_a_bearer_token_and_never_a_session() {
    let fx = Fixture::new().await;
    fx.app.seed_account("a@example.com", PASSWORD, false).await;
    fx.login("a@example.com").await;

    let response = fx.server.get("/api/probe/actor").await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authenticated_is_a_session_or_a_bearer_token() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;

    assert_eq!(
        fx.server.get("/api/probe/whoami").await.status_code(),
        StatusCode::UNAUTHORIZED
    );

    let token = fx.access_token(account.id, None);
    let by_token = fx
        .server
        .get("/api/probe/whoami")
        .authorization_bearer(token.revealed())
        .await;
    assert_eq!(by_token.json::<Value>()["kind"], "actor");

    fx.login("a@example.com").await;
    let by_session = fx.server.get("/api/probe/whoami").await;
    assert_eq!(
        by_session.json::<Value>(),
        json!({ "kind": "session", "account": account.id })
    );
}

#[tokio::test]
async fn a_bad_bearer_token_is_not_rescued_by_a_session() {
    let fx = Fixture::new().await;
    fx.app.seed_account("a@example.com", PASSWORD, false).await;
    fx.login("a@example.com").await;

    let response = fx
        .server
        .get("/api/probe/whoami")
        .authorization_bearer("garbage")
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn optional_authentication_is_none_only_without_credentials() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;
    let known = |response: axum_test::TestResponse| response.json::<Value>()["known"].clone();

    assert_eq!(known(fx.server.get("/api/probe/maybe").await), json!(false));
    assert_eq!(
        known(fx.server.get("/api/probe/maybe-actor").await),
        json!(false)
    );

    let token = fx.access_token(account.id, None);
    let with_token =
        |path: &'static str| fx.server.get(path).authorization_bearer(token.revealed());
    assert_eq!(known(with_token("/api/probe/maybe").await), json!(true));
    assert_eq!(
        known(with_token("/api/probe/maybe-actor").await),
        json!(true)
    );

    // A credential that is present and bad is an error, not an anonymous caller.
    for path in ["/api/probe/maybe", "/api/probe/maybe-actor"] {
        let response = fx.server.get(path).authorization_bearer("garbage").await;
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED, "{path}");
    }

    fx.login("a@example.com").await;
    assert_eq!(known(fx.server.get("/api/probe/maybe").await), json!(true));
    assert_eq!(
        known(fx.server.get("/api/probe/maybe-actor").await),
        json!(false)
    );
}

// ----------------------------------------------------------------------------
// Endpoints
// ----------------------------------------------------------------------------

#[tokio::test]
async fn userinfo_describes_the_user_a_token_is_for() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;

    let with_email = fx.access_token(account.id, Some("openid email"));
    let response = fx
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(with_email.revealed())
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>(),
        json!({ "sub": account.id, "email": "a@example.com", "email_verified": true })
    );

    let without_email = fx.access_token(account.id, Some("openid"));
    let response = fx
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(without_email.revealed())
        .await;
    assert_eq!(response.json::<Value>(), json!({ "sub": account.id }));
}

#[tokio::test]
async fn userinfo_refuses_what_it_cannot_describe() {
    let issuer = KeySet::trusted();
    let fx = Fixture::trusting(Some(issuer)).await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;

    let no_scope = fx.access_token(account.id, Some("email"));
    let response = fx
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(no_scope.revealed())
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(challenge(&response), r#"Bearer error="insufficient_scope""#);

    // A workload has no user to describe, even with the scope.
    let workload = fx
        .publisher_token(issuer, "pkg", "openid".parse().unwrap())
        .await;
    let response = fx
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(workload)
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
}

async fn introspect(
    fx: &Fixture,
    authorization: Option<&str>,
    token: &str,
) -> axum_test::TestResponse {
    let mut request = fx.server.post("/api/oauth/introspect");
    if let Some(authorization) = authorization {
        request = request.add_header("authorization", authorization);
    }
    request.form(&json!({ "token": token })).await
}

#[tokio::test]
async fn introspection_needs_a_client_that_proves_who_it_is() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;
    let secret = fx.client("web-app").await;
    fx.app
        .register_client("public-app", "public.example.com", "Public", false)
        .await;
    let token = fx.access_token(account.id, Some("openid"));

    let anonymous = introspect(&fx, None, token.revealed()).await;
    assert_eq!(anonymous.status_code(), StatusCode::UNAUTHORIZED);
    assert!(challenge(&anonymous).starts_with("Basic"));

    // Whatever is wrong with the credentials, the answer is the same.
    let bearer = format!("Bearer {}", fx.access_token(account.id, None).revealed());
    let refusals = [
        ("wrong secret", basic("web-app", "wrong")),
        ("unknown client", basic("ghost", &secret)),
        ("public client", basic("public-app", "")),
        ("not base64", "Basic !!!".to_string()),
        ("a bearer token is not a client", bearer),
    ];
    for (name, authorization) in refusals {
        let response = introspect(&fx, Some(&authorization), token.revealed()).await;
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED, "{name}");
        assert_eq!(
            response.json::<Value>(),
            anonymous.json::<Value>(),
            "{name}: the body must not say why"
        );
        assert!(challenge(&response).starts_with("Basic"), "{name}");
    }
}

#[tokio::test]
async fn a_client_learns_about_the_tokens_issued_to_it() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;
    let secret = fx.client("web-app").await;
    let token = fx.access_token(account.id, Some("openid email"));

    let response = introspect(&fx, Some(&basic("web-app", &secret)), token.revealed()).await;

    assert_eq!(response.status_code(), StatusCode::OK);
    let body: Value = response.json();
    assert_eq!(body["active"], true);
    assert_eq!(body["sub"], json!(account.id));
    assert_eq!(body["aud"], "web-app");
    assert_eq!(body["client_id"], "web-app");
    assert_eq!(body["scope"], "openid email");
}

/// A client may ask only about tokens issued to it. Everything else is inactive,
/// the same as a token that is not good at all.
#[tokio::test]
async fn a_client_learns_nothing_about_tokens_issued_to_others() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;
    fx.client("web-app").await;
    let nosy = fx.client("nosy-app").await;
    let token = fx.access_token(account.id, Some("openid"));

    let response = introspect(&fx, Some(&basic("nosy-app", &nosy)), token.revealed()).await;

    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(response.json::<Value>(), json!({ "active": false }));
}

/// The resource server that consumes a publisher's tokens is the client they were
/// minted for, so it is the one that may ask about them.
#[tokio::test]
async fn a_resource_server_introspects_the_tokens_minted_for_its_publishers() {
    let issuer = KeySet::trusted();
    let fx = Fixture::trusting(Some(issuer)).await;
    let registry = fx.client("pkg").await;
    let other = fx.client("other-registry").await;
    let token = fx
        .publisher_token(issuer, "pkg", "publish:lib read".parse().unwrap())
        .await;

    let response = introspect(&fx, Some(&basic("pkg", &registry)), &token).await;
    assert_eq!(response.status_code(), StatusCode::OK);
    let body: Value = response.json();
    assert_eq!(body["active"], true);
    assert_eq!(body["aud"], "pkg");
    assert_eq!(body["scope"], "publish:lib read");
    assert!(
        body["sub"]
            .as_str()
            .unwrap()
            .starts_with("workload:github:")
    );

    let response = introspect(&fx, Some(&basic("other-registry", &other)), &token).await;
    assert_eq!(response.json::<Value>(), json!({ "active": false }));
}

#[tokio::test]
async fn introspection_reports_bad_tokens_as_inactive() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;
    let secret = fx.client("web-app").await;
    let authorization = basic("web-app", &secret);

    let revoked = fx.access_token(account.id, None);
    fx.server
        .post("/api/oauth/revoke")
        .authorization(&authorization)
        .form(&json!({ "token": revoked.revealed() }))
        .await;

    for token in ["garbage", revoked.revealed()] {
        let response = introspect(&fx, Some(&authorization), token).await;
        assert_eq!(response.status_code(), StatusCode::OK);
        assert_eq!(
            response.json::<Value>(),
            json!({ "active": false }),
            "{token}"
        );
    }
}
