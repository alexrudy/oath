//! End-to-end tests for bearer-token authentication: the `Authenticated`,
//! `AuthenticatedActor` and `AuthenticatedUser` extractors, and the endpoints
//! (`userinfo`, `introspect`) that use them.
//!
//! The extractors are exercised on probe routes mounted beside the real
//! application, so each is tried against every kind of caller.

use crate::models::AccountId;
use crate::models::TokenId;
use axum::{Json, Router, extract::Path, http::StatusCode, routing::get};
use axum_test::TestServer;
use oath_testing::jwt::KeySet;
use oath_types::token::{AccessToken, TokenSet};
use oath_types::{Scope, ScopeSet};
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::auth::access::{
    Account, AccountSelf, Accounts, Admin, All, Clients, Openid, UncheckedActor, UserToken, audit,
    public,
};
use crate::auth::middleware::{
    Authenticated, AuthenticatedActor, AuthenticatedUser, LOCAL_AUDIENCE, LOCAL_SUBJECT,
};
use crate::models::AccountStatus;
use crate::oauth::testing::{TrustedKeySet as _, publisher};
use crate::scope::BastionScope as _;
use crate::server::{AppState, create_router, render_errors};

use super::support::TestApp;

const PASSWORD: &str = "pw-12345678";

async fn whoami(who: Authenticated) -> Json<Value> {
    Json(match who {
        Authenticated::User(user) => json!({ "kind": "session", "account": user.id }),
        Authenticated::Actor(actor) => json!({
            "kind": "actor",
            "principal": actor.principal,
            "scope": actor.scope.to_string(),
            "audience": actor.audience,
        }),
    })
}

async fn actor_only(actor: AuthenticatedActor) -> Json<Value> {
    Json(json!({ "account": actor.principal.account() }))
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

fn probes(state: AppState) -> Router {
    Router::new()
        .route("/api/probe/whoami", get(whoami))
        .route("/api/probe/actor", get(actor_only))
        .route("/api/probe/email", get(email))
        .route("/api/probe/user", get(user_only))
        .route("/api/probe/maybe", get(maybe))
        .route("/api/probe/maybe-actor", get(maybe_actor))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            render_errors,
        ))
        .with_state(state)
}

// Probes for the scope-checking extractors, all behind the `audit` layer, so that a handler
// that makes no access decision is caught as well.

async fn clients_admin(admin: Admin<Clients>) -> Json<Value> {
    Json(json!({ "caller": admin.caller().to_string() }))
}

async fn accounts_admin(admin: Admin<Accounts>) -> Json<Value> {
    Json(json!({ "caller": admin.caller().to_string() }))
}

async fn both_admin(admin: Admin<All<(Clients, Accounts)>>) -> Json<Value> {
    Json(json!({ "caller": admin.caller().to_string() }))
}

async fn clients_admin_post(admin: Admin<Clients>) -> Json<Value> {
    Json(json!({ "caller": admin.caller().to_string() }))
}

async fn holds_email(admin: Admin<Clients>) -> Json<Value> {
    Json(json!({ "holds_email": admin.holds(&Scope::EMAIL) }))
}

async fn manage(
    caller: Account<AccountSelf>,
    Path(account): Path<String>,
) -> Result<Json<Value>, crate::error::Error> {
    let account = caller.manage(&account)?;
    Ok(Json(
        json!({ "account": account.id(), "via": format!("{:?}", caller.via()) }),
    ))
}

async fn userinfo_like(user: UserToken<Openid>) -> Json<Value> {
    Json(json!({ "account": user.account(), "email": user.holds(&Scope::EMAIL) }))
}

async fn unchecked_email(actor: UncheckedActor) -> Result<Json<Value>, crate::error::Error> {
    actor.require(&Scope::EMAIL)?;
    Ok(Json(json!({ "ok": true })))
}

async fn unchecked_clients(actor: UncheckedActor) -> Result<Json<Value>, crate::error::Error> {
    actor.require(&Scope::BASTION_CLIENTS)?;
    Ok(Json(json!({ "ok": true })))
}

/// Authenticates, and then forgets to check anything.
async fn unchecked_forgotten(_actor: UncheckedActor) -> Json<Value> {
    Json(json!({ "ok": true }))
}

/// No extractor at all.
async fn unguarded() -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn open() -> Json<Value> {
    Json(json!({ "ok": true }))
}

fn guarded(state: AppState) -> Router {
    Router::new()
        .route(
            "/api/guard/clients",
            get(clients_admin).post(clients_admin_post),
        )
        .route("/api/guard/accounts", get(accounts_admin))
        .route("/api/guard/both", get(both_admin))
        .route("/api/guard/holds", get(holds_email))
        .route("/api/guard/account/{account}", get(manage))
        .route("/api/guard/userinfo", get(userinfo_like))
        .route("/api/guard/unchecked/email", get(unchecked_email))
        .route("/api/guard/unchecked/clients", get(unchecked_clients))
        .route("/api/guard/unchecked/forgotten", get(unchecked_forgotten))
        .route("/api/guard/unguarded", get(unguarded))
        .route(
            "/api/guard/open",
            get(open).layer(axum::middleware::from_fn(public)),
        )
        .route_layer(axum::middleware::from_fn(audit))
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
        let router = create_router(app.state.clone())
            .merge(probes(app.state.clone()))
            .merge(guarded(app.state.clone()));
        let mut server = TestServer::new(router).expect("build test server");
        server.save_cookies();
        server.add_header(http::header::ORIGIN, app.state.config.server.origin.clone());
        Self { app, server }
    }

    /// An access token for `account`, as an OAuth client would hold.
    async fn access_token(&self, account: AccountId, scope: Option<&str>) -> AccessToken {
        self.token_pair(account, scope).await.access_token
    }

    async fn token_pair(&self, account: AccountId, scope: Option<&str>) -> TokenSet {
        self.app
            .state
            .token_manager
            .generate_token_pair(
                &self.app.state.db,
                account.to_string(),
                "web-app".into(),
                scope.map(|s| s.parse().unwrap()),
            )
            .await
            .expect("generate tokens")
    }

    /// A token like the one Bastion writes for local scripts, holding `scope`.
    async fn local_token(&self, scope: &str) -> String {
        self.local_token_for(LOCAL_SUBJECT, LOCAL_AUDIENCE, scope)
            .await
    }

    async fn local_token_for(&self, subject: &str, audience: &str, scope: &str) -> String {
        self.app
            .state
            .token_manager
            .generate_token_pair(
                &self.app.state.db,
                subject.into(),
                audience.into(),
                Some(scope.parse().unwrap()),
            )
            .await
            .expect("generate tokens")
            .access_token
            .revealed()
            .to_owned()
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
    let token = fx.access_token(account.id, Some("openid email")).await;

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
            "principal": { "kind": "user", "id": account.id },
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
    assert_eq!(
        body["principal"]["kind"], "publisher",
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
    let token = fx.access_token(account.id, None).await;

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
    let pair = fx.token_pair(account.id, Some("openid")).await;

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
    let token = fx.access_token(account.id, None).await;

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
    let token = fx.access_token(account.id, None).await;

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
    let stranger = fx.access_token(AccountId::generate(), None).await;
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
    state.clients.delete_client("pkg").await.unwrap();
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

    let allowed = fx.access_token(account.id, Some("openid email")).await;
    let response = fx
        .server
        .get("/api/probe/email")
        .authorization_bearer(allowed.revealed())
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);

    let denied = fx.access_token(account.id, Some("openid")).await;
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
    let token = fx.access_token(account.id, Some("openid")).await;

    let response = fx
        .server
        .get("/api/probe/user")
        .authorization_bearer(token.revealed())
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);

    fx.login("a@example.com").await;
    let response = fx.server.get("/api/probe/user").await;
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

    let token = fx.access_token(account.id, None).await;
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

    let token = fx.access_token(account.id, None).await;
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

    let with_email = fx.access_token(account.id, Some("openid email")).await;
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

    let without_email = fx.access_token(account.id, Some("openid")).await;
    let response = fx
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(without_email.revealed())
        .await;
    assert_eq!(response.json::<Value>(), json!({ "sub": account.id }));

    // `profile` adds nothing until there is a display name.
    let with_profile = fx.access_token(account.id, Some("openid profile")).await;
    let userinfo = || async {
        fx.server
            .get("/api/oauth/userinfo")
            .authorization_bearer(with_profile.revealed())
            .await
            .json::<Value>()
    };
    assert_eq!(userinfo().await, json!({ "sub": account.id }));

    fx.app
        .state
        .account_manager
        .set_display_name(&fx.app.state.db, account.id, "Alice")
        .await
        .unwrap();
    assert_eq!(
        userinfo().await,
        json!({ "sub": account.id, "name": "Alice" })
    );

    // The name is only for a token with `profile`.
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

    let no_scope = fx.access_token(account.id, Some("email")).await;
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
    let token = fx.access_token(account.id, Some("openid")).await;

    let anonymous = introspect(&fx, None, token.revealed()).await;
    assert_eq!(anonymous.status_code(), StatusCode::UNAUTHORIZED);
    assert!(challenge(&anonymous).starts_with("Basic"));

    // Whatever is wrong with the credentials, the answer is the same.
    let bearer = format!(
        "Bearer {}",
        fx.access_token(account.id, None).await.revealed()
    );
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
    let token = fx.access_token(account.id, Some("openid email")).await;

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
    let token = fx.access_token(account.id, Some("openid")).await;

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

    let revoked = fx.access_token(account.id, None).await;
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

#[tokio::test]
async fn an_unreadable_form_without_a_header_is_a_bad_request() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account("a@example.com", PASSWORD, false).await;
    let secret = fx.client("web-app").await;
    let token = fx.access_token(account.id, None).await;
    let paths = ["/api/oauth/revoke", "/api/oauth/introspect"];

    // The client credentials may be in this JSON body, which is not a form, so the
    // request is malformed rather than unauthenticated.
    let body = json!({
        "token": token.revealed(),
        "client_id": "web-app",
        "client_secret": secret,
    });
    for path in paths {
        let response = fx.server.post(path).json(&body).await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(
            response.json::<Value>()["error"],
            "invalid_request",
            "{path}"
        );
    }

    // A form which can be read but has no credentials is still unauthenticated.
    for path in paths {
        let response = fx
            .server
            .post(path)
            .form(&json!({ "token": token.revealed() }))
            .await;
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED, "{path}");
        assert!(challenge(&response).starts_with("Basic"), "{path}");
    }
}

// ----------------------------------------------------------------------------
// Scope-checking extractors (`auth::access`)
// ----------------------------------------------------------------------------

async fn get_with(fx: &Fixture, path: &str, token: &str) -> axum_test::TestResponse {
    fx.server.get(path).authorization_bearer(token).await
}

fn caller(response: &axum_test::TestResponse) -> String {
    response.json::<Value>()["caller"]
        .as_str()
        .expect("a caller")
        .to_owned()
}

#[tokio::test]
async fn an_administrator_route_needs_a_credential() {
    let fx = Fixture::new().await;

    let response = fx.server.get("/api/guard/clients").await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&response), "Bearer");
}

#[tokio::test]
async fn an_administrators_session_is_an_administrator() {
    let fx = Fixture::new().await;
    fx.app
        .seed_account("root@example.com", PASSWORD, true)
        .await;
    fx.login("root@example.com").await;

    let response = fx.server.get("/api/guard/clients").await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert!(caller(&response).starts_with("session:"));

    // Any administrative scope: a session is held to the account's rights, not to scopes.
    for path in ["/api/guard/accounts", "/api/guard/both"] {
        let response = fx.server.get(path).await;
        assert_eq!(response.status_code(), StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn a_session_that_is_not_an_administrators_is_refused() {
    let fx = Fixture::new().await;
    fx.app
        .seed_account("user@example.com", PASSWORD, false)
        .await;
    fx.login("user@example.com").await;

    let response = fx.server.get("/api/guard/clients").await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_session_that_changes_state_must_be_json() {
    let fx = Fixture::new().await;
    fx.app
        .seed_account("root@example.com", PASSWORD, true)
        .await;
    fx.login("root@example.com").await;

    let json = fx.server.post("/api/guard/clients").json(&json!({})).await;
    assert_eq!(json.status_code(), StatusCode::OK);

    // What a cross-site form can send.
    let form = fx.server.post("/api/guard/clients").form(&json!({})).await;
    assert_eq!(form.status_code(), StatusCode::BAD_REQUEST);

    let bare = fx.server.post("/api/guard/clients").await;
    assert_eq!(bare.status_code(), StatusCode::BAD_REQUEST);

    // A bearer token is not sent by a browser on its own, so it needs no such guard.
    let token = fx.local_token("bastion:admin:clients").await;
    let response = fx
        .server
        .post("/api/guard/clients")
        .authorization_bearer(&token)
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn a_bad_bearer_token_is_not_rescued_by_a_valid_session() {
    let fx = Fixture::new().await;
    fx.app
        .seed_account("root@example.com", PASSWORD, true)
        .await;
    fx.login("root@example.com").await;

    let response = get_with(&fx, "/api/guard/clients", "garbage").await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&response), r#"Bearer error="invalid_token""#);

    // Nor is a good token for the wrong thing: it is the only credential considered.
    let user = fx
        .app
        .seed_account("user@example.com", PASSWORD, false)
        .await;
    let token = fx.access_token(user.id, Some("openid")).await;
    let response = get_with(&fx, "/api/guard/clients", token.revealed()).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_local_token_is_an_administrator_for_the_scopes_it_holds() {
    let fx = Fixture::new().await;

    let token = fx.local_token("bastion:admin:clients").await;
    let response = get_with(&fx, "/api/guard/clients", &token).await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert!(caller(&response).starts_with("local:"));

    // Not another administrative scope.
    let response = get_with(&fx, "/api/guard/accounts", &token).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(
        challenge(&response),
        r#"Bearer error="insufficient_scope""#,
        "and the response does not say which scope would do"
    );

    for scope in [
        "openid email",
        "bastion:account",
        "bastion",
        "bastion:admin:clients:read",
    ] {
        let token = fx.local_token(scope).await;
        let response = get_with(&fx, "/api/guard/clients", &token).await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN, "{scope}");
    }
}

#[tokio::test]
async fn all_of_several_scopes_means_all_of_them() {
    let fx = Fixture::new().await;

    let one = fx.local_token("bastion:admin:clients").await;
    let response = get_with(&fx, "/api/guard/both", &one).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

    let both = fx
        .local_token("bastion:admin:clients bastion:admin:accounts")
        .await;
    let response = get_with(&fx, "/api/guard/both", &both).await;
    assert_eq!(response.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn a_local_token_must_be_for_bastions_own_audience() {
    let fx = Fixture::new().await;

    let wrong = fx
        .local_token_for(LOCAL_SUBJECT, "web-app", "bastion:admin:clients")
        .await;
    let response = get_with(&fx, "/api/guard/clients", &wrong).await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);

    // The audience alone makes no one local.
    let user = fx
        .app
        .seed_account("user@example.com", PASSWORD, true)
        .await;
    let not_local = fx
        .local_token_for(
            &user.id.to_string(),
            LOCAL_AUDIENCE,
            "bastion:admin:clients",
        )
        .await;
    let response = get_with(&fx, "/api/guard/clients", &not_local).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_revoked_local_token_is_refused() {
    let fx = Fixture::new().await;
    let pair = fx
        .app
        .state
        .token_manager
        .generate_token_pair(
            &fx.app.state.db,
            LOCAL_SUBJECT.into(),
            LOCAL_AUDIENCE.into(),
            Some("bastion:admin:clients".parse().unwrap()),
        )
        .await
        .unwrap();
    let token = pair.access_token.revealed().to_owned();

    assert_eq!(
        get_with(&fx, "/api/guard/clients", &token)
            .await
            .status_code(),
        StatusCode::OK
    );

    let claims: oath_types::token::TokenClaims<oath_types::token::OAuthClaims> = fx
        .app
        .state
        .token_manager
        .verify_token(&token, &fx.app.state.db)
        .await
        .unwrap();
    fx.app
        .state
        .token_manager
        .revoke_token(&fx.app.state.db, TokenId::new(claims.jti))
        .await
        .unwrap();

    assert_eq!(
        get_with(&fx, "/api/guard/clients", &token)
            .await
            .status_code(),
        StatusCode::UNAUTHORIZED
    );
}

/// The kind of the caller is checked before its scope, so no scope a user's token is
/// somehow given makes it an administrator.
#[tokio::test]
async fn a_users_token_is_never_an_administrator() {
    let fx = Fixture::new().await;
    let admin = fx
        .app
        .seed_account("root@example.com", PASSWORD, true)
        .await;
    let token = fx
        .access_token(
            admin.id,
            Some("openid email bastion:account bastion:admin:clients bastion:admin:accounts"),
        )
        .await;

    for path in [
        "/api/guard/clients",
        "/api/guard/accounts",
        "/api/guard/both",
    ] {
        let response = get_with(&fx, path, token.revealed()).await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN, "{path}");
    }
}

/// The exchange refuses to mint a reserved scope, so the token is signed here:
/// the kind of caller is checked even if one carried the scope anyway.
#[tokio::test]
async fn a_publishers_token_is_never_an_administrator() {
    let fx = Fixture::new().await;
    fx.client("pkg").await;
    let publisher = publisher("pkg");
    fx.app
        .state
        .db
        .trusted_publishers()
        .store(&publisher)
        .await
        .unwrap();
    let token = fx
        .local_token_for(
            &publisher.subject(),
            "pkg",
            "publish bastion:admin:clients bastion:admin:accounts",
        )
        .await;

    for path in ["/api/guard/clients", "/api/guard/accounts"] {
        let response = get_with(&fx, path, &token).await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn an_administrator_holds_what_its_credential_holds() {
    let fx = Fixture::new().await;

    let without = fx.local_token("bastion:admin:clients").await;
    let response = get_with(&fx, "/api/guard/holds", &without).await;
    assert_eq!(response.json::<Value>()["holds_email"], false);

    let with = fx.local_token("bastion:admin:clients email").await;
    let response = get_with(&fx, "/api/guard/holds", &with).await;
    assert_eq!(response.json::<Value>()["holds_email"], true);

    // A session is not limited by scopes.
    fx.app
        .seed_account("root@example.com", PASSWORD, true)
        .await;
    fx.login("root@example.com").await;
    let response = fx.server.get("/api/guard/holds").await;
    assert_eq!(response.json::<Value>()["holds_email"], true);
}

#[tokio::test]
async fn a_person_manages_their_own_account_by_session() {
    let fx = Fixture::new().await;
    let user = fx
        .app
        .seed_account("user@example.com", PASSWORD, false)
        .await;
    let other = fx
        .app
        .seed_account("other@example.com", PASSWORD, false)
        .await;

    let response = fx.server.get("/api/guard/account/@me").await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);

    fx.login("user@example.com").await;
    for segment in ["@me".to_owned(), user.id.to_string()] {
        let response = fx
            .server
            .get(&format!("/api/guard/account/{segment}"))
            .await;
        assert_eq!(response.status_code(), StatusCode::OK, "{segment}");
        let body: Value = response.json();
        assert_eq!(body["account"], json!(user.id));
        assert_eq!(body["via"], "Session");
    }

    let response = fx
        .server
        .get(&format!("/api/guard/account/{}", other.id))
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

    let response = fx.server.get("/api/guard/account/not-an-id").await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_administrators_session_manages_any_account() {
    let fx = Fixture::new().await;
    fx.app
        .seed_account("root@example.com", PASSWORD, true)
        .await;
    let other = fx
        .app
        .seed_account("other@example.com", PASSWORD, false)
        .await;
    fx.login("root@example.com").await;

    let response = fx
        .server
        .get(&format!("/api/guard/account/{}", other.id))
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(response.json::<Value>()["account"], json!(other.id));
}

#[tokio::test]
async fn a_token_manages_its_own_account_when_it_holds_the_scope() {
    let fx = Fixture::new().await;
    let user = fx
        .app
        .seed_account("user@example.com", PASSWORD, false)
        .await;
    let token = fx
        .access_token(user.id, Some("openid bastion:account"))
        .await;

    for segment in ["@me".to_owned(), user.id.to_string()] {
        let response = get_with(
            &fx,
            &format!("/api/guard/account/{segment}"),
            token.revealed(),
        )
        .await;
        assert_eq!(response.status_code(), StatusCode::OK, "{segment}");
        let body: Value = response.json();
        assert_eq!(body["account"], json!(user.id));
        assert_eq!(body["via"], "Token");
    }

    let openid_only = fx.access_token(user.id, Some("openid email")).await;
    let response = get_with(&fx, "/api/guard/account/@me", openid_only.revealed()).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(challenge(&response), r#"Bearer error="insufficient_scope""#);

    let none = fx.access_token(user.id, None).await;
    let response = get_with(&fx, "/api/guard/account/@me", none.revealed()).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_token_does_not_reach_another_account_even_an_administrators() {
    let fx = Fixture::new().await;
    let admin = fx
        .app
        .seed_account("root@example.com", PASSWORD, true)
        .await;
    let other = fx
        .app
        .seed_account("other@example.com", PASSWORD, false)
        .await;
    let token = fx.access_token(admin.id, Some("bastion:account")).await;

    let response = get_with(&fx, "/api/guard/account/@me", token.revealed()).await;
    assert_eq!(response.status_code(), StatusCode::OK);

    // The administrator's right to manage any account is the session's, not the token's.
    let response = get_with(
        &fx,
        &format!("/api/guard/account/{}", other.id),
        token.revealed(),
    )
    .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn only_a_users_token_manages_an_account() {
    let fx = Fixture::new().await;
    let local = fx
        .local_token("bastion:account bastion:admin:clients")
        .await;
    let response = get_with(&fx, "/api/guard/account/@me", &local).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

    let stranger = fx
        .access_token(AccountId::generate(), Some("bastion:account"))
        .await;
    let response = get_with(&fx, "/api/guard/account/@me", stranger.revealed()).await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_user_token_route_wants_the_scope_and_a_token() {
    let fx = Fixture::new().await;
    let user = fx
        .app
        .seed_account("user@example.com", PASSWORD, false)
        .await;

    let token = fx.access_token(user.id, Some("openid")).await;
    let response = get_with(&fx, "/api/guard/userinfo", token.revealed()).await;
    assert_eq!(response.status_code(), StatusCode::OK);
    let body: Value = response.json();
    assert_eq!(body["account"], json!(user.id));
    assert_eq!(body["email"], false);

    let token = fx.access_token(user.id, Some("openid email")).await;
    let response = get_with(&fx, "/api/guard/userinfo", token.revealed()).await;
    assert_eq!(response.json::<Value>()["email"], true);

    let token = fx.access_token(user.id, Some("email")).await;
    let response = get_with(&fx, "/api/guard/userinfo", token.revealed()).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

    let local = fx.local_token("openid").await;
    let response = get_with(&fx, "/api/guard/userinfo", &local).await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_session_is_not_a_token() {
    let fx = Fixture::new().await;
    fx.app
        .seed_account("user@example.com", PASSWORD, false)
        .await;
    fx.login("user@example.com").await;

    let response = fx.server.get("/api/guard/userinfo").await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_unchecked_actor_is_held_to_the_scope_it_is_asked_for() {
    let fx = Fixture::new().await;
    let user = fx
        .app
        .seed_account("user@example.com", PASSWORD, false)
        .await;

    let response = fx.server.get("/api/guard/unchecked/email").await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);

    let token = fx.access_token(user.id, Some("email")).await;
    let response = get_with(&fx, "/api/guard/unchecked/email", token.revealed()).await;
    assert_eq!(response.status_code(), StatusCode::OK);

    let token = fx.access_token(user.id, Some("openid")).await;
    let response = get_with(&fx, "/api/guard/unchecked/email", token.revealed()).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_unchecked_actor_cannot_be_given_a_reserved_scope_by_anyone_but_the_local_token() {
    let fx = Fixture::new().await;
    let user = fx
        .app
        .seed_account("user@example.com", PASSWORD, true)
        .await;

    let forced = fx
        .access_token(user.id, Some("bastion:admin:clients"))
        .await;
    let response = get_with(&fx, "/api/guard/unchecked/clients", forced.revealed()).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

    let local = fx.local_token("bastion:admin:clients").await;
    let response = get_with(&fx, "/api/guard/unchecked/clients", &local).await;
    assert_eq!(response.status_code(), StatusCode::OK);

    let local = fx.local_token("openid").await;
    let response = get_with(&fx, "/api/guard/unchecked/clients", &local).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
}

// ---- the audit layer ----

#[tokio::test]
async fn a_route_with_no_access_decision_is_a_server_fault() {
    let fx = Fixture::new().await;

    let response = fx.server.get("/api/guard/unguarded").await;
    assert_eq!(response.status_code(), StatusCode::INTERNAL_SERVER_ERROR);

    // A handler that authenticated but never checked is no better.
    let user = fx
        .app
        .seed_account("user@example.com", PASSWORD, false)
        .await;
    let token = fx.access_token(user.id, Some("openid")).await;
    let response = get_with(&fx, "/api/guard/unchecked/forgotten", token.revealed()).await;
    assert_eq!(response.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn a_public_route_is_marked_and_passes_the_audit() {
    let fx = Fixture::new().await;

    let response = fx.server.get("/api/guard/open").await;
    assert_eq!(response.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn a_refusal_is_an_access_decision_and_is_not_mistaken_for_an_unprotected_route() {
    let fx = Fixture::new().await;

    // 401 and 403, not 500: the extractor decided.
    let response = fx.server.get("/api/guard/clients").await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    let token = fx.local_token("openid").await;
    let response = get_with(&fx, "/api/guard/clients", &token).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_unknown_path_is_not_audited() {
    let fx = Fixture::new().await;

    let response = fx.server.get("/api/guard/nothing-here").await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
}
