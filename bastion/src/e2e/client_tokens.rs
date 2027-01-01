//! Client tokens, through the whole application: see `reference/CLIENT_TOKENS.md`.

use std::time::Duration;

use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::Cookie;
use axum_test::{TestResponse, TestServer};
use base64::Engine as _;
use bastion_api::client::PeopleClient;
use bastion_api::{ClientTokenInfo, TokenAccess};
use http::{Method, StatusCode, header};
use jiff::SignedDuration;
use oath_types::token::{OAuthClaims, TokenClaims, TokenProperties};
use secret::Secret;
use serde_json::{Value, json};

use crate::auth::middleware::cookie_signed_in_at;
use crate::config::Config;
use crate::models::{Account, AccountId};
use crate::oauth::client_tokens::{self, NewClientToken};
use crate::testing::TestApp;

const ADMIN: &str = "admin@example.com";
const OTHER: &str = "other@example.com";
const PASSWORD: &str = "pw-12345678";
const TOKENS: &str = "/api/clients/registry/tokens";

struct Fixture {
    app: TestApp,
    server: TestServer,
    admin: Account,
    /// The secret of `registry`, which the tokens are for.
    secret: String,
    /// The secret of `other`, another client.
    other_secret: String,
}

impl Fixture {
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(configure: impl FnOnce(&mut Config)) -> Self {
        let app = TestApp::builder()
            .configure(|config| {
                config.client_tokens.enabled = true;
                config.api_tokens.enabled = true;
                configure(config);
            })
            .build()
            .await;
        let admin = app.seed_account(ADMIN, PASSWORD, true).await;
        app.seed_account(OTHER, PASSWORD, true).await;
        let secret = app
            .register_client("registry", "registry.example.com", "Registry", true)
            .await
            .expect("a secret");
        let other_secret = app
            .register_client("other", "other.example.com", "Other", true)
            .await
            .expect("a secret");
        app.state
            .db
            .grant_schemas()
            .set("registry", &schema(&["pull", "push"]), false)
            .await
            .expect("set the schema");
        let mut server = TestServer::new(app.router.clone()).expect("test server");
        server.add_header(header::ORIGIN, app.state.config.server.origin.clone());
        Self {
            app,
            server,
            admin,
            secret,
            other_secret,
        }
    }

    fn session(&self, account: AccountId, age: SignedDuration) -> Cookie<'static> {
        use axum::response::IntoResponse as _;

        let at = self.app.state.db.clock().now() - age;
        let jar = PrivateCookieJar::new(self.app.state.cookie_key.clone())
            .add(cookie_signed_in_at(account, at, false));
        let response = jar.into_response();
        let set = response.headers()[header::SET_COOKIE]
            .to_str()
            .expect("ascii");
        Cookie::parse(set.to_owned()).expect("a cookie")
    }

    fn admin_session(&self) -> Cookie<'static> {
        self.session(self.admin.id, SignedDuration::ZERO)
    }

    async fn create(&self, body: Value) -> TestResponse {
        self.server
            .post(TOKENS)
            .add_cookie(self.admin_session())
            .json(&body)
            .await
    }

    /// A token which may pull `me/*`, with the scopes `read write`.
    async fn token(&self) -> (ClientTokenInfo, String) {
        self.issue(None).await
    }

    async fn issue(&self, ttl: Option<Duration>) -> (ClientTokenInfo, String) {
        let new = NewClientToken {
            client: "registry".into(),
            created_by: self.admin.id,
            name: "mirror".into(),
            scope: "read write".parse().expect("scopes"),
            grants: serde_json::from_value(pull()).expect("grants"),
            ttl,
        };
        let (info, token) = client_tokens::issue(
            &self.app.state.config.client_tokens,
            &self.app.state.db,
            new,
        )
        .await
        .expect("issue a token");
        (info, token.revealed().to_owned())
    }

    fn service(
        &self,
        client: &str,
        secret: &str,
    ) -> PeopleClient<
        impl tower::Service<
            http::Request<hyperdriver::Body>,
            Response = http::Response<axum::body::Body>,
            Error = std::convert::Infallible,
            Future: Send,
        > + Clone,
    > {
        PeopleClient::new(
            self.app.router.clone(),
            "http://localhost/".parse().expect("base URL"),
            client,
            Secret::from(secret.to_owned()),
        )
    }

    /// The registry's question about a token it was sent, as its service asks it.
    async fn ask(&self, token: &str) -> TokenAccess {
        self.service("registry", &self.secret)
            .token_access(&Secret::from(token.to_owned()))
            .await
            .expect("ask")
    }

    async fn exchange_as(&self, kind: &str, token: &str, extra: &[(&str, &str)]) -> TestResponse {
        let mut form = vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", token),
            ("subject_token_type", kind),
        ];
        if !extra.iter().any(|(name, _)| *name == "resource") {
            form.push(("resource", "registry"));
        }
        form.extend_from_slice(extra);
        self.server.post("/api/oauth/token").form(&form).await
    }

    async fn exchange(&self, token: &str, extra: &[(&str, &str)]) -> TestResponse {
        let kind = "urn:ietf:params:oauth:token-type:access_token";
        self.exchange_as(kind, token, extra).await
    }

    /// A JWT from `token`.
    async fn jwt(&self, token: &str) -> String {
        let response = self.exchange(token, &[]).await;
        assert_status(&response, StatusCode::OK);
        let body: Value = response.json();
        body["access_token"].as_str().expect("a token").to_owned()
    }

    async fn introspect(&self, jwt: &str) -> Value {
        self.server
            .post("/api/oauth/introspect")
            .add_header(header::AUTHORIZATION, basic("registry", &self.secret))
            .form(&[("token", jwt)])
            .await
            .json()
    }

    async fn send(&self, method: Method, path: &str, bearer: &str) -> TestResponse {
        self.server
            .method(method, path)
            .authorization_bearer(bearer)
            .await
    }
}

fn basic(client: &str, secret: &str) -> String {
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("{client}:{secret}"));
    format!("Basic {credentials}")
}

fn schema(actions: &[&str]) -> oath_grants::Schema {
    serde_json::from_value(json!({
        "kinds": { "repository": { "pattern": "repository", "actions": actions } },
        "default_kind": "repository",
    }))
    .expect("a schema")
}

fn pull() -> Value {
    json!([{ "type": "repository", "identifier": "me/*", "actions": ["pull"] }])
}

/// The claims of a JWT, without verifying it.
fn claims(jwt: &str) -> Value {
    let payload = jwt.split('.').nth(1).expect("a payload");
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64");
    serde_json::from_slice(&payload).expect("claims")
}

#[track_caller]
fn assert_status(response: &TestResponse, status: StatusCode) {
    assert_eq!(response.status_code(), status, "{}", response.text());
}

#[track_caller]
fn assert_refused(response: &TestResponse, error: &str) {
    assert_status(response, StatusCode::BAD_REQUEST);
    let body: Value = response.json();
    assert_eq!(body["error"], error);
}

#[tokio::test]
async fn a_service_learns_what_a_token_it_was_sent_may_do() {
    let fx = Fixture::new().await;
    let created = fx
        .create(json!({ "name": "mirror", "scope": "read", "grants": pull() }))
        .await;
    assert_status(&created, StatusCode::CREATED);
    let created: Value = created.json();
    let token = created["token"].as_str().expect("a token");
    assert!(token.starts_with("bastion_client_"));
    assert_eq!(created["created_by"], fx.admin.id.to_string());

    let access = fx.ask(token).await;
    assert!(access.active);
    let active = access.token.expect("the token");
    assert_eq!(active.id.to_string(), created["id"]);
    assert_eq!(active.name, "mirror");
    assert_eq!(active.scope.to_string(), "read");
    assert_eq!(serde_json::to_value(&active.grants).unwrap(), pull());

    let listed = fx.server.get(TOKENS).add_cookie(fx.admin_session()).await;
    assert_status(&listed, StatusCode::OK);
    assert!(!listed.text().contains(token));
    let listed: Value = listed.json();
    assert!(listed[0].get("hash").is_none());
    assert!(listed[0]["last_used_at"].is_string());
}

#[tokio::test]
async fn nothing_is_said_of_a_token_which_does_not_work_or_is_for_another() {
    let fx = Fixture::new().await;
    let (_, token) = fx.token().await;

    let other = fx.service("other", &fx.other_secret);
    let asked = other.token_access(&Secret::from(token.clone())).await;
    assert_eq!(asked.expect("ask"), TokenAccess::inactive());

    for unknown in ["bastion_client_nothing", "not.a.jwt"] {
        assert_eq!(fx.ask(unknown).await, TokenAccess::inactive());
        let response = fx
            .server
            .post(&format!("{TOKENS}/check"))
            .add_header(header::AUTHORIZATION, basic("registry", &fx.secret))
            .json(&json!({ "token": unknown }))
            .await;
        assert_eq!(response.json::<Value>(), json!({ "active": false }));
    }

    for (credentials, status) in [
        (basic("registry", "wrong"), StatusCode::UNAUTHORIZED),
        (basic("other", &fx.other_secret), StatusCode::FORBIDDEN),
    ] {
        let response = fx
            .server
            .post(&format!("{TOKENS}/check"))
            .add_header(header::AUTHORIZATION, credentials)
            .json(&json!({ "token": token }))
            .await;
        assert_status(&response, status);
    }
}

#[tokio::test]
async fn an_exchanged_token_carries_what_the_token_holds() {
    let fx = Fixture::new().await;
    let (info, token) = fx.token().await;

    let response = fx.exchange(&token, &[]).await;
    assert_status(&response, StatusCode::OK);
    let body: Value = response.json();
    assert_eq!(body["scope"], "read write");
    assert_eq!(body["expires_in"], 15 * 60);
    assert!(body.get("refresh_token").is_none_or(Value::is_null));

    let jwt = body["access_token"].as_str().expect("a token");
    let claims = claims(jwt);
    assert_eq!(claims["sub"], format!("token:{}", info.id));
    assert_eq!(claims["aud"], "registry");
    assert_eq!(claims["authorization_details"], pull());
    assert_eq!(fx.introspect(jwt).await["active"], true);

    // It can be exchanged again, for less.
    let response = fx.exchange(&token, &[("scope", "read")]).await;
    assert_status(&response, StatusCode::OK);
    assert_eq!(response.json::<Value>()["scope"], "read");
    let response = fx.exchange(&token, &[("scope", "read admin")]).await;
    assert_refused(&response, "invalid_scope");
}

#[tokio::test]
async fn an_exchange_which_is_refused_does_not_say_why() {
    let fx = Fixture::new().await;
    let (_, token) = fx.token().await;

    let mut answers = Vec::new();
    for (token, extra) in [
        ("bastion_client_nothing", &[][..]),
        (&token, &[("resource", "other")]),
        (&token, &[("resource", "nobody")]),
        (&token, &[("audience", "other")]),
    ] {
        answers.push(fx.exchange(token, extra).await);
    }
    // Neither kind of exchange falls back to the other. What is not a client token at all is
    // the caller's mistake, which it may be told of.
    let jwt = fx.exchange("not.a.jwt", &[]).await;
    assert_refused(&jwt, "invalid_request");
    let as_jwt = fx
        .exchange_as("urn:ietf:params:oauth:token-type:jwt", &token, &[])
        .await;
    answers.push(as_jwt);

    let clients = fx.app.state.db.clients();
    let mut registry = clients.get("registry").await.unwrap().expect("the client");
    registry.disabled_at = Some(jiff::Timestamp::now());
    clients.save(&registry).await.unwrap();
    fx.app.state.clients.forget_client("registry").await;
    answers.push(fx.exchange(&token, &[]).await);

    for answer in &answers {
        assert_refused(answer, "invalid_grant");
        assert_eq!(answer.text(), answers[0].text());
    }
}

#[tokio::test]
async fn revoking_a_token_ends_it_and_what_was_made_from_it() {
    let fx = Fixture::new().await;
    let (info, token) = fx.token().await;
    let (_, kept) = fx.token().await;
    let (jwt, kept_jwt) = (fx.jwt(&token).await, fx.jwt(&kept).await);

    // Only through its own client.
    let revoke = async |client: &str| {
        fx.server
            .delete(&format!("/api/clients/{client}/tokens/{}", info.id))
            .add_cookie(fx.admin_session())
            .json(&json!({}))
            .await
    };
    assert_status(&revoke("other").await, StatusCode::NOT_FOUND);
    assert!(fx.ask(&token).await.active);

    assert_status(&revoke("registry").await, StatusCode::NO_CONTENT);
    assert!(!fx.ask(&token).await.active);
    assert_refused(&fx.exchange(&token, &[]).await, "invalid_grant");
    assert_eq!(fx.introspect(&jwt).await["active"], false);

    assert!(fx.ask(&kept).await.active);
    assert_eq!(fx.introspect(&kept_jwt).await["active"], true);
}

/// The check in [`client_tokens::exchange`] comes first, so this is what is left when the token
/// is revoked between that and recording the JWT.
#[tokio::test]
async fn a_jwt_is_not_recorded_for_a_token_revoked_meanwhile() {
    let fx = Fixture::new().await;
    let (info, _) = fx.token().await;
    let db = &fx.app.state.db;
    let ttl = Duration::from_secs(60);
    let claims: TokenClaims<OAuthClaims> = TokenClaims::new_at(
        db.clock().now(),
        OAuthClaims::access_token("token".into(), "registry".into(), None),
        &TokenProperties::new("issuer".into(), ttl).with_ttl(ttl),
    );

    db.client_tokens().revoke(info.id, None).await.unwrap();
    let recorded = db.client_tokens().record_exchange(info.id, &claims).await;
    assert!(!recorded.unwrap());
}

#[tokio::test]
async fn a_token_revokes_itself_and_does_nothing_else_at_bastion() {
    let fx = Fixture::new().await;
    let (_, token) = fx.token().await;
    let jwt = fx.jwt(&token).await;

    for credential in [&token, &jwt] {
        for path in [
            "/api/clients",
            TOKENS,
            "/api/oauth/userinfo",
            "/api/account/@me/info",
        ] {
            let response = fx.send(Method::GET, path, credential).await;
            assert_status(&response, StatusCode::UNAUTHORIZED);
        }
    }
    let current = "/api/client-tokens/current";
    assert_status(
        &fx.send(Method::DELETE, current, &jwt).await,
        StatusCode::UNAUTHORIZED,
    );
    assert!(fx.ask(&token).await.active);

    assert_status(
        &fx.send(Method::DELETE, current, &token).await,
        StatusCode::NO_CONTENT,
    );
    assert!(!fx.ask(&token).await.active);
    assert_status(
        &fx.send(Method::DELETE, current, &token).await,
        StatusCode::UNAUTHORIZED,
    );
}

#[tokio::test]
async fn a_token_outlives_its_creators_access() {
    let fx = Fixture::new().await;
    let (_, token) = fx.token().await;

    let path = format!("/api/accounts/{}", fx.admin.id);
    let other = fx
        .app
        .state
        .db
        .accounts()
        .get_by_email(OTHER)
        .await
        .unwrap()
        .expect("the account");
    let session = fx.session(other.id, SignedDuration::ZERO);
    let deleted = fx
        .server
        .delete(&path)
        .add_cookie(session)
        .json(&json!({}))
        .await;
    assert_status(&deleted, StatusCode::NO_CONTENT);

    assert!(fx.ask(&token).await.active);
    assert_status(&fx.exchange(&token, &[]).await, StatusCode::OK);
    let made = fx
        .app
        .state
        .db
        .client_tokens()
        .created_by(fx.admin.id)
        .await;
    assert_eq!(made.unwrap().len(), 1);
}

#[tokio::test]
async fn deleting_a_client_deletes_its_tokens() {
    let fx = Fixture::new().await;
    let (_, token) = fx.token().await;
    fx.app
        .state
        .clients
        .delete_client("registry")
        .await
        .expect("delete");

    // A client made later with the same id does not accept them.
    let secret = fx
        .app
        .register_client("registry", "registry.example.com", "Registry", true)
        .await
        .expect("a secret");
    let asked = fx
        .service("registry", &secret)
        .token_access(&Secret::from(token.clone()))
        .await;
    assert_eq!(asked.expect("ask"), TokenAccess::inactive());
}

#[tokio::test]
async fn only_an_administrator_who_signed_in_recently_creates_a_token() {
    let fx = Fixture::new().await;
    let body = json!({ "name": "mirror", "scope": "read" });
    let person = fx.app.seed_account("p@example.com", PASSWORD, false).await;

    for cookie in [
        fx.session(fx.admin.id, SignedDuration::from_mins(11)),
        fx.session(person.id, SignedDuration::ZERO),
    ] {
        let response = fx.server.post(TOKENS).add_cookie(cookie).json(&body).await;
        assert_status(&response, StatusCode::FORBIDDEN);
    }

    // An API token may list and revoke them, but not make one which would outlive it.
    let new = crate::auth::api_tokens::NewApiToken {
        account: fx.admin.id,
        name: "script".into(),
        scope: "bastion:admin:clients".parse().unwrap(),
        ttl: None,
    };
    let (_, api_token) =
        crate::auth::api_tokens::issue(&fx.app.state.config.api_tokens, &fx.app.state.db, new)
            .await
            .expect("an API token");
    let response = fx
        .server
        .post(TOKENS)
        .authorization_bearer(api_token.revealed())
        .json(&body)
        .await;
    assert_status(&response, StatusCode::FORBIDDEN);
    let listed = fx.send(Method::GET, TOKENS, api_token.revealed()).await;
    assert_status(&listed, StatusCode::OK);
}

#[tokio::test]
async fn what_a_token_cannot_hold_is_refused() {
    let fx = Fixture::new().await;
    let admin = json!([{ "type": "repository", "identifier": "me/*", "actions": ["admin"] }]);
    for body in [
        json!({ "name": "nothing" }),
        json!({ "name": " ", "scope": "read" }),
        json!({ "name": "reserved", "scope": "bastion:admin:clients" }),
        json!({ "name": "unknown action", "grants": admin }),
        json!({ "name": "too long", "scope": "read", "ttl": "800d" }),
    ] {
        assert_status(&fx.create(body).await, StatusCode::BAD_REQUEST);
    }
    let nobody = fx
        .server
        .post("/api/clients/nobody/tokens")
        .add_cookie(fx.admin_session())
        .json(&json!({ "name": "mirror", "scope": "read" }))
        .await;
    assert_status(&nobody, StatusCode::NOT_FOUND);
}

/// Through the API and the web form, which check separately.
#[tokio::test]
async fn the_schema_cannot_drop_what_a_working_token_holds() {
    let fx = Fixture::new().await;
    let (info, _) = fx.token().await;
    let put = async || {
        fx.server
            .put("/api/clients/registry/grants-schema")
            .add_cookie(fx.admin_session())
            .json(&schema(&["push"]))
            .await
    };
    let form = async || {
        let session = fx.admin_session();
        fx.server
            .post("/clients/registry/grants-schema")
            .form(&[
                ("csrf", fx.app.csrf_for(&session).as_str()),
                ("kind-name", "repository"),
                ("kind-pattern", "repository"),
                ("kind-action", "push"),
                ("default-kind", "repository"),
            ])
            .add_cookie(session)
            .await
    };

    let refused = put().await;
    assert_status(&refused, StatusCode::BAD_REQUEST);
    assert!(refused.text().contains(&info.id.to_string()));
    let refused = form().await;
    assert_status(&refused, StatusCode::BAD_REQUEST);
    assert!(refused.text().contains(&info.id.to_string()));

    fx.app
        .state
        .db
        .client_tokens()
        .revoke(info.id, None)
        .await
        .unwrap();
    assert_status(&put().await, StatusCode::OK);
}

#[tokio::test]
async fn a_service_which_keeps_answers_can_ask_again() {
    let fx = Fixture::new().await;
    let (info, token) = fx.token().await;
    let token = Secret::from(token);
    let service = fx
        .service("registry", &fx.secret)
        .caching(Duration::from_secs(60));
    assert!(service.token_access(&token).await.expect("ask").active);

    fx.app
        .state
        .db
        .client_tokens()
        .revoke(info.id, None)
        .await
        .unwrap();
    // The kept answer stands until it is asked for again.
    assert!(service.token_access(&token).await.expect("ask").active);
    assert!(
        !service
            .refresh_token_access(&token)
            .await
            .expect("ask")
            .active
    );
    assert!(!service.token_access(&token).await.expect("ask").active);
}

#[tokio::test]
async fn a_kept_answer_is_not_used_past_the_tokens_expiry() {
    let expires = jiff::Timestamp::now() + Duration::from_millis(300);
    let answer = json!({
        "active": true,
        "id": uuid::Uuid::now_v7(),
        "name": "mirror",
        "scope": "read",
        "grants": [],
        "expires_at": expires,
    });
    let bastion = tower::service_fn(move |_: http::Request<hyperdriver::Body>| {
        let body = axum::body::Body::from(answer.to_string());
        async move { Ok::<_, std::convert::Infallible>(http::Response::new(body)) }
    });
    let base = "http://localhost/".parse().expect("base URL");
    let service = PeopleClient::new(bastion, base, "registry", Secret::from("s".to_owned()))
        .caching(Duration::from_secs(60));
    let token = Secret::from("bastion_client_token".to_owned());

    assert!(service.token_access(&token).await.expect("ask").active);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let access = service.token_access(&token).await.expect("ask");
    assert_eq!(access, TokenAccess::inactive());
}

#[tokio::test]
async fn a_token_and_what_is_made_from_it_expire() {
    let fx = Fixture::new().await;
    let (_, token) = fx.issue(Some(Duration::from_secs(600))).await;
    let clock = fx.app.state.db.clock();

    // A JWT lasts no longer than the token it is made from.
    clock.advance(Duration::from_secs(300));
    let response = fx.exchange(&token, &[]).await;
    assert_status(&response, StatusCode::OK);
    let left = response.json::<Value>()["expires_in"].as_u64().unwrap();
    assert!((290..=300).contains(&left), "{left}");

    clock.advance(Duration::from_secs(301));
    assert!(!fx.ask(&token).await.active);
    assert_refused(&fx.exchange(&token, &[]).await, "invalid_grant");

    // The record is kept for a while, and then goes.
    let db = &fx.app.state.db;
    db.purge_expired().await.unwrap();
    assert_eq!(db.client_tokens().list().await.unwrap().len(), 1);
    clock.advance(Duration::from_hours(24 * 91));
    db.purge_expired().await.unwrap();
    assert!(db.client_tokens().list().await.unwrap().is_empty());
}

#[tokio::test]
async fn turning_client_tokens_off_turns_off_the_ones_there_are() {
    let fx = Fixture::new().await;
    let (_, token) = fx.token().await;
    let off = crate::config::ClientTokensConfig::default();
    assert!(!off.enabled);

    let access = client_tokens::check(&off, &fx.app.state.db, "registry", &token).await;
    assert_eq!(access.unwrap(), TokenAccess::inactive());
    assert!(
        client_tokens::authenticate(&off, &fx.app.state.db, &token)
            .await
            .is_err()
    );
}
