//! Administrators' API tokens, through the router: see `reference/API_TOKENS.md`.

use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::{Cookie, Key};
use axum_test::{TestResponse, TestServer};
use http::{Method, StatusCode, header};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};

use crate::auth::api_tokens::{self, NewApiToken};
use crate::auth::middleware::{COOKIE_NAME, cookie_signed_in_at};
use crate::config::Config;
use crate::models::{Account, AccountId, ApiTokenInfo, TokenId};
use crate::passwords::Password;
use crate::testing::TestApp;

const ADMIN: &str = "admin@example.com";
const OTHER: &str = "other@example.com";
const PASSWORD: &str = "pw-12345678";
const CLIENTS: &str = "bastion:admin:clients";
const ACCOUNTS: &str = "bastion:admin:accounts";
const CLIENTS_READ: &str = "bastion:admin:clients:read";
const ACCOUNTS_READ: &str = "bastion:admin:accounts:read";
const BOTH: &str = "bastion:admin:clients bastion:admin:accounts";

struct Fixture {
    app: TestApp,
    server: TestServer,
    admin: Account,
    /// A second administrator, so that the first may be demoted.
    other: Account,
}

impl Fixture {
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(configure: impl FnOnce(&mut Config)) -> Self {
        let app = TestApp::builder()
            .configure(|config| {
                config.api_tokens.enabled = true;
                configure(config);
            })
            .build()
            .await;
        let admin = app.seed_account(ADMIN, PASSWORD, true).await;
        let other = app.seed_account(OTHER, PASSWORD, true).await;
        let mut server = TestServer::new(app.router.clone()).expect("test server");
        server.add_header(http::header::ORIGIN, app.state.config.server.origin.clone());
        Self {
            app,
            server,
            admin,
            other,
        }
    }

    async fn issue(&self, account: AccountId, scope: &str) -> (ApiTokenInfo, String) {
        let new = NewApiToken {
            account,
            name: "script".into(),
            scope: scope.parse().expect("a scope"),
            ttl: None,
        };
        let (info, token) =
            api_tokens::issue(&self.app.state.config.api_tokens, &self.app.state.db, new)
                .await
                .expect("issue a token");
        (info, token.revealed().to_owned())
    }

    /// A working token of the first administrator.
    async fn token(&self, scope: &str) -> String {
        self.issue(self.admin.id, scope).await.1
    }

    async fn send(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> TestResponse {
        let request = self.server.method(method, path).authorization_bearer(token);
        match body {
            Some(body) => request.json(&body).await,
            None => request.await,
        }
    }

    async fn get(&self, token: &str, path: &str) -> TestResponse {
        self.send(token, Method::GET, path, None).await
    }

    /// A session cookie as the server would have set it that long ago.
    fn session(&self, account: AccountId, age: SignedDuration) -> Cookie<'static> {
        use axum::response::IntoResponse as _;

        let key: Key = self.app.state.cookie_key.clone();
        let jar = PrivateCookieJar::new(key).add(cookie_signed_in_at(
            account,
            self.app.state.db.clock().now() - age,
            false,
        ));
        let response = jar.into_response();
        let set = response.headers()[header::SET_COOKIE]
            .to_str()
            .expect("ascii");
        let cookie = Cookie::parse(set.to_owned()).expect("a cookie");
        assert_eq!(cookie.name(), COOKIE_NAME);
        cookie
    }

    async fn create(&self, cookie: Cookie<'static>, body: Value) -> TestResponse {
        self.server
            .post("/api/api-tokens")
            .add_cookie(cookie)
            .json(&body)
            .await
    }

    async fn revoked(&self, id: TokenId) -> bool {
        let tokens = self.app.state.db.api_tokens().list().await.expect("list");
        tokens
            .iter()
            .find(|token| token.id == id)
            .expect("on record")
            .revoked_at
            .is_some()
    }
}

#[track_caller]
fn assert_status(response: &TestResponse, status: StatusCode) {
    assert_eq!(response.status_code(), status, "{}", response.text());
}

#[track_caller]
fn assert_challenge(response: &TestResponse, status: StatusCode, error: &str) {
    assert_status(response, status);
    let challenge = response.header(header::WWW_AUTHENTICATE);
    assert_eq!(
        challenge.to_str().expect("ascii"),
        format!("Bearer error=\"{error}\"")
    );
}

#[tokio::test]
async fn a_recently_signed_in_administrator_creates_a_token_which_administers() {
    let fx = Fixture::new().await;
    let cookie = fx.session(fx.admin.id, SignedDuration::ZERO);

    let response = fx
        .create(cookie, json!({ "name": "deploy", "scope": CLIENTS }))
        .await;
    assert_status(&response, StatusCode::CREATED);
    let created: Value = response.json();
    let token = created["token"].as_str().expect("a token");
    assert!(token.starts_with("bastion_api_"));
    assert_eq!(token.len(), "bastion_api_".len() + 43);
    assert_eq!(created["scope"], CLIENTS);
    let expires: Timestamp = created["expires_at"].as_str().unwrap().parse().unwrap();
    let days = expires.duration_since(Timestamp::now()).as_hours();
    assert!((30 * 24 - 1..=30 * 24).contains(&days), "{days}");

    assert_status(&fx.get(token, "/api/clients").await, StatusCode::OK);
    // No CSRF token or JSON content type is needed to change something.
    let response = fx
        .send(token, Method::DELETE, "/api/clients/nothing", None)
        .await;
    assert_ne!(response.status_code(), StatusCode::BAD_REQUEST);
    assert_ne!(response.status_code(), StatusCode::FORBIDDEN);

    // Neither the token nor its hash is ever listed.
    let session = fx.session(fx.admin.id, SignedDuration::ZERO);
    let listed = fx.server.get("/api/api-tokens").add_cookie(session).await;
    assert_status(&listed, StatusCode::OK);
    assert!(!listed.text().contains(token));
    let listed: Value = listed.json();
    assert!(listed[0].get("hash").is_none());
    assert_eq!(listed[0]["name"], "deploy");
    assert!(listed[0]["last_used_at"].is_string());
}

#[tokio::test]
async fn creating_a_token_needs_a_recent_sign_in() {
    let fx = Fixture::new().await;
    let stale = fx.session(fx.admin.id, SignedDuration::from_mins(11));
    let body = json!({ "name": "deploy", "scope": CLIENTS });

    let response = fx.create(stale.clone(), body).await;
    assert_status(&response, StatusCode::FORBIDDEN);
    assert!(response.text().contains("sign in again"));

    // The session is otherwise good.
    let listed = fx.server.get("/api/api-tokens").add_cookie(stale).await;
    assert_status(&listed, StatusCode::OK);
}

#[tokio::test]
async fn a_session_older_than_48_hours_is_refused() {
    let fx = Fixture::new().await;
    let old = fx.session(fx.admin.id, SignedDuration::from_hours(49));

    let response = fx.server.get("/api/accounts").add_cookie(old).await;

    assert_status(&response, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn no_bearer_token_creates_a_token() {
    let fx = Fixture::new().await;
    let token = fx.token(BOTH).await;
    let body = json!({ "name": "renewal", "scope": CLIENTS });

    let response = fx
        .send(&token, Method::POST, "/api/api-tokens", Some(body.clone()))
        .await;
    assert_challenge(&response, StatusCode::FORBIDDEN, "insufficient_scope");

    // Nor does a bearer token fall back to a good session beside it.
    let response = fx
        .server
        .post("/api/api-tokens")
        .add_cookie(fx.session(fx.admin.id, SignedDuration::ZERO))
        .authorization_bearer("bastion_api_nonsense")
        .json(&body)
        .await;
    assert_challenge(&response, StatusCode::UNAUTHORIZED, "invalid_token");
}

#[tokio::test]
async fn only_a_sensible_token_is_created() {
    let fx = Fixture::new().await;
    for body in [
        json!({ "name": "x" }),
        json!({ "name": "x", "scope": "" }),
        json!({ "name": "x", "scope": "openid" }),
        json!({ "name": "x", "scope": "bastion:account" }),
        json!({ "name": "x", "scope": "bastion:admin:keys" }),
        json!({ "name": " ", "scope": CLIENTS }),
        json!({ "name": "x", "scope": CLIENTS, "ttl": "91d" }),
        json!({ "name": "x", "scope": CLIENTS, "ttl": "1s" }),
        json!({ "name": "x", "scope": CLIENTS, "ttl": "soon" }),
    ] {
        let cookie = fx.session(fx.admin.id, SignedDuration::ZERO);
        let response = fx.create(cookie, body.clone()).await;
        assert!(
            response.status_code().is_client_error(),
            "{body}: {}",
            response.text()
        );
    }
    assert!(
        fx.app
            .state
            .db
            .api_tokens()
            .list()
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_short_maximum_lifetime_is_the_default() {
    let day = std::time::Duration::from_secs(24 * 3600);
    let fx = Fixture::with(|config| config.api_tokens.max_ttl = day).await;

    let (info, _) = fx.issue(fx.admin.id, CLIENTS).await;

    assert_eq!(info.expires_at, info.created_at + day);
}

#[tokio::test]
async fn a_token_is_held_to_its_scope() {
    let fx = Fixture::new().await;
    let clients = fx.token(CLIENTS).await;

    assert_status(&fx.get(&clients, "/api/clients").await, StatusCode::OK);
    let response = fx.get(&clients, "/api/accounts").await;
    assert_challenge(&response, StatusCode::FORBIDDEN, "insufficient_scope");
}

#[tokio::test]
async fn a_token_is_not_a_person() {
    let fx = Fixture::new().await;
    let token = fx.token(BOTH).await;

    for path in [
        "/api/account/@me/info",
        "/api/account/authorizations",
        "/api/oauth/userinfo",
        "/api/openapi.json",
    ] {
        let status = fx.get(&token, path).await.status_code();
        assert!(
            matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
            "{path}: {status}"
        );
    }
}

#[tokio::test]
async fn introspection_reports_an_api_token_as_inactive() {
    let fx = Fixture::new().await;
    let secret = fx
        .app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .expect("a secret");
    let token = fx.token(BOTH).await;

    let response = fx
        .server
        .post("/api/oauth/introspect")
        .authorization(format!(
            "Basic {}",
            data_encoding::BASE64.encode(format!("web-app:{secret}").as_bytes())
        ))
        .form(&[("token", token.as_str())])
        .await;

    assert_status(&response, StatusCode::OK);
    assert_eq!(response.json::<Value>()["active"], false);
}

#[tokio::test]
async fn a_token_which_is_unknown_expired_or_revoked_is_refused() {
    let fx = Fixture::new().await;
    let (info, token) = fx.issue(fx.admin.id, CLIENTS).await;

    let unknown = format!("{token}x");
    let response = fx.get(&unknown, "/api/clients").await;
    assert_challenge(&response, StatusCode::UNAUTHORIZED, "invalid_token");

    // An expired record, as if the token had been created long ago.
    let expired = ApiTokenInfo {
        id: TokenId::new(uuid::Uuid::now_v7()),
        created_at: Timestamp::now() - SignedDuration::from_hours(2),
        expires_at: Timestamp::now() - SignedDuration::from_hours(1),
        ..info.clone()
    };
    let secret = "bastion_api_expired";
    let hash =
        data_encoding::HEXLOWER.encode(&<sha2::Sha256 as sha2::Digest>::digest(secret.as_bytes()));
    assert!(
        fx.app
            .state
            .db
            .api_tokens()
            .create(&expired, &hash)
            .await
            .unwrap()
    );
    let response = fx.get(secret, "/api/clients").await;
    assert_challenge(&response, StatusCode::UNAUTHORIZED, "invalid_token");

    fx.app.state.db.api_tokens().revoke(info.id).await.unwrap();
    let response = fx.get(&token, "/api/clients").await;
    assert_challenge(&response, StatusCode::UNAUTHORIZED, "invalid_token");
}

#[tokio::test]
async fn turning_api_tokens_off_refuses_existing_ones() {
    let fx = Fixture::new().await;
    let token = fx.token(CLIENTS).await;

    // The same database, served with API tokens turned off.
    let mut config = fx.app.state.config.clone();
    config.api_tokens.enabled = false;
    let state = crate::server::AppState::new(config, fx.app.state.db.clone())
        .await
        .unwrap();
    let server = TestServer::new(crate::server::create_router(state)).unwrap();

    let response = server
        .get("/api/clients")
        .authorization_bearer(&token)
        .await;
    assert_challenge(&response, StatusCode::UNAUTHORIZED, "invalid_token");

    let response = server
        .post("/api/api-tokens")
        .add_cookie(fx.session(fx.admin.id, SignedDuration::ZERO))
        .json(&json!({ "name": "x", "scope": CLIENTS }))
        .await;
    assert_status(&response, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn demoting_disabling_or_deleting_the_account_revokes_for_good() {
    for action in ["demote", "disable", "delete"] {
        let fx = Fixture::new().await;
        let (info, token) = fx.issue(fx.admin.id, CLIENTS).await;
        let admin = fx.token(ACCOUNTS).await;
        let operator = fx.issue(fx.other.id, ACCOUNTS).await.1;
        let one = format!("/api/accounts/{}", fx.admin.id);

        let response = match action {
            "delete" => fx.send(&operator, Method::DELETE, &one, None).await,
            _ => {
                let path = format!("{one}/{action}");
                fx.send(&operator, Method::POST, &path, None).await
            }
        };
        assert_status(&response, StatusCode::NO_CONTENT);
        assert!(fx.revoked(info.id).await, "{action}");
        let response = fx.get(&admin, "/api/accounts").await;
        assert_challenge(&response, StatusCode::UNAUTHORIZED, "invalid_token");

        // Restoring the account does not bring the token back.
        if action != "delete" {
            let accounts = fx.app.state.db.accounts();
            accounts
                .administer(fx.admin.id, |account| {
                    account.admin = true;
                    account.status = crate::models::AccountStatus::Active;
                })
                .await
                .unwrap();
            let response = fx.get(&token, "/api/clients").await;
            assert_status(&response, StatusCode::UNAUTHORIZED);
        }
    }
}

#[tokio::test]
async fn setting_your_own_password_keeps_your_tokens() {
    let fx = Fixture::new().await;
    let (info, _) = fx.issue(fx.admin.id, CLIENTS).await;
    let manager = &fx.app.state.registration_manager;
    let db = &fx.app.state.db;

    manager
        .change_password(
            db,
            fx.admin.id,
            fx.admin.password.as_ref(),
            &Password::from("a new password".to_string()),
        )
        .await
        .unwrap();

    assert!(!fx.revoked(info.id).await);
}

#[tokio::test]
async fn completing_a_reset_revokes_the_accounts_tokens() {
    for reset in ["password", "passkey"] {
        let fx = Fixture::new().await;
        let (info, _) = fx.issue(fx.admin.id, CLIENTS).await;
        let (untouched, _) = fx.issue(fx.other.id, CLIENTS).await;
        let manager = &fx.app.state.registration_manager;
        let db = &fx.app.state.db;

        if reset == "password" {
            let link = manager.reset_password(db, fx.admin.id).await.unwrap();
            assert!(!fx.revoked(info.id).await, "only asking changes nothing");
            manager
                .finish_password_registration(
                    db,
                    link.token,
                    link.code.as_ref(),
                    &Password::from("a-new-password".to_string()),
                )
                .await
                .unwrap();
        } else {
            // Completing needs an authenticator, so only the link's transaction is run.
            let link = manager.reset_account(db, fx.admin.id).await.unwrap();
            assert!(!fx.revoked(info.id).await, "only asking changes nothing");
            db.registration_links()
                .complete(link.token, |_, existing| {
                    Ok::<_, crate::error::Error>(existing.expect("exists"))
                })
                .await
                .unwrap();
        }

        assert!(fx.revoked(info.id).await, "{reset}");
        assert!(!fx.revoked(untouched.id).await, "{reset}");
    }
}

#[tokio::test]
async fn adding_a_passkey_is_not_a_reset() {
    let fx = Fixture::new().await;
    let (info, _) = fx.issue(fx.admin.id, CLIENTS).await;
    let db = &fx.app.state.db;
    let link = fx
        .app
        .state
        .registration_manager
        .add_passkey(db, fx.admin.id)
        .await
        .unwrap();

    db.registration_links()
        .complete(link.token, |_, existing| {
            Ok::<_, crate::error::Error>(existing.expect("exists"))
        })
        .await
        .unwrap();

    assert!(!fx.revoked(info.id).await);
}

#[tokio::test]
async fn a_token_cannot_create_or_take_over_an_administrator() {
    let fx = Fixture::new().await;
    let token = fx.token(ACCOUNTS).await;
    let user = fx
        .app
        .seed_account("user@example.com", PASSWORD, false)
        .await;
    let other = fx.other.id;

    for (path, body) in [
        (
            "/api/accounts".to_owned(),
            Some(json!({ "email": "new@example.com", "admin": true })),
        ),
        (format!("/api/accounts/{}/promote", user.id), None),
        (
            format!("/api/accounts/{other}/reset"),
            Some(json!({ "credential": "passkey" })),
        ),
        (
            format!("/api/accounts/{other}/reset"),
            Some(json!({ "credential": "password" })),
        ),
    ] {
        let response = fx.send(&token, Method::POST, &path, body).await;
        assert_challenge(&response, StatusCode::FORBIDDEN, "insufficient_scope");
    }

    // The same things for someone who is not an administrator, and taking an
    // administrator away, are allowed.
    for (path, body, status) in [
        (
            "/api/accounts".to_owned(),
            Some(json!({ "email": "new@example.com" })),
            StatusCode::CREATED,
        ),
        (
            format!("/api/accounts/{}/reset", user.id),
            Some(json!({ "credential": "passkey" })),
            StatusCode::CREATED,
        ),
        (
            format!("/api/accounts/{other}/demote"),
            None,
            StatusCode::NO_CONTENT,
        ),
    ] {
        let response = fx.send(&token, Method::POST, &path, body).await;
        assert_status(&response, status);
    }
}

#[tokio::test]
async fn a_token_revokes_itself_whatever_its_scope() {
    let fx = Fixture::new().await;
    let token = fx.token(CLIENTS).await;

    let response = fx
        .send(&token, Method::DELETE, "/api/api-tokens/current", None)
        .await;
    assert_status(&response, StatusCode::NO_CONTENT);

    let response = fx.get(&token, "/api/clients").await;
    assert_status(&response, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn revoking_another_token_needs_the_accounts_scope() {
    let fx = Fixture::new().await;
    let (info, _) = fx.issue(fx.admin.id, CLIENTS).await;
    let path = format!("/api/api-tokens/{}", info.id);

    let clients = fx.token(CLIENTS).await;
    let response = fx.send(&clients, Method::DELETE, &path, None).await;
    assert_status(&response, StatusCode::FORBIDDEN);

    let accounts = fx.token(ACCOUNTS).await;
    let response = fx.send(&accounts, Method::DELETE, &path, None).await;
    assert_status(&response, StatusCode::NO_CONTENT);
    assert!(fx.revoked(info.id).await);

    let missing = format!("/api/api-tokens/{}", uuid::Uuid::now_v7());
    let response = fx.send(&accounts, Method::DELETE, &missing, None).await;
    assert_status(&response, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn records_are_kept_for_90_days_after_expiry() {
    let fx = Fixture::new().await;
    let (info, _) = fx.issue(fx.admin.id, CLIENTS).await;
    let tokens = fx.app.state.db.api_tokens();
    let expired = |days: i64| ApiTokenInfo {
        id: TokenId::new(uuid::Uuid::now_v7()),
        expires_at: Timestamp::now() - SignedDuration::from_hours(24 * days),
        ..info.clone()
    };
    let (kept, purged) = (expired(89), expired(91));
    tokens.create(&kept, "kept").await.unwrap();
    tokens.create(&purged, "purged").await.unwrap();

    fx.app.state.db.purge_expired().await.unwrap();

    let ids: Vec<TokenId> = tokens.list().await.unwrap().iter().map(|t| t.id).collect();
    assert!(ids.contains(&info.id) && ids.contains(&kept.id));
    assert!(!ids.contains(&purged.id));
}

#[tokio::test]
async fn the_account_page_creates_and_revokes_tokens() {
    let fx = Fixture::new().await;
    let cookie = fx.session(fx.admin.id, SignedDuration::ZERO);
    let csrf = fx.app.csrf_for(&cookie);
    let path = format!("/account/{}/api-tokens", fx.admin.id);

    let page = fx
        .server
        .get("/account/@me")
        .add_cookie(cookie.clone())
        .await;
    assert!(page.text().contains("Create API token"));

    let forged = fx
        .server
        .post(&path)
        .add_cookie(cookie.clone())
        .form(&[("name", "ui"), ("clients", "on"), ("csrf", "forged")])
        .await;
    assert_status(&forged, StatusCode::BAD_REQUEST);

    let created = fx
        .server
        .post(&path)
        .add_cookie(cookie.clone())
        .form(&[
            ("name", "ui"),
            ("clients", "on"),
            ("ttl", "7days"),
            ("csrf", &csrf),
        ])
        .await;
    assert_status(&created, StatusCode::OK);
    assert!(created.text().contains("bastion_api_"));
    let info = fx.app.state.db.api_tokens().list().await.unwrap().remove(0);
    assert_eq!(info.scope.to_string(), CLIENTS);

    let stale = fx.session(fx.admin.id, SignedDuration::from_mins(11));
    let page = fx
        .server
        .get("/account/@me")
        .add_cookie(stale.clone())
        .await;
    assert!(page.text().contains("href=\"/account/@me/api-tokens\""));
    assert!(!page.text().contains("Create API token"));
    assert!(page.text().contains("ui"));
    let refused = fx
        .server
        .post(&path)
        .add_cookie(stale.clone())
        .form(&[
            ("name", "ui"),
            ("clients", "on"),
            ("csrf", &fx.app.csrf_for(&stale)),
        ])
        .await;
    assert_status(&refused, StatusCode::SEE_OTHER);
    let location = refused.header(header::LOCATION);
    assert!(location.to_str().unwrap().starts_with("/login?return_to="));
    assert_eq!(fx.app.state.db.api_tokens().list().await.unwrap().len(), 1);

    // Another administrator manages neither from this account's page.
    let theirs = fx.session(fx.other.id, SignedDuration::ZERO);
    let refused = fx
        .server
        .post(&path)
        .add_cookie(theirs.clone())
        .form(&[
            ("name", "x"),
            ("clients", "on"),
            ("csrf", &fx.app.csrf_for(&theirs)),
        ])
        .await;
    assert_status(&refused, StatusCode::FORBIDDEN);
    let refused = fx
        .server
        .post(&format!("/account/@me/api-tokens/{}/revoke", info.id))
        .add_cookie(theirs.clone())
        .form(&[("csrf", &fx.app.csrf_for(&theirs))])
        .await;
    assert_status(&refused, StatusCode::FORBIDDEN);
    assert!(!fx.revoked(info.id).await);

    // They do see it on the owner's page, may not add to it, and may revoke it.
    let theirs = fx.session(fx.other.id, SignedDuration::ZERO);
    let page = fx
        .server
        .get(&format!("/account/{}", fx.admin.id))
        .add_cookie(theirs.clone())
        .await
        .text();
    assert!(page.contains(&format!("{}/revoke", info.id)), "{page}");
    assert!(!page.contains("Create API token"), "{page}");

    let revoked = fx
        .server
        .post(&format!("{path}/{}/revoke", info.id))
        .add_cookie(theirs.clone())
        .form(&[("csrf", &fx.app.csrf_for(&theirs))])
        .await;
    assert_status(&revoked, StatusCode::SEE_OTHER);
    assert!(fx.revoked(info.id).await);
}

/// Every operation an API token may call, from the OpenAPI document, with the scopes it says
/// will do: so that a route added later is held to this too.
async fn token_operations(fx: &Fixture) -> Vec<(Method, String, Vec<String>)> {
    let spec: Value = fx.server.get("/api/openapi.json").await.json();
    let mut found = Vec::new();
    for (path, item) in spec["paths"].as_object().expect("paths") {
        for (method, operation) in item.as_object().expect("a path item") {
            let scopes: Vec<String> = operation["security"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|requirement| requirement["api_token"].as_array())
                .flatten()
                .map(|scope| scope.as_str().expect("a scope").to_owned())
                .collect();
            // `DELETE /api/api-tokens/current` names no scope: any token may revoke itself.
            if !scopes.is_empty() {
                let method = method.to_uppercase().parse().expect("a method");
                found.push((method, path.clone(), scopes));
            }
        }
    }
    found
}

/// A path of the document, with ids which name nothing.
fn concrete(path: &str) -> String {
    let id = TokenId::new(uuid::Uuid::nil()).to_string();
    path.replace("{id}", &id)
        .replace("{publisher_id}", &id)
        .replace("{client_id}", "app")
        .replace("{client}", "app")
}

#[tokio::test]
async fn a_read_token_reads_and_changes_nothing() {
    let fx = Fixture::with(|config| {
        config.docs.require_login = false;
        // Or the registration endpoint is a `404` to everyone.
        config.oauth.registration.token = true;
    })
    .await;
    let operations = token_operations(&fx).await;

    for scope in [CLIENTS_READ, ACCOUNTS_READ] {
        let token = fx.token(scope).await;
        let (mut allowed, mut refused) = (0, 0);
        for (method, path, scopes) in &operations {
            let reads = scopes.iter().any(|accepted| accepted == scope);
            assert!(
                !reads || *method == Method::GET,
                "{method} {path} is documented as open to {scope}"
            );
            let body = (*method != Method::GET).then(|| json!({}));
            let response = fx.send(&token, method.clone(), &concrete(path), body).await;
            if reads {
                // Most name something which is not there.
                assert!(
                    matches!(
                        response.status_code(),
                        StatusCode::OK | StatusCode::NOT_FOUND
                    ),
                    "{method} {path}: {} {}",
                    response.status_code(),
                    response.text()
                );
                allowed += 1;
            } else {
                assert_eq!(
                    response.status_code(),
                    StatusCode::FORBIDDEN,
                    "{method} {path} with {scope}: {}",
                    response.text()
                );
                refused += 1;
            }
        }
        assert!(allowed >= 5, "{scope} reads {allowed}");
        assert!(refused >= 20, "{scope} is refused {refused}");
    }
}

/// An administrator's `GET` that no read scope reaches is one someone forgot.
#[tokio::test]
async fn every_administrative_read_is_open_to_a_read_scope() {
    let fx = Fixture::with(|config| config.docs.require_login = false).await;

    for (method, path, scopes) in token_operations(&fx).await {
        if method == Method::GET {
            assert!(
                scopes.iter().any(|scope| scope.ends_with(":read")),
                "{path} accepts only {scopes:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_dry_run_is_not_a_read() {
    let fx = Fixture::new().await;
    let token = fx.token(CLIENTS_READ).await;

    let response = fx
        .send(
            &token,
            Method::PUT,
            "/api/clients/app?dry_run=true",
            Some(json!({ "name": "app", "domains": ["app.example.com"] })),
        )
        .await;

    assert_status(&response, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_account_page_creates_a_read_token() {
    let fx = Fixture::new().await;
    let session = fx.session(fx.admin.id, SignedDuration::ZERO);
    let csrf = fx.app.csrf_for(&session);
    let response = fx
        .server
        .post(&format!("/account/{}/api-tokens", fx.admin.id))
        .add_cookie(session)
        .form(&[
            ("name", "agents"),
            ("clients_read", "on"),
            ("accounts_read", "on"),
            ("csrf", &csrf),
        ])
        .await;
    assert_status(&response, StatusCode::OK);

    let tokens = fx.app.state.db.api_tokens().list().await.expect("list");
    assert_eq!(
        tokens[0].scope.to_string(),
        "bastion:admin:clients:read bastion:admin:accounts:read"
    );
}

#[tokio::test]
async fn an_old_sign_in_is_made_again_before_creating_a_token() {
    let mut fx = Fixture::new().await;
    fx.server.save_cookies();
    let stale = fx.session(fx.admin.id, SignedDuration::from_mins(11));
    fx.server.add_cookie(stale);
    let location = |response: &TestResponse| {
        assert_status(response, StatusCode::SEE_OTHER);
        let location = response.header(header::LOCATION);
        location.to_str().expect("ascii").to_owned()
    };

    let sent = fx.server.get("/account/@me/api-tokens").await;
    let login = location(&sent);
    assert!(login.starts_with("/login?return_to="), "{login}");

    // The login page asks, although they are signed in, and as often as they load it.
    assert_eq!(location(&fx.server.get(&login).await), "/login");
    for _ in 0..2 {
        let page = fx.server.get("/login").await;
        assert_status(&page, StatusCode::OK);
        assert!(page.text().contains("Sign in again"));
    }
    // Going back without signing in does not get past it.
    let again = fx.server.get("/account/@me/api-tokens").await;
    assert_eq!(location(&again), login);

    let page = fx.server.get("/login").await.text();
    let csrf = page
        .split_once("name=\"csrf\" value=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .expect("a CSRF token")
        .0;
    let signed_in = fx
        .server
        .post("/login")
        .form(&[
            ("email", ADMIN),
            ("password", PASSWORD),
            ("via", "password"),
            ("csrf", csrf),
        ])
        .await;
    assert_eq!(location(&signed_in), "/account/@me/api-tokens");
    let form = location(&fx.server.get("/account/@me/api-tokens").await);
    assert_eq!(form, format!("/account/{}#api-tokens", fx.admin.id));
    let page = fx.server.get("/account/@me").await;
    assert!(page.text().contains("Create API token"));
}
