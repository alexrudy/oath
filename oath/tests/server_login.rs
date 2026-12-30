//! End-to-end test of the optional `server` feature.
//!
//! Drives a built `OAuth2Router` through the full
//! `/auth/login` → `/auth/callback` → `/auth/logout` round-trip,
//! using `ScriptedMock` as the OAuth2 transport and `MemoryStorage` as
//! the `Driver` behind `JsonFileUserStore`.

#![cfg(feature = "server")]

use axum::Router;
use axum::body::Body;
use cookie::Key;
use http::{Request, StatusCode, Uri, header};
use oath::server::{
    Identity, IdentityResolver, InMemorySessionStore, JsonFileUserStore, OAuth2Router,
    OAuth2RouterConfig, SessionData, SessionId, SessionStore,
};
use oath::{ScopeSet, TokenEndpoint};
use oath_testing::jwt::KeySet;
use oath_testing::mock::ScriptedMock;
use secret::Secret;
use serde::{Deserialize, Serialize};
use storage::MemoryStorage;
use storage_driver::Driver as _;
use tower::ServiceExt as _;

const APP_BUCKET: &str = "users";
const ISSUER: &str = "https://provider.example.com";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct AppUser {
    email: String,
    sub: String,
}

fn id_token(sub: &str, email: &str, nonce: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = serde_json::json!({
        "iat": now,
        "exp": now + 3600,
        "iss": ISSUER,
        "nonce": nonce,
        "sub": sub,
        "email": email,
        "email_verified": true,
        "aud": "the-client",
    });

    KeySet::keys().sign(payload)
}

fn token_response_bytes(id_tok: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "access_token": "atok",
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": "rtok",
        "id_token": id_tok,
    }))
    .unwrap()
}

struct Setup {
    router: Router,
    mock: ScriptedMock,
    sub: String,
    email: String,
    storage: std::sync::Arc<MemoryStorage>,
}

async fn setup_router(id_tok_sub: &str, id_tok_email: &str) -> Setup {
    setup_router_with(
        id_tok_sub,
        id_tok_email,
        InMemorySessionStore::default(),
        OAuth2RouterConfig::default(),
    )
}

fn setup_router_with(
    id_tok_sub: &str,
    id_tok_email: &str,
    sessions: impl SessionStore,
    config: OAuth2RouterConfig,
) -> Setup {
    let mock = ScriptedMock::new();

    let endpoint = TokenEndpoint::builder()
        .client_id("the-client")
        .client_secret(Secret::from("the-secret"))
        .issuer(ISSUER)
        .auth_uri(
            "https://provider.example.com/oauth/authorize"
                .parse()
                .unwrap(),
        )
        .token_uri("https://provider.example.com/oauth/token".parse().unwrap())
        .redirect_uri("https://app.example.com/auth/callback".parse().unwrap())
        .keys(KeySet::keys().jwks())
        .transport(mock.clone())
        .build()
        .unwrap();

    let storage = std::sync::Arc::new(MemoryStorage::with_buckets(&[APP_BUCKET]));

    let storage_for_users = storage.clone();
    let users: JsonFileUserStore<_, AppUser> =
        JsonFileUserStore::new(SharedStorage(storage_for_users), APP_BUCKET);

    let identity = IdentityResolver::new(|tokens| async move {
        let claims = tokens.claims.expect("ID Claims were validated");
        Ok(Identity {
            username: claims.sub.clone(),
            data: AppUser {
                email: claims.email.clone().unwrap_or_default(),
                sub: claims.sub.clone(),
            },
        })
    });

    let scopes: ScopeSet = "openid email".parse().unwrap();

    let router =
        OAuth2Router::<_, _, Uri>::new(endpoint, sessions, users, identity, Key::generate())
            .config(config)
            .scopes(scopes)
            .secure_cookies(false)
            .into_router();

    Setup {
        router,
        mock,
        sub: id_tok_sub.to_owned(),
        email: id_tok_email.to_owned(),
        storage,
    }
}

// SharedStorage is a thin newtype that lets us hand the MemoryStorage to
// the UserStore by value while still keeping a handle for assertions.
#[derive(Debug)]
struct SharedStorage(std::sync::Arc<MemoryStorage>);

#[async_trait::async_trait]
impl storage_driver::Driver for SharedStorage {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn scheme(&self) -> &str {
        self.0.scheme()
    }
    async fn delete(
        &self,
        bucket: &str,
        remote: &camino::Utf8Path,
    ) -> Result<(), storage_driver::StorageError> {
        self.0.delete(bucket, remote).await
    }
    async fn metadata(
        &self,
        bucket: &str,
        remote: &camino::Utf8Path,
    ) -> Result<storage_driver::Metadata, storage_driver::StorageError> {
        self.0.metadata(bucket, remote).await
    }
    async fn upload(
        &self,
        bucket: &str,
        remote: &camino::Utf8Path,
        reader: &mut storage_driver::Reader<'_>,
    ) -> Result<(), storage_driver::StorageError> {
        self.0.upload(bucket, remote, reader).await
    }
    async fn download(
        &self,
        bucket: &str,
        remote: &camino::Utf8Path,
        writer: &mut storage_driver::Writer<'_>,
    ) -> Result<(), storage_driver::StorageError> {
        self.0.download(bucket, remote, writer).await
    }
    async fn list(
        &self,
        bucket: &str,
        prefix: Option<&camino::Utf8Path>,
    ) -> Result<Vec<String>, storage_driver::StorageError> {
        self.0.list(bucket, prefix).await
    }
}

impl Setup {
    /// Script the token endpoint's response, with an ID token answering the
    /// `nonce` from the authorization URL the provider was sent.
    fn respond_to_login(&self, authorize_url: &str) {
        let url: url::Url = authorize_url.parse().unwrap();
        let nonce = url
            .query_pairs()
            .find(|(k, _)| k == "nonce")
            .map(|(_, v)| v.into_owned())
            .expect("authorize URL must carry a nonce param");
        self.mock.enqueue_json(
            "/oauth/token",
            StatusCode::OK,
            &token_response_bytes(&id_token(&self.sub, &self.email, &nonce)),
        );
    }
}

fn extract_cookie_value(headers: &http::HeaderMap, cookie_name: &str) -> Option<String> {
    headers.get_all(header::SET_COOKIE).iter().find_map(|hv| {
        let s = hv.to_str().ok()?;
        let (name_value, _) = s.split_once(';').unwrap_or((s, ""));
        let (name, value) = name_value.split_once('=')?;
        if name.trim() == cookie_name {
            Some(value.trim().to_owned())
        } else {
            None
        }
    })
}

#[tokio::test]
async fn login_callback_logout_round_trip() {
    let _ = tracing_subscriber::fmt::try_init();
    let setup = setup_router("user-sub-123", "alice@example.com").await;
    let router = setup.router.clone();

    // --- GET /auth/login -------------------------------------------------
    let login_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert!(
        login_resp.status().is_redirection(),
        "login should redirect, got {}",
        login_resp.status(),
    );

    let location = login_resp
        .headers()
        .get(header::LOCATION)
        .expect("login response must include Location")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        location.starts_with("https://provider.example.com/oauth/authorize?"),
        "Location was {location}",
    );

    // Parse state out of the redirect URL — the provider would echo it back.
    let url: url::Url = location.parse().unwrap();
    let echoed_state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("authorize URL must carry a state param");

    setup.respond_to_login(&location);

    let preauth_value = extract_cookie_value(login_resp.headers(), "oath_preauth")
        .expect("login response must set the preauth cookie");
    let preauth_cookie = format!("oath_preauth={preauth_value}");

    // --- GET /auth/callback ---------------------------------------------
    let callback_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/auth/callback?code=the-code&state={echoed_state}"))
                .header(header::COOKIE, &preauth_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert!(
        callback_resp.status().is_redirection(),
        "callback should redirect, got {}",
        callback_resp.status(),
    );
    let dest = callback_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(dest, "/");

    // Session cookie is set, preauth cookie is cleared (Max-Age=0).
    let session_value = extract_cookie_value(callback_resp.headers(), "oath_session")
        .expect("callback must set the session cookie");
    let cleared_preauth: Vec<_> = callback_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter(|hv| {
            let s = hv.to_str().unwrap_or("");
            s.starts_with("oath_preauth=") && s.contains("Max-Age=0")
        })
        .collect();
    assert_eq!(
        cleared_preauth.len(),
        1,
        "preauth cookie should be cleared on callback",
    );

    // User should be persisted in storage.
    let mut buf = Vec::<u8>::new();
    setup
        .storage
        .download(APP_BUCKET, "users/user-sub-123.json".into(), &mut buf)
        .await
        .expect("user file should exist after callback");
    let user: AppUser = serde_json::from_slice(&buf).unwrap();
    assert_eq!(
        user,
        AppUser {
            email: "alice@example.com".into(),
            sub: "user-sub-123".into(),
        }
    );

    // --- POST /auth/logout ----------------------------------------------
    let session_cookie = format!("oath_session={session_value}");
    let logout_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(http::Method::POST)
                .uri("/auth/logout")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert!(logout_resp.status().is_redirection());
    let cleared_session: Vec<_> = logout_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter(|hv| {
            let s = hv.to_str().unwrap_or("");
            s.starts_with("oath_session=") && s.contains("Max-Age=0")
        })
        .collect();
    assert_eq!(cleared_session.len(), 1);

    // The token endpoint mock should have been hit exactly once.
    assert_eq!(setup.mock.count_for("/oauth/token"), 1);
}

/// Drive login (at `login_uri`) and the callback; return the callback's
/// redirect target.
async fn login_then_callback(login_uri: &str) -> String {
    let setup = setup_router("user-sub", "user@example.com").await;
    let router = setup.router.clone();

    let login = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(login_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let location_str = login.headers()[header::LOCATION].to_str().unwrap();
    setup.respond_to_login(location_str);
    let location: url::Url = location_str.parse().unwrap();
    let state = location
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let preauth = format!(
        "oath_preauth={}",
        extract_cookie_value(login.headers(), "oath_preauth").unwrap()
    );

    let callback = router
        .oneshot(
            Request::builder()
                .uri(format!("/auth/callback?code=c&state={state}"))
                .header(header::COOKIE, &preauth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        callback.status().is_redirection(),
        "{:?}",
        callback
            .extensions()
            .get::<std::sync::Arc<oath::server::ServerError>>()
    );
    callback.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn callback_redirects_to_return_to() {
    assert_eq!(
        login_then_callback("/auth/login?return_to=%2Fprofile%3Ftab%3D1%26x%3D2").await,
        "/profile?tab=1&x=2"
    );
}

#[tokio::test]
async fn unsafe_return_to_falls_back_to_login_landing() {
    for return_to in [
        "%2F%2Fevil.example.com",
        "%2F%5Cevil.example.com",
        "%2Fauth%2Flogin",
    ] {
        assert_eq!(
            login_then_callback(&format!("/auth/login?return_to={return_to}")).await,
            "/",
            "{return_to}"
        );
    }
}

#[tokio::test]
async fn callback_without_preauth_cookie_is_400() {
    let setup = setup_router("anything", "anything").await;
    let response = setup
        .router
        .oneshot(
            Request::builder()
                .uri("/auth/callback?code=x&state=y")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn callback_with_state_mismatch_is_400() {
    let setup = setup_router("user-sub", "user@example.com").await;
    let router = setup.router.clone();

    // Drive login to capture a real preauth cookie.
    let login = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/auth/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let preauth = format!(
        "oath_preauth={}",
        extract_cookie_value(login.headers(), "oath_preauth").unwrap()
    );

    let response = router
        .oneshot(
            Request::builder()
                .uri("/auth/callback?code=x&state=wrong-state-value")
                .header(header::COOKIE, &preauth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // Nothing should have been written to user storage.
    assert!(
        setup
            .storage
            .list(APP_BUCKET, None)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn callback_with_provider_error_query_is_400() {
    let setup = setup_router("user-sub", "user@example.com").await;
    let response = setup
        .router
        .oneshot(
            Request::builder()
                .uri("/auth/callback?error=access_denied&error_description=user%20said%20no")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// A session store which refuses to be used.
struct NoSessions;

#[async_trait::async_trait]
impl SessionStore for NoSessions {
    type Error = std::io::Error;

    async fn create(&self, _: SessionData) -> Result<SessionId, Self::Error> {
        Err(std::io::Error::other("nobody signed in"))
    }
    async fn get(&self, _: &SessionId) -> Result<Option<SessionData>, Self::Error> {
        Err(std::io::Error::other("nobody signed in"))
    }
    async fn delete(&self, _: &SessionId) -> Result<(), Self::Error> {
        Err(std::io::Error::other("nobody signed in"))
    }
}

async fn get(router: &Router, uri: &str, cookie: Option<&str>) -> http::Response<Body> {
    let mut request = Request::builder().uri(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    router
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

/// Begin a login; returns the `state` sent to the provider and the pre-auth cookie.
async fn begin_login(setup: &Setup, uri: &str) -> (String, String) {
    let login = get(&setup.router, uri, None).await;
    assert!(login.status().is_redirection(), "{}", login.status());
    let location = login.headers()[header::LOCATION].to_str().unwrap();
    setup.respond_to_login(location);
    let state = location
        .parse::<url::Url>()
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let cookie = extract_cookie_value(login.headers(), "oath_preauth").unwrap();
    (state, format!("oath_preauth={cookie}"))
}

/// Anyone can request the login route, so it must not make the server store anything.
#[tokio::test]
async fn login_does_not_use_the_session_store() {
    let setup = setup_router_with("sub", "a@example.com", NoSessions, Default::default());
    let login = get(&setup.router, "/auth/login", None).await;
    assert!(login.status().is_redirection(), "{}", login.status());
}

/// The browser's `Max-Age` is only advice: the server must refuse an old login itself.
#[tokio::test]
async fn callback_refuses_an_expired_login() {
    let config = OAuth2RouterConfig {
        preauth_ttl: std::time::Duration::ZERO,
        ..Default::default()
    };
    let setup = setup_router_with(
        "sub",
        "a@example.com",
        InMemorySessionStore::default(),
        config,
    );
    let (state, cookie) = begin_login(&setup, "/auth/login").await;
    let callback = get(
        &setup.router,
        &format!("/auth/callback?code=c&state={state}"),
        Some(&cookie),
    )
    .await;
    assert_eq!(callback.status(), StatusCode::BAD_REQUEST);
    assert_eq!(setup.mock.count_for("/oauth/token"), 0);
}

/// Browsers drop a cookie over 4096 bytes, which would make the login fail. Each quote is
/// two bytes in the cookie's JSON.
#[tokio::test]
async fn an_overlong_return_to_is_dropped_and_login_still_works() {
    let setup = setup_router("sub", "a@example.com").await;
    let long = "%22".repeat(2000);
    let (state, cookie) = begin_login(&setup, &format!("/auth/login?return_to=%2F{long}")).await;
    assert!(cookie.len() < 4096, "{}", cookie.len());
    let callback = get(
        &setup.router,
        &format!("/auth/callback?code=c&state={state}"),
        Some(&cookie),
    )
    .await;
    assert_eq!(callback.headers()[header::LOCATION], "/");
}
