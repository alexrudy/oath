//! Shared scaffolding for the end-to-end tests.

use std::sync::LazyLock;

use axum_extra::extract::cookie::Key;
use axum_test::{TestResponse, TestServer};
use jaws::crypto::rsa::PrivateKey;
use jaws::crypto::rsa::pkcs8::{EncodePrivateKey, LineEnding};
use oath_testing::jwt::KeySet;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde::Serialize;

use crate::auth::middleware::cookie_key_to_pem;
use crate::config::Config;
use crate::db::Database;
use crate::db::entities::{COOKIE_KEY, JWT_PRIVATE_KEY};
use crate::models::Account;
use crate::oauth::testing::trust_keys;
use crate::passwords::Password;
use crate::server::{AppState, create_router};

/// RSA private key (PEM) generated once and shared across tests — RSA key generation is slow,
/// so paying for it per-test would dominate the suite runtime.
static RSA_PRIVATE_KEY: LazyLock<String> = LazyLock::new(|| {
    let mut rng = UnwrapErr(SysRng);
    let private = PrivateKey::new(&mut rng, 2048).expect("generate RSA private key");
    private
        .to_pkcs8_pem(LineEnding::LF)
        .expect("encode private key")
        .to_string()
});

/// Cookie key generated once
static TEST_COOKIE_KEY: LazyLock<Key> = LazyLock::new(Key::generate);

/// A fully wired Bastion application under test.
pub struct TestApp {
    /// The HTTP test client (cookies persist across requests).
    pub server: TestServer,
    /// The application state, for seeding data directly through the managers.
    pub state: AppState,
}

impl TestApp {
    /// Build a fresh application instance: in-memory database, generated keys, and password
    /// logins enabled (with insecure registration so links don't require an emailed code).
    pub async fn spawn() -> Self {
        Self::spawn_trusting(None).await
    }

    /// As [`TestApp::spawn`], also trusting `issuer` for trusted publishing.
    pub async fn spawn_trusting(issuer: Option<&KeySet>) -> Self {
        let mut config = Config::default();
        config.registration.allow_password_accounts = true;
        config.registration.allow_insecure = true;
        config.oauth.issuer = "http://localhost".to_string();

        let database = Database::in_memory().await.expect("open database");
        database.migrate().await.expect("migrate database");
        seed_keys(&database).await;
        if let Some(issuer) = issuer {
            trust_keys(&mut config, &database, issuer.jwks()).await;
        }

        let state = AppState::new(config, database)
            .await
            .expect("failed to build AppState");

        let mut server =
            TestServer::new(create_router(state.clone())).expect("failed to build TestServer");
        // Persist Set-Cookie responses (e.g. the session cookie) onto later requests.
        server.save_cookies();

        Self { server, state }
    }

    /// Mint a valid CSRF token, exactly as the server's own forms do.
    pub fn csrf(&self) -> String {
        self.state.csrf_manager.generate_token()
    }

    /// Create an active account with a password set, bypassing the HTTP registration flow.
    pub async fn seed_account(&self, email: &str, password: &str, admin: bool) -> Account {
        let mut account = Account::new(email.to_string());
        account
            .set_password(&Password::from(password.to_string()))
            .expect("hash password");
        account.admin = admin;
        self.state
            .account_manager
            .save_account(&self.state.db, &account)
            .await
            .expect("save account");
        account
    }

    /// Register an OAuth client. Returns the generated secret for confidential clients.
    pub async fn register_client(
        &self,
        client_id: &str,
        domain: &str,
        name: &str,
        confidential: bool,
    ) -> Option<String> {
        self.state
            .oauth_manager
            .register_client(&self.state.db, client_id, domain, name, confidential)
            .await
            .expect("register client")
            .map(|secret| secret.as_ref().to_string())
    }

    /// Perform a password login. The session cookie (on success) is retained for later
    /// requests because the test server persists cookies.
    pub async fn login(&self, email: &str, password: &str) -> TestResponse {
        #[derive(Serialize)]
        struct LoginBody<'a> {
            email: &'a str,
            password: &'a str,
            via: &'a str,
            csrf: &'a str,
        }

        let csrf = self.csrf();
        self.server
            .post("/login")
            .form(&LoginBody {
                email,
                password,
                via: "password",
                csrf: &csrf,
            })
            .await
    }
}

/// Seed the signing keys (RSA + cookie key) that [`AppState`] expects to find in the database.
async fn seed_keys(database: &Database) {
    let cookie_pem = cookie_key_to_pem(&TEST_COOKIE_KEY).expect("encode cookie key");

    database
        .keys()
        .put_all(&[
            (JWT_PRIVATE_KEY, RSA_PRIVATE_KEY.as_str()),
            (COOKIE_KEY, cookie_pem.as_str()),
        ])
        .await
        .expect("store keys");
}

/// Extract a single query parameter value from a URL or bare query string.
pub fn query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?').map(|(_, q)| q).unwrap_or(url);
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k != key {
            return None;
        }
        Some(
            percent_encoding::percent_decode_str(v)
                .decode_utf8()
                .map(|s| s.into_owned())
                .unwrap_or_else(|_| v.to_string()),
        )
    })
}

/// Decode a JWT's payload segment (the middle part) into JSON, without verifying the
/// signature — sufficient for asserting on claims in tests.
pub fn decode_jwt_payload(jwt: &str) -> serde_json::Value {
    use base64::Engine;
    let payload = jwt.split('.').nth(1).expect("jwt payload segment");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url-decode jwt payload");
    serde_json::from_slice(&bytes).expect("parse jwt payload as json")
}
