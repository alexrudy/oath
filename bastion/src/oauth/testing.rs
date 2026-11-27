//! Test fixtures for trusted publishing: a stand-in for the external OIDC
//! issuer (GitHub), and a way to read what the server logs.

use std::cell::RefCell;
use std::io;
use std::sync::{Arc, LazyLock, Mutex, Once};
use std::time::Duration;

use jaws::Token;
use jaws::crypto::rsa;
use jaws::crypto::rsa::PrivateKey;
use jaws::crypto::rsa::pkcs1v15::SigningKey;
use jaws::crypto::sha2::Sha256;
use jaws::key::{JsonWebKey, JwkSet, PublicWebKey};
use jiff::Timestamp;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

use crate::config::{Config, TrustedIssuerConfig};
use crate::db::Database;
use crate::models::{TrustedIssuer, TrustedPublisher, WebKeySet};

/// Key generation is slow, so the two keys are made once for the whole test run.
static TRUSTED: LazyLock<ExternalIssuer> = LazyLock::new(ExternalIssuer::generate);
static OTHER: LazyLock<ExternalIssuer> = LazyLock::new(ExternalIssuer::generate);

/// An external OIDC issuer: signs tokens, and publishes the keys to verify them.
#[derive(Clone)]
pub struct ExternalIssuer {
    key: SigningKey<Sha256>,
    jwks: JwkSet<PublicWebKey>,
}

impl ExternalIssuer {
    fn generate() -> Self {
        let private = PrivateKey::new(&mut UnwrapErr(SysRng), 2048).expect("generate RSA key");
        let jwk = JsonWebKey::build(&private.to_public_key());
        let jwks = serde_json::from_value(serde_json::json!({ "keys": [jwk] })).expect("JWKS");
        Self {
            key: SigningKey::new(private),
            jwks,
        }
    }

    /// The keys that verify this issuer's tokens, as the issuer publishes them.
    pub fn key_set(&self) -> JwkSet<PublicWebKey> {
        self.jwks.clone()
    }

    /// The issuer Bastion is configured to trust.
    pub fn trusted() -> Self {
        TRUSTED.clone()
    }

    /// A different issuer, whose keys Bastion does not have. Its tokens are forgeries.
    pub fn untrusted() -> Self {
        OTHER.clone()
    }

    /// Sign arbitrary claims.
    pub fn sign(&self, claims: serde_json::Value) -> String {
        Token::compact((), claims)
            .sign::<_, rsa::pkcs1v15::Signature>(&self.key)
            .expect("sign")
            .rendered()
            .expect("render")
    }

    /// The claims of a well-formed GitHub Actions token, valid now.
    pub fn claims(&self, audience: &str, jti: &str) -> serde_json::Value {
        let now = Timestamp::now().as_second();
        serde_json::json!({
            "iss": TrustedIssuer::GitHub.iss(),
            "aud": audience,
            "jti": jti,
            "sub": "repo:me/repo:ref:refs/heads/main",
            "repository": "me/repo",
            "iat": now,
            "nbf": now,
            "exp": now + 300,
        })
    }

    /// A well-formed token for `audience`, from repository `me/repo`.
    pub fn token(&self, audience: &str, jti: &str) -> String {
        self.sign(self.claims(audience, jti))
    }

    /// Trust this issuer: add it to the configuration, and store its keys.
    pub async fn trust(&self, config: &mut Config, db: &Database) {
        let claims = serde_json::from_value(serde_json::json!({})).expect("no expected claims");
        config.trusted.issuers.insert(
            TrustedIssuer::GitHub,
            TrustedIssuerConfig {
                claims,
                jwks_uri: Some("https://issuer.example/jwks".into()),
                ..Default::default()
            },
        );
        db.web_keys()
            .insert(WebKeySet {
                issuer: TrustedIssuer::GitHub.to_string(),
                uri: "https://issuer.example/jwks".parse().unwrap(),
                keys: Arc::new(self.jwks.clone()),
                fetched_at: Timestamp::now(),
            })
            .await
            .expect("store issuer keys");
    }
}

/// A publisher for `client_id` that requires repository `me/repo`.
pub fn publisher(client_id: &str) -> TrustedPublisher {
    TrustedPublisher {
        id: Uuid::now_v7(),
        issuer: TrustedIssuer::GitHub,
        client_id: client_id.into(),
        claims: [("repository".to_string(), "me/repo".to_string())].into(),
        scopes: "publish read".parse().unwrap(),
        lifetime: Duration::from_secs(600),
        created_at: Timestamp::now(),
    }
}

/// What was logged on this thread while the guard from [`capture_logs`] is alive.
#[derive(Clone, Default)]
pub struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

thread_local! {
    /// Where this thread's log output goes, while a test is capturing it.
    static CAPTURE: RefCell<Option<Logs>> = const { RefCell::new(None) };
}

/// Writes each event to the capturing test on the current thread, if there is
/// one, and discards it otherwise.
#[derive(Clone, Copy)]
struct Router;

impl io::Write for Router {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        CAPTURE.with(|capture| {
            if let Some(logs) = &*capture.borrow() {
                logs.0.lock().unwrap().extend_from_slice(buf);
            }
        });
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Router {
    type Writer = Router;

    fn make_writer(&self) -> Self::Writer {
        *self
    }
}

/// Ends the capture when dropped.
pub struct CaptureGuard;

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        CAPTURE.with(|capture| *capture.borrow_mut() = None);
    }
}

/// Record what is logged on this thread until the guard is dropped. Only
/// meaningful in a single-threaded `#[tokio::test]`, where the code under test
/// runs on the test's own thread.
///
/// One global subscriber serves every test, and output is routed to the test
/// capturing on the thread that logged it. Per-test subscribers do not work
/// here: `tracing` caches whether each log call site is enabled, and tests
/// running in parallel race over that cache, so some capture nothing.
pub fn capture_logs() -> (Logs, CaptureGuard) {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_writer(Router)
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        // Fails only if something else already installed one; capture then
        // simply sees nothing and the tests that depend on it will say so.
        let _ = tracing::subscriber::set_global_default(subscriber);
    });

    let logs = Logs::default();
    CAPTURE.with(|capture| *capture.borrow_mut() = Some(logs.clone()));
    (logs, CaptureGuard)
}
