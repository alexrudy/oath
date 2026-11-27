//! Test fixtures for trusted publishing: a stand-in for the external OIDC
//! issuer (GitHub), and a way to read what the server logs.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use jaws::key::{JwkSet, PublicWebKey};
use jiff::Timestamp;
use oath_testing::jwt::KeySet;
use uuid::Uuid;

use crate::config::{Config, TrustedIssuerConfig};
use crate::db::Database;
use crate::models::{TrustedIssuer, TrustedPublisher, WebKeySet};

/// Key generation is slow, so the two keys are made once for the whole test run.
static TRUSTED: LazyLock<KeySet> = LazyLock::new(KeySet::generate);
static OTHER: LazyLock<KeySet> = LazyLock::new(KeySet::generate);

pub trait TrustedKeySet {
    fn trusted() -> &'static Self;
    fn untrusted() -> &'static Self;
    fn claims(&self, audience: &str, jti: &str) -> serde_json::Value;
    fn token(&self, audience: &str, jti: &str) -> String;
}

impl TrustedKeySet for KeySet {
    /// Returns the trusted key set for testing purposes.
    fn trusted() -> &'static KeySet {
        &TRUSTED
    }

    /// Returns the other key set for testing purposes.
    fn untrusted() -> &'static KeySet {
        &OTHER
    }

    /// The claims of a well-formed GitHub Actions token, valid now.
    fn claims(&self, audience: &str, jti: &str) -> serde_json::Value {
        let now = Timestamp::now().as_second();
        serde_json::json!({
            "iss": "https://token.actions.githubusercontent.com",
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
    fn token(&self, audience: &str, jti: &str) -> String {
        self.sign(self.claims(audience, jti))
    }
}

/// Trust this issuer: add it to the configuration, and store its keys.
pub async fn trust_keys(config: &mut Config, db: &Database, keys: JwkSet<PublicWebKey>) {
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
            keys: Arc::new(keys),
            fetched_at: Timestamp::now(),
        })
        .await
        .expect("store issuer keys");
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
