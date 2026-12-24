//! Test fixtures for trusted publishing: a stand-in for the external OIDC
//! issuer (GitHub).

use std::sync::Arc;

use jaws::key::{JwkSet, PublicWebKey};
use jiff::Timestamp;
use oath_jwks::WebKeySet;
use oath_testing::jwt::{KeySet, LazyKeySet};

use crate::config::{GITHUB_ISS, TrustedIssuerConfig, TrustedPublishingConfig};
use crate::db::Database;
use crate::models::TrustedIssuer;

pub use bastion_store::models::trust::testing::publisher;

/// Key generation is slow, so the keys are read from disk when `just test-keys` has
/// made them. Otherwise each test process generates the ones it uses.
static TRUSTED: LazyKeySet = LazyKeySet::new("shared");
static OTHER: LazyKeySet = LazyKeySet::new("other");

/// The keys of a stand-in external issuer.
pub trait TrustedKeySet {
    /// The keys of the issuer which is trusted.
    fn trusted() -> &'static Self;
    /// Keys which no configuration trusts.
    fn untrusted() -> &'static Self;
    /// The claims of a well-formed token for `audience` with the id `jti`, valid now.
    fn claims(&self, audience: &str, jti: &str) -> serde_json::Value;
    /// A signed token carrying [`claims`](Self::claims).
    fn token(&self, audience: &str, jti: &str) -> String;
}

impl TrustedKeySet for KeySet {
    /// Returns the trusted key set for testing purposes.
    fn trusted() -> &'static KeySet {
        TRUSTED.get()
    }

    /// Returns the other key set for testing purposes.
    fn untrusted() -> &'static KeySet {
        OTHER.get()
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

/// Trust the GitHub issuer: add it to the configuration, and store its keys.
pub async fn trust_keys(
    config: &mut TrustedPublishingConfig,
    db: &Database,
    keys: JwkSet<PublicWebKey>,
) {
    let claims = serde_json::from_value(serde_json::json!({})).expect("no expected claims");
    config.issuers.insert(
        TrustedIssuer::GITHUB,
        TrustedIssuerConfig {
            claims,
            jwks_uri: Some("https://issuer.example/jwks".into()),
            ..Default::default()
        },
    );
    db.web_keys()
        .insert(WebKeySet {
            issuer: GITHUB_ISS.into(),
            uri: "https://issuer.example/jwks".parse().unwrap(),
            keys: Arc::new(keys),
            fetched_at: Timestamp::now(),
        })
        .await
        .expect("store issuer keys");
}
