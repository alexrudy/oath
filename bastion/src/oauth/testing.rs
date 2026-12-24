//! Test fixtures for trusted publishing: a stand-in for the external OIDC
//! issuer (GitHub), and a way to read what the server logs.

use jiff::Timestamp;
use oath_testing::jwt::{KeySet, LazyKeySet};

pub(crate) use crate::models::trust::testing::publisher;
pub(crate) use crate::testing::trust_keys;

/// Key generation is slow, so the keys are read from disk when `just test-keys` has
/// made them. Otherwise each test process generates the ones it uses.
static TRUSTED: LazyKeySet = LazyKeySet::new("shared");
static OTHER: LazyKeySet = LazyKeySet::new("other");

pub trait TrustedKeySet {
    fn trusted() -> &'static Self;
    fn untrusted() -> &'static Self;
    fn claims(&self, audience: &str, jti: &str) -> serde_json::Value;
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
