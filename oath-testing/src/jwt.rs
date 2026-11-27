//! Keysets for JWT testing

use std::sync::{Arc, LazyLock};

use jaws::{
    SignatureBytes, Token,
    crypto::{
        pkcs8::{EncodePrivateKey, LineEnding},
        rsa::{self, Generate, PrivateKey},
        signature::Keypair,
    },
    key::{Identified, JwkSet, PublicWebKey, SigningWebKey},
};
use jiff::Timestamp;
use serde::Serialize;
use uuid::Uuid;

/// Key generation is slow, so the two keys are made once for the whole test run.
static TRUSTED: LazyLock<KeySet> = LazyLock::new(KeySet::generate);
static OTHER: LazyLock<KeySet> = LazyLock::new(KeySet::generate);

/// Represents a set of RSA keys for JWT testing.
#[derive(Debug, Clone)]
pub struct KeySet {
    key: Arc<SigningWebKey>,
    kid: Uuid,
}

impl KeySet {
    /// Generates a new RSA key pair and returns a `KeySet` with the private key.
    pub fn generate() -> Self {
        Self {
            key: Arc::new(SigningWebKey::RS256(rsa::pkcs1v15::SigningKey::new(
                PrivateKey::generate(),
            ))),
            kid: Uuid::new_v4(),
        }
    }

    /// Returns the JWKS for this key set.
    pub fn jwks(&self) -> JwkSet<PublicWebKey> {
        let key: PublicWebKey = self
            .key
            .verifying_key()
            .try_into()
            .expect("invalid public web key:");

        JwkSet::from(vec![
            Identified::unidentified(key).with_id(self.kid.to_string()),
        ])
    }

    /// Returns the trusted key set for testing purposes.
    pub fn trusted() -> &'static KeySet {
        &TRUSTED
    }

    /// Returns the other key set for testing purposes.
    pub fn untrusted() -> &'static KeySet {
        &OTHER
    }

    /// Signs the given claims using the key and returns the compact JWT string.
    pub fn sign<P: Serialize>(&self, claims: P) -> String {
        let mut token = Token::compact((), claims);
        *token.header_mut().key_id() = Some(self.kid.to_string());

        token
            .sign::<_, SignatureBytes>(&*self.key)
            .expect("sign")
            .rendered()
            .expect("render")
    }

    /// The claims of a well-formed GitHub Actions token, valid now.
    pub fn claims(&self, audience: &str, jti: &str) -> serde_json::Value {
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
    pub fn token(&self, audience: &str, jti: &str) -> String {
        self.sign(self.claims(audience, jti))
    }

    /// The private key of this JWT's signing key, encoded as a PEM string.
    pub fn to_pem(&self) -> String {
        match (*self.key).clone() {
            SigningWebKey::RS256(key) => key
                .to_pkcs8_pem(LineEnding::LF)
                .expect("encode private key")
                .to_string(),
            _ => panic!("unsupported signing key type"),
        }
    }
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
