//! Keysets for JWT testing

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use axum::routing::get;
use axum::{Json, Router};
use jaws::crypto::{
    pkcs8::{DecodePrivateKey as _, EncodePrivateKey, LineEnding},
    rsa::{self, Generate, PrivateKey},
    signature::Keypair,
};
use jaws::key::{Identified, JwkSet, PublicWebKey, SigningWebKey};
use jaws::{SignatureBytes, Token};
use serde::Serialize;
use tokio::net::TcpListener;
use uuid::Uuid;

/// A lazy-loaded set of RSA keys for JWT testing.
#[derive(Debug)]
pub struct LazyKeySet {
    inner: OnceLock<KeySet>,
    name: &'static str,
}

impl LazyKeySet {
    /// Creates a new `LazyKeySet` with the given `id`.
    pub const fn new(name: &'static str) -> Self {
        Self {
            inner: OnceLock::new(),
            name,
        }
    }

    /// Returns a reference to the `KeySet`, loading it if necessary.
    pub fn get(&self) -> &KeySet {
        self.inner.get_or_init(|| KeySet::load(self.name))
    }
}

/// Represents a set of RSA keys for JWT testing.
#[derive(Debug, Clone)]
pub struct KeySet {
    key: Arc<SigningWebKey>,
    kid: Uuid,
}

const KEYS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/keys/");

impl KeySet {
    fn load(name: &str) -> Self {
        let path = Path::new(KEYS).join(format!("{}.pem", name));
        if std::fs::metadata(&path).is_ok() {
            let keys = std::fs::read_to_string(&path).unwrap_or_else(|error| {
                panic!("error reading keys from {}: {error}", path.display())
            });

            Self::from_pem(&keys, Uuid::now_v7())
        } else {
            Self::generate()
        }
    }

    /// Saves the key set to disk.
    pub fn save(&self, name: &str) -> PathBuf {
        let pem = self.to_pem();
        let path = Path::new(KEYS).join(format!("{name}.pem"));
        std::fs::write(&path, pem)
            .unwrap_or_else(|error| panic!("error writing keys to {}: {error}", path.display()));
        path
    }

    /// Creates a new `KeySet` with the given `SigningWebKey`.
    pub fn new(key: SigningWebKey, kid: Uuid) -> Self {
        Self {
            key: Arc::new(key),
            kid,
        }
    }

    /// Generates a new RSA key pair and returns a `KeySet` with the private key.
    pub fn generate() -> Self {
        Self::generate_for(Uuid::now_v7())
    }

    fn generate_for(kid: Uuid) -> Self {
        Self {
            key: Arc::new(SigningWebKey::RS256(rsa::pkcs1v15::SigningKey::new(
                PrivateKey::generate(),
            ))),
            kid,
        }
    }

    /// Returns the key ID of this key set.
    pub fn kid(&self) -> Uuid {
        self.kid
    }

    /// Returns the shared `KeySet` instance.
    pub fn keys() -> &'static KeySet {
        static KEYS: LazyKeySet = LazyKeySet::new("shared");
        KEYS.get()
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

    /// Signs the given claims like [`sign`](Self::sign), with `typ` as the header's type, or
    /// with no type at all if `typ` is `None`.
    pub fn sign_with_type<P: Serialize>(&self, claims: P, typ: Option<&str>) -> String {
        let mut token = Token::compact((), claims);
        *token.header_mut().key_id() = Some(self.kid.to_string());
        *token.header_mut().r#type() = typ.map(str::to_owned);

        token
            .sign::<_, SignatureBytes>(&*self.key)
            .expect("sign")
            .rendered()
            .expect("render")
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

    /// Creates a new `KeySet` from a PEM-encoded private key.
    pub fn from_pem(pem: &str, kid: Uuid) -> Self {
        let key = SigningWebKey::RS256(
            rsa::PrivateKey::from_pkcs8_pem(pem)
                .expect("decode private key")
                .into(),
        );
        Self::new(key, kid)
    }
}

/// Serves the shared test key set's JWKS, as a provider's `jwks_uri` does, and returns the
/// URL it is at.
pub async fn serve_jwks() -> String {
    let jwks = Json(KeySet::keys().jwks());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/jwks.json", listener.local_addr().unwrap());
    let router = Router::new().route("/jwks.json", get(async move || jwks));
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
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
