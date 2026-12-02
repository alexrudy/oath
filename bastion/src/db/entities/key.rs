use jaws::key::{JwkSet, PublicWebKey};
use toasty::Json;
use uuid::Uuid;

/// Well-known [`SigningKeyRow::name`] for the first RSA private key that signs JWTs
/// and CSRF tokens (PKCS#8 PEM). Keys made by rotation are named `jwt:{kid}`.
pub const JWT_PRIVATE_KEY: &str = "jwt_private";

/// Well-known [`SigningKeyRow::name`] for the cookie jar key (PEM).
pub const COOKIE_KEY: &str = "cookie";

/// [`SigningKeyRow::kind`] of a key which signs JWTs and CSRF tokens.
pub const KIND_PRIVATE: &str = "Private";

/// [`SigningKeyRow::kind`] of the cookie jar key.
pub const KIND_COOKIE: &str = "Cookie";

/// A secret key, stored as PEM text under a well-known name.
///
/// The public key is not stored: it is derived from the private key.
#[derive(Debug, toasty::Model)]
#[table = "signing_keys"]
pub struct SigningKeyRow {
    #[key]
    pub name: String,

    pub kid: Uuid,

    pub pem: String,

    /// What the key is for: [`KIND_PRIVATE`] (a JWT signing key) or [`KIND_COOKIE`].
    pub kind: Option<String>,

    /// The JWS algorithm of a signing key, such as `RS256`.
    pub algorithm: Option<String>,

    pub created_at: i64,
}

/// A public web key set, stored as JSON under the issuer's `iss` URL
#[derive(Debug, toasty::Model)]
#[table = "web_keys"]
pub struct WebKeyRow {
    /// The `iss` URL of the issuer of this key set.
    #[key]
    pub issuer: String,

    /// The URI of the JWKS endpoint for this key set.
    pub uri: String,

    /// The keys in this key set.
    #[column(type = text)]
    pub keys: Json<JwkSet<PublicWebKey>>,

    /// The time this key set was created, in Unix timestamp format.
    pub created_at: i64,
}
