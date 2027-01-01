//! A registrar key: the key pair of one service, and the token it signs to act as a registrar.
//! See `bastion/reference/REGISTRARS.md`.
//!
//! The service holds a [`RegistrarKey`], and the server the [`RegistrarPublicKey`] from a ceiling
//! file. Both are here so that there is one description of the token.

use std::fmt;

use jaws::crypto::ecdsa::{SigningKey, VerifyingKey};
use jaws::crypto::p256::{NistP256, PublicKey, SecretKey};
use jaws::crypto::pkcs8::{
    DecodePrivateKey as _, DecodePublicKey as _, EncodePrivateKey as _, EncodePublicKey as _,
    LineEnding,
};
use jaws::key::{JsonWebKey, SigningWebKey, Thumbprint, VerifyingWebKey};
use jaws::token::Unverified;
use jaws::{Compact, SignatureBytes, Token};
use jiff::{SignedDuration, Timestamp};
use secret::Secret;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// The `typ` of a token signed with a registrar key. It is how the server tells one from its own.
pub const TOKEN_TYPE: &str = "bastion-registrar+jwt";

/// The longest a token may last, from `iat` to `exp`.
pub const MAX_LIFETIME: SignedDuration = SignedDuration::from_mins(5);

/// How far apart the clocks of the two sides may be.
pub const CLOCK_SKEW: SignedDuration = SignedDuration::from_mins(1);

/// How long a token made here lasts. One is made for each request.
const LIFETIME: SignedDuration = SignedDuration::from_mins(2);

/// What is wrong with a key or a token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct KeyError(String);

impl KeyError {
    fn new(message: impl fmt::Display) -> Self {
        Self(message.to_string())
    }
}

/// The claims of the token.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Claims {
    aud: String,
    iat: i64,
    exp: i64,
}

/// An issuer as it is compared: a slash which ends it makes no difference.
fn issuer(name: &str) -> &str {
    name.trim_end_matches('/')
}

/// The private key of one service.
#[derive(Clone)]
pub struct RegistrarKey {
    key: SigningWebKey,
    public: RegistrarPublicKey,
}

impl fmt::Debug for RegistrarKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrarKey")
            .field("thumbprint", &self.public.thumbprint)
            .finish_non_exhaustive()
    }
}

impl RegistrarKey {
    /// Make a new key, and its PEM, which is all there is to keep.
    pub fn generate() -> Result<(Self, Secret), KeyError> {
        use jaws::crypto::p256::elliptic_curve::Generate as _;
        let secret = SecretKey::generate();
        let pem = secret.to_pkcs8_pem(LineEnding::LF).map_err(KeyError::new)?;
        Ok((Self::new(secret)?, Secret::from(pem.as_str().to_owned())))
    }

    /// Read a P-256 key from PKCS#8 PEM.
    pub fn from_pem(pem: &str) -> Result<Self, KeyError> {
        let secret = SecretKey::from_pkcs8_pem(pem)
            .map_err(|error| KeyError::new(format!("not a P-256 private key: {error}")))?;
        Self::new(secret)
    }

    fn new(secret: SecretKey) -> Result<Self, KeyError> {
        let key = SigningKey::<NistP256>::from(secret);
        let public = RegistrarPublicKey::new(*key.verifying_key())?;
        Ok(Self {
            key: SigningWebKey::ES256(key),
            public,
        })
    }

    /// The half which goes in a ceiling file.
    pub fn public(&self) -> &RegistrarPublicKey {
        &self.public
    }

    /// Sign a token for the Bastion whose issuer is `audience`.
    pub fn sign(&self, audience: &str, now: Timestamp) -> Result<Secret, KeyError> {
        self.sign_for(audience, now, LIFETIME)
    }

    /// As [`sign`](Self::sign), for a token which lasts `lifetime`. The server refuses one
    /// which is longer than [`MAX_LIFETIME`].
    pub fn sign_for(
        &self,
        audience: &str,
        now: Timestamp,
        lifetime: SignedDuration,
    ) -> Result<Secret, KeyError> {
        let iat = now.as_second();
        let mut token = Token::compact(
            (),
            Claims {
                aud: audience.to_owned(),
                iat,
                exp: iat.saturating_add(lifetime.as_secs()),
            },
        );
        *token.header_mut().r#type() = Some(TOKEN_TYPE.to_owned());
        *token.header_mut().key_id() = Some(self.public.thumbprint.clone());
        token
            .sign::<_, SignatureBytes>(&self.key)
            .map_err(KeyError::new)?
            .rendered()
            .map(Secret::from)
            .map_err(KeyError::new)
    }
}

/// The public key of one service.
#[derive(Debug, Clone)]
pub struct RegistrarPublicKey {
    key: VerifyingKey<NistP256>,
    thumbprint: String,
}

impl RegistrarPublicKey {
    /// Read a P-256 key from PEM.
    pub fn from_pem(pem: &str) -> Result<Self, KeyError> {
        let key = PublicKey::from_public_key_pem(pem.trim())
            .map_err(|error| KeyError::new(format!("not a P-256 public key: {error}")))?;
        Self::new(key.into())
    }

    fn new(key: VerifyingKey<NistP256>) -> Result<Self, KeyError> {
        let thumbprint = Thumbprint::<Sha256>::from_jwk(&JsonWebKey::build(&key))
            .map_err(KeyError::new)?
            .to_string();
        Ok(Self { key, thumbprint })
    }

    /// The RFC 7638 thumbprint, which names the key in the `kid` of a token.
    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// The key as PEM.
    pub fn to_pem(&self) -> Result<String, KeyError> {
        PublicKey::from(&self.key)
            .to_public_key_pem(LineEnding::LF)
            .map_err(KeyError::new)
    }
}

/// A token which says it was signed with a registrar key. Nothing it says is to be believed until
/// it is [verified](Self::verify).
#[derive(Debug, Clone)]
pub struct RegistrarToken(Token<Claims, Unverified<()>, Compact>);

impl RegistrarToken {
    /// Whether a bearer value has this kind's `typ`. One which has is never another kind of
    /// token, however wrong it is.
    pub fn is_one(bearer: &str) -> bool {
        #[derive(Deserialize)]
        struct Header {
            typ: Option<String>,
        }
        bearer
            .split_once('.')
            .and_then(|(header, _)| {
                data_encoding::BASE64URL_NOPAD
                    .decode(header.as_bytes())
                    .ok()
            })
            .and_then(|header| serde_json::from_slice::<Header>(&header).ok())
            .is_some_and(|header| header.typ.as_deref() == Some(TOKEN_TYPE))
    }

    /// Read a token.
    pub fn parse(bearer: &str) -> Result<Self, KeyError> {
        let token: Token<Claims, Unverified<()>, Compact> =
            bearer.parse().map_err(KeyError::new)?;
        if token.header().r#type() != Some(TOKEN_TYPE) {
            return Err(KeyError::new("not a registrar key's token"));
        }
        // An extension which must be understood (RFC 7515 4.1.11), and none is.
        if token.header().critical().is_some() {
            return Err(KeyError::new("the token has a critical extension"));
        }
        Ok(Self(token))
    }

    /// The thumbprint of the key it says signed it.
    pub fn thumbprint(&self) -> Option<&str> {
        self.0.header().key_id()
    }

    /// Check that `key` signed the token, as `ES256`, and that it is for the Bastion whose
    /// issuer is `audience` and good at `now`.
    pub fn verify(
        self,
        key: &RegistrarPublicKey,
        audience: &str,
        now: Timestamp,
    ) -> Result<(), KeyError> {
        let verified = self
            .0
            .verify::<_, SignatureBytes>(&VerifyingWebKey::ES256(key.key))
            .map_err(|error| KeyError::new(error.kind))?;
        verified
            .payload()
            .ok_or_else(|| KeyError::new("no claims"))?
            .check(audience, now)
    }
}

impl Claims {
    fn check(&self, audience: &str, now: Timestamp) -> Result<(), KeyError> {
        if issuer(&self.aud) != issuer(audience) {
            return Err(KeyError::new("the token is for another audience"));
        }
        let now = now.as_second();
        let skew = CLOCK_SKEW.as_secs();
        let lifetime = self.exp.checked_sub(self.iat);
        if !lifetime.is_some_and(|lifetime| (0..=MAX_LIFETIME.as_secs()).contains(&lifetime)) {
            return Err(KeyError::new(
                "the token lasts too long, or ends before it starts",
            ));
        }
        if self.iat > now.saturating_add(skew) {
            return Err(KeyError::new("the token is from the future"));
        }
        if self.exp <= now.saturating_sub(skew) {
            return Err(KeyError::new("the token has expired"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "https://bastion.example.com";

    fn now() -> Timestamp {
        Timestamp::from_second(1_800_000_000).unwrap()
    }

    fn accept(token: &str, key: &RegistrarPublicKey, now: Timestamp) -> Result<(), KeyError> {
        RegistrarToken::parse(token)?.verify(key, ISSUER, now)
    }

    /// A token with this header and these claims, signed with `key`.
    fn forge(key: &RegistrarKey, header: serde_json::Value, claims: serde_json::Value) -> String {
        use jaws::crypto::signature::Signer as _;
        let encode = |bytes: &[u8]| data_encoding::BASE64URL_NOPAD.encode(bytes);
        let message = format!(
            "{}.{}",
            encode(header.to_string().as_bytes()),
            encode(claims.to_string().as_bytes())
        );
        let SigningWebKey::ES256(signing) = &key.key else {
            unreachable!("every registrar key is ES256")
        };
        let signature: jaws::crypto::ecdsa::Signature<NistP256> = signing.sign(message.as_bytes());
        format!("{message}.{}", encode(&signature.to_bytes()))
    }

    #[test]
    fn a_key_survives_pem_and_its_token_verifies() {
        let (key, pem) = RegistrarKey::generate().unwrap();
        let read = RegistrarKey::from_pem(pem.revealed()).unwrap();
        let public = RegistrarPublicKey::from_pem(&key.public().to_pem().unwrap()).unwrap();
        assert_eq!(read.public().thumbprint(), public.thumbprint());

        let token = read.sign(ISSUER, now()).unwrap();
        assert!(RegistrarToken::is_one(token.revealed()));
        assert_eq!(accept(token.revealed(), &public, now()), Ok(()));
        // A slash which ends the issuer makes no difference.
        let token = read.sign(&format!("{ISSUER}/"), now()).unwrap();
        assert_eq!(accept(token.revealed(), &public, now()), Ok(()));
    }

    #[test]
    fn a_private_key_is_not_shown() {
        let (key, _) = RegistrarKey::generate().unwrap();
        let shown = format!("{key:?}");
        assert!(shown.contains(key.public().thumbprint()) && !shown.contains("ES256"));
    }

    #[test]
    fn another_keys_signature_is_refused() {
        let (key, _) = RegistrarKey::generate().unwrap();
        let (other, _) = RegistrarKey::generate().unwrap();
        let token = key.sign(ISSUER, now()).unwrap();
        assert!(accept(token.revealed(), other.public(), now()).is_err());
    }

    #[test]
    fn a_token_is_held_to_its_audience_and_times() {
        let (key, _) = RegistrarKey::generate().unwrap();
        let public = key.public();
        let at = |seconds: i64| now() + SignedDuration::from_secs(seconds);

        let other = key.sign("https://other.example.com", now()).unwrap();
        assert!(accept(other.revealed(), public, now()).is_err());

        let long = key
            .sign_for(ISSUER, now(), MAX_LIFETIME + SignedDuration::from_secs(1))
            .unwrap();
        assert!(accept(long.revealed(), public, now()).is_err());
        let backwards = key
            .sign_for(ISSUER, now(), SignedDuration::from_secs(-1))
            .unwrap();
        assert!(accept(backwards.revealed(), public, now()).is_err());

        let token = key.sign_for(ISSUER, now(), MAX_LIFETIME).unwrap();
        for (seconds, good) in [(-61, false), (-60, true), (359, true), (360, false)] {
            assert_eq!(
                accept(token.revealed(), public, at(seconds)).is_ok(),
                good,
                "{seconds}"
            );
        }
    }

    #[test]
    fn a_header_cannot_choose_how_it_is_checked() {
        let (key, _) = RegistrarKey::generate().unwrap();
        let (trusted, _) = RegistrarKey::generate().unwrap();
        let claims = serde_json::json!({
            "aud": ISSUER, "iat": now().as_second(), "exp": now().as_second() + 60,
        });
        let good = serde_json::json!({ "typ": TOKEN_TYPE, "alg": "ES256", "kid": "k" });
        let token = forge(&key, good.clone(), claims.clone());
        assert_eq!(accept(&token, key.public(), now()), Ok(()));

        let with = |name: &str, value: serde_json::Value| {
            let mut header = good.clone();
            header[name] = value;
            forge(&key, header, claims.clone())
        };
        for token in [
            with("typ", "JWT".into()),
            with("alg", "HS256".into()),
            with("alg", "none".into()),
            with("crit", serde_json::json!(["x"])),
        ] {
            assert!(accept(&token, key.public(), now()).is_err(), "{token}");
        }

        // A key of its own in the header is not the trusted one.
        let jwk = JsonWebKey::build(&key.public().key);
        let token = with("jwk", serde_json::to_value(&jwk).unwrap());
        assert!(accept(&token, trusted.public(), now()).is_err());
    }

    #[test]
    fn other_bearers_are_not_registrar_tokens() {
        for bearer in ["", "bastion_reg_x", "a.b.c", "e30.e30.x"] {
            assert!(!RegistrarToken::is_one(bearer), "{bearer}");
        }
    }

    #[test]
    fn only_a_p256_key_is_read() {
        assert!(RegistrarPublicKey::from_pem("nothing").is_err());
        let (key, pem) = RegistrarKey::generate().unwrap();
        assert!(RegistrarPublicKey::from_pem(pem.revealed()).is_err());
        assert!(RegistrarKey::from_pem(&key.public().to_pem().unwrap()).is_err());
    }
}
