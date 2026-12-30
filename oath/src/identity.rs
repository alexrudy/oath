//! Validates identity claims from OpenID Connect tokens.
//!
//! Includes signature validation of the token against the provider's public key.

use std::{borrow::Cow, time::Duration};

use jaws::{
    Token,
    base64data::DecodeError,
    key::{JWKSetVerifyErrorKind, VerifyJWKSet as _},
    token::{Unverified, formats::TokenParseError},
};
use oath_types::{
    Nonce,
    token::{IdentityClaims, TokenClaims},
};

use crate::TokenEndpoint;

/// Reasons identity resolution can fail.
#[derive(Debug, thiserror::Error)]
pub enum OIDCTokenError {
    /// The [`TokenEndpoint`] has no public key set.
    #[error("no public key set")]
    NoPublicKeySet,

    /// The `nonce` was not provided to the validator
    #[error("no nonce provided")]
    NoNonce,

    /// The [`TokenSet`](oath_types::token::TokenSet) carried no `id_token` to parse.
    #[error("token set did not include an id_token")]
    MissingIdToken,
    /// The `id_token` was not three dot-separated segments.
    #[error("id_token did not have three base64url-encoded segments")]
    MalformedIdToken,
    /// The payload segment did not base64url-decode.
    #[error("id_token payload base64 decode failed: {0}")]
    DecodeFailed(#[source] base64::DecodeError),
    /// The decoded payload was not valid JSON for [`IdentityClaims`].
    #[error("id_token claims JSON parse failed: {0}")]
    InvalidJson(#[source] serde_json::Error),
    /// The `sub` claim was missing or empty.
    #[error("id_token had no `{0}` claim")]
    MissingField(Cow<'static, str>),
    /// The `iss` claim doesn't match the provider's issuer.
    #[error("id_token issuer {actual:?} does not match the provider's issuer {expected:?}")]
    IssuerMismatch {
        /// The provider's issuer identifier.
        expected: String,
        /// The token's `iss` claim, if any.
        actual: Option<String>,
    },
    /// The `aud` claim doesn't include this client.
    #[error("id_token audience {actual:?} does not include client {expected:?}")]
    AudienceMismatch {
        /// This client's `client_id`.
        expected: String,
        /// The token's `aud` claim values.
        actual: Vec<String>,
    },
    /// The `azp` claim names a different client.
    #[error("id_token authorized party {actual:?} is not client {expected:?}")]
    AuthorizedPartyMismatch {
        /// This client's `client_id`.
        expected: String,
        /// The token's `azp` claim.
        actual: String,
    },

    /// The id token's `nonce` claim does not match the expected value.
    #[error("id_token nonce {actual:?} does not match the expected nonce {expected:?}")]
    NonceMismatch {
        /// The expected nonce value.
        expected: String,
        /// The token's `nonce` claim.
        actual: String,
    },

    /// The id token's `exp` claim indicates it is expired.
    #[error("id_token expired")]
    TokenExpired,

    /// The id token's signature verification failed.
    #[error("id_token verification failed: {source}")]
    VerificationError {
        /// The error that occurred during signature verification.
        #[from]
        source: JWKSetVerifyErrorKind,
    },
}

/// Configures the validation of identity claims.
#[derive(Debug, Clone)]
pub struct IdClaimValidator<'e, 'n> {
    endpoint: &'e TokenEndpoint,
    nonce: Option<&'n Nonce>,
    now: Option<jiff::Timestamp>,
    clock_drift_offset: Duration,
    validate_issuer: bool,
}

impl<'e, 'n> IdClaimValidator<'e, 'n> {
    /// Creates a new validator with the given endpoint.
    pub fn new(endpoint: &'e TokenEndpoint) -> Self {
        Self {
            endpoint,
            nonce: None,
            now: None,
            clock_drift_offset: Duration::default(),
            validate_issuer: true,
        }
    }

    /// Sets the timestamp to use as the current time when validating the token.
    ///
    /// Without this, the time at which [`validate`](Self::validate) is called is used.
    pub fn with_now(mut self, timestamp: jiff::Timestamp) -> Self {
        self.now = Some(timestamp);
        self
    }

    /// Validates the issuer claim when validating the token.
    pub fn with_nonce(mut self, nonce: Option<&'n Nonce>) -> Self {
        self.nonce = nonce;
        self
    }

    /// Ignores the issuer claim when validating the token.
    pub fn ignore_issuer(mut self) -> Self {
        self.validate_issuer = false;
        self
    }

    /// Sets the clock drift offset to use when validating the token.
    pub fn with_clock_drift_offset(mut self, offset: Duration) -> Self {
        self.clock_drift_offset = offset;
        self
    }

    /// Validates the token using the configured endpoint and nonce.
    pub fn validate(self, token: &str) -> Result<TokenClaims<IdentityClaims>, OIDCTokenError> {
        let Some(keys) = self.endpoint.keys() else {
            return Err(OIDCTokenError::NoPublicKeySet);
        };

        if self.endpoint.validate_nonce() && self.nonce.is_none() {
            return Err(OIDCTokenError::NoNonce);
        }

        let id_token: Token<TokenClaims<IdentityClaims>, Unverified<()>> =
            token.parse::<Token<_, _>>().map_err(|err| match err {
                TokenParseError::Base64(DecodeError::Json(err))
                    if err.to_string().starts_with("missing field") =>
                {
                    let msg = err.to_string();
                    if let Some(field) = msg.split('`').nth(1) {
                        tracing::trace!("id token missing field {field}");
                        OIDCTokenError::MissingField(field.to_owned().into())
                    } else {
                        tracing::trace!("error parsing id token: {}", msg);
                        OIDCTokenError::MalformedIdToken
                    }
                }
                err => {
                    tracing::trace!("error parsing id token: {}", err);
                    OIDCTokenError::MalformedIdToken
                }
            })?;

        let algorithm = *id_token.header().algorithm();
        if !algorithm.is_asymmetric() {
            tracing::trace!("unsupported algorithm: {}", algorithm);
            return Err(JWKSetVerifyErrorKind::UnsupportedAlgorithm(algorithm.into()).into());
        }

        let claims = keys
            .verify_token(id_token)
            .map_err(|err| err.kind)?
            .payload()
            .cloned()
            .ok_or(OIDCTokenError::MalformedIdToken)
            .inspect_err(|_| tracing::trace!("no payload on id token"))?;

        if claims.sub.is_empty() {
            tracing::trace!("sub claim is empty");
            return Err(OIDCTokenError::MissingField("sub".into()));
        }

        validate_claims(
            &claims,
            self.endpoint.client_id(),
            self.validate_issuer
                .then(|| self.endpoint.issuer())
                .flatten(),
            self.nonce,
            self.now.unwrap_or_else(jiff::Timestamp::now),
            self.clock_drift_offset,
        )?;
        Ok(claims)
    }

    /// Validates the token like [`validate`](Self::validate). If the token is signed with a key
    /// the endpoint does not hold, or names none, the endpoint's keys are fetched again first,
    /// subject to its rate limit. The token is then validated from the start with the keys that
    /// are held after that. If the keys are not replaced, the first error is returned.
    pub async fn validate_with_refresh(
        self,
        token: &str,
    ) -> Result<TokenClaims<IdentityClaims>, OIDCTokenError> {
        let stale = self.endpoint.keys();
        let result = self.clone().validate(token);

        let Err(OIDCTokenError::VerificationError {
            source: JWKSetVerifyErrorKind::MissingKey(_) | JWKSetVerifyErrorKind::NoKeyIdentified,
        }) = &result
        else {
            return result;
        };
        let Some(stale) = stale else {
            return result;
        };
        if !self.endpoint.refresh_keys(&stale).await {
            return result;
        }

        self.validate(token)
    }
}

/// Validates an ID token against the given endpoint and nonce.
///
/// Check that the `id_token` was issued by the expected provider, for
/// this client (OIDC Core §3.1.3.7, steps 2–5):
///
/// - `iss` must exactly equal `expected_issuer`, when one is given
///   (e.g. from discovery; see [`crate::TokenEndpoint::issuer`]);
/// - `aud` must be present and include `client_id`;
/// - `azp`, if present, must equal `client_id`.
///
/// With several providers configured, this catches tokens minted by
/// one provider (or for another client) arriving through another's
/// flow.
pub fn validate(
    token: &str,
    endpoint: &TokenEndpoint,
    nonce: Option<&Nonce>,
) -> Result<TokenClaims<IdentityClaims>, OIDCTokenError> {
    IdClaimValidator::new(endpoint)
        .with_nonce(nonce)
        .with_clock_drift_offset(Duration::from_mins(1))
        .validate(token)
}

/// Check that the `id_token` was issued by the expected provider, for
/// this client (OIDC Core §3.1.3.7, steps 2–5):
///
/// - `iss` must exactly equal `expected_issuer`, when one is given
///   (e.g. from discovery; see [`crate::TokenEndpoint::issuer`]);
/// - `aud` must be present and include `client_id`;
/// - `azp`, if present, must equal `client_id`.
///
/// With several providers configured, this catches tokens minted by
/// one provider (or for another client) arriving through another's
/// flow.
fn validate_claims(
    claims: &TokenClaims<IdentityClaims>,
    client_id: &str,
    expected_issuer: Option<&str>,
    nonce: Option<&Nonce>,
    now: jiff::Timestamp,
    clock_drift_offset: Duration,
) -> Result<(), OIDCTokenError> {
    if let Some(expected) = expected_issuer
        && claims.iss != expected
    {
        tracing::trace!("issuer mismatch: expected {expected}, got {}", claims.iss);
        return Err(OIDCTokenError::IssuerMismatch {
            expected: expected.to_owned(),
            actual: Some(claims.iss.clone()),
        });
    }

    let audience = claims.aud.clone().into_vec();
    if !audience.iter().any(|aud| aud == client_id) {
        tracing::trace!("audience mismatch: expected {client_id}, got {audience:?}");
        return Err(OIDCTokenError::AudienceMismatch {
            expected: client_id.to_owned(),
            actual: audience,
        });
    }

    if let Some(azp) = claims.azp.as_deref()
        && azp != client_id
    {
        tracing::trace!("authorized party mismatch: expected {client_id}, got {azp}");
        return Err(OIDCTokenError::AuthorizedPartyMismatch {
            expected: client_id.to_owned(),
            actual: azp.to_owned(),
        });
    }

    if claims.exp < (now - clock_drift_offset) {
        tracing::trace!("token expired: exp={} now={}", claims.exp, now);
        return Err(OIDCTokenError::TokenExpired);
    }

    if !nonce.is_none_or(|n| {
        claims
            .nonce
            .as_deref()
            .is_some_and(|recieved| n.verify(recieved))
    }) {
        tracing::trace!("nonce mismatch");
        return Err(OIDCTokenError::NonceMismatch {
            expected: nonce.map(|n| n.revealed()).unwrap_or_default().to_owned(),
            actual: claims.nonce.clone().unwrap_or_default(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use jaws::{
        Token,
        crypto::rsa::{self, Generate as _},
        key::{Identified, JwkSet, PublicWebKey},
    };
    use jiff::Timestamp;
    use oath_types::token::TokenProperties;
    use serde::Serialize;
    use serde_json::json;

    fn rsa() -> rsa::pkcs1v15::SigningKey<sha2::Sha256> {
        rsa::PrivateKey::generate().into()
    }

    fn keyset(key: &rsa::pkcs1v15::SigningKey<sha2::Sha256>) -> JwkSet<PublicWebKey> {
        let public_key = PublicWebKey::from(key.as_ref().as_public_key().clone());
        JwkSet::from(vec![
            Identified::unidentified(public_key).with_id("kid".into()),
        ])
    }

    fn jwt<P: Serialize>(payload: P, key: &rsa::pkcs1v15::SigningKey<sha2::Sha256>) -> String {
        let mut token = Token::compact((), payload);
        *token.header_mut().r#type() = Some("JWT".into());
        *token.header_mut().key_id() = Some("kid".into());

        token
            .sign::<_, rsa::pkcs1v15::Signature>(key)
            .unwrap()
            .rendered()
            .unwrap()
    }

    const ISSUER: &str = "https://idp.example.com";
    fn jwt_claims<C: Serialize>(
        claims: C,
        key: &rsa::pkcs1v15::SigningKey<sha2::Sha256>,
    ) -> String {
        let now = Timestamp::now();
        let props = TokenProperties::new(ISSUER.into(), Duration::from_hours(1));
        let payload = TokenClaims::new_at(now, claims, &props);
        jwt(payload, key)
    }

    #[test]
    fn malformed_id_token() {
        let key = rsa();
        assert!(matches!(
            validate("only.two", &endpoint(None, &key), None),
            Err(OIDCTokenError::MalformedIdToken)
        ));
    }

    #[test]
    fn missing_sub_claim() {
        let key = rsa();

        let token = jwt_claims(json!({"email":"alice@example.com"}), &key);
        let error = validate(&token, &endpoint(None, &key), None).unwrap_err();

        assert!(
            matches!(&error, OIDCTokenError::MissingField(field) if field == "sub"),
            "got {error:?}"
        );
    }

    #[test]
    fn validate_checks_expiry_at_configured_time() {
        let key = rsa();
        let endpoint = endpoint(Some(ISSUER), &key);
        let claims = json!({"aud":"client","sub":"user"});

        let fresh = jwt_claims(claims.clone(), &key);
        let out = IdClaimValidator::new(&endpoint).validate(&fresh);
        assert!(out.is_ok(), "fresh token accepted by default: {out:?}");

        let far_future = Timestamp::now() + Duration::from_hours(48);
        let out = IdClaimValidator::new(&endpoint)
            .with_now(far_future)
            .validate(&fresh);
        assert!(
            matches!(out, Err(OIDCTokenError::TokenExpired)),
            "token refused 48h ahead: {out:?}"
        );

        // Issued two hours ago with a one-hour life, so it expired an hour ago.
        let props = TokenProperties::new(ISSUER.into(), Duration::from_hours(1));
        let issued = Timestamp::now() - Duration::from_hours(2);
        let expired = jwt(TokenClaims::new_at(issued, claims, &props), &key);

        let out = IdClaimValidator::new(&endpoint).validate(&expired);
        assert!(
            matches!(out, Err(OIDCTokenError::TokenExpired)),
            "expired token refused by default: {out:?}"
        );

        let within_life = issued + Duration::from_mins(30);
        let out = IdClaimValidator::new(&endpoint)
            .with_now(within_life)
            .validate(&expired);
        assert!(
            out.is_ok(),
            "expired token accepted within its life: {out:?}"
        );
    }

    fn endpoint(
        issuer: Option<&str>,
        key: &rsa::pkcs1v15::SigningKey<sha2::Sha256>,
    ) -> TokenEndpoint {
        let builder = TokenEndpoint::builder().client_id("client");

        if let Some(iss) = issuer {
            builder.issuer(iss)
        } else {
            builder
        }
        .keys(keyset(key))
        .token_uri("https://idp.example.com/oauth/token".parse().unwrap())
        .build()
        .unwrap()
    }

    fn ve(
        token: &str,
        issuer: Option<&str>,
        nonce: Option<&Nonce>,
        key: &rsa::pkcs1v15::SigningKey<sha2::Sha256>,
    ) -> Result<TokenClaims<IdentityClaims>, OIDCTokenError> {
        validate(token, &endpoint(issuer, key), nonce)
    }

    #[test]
    fn validate_accepts_matching_claims() {
        let iss = Some(ISSUER);
        let key = rsa();

        assert!(
            ve(
                &jwt_claims(json!({"aud":"client","sub":"user"}), &key),
                iss,
                None,
                &key
            )
            .is_ok(),
            "validate accepts matching claims"
        );

        assert!(
            ve(
                &jwt_claims(
                    json!({"aud":["other","client"],"azp":"client","sub":"user"}),
                    &key
                ),
                iss,
                None,
                &key,
            )
            .is_ok(),
            "validate accepts matching claims with array audience"
        );
        // Without an expected issuer, `iss` isn't checked.

        let payload = TokenClaims::new(
            json!({"aud":"client","sub":"user"}),
            &TokenProperties::new("http://anything".into(), Duration::from_mins(1)),
        );
        assert!(
            ve(&jwt(payload, &key), None, None, &key,).is_ok(),
            "validate ignores issuer when not provided"
        );
    }

    #[test]
    fn validate_rejects_wrong_issuer() {
        let valid_iss = Some("https://idp.example.com");
        let key = rsa();
        for iss in ["https://evil.example.com", "https://idp.example.com/"] {
            let payload = TokenClaims::new(
                json!({"aud":"client","sub":"user"}),
                &TokenProperties::new(iss.into(), Duration::from_mins(1)),
            );
            let out = ve(&jwt(payload, &key), valid_iss, None, &key);
            assert!(
                matches!(out, Err(OIDCTokenError::IssuerMismatch { .. })),
                "Issuer={iss:?} Outcome={out:?}"
            );
        }
    }

    #[test]
    fn validate_rejects_wrong_audience() {
        let key = rsa();
        for payload in &[
            json!({"aud":"other","sub":"user"}),
            json!({"aud":["other","another"],"sub":"user"}),
        ] {
            assert!(
                matches!(
                    ve(&jwt_claims(payload, &key), None, None, &key),
                    Err(OIDCTokenError::AudienceMismatch { .. })
                ),
                "{payload}"
            );
        }
    }

    #[test]
    fn validate_rejects_wrong_authorized_party() {
        let key = rsa();
        assert!(matches!(
            ve(
                &jwt_claims(
                    json!({"aud":["client","other"],"azp":"other","sub":"user"}),
                    &key
                ),
                None,
                None,
                &key
            ),
            Err(OIDCTokenError::AuthorizedPartyMismatch { .. })
        ));
    }
}
