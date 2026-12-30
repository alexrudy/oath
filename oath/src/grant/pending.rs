//! The pre-auth bundle carried across the authorization redirect.

use http::Uri;
use oath_types::token::TokenSet;
use serde::{Deserialize, Serialize};

use crate::endpoint::TokenEndpoint;
use crate::error::Error;
use crate::state::StateToken;
use crate::token::CLOCK_DRIFT_OFFSET;
use oath_pkce::PkceVerifier;
use oath_types::Nonce;
use oath_types::grant::AuthorizationCodeRequest;

/// State the caller must persist between sending the authorization
/// request and handling the callback redirect.
///
/// Produced by [`crate::grant::AuthorizationUrl::begin`]. Keep this
/// where only the server can read it, such as a short-lived encrypted
/// cookie, then load it back when the callback arrives and call
/// [`PendingAuthorization::complete`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAuthorization {
    /// The CSRF state token sent in the authorization request.
    pub state: StateToken,

    /// The OIDC Nonce sent in the authorization request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<Nonce>,

    /// The PKCE verifier whose challenge was sent in the authorization
    /// request. Must be presented to the token endpoint at exchange time.
    pub verifier: PkceVerifier,
    /// The `redirect_uri` sent in the authorization request, if any.
    /// Sent again at exchange time, since RFC 6749 §4.1.3 requires the
    /// two to match. When absent, the token endpoint's configured
    /// redirect URI is used.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::provider::serde_uri::opt"
    )]
    pub redirect_uri: Option<Uri>,
    /// The `resource` values (RFC 8707) sent in the authorization request. They are sent
    /// again when the code is exchanged, so the tokens are for the same resources.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
}

impl PendingAuthorization {
    /// Verify the state returned by the authorization server and
    /// exchange the code for a [`TokenSet`].
    ///
    /// On a state mismatch, returns [`CallbackError::StateMismatch`]
    /// **before** any network call — the suspect callback never touches
    /// the token endpoint.
    pub async fn complete(
        self,
        endpoint: &TokenEndpoint,
        returned_state: &str,
        returned_code: impl Into<String>,
    ) -> Result<TokenSet, CallbackError> {
        if !self.state.verify(returned_state) {
            return Err(CallbackError::StateMismatch);
        }
        let mut request = AuthorizationCodeRequest::new(returned_code).pkce(self.verifier);
        if let Some(redirect_uri) = self.redirect_uri {
            request = request.redirect_uri(redirect_uri);
        }
        for resource in self.resources {
            request = request.resource(resource);
        }
        let response = endpoint.exchange(request).await?;
        Ok(TokenSet::from_response(response, CLOCK_DRIFT_OFFSET))
    }
}

/// Errors specific to handling the authorization-code callback.
///
/// Split out from [`Error`] so HTTP handlers can map state mismatches
/// (likely CSRF or a stale session) to a 400 with a generic message,
/// while still propagating real exchange failures.
#[derive(Debug, thiserror::Error)]
pub enum CallbackError {
    /// The `state` returned by the authorization server didn't match
    /// the value we sent. Indicates a CSRF attack or a stale callback.
    #[error("OAuth2 state mismatch (possible CSRF or stale callback)")]
    StateMismatch,

    /// The code exchange against the token endpoint failed.
    #[error(transparent)]
    Exchange(#[from] Error),
}
