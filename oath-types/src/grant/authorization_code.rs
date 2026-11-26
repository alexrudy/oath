//! RFC 6749 §4.1.3 — Authorization Code grant (with optional PKCE).

use http::Uri;

use oath_pkce::PkceVerifier;

use super::IntoFields;

/// Client credentials for the authorization code request.
#[derive(Debug, Clone)]
pub struct ClientCredentials {
    /// The client ID used to identify the client.
    pub client_id: String,

    /// The client secret used to authenticate the client.
    pub client_secret: Option<String>,
}

/// Request a token by exchanging an authorization code.
///
/// `redirect_uri` is taken from the [`crate::endpoint::TokenEndpoint`]
/// configuration unless overridden with
/// [`redirect_uri`](Self::redirect_uri).
#[derive(Debug, Clone)]
pub struct AuthorizationCodeRequest {
    /// The authorization code received from the authorization server.
    pub code: String,

    /// The PKCE verifier used to verify the code challenge.
    pub code_verifier: Option<PkceVerifier>,

    /// The redirect URI used to verify the code challenge.
    pub redirect_uri: Option<Uri>,

    /// Client credentials for the authorization code request.
    pub client_credentials: Option<ClientCredentials>,
}

impl AuthorizationCodeRequest {
    /// Build a new request for the given authorization code.
    pub fn new(code: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            code_verifier: None,
            redirect_uri: None,
            client_credentials: None,
        }
    }

    /// Send this `redirect_uri` instead of the token endpoint's.
    ///
    /// Per RFC 6749 §4.1.3 it must match the value used in the
    /// authorization request, so set this whenever the authorization
    /// URL overrode the endpoint's redirect URI.
    pub fn redirect_uri(mut self, uri: Uri) -> Self {
        self.redirect_uri = Some(uri);
        self
    }

    /// Attach a PKCE verifier (RFC 7636).
    ///
    /// Required when the authorization request advertised a
    /// `code_challenge`. The verifier and the original challenge must
    /// match per RFC 7636 §4.6.
    pub fn pkce(mut self, verifier: PkceVerifier) -> Self {
        self.code_verifier = Some(verifier);
        self
    }
}

impl IntoFields for AuthorizationCodeRequest {
    fn into_fields(self) -> Vec<(&'static str, String)> {
        let mut fields = Vec::with_capacity(3);
        fields.push(("grant_type", "authorization_code".to_owned()));
        fields.push(("code", self.code));
        if let Some(verifier) = self.code_verifier {
            fields.push(("code_verifier", verifier.revealed().to_owned()));
        }

        if let Some(credentials) = self.client_credentials {
            fields.push(("client_id", credentials.client_id));
            if let Some(secret) = credentials.client_secret {
                fields.push(("client_secret", secret));
            }
        }

        fields
    }
}
