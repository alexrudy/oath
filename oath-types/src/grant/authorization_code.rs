//! RFC 6749 §4.1.3 — Authorization Code grant (with optional PKCE).

use http::Uri;

use oath_pkce::PkceVerifier;

use super::{IntoFields, client_credentials::ClientCredentials};

/// Request a token by exchanging an authorization code.
///
/// `redirect_uri` is taken from the `oath::TokenEndpoint`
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

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use http::HeaderMap;

    use super::*;
    use crate::grant::{TokenRequest, client_credentials::InvalidClientCredentials};

    fn extract_secret(
        creds: Option<&ClientCredentials>,
        headers: &HeaderMap,
    ) -> Result<Option<String>, InvalidClientCredentials> {
        creds
            .and_then(|c| c.extract(headers).map(|r| r.client_secret).transpose())
            .transpose()
    }

    #[test]
    fn test_extract_client_secret_post_and_basic() {
        let base = TokenRequest {
            client_id: Some("conf".into()),
            client_secret: Some("formsecret".into()),
            grant_type: "authorization_code".into(),
            code: Some("code".into()),
            code_verifier: Some(PkceVerifier::generate()),
            redirect_uri: Some("redirect_uri".into()),
            ..Default::default()
        };

        let grant = base.clone().validate().unwrap();

        // client_secret_post (form body)
        let headers = HeaderMap::new();
        assert_eq!(
            extract_secret(grant.client_credentials(), &headers)
                .unwrap()
                .as_deref(),
            Some("formsecret")
        );

        // client_secret_basic (Authorization header)
        let mut headers = HeaderMap::new();
        let creds = base64::engine::general_purpose::STANDARD.encode("conf:basicsecret");
        headers.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_str(&format!("Basic {creds}")).unwrap(),
        );
        let req = TokenRequest {
            client_secret: None,
            ..base.clone()
        };

        let grant = req.clone().validate().unwrap();

        assert_eq!(
            extract_secret(grant.client_credentials(), &headers)
                .unwrap()
                .as_deref(),
            Some("basicsecret")
        );

        // Basic client_id mismatch is rejected
        let req = TokenRequest {
            client_id: Some("other".into()),
            client_secret: None,
            ..base
        };
        let grant = req.clone().validate().unwrap();

        assert!(extract_secret(grant.client_credentials(), &headers).is_err());
    }

    fn parts(authorization: Option<&str>) -> http::request::Parts {
        let mut request = http::Request::builder();
        if let Some(value) = authorization {
            request = request.header(http::header::AUTHORIZATION, value);
        }
        request.body(()).unwrap().into_parts().0
    }

    fn basic(header: &str) -> Result<Option<ClientCredentials>, InvalidClientCredentials> {
        ClientCredentials::extract_any(&parts(Some(header)).headers)
    }

    fn encoded(credentials: &str) -> String {
        use base64::Engine;
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(credentials)
        )
    }

    #[test]
    fn basic_credentials_are_a_client_id_and_secret() {
        assert_eq!(
            basic(&encoded("rs:s3cret")).unwrap(),
            Some(ClientCredentials {
                client_id: "rs".into(),
                client_secret: Some("s3cret".into()),
            })
        );
        assert_eq!(
            basic(&encoded("rs:s3cret").replace("Basic", "basic")).unwrap(),
            Some(ClientCredentials {
                client_id: "rs".into(),
                client_secret: Some("s3cret".into()),
            })
        );
    }

    #[test]
    fn basic_credentials_are_form_url_decoded() {
        // RFC 6749 §2.3.1: a colon or space in either part is encoded.
        assert_eq!(
            basic(&encoded("a%3Ab:p%40ss%20word")).unwrap(),
            Some(ClientCredentials {
                client_id: "a:b".into(),
                client_secret: Some("p@ss word".into()),
            })
        );
        // The first colon separates them, so the secret may be empty.
        assert_eq!(
            basic(&encoded("rs:")).unwrap(),
            Some(ClientCredentials {
                client_id: "rs".into(),
                client_secret: None,
            })
        );
    }

    #[test]
    fn another_scheme_is_not_basic_credentials() {
        assert_eq!(
            ClientCredentials::extract_any(&parts(None).headers).unwrap(),
            None
        );
        assert_eq!(basic("Bearer abc").unwrap(), None);
    }

    #[test]
    fn basic_credentials_that_cannot_be_read_are_refused() {
        for header in [
            "Basic",
            "Basic ",
            "Basic not-base64!",
            &encoded("no-colon"),
            &encoded("%ff:secret"),
        ] {
            assert!(!matches!(basic(header), Ok(Some(_))), "{header:?}");
        }
        use base64::Engine;
        let not_utf8 = base64::engine::general_purpose::STANDARD.encode([0xff, b':', 0xfe]);
        assert!(basic(&format!("Basic {not_utf8}")).is_err());
    }
}
