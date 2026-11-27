//! Fetching the signing keys of external OIDC issuers.
//!
//! An issuer publishes its keys at a JWKS URI, which its OIDC discovery document
//! (`{iss}/.well-known/openid-configuration`) names. Discovery is preferred to
//! configuring the JWKS URI: the issuer says where its keys are, and says it
//! about itself, so the document's `issuer` can be checked against the `iss` that
//! tokens will carry. A configured JWKS URI is still honoured, for an issuer
//! without a discovery document.

use hyperdriver::client::Client;

use crate::error::{Error, Result};
use crate::models::TrustedIssuer;

use oath_jwks::WebKeySet;

/// Fetches JWKS documents over HTTP(S).
#[derive(Debug, Clone)]
pub struct JwksFetcher {
    client: Client,
}

impl Default for JwksFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl JwksFetcher {
    pub fn new() -> Self {
        // Fine if another provider is already installed: it is used instead.
        let _ = rustls::crypto::ring::default_provider().install_default();
        Self {
            client: Client::new_tcp_http(),
        }
    }

    /// Fetch the current keys of `issuer`, whose `iss` URL is `iss_url`.
    ///
    /// The keys are found at `jwks_uri` when given, and otherwise at the URI
    /// named by the issuer's discovery document.
    pub async fn fetch_keys(
        &self,
        issuer: &TrustedIssuer,
        iss_url: &str,
        jwks_uri: Option<&str>,
    ) -> Result<WebKeySet> {
        let mut client = self.client.clone();
        oath_jwks::resolve_keys(&mut client, issuer.as_str(), iss_url, jwks_uri)
            .await
            .map_err(|error| Error::internal(error.to_string()))
    }
}
