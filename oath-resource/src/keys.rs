//! Where issuers' signing keys come from.

use std::sync::Arc;

use async_trait::async_trait;
use hyperdriver::{Body, service::SharedService};
use jaws::key::{JwkSet, PublicWebKey};

/// An issuer's keys could not be had.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct KeySourceError(pub String);

/// Where an issuer's signing keys come from.
#[async_trait]
pub trait KeySource: Send + Sync + 'static {
    /// Fetch the current keys of the issuer whose `iss` is `issuer`.
    async fn fetch(&self, issuer: &str) -> Result<Arc<JwkSet<PublicWebKey>>, KeySourceError>;
}

type Transport =
    SharedService<http::Request<Body>, http::Response<Body>, hyperdriver::client::Error>;

/// Fetches keys over HTTP(S), using the issuer's OIDC discovery document to find them.
#[derive(Clone)]
pub struct HttpKeySource {
    client: Transport,
}

impl std::fmt::Debug for HttpKeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpKeySource").finish_non_exhaustive()
    }
}

impl Default for HttpKeySource {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpKeySource {
    /// A source with its own connection pool.
    pub fn new() -> Self {
        oath_tls::install_default_provider();
        Self {
            client: SharedService::new(
                hyperdriver::Client::build_tcp_http()
                    .with_default_tls()
                    .build_service(),
            ),
        }
    }
}

#[async_trait]
impl KeySource for HttpKeySource {
    async fn fetch(&self, issuer: &str) -> Result<Arc<JwkSet<PublicWebKey>>, KeySourceError> {
        let mut client = self.client.clone();
        oath_jwks::resolve_keys(&mut client, issuer, issuer, None)
            .await
            .map(|set| set.keys)
            .map_err(|error| KeySourceError(error.to_string()))
    }
}
