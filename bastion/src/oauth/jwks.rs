//! Fetching the signing keys of external OIDC issuers.
//!
//! An issuer publishes its keys at a JWKS URI, which its OIDC discovery document
//! (`{iss}/.well-known/openid-configuration`) names. Discovery is preferred to
//! configuring the JWKS URI: the issuer says where its keys are, and says it
//! about itself, so the document's `issuer` can be checked against the `iss` that
//! tokens will carry. A configured JWKS URI is still honoured, for an issuer
//! without a discovery document.

use std::time::Duration;

use http::Uri;
use http_body_util::{BodyExt as _, Limited};
use hyperdriver::client::Client;
use jaws::key::{JwkSet, PublicWebKey};
use jiff::Timestamp;
use serde::Deserialize;

use crate::error::{Error, Result};
use crate::models::{TrustedIssuer, WebKeySet};

/// The longest a fetch may take, connecting and reading included.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest document accepted. Real key sets are a few kilobytes.
const MAX_BODY: usize = 1024 * 1024;

/// The parts of an OIDC discovery document that Bastion uses.
#[derive(Debug, Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
}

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
        let uri = match jwks_uri {
            Some(uri) => parse_uri(uri)?,
            None => self.discover(iss_url).await?,
        };

        let keys: JwkSet<PublicWebKey> = self.get_json(&uri).await?;
        if keys.is_empty() {
            return Err(Error::internal(format!(
                "The key set of {issuer} at {uri} has no keys"
            )));
        }

        Ok(WebKeySet {
            issuer: issuer.clone(),
            uri,
            keys: keys.into(),
            fetched_at: Timestamp::now(),
        })
    }

    /// Find the JWKS URI in the discovery document of the issuer at `iss_url`.
    pub async fn discover(&self, iss_url: &str) -> Result<Uri> {
        let discovery_uri = parse_uri(&format!(
            "{}/.well-known/openid-configuration",
            iss_url.trim_end_matches('/')
        ))?;
        let document: Discovery = self.get_json(&discovery_uri).await?;

        // A document that names a different issuer is not this issuer's word.
        if document.issuer.trim_end_matches('/') != iss_url.trim_end_matches('/') {
            return Err(Error::internal(format!(
                "The discovery document at {discovery_uri} is for issuer {:?}, not {iss_url:?}",
                document.issuer
            )));
        }

        let jwks_uri = parse_uri(&document.jwks_uri)?;
        // The keys must come over the same kind of connection as the document did:
        // a document served over TLS must not send us to plain HTTP.
        if jwks_uri.scheme() != discovery_uri.scheme() {
            return Err(Error::internal(format!(
                "The discovery document at {discovery_uri} names a JWKS URI \
                 over a different scheme: {jwks_uri}"
            )));
        }
        Ok(jwks_uri)
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, uri: &Uri) -> Result<T> {
        let fail = |what: &dyn std::fmt::Display| Error::internal(format!("GET {uri}: {what}"));

        let mut client = self.client.clone();
        let fetch = async {
            let response = client.get(uri.clone()).await.map_err(|e| fail(&e))?;
            if !response.status().is_success() {
                return Err(fail(&response.status()));
            }
            Limited::new(response.into_body(), MAX_BODY)
                .collect()
                .await
                .map(|body| body.to_bytes())
                .map_err(|e| fail(&e))
        };

        let body = tokio::time::timeout(FETCH_TIMEOUT, fetch)
            .await
            .map_err(|_| fail(&"timed out"))??;

        serde_json::from_slice(&body).map_err(|e| fail(&format_args!("invalid document: {e}")))
    }
}

fn parse_uri(uri: &str) -> Result<Uri> {
    let parsed: Uri = uri
        .parse()
        .map_err(|e| Error::config(format!("Invalid URI {uri:?}: {e}")))?;
    match parsed.scheme_str() {
        Some("http" | "https") if parsed.authority().is_some() => Ok(parsed),
        _ => Err(Error::config(format!(
            "URI {uri:?} must be an absolute http or https URI"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::{Json, Router, http::StatusCode, routing::get};
    use serde_json::{Value, json};

    use super::*;

    /// A key set as GitHub serves it, with a certificate chain on the key.
    fn github_jwks() -> Value {
        json!({"keys": [{
            "kty": "RSA", "alg": "RS256", "use": "sig",
            "kid": "cc413527-173f-5a05-976e-9c52b1d7b431",
            "n": "w4M936N3ZxNaEblcUoBm-xu0-V9JxNx5S7TmF0M3SBK-2bmDyAeDdeIOTcIVZHG-ZX9N9W0u1yWafgWewHrsz66BkxXq3bscvQUTAw7W3s6TEeYY7o9shPkFfOiU3x_KYgOo06SpiFdymwJflRs9cnbaU88i5fZJmUepUHVllP2tpPWTi-7UA3AdP3cdcCs5bnFfTRKzH2W0xqKsY_jIG95aQJRBDpbiesefjuyxcQnOv88j9tCKWzHpJzRKYjAUM6OPgN4HYnaSWrPJj1v41eEkFM1kORuj-GSH2qMVD02VklcqaerhQHIqM-RjeHsN7G05YtwYzomE5G-fZuwgvQ",
            "e": "AQAB",
            "x5t": "ykNaY4qM_ta4k2TgZOCEYLkcYlA"
        }]})
    }

    /// Serve `router` on a free local port.
    async fn serve(router: Router) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        addr
    }

    #[test]
    fn github_key_sets_parse() {
        let keys: JwkSet<PublicWebKey> = serde_json::from_value(github_jwks()).unwrap();
        assert_eq!(keys.len(), 1);
    }

    #[tokio::test]
    async fn keys_are_fetched_from_a_configured_uri() {
        let addr = serve(Router::new().route("/jwks", get(|| async { Json(github_jwks()) }))).await;

        let set = JwksFetcher::new()
            .fetch_keys(
                &TrustedIssuer::GitHub,
                "http://unused.invalid",
                Some(&format!("http://{addr}/jwks")),
            )
            .await
            .unwrap();

        assert_eq!(set.keys.len(), 1);
        assert_eq!(set.issuer, TrustedIssuer::GitHub);
        assert_eq!(set.uri.path(), "/jwks");
    }

    #[tokio::test]
    async fn keys_are_found_by_discovery() {
        // The document must name the issuer it was fetched from, so learn the port first.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let iss = format!("http://{addr}");
        let document = json!({"issuer": iss, "jwks_uri": format!("{iss}/keys")});
        let router = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || async move { Json(document) }),
            )
            .route("/keys", get(|| async { Json(github_jwks()) }));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let set = JwksFetcher::new()
            .fetch_keys(&TrustedIssuer::GitHub, &iss, None)
            .await
            .unwrap();

        assert_eq!(set.uri.path(), "/keys");
        assert_eq!(set.keys.len(), 1);
    }

    #[tokio::test]
    async fn discovery_for_another_issuer_is_refused() {
        let document = json!({"issuer": "https://elsewhere.example", "jwks_uri": "http://x/keys"});
        let addr = serve(Router::new().route(
            "/.well-known/openid-configuration",
            get(move || async move { Json(document) }),
        ))
        .await;

        let error = JwksFetcher::new()
            .discover(&format!("http://{addr}"))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("not"), "{error}");
    }

    #[tokio::test]
    async fn bad_responses_are_errors() {
        let addr = serve(
            Router::new()
                .route("/missing", get(|| async { StatusCode::NOT_FOUND }))
                .route("/garbage", get(|| async { "not json" }))
                .route("/empty", get(|| async { Json(json!({"keys": []})) })),
        )
        .await;
        let fetcher = JwksFetcher::new();

        for path in ["missing", "garbage", "empty"] {
            let result = fetcher
                .fetch_keys(
                    &TrustedIssuer::GitHub,
                    "http://unused.invalid",
                    Some(&format!("http://{addr}/{path}")),
                )
                .await;
            assert!(result.is_err(), "{path} must not yield keys");
        }
    }

    #[tokio::test]
    async fn uris_must_be_absolute_http() {
        let fetcher = JwksFetcher::new();
        for uri in ["/relative", "ftp://host/keys", "not a uri"] {
            let result = fetcher
                .fetch_keys(&TrustedIssuer::GitHub, "http://unused.invalid", Some(uri))
                .await;
            assert!(result.is_err(), "{uri}");
        }
    }
}
