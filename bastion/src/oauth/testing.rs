//! Test fixtures for trusted publishing: a stand-in for the external OIDC
//! issuer (GitHub), and a way to read what the server logs.

use std::sync::Arc;
use std::time::Duration;

use jaws::key::{JwkSet, PublicWebKey};
use jiff::Timestamp;
use uuid::Uuid;

use crate::config::{Config, TrustedIssuerConfig};
use crate::db::Database;
use crate::models::{TrustedIssuer, TrustedPublisher, WebKeySet};

/// Trust this issuer: add it to the configuration, and store its keys.
pub async fn trust_keys(config: &mut Config, db: &Database, keys: JwkSet<PublicWebKey>) {
    let claims = serde_json::from_value(serde_json::json!({})).expect("no expected claims");
    config.trusted.issuers.insert(
        TrustedIssuer::GitHub,
        TrustedIssuerConfig {
            claims,
            jwks_uri: Some("https://issuer.example/jwks".into()),
            ..Default::default()
        },
    );
    db.web_keys()
        .insert(WebKeySet {
            issuer: TrustedIssuer::GitHub.to_string(),
            uri: "https://issuer.example/jwks".parse().unwrap(),
            keys: Arc::new(keys),
            fetched_at: Timestamp::now(),
        })
        .await
        .expect("store issuer keys");
}

/// A publisher for `client_id` that requires repository `me/repo`.
pub fn publisher(client_id: &str) -> TrustedPublisher {
    TrustedPublisher {
        id: Uuid::now_v7(),
        issuer: TrustedIssuer::GitHub,
        client_id: client_id.into(),
        claims: [("repository".to_string(), "me/repo".to_string())].into(),
        scopes: "publish read".parse().unwrap(),
        lifetime: Duration::from_secs(600),
        created_at: Timestamp::now(),
    }
}
