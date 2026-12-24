//! How the models are shown to callers of Bastion's API.
//!
//! They live with the models because neither trait nor type here belongs to the API's crate.

use bastion_api::{AuthorizationInfo, ClaimRule, ClientInfo, PublisherDetail, TrustedTokenInfo};

use crate::models::{Authorization, OAuthClient, TrustedPublisher, TrustedToken};

impl From<Authorization> for AuthorizationInfo {
    fn from(auth: Authorization) -> Self {
        Self {
            id: auth.id,
            client_id: auth.client_id,
            granted_at: auth.granted_at.to_string(),
            last_used: auth.last_used.to_string(),
            scopes: auth.scopes,
        }
    }
}

impl From<OAuthClient> for ClientInfo {
    fn from(client: OAuthClient) -> Self {
        ClientInfo {
            created_by_registrar: client.registrar.is_some(),
            disabled_at: client.disabled_at,
            client_id: client.client_id,
            name: client.name,
            created_at: client.created_at,
            namespace: client.namespace,
        }
    }
}

impl From<TrustedPublisher> for PublisherDetail {
    fn from(publisher: TrustedPublisher) -> Self {
        PublisherDetail {
            id: publisher.id,
            issuer: publisher.issuer,
            claims: publisher
                .claims
                .into_iter()
                .map(|(key, value)| ClaimRule { key, value })
                .collect(),
            scope: publisher.scopes.to_string(),
            grants: publisher.grants,
            lifetime: publisher.lifetime.as_secs(),
            over_ceiling: None,
        }
    }
}

impl From<TrustedToken> for TrustedTokenInfo {
    fn from(token: TrustedToken) -> Self {
        Self {
            publisher: token.publisher,
            jti: token.jti,
            issued_at: token.issued_at,
            expires_at: token.expires_at,
            minted: token.minted,
            presented: token.presented,
            request: token.request,
        }
    }
}
