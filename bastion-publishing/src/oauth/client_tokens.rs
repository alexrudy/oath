//! Client tokens: bearer credentials for one client, which an administrator creates and which
//! hold scopes and grants of their own. See `reference/CLIENT_TOKENS.md`.
//!
//! The client's service asks Bastion about one it was sent ([`check`]), or its holder
//! exchanges it for a JWT which the service can verify by itself ([`exchange`]).

use std::fmt;
use std::time::Duration;

use bastion_api::{CLIENT_TOKEN_PREFIX, TokenAccess};
use oath_grants::{Detail, Grants};
use oath_types::token::{OAuthClaims, OAuthErrorCode, TokenKind};
use oath_types::{PreserveFields, ScopeSet};
use secret::Secret;
use uuid::Uuid;

use super::TokenManager;
use super::trust::{MintedToken, exchange_failed};
use crate::auth::opaque;
use crate::clients::ClientRegistry;
use crate::config::ClientTokensConfig;
use crate::db::Database;
use crate::db::repos::Creation;
use crate::error::{Error, OAuthError, Result};
use crate::models::{AccountId, ClientTokenInfo, TokenId};
use crate::scope::BastionScopeSet as _;

/// How long a token lasts if its creator does not say.
pub const DEFAULT_TTL: Duration = Duration::from_hours(24 * 90);

/// The longest a JWT made from a token lasts. A service which only checks its signature does
/// not learn that the token was revoked, so this is how long it may go on accepting one.
pub const EXCHANGED_TTL: Duration = Duration::from_mins(15);

/// What a new token is to be.
#[derive(Debug, Clone)]
pub struct NewClientToken {
    /// The client it is for.
    pub client: String,
    /// The administrator creating it.
    pub created_by: AccountId,
    /// The person's label for it.
    pub name: String,
    /// Its scopes, in the client's vocabulary.
    pub scope: ScopeSet,
    /// What it may do, which must fit the client's grants schema.
    pub grants: Vec<Detail>,
    /// How long it lasts. [`DEFAULT_TTL`] if not given.
    pub ttl: Option<Duration>,
}

/// Create a token and record it. The [`Secret`] is the only copy of the token.
///
/// Who may ask for this is for the caller to decide: it must be a person, never the holder of
/// a bearer token, so that a leaked credential cannot make another which outlives it.
pub async fn issue(
    config: &ClientTokensConfig,
    db: &Database,
    new: NewClientToken,
) -> Result<(ClientTokenInfo, Secret)> {
    if !config.enabled {
        return Err(Error::invalid_request("client tokens are not enabled"));
    }
    let name = opaque::check_name(&new.name)?;
    if let Some(reserved) = new.scope.reserved() {
        return Err(Error::invalid_request(format!(
            "a client token cannot hold the reserved scope {reserved}"
        )));
    }
    if new.scope.is_empty() && new.grants.is_empty() {
        return Err(Error::invalid_request("a scope or a grant is needed"));
    }
    if !new.grants.is_empty() {
        let schema = db.grant_schemas().get(&new.client).await?.ok_or_else(|| {
            Error::invalid_request(
                "The client has no grants schema, so nothing can be granted in it",
            )
        })?;
        Grants::from_details(&schema, &new.grants)
            .map_err(|error| Error::invalid_request(format!("Invalid grants: {error}")))?;
    }
    let ttl = opaque::check_ttl(new.ttl, DEFAULT_TTL, config.max_ttl)?;

    let token = opaque::generate(CLIENT_TOKEN_PREFIX)?;
    let created_at = db.clock().now();
    let info = ClientTokenInfo {
        id: TokenId::new(Uuid::now_v7()),
        client: new.client,
        created_by: new.created_by,
        name: name.to_owned(),
        scope: new.scope,
        grants: new.grants,
        created_at,
        expires_at: created_at + ttl,
        last_used_at: None,
        revoked_at: None,
    };
    match db
        .client_tokens()
        .create(&info, &opaque::hash(token.revealed()))
        .await?
    {
        Creation::Created => {}
        Creation::NotAdministrator => {
            return Err(Error::invalid_request(
                "only an active administrator may create a client token",
            ));
        }
        Creation::NoClient => return Err(Error::invalid_request("no such client")),
    }

    tracing::info!(
        account = %info.created_by,
        client_id = %info.client,
        token = %info.id,
        scope = %info.scope,
        expires_at = %info.expires_at,
        "Created a client token"
    );
    Ok((info, token))
}

/// The record of a token, if it works. Otherwise the reason it does not, for the log alone.
async fn find_working(
    config: &ClientTokensConfig,
    db: &Database,
    token: &str,
) -> Result<std::result::Result<ClientTokenInfo, &'static str>> {
    if !config.enabled {
        return Ok(Err("client tokens are not enabled"));
    }
    if !token.starts_with(CLIENT_TOKEN_PREFIX) {
        return Ok(Err("not a client token"));
    }
    let Some(info) = db
        .client_tokens()
        .find_by_hash(&opaque::hash(token))
        .await?
    else {
        return Ok(Err("unknown"));
    };
    if info.revoked_at.is_some() {
        return Ok(Err("revoked"));
    }
    if !info.works_at(db.clock().now()) {
        return Ok(Err("expired"));
    }
    Ok(Ok(info))
}

async fn note_use(db: &Database, info: &ClientTokenInfo) {
    // Only a record: failing to write it is no reason to refuse the request.
    if let Err(error) = db.client_tokens().used(info).await {
        tracing::warn!(%error, token = %info.id, "Failed to record the use of a client token");
    }
}

/// The record of the token a request to Bastion itself presented. Every refusal is the same
/// `401`.
pub async fn authenticate(
    config: &ClientTokensConfig,
    db: &Database,
    token: &str,
) -> Result<ClientTokenInfo> {
    find_working(config, db, token).await?.map_err(|reason| {
        tracing::debug!(reason, "Client token rejected");
        Error::unauthorized()
    })
}

/// Answer the service of `client_id` about a token it was sent.
///
/// The caller has authenticated the service. A token which does not work and one which is for
/// another client get the same answer, so that nothing is learned of another client's tokens.
pub async fn check(
    config: &ClientTokensConfig,
    db: &Database,
    client_id: &str,
    token: &str,
) -> Result<TokenAccess> {
    let info = match find_working(config, db, token).await? {
        Ok(info) if info.client == client_id => info,
        Ok(info) => {
            tracing::warn!(
                client_id,
                token = %info.id,
                issued_for = %info.client,
                "Client asked about a client token which is not for it"
            );
            return Ok(TokenAccess::inactive());
        }
        Err(reason) => {
            tracing::debug!(client_id, reason, "Client token is not active");
            return Ok(TokenAccess::inactive());
        }
    };
    note_use(db, &info).await;
    Ok(info.into())
}

/// Exchange a token for a short-lived JWT, which has the token's scopes and grants and is for
/// its client.
///
/// As for a trusted publisher, a refusal is a bare `invalid_grant` whose reason is only logged,
/// except that asking for more than the token's scopes is `invalid_scope`: only the holder of a
/// working token learns that.
pub async fn exchange(
    config: &ClientTokensConfig,
    db: &Database,
    clients: &ClientRegistry,
    tokens: &TokenManager,
    request: Exchange<'_>,
) -> Result<MintedToken> {
    let client_id = request.client_id;
    let deny = |detail: &dyn fmt::Display| {
        tracing::info!(client_id, %detail, "Client token exchange rejected");
        exchange_failed()
    };

    if let Some(audience) = request.audience
        && audience != client_id
    {
        return Err(deny(&format_args!(
            "requested the audience {audience:?}, but this exchange is for {client_id:?}"
        )));
    }
    let info = find_working(config, db, request.token)
        .await?
        .map_err(|reason| deny(&reason))?;
    if info.client != client_id {
        return Err(deny(&format_args!(
            "the token {} is for {:?}",
            info.id, info.client
        )));
    }
    // An unknown or disabled client is refused like any other. Anything else is our fault.
    clients
        .client(client_id)
        .await
        .map_err(|error| match error {
            Error::OAuth(ref oauth) if *oauth.kind() == OAuthErrorCode::InvalidClient => {
                deny(&error)
            }
            other => other,
        })?;

    let scope = match request.scope {
        Some(requested) if info.scope.permits_scope_set(requested) => requested.clone(),
        Some(requested) => {
            tracing::info!(
                client_id,
                token = %info.id,
                %requested,
                permitted = %info.scope,
                "Client token exchange asked for more than the token's scopes"
            );
            return Err(Error::OAuth(OAuthError::new(OAuthErrorCode::InvalidScope)));
        }
        None => info.scope.clone(),
    };

    let mut claims = PreserveFields::new(OAuthClaims::access_token(
        ClientTokenInfo::subject_of(info.id),
        info.client.clone(),
        Some(scope.clone()),
    ));
    if !info.grants.is_empty() {
        claims.extra.insert(
            "authorization_details".into(),
            serde_json::to_value(&info.grants)
                .map_err(|e| Error::internal(format!("a token's grants do not serialize: {e}")))?,
        );
    }

    let remaining = info
        .expires_at
        .duration_since(db.clock().now())
        .try_into()
        .unwrap_or(Duration::ZERO);
    let lifetime = EXCHANGED_TTL.min(remaining);
    let claims = tokens.prepare_claims_with_ttl(claims, lifetime);
    let signed = tokens.sign_claims(TokenKind::AccessToken, claims.clone())?;
    if !db
        .client_tokens()
        .record_exchange(info.id, &claims.into())
        .await?
    {
        return Err(deny(&"the token was revoked during the exchange"));
    }
    note_use(db, &info).await;

    tracing::info!(client_id, token = %info.id, "Client token exchanged");
    Ok(MintedToken {
        token: signed.into(),
        lifetime,
        scope,
    })
}

/// A request to exchange a token.
#[derive(Debug, Clone, Copy)]
pub struct Exchange<'a> {
    /// The client the JWT is to be for.
    pub client_id: &'a str,
    /// The client token.
    pub token: &'a str,
    /// The audience, which only asserts the same thing as `client_id`.
    pub audience: Option<&'a str>,
    /// The scopes wanted, or all of the token's.
    pub scope: Option<&'a ScopeSet>,
}
