//! Administrator API tokens: named, scoped, expiring, revocable bearer credentials which
//! an administrator creates for a script on another machine. See
//! `reference/API_TOKENS.md`.
//!
//! A token is opaque (see [`opaque`]), and the database keeps only its hash.

use std::time::Duration;

use oath_types::{Scope, ScopeSet};
use secret::Secret;
use uuid::Uuid;

use super::opaque;
use crate::config::ApiTokensConfig;
use crate::db::Database;
use crate::error::{Error, Result};
use crate::models::{AccountId, ApiTokenInfo, TokenId};
use crate::scope::BastionScope as _;

/// What every API token begins with. A bearer value with it is looked up as an API token
/// and nothing else, and it lets secret scanners and log filters recognise a leaked one.
pub const PREFIX: &str = "bastion_api_";

/// How long a token lasts if its creator does not say.
pub const DEFAULT_TTL: Duration = Duration::from_hours(24 * 30);

/// The scopes an API token may hold.
pub fn grantable() -> [Scope; 4] {
    [
        Scope::BASTION_CLIENTS,
        Scope::BASTION_ACCOUNTS,
        Scope::BASTION_CLIENTS_READ,
        Scope::BASTION_ACCOUNTS_READ,
    ]
}

/// What a new token is to be.
#[derive(Debug, Clone)]
pub struct NewApiToken {
    /// The administrator it is for.
    pub account: AccountId,
    /// The person's label for it.
    pub name: String,
    /// What it may do. There is no default.
    pub scope: ScopeSet,
    /// How long it lasts. [`DEFAULT_TTL`] if not given.
    pub ttl: Option<Duration>,
}

/// Create a token and record it. The [`Secret`] is the only copy of the token.
///
/// Who may ask for this is for the caller to decide: it must be a person, never the
/// holder of a bearer token, so that a leaked token cannot renew itself.
pub async fn issue(
    config: &ApiTokensConfig,
    db: &Database,
    new: NewApiToken,
) -> Result<(ApiTokenInfo, Secret)> {
    if !config.enabled {
        return Err(Error::invalid_request("API tokens are not enabled"));
    }

    let name = opaque::check_name(&new.name)?;

    let mut scope = ScopeSet::new();
    for requested in new.scope.iter() {
        if !grantable().contains(requested) {
            return Err(Error::invalid_request(format!(
                "an API token cannot hold the scope {requested}"
            )));
        }
        if !scope.has(requested) {
            scope.push(requested.clone());
        }
    }
    if scope.is_empty() {
        return Err(Error::invalid_request("a scope is needed"));
    }

    let ttl = opaque::check_ttl(new.ttl, DEFAULT_TTL, config.max_ttl)?;

    let token = opaque::generate(PREFIX)?;
    let created_at = db.clock().now();
    let info = ApiTokenInfo {
        id: TokenId::new(Uuid::now_v7()),
        account: new.account,
        name: name.to_owned(),
        scope,
        created_at,
        expires_at: created_at + ttl,
        last_used_at: None,
        revoked_at: None,
    };
    if !db
        .api_tokens()
        .create(&info, &opaque::hash(token.revealed()))
        .await?
    {
        return Err(Error::invalid_request(
            "API tokens are only for active administrators",
        ));
    }

    tracing::info!(
        account = %info.account,
        token = %info.id,
        scope = %info.scope,
        expires_at = %info.expires_at,
        "Created an API token"
    );
    Ok((info, token))
}

/// The record of the token a request presented, if the token still works: it is known,
/// not revoked or expired, and its account is still an active administrator.
///
/// Every refusal is the same `401`. This does not check the scope, which depends on the
/// route.
pub async fn authenticate(
    config: &ApiTokensConfig,
    db: &Database,
    token: &str,
) -> Result<ApiTokenInfo> {
    let refused = |reason: &str| {
        tracing::debug!(reason, "API token rejected");
        Error::unauthorized()
    };

    if !config.enabled {
        return Err(refused("API tokens are not enabled"));
    }
    let Some(info) = db.api_tokens().find_by_hash(&opaque::hash(token)).await? else {
        return Err(refused("unknown"));
    };
    if info.revoked_at.is_some() {
        return Err(refused("revoked"));
    }
    if db.clock().now() >= info.expires_at {
        return Err(refused("expired"));
    }
    // Revocation already covers this. It is checked again in case an account changed
    // some way which did not revoke.
    let account = db.accounts().get_by_id(info.account).await?;
    if !account.is_some_and(|account| account.admin && account.is_active()) {
        return Err(refused("account is not an active administrator"));
    }

    // Only a record: failing to write it is no reason to refuse the request.
    if let Err(error) = db.api_tokens().used(&info).await {
        tracing::warn!(%error, token = %info.id, "Failed to record the use of an API token");
    }
    Ok(info)
}
