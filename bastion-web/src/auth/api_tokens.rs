//! Administrator API tokens: named, scoped, expiring, revocable bearer credentials which
//! an administrator creates for a script on another machine. See
//! `reference/API_TOKENS.md`.
//!
//! A token is opaque: a prefix and 32 random bytes. The database keeps only its SHA-256,
//! which is enough for 256 random bits and cheap to compute on every request.

use std::time::Duration;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use oath_types::{Scope, ScopeSet};
use rand::TryRng as _;
use rand::rngs::SysRng;
use secret::Secret;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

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

/// The shortest life a token may be given.
const MIN_TTL: Duration = Duration::from_secs(60);

/// The longest name a token may have, in characters.
const MAX_NAME: usize = 100;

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

    let name = new.name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(Error::invalid_request(format!(
            "a name of 1 to {MAX_NAME} characters is needed"
        )));
    }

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

    // A server which allows less than the default gives what it allows.
    let ttl = new.ttl.unwrap_or_else(|| DEFAULT_TTL.min(config.max_ttl));
    if ttl < MIN_TTL || ttl > config.max_ttl {
        return Err(Error::invalid_request(format!(
            "ttl must be from {} to {}",
            humantime::format_duration(MIN_TTL),
            humantime::format_duration(config.max_ttl),
        )));
    }

    let token = generate()?;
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
        .create(&info, &hash(token.revealed()))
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
    let Some(info) = db.api_tokens().find_by_hash(&hash(token)).await? else {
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

/// A new token: the prefix, then 32 random bytes as base64url.
fn generate() -> Result<Secret> {
    let mut bytes = [0_u8; 32];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|error| Error::internal(format!("No randomness: {error}")))?;
    Ok(Secret::from(format!(
        "{PREFIX}{}",
        BASE64URL_NOPAD.encode(&bytes)
    )))
}

/// What is stored of a token: the SHA-256 of the whole string, in hex.
fn hash(token: &str) -> String {
    HEXLOWER.encode(&Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_the_prefix_and_43_characters_of_base64url() {
        let token = generate().unwrap();
        let random = token.revealed().strip_prefix(PREFIX).expect("the prefix");

        assert_eq!(random.len(), 43);
        assert_eq!(BASE64URL_NOPAD.decode(random.as_bytes()).unwrap().len(), 32);
        assert_ne!(token.revealed(), generate().unwrap().revealed());
    }

    #[test]
    fn the_hash_is_of_the_whole_token() {
        // SHA-256 of "abc", from FIPS 180-2.
        assert_eq!(
            hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
