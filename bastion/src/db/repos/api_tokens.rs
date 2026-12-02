use std::time::Duration;

use jiff::Timestamp;
use uuid::Uuid;

use super::accounts::find_account_by_id;
use crate::db::entities::ApiTokenRow;
use crate::db::{Database, time};
use crate::error::{Error, Result};
use crate::models::{AccountId, ApiTokenInfo, TokenId};

/// How long the record of a token is kept after the token expires.
const RETENTION: Duration = Duration::from_hours(24 * 90);

/// How stale `last_used_at` may be, which bounds how often using a token writes.
const LAST_USED_PRECISION: Duration = Duration::from_secs(60);

/// Administrators' API tokens, each known by the hash of the token.
#[derive(Debug, Clone, Copy)]
pub struct ApiTokens<'a> {
    database: &'a Database,
}

impl<'a> ApiTokens<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// Record a new token, only if its account is an active administrator. Returns
    /// whether it is.
    ///
    /// The check and the write are one transaction, so that a demotion cannot miss a
    /// token which is being created.
    pub async fn create(&self, token: &ApiTokenInfo, hash: &str) -> Result<bool> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let account = find_account_by_id(&mut tx, token.account).await?;
        if !account.is_some_and(|account| account.admin && account.is_active()) {
            return Ok(false);
        }

        ApiTokenRow::create()
            .id(token.id.uuid())
            .account_id(token.account.uuid())
            .name(&token.name)
            .hash(hash)
            .scope(token.scope.to_string())
            .created_at(time::to_db(token.created_at))
            .expires_at(time::to_db(token.expires_at))
            .exec(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// The token with this hash, whether or not it still works.
    pub async fn find_by_hash(&self, hash: &str) -> Result<Option<ApiTokenInfo>> {
        let mut db = self.database.handle();
        let row = ApiTokenRow::filter_by_hash(hash)
            .first()
            .exec(&mut db)
            .await?;
        row.map(from_row).transpose()
    }

    /// Every token on record, oldest first.
    pub async fn list(&self) -> Result<Vec<ApiTokenInfo>> {
        let mut db = self.database.handle();
        let rows = ApiTokenRow::all().exec(&mut db).await?;
        sorted(rows)
    }

    /// The tokens of one account, oldest first.
    pub async fn list_for(&self, account: AccountId) -> Result<Vec<ApiTokenInfo>> {
        let mut db = self.database.handle();
        let rows = ApiTokenRow::filter_by_account_id(account.uuid())
            .exec(&mut db)
            .await?;
        sorted(rows)
    }

    /// Revoke a token. Revoking twice is harmless and keeps the time of the first
    /// revocation. Returns whether there is such a token.
    pub async fn revoke(&self, id: TokenId) -> Result<bool> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = ApiTokenRow::filter_by_id(id.uuid())
            .first()
            .exec(&mut tx)
            .await?
        else {
            return Ok(false);
        };
        if row.revoked_at.is_none() {
            ApiTokenRow::update_by_id(row.id)
                .revoked_at(Some(time::to_db(self.database.clock().now())))
                .exec(&mut tx)
                .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Note that `token` has just been used. Writes only if the record is out of date.
    pub async fn used(&self, token: &ApiTokenInfo) -> Result<()> {
        let now = Timestamp::now();
        if token
            .last_used_at
            .is_some_and(|last| now < last + LAST_USED_PRECISION)
        {
            return Ok(());
        }
        let mut db = self.database.handle();
        ApiTokenRow::update_by_id(token.id.uuid())
            .last_used_at(Some(time::to_db(now)))
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// Delete the record of every token which expired long enough ago.
    pub async fn delete_expired(&self) -> Result<()> {
        let mut db = self.database.handle();
        let before = time::to_db(Timestamp::now() - RETENTION);
        ApiTokenRow::filter(ApiTokenRow::fields().expires_at().le(before))
            .delete()
            .exec(&mut db)
            .await?;
        Ok(())
    }
}

/// Revoke every token of the account, for good. For use in the transaction which takes
/// away what the account's tokens rely on.
pub(super) async fn revoke_account(db: &mut dyn toasty::Executor, account_id: Uuid) -> Result<()> {
    ApiTokenRow::filter_by_account_id(account_id)
        .filter(ApiTokenRow::fields().revoked_at().is_none())
        .update()
        .revoked_at(Some(time::now()))
        .exec(db)
        .await?;
    Ok(())
}

fn sorted(rows: Vec<ApiTokenRow>) -> Result<Vec<ApiTokenInfo>> {
    let mut tokens = rows.into_iter().map(from_row).collect::<Result<Vec<_>>>()?;
    tokens.sort_by_key(|token| (token.created_at, token.id));
    Ok(tokens)
}

fn from_row(row: ApiTokenRow) -> Result<ApiTokenInfo> {
    Ok(ApiTokenInfo {
        id: TokenId::new(row.id),
        account: AccountId::new(row.account_id),
        scope: row.scope.parse().map_err(|error| {
            Error::internal(format!("Invalid stored scope {:?}: {error}", row.scope))
        })?,
        name: row.name,
        created_at: time::from_db(row.created_at)?,
        expires_at: time::from_db(row.expires_at)?,
        last_used_at: row.last_used_at.map(time::from_db).transpose()?,
        revoked_at: row.revoked_at.map(time::from_db).transpose()?,
    })
}
