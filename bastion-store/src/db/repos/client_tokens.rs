use std::time::Duration;

use oath_types::token::{OAuthClaims, TokenClaims};

use super::accounts::find_account_by_id;
use super::tokens;
use crate::db::entities::{ClientTokenRow, OAuthClientRow};
use crate::db::{Database, time};
use crate::error::{Error, Result};
use crate::models::{AccountId, ClientTokenInfo, TokenId};

/// How long the record of a token is kept after the token expires.
const RETENTION: Duration = Duration::from_hours(24 * 90);

/// How stale `last_used_at` may be, which bounds how often using a token writes.
const LAST_USED_PRECISION: Duration = Duration::from_secs(60);

/// What became of an attempt to record a new token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Creation {
    /// The token is recorded.
    Created,
    /// Its creator is not an active administrator.
    NotAdministrator,
    /// There is no such client.
    NoClient,
}

/// Client tokens, each known by the hash of the token.
#[derive(Debug, Clone, Copy)]
pub struct ClientTokens<'a> {
    database: &'a Database,
}

impl<'a> ClientTokens<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// Record a new token, only if its client exists and its creator is an active
    /// administrator.
    ///
    /// The checks and the write are one transaction, so that deleting the client cannot miss a
    /// token which is being created.
    pub async fn create(&self, token: &ClientTokenInfo, hash: &str) -> Result<Creation> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let account = find_account_by_id(&mut tx, token.created_by).await?;
        if !account.is_some_and(|account| account.admin && account.is_active()) {
            return Ok(Creation::NotAdministrator);
        }
        let client = OAuthClientRow::filter_by_client_id(&token.client)
            .first()
            .exec(&mut tx)
            .await?;
        if client.is_none() {
            return Ok(Creation::NoClient);
        }

        ClientTokenRow::create()
            .id(token.id.uuid())
            .client_id(&token.client)
            .created_by(token.created_by.uuid())
            .name(&token.name)
            .hash(hash)
            .scope(token.scope.to_string())
            .grants(&token.grants)
            .created_at(time::to_db(token.created_at))
            .expires_at(time::to_db(token.expires_at))
            .exec(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(Creation::Created)
    }

    /// The token with this hash, whether or not it still works.
    pub async fn find_by_hash(&self, hash: &str) -> Result<Option<ClientTokenInfo>> {
        let mut db = self.database.handle();
        let row = ClientTokenRow::filter_by_hash(hash)
            .first()
            .exec(&mut db)
            .await?;
        row.map(from_row).transpose()
    }

    /// The token `id`, whether or not it still works.
    pub async fn get(&self, id: TokenId) -> Result<Option<ClientTokenInfo>> {
        let mut db = self.database.handle();
        let row = ClientTokenRow::filter_by_id(id.uuid())
            .first()
            .exec(&mut db)
            .await?;
        row.map(from_row).transpose()
    }

    /// Every token on record, oldest first.
    pub async fn list(&self) -> Result<Vec<ClientTokenInfo>> {
        let mut db = self.database.handle();
        sorted(ClientTokenRow::all().exec(&mut db).await?)
    }

    /// The tokens for one client, oldest first.
    pub async fn for_client(&self, client_id: &str) -> Result<Vec<ClientTokenInfo>> {
        let mut db = self.database.handle();
        let rows = ClientTokenRow::filter_by_client_id(client_id)
            .exec(&mut db)
            .await?;
        sorted(rows)
    }

    /// The tokens one administrator created, oldest first.
    pub async fn created_by(&self, account: AccountId) -> Result<Vec<ClientTokenInfo>> {
        let mut db = self.database.handle();
        let rows = ClientTokenRow::filter_by_created_by(account.uuid())
            .exec(&mut db)
            .await?;
        sorted(rows)
    }

    /// Revoke a token, and every JWT made from it. Revoking twice is harmless and keeps the
    /// time of the first revocation. Returns the record as it was, or `None` if there is no
    /// such token, or `client` is given and it is for another.
    pub async fn revoke(
        &self,
        id: TokenId,
        client: Option<&str>,
    ) -> Result<Option<ClientTokenInfo>> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = ClientTokenRow::filter_by_id(id.uuid())
            .first()
            .exec(&mut tx)
            .await?
            .filter(|row| client.is_none_or(|client| row.client_id == client))
        else {
            return Ok(None);
        };
        if row.revoked_at.is_none() {
            ClientTokenRow::update_by_id(row.id)
                .revoked_at(Some(time::to_db(self.database.clock().now())))
                .exec(&mut tx)
                .await?;
            tokens::revoke_subject(&mut tx, &row.client_id, &ClientTokenInfo::subject_of(id))
                .await?;
        }
        tx.commit().await?;
        from_row(row).map(Some)
    }

    /// Record the JWT made from the token `id`, only if that token still works. Returns
    /// whether it does.
    ///
    /// The check and the write are one transaction, so that revoking the token cannot miss a
    /// JWT which is being made from it.
    pub async fn record_exchange(
        &self,
        id: TokenId,
        claims: &TokenClaims<OAuthClaims>,
    ) -> Result<bool> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let row = ClientTokenRow::filter_by_id(id.uuid())
            .first()
            .exec(&mut tx)
            .await?;
        let now = self.database.clock().now();
        if !row
            .map(from_row)
            .transpose()?
            .is_some_and(|token| token.works_at(now))
        {
            return Ok(false);
        }

        tokens::insert(&mut tx, uuid::Uuid::now_v7(), &[claims]).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Note that `token` has just been used. Writes only if the record is out of date.
    pub async fn used(&self, token: &ClientTokenInfo) -> Result<()> {
        let now = self.database.clock().now();
        if token
            .last_used_at
            .is_some_and(|last| now < last + LAST_USED_PRECISION)
        {
            return Ok(());
        }
        let mut db = self.database.handle();
        ClientTokenRow::update_by_id(token.id.uuid())
            .last_used_at(Some(time::to_db(now)))
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// Delete the record of every token which expired long enough ago.
    pub async fn delete_expired(&self) -> Result<()> {
        let mut db = self.database.handle();
        let before = time::to_db(self.database.clock().now() - RETENTION);
        ClientTokenRow::filter(ClientTokenRow::fields().expires_at().le(before))
            .delete()
            .exec(&mut db)
            .await?;
        Ok(())
    }
}

/// Delete every token for a client, within the transaction which deletes the client.
pub(super) async fn delete_for_client(
    db: &mut dyn toasty::Executor,
    client_id: &str,
) -> Result<()> {
    ClientTokenRow::filter_by_client_id(client_id)
        .delete()
        .exec(db)
        .await?;
    Ok(())
}

fn sorted(rows: Vec<ClientTokenRow>) -> Result<Vec<ClientTokenInfo>> {
    let mut tokens = rows.into_iter().map(from_row).collect::<Result<Vec<_>>>()?;
    tokens.sort_by_key(|token| (token.created_at, token.id));
    Ok(tokens)
}

fn from_row(row: ClientTokenRow) -> Result<ClientTokenInfo> {
    Ok(ClientTokenInfo {
        id: TokenId::new(row.id),
        client: row.client_id,
        created_by: AccountId::new(row.created_by),
        scope: row.scope.parse().map_err(|error| {
            Error::internal(format!("Invalid stored scope {:?}: {error}", row.scope))
        })?,
        grants: row.grants.0,
        name: row.name,
        created_at: time::from_db(row.created_at)?,
        expires_at: time::from_db(row.expires_at)?,
        last_used_at: row.last_used_at.map(time::from_db).transpose()?,
        revoked_at: row.revoked_at.map(time::from_db).transpose()?,
    })
}
