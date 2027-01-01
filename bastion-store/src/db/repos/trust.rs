use crate::models::{AccountId, PublisherId};
use bastion_api::AccountGrants as AccountAccessSet;
use std::time::Duration;
use uuid::Uuid;

use bastion_api::{AccountGrantsRecord, ClientGrantsRecord};
use oath_grants::Detail;
use oath_grants::Schema;

use oath_types::{Scope, ScopeSet};

use crate::db::Database;
use crate::db::entities::{
    AccountGrantRow, ClientGrantRow, ClientGrantSchemaRow, TrustedPublisherRow, TrustedTokenRow,
};
use crate::db::repos::tokens;
use crate::db::time;
use crate::error::{Error, Result};
use crate::models::TrustedPublisher;
use crate::models::trust::TrustedToken;

/// Trusted publishers and their associated trusted tokens.
#[derive(Debug, Clone, Copy)]
pub struct TrustedPublishers<'a> {
    database: &'a Database,
}

impl<'a> TrustedPublishers<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// The publishers whose tokens are for this client.
    pub async fn for_client(&self, client_id: &str) -> Result<Vec<TrustedPublisher>> {
        let mut db = self.database.handle();
        let rows = TrustedPublisherRow::filter_by_client_id(client_id)
            .exec(&mut db)
            .await?;
        rows.into_iter().map(publisher_from_row).collect()
    }

    /// Every publisher, of every client.
    pub async fn all(&self) -> Result<Vec<TrustedPublisher>> {
        let mut db = self.database.handle();
        let rows = TrustedPublisherRow::all().exec(&mut db).await?;
        rows.into_iter().map(publisher_from_row).collect()
    }

    /// The publisher with this id, if there is one.
    pub async fn get(&self, publisher_id: PublisherId) -> Result<Option<TrustedPublisher>> {
        let mut db = self.database.handle();
        let row = TrustedPublisherRow::filter_by_id(publisher_id.uuid())
            .first()
            .exec(&mut db)
            .await?;
        row.map(publisher_from_row).transpose()
    }

    /// Store the publisher, replacing any with the same id.
    pub async fn store(&self, publisher: &TrustedPublisher) -> Result<()> {
        let mut db = self.database.handle();
        TrustedPublisherRow::upsert_by_id(publisher.id.uuid())
            .client_id(&publisher.client_id)
            .claims(&publisher.claims)
            .created_at(time::to_db(publisher.created_at))
            .issuer(publisher.issuer.to_string())
            .lifetime(publisher.lifetime.as_secs())
            .scopes(publisher.scopes.to_vec_string())
            .grants(&publisher.grants)
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// Store a new or changed publisher, unless its client has another with the same issuer
    /// and claims, which is returned instead. See [`TrustedPublisher::conflict_in`].
    ///
    /// The check and the write share one write transaction, so two requests for the same
    /// publisher cannot both pass the check: the second sees the first's.
    pub async fn store_unless_same(
        &self,
        publisher: &TrustedPublisher,
    ) -> Result<Option<TrustedPublisher>> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let stored = TrustedPublisherRow::filter_by_client_id(&publisher.client_id)
            .exec(&mut tx)
            .await?
            .into_iter()
            .map(publisher_from_row)
            .collect::<Result<Vec<_>>>()?;
        if let Some(existing) = publisher.conflict_in(stored) {
            return Ok(Some(existing));
        }

        TrustedPublisherRow::upsert_by_id(publisher.id.uuid())
            .client_id(&publisher.client_id)
            .claims(&publisher.claims)
            .created_at(time::to_db(publisher.created_at))
            .issuer(publisher.issuer.to_string())
            .lifetime(publisher.lifetime.as_secs())
            .scopes(publisher.scopes.to_vec_string())
            .grants(&publisher.grants)
            .exec(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(None)
    }

    /// Delete the publisher, revoking the tokens minted for it, along with the
    /// record of every token it has handled.
    pub async fn delete(&self, publisher_id: PublisherId) -> Result<()> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        if let Some(row) = TrustedPublisherRow::filter_by_id(publisher_id.uuid())
            .first()
            .exec(&mut tx)
            .await?
        {
            let publisher = publisher_from_row(row)?;
            tokens::revoke_subject(&mut tx, &publisher.client_id, &publisher.subject()).await?;
        }
        TrustedTokenRow::filter_by_publisher_id(publisher_id.uuid())
            .delete()
            .exec(&mut tx)
            .await?;
        TrustedPublisherRow::filter_by_id(publisher_id.uuid())
            .delete()
            .exec(&mut tx)
            .await?;

        tx.commit().await?;
        Ok(())
    }
}

fn publisher_from_row(row: TrustedPublisherRow) -> Result<TrustedPublisher> {
    Ok(TrustedPublisher {
        id: PublisherId::new(row.id),
        issuer: row.issuer.parse().map_err(|e| {
            Error::internal(format!(
                "Stored issuer for trusted publisher {} is invalid: {e}",
                row.id
            ))
        })?,
        client_id: row.client_id,
        claims: row.claims.0,
        scopes: row
            .scopes
            .iter()
            .map(|s| {
                s.parse::<Scope>()
                    .map_err(|e| Error::internal(format!("invalid scope {s:?} in db: {e}")))
            })
            .collect::<Result<ScopeSet, _>>()?,
        grants: row.grants.0,
        lifetime: Duration::from_secs(row.lifetime),
        created_at: time::from_db(row.created_at)?,
    })
}

/// The record of the tokens which publishers have presented and been given.
#[derive(Debug, Clone)]
pub struct TrustedTokens<'a> {
    database: &'a Database,
}

impl<'a> TrustedTokens<'a> {
    /// The token records of `database`.
    pub fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// Every record kept for one publisher, in no particular order.
    pub async fn list(&self, publisher_id: PublisherId) -> Result<Vec<TrustedToken>> {
        let mut db = self.database.handle();
        let rows = TrustedTokenRow::filter_by_publisher_id(publisher_id.uuid())
            .exec(&mut db)
            .await?;
        rows.into_iter().map(token_from_row).collect()
    }

    /// The record of the publisher's token with this `jti`, if there is one.
    pub async fn find(&self, publisher_id: PublisherId, jti: &str) -> Result<Option<TrustedToken>> {
        let mut db = self.database.handle();
        let row = TrustedTokenRow::filter_by_publisher_id_and_jti(publisher_id.uuid(), jti)
            .first()
            .exec(&mut db)
            .await?;
        row.map(token_from_row).transpose()
    }

    /// Store a record, replacing any with the same id.
    pub async fn store(&self, token: TrustedToken) -> Result<()> {
        let mut db = self.database.handle();
        TrustedTokenRow::upsert_by_id(token.id)
            .publisher_id(token.publisher.uuid())
            .jti(token.jti)
            .issued_at(time::to_db(token.issued_at))
            .expires_at(time::to_db(token.expires_at))
            .minted(token.minted.map(Into::into))
            .presented(token.presented)
            .request(token.request)
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// Delete the records which have expired.
    pub async fn delete_expired(&self) -> Result<()> {
        let now = time::to_db(self.database.clock().now());
        let mut db = self.database.handle();
        TrustedTokenRow::filter(TrustedTokenRow::fields().expires_at().le(now))
            .delete()
            .exec(&mut db)
            .await?;
        Ok(())
    }
}

fn token_from_row(row: TrustedTokenRow) -> Result<TrustedToken> {
    Ok(TrustedToken {
        id: row.id,
        publisher: PublisherId::new(row.publisher_id),
        jti: row.jti,
        issued_at: time::from_db(row.issued_at)?,
        expires_at: time::from_db(row.expires_at)?,
        minted: row.minted.map(|m| m.0),
        presented: row.presented.0,
        request: row.request.0,
    })
}

/// The schemas of the grants which each client's publishers may hold.
#[derive(Debug, Clone, Copy)]
pub struct GrantSchemas<'a> {
    database: &'a Database,
}

impl<'a> GrantSchemas<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// The schema of `client_id`, if it has one.
    pub async fn get(&self, client_id: &str) -> Result<Option<Schema>> {
        Ok(self.get_owned(client_id).await?.map(|(schema, _)| schema))
    }

    /// The schema of `client_id` and whether a registrar owns it, if it has one.
    pub async fn get_owned(&self, client_id: &str) -> Result<Option<(Schema, bool)>> {
        let mut db = self.database.handle();
        let row = ClientGrantSchemaRow::filter_by_client_id(client_id)
            .first()
            .exec(&mut db)
            .await?;
        Ok(row.map(|row| (row.schema.0, row.registrar_owned)))
    }

    /// Set the schema of `client_id`, replacing any it had. `registrar_owned` says whether a
    /// registrar set it, and so whether a registrar may set grants under it.
    pub async fn set(&self, client_id: &str, schema: &Schema, registrar_owned: bool) -> Result<()> {
        let mut db = self.database.handle();
        ClientGrantSchemaRow::upsert_by_client_id(client_id)
            .schema(schema)
            .registrar_owned(registrar_owned)
            .updated_at(time::to_db(jiff::Timestamp::now()))
            .exec(&mut db)
            .await?;
        Ok(())
    }
}

/// What each account may do in each client.
#[derive(Debug, Clone, Copy)]
pub struct AccountGrants<'a> {
    database: &'a Database,
}

impl<'a> AccountGrants<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// The record of `account` for `client_id`, if it has one.
    pub async fn get(
        &self,
        account: AccountId,
        client_id: &str,
    ) -> Result<Option<AccountGrantsRecord>> {
        let mut db = self.database.handle();
        let row = AccountGrantRow::filter_by_account_id_and_client_id(account.uuid(), client_id)
            .first()
            .exec(&mut db)
            .await?;
        row.map(record_from_row).transpose()
    }

    /// Every record of `account`, one for each client.
    pub async fn for_account(&self, account: AccountId) -> Result<Vec<AccountGrantsRecord>> {
        let mut db = self.database.handle();
        let rows = AccountGrantRow::filter_by_account_id(account.uuid())
            .exec(&mut db)
            .await?;
        sorted(rows)
    }

    /// Every record for `client_id`, one for each account.
    pub async fn for_client(&self, client_id: &str) -> Result<Vec<AccountGrantsRecord>> {
        let mut db = self.database.handle();
        let rows = AccountGrantRow::filter_by_client_id(client_id)
            .exec(&mut db)
            .await?;
        sorted(rows)
    }

    /// Set the record of `account` for `client_id`, replacing the one it had. Returns the record
    /// which was replaced.
    pub async fn set(
        &self,
        account: AccountId,
        client_id: &str,
        access: &AccountAccessSet,
        updated_by: &str,
    ) -> Result<Option<AccountGrantsRecord>> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;
        let before = AccountGrantRow::filter_by_account_id_and_client_id(account.uuid(), client_id)
            .first()
            .exec(&mut tx)
            .await?
            .map(record_from_row)
            .transpose()?;
        AccountGrantRow::upsert_by_account_id_and_client_id(account.uuid(), client_id)
            .grants(&access.grants)
            .roles(&access.roles)
            .updated_at(time::to_db(jiff::Timestamp::now()))
            .updated_by(updated_by)
            .exec(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(before)
    }

    /// Delete the record of `account` for `client_id`. Returns the record, if there was one.
    pub async fn delete(
        &self,
        account: AccountId,
        client_id: &str,
    ) -> Result<Option<AccountGrantsRecord>> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;
        let before = AccountGrantRow::filter_by_account_id_and_client_id(account.uuid(), client_id)
            .first()
            .exec(&mut tx)
            .await?
            .map(record_from_row)
            .transpose()?;
        if before.is_some() {
            AccountGrantRow::filter_by_account_id_and_client_id(account.uuid(), client_id)
                .delete()
                .exec(&mut tx)
                .await?;
        }
        tx.commit().await?;
        Ok(before)
    }
}

/// What each client, acting as itself, may do in another.
#[derive(Debug, Clone, Copy)]
pub struct ClientGrantRecords<'a> {
    database: &'a Database,
}

impl<'a> ClientGrantRecords<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// The record of `subject` in `client_id`, if it has one.
    pub async fn get(&self, client_id: &str, subject: &str) -> Result<Option<ClientGrantsRecord>> {
        let mut db = self.database.handle();
        let row = ClientGrantRow::filter_by_client_id_and_subject_id(client_id, subject)
            .first()
            .exec(&mut db)
            .await?;
        row.map(client_record_from_row).transpose()
    }

    /// Every record in `client_id`, one for each subject.
    pub async fn for_client(&self, client_id: &str) -> Result<Vec<ClientGrantsRecord>> {
        let mut db = self.database.handle();
        let rows = ClientGrantRow::filter_by_client_id(client_id)
            .exec(&mut db)
            .await?;
        let mut records = rows
            .into_iter()
            .map(client_record_from_row)
            .collect::<Result<Vec<_>>>()?;
        records.sort_by(|a, b| a.subject.cmp(&b.subject));
        Ok(records)
    }

    /// Set the record of `subject` in `client_id`, replacing the one it had. Returns the record
    /// which was replaced.
    pub async fn set(
        &self,
        client_id: &str,
        subject: &str,
        grants: &Vec<Detail>,
        updated_by: &str,
    ) -> Result<Option<ClientGrantsRecord>> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;
        let before = ClientGrantRow::filter_by_client_id_and_subject_id(client_id, subject)
            .first()
            .exec(&mut tx)
            .await?
            .map(client_record_from_row)
            .transpose()?;
        ClientGrantRow::upsert_by_client_id_and_subject_id(client_id, subject)
            .grants(grants)
            .updated_at(time::to_db(jiff::Timestamp::now()))
            .updated_by(updated_by)
            .exec(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(before)
    }

    /// Delete the record of `subject` in `client_id`. Returns the record, if there was one.
    pub async fn delete(
        &self,
        client_id: &str,
        subject: &str,
    ) -> Result<Option<ClientGrantsRecord>> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;
        let before = ClientGrantRow::filter_by_client_id_and_subject_id(client_id, subject)
            .first()
            .exec(&mut tx)
            .await?
            .map(client_record_from_row)
            .transpose()?;
        if before.is_some() {
            ClientGrantRow::filter_by_client_id_and_subject_id(client_id, subject)
                .delete()
                .exec(&mut tx)
                .await?;
        }
        tx.commit().await?;
        Ok(before)
    }
}

fn client_record_from_row(row: ClientGrantRow) -> Result<ClientGrantsRecord> {
    Ok(ClientGrantsRecord {
        client: row.client_id,
        subject: row.subject_id,
        grants: row.grants.0,
        updated_at: time::from_db(row.updated_at)?,
        updated_by: row.updated_by,
    })
}

/// Delete every record of an account, within the transaction which deletes the account.
pub(super) async fn delete_for_account(db: &mut dyn toasty::Executor, account: Uuid) -> Result<()> {
    AccountGrantRow::filter_by_account_id(account)
        .delete()
        .exec(db)
        .await?;
    Ok(())
}

/// Delete every record for a client, within the transaction which deletes the client.
pub(super) async fn delete_for_client(
    db: &mut dyn toasty::Executor,
    client_id: &str,
) -> Result<()> {
    AccountGrantRow::filter_by_client_id(client_id)
        .delete()
        .exec(&mut *db)
        .await?;
    // Both what others held in it and what it held in others, so that a client made later
    // with the same id starts with nothing.
    ClientGrantRow::filter_by_client_id(client_id)
        .delete()
        .exec(&mut *db)
        .await?;
    ClientGrantRow::filter_by_subject_id(client_id)
        .delete()
        .exec(db)
        .await?;
    Ok(())
}

fn sorted(rows: Vec<AccountGrantRow>) -> Result<Vec<AccountGrantsRecord>> {
    let mut records = rows
        .into_iter()
        .map(record_from_row)
        .collect::<Result<Vec<_>>>()?;
    records.sort_by(|a, b| (a.account.uuid(), &a.client).cmp(&(b.account.uuid(), &b.client)));
    Ok(records)
}

fn record_from_row(row: AccountGrantRow) -> Result<AccountGrantsRecord> {
    Ok(AccountGrantsRecord {
        account: AccountId::new(row.account_id),
        client: row.client_id,
        grants: row.grants.0,
        roles: row.roles.0,
        updated_at: time::from_db(row.updated_at)?,
        updated_by: row.updated_by,
    })
}
