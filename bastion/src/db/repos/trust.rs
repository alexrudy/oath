use crate::models::PublisherId;
use std::time::Duration;

use oath_grants::Schema;

use oath_types::{Scope, ScopeSet};

use crate::db::Database;
use crate::db::entities::{ClientGrantSchemaRow, TrustedPublisherRow, TrustedTokenRow};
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

    pub async fn get(&self, publisher_id: PublisherId) -> Result<Option<TrustedPublisher>> {
        let mut db = self.database.handle();
        let row = TrustedPublisherRow::filter_by_id(publisher_id.uuid())
            .first()
            .exec(&mut db)
            .await?;
        row.map(publisher_from_row).transpose()
    }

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

    /// Store a new publisher, unless the client has one with the same issuer and claims, which
    /// is returned instead.
    ///
    /// The check and the write share one write transaction, so two requests for the same
    /// publisher cannot both pass the check: the second sees the first's.
    pub async fn create_unless_same(
        &self,
        publisher: &TrustedPublisher,
    ) -> Result<Option<TrustedPublisher>> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let rows = TrustedPublisherRow::filter_by_client_id(&publisher.client_id)
            .exec(&mut tx)
            .await?;
        for row in rows {
            let existing = publisher_from_row(row)?;
            if existing.is_same_publisher(publisher) {
                return Ok(Some(existing));
            }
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

#[derive(Debug, Clone)]
pub struct TrustedTokens<'a> {
    database: &'a Database,
}

impl<'a> TrustedTokens<'a> {
    pub fn new(database: &'a Database) -> Self {
        Self { database }
    }

    pub async fn list(&self, publisher_id: PublisherId) -> Result<Vec<TrustedToken>> {
        let mut db = self.database.handle();
        let rows = TrustedTokenRow::filter_by_publisher_id(publisher_id.uuid())
            .exec(&mut db)
            .await?;
        rows.into_iter().map(token_from_row).collect()
    }

    pub async fn find(&self, publisher_id: PublisherId, jti: &str) -> Result<Option<TrustedToken>> {
        let mut db = self.database.handle();
        let row = TrustedTokenRow::filter_by_publisher_id_and_jti(publisher_id.uuid(), jti)
            .first()
            .exec(&mut db)
            .await?;
        row.map(token_from_row).transpose()
    }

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
