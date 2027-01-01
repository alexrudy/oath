use oath_types::ScopeSet;
use oath_types::token::{OAuthClaims, TokenClaims};
use uuid::Uuid;

use crate::db::entities::{AuthorizationRow, TokenRow};
use crate::db::{Database, time};
use crate::error::Result;
use crate::models::{AccountId, TokenId};

/// What became of an attempt to exchange a refresh token for new tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rotation {
    /// The new tokens are recorded, and those they replace are revoked.
    Rotated,
    /// The refresh token had already been revoked, so everything issued under the
    /// same grant is revoked too (RFC 9700 section 4.14.2).
    Reused,
    /// Bastion has no record of issuing the refresh token.
    Unknown,
}

/// Every access and refresh token Bastion has issued, until it expires.
///
/// Tokens are described by the claims that were signed. Those recorded together
/// form a *grant*, which refreshing carries on.
#[derive(Debug, Clone, Copy)]
pub struct Tokens<'a> {
    database: &'a Database,
}

impl<'a> Tokens<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// Record newly signed tokens as one new grant.
    pub async fn record(&self, tokens: &[&TokenClaims<OAuthClaims>]) -> Result<()> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;
        insert(&mut tx, Uuid::now_v7(), tokens).await?;
        tx.commit().await?;
        Ok(())
    }

    /// [`record`](Self::record), only if the account still authorizes the client.
    /// Returns whether it does.
    ///
    /// The check and the write are one transaction, so that removing the
    /// authorization cannot miss tokens which are being issued under it.
    pub async fn record_authorized(
        &self,
        account_id: AccountId,
        client_id: &str,
        tokens: &[&TokenClaims<OAuthClaims>],
    ) -> Result<bool> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let authorization =
            AuthorizationRow::filter_by_account_id_and_client_id(account_id.uuid(), client_id)
                .first()
                .exec(&mut tx)
                .await?;
        if authorization.is_none() {
            return Ok(false);
        }

        insert(&mut tx, Uuid::now_v7(), tokens).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Spend the refresh token `spent`, replacing its grant's tokens with `tokens`.
    ///
    /// One transaction, so that of several requests holding the same refresh token
    /// only one is [`Rotation::Rotated`].
    pub async fn rotate(
        &self,
        spent: TokenId,
        tokens: &[&TokenClaims<OAuthClaims>],
    ) -> Result<Rotation> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = TokenRow::filter_by_jti(spent.uuid())
            .first()
            .exec(&mut tx)
            .await?
        else {
            return Ok(Rotation::Unknown);
        };

        revoke_grant(&mut tx, row.grant_id).await?;
        let outcome = if row.revoked_at.is_some() {
            Rotation::Reused
        } else {
            insert(&mut tx, row.grant_id, tokens).await?;
            Rotation::Rotated
        };

        tx.commit().await?;
        Ok(outcome)
    }

    /// Whether the token with this `jti` was issued and has not been revoked.
    /// This says nothing about expiry, which the token itself carries.
    pub async fn is_active(&self, jti: TokenId) -> Result<bool> {
        let mut db = self.database.handle();
        let row = TokenRow::filter_by_jti(jti.uuid())
            .first()
            .exec(&mut db)
            .await?;
        Ok(row.is_some_and(|row| row.revoked_at.is_none()))
    }

    /// Revoke the tokens with these `jti`s. Revoking twice is harmless and keeps
    /// the time of the first revocation. An unknown `jti` is ignored: such a
    /// token is not accepted anyway.
    pub async fn revoke(&self, tokens: &[TokenId]) -> Result<()> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;
        for jti in tokens {
            TokenRow::filter_by_jti(jti.uuid())
                .filter(TokenRow::fields().revoked_at().is_none())
                .update()
                .revoked_at(Some(time::to_db(self.database.clock().now())))
                .exec(&mut tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Revoke every token of the grant which the token with this `jti` belongs to.
    pub async fn revoke_grant_of(&self, jti: TokenId) -> Result<()> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;
        if let Some(row) = TokenRow::filter_by_jti(jti.uuid())
            .first()
            .exec(&mut tx)
            .await?
        {
            revoke_grant(&mut tx, row.grant_id).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Delete the record of every token which has expired.
    pub async fn delete_expired(&self) -> Result<()> {
        let mut db = self.database.handle();
        TokenRow::filter(
            TokenRow::fields()
                .expires_at()
                .le(time::to_db(self.database.clock().now())),
        )
        .delete()
        .exec(&mut db)
        .await?;
        Ok(())
    }
}

/// Record newly signed tokens in the grant `grant_id`.
pub(super) async fn insert(
    db: &mut dyn toasty::Executor,
    grant_id: Uuid,
    tokens: &[&TokenClaims<OAuthClaims>],
) -> Result<()> {
    for claims in tokens {
        TokenRow::create()
            .jti(claims.jti)
            .kind(claims.token_type.to_string())
            .subject(&claims.sub)
            .account_id(claims.account_id())
            .client_id(claims.client())
            .grant_id(grant_id)
            .scopes(
                claims
                    .scope
                    .as_ref()
                    .map(ScopeSet::to_vec_string)
                    .unwrap_or_default(),
            )
            .issued_at(time::to_db(claims.iat))
            .expires_at(time::to_db(claims.exp))
            .exec(db)
            .await?;
    }
    Ok(())
}

async fn revoke_grant(db: &mut dyn toasty::Executor, grant_id: Uuid) -> Result<()> {
    TokenRow::filter_by_grant_id(grant_id)
        .filter(TokenRow::fields().revoked_at().is_none())
        .update()
        .revoked_at(Some(time::now()))
        .exec(db)
        .await?;
    Ok(())
}

/// Revoke what was issued to this client to act for the account. For use in the
/// transaction which removes the authorization.
pub(super) async fn revoke_authorized(
    db: &mut dyn toasty::Executor,
    account_id: Uuid,
    client_id: &str,
) -> Result<()> {
    TokenRow::filter_by_account_id(Some(account_id))
        .filter(TokenRow::fields().client_id().eq(client_id))
        .filter(TokenRow::fields().revoked_at().is_none())
        .update()
        .revoked_at(Some(time::now()))
        .exec(db)
        .await?;
    Ok(())
}

/// Revoke every token whose audience is this client. For use in the transaction
/// which deletes the client.
pub(super) async fn revoke_client(db: &mut dyn toasty::Executor, client_id: &str) -> Result<()> {
    TokenRow::filter_by_client_id(client_id)
        .filter(TokenRow::fields().revoked_at().is_none())
        .update()
        .revoked_at(Some(time::now()))
        .exec(db)
        .await?;
    Ok(())
}

/// Revoke every token of this subject for this client. For use in the transaction
/// which deletes a trusted publisher or revokes a client token.
pub(super) async fn revoke_subject(
    db: &mut dyn toasty::Executor,
    client_id: &str,
    subject: &str,
) -> Result<()> {
    TokenRow::filter_by_client_id(client_id)
        .filter(TokenRow::fields().subject().eq(subject))
        .filter(TokenRow::fields().revoked_at().is_none())
        .update()
        .revoked_at(Some(time::now()))
        .exec(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use jiff::Timestamp;
    use oath_types::token::TokenProperties;

    use super::*;

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    fn token(issued_at: Timestamp) -> TokenClaims<OAuthClaims> {
        let ttl = Duration::from_secs(60);
        TokenClaims::new_at(
            issued_at,
            OAuthClaims::access_token("subject".into(), "app".into(), None),
            &TokenProperties::new("issuer".into(), ttl).with_ttl(ttl),
        )
    }

    fn id(claims: &TokenClaims<OAuthClaims>) -> TokenId {
        TokenId::new(claims.jti)
    }

    #[tokio::test]
    async fn only_recorded_tokens_are_active_until_revoked() {
        let database = database().await;
        let tokens = database.tokens();
        let claims = token(Timestamp::now());
        assert!(!tokens.is_active(id(&claims)).await.unwrap());

        tokens.record(&[&claims]).await.unwrap();
        assert!(tokens.is_active(id(&claims)).await.unwrap());

        tokens.revoke(&[id(&claims)]).await.unwrap();
        tokens.revoke(&[id(&claims)]).await.unwrap();
        assert!(!tokens.is_active(id(&claims)).await.unwrap());
    }

    #[tokio::test]
    async fn reusing_a_spent_token_revokes_its_grant_and_no_other() {
        let database = database().await;
        let tokens = database.tokens();
        let now = Timestamp::now();
        let [first, second, third, unrelated] = [(); 4].map(|()| token(now));
        tokens.record(&[&first]).await.unwrap();
        tokens.record(&[&unrelated]).await.unwrap();

        let rotated = tokens.rotate(id(&first), &[&second]).await.unwrap();
        assert_eq!(rotated, Rotation::Rotated);
        assert!(!tokens.is_active(id(&first)).await.unwrap());
        assert!(tokens.is_active(id(&second)).await.unwrap());

        let reused = tokens.rotate(id(&first), &[&third]).await.unwrap();
        assert_eq!(reused, Rotation::Reused);
        assert!(!tokens.is_active(id(&second)).await.unwrap());
        assert!(!tokens.is_active(id(&third)).await.unwrap());
        assert!(tokens.is_active(id(&unrelated)).await.unwrap());
    }

    #[tokio::test]
    async fn an_unrecorded_token_cannot_be_rotated() {
        let database = database().await;
        let [spent, new] = [(); 2].map(|()| token(Timestamp::now()));

        let outcome = database.tokens().rotate(id(&spent), &[&new]).await.unwrap();
        assert_eq!(outcome, Rotation::Unknown);
        assert!(!database.tokens().is_active(id(&new)).await.unwrap());
    }

    #[tokio::test]
    async fn only_expired_records_are_purged() {
        let database = database().await;
        let tokens = database.tokens();
        let live = token(Timestamp::now());
        let stale = token(Timestamp::now() - Duration::from_secs(120));
        tokens.record(&[&live, &stale]).await.unwrap();

        database.purge_expired().await.unwrap();

        assert!(tokens.is_active(id(&live)).await.unwrap());
        assert!(!tokens.is_active(id(&stale)).await.unwrap());
    }
}
