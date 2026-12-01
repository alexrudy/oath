use crate::db::entities::RevokedTokenRow;
use crate::db::{Database, time};
use crate::error::Result;
use crate::models::TokenId;

/// Tokens that have been revoked before they expired, by `jti`.
#[derive(Debug, Clone, Copy)]
pub struct RevokedTokens<'a> {
    database: &'a Database,
}

impl<'a> RevokedTokens<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// Whether the token with this `jti` has been revoked.
    pub async fn is_revoked(&self, jti: TokenId) -> Result<bool> {
        let mut db = self.database.handle();
        let found = RevokedTokenRow::filter_by_jti(jti.uuid())
            .select(RevokedTokenRow::fields().jti())
            .first()
            .exec(&mut db)
            .await?;
        Ok(found.is_some())
    }

    /// Revoke the tokens with these `jti`s. Revoking twice is harmless and keeps
    /// the time of the first revocation.
    pub async fn revoke(&self, tokens: &[TokenId]) -> Result<()> {
        let mut db = self.database.handle();
        let mut tx = db.transaction().await?;
        for jti in tokens {
            RevokedTokenRow::upsert_by_jti(jti.uuid())
                .revoked_at(time::now())
                .or_ignore()
                .exec(&mut tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn revocation_is_recorded_and_idempotent() {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        let revoked = database.revoked_tokens();

        let jti = TokenId::new(Uuid::new_v4());
        assert!(!revoked.is_revoked(jti).await.unwrap());

        revoked.revoke(&[jti]).await.unwrap();
        revoked.revoke(&[jti]).await.unwrap();
        assert!(revoked.is_revoked(jti).await.unwrap());
        assert!(
            !revoked
                .is_revoked(TokenId::new(Uuid::new_v4()))
                .await
                .unwrap()
        );
    }
}
