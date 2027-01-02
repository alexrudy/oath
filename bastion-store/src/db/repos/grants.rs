use crate::db::entities::AuthorizationGrantRow;
use crate::db::{Database, time};
use crate::error::{Error, Result};
use crate::models::AccountId;
use crate::models::AuthorizationCode;
use crate::models::AuthorizationGrant;

/// OAuth authorization codes: short-lived, single-use grants.
#[derive(Debug, Clone, Copy)]
pub struct Grants<'a> {
    database: &'a Database,
}

impl<'a> Grants<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// Store a new grant.
    pub async fn create(&self, grant: &AuthorizationGrant) -> Result<()> {
        let mut db = self.database.handle();
        AuthorizationGrantRow::create()
            .code(grant.code.reveal())
            .account_id(grant.account_id.uuid())
            .client_id(&grant.client_id)
            .redirect_uri(&grant.redirect_uri)
            .scope(grant.scope.clone().map(|s| s.to_string()))
            .resource(super::resources::join(&grant.resources))
            .nonce(grant.nonce.clone())
            .code_challenge(grant.code_challenge.clone())
            .code_challenge_method(grant.code_challenge_method.clone())
            .auth_time(grant.auth_time.map(time::to_db))
            .created_at(time::to_db(grant.created_at))
            .expires_at(time::to_db(grant.expires_at))
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// Remove and return the grant for this code, if there is one.
    ///
    /// The read and the delete happen in one transaction, so when several
    /// requests race with the same code exactly one gets the grant. The grant is
    /// returned even if it has expired; deciding that is the caller's job, and
    /// either way the code is spent.
    pub async fn take(&self, code: &AuthorizationCode) -> Result<Option<AuthorizationGrant>> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = AuthorizationGrantRow::filter_by_code(code.reveal())
            .first()
            .exec(&mut tx)
            .await?
        else {
            return Ok(None);
        };

        let grant = grant_from_row(&row)?;
        row.delete().exec(&mut tx).await?;
        tx.commit().await?;
        Ok(Some(grant))
    }

    /// Delete every grant that has expired.
    pub async fn delete_expired(&self) -> Result<()> {
        let mut db = self.database.handle();
        AuthorizationGrantRow::filter(
            AuthorizationGrantRow::fields()
                .expires_at()
                .lt(time::to_db(self.database.clock().now())),
        )
        .delete()
        .exec(&mut db)
        .await?;
        Ok(())
    }
}

fn grant_from_row(row: &AuthorizationGrantRow) -> Result<AuthorizationGrant> {
    Ok(AuthorizationGrant {
        code: row.code.clone().into(),
        account_id: AccountId::new(row.account_id),
        client_id: row.client_id.clone(),
        redirect_uri: row.redirect_uri.clone(),
        created_at: time::from_db(row.created_at)?,
        expires_at: time::from_db(row.expires_at)?,
        scope: row
            .scope
            .as_deref()
            .map(|s| {
                s.parse()
                    .map_err(|e| Error::internal(format!("invalid scope set {s:?} stored: {e}")))
            })
            .transpose()?,
        resources: super::resources::split(row.resource.as_deref()),
        nonce: row.nonce.clone(),
        code_challenge: row.code_challenge.clone(),
        code_challenge_method: row.code_challenge_method.clone(),
        auth_time: row.auth_time.map(time::from_db).transpose()?,
    })
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use std::time::Duration;

    use super::*;
    use uuid::Uuid;

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    fn grant(code: &str, ttl: Duration) -> AuthorizationGrant {
        AuthorizationGrant::new(
            AuthorizationCode::from(code.to_owned()),
            AccountId::new(Uuid::from_u128(1)),
            "app".into(),
            "https://app.example.com/callback".into(),
            ttl,
            Timestamp::now(),
        )
    }

    #[tokio::test]
    async fn a_grant_round_trips_and_can_be_taken_once() {
        let database = database().await;
        let grants = database.grants();

        let mut original = grant("code-1", Duration::from_secs(600));
        original.scope = Some("openid email".parse().unwrap());
        original.nonce = Some("nonce".into());
        original.code_challenge = Some("challenge".into());
        original.code_challenge_method = Some("S256".into());
        original.auth_time = Some(Timestamp::from_second(1_700_000_000).unwrap());
        grants.create(&original).await.unwrap();

        let taken = grants
            .take(&AuthorizationCode::from("code-1".to_owned()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(taken.account_id, AccountId::new(Uuid::from_u128(1)));
        assert_eq!(taken.client_id, "app");
        assert_eq!(taken.redirect_uri, "https://app.example.com/callback");
        assert_eq!(taken.scope.as_ref(), Some(&"openid email".parse().unwrap()));
        assert_eq!(taken.nonce.as_deref(), Some("nonce"));
        assert_eq!(taken.code_challenge.as_deref(), Some("challenge"));
        assert_eq!(taken.code_challenge_method.as_deref(), Some("S256"));
        assert_eq!(taken.auth_time, original.auth_time);
        assert!(taken.is_valid(Timestamp::now()));

        assert!(
            grants
                .take(&AuthorizationCode::from("code-1".to_owned()))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            grants
                .take(&AuthorizationCode::from("never-issued".to_owned()))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn optional_fields_stay_empty() {
        let database = database().await;
        database
            .grants()
            .create(&grant("plain", Duration::from_secs(600)))
            .await
            .unwrap();

        let taken = database
            .grants()
            .take(&AuthorizationCode::from("plain".to_owned()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(taken.scope, None);
        assert_eq!(taken.nonce, None);
        assert_eq!(taken.code_challenge, None);
        assert_eq!(taken.code_challenge_method, None);
    }

    #[tokio::test]
    async fn an_expired_grant_is_still_spent_when_taken() {
        let database = database().await;
        let mut expired = grant("stale", Duration::from_secs(600));
        expired.expires_at = expired.created_at - Duration::from_secs(60);
        database.grants().create(&expired).await.unwrap();

        let taken = database
            .grants()
            .take(&AuthorizationCode::from("stale".to_owned()))
            .await
            .unwrap()
            .unwrap();
        assert!(!taken.is_valid(Timestamp::now()));
        assert!(
            database
                .grants()
                .take(&AuthorizationCode::from("stale".to_owned()))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn delete_expired_keeps_live_grants() {
        let database = database().await;
        let grants = database.grants();

        let mut stale = grant("stale", Duration::from_secs(600));
        stale.expires_at = stale.created_at - Duration::from_secs(60);
        grants.create(&stale).await.unwrap();
        grants
            .create(&grant("live", Duration::from_secs(600)))
            .await
            .unwrap();

        grants.delete_expired().await.unwrap();

        assert!(
            grants
                .take(&AuthorizationCode::from("stale".to_owned()))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            grants
                .take(&AuthorizationCode::from("live".to_owned()))
                .await
                .unwrap()
                .is_some()
        );
    }

    /// An authorization code must work for exactly one of several racing token
    /// requests, or a replayed code could mint a second set of tokens.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn racing_takes_succeed_exactly_once() {
        let directory = tempfile::tempdir().unwrap();
        let config = crate::db::DatabaseConfig {
            path: directory.path().join("bastion.db"),
            backup: None,
        };
        let database = Database::connect(&config).await.unwrap();
        database.migrate().await.unwrap();
        database
            .grants()
            .create(&grant("contested", Duration::from_secs(600)))
            .await
            .unwrap();

        let mut tasks = Vec::new();
        for _ in 0..6 {
            let database = database.clone();
            tasks.push(tokio::spawn(async move {
                database
                    .grants()
                    .take(&AuthorizationCode::from("contested".to_owned()))
                    .await
                    .unwrap()
                    .is_some()
            }));
        }
        let mut winners = 0;
        for task in tasks {
            if task.await.unwrap() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1);
    }
}
