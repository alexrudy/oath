use crate::models::AccountId;
use uuid::Uuid;

use crate::db::entities::{AccountRow, AuthorizationRow};
use crate::db::repos::tokens;
use crate::db::{Database, scope, time};
use crate::error::{Error, Result};
use crate::models::Authorization;
use crate::scope::BastionScopeSet as _;
use oath_types::ScopeSet;

/// The applications each account has authorized.
///
/// Authorizations are addressed by the account's id and the client id. There is
/// at most one per pair. Deleting an account or a client removes its
/// authorizations. Revoking one also revokes the tokens issued under it.
#[derive(Debug, Clone, Copy)]
pub struct Authorizations<'a> {
    database: &'a Database,
}

impl<'a> Authorizations<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// All of an account's authorizations, oldest grant first. An unknown
    /// account has none.
    pub async fn list(&self, account_id: AccountId) -> Result<Vec<Authorization>> {
        let mut db = self.database.handle();
        let rows = AuthorizationRow::filter_by_account_id(account_id.uuid())
            .exec(&mut db)
            .await?;
        let mut authorizations = rows
            .iter()
            .map(authorization_from_row)
            .collect::<Result<Vec<_>>>()?;
        authorizations.sort_by_key(|authorization| authorization.granted_at);
        Ok(authorizations)
    }

    /// The account's authorization for this client, if any.
    pub async fn get(
        &self,
        account_id: AccountId,
        client_id: &str,
    ) -> Result<Option<Authorization>> {
        let mut db = self.database.handle();
        let row =
            AuthorizationRow::filter_by_account_id_and_client_id(account_id.uuid(), client_id)
                .first()
                .exec(&mut db)
                .await?;
        row.as_ref().map(authorization_from_row).transpose()
    }

    /// Whether the account has authorized this client.
    pub async fn exists(&self, account_id: AccountId, client_id: &str) -> Result<bool> {
        Ok(self.get(account_id, client_id).await?.is_some())
    }

    /// How many applications the account has authorized.
    pub async fn count(&self, account_id: AccountId) -> Result<usize> {
        Ok(self.list(account_id).await?.len())
    }

    /// Record that the account authorizes this client, atomically.
    ///
    /// A first grant creates the authorization (with the model's default scopes
    /// if `scopes` is empty). A repeat grant keeps its identity and original
    /// grant time, refreshes `last_used`, and replaces the scopes if any are
    /// given. The scopes are also added to those approved at each of `resources`.
    /// Returns `None` if there is no such account.
    pub async fn grant(
        &self,
        account_id: AccountId,
        client_id: &str,
        scopes: &ScopeSet,
        resources: &[String],
    ) -> Result<Option<Authorization>> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let granted = grant_in(&mut tx, account_id, client_id, scopes, resources).await?;
        tx.commit().await?;
        Ok(granted)
    }

    /// Revoke the account's authorization for this client. Returns whether
    /// there was one.
    pub async fn revoke(&self, account_id: AccountId, client_id: &str) -> Result<bool> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) =
            AuthorizationRow::filter_by_account_id_and_client_id(account_id.uuid(), client_id)
                .first()
                .exec(&mut tx)
                .await?
        else {
            return Ok(false);
        };

        row.delete().exec(&mut tx).await?;
        tokens::revoke_authorized(&mut tx, account_id.uuid(), client_id).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Revoke the authorization with this id, but only if it belongs to this
    /// account. Returns the revoked authorization.
    pub async fn revoke_by_id(
        &self,
        account_id: AccountId,
        id: Uuid,
    ) -> Result<Option<Authorization>> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = AuthorizationRow::filter_by_id(id)
            .first()
            .exec(&mut tx)
            .await?
            .filter(|row| row.account_id == account_id.uuid())
        else {
            return Ok(None);
        };

        let revoked = authorization_from_row(&row)?;
        row.delete().exec(&mut tx).await?;
        tokens::revoke_authorized(&mut tx, account_id.uuid(), &revoked.client_id).await?;
        tx.commit().await?;
        Ok(Some(revoked))
    }
}

/// Record a grant, as [`Authorizations::grant`] does, inside a write transaction the
/// caller holds. For use where the grant is part of a larger change, which commits or
/// fails as a whole. Returns `None`, and writes nothing, if there is no such account.
pub(super) async fn grant_in(
    db: &mut dyn toasty::Executor,
    account_id: AccountId,
    client_id: &str,
    scopes: &ScopeSet,
    resources: &[String],
) -> Result<Option<Authorization>> {
    if !account_exists(db, account_id).await? {
        return Ok(None);
    }

    let new = Authorization::new(account_id, client_id.to_string());
    let created_scopes = if scopes.is_empty() {
        new.scopes.clone()
    } else {
        scopes.clone()
    };
    if let Some(reserved) = &created_scopes.reserved() {
        tracing::warn!("Attempted to grant reserved scope: {}", reserved);
        return Err(Error::forbidden());
    }

    let mut approved =
        AuthorizationRow::filter_by_account_id_and_client_id(account_id.uuid(), client_id)
            .first()
            .exec(&mut *db)
            .await?
            .as_ref()
            .map(authorization_from_row)
            .transpose()?
            .unwrap_or_else(|| new.clone());
    approved.approve_resources(&created_scopes, resources);
    let resources = Some(toasty::Json(approved.resources));

    let last_used = time::to_db(new.last_used);

    let row = AuthorizationRow::upsert_by_account_id_and_client_id(account_id.uuid(), client_id)
        .on_create(|row| {
            row.id(new.id)
                .scopes(created_scopes.to_vec_string())
                .granted_at(time::to_db(new.granted_at))
                .last_used(last_used)
                .resources(resources.clone())
        })
        .on_update(|row| {
            let row = row.last_used(last_used).resources(resources.clone());
            if scopes.is_empty() {
                row
            } else {
                row.scopes(scopes.to_vec_string())
            }
        })
        .exec(db)
        .await?;

    authorization_from_row(&row).map(Some)
}

async fn account_exists(db: &mut dyn toasty::Executor, id: AccountId) -> Result<bool> {
    Ok(AccountRow::filter_by_id(id.uuid())
        .select(AccountRow::fields().id())
        .first()
        .exec(db)
        .await?
        .is_some())
}

fn authorization_from_row(row: &AuthorizationRow) -> Result<Authorization> {
    Ok(Authorization {
        id: row.id,
        account_id: AccountId::new(row.account_id),
        client_id: row.client_id.clone(),
        granted_at: time::from_db(row.granted_at)?,
        last_used: time::from_db(row.last_used)?,
        scopes: scope::from_db(row.scopes.iter().map(|s| s.as_str()))?,
        resources: row
            .resources
            .as_ref()
            .map(|resources| resources.0.clone())
            .unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::models::Account;

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    /// Save an account with this email, returning its id.
    async fn account(database: &Database, email: &str) -> AccountId {
        let account = Account::new(email.to_string());
        database.accounts().save(&account).await.unwrap();
        account.id
    }

    fn scopes(scopes: &[&str]) -> ScopeSet {
        scopes
            .iter()
            .map(|s| s.parse())
            .collect::<Result<ScopeSet, _>>()
            .unwrap()
    }

    #[tokio::test]
    async fn first_grant_creates_with_default_scopes() {
        let database = database().await;
        let alice = account(&database, "alice@example.com").await;
        let authorizations = database.authorizations();

        let granted = authorizations
            .grant(alice, "app", &ScopeSet::default(), &[])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(granted.account_id, alice);
        assert_eq!(granted.client_id, "app");
        assert_eq!(granted.scopes, "openid".parse().unwrap());

        assert!(authorizations.exists(alice, "app").await.unwrap());
        assert!(!authorizations.exists(alice, "other").await.unwrap());
        assert_eq!(authorizations.count(alice).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn repeat_grant_keeps_identity_and_updates_scopes() {
        let database = database().await;
        let alice = account(&database, "alice@example.com").await;
        let authorizations = database.authorizations();

        let first = authorizations
            .grant(alice, "app", &scopes(&["openid", "email"]), &[])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.scopes, "openid email".parse().unwrap());

        // No scopes given: keep the ones granted before.
        let again = authorizations
            .grant(alice, "app", &ScopeSet::default(), &[])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again.id, first.id);
        assert_eq!(again.scopes, "openid email".parse().unwrap());
        assert_eq!(again.granted_at, first.granted_at);
        assert!(again.last_used >= first.last_used);

        // New scopes replace them.
        let narrowed = authorizations
            .grant(alice, "app", &scopes(&["openid"]), &[])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(narrowed.id, first.id);
        assert_eq!(narrowed.scopes, "openid".parse().unwrap());

        assert_eq!(authorizations.count(alice).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn an_authorization_from_before_resources_were_recorded_approves_none() {
        let database = database().await;
        let alice = account(&database, "alice@example.com").await;
        let authorizations = database.authorizations();
        let api = ["https://api.example.com".to_owned()];
        let openid = scopes(&["openid"]);
        authorizations
            .grant(alice, "app", &openid, &api)
            .await
            .unwrap();
        AuthorizationRow::filter_by_account_id_and_client_id(alice.uuid(), "app")
            .update()
            .resources(None)
            .exec(&mut database.handle())
            .await
            .unwrap();

        let old = authorizations.get(alice, "app").await.unwrap().unwrap();
        assert!(old.covers(Some(&openid), &[]));
        assert!(!old.covers(Some(&openid), &api));

        let again = authorizations
            .grant(alice, "app", &openid, &api)
            .await
            .unwrap()
            .unwrap();
        assert!(again.covers(Some(&openid), &api));
    }

    #[tokio::test]
    async fn granting_to_an_unknown_account_does_nothing() {
        let database = database().await;

        let outcome = database
            .authorizations()
            .grant(AccountId::generate(), "app", &ScopeSet::default(), &[])
            .await
            .unwrap();
        assert!(outcome.is_none());
    }

    #[tokio::test]
    async fn authorizations_belong_to_their_account() {
        let database = database().await;
        let alice = account(&database, "alice@example.com").await;
        let bob = account(&database, "bob@example.com").await;
        let authorizations = database.authorizations();

        authorizations
            .grant(alice, "one", &ScopeSet::default(), &[])
            .await
            .unwrap();
        authorizations
            .grant(alice, "two", &ScopeSet::default(), &[])
            .await
            .unwrap();
        let bobs = authorizations
            .grant(bob, "one", &ScopeSet::default(), &[])
            .await
            .unwrap()
            .unwrap();

        let alices = authorizations.list(alice).await.unwrap();
        let clients: Vec<&str> = alices.iter().map(|a| a.client_id.as_str()).collect();
        assert_eq!(clients, ["one", "two"]);
        assert!(
            authorizations
                .list(AccountId::generate())
                .await
                .unwrap()
                .is_empty()
        );

        // Alice cannot revoke Bob's authorization by id.
        assert!(
            authorizations
                .revoke_by_id(alice, bobs.id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(authorizations.exists(bob, "one").await.unwrap());
    }

    #[tokio::test]
    async fn revoking_removes_only_the_named_authorization() {
        let database = database().await;
        let alice = account(&database, "alice@example.com").await;
        let authorizations = database.authorizations();

        let one = authorizations
            .grant(alice, "one", &ScopeSet::default(), &[])
            .await
            .unwrap()
            .unwrap();
        authorizations
            .grant(alice, "two", &ScopeSet::default(), &[])
            .await
            .unwrap();

        assert!(authorizations.revoke(alice, "one").await.unwrap());
        assert!(!authorizations.revoke(alice, "one").await.unwrap());
        assert!(
            !authorizations
                .revoke(AccountId::generate(), "two")
                .await
                .unwrap()
        );

        let revoked = authorizations.revoke_by_id(alice, one.id).await.unwrap();
        assert!(revoked.is_none(), "already revoked");

        let two = authorizations.get(alice, "two").await.unwrap().unwrap();
        let removed = authorizations
            .revoke_by_id(alice, two.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(removed.client_id, "two");
        assert_eq!(authorizations.count(alice).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn deleting_an_account_revokes_its_authorizations() {
        let database = database().await;
        let alice = account(&database, "alice@example.com").await;
        database
            .authorizations()
            .grant(alice, "app", &ScopeSet::default(), &[])
            .await
            .unwrap();

        assert!(database.accounts().delete(alice).await.unwrap());

        // Re-registering the same email is a new account, with no consent.
        let returned = account(&database, "alice@example.com").await;
        assert_ne!(returned, alice);
        assert_eq!(database.authorizations().count(returned).await.unwrap(), 0);
        assert_eq!(database.authorizations().count(alice).await.unwrap(), 0);
    }
}
