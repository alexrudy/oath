use uuid::Uuid;

use super::accounts::find_account_by_id;
use crate::db::entities::TailscaleIdentityRow;
use crate::db::{Database, time};
use crate::error::Result;
use crate::models::{AccountId, TailscaleLink};

/// What linking an identity did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkResult {
    /// The identity now signs in to the account. Linking one that already did is the same.
    Linked(TailscaleLink),

    /// The identity signs in to another account. It is not moved: someone has to unlink it
    /// from there first.
    Taken,

    /// There is no such account.
    NoAccount,
}

/// The Tailscale identities that sign in to accounts.
///
/// Identities are addressed by tailnet and Tailscale's user id. One signs in to at most
/// one account. Deleting an account deletes its links.
#[derive(Debug, Clone, Copy)]
pub struct TailscaleIdentities<'a> {
    database: &'a Database,
}

impl<'a> TailscaleIdentities<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// The link for this person, if any. `tailnet` is compared as it is: lower-case.
    pub async fn find(&self, tailnet: &str, user: i64) -> Result<Option<TailscaleLink>> {
        let mut db = self.database.handle();
        let row = TailscaleIdentityRow::filter_by_tailnet_and_tailscale_user(tailnet, user)
            .first()
            .exec(&mut db)
            .await?;
        row.map(from_row).transpose()
    }

    /// The links of one account, oldest first.
    pub async fn list_for(&self, account: AccountId) -> Result<Vec<TailscaleLink>> {
        let mut db = self.database.handle();
        let rows = TailscaleIdentityRow::filter_by_account_id(account.uuid())
            .exec(&mut db)
            .await?;
        let mut links = rows.into_iter().map(from_row).collect::<Result<Vec<_>>>()?;
        links.sort_by_key(|link| (link.created_at, link.id));
        Ok(links)
    }

    /// Link a person to an account.
    ///
    /// The check that the person is not linked elsewhere and the write are one
    /// transaction.
    pub async fn link(
        &self,
        account: AccountId,
        tailnet: &str,
        user: i64,
        login_name: &str,
    ) -> Result<LinkResult> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        if find_account_by_id(&mut tx, account).await?.is_none() {
            return Ok(LinkResult::NoAccount);
        }
        if let Some(row) = TailscaleIdentityRow::filter_by_tailnet_and_tailscale_user(tailnet, user)
            .first()
            .exec(&mut tx)
            .await?
        {
            return if row.account_id == account.uuid() {
                Ok(LinkResult::Linked(from_row(row)?))
            } else {
                Ok(LinkResult::Taken)
            };
        }

        let row = TailscaleIdentityRow::create()
            .id(Uuid::now_v7())
            .account_id(account.uuid())
            .tailnet(tailnet)
            .tailscale_user(user)
            .login_name(login_name)
            .created_at(time::to_db(self.database.clock().now()))
            .exec(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(LinkResult::Linked(from_row(row)?))
    }

    /// Unlink one of an account's identities. Returns whether it was linked: another
    /// account's link is not this account's to remove.
    pub async fn unlink(&self, account: AccountId, id: Uuid) -> Result<bool> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = TailscaleIdentityRow::filter_by_id(id)
            .first()
            .exec(&mut tx)
            .await?
            .filter(|row| row.account_id == account.uuid())
        else {
            return Ok(false);
        };
        row.delete().exec(&mut tx).await?;
        tx.commit().await?;
        Ok(true)
    }
}

fn from_row(row: TailscaleIdentityRow) -> Result<TailscaleLink> {
    Ok(TailscaleLink {
        id: row.id,
        account: AccountId::new(row.account_id),
        tailnet: row.tailnet,
        user: row.tailscale_user,
        login_name: row.login_name,
        created_at: time::from_db(row.created_at)?,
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

    async fn account(database: &Database, email: &str) -> AccountId {
        let account = Account::new(email.to_string());
        database.accounts().save(&account).await.unwrap();
        account.id
    }

    fn linked(outcome: LinkResult) -> TailscaleLink {
        match outcome {
            LinkResult::Linked(link) => link,
            other => panic!("not linked: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_linked_person_is_found_by_tailnet_and_user_not_by_name() {
        let database = database().await;
        let identities = database.tailscale();
        let alice = account(&database, "alice@example.com").await;

        let link = linked(
            identities
                .link(alice, "example.ts.net", 42, "alice@example.com")
                .await
                .unwrap(),
        );

        assert_eq!(link.account, alice);
        assert_eq!(
            identities.find("example.ts.net", 42).await.unwrap(),
            Some(link)
        );
        assert_eq!(identities.find("example.ts.net", 43).await.unwrap(), None);
        assert_eq!(identities.find("other.ts.net", 42).await.unwrap(), None);
    }

    #[tokio::test]
    async fn linking_twice_is_the_same_link_and_another_account_cannot_take_it() {
        let database = database().await;
        let identities = database.tailscale();
        let alice = account(&database, "alice@example.com").await;
        let bob = account(&database, "bob@example.com").await;

        let first = linked(
            identities
                .link(alice, "example.ts.net", 42, "a")
                .await
                .unwrap(),
        );
        let again = linked(
            identities
                .link(alice, "example.ts.net", 42, "a")
                .await
                .unwrap(),
        );
        assert_eq!(first, again);

        assert_eq!(
            identities
                .link(bob, "example.ts.net", 42, "a")
                .await
                .unwrap(),
            LinkResult::Taken
        );
        assert_eq!(identities.list_for(bob).await.unwrap(), []);
        assert_eq!(
            identities
                .find("example.ts.net", 42)
                .await
                .unwrap()
                .unwrap()
                .account,
            alice
        );
    }

    #[tokio::test]
    async fn an_account_may_link_people_of_more_than_one_tailnet() {
        let database = database().await;
        let identities = database.tailscale();
        let alice = account(&database, "alice@example.com").await;

        linked(
            identities
                .link(alice, "example.ts.net", 42, "a")
                .await
                .unwrap(),
        );
        linked(identities.link(alice, "work.ts.net", 7, "a").await.unwrap());

        assert_eq!(identities.list_for(alice).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn no_account_no_link() {
        let database = database().await;

        let outcome = database
            .tailscale()
            .link(AccountId::generate(), "example.ts.net", 42, "a")
            .await
            .unwrap();

        assert_eq!(outcome, LinkResult::NoAccount);
        assert_eq!(
            database
                .tailscale()
                .find("example.ts.net", 42)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn an_account_unlinks_only_its_own() {
        let database = database().await;
        let identities = database.tailscale();
        let alice = account(&database, "alice@example.com").await;
        let bob = account(&database, "bob@example.com").await;
        let link = linked(
            identities
                .link(alice, "example.ts.net", 42, "a")
                .await
                .unwrap(),
        );

        assert!(!identities.unlink(bob, link.id).await.unwrap());
        assert!(
            identities
                .find("example.ts.net", 42)
                .await
                .unwrap()
                .is_some()
        );

        assert!(identities.unlink(alice, link.id).await.unwrap());
        assert!(!identities.unlink(alice, link.id).await.unwrap());
        assert_eq!(identities.find("example.ts.net", 42).await.unwrap(), None);
    }

    #[tokio::test]
    async fn deleting_an_account_deletes_its_links() {
        let database = database().await;
        let identities = database.tailscale();
        let alice = account(&database, "alice@example.com").await;
        linked(
            identities
                .link(alice, "example.ts.net", 42, "a")
                .await
                .unwrap(),
        );

        assert!(database.accounts().delete(alice).await.unwrap());

        assert_eq!(identities.find("example.ts.net", 42).await.unwrap(), None);
    }
}
