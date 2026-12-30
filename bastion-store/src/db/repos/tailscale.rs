use uuid::Uuid;

use super::accounts::find_account_by_id;
use crate::db::entities::{TailscaleIdentityRow, TailscaleMachineRow};
use crate::db::{Database, time};
use crate::error::Result;
use crate::models::{AccountId, TailscaleLink, TailscaleMachine};

/// A person on a machine, as Tailscale names them.
#[derive(Debug, Clone, Copy)]
pub struct Device<'a> {
    /// The tailnet, lower-cased.
    pub tailnet: &'a str,
    /// Tailscale's id for the user.
    pub user: i64,
    /// The person's login name, for display only.
    pub login_name: &'a str,
    /// Tailscale's stable id for the machine.
    pub node: &'a str,
    /// The machine's name, for display only.
    pub node_name: &'a str,
}

/// What approving a machine did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApproveResult {
    /// The identity now signs in to the account from the machine. Approving a machine that
    /// already did is the same.
    Approved(TailscaleLink),

    /// The identity signs in to another account. It is not moved: someone has to unlink it
    /// from there first.
    Taken,

    /// There is no such account.
    NoAccount,
}

/// The Tailscale identities that sign in to accounts.
///
/// Identities are addressed by tailnet and Tailscale's user id. One signs in to at most
/// one account, and only from the machines which were approved for it. Deleting an account
/// deletes its links and their machines.
#[derive(Debug, Clone, Copy)]
pub struct TailscaleIdentities<'a> {
    database: &'a Database,
}

impl<'a> TailscaleIdentities<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// The account this person signs in to from this machine, and the id of the machine's
    /// approval. `None` if they are not linked, or have not approved the machine. `tailnet` is
    /// compared as it is: lower-case.
    pub async fn find(
        &self,
        tailnet: &str,
        user: i64,
        node: &str,
    ) -> Result<Option<(AccountId, Uuid)>> {
        let mut db = self.database.handle();
        let Some(identity) =
            TailscaleIdentityRow::filter_by_tailnet_and_tailscale_user(tailnet, user)
                .first()
                .exec(&mut db)
                .await?
        else {
            return Ok(None);
        };
        let machine = TailscaleMachineRow::filter_by_identity_id_and_node(identity.id, node)
            .first()
            .exec(&mut db)
            .await?;
        Ok(machine.map(|machine| (AccountId::new(identity.account_id), machine.id)))
    }

    /// Whether `machine`, the id of an approval, still signs in to `account`.
    pub async fn is_approved(&self, account: AccountId, machine: Uuid) -> Result<bool> {
        let mut db = self.database.handle();
        let row = TailscaleMachineRow::filter_by_id(machine)
            .include(TailscaleMachineRow::fields().identity())
            .first()
            .exec(&mut db)
            .await?;
        Ok(row.is_some_and(|row| row.identity.get().account_id == account.uuid()))
    }

    /// The links of one account, oldest first.
    pub async fn list_for(&self, account: AccountId) -> Result<Vec<TailscaleLink>> {
        let mut db = self.database.handle();
        let rows = TailscaleIdentityRow::filter_by_account_id(account.uuid())
            .include(TailscaleIdentityRow::fields().machines())
            .exec(&mut db)
            .await?;
        let mut links = rows.iter().map(from_row).collect::<Result<Vec<_>>>()?;
        links.sort_by_key(|link| (link.created_at, link.id));
        Ok(links)
    }

    /// Let a person sign in to an account from the machine they are on, linking their identity
    /// to the account if it is not yet.
    ///
    /// The check that the person is not linked elsewhere and the writes are one
    /// transaction.
    pub async fn approve(&self, account: AccountId, device: Device<'_>) -> Result<ApproveResult> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;
        let now = time::to_db(self.database.clock().now());

        if find_account_by_id(&mut tx, account).await?.is_none() {
            return Ok(ApproveResult::NoAccount);
        }
        let linked =
            TailscaleIdentityRow::filter_by_tailnet_and_tailscale_user(device.tailnet, device.user)
                .first()
                .exec(&mut tx)
                .await?;
        let identity = match linked {
            Some(row) if row.account_id != account.uuid() => return Ok(ApproveResult::Taken),
            Some(row) => row.id,
            None => {
                TailscaleIdentityRow::create()
                    .id(Uuid::now_v7())
                    .account_id(account.uuid())
                    .tailnet(device.tailnet)
                    .tailscale_user(device.user)
                    .login_name(device.login_name)
                    .created_at(now)
                    .exec(&mut tx)
                    .await?
                    .id
            }
        };

        let approved = TailscaleMachineRow::filter_by_identity_id_and_node(identity, device.node)
            .first()
            .exec(&mut tx)
            .await?;
        match approved {
            Some(mut machine) => {
                machine
                    .update()
                    .name(device.node_name)
                    .exec(&mut tx)
                    .await?;
            }
            None => {
                TailscaleMachineRow::create()
                    .id(Uuid::now_v7())
                    .identity_id(identity)
                    .node(device.node)
                    .name(device.node_name)
                    .created_at(now)
                    .exec(&mut tx)
                    .await?;
            }
        }

        let row = TailscaleIdentityRow::filter_by_id(identity)
            .include(TailscaleIdentityRow::fields().machines())
            .one()
            .exec(&mut tx)
            .await?;
        let link = from_row(&row)?;
        tx.commit().await?;
        Ok(ApproveResult::Approved(link))
    }

    /// Stop one of an account's identities signing in from a machine, and end the sessions
    /// that did. The identity stays linked. Returns whether the machine was approved.
    pub async fn remove_machine(
        &self,
        account: AccountId,
        link: Uuid,
        machine: Uuid,
    ) -> Result<bool> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = TailscaleMachineRow::filter_by_id(machine)
            .include(TailscaleMachineRow::fields().identity())
            .first()
            .exec(&mut tx)
            .await?
            .filter(|row| {
                row.identity_id == link && row.identity.get().account_id == account.uuid()
            })
        else {
            return Ok(false);
        };
        row.delete().exec(&mut tx).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Unlink one of an account's identities, and end its sessions. Returns whether it was linked: another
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

/// The link, with its machines, which must have been loaded.
fn from_row(row: &TailscaleIdentityRow) -> Result<TailscaleLink> {
    let mut machines = row
        .machines
        .get()
        .iter()
        .map(|machine| {
            Ok(TailscaleMachine {
                id: machine.id,
                node: machine.node.clone(),
                name: machine.name.clone(),
                created_at: time::from_db(machine.created_at)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    machines.sort_by_key(|machine| (machine.created_at, machine.id));
    Ok(TailscaleLink {
        id: row.id,
        account: AccountId::new(row.account_id),
        tailnet: row.tailnet.clone(),
        user: row.tailscale_user,
        login_name: row.login_name.clone(),
        created_at: time::from_db(row.created_at)?,
        machines,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Account;

    const LAPTOP: Device<'static> = Device {
        tailnet: "example.ts.net",
        user: 42,
        login_name: "alice@example.com",
        node: "nLaptop",
        node_name: "laptop",
    };
    const PHONE: Device<'static> = Device {
        node: "nPhone",
        node_name: "phone",
        ..LAPTOP
    };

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

    async fn approve(database: &Database, account: AccountId, device: Device<'_>) -> TailscaleLink {
        match database.tailscale().approve(account, device).await.unwrap() {
            ApproveResult::Approved(link) => link,
            other => panic!("not approved: {other:?}"),
        }
    }

    async fn find(database: &Database, device: Device<'_>) -> Option<(AccountId, Uuid)> {
        database
            .tailscale()
            .find(device.tailnet, device.user, device.node)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_person_is_found_by_tailnet_user_and_machine_not_by_name() {
        let database = database().await;
        let alice = account(&database, "alice@example.com").await;

        let link = approve(&database, alice, LAPTOP).await;

        assert_eq!(link.account, alice);
        let renamed = Device {
            login_name: "other@example.com",
            node_name: "renamed",
            ..LAPTOP
        };
        assert_eq!(
            find(&database, renamed).await,
            Some((alice, link.machines[0].id))
        );
        let other_user = Device { user: 43, ..LAPTOP };
        let other_tailnet = Device {
            tailnet: "other.ts.net",
            ..LAPTOP
        };
        for other in [PHONE, other_user, other_tailnet] {
            assert_eq!(find(&database, other).await, None, "{other:?}");
        }
    }

    #[tokio::test]
    async fn an_identity_has_the_machines_which_were_approved() {
        let database = database().await;
        let alice = account(&database, "alice@example.com").await;

        let first = approve(&database, alice, LAPTOP).await;
        let both = approve(&database, alice, PHONE).await;

        assert_eq!(both.id, first.id);
        let names: Vec<_> = both.machines.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["laptop", "phone"]);
        assert_eq!(
            database.tailscale().list_for(alice).await.unwrap(),
            std::slice::from_ref(&both)
        );

        // Again is the same approval, with the name it has now.
        let renamed = Device {
            node_name: "old-laptop",
            ..LAPTOP
        };
        let again = approve(&database, alice, renamed).await;
        assert_eq!(again.machines.len(), 2);
        assert_eq!(again.machines[0].id, both.machines[0].id);
        assert_eq!(again.machines[0].name, "old-laptop");
    }

    #[tokio::test]
    async fn another_account_cannot_take_an_identity() {
        let database = database().await;
        let alice = account(&database, "alice@example.com").await;
        let bob = account(&database, "bob@example.com").await;
        approve(&database, alice, LAPTOP).await;

        for device in [LAPTOP, PHONE] {
            let taken = database.tailscale().approve(bob, device).await.unwrap();
            assert_eq!(taken, ApproveResult::Taken);
        }

        assert_eq!(database.tailscale().list_for(bob).await.unwrap(), []);
        assert_eq!(find(&database, LAPTOP).await.unwrap().0, alice);
        assert_eq!(find(&database, PHONE).await, None);
    }

    #[tokio::test]
    async fn an_account_may_link_people_of_more_than_one_tailnet() {
        let database = database().await;
        let alice = account(&database, "alice@example.com").await;
        let work = Device {
            tailnet: "work.ts.net",
            user: 7,
            ..LAPTOP
        };

        approve(&database, alice, LAPTOP).await;
        approve(&database, alice, work).await;

        assert_eq!(database.tailscale().list_for(alice).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn no_account_no_link() {
        let database = database().await;

        let outcome = database
            .tailscale()
            .approve(AccountId::generate(), LAPTOP)
            .await
            .unwrap();

        assert_eq!(outcome, ApproveResult::NoAccount);
        assert_eq!(find(&database, LAPTOP).await, None);
    }

    #[tokio::test]
    async fn removing_a_machine_leaves_the_others() {
        let database = database().await;
        let identities = database.tailscale();
        let alice = account(&database, "alice@example.com").await;
        let bob = account(&database, "bob@example.com").await;
        approve(&database, alice, LAPTOP).await;
        let link = approve(&database, alice, PHONE).await;
        let (laptop, phone) = (link.machines[0].id, link.machines[1].id);

        // Only the account's own, and only by the link it is under.
        assert!(!identities.is_approved(bob, laptop).await.unwrap());
        for (account, link) in [(bob, link.id), (alice, Uuid::now_v7())] {
            let removed = identities.remove_machine(account, link, laptop).await;
            assert!(!removed.unwrap());
        }
        assert!(identities.is_approved(alice, laptop).await.unwrap());

        assert!(
            identities
                .remove_machine(alice, link.id, laptop)
                .await
                .unwrap()
        );

        assert!(!identities.is_approved(alice, laptop).await.unwrap());
        assert!(identities.is_approved(alice, phone).await.unwrap());
        assert_eq!(find(&database, LAPTOP).await, None);
        assert_eq!(find(&database, PHONE).await, Some((alice, phone)));

        // Approving it again is a new approval, so what the old one allowed stays ended.
        approve(&database, alice, LAPTOP).await;
        assert!(!identities.is_approved(alice, laptop).await.unwrap());
    }

    #[tokio::test]
    async fn an_account_unlinks_only_its_own() {
        let database = database().await;
        let identities = database.tailscale();
        let alice = account(&database, "alice@example.com").await;
        let bob = account(&database, "bob@example.com").await;
        let link = approve(&database, alice, LAPTOP).await;
        let machine = link.machines[0].id;

        assert!(!identities.unlink(bob, link.id).await.unwrap());
        assert!(find(&database, LAPTOP).await.is_some());

        assert!(identities.unlink(alice, link.id).await.unwrap());
        assert!(!identities.unlink(alice, link.id).await.unwrap());
        assert_eq!(find(&database, LAPTOP).await, None);
        assert!(!identities.is_approved(alice, machine).await.unwrap());
        assert_eq!(machine_rows(&database).await, 0);
    }

    #[tokio::test]
    async fn deleting_an_account_deletes_its_links_and_machines() {
        let database = database().await;
        let alice = account(&database, "alice@example.com").await;
        approve(&database, alice, LAPTOP).await;

        assert!(database.accounts().delete(alice).await.unwrap());

        assert_eq!(find(&database, LAPTOP).await, None);
        assert_eq!(machine_rows(&database).await, 0);
    }

    async fn machine_rows(database: &Database) -> usize {
        let mut db = database.handle();
        TailscaleMachineRow::all()
            .exec(&mut db)
            .await
            .unwrap()
            .len()
    }
}
