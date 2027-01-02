use crate::models::AccountId;
use std::collections::HashMap;

use super::api_tokens;
use crate::db::entities::{AccountRow, PasskeyRow};
use crate::db::{Database, time};
use crate::error::{Error, Result};
use crate::models::account::{Account, AccountStatus, StoredPasskey, normalize_email};
use crate::passwords::PasswordHash;

/// The outcome of [`Accounts::administer`] and [`Accounts::remove`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Administered {
    /// The change was made.
    Done,
    /// There is no such account. Nothing was changed.
    NotFound,
    /// It would have left no active administrator. Nothing was changed.
    LastAdmin,
}

impl std::fmt::Display for Administered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Administered::Done => "done",
            Administered::NotFound => "not_found",
            Administered::LastAdmin => "last_admin",
        })
    }
}

/// Accounts and their passkeys.
///
/// Accounts are identified by their id. The email is unique, and is how a person
/// says which account they mean when logging in, but it is only ever looked up
/// ([`Accounts::get_by_email`]); everything that acts on an account takes its
/// id. Emails are matched case-insensitively: every email lookup and write uses
/// [`normalize_email`]. An [`Account`] is stored as one `accounts` row plus one
/// `passkeys` row per passkey, and is always read and written as a whole.
///
/// Only an active administrator may have API tokens which work: any write or delete
/// which leaves an account otherwise revokes them, in the same transaction.
///
/// Concurrent changes to the same account must go through [`Accounts::update`],
/// which holds SQLite's write lock across the read and the write. Doing
/// `get` then `save` yourself can lose a concurrent change (for example, a
/// passkey counter update resurrecting an account that was just disabled).
#[derive(Debug, Clone, Copy)]
pub struct Accounts<'a> {
    database: &'a Database,
}

impl<'a> Accounts<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// The account with this email, if any.
    pub async fn get_by_email(&self, email: &str) -> Result<Option<Account>> {
        let mut db = self.database.handle();
        let row = find_by_email(&mut db, &normalize_email(email)).await?;
        row.map(account_from_row).transpose()
    }

    /// The account by ID
    pub async fn get_by_id(&self, id: AccountId) -> Result<Option<Account>> {
        let mut db = self.database.handle();
        let row = find_by_id(&mut db, id).await?;
        row.map(account_from_row).transpose()
    }

    /// Whether an account with this id exists.
    pub async fn exists(&self, id: AccountId) -> Result<bool> {
        let mut db = self.database.handle();
        let id = AccountRow::filter_by_id(id.uuid())
            .select(AccountRow::fields().id())
            .first()
            .exec(&mut db)
            .await?;
        Ok(id.is_some())
    }

    /// Whether an account with this email exists.
    pub async fn email_exists(&self, email: &str) -> Result<bool> {
        let mut db = self.database.handle();
        let id = AccountRow::filter_by_email(normalize_email(email))
            .select(AccountRow::fields().id())
            .first()
            .exec(&mut db)
            .await?;
        Ok(id.is_some())
    }

    /// Every account, ordered by email. Rows that fail to decode are logged and
    /// skipped so one corrupt account cannot hide all the others.
    pub async fn list(&self) -> Result<Vec<Account>> {
        let mut db = self.database.handle();
        let rows = AccountRow::all()
            .include(AccountRow::fields().passkeys())
            .exec(&mut db)
            .await?;

        let mut accounts = Vec::with_capacity(rows.len());
        for row in rows {
            match account_from_row(row) {
                Ok(account) => accounts.push(account),
                Err(error) => tracing::error!(%error, "Failed to decode account"),
            }
        }
        accounts.sort_by(|a, b| a.email.cmp(&b.email));
        Ok(accounts)
    }

    /// Create the account, or overwrite the stored one with the same id.
    ///
    /// Fails if an account with this email exists under a different id: that is
    /// a different person, and silently replacing them would hand over their
    /// authorizations.
    pub async fn save(&self, account: &Account) -> Result<()> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        save_account(&mut tx, account).await?;

        tx.commit().await?;
        Ok(())
    }

    /// Atomically read, modify and write back one account.
    ///
    /// Returns `Ok(None)` if there is no such account. If `change` returns an
    /// error nothing is written and the error is returned. `change` must not
    /// alter the account's id or email.
    pub async fn update<T, E, F>(&self, id: AccountId, change: F) -> Result<Option<T>, E>
    where
        F: FnOnce(&mut Account) -> Result<T, E> + Send,
        E: From<Error> + Send,
        T: Send,
    {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = find_by_id(&mut tx, id).await? else {
            return Ok(None);
        };

        let mut account = account_from_row_ref(&row)?;
        let outcome = change(&mut account)?;
        if account.id.uuid() != row.id {
            return Err(Error::internal("An account update must not change its id").into());
        }

        write(&mut tx, &row, &account).await?;
        tx.commit().await.map_err(Error::from)?;
        Ok(Some(outcome))
    }

    /// [`Accounts::update`], refused if it would leave no active administrator.
    ///
    /// The check and the change are one transaction, so that two administrators
    /// cannot each remove the other.
    pub async fn administer<F>(&self, id: AccountId, change: F) -> Result<Administered>
    where
        F: FnOnce(&mut Account) + Send,
    {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = find_by_id(&mut tx, id).await? else {
            return Ok(Administered::NotFound);
        };

        let mut account = account_from_row_ref(&row)?;
        let was_admin = account.admin && account.is_active();
        change(&mut account);
        let stays_admin = account.admin && account.is_active();
        if was_admin && !stays_admin && !another_admin(&mut tx, id).await? {
            return Ok(Administered::LastAdmin);
        }

        write(&mut tx, &row, &account).await?;
        tx.commit().await?;
        Ok(Administered::Done)
    }

    /// [`Accounts::delete`], refused if it would leave no active administrator.
    pub async fn remove(&self, id: AccountId) -> Result<Administered> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = find_by_id(&mut tx, id).await? else {
            return Ok(Administered::NotFound);
        };

        let account = account_from_row_ref(&row)?;
        if account.admin && account.is_active() && !another_admin(&mut tx, id).await? {
            return Ok(Administered::LastAdmin);
        }

        api_tokens::revoke_account(&mut tx, row.id).await?;
        super::trust::delete_for_account(&mut tx, row.id).await?;
        // Toasty cascades this to the account's passkeys and authorizations.
        row.delete().exec(&mut tx).await?;
        tx.commit().await?;
        Ok(Administered::Done)
    }

    /// Delete the account, its passkeys and its authorizations. Returns whether
    /// there was an account to delete.
    pub async fn delete(&self, id: AccountId) -> Result<bool> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = AccountRow::filter_by_id(id.uuid())
            .first()
            .exec(&mut tx)
            .await?
        else {
            return Ok(false);
        };

        api_tokens::revoke_account(&mut tx, row.id).await?;
        super::trust::delete_for_account(&mut tx, row.id).await?;
        // Toasty cascades this to the account's passkeys and authorizations.
        row.delete().exec(&mut tx).await?;
        tx.commit().await?;
        Ok(true)
    }
}

/// Whether there is an active administrator other than `id`.
async fn another_admin(db: &mut dyn toasty::Executor, id: AccountId) -> Result<bool> {
    let rows = AccountRow::all().exec(db).await?;
    Ok(rows.iter().any(|row| {
        row.id != id.uuid()
            && row.admin
            && matches!(status_from_str(&row.status), Ok(AccountStatus::Active))
    }))
}

/// Load an account by email inside an existing transaction (or any executor).
pub(super) async fn find_account_by_email(
    db: &mut dyn toasty::Executor,
    email: &str,
) -> Result<Option<Account>> {
    find_by_email(db, &normalize_email(email))
        .await?
        .map(account_from_row)
        .transpose()
}

/// Load an account by id inside an existing transaction (or any executor).
pub(super) async fn find_account_by_id(
    db: &mut dyn toasty::Executor,
    id: AccountId,
) -> Result<Option<Account>> {
    find_by_id(db, id).await?.map(account_from_row).transpose()
}

/// [`Accounts::save`], inside an existing transaction.
pub(super) async fn save_account(db: &mut dyn toasty::Executor, account: &Account) -> Result<()> {
    // The id is the identity. An account that exists under this id is updated;
    // otherwise this is a new account, whose email must not already be taken.
    match find_by_id(db, account.id).await? {
        Some(row) => write(db, &row, account).await,
        None => match find_by_email(db, &normalize_email(&account.email)).await? {
            None => create(db, account).await,
            Some(_) => Err(Error::invalid_request("Account ID mismatch")),
        },
    }
}

/// Load an account row together with its passkeys.
async fn find_by_email(db: &mut dyn toasty::Executor, email: &str) -> Result<Option<AccountRow>> {
    Ok(AccountRow::filter_by_email(email)
        .include(AccountRow::fields().passkeys())
        .first()
        .exec(db)
        .await?)
}

/// Load an account row together with its passkeys.
async fn find_by_id(db: &mut dyn toasty::Executor, id: AccountId) -> Result<Option<AccountRow>> {
    Ok(AccountRow::filter_by_id(id.uuid())
        .include(AccountRow::fields().passkeys())
        .first()
        .exec(db)
        .await?)
}

async fn create(db: &mut dyn toasty::Executor, account: &Account) -> Result<()> {
    let mut row = AccountRow::create()
        .id(account.id.uuid())
        .email(normalize_email(&account.email))
        .status(status_to_str(account.status))
        .admin(account.admin)
        .created_at(time::to_db(account.created_at));
    if let Some(name) = &account.display_name {
        row = row.display_name(name);
    }
    if let Some(hash) = &account.password {
        row = row.password(hash.as_phc());
    }
    row.exec(db).await?;

    for passkey in &account.passkeys {
        create_passkey(db, account, passkey).await?;
    }
    Ok(())
}

async fn create_passkey(
    db: &mut dyn toasty::Executor,
    account: &Account,
    stored: &StoredPasskey,
) -> Result<()> {
    PasskeyRow::create()
        .credential_id(PasskeyRow::credential_key(stored.passkey.cred_id()))
        .account_id(account.id.uuid())
        .name(&stored.name)
        .passkey(stored.passkey.clone())
        .created_at(time::to_db(stored.created_at))
        .exec(db)
        .await?;
    Ok(())
}

/// Bring a stored account (and its passkeys) in line with `account`.
async fn write(db: &mut dyn toasty::Executor, row: &AccountRow, account: &Account) -> Result<()> {
    AccountRow::update_by_id(row.id)
        .status(status_to_str(account.status))
        .admin(account.admin)
        .display_name(account.display_name.clone())
        .password(
            account
                .password
                .as_ref()
                .map(|hash| hash.as_phc().to_string()),
        )
        .exec(db)
        .await?;

    // Revoked for good, so that enabling or promoting the account again does not bring
    // a long-lived credential back with it.
    if !(account.admin && account.is_active()) {
        api_tokens::revoke_account(db, row.id).await?;
    }

    let stored = loaded_passkeys(row)?;
    let mut remaining: HashMap<&str, &PasskeyRow> = stored
        .iter()
        .map(|passkey| (passkey.credential_id.as_str(), passkey))
        .collect();

    for passkey in &account.passkeys {
        let key = PasskeyRow::credential_key(passkey.passkey.cred_id());
        match remaining.remove(key.as_str()) {
            None => create_passkey(db, account, passkey).await?,
            Some(existing) => {
                let unchanged = existing.name == passkey.name
                    && serde_json::to_value(&*existing.passkey)?
                        == serde_json::to_value(&passkey.passkey)?;
                if !unchanged {
                    PasskeyRow::update_by_credential_id(&key)
                        .name(&passkey.name)
                        .passkey(passkey.passkey.clone())
                        .exec(db)
                        .await?;
                }
            }
        }
    }

    for removed in remaining.keys() {
        PasskeyRow::filter_by_credential_id(*removed)
            .delete()
            .exec(db)
            .await?;
    }
    Ok(())
}

/// The passkeys preloaded with `.include(...)`. Toasty 0.11 panics when an
/// unloaded relation is read, so check first.
fn loaded_passkeys(row: &AccountRow) -> Result<&[PasskeyRow]> {
    if row.passkeys.is_unloaded() {
        return Err(Error::internal("Account passkeys were not loaded"));
    }
    Ok(row.passkeys.get())
}

fn account_from_row(row: AccountRow) -> Result<Account> {
    account_from_row_ref(&row)
}

fn account_from_row_ref(row: &AccountRow) -> Result<Account> {
    let stored = loaded_passkeys(row)?;

    let mut passkeys = stored
        .iter()
        .map(|passkey| {
            Ok(StoredPasskey {
                passkey: (*passkey.passkey).clone(),
                created_at: time::from_db(passkey.created_at)?,
                name: passkey.name.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // Present passkeys in the order they were registered.
    passkeys.sort_by_key(|passkey| passkey.created_at);

    let password = row
        .password
        .as_ref()
        .map(|phc| PasswordHash::from_phc(phc.clone()))
        .transpose()
        .map_err(|error| {
            Error::internal(format!(
                "Stored password hash for {} is invalid: {error:?}",
                row.email
            ))
        })?;

    Ok(Account {
        id: AccountId::new(row.id),
        email: row.email.clone(),
        display_name: row.display_name.clone(),
        passkeys,
        password,
        created_at: time::from_db(row.created_at)?,
        status: status_from_str(&row.status)?,
        admin: row.admin,
    })
}

fn status_to_str(status: AccountStatus) -> &'static str {
    match status {
        AccountStatus::Active => "active",
        AccountStatus::Disabled => "disabled",
    }
}

fn status_from_str(status: &str) -> Result<AccountStatus> {
    match status {
        "active" => Ok(AccountStatus::Active),
        "disabled" => Ok(AccountStatus::Disabled),
        other => Err(Error::internal(format!(
            "Unknown stored account status {other:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::testing::passkey;
    use crate::models::account::AccountStatus;
    use crate::passwords::Password;

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    fn account(email: &str) -> Account {
        Account::new(email.to_string())
    }

    fn with_passkeys(email: &str, names: &[(&str, &[u8])]) -> Account {
        let mut account = account(email);
        for (name, id) in names {
            account.add_passkey(passkey(id), name.to_string());
        }
        account
    }

    fn passkey_names(account: &Account) -> Vec<&str> {
        account.passkeys.iter().map(|p| p.name.as_str()).collect()
    }

    #[tokio::test]
    async fn saved_account_round_trips() {
        let database = database().await;
        let accounts = database.accounts();

        let mut original = with_passkeys(
            "alice@example.com",
            &[("laptop", b"credential-1"), ("phone", b"credential-2")],
        );
        original.admin = true;
        original
            .set_password(&Password::from("hunter2".to_string()))
            .await
            .unwrap();
        accounts.save(&original).await.unwrap();

        let loaded = accounts
            .get_by_email("alice@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.id, original.id);
        assert_eq!(loaded.email, "alice@example.com");
        assert!(loaded.admin);
        assert_eq!(loaded.status, AccountStatus::Active);
        assert_eq!(
            loaded.created_at.as_millisecond(),
            original.created_at.as_millisecond()
        );
        assert!(
            loaded
                .verify_password(&Password::from("hunter2".to_string()))
                .await
                .is_ok()
        );
        assert!(
            loaded
                .verify_password(&Password::from("nope".to_string()))
                .await
                .is_err()
        );
        assert_eq!(passkey_names(&loaded), ["laptop", "phone"]);
        assert_eq!(
            serde_json::to_value(&loaded.passkeys[0].passkey).unwrap(),
            serde_json::to_value(&original.passkeys[0].passkey).unwrap()
        );
    }

    #[tokio::test]
    async fn an_account_can_be_found_by_id_with_its_passkeys() {
        let database = database().await;
        let accounts = database.accounts();
        let saved = with_passkeys("alice@example.com", &[("laptop", b"credential-1")]);
        accounts.save(&saved).await.unwrap();

        let found = accounts.get_by_id(saved.id).await.unwrap().unwrap();
        assert_eq!(found.email, "alice@example.com");
        assert_eq!(passkey_names(&found), ["laptop"]);

        assert!(
            accounts
                .get_by_id(AccountId::generate())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn lookups_ignore_email_case() {
        let database = database().await;
        let accounts = database.accounts();
        accounts.save(&account("alice@example.com")).await.unwrap();

        assert!(accounts.email_exists("Alice@Example.COM").await.unwrap());
        assert!(
            accounts
                .get_by_email(" ALICE@example.com ")
                .await
                .unwrap()
                .is_some()
        );
        assert!(!accounts.email_exists("bob@example.com").await.unwrap());
        assert!(
            accounts
                .get_by_email("bob@example.com")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn existence_by_id_does_not_follow_the_email() {
        let database = database().await;
        let accounts = database.accounts();
        let original = account("alice@example.com");
        accounts.save(&original).await.unwrap();
        assert!(accounts.exists(original.id).await.unwrap());

        // Deleted and registered again: same email, but a different account.
        assert!(accounts.delete(original.id).await.unwrap());
        let returned = account("alice@example.com");
        accounts.save(&returned).await.unwrap();

        assert!(!accounts.exists(original.id).await.unwrap());
        assert!(accounts.get_by_id(original.id).await.unwrap().is_none());
        assert!(accounts.exists(returned.id).await.unwrap());
    }

    #[tokio::test]
    async fn saving_again_syncs_passkeys() {
        let database = database().await;
        let accounts = database.accounts();

        let mut account = with_passkeys(
            "alice@example.com",
            &[("old-name", b"keep"), ("dropped", b"drop")],
        );
        accounts.save(&account).await.unwrap();

        account.passkeys.retain(|p| p.name != "dropped");
        account.passkeys[0].name = "new-name".to_string();
        account.add_passkey(passkey(b"added"), "added".to_string());
        account.admin = true;
        account.status = AccountStatus::Disabled;
        account.password = None;
        accounts.save(&account).await.unwrap();

        let loaded = accounts
            .get_by_email("alice@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(passkey_names(&loaded), ["new-name", "added"]);
        assert!(loaded.admin);
        assert_eq!(loaded.status, AccountStatus::Disabled);
        assert!(loaded.password.is_none());
    }

    #[tokio::test]
    async fn saving_a_different_account_with_the_same_email_is_refused() {
        let database = database().await;
        let accounts = database.accounts();

        let original = account("alice@example.com");
        accounts.save(&original).await.unwrap();

        let impostor = account("Alice@Example.com");
        assert_ne!(impostor.id, original.id);
        assert!(accounts.save(&impostor).await.is_err());

        let loaded = accounts
            .get_by_email("alice@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.id, original.id);
    }

    #[tokio::test]
    async fn a_failed_save_leaves_nothing_behind() {
        let database = database().await;
        let accounts = database.accounts();

        accounts
            .save(&with_passkeys("alice@example.com", &[("mine", b"shared")]))
            .await
            .unwrap();

        // Bob's account would be created, but its passkey belongs to Alice.
        let bob = with_passkeys("bob@example.com", &[("stolen", b"shared")]);
        assert!(accounts.save(&bob).await.is_err());

        assert!(!accounts.email_exists("bob@example.com").await.unwrap());
        let alice = accounts
            .get_by_email("alice@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(passkey_names(&alice), ["mine"]);
    }

    #[tokio::test]
    async fn update_changes_one_account() {
        let database = database().await;
        let accounts = database.accounts();
        let alice = account("alice@example.com");
        accounts.save(&alice).await.unwrap();
        accounts.save(&account("bob@example.com")).await.unwrap();

        let was_admin = accounts
            .update(alice.id, |account| {
                let was = account.admin;
                account.admin = true;
                Ok::<_, crate::error::Error>(was)
            })
            .await
            .unwrap();
        assert_eq!(was_admin, Some(false));

        assert!(
            accounts
                .get_by_email("alice@example.com")
                .await
                .unwrap()
                .unwrap()
                .admin
        );
        assert!(
            !accounts
                .get_by_email("bob@example.com")
                .await
                .unwrap()
                .unwrap()
                .admin
        );
    }

    #[tokio::test]
    async fn update_of_a_missing_account_is_none() {
        let database = database().await;

        let outcome = database
            .accounts()
            .update(AccountId::generate(), |_| Ok::<_, crate::error::Error>(()))
            .await
            .unwrap();
        assert!(outcome.is_none());
    }

    #[tokio::test]
    async fn update_that_fails_writes_nothing() {
        let database = database().await;
        let accounts = database.accounts();
        let alice = with_passkeys("alice@example.com", &[("laptop", b"key")]);
        accounts.save(&alice).await.unwrap();

        let result = accounts
            .update(alice.id, |account| {
                account.admin = true;
                account.passkeys.clear();
                Err::<(), _>(Error::invalid_request("changed my mind"))
            })
            .await;
        assert!(result.is_err());

        let loaded = accounts
            .get_by_email("alice@example.com")
            .await
            .unwrap()
            .unwrap();
        assert!(!loaded.admin);
        assert_eq!(passkey_names(&loaded), ["laptop"]);
    }

    #[tokio::test]
    async fn update_can_clear_the_password() {
        let database = database().await;
        let accounts = database.accounts();

        let mut account = account("alice@example.com");
        account
            .set_password(&Password::from("hunter2".to_string()))
            .await
            .unwrap();
        accounts.save(&account).await.unwrap();

        accounts
            .update(account.id, |account| {
                account.password = None;
                Ok::<_, crate::error::Error>(())
            })
            .await
            .unwrap();

        let loaded = accounts
            .get_by_email("alice@example.com")
            .await
            .unwrap()
            .unwrap();
        assert!(loaded.password.is_none());
    }

    #[tokio::test]
    async fn delete_removes_the_account_and_its_passkeys_only() {
        let database = database().await;
        let accounts = database.accounts();
        let alice = with_passkeys("alice@example.com", &[("a", b"alice-key")]);
        accounts.save(&alice).await.unwrap();
        accounts
            .save(&with_passkeys("bob@example.com", &[("b", b"bobs-key-")]))
            .await
            .unwrap();

        assert!(accounts.delete(alice.id).await.unwrap());
        assert!(!accounts.delete(alice.id).await.unwrap());

        assert!(!accounts.email_exists("alice@example.com").await.unwrap());
        let bob = accounts
            .get_by_email("bob@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(passkey_names(&bob), ["b"]);

        let mut db = database.handle();
        let remaining = PasskeyRow::all().exec(&mut db).await.unwrap();
        assert_eq!(remaining.len(), 1, "alice's passkey row must be gone too");
    }

    #[tokio::test]
    async fn list_is_sorted_and_includes_passkeys() {
        let database = database().await;
        let accounts = database.accounts();
        accounts
            .save(&with_passkeys("zed@example.com", &[("z", b"zed-key--")]))
            .await
            .unwrap();
        accounts.save(&account("amy@example.com")).await.unwrap();

        let listed = accounts.list().await.unwrap();
        let emails: Vec<&str> = listed.iter().map(|a| a.email.as_str()).collect();
        assert_eq!(emails, ["amy@example.com", "zed@example.com"]);
        assert_eq!(listed[1].passkeys.len(), 1);
    }

    /// Without the write lock held across the read and the write, concurrent
    /// updates to one account would each start from the same snapshot and all but
    /// one passkey would be lost.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_updates_do_not_lose_changes() {
        let directory = tempfile::tempdir().unwrap();
        let config = crate::db::DatabaseConfig {
            path: directory.path().join("bastion.db"),
            backup: None,
        };
        let database = Database::connect(&config).await.unwrap();
        database.migrate().await.unwrap();
        let alice = account("alice@example.com");
        database.accounts().save(&alice).await.unwrap();

        let mut tasks = Vec::new();
        for n in 0..8u8 {
            let database = database.clone();
            let id = alice.id;
            tasks.push(tokio::spawn(async move {
                database
                    .accounts()
                    .update(id, |account| {
                        account.add_passkey(passkey(&[n; 8]), format!("key-{n}"));
                        Ok::<_, crate::error::Error>(())
                    })
                    .await
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap().unwrap();
        }

        let loaded = database
            .accounts()
            .get_by_email("alice@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.passkeys.len(), 8, "{:?}", passkey_names(&loaded));
    }
}
