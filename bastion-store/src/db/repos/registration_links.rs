use crate::models::RegistrationToken;

use super::accounts::{find_account_by_email, find_account_by_id, save_account};
use super::api_tokens;
use crate::db::entities::RegistrationLinkRow;
use crate::db::{Database, time};
use crate::error::{Error, Result};
use crate::models::registration::RegistrationMode;
use crate::models::{Account, RegistrationLink};

/// One-time links for registering, or recovering, an account.
#[derive(Debug, Clone, Copy)]
pub struct RegistrationLinks<'a> {
    database: &'a Database,
}

/// The outcome of [`RegistrationLinks::complete`].
#[derive(Debug)]
pub enum Completion {
    /// The account was saved and the link marked used. Carries the saved account.
    Completed(Account),
    /// There is no link with that token. Nothing was changed.
    NotFound,
    /// The link has already been used, or has expired. Nothing was changed.
    Unusable(RegistrationLink),
}

impl<'a> RegistrationLinks<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// The link with this token, if any.
    pub async fn get(&self, token: RegistrationToken) -> Result<Option<RegistrationLink>> {
        let mut db = self.database.handle();
        let row = RegistrationLinkRow::filter_by_token(token.reveal())
            .first()
            .exec(&mut db)
            .await?;
        row.map(|row| link_from_row(&row)).transpose()
    }

    /// Store the link, replacing any stored under the same token. Used to
    /// create a link; completing one goes through [`RegistrationLinks::complete`].
    pub async fn save(&self, link: &RegistrationLink) -> Result<()> {
        let mut db = self.database.handle();
        save_link(&mut db, link).await
    }

    /// Use up a link to create or change an account, all or nothing.
    ///
    /// In one write transaction this loads the link and checks it is still
    /// usable, loads the account the link is for (if there is one), calls
    /// `apply` to decide what the account should become, saves that account, and
    /// marks the link used. A link which resets a credential also revokes the
    /// account's API tokens. If any step fails, including `apply`, nothing is
    /// written and the link stays usable.
    ///
    /// Because the link is checked and spent in the same transaction, when
    /// several requests race with one link exactly one completes.
    ///
    /// `apply` runs while SQLite's write lock is held, so it should be quick:
    /// do password hashing, WebAuthn verification and the like beforehand and
    /// pass the results in.
    pub async fn complete<E, F>(&self, token: RegistrationToken, apply: F) -> Result<Completion, E>
    where
        F: FnOnce(&RegistrationLink, Option<Account>) -> Result<Account, E> + Send,
        E: From<Error> + Send,
    {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = RegistrationLinkRow::filter_by_token(token.reveal())
            .first()
            .exec(&mut tx)
            .await
            .map_err(Error::from)?
        else {
            return Ok(Completion::NotFound);
        };

        let mut link = link_from_row(&row)?;
        if !link.is_valid(self.database.clock().now()) {
            return Ok(Completion::Unusable(link));
        }

        // A link for an existing account names it by id. A link that creates an
        // account has no account yet, so look for one that already has the email.
        let existing = match &link.registration {
            RegistrationMode::NewAccount { email, .. } => {
                find_account_by_email(&mut tx, email).await?
            }
            _ => find_account_by_id(&mut tx, link.account_id()).await?,
        };
        let account = apply(&link, existing)?;
        save_account(&mut tx, &account).await?;
        // A reset may be a recovery from someone else's access, which may have left
        // them a token.
        if matches!(
            link.registration,
            RegistrationMode::ResetPasskey { .. } | RegistrationMode::ResetPassword { .. }
        ) {
            api_tokens::revoke_account(&mut tx, account.id.uuid()).await?;
        }

        link.mark_used();
        save_link(&mut tx, &link).await?;

        tx.commit().await.map_err(Error::from)?;
        Ok(Completion::Completed(account))
    }

    /// Delete every link that has expired.
    pub async fn delete_expired(&self) -> Result<()> {
        let mut db = self.database.handle();
        RegistrationLinkRow::filter(
            RegistrationLinkRow::fields()
                .expires_at()
                .lt(time::to_db(self.database.clock().now())),
        )
        .delete()
        .exec(&mut db)
        .await?;
        Ok(())
    }
}

async fn save_link(db: &mut dyn toasty::Executor, link: &RegistrationLink) -> Result<()> {
    RegistrationLinkRow::upsert_by_token(link.token.reveal())
        .registration(link.registration.clone())
        .used(link.used)
        .created_at(time::to_db(link.created_at))
        .expires_at(time::to_db(link.expires_at))
        .exec(db)
        .await?;
    Ok(())
}

fn link_from_row(row: &RegistrationLinkRow) -> Result<RegistrationLink> {
    Ok(RegistrationLink {
        token: row.token.into(),
        registration: (*row.registration).clone(),
        used: row.used,
        created_at: time::from_db(row.created_at)?,
        expires_at: time::from_db(row.expires_at)?,
    })
}

#[cfg(test)]
mod tests {
    use crate::models::AccountId;
    use crate::passwords::{GenerateSecret as _, HashSecret as _};
    use jiff::Timestamp;
    use std::time::Duration;

    use super::*;
    use crate::db::testing::passkey;
    use crate::error::Error;
    use crate::passwords::Passcode;
    use uuid::Uuid;

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    fn new_link(email: &str) -> RegistrationLink {
        RegistrationLink::new_insecure(email.into(), Duration::from_secs(3600), Timestamp::now())
    }

    /// The account a "new account" link creates.
    fn new_account(link: &RegistrationLink) -> Account {
        Account::with_id(
            link.account_id(),
            link.new_account_email().unwrap().to_string(),
        )
    }

    /// The change a "new account" link makes.
    fn create_account(link: &RegistrationLink, existing: Option<Account>) -> Result<Account> {
        assert!(existing.is_none());
        Ok(new_account(link))
    }

    #[tokio::test]
    async fn links_round_trip_and_record_use() {
        let database = database().await;
        let links = database.registration_links();

        let hash = Passcode::generate().hash().await.unwrap();
        let link = RegistrationLink::new(
            "alice@example.com".into(),
            hash,
            Duration::from_secs(3600),
            Timestamp::now(),
        );
        links.save(&link).await.unwrap();

        let loaded = links.get(link.token).await.unwrap().unwrap();
        assert_eq!(loaded.new_account_email(), Some("alice@example.com"));
        assert_eq!(loaded.account_id(), link.account_id());
        assert!(loaded.is_valid(Timestamp::now()));
        assert!(matches!(
            loaded.registration,
            RegistrationMode::NewAccount {
                code_hash: Some(_),
                ..
            }
        ));
    }

    #[tokio::test]
    async fn every_link_kind_round_trips() {
        let database = database().await;
        let links = database.registration_links();
        let account = AccountId::generate();
        let ttl = Duration::from_secs(60);

        let all = [
            RegistrationLink::new_insecure("a@example.com".into(), ttl, Timestamp::now()),
            RegistrationLink::add_passkey(account, ttl, Timestamp::now()),
            RegistrationLink::reset_passkey(
                account,
                Passcode::generate().hash().await.unwrap(),
                ttl,
                Timestamp::now(),
            ),
            RegistrationLink::reset_password(account, None, ttl, Timestamp::now()),
            RegistrationLink::set_password(account, ttl, Timestamp::now()),
        ];
        for link in &all {
            links.save(link).await.unwrap();
        }
        for link in &all {
            let loaded = links.get(link.token).await.unwrap().unwrap();
            assert_eq!(
                serde_json::to_value(&loaded.registration).unwrap(),
                serde_json::to_value(&link.registration).unwrap()
            );
        }
    }

    #[tokio::test]
    async fn a_missing_link_is_none() {
        let database = database().await;
        assert!(
            database
                .registration_links()
                .get(Uuid::now_v7().into())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn delete_expired_keeps_live_links() {
        let database = database().await;
        let links = database.registration_links();

        let mut stale = new_link("a@example.com");
        stale.expires_at = stale.created_at - Duration::from_secs(60);
        let live = new_link("b@example.com");
        links.save(&stale).await.unwrap();
        links.save(&live).await.unwrap();

        links.delete_expired().await.unwrap();

        assert!(links.get(stale.token).await.unwrap().is_none());
        assert!(links.get(live.token).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn completing_a_link_creates_the_account_and_uses_up_the_link() {
        let database = database().await;
        let links = database.registration_links();
        let link = new_link("alice@example.com");
        links.save(&link).await.unwrap();

        let outcome = links.complete(link.token, create_account).await.unwrap();
        let Completion::Completed(account) = outcome else {
            panic!("expected the link to complete, got {outcome:?}");
        };
        assert_eq!(account.email, "alice@example.com");
        assert_eq!(account.id, link.account_id());

        let stored = database
            .accounts()
            .get_by_id(link.account_id())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.email, "alice@example.com");
        assert!(links.get(link.token).await.unwrap().unwrap().used);
    }

    #[tokio::test]
    async fn a_link_completes_only_once() {
        let database = database().await;
        let links = database.registration_links();
        let link = new_link("alice@example.com");
        links.save(&link).await.unwrap();

        links.complete(link.token, create_account).await.unwrap();

        let again = links
            .complete(link.token, |_, _| -> Result<Account, crate::error::Error> {
                panic!("a used link must not reach the change")
            })
            .await
            .unwrap();
        assert!(matches!(again, Completion::Unusable(link) if link.used));
    }

    #[tokio::test]
    async fn expired_and_unknown_links_do_nothing() {
        let database = database().await;
        let links = database.registration_links();

        let mut expired = new_link("alice@example.com");
        expired.expires_at = expired.created_at - Duration::from_secs(60);
        links.save(&expired).await.unwrap();

        let outcome = links.complete(expired.token, create_account).await.unwrap();
        assert!(matches!(outcome, Completion::Unusable(link) if !link.used));
        assert!(
            !database
                .accounts()
                .email_exists("alice@example.com")
                .await
                .unwrap()
        );

        let outcome = links
            .complete(Uuid::now_v7().into(), create_account)
            .await
            .unwrap();
        assert!(matches!(outcome, Completion::NotFound));
    }

    #[tokio::test]
    async fn a_failing_change_leaves_the_link_usable() {
        let database = database().await;
        let links = database.registration_links();
        let link = new_link("alice@example.com");
        links.save(&link).await.unwrap();

        let result = links
            .complete(link.token, |_, _| Err(Error::invalid_request("nope")))
            .await;
        assert!(result.is_err());

        assert!(
            !database
                .accounts()
                .email_exists("alice@example.com")
                .await
                .unwrap()
        );
        assert!(
            links
                .get(link.token)
                .await
                .unwrap()
                .unwrap()
                .is_valid(Timestamp::now())
        );

        // So the user can simply try again.
        let retry = links.complete(link.token, create_account).await.unwrap();
        assert!(matches!(retry, Completion::Completed(_)));
    }

    /// If saving the account fails after the change succeeded, the link must not
    /// be left spent: the user would be locked out with nothing created.
    #[tokio::test]
    async fn a_failing_account_save_leaves_the_link_usable() {
        let database = database().await;
        let links = database.registration_links();

        // Alice owns the credential "shared".
        let mut alice = Account::new("alice@example.com".into());
        alice.add_passkey(passkey(b"shared"), "alices".into());
        database.accounts().save(&alice).await.unwrap();

        let link = new_link("bob@example.com");
        links.save(&link).await.unwrap();

        // Bob's account would claim Alice's credential, which the database refuses.
        let result = links
            .complete(link.token, |link, _| {
                let mut account = new_account(link);
                account.add_passkey(passkey(b"shared"), "stolen".into());
                Ok::<_, crate::error::Error>(account)
            })
            .await;
        assert!(result.is_err());

        assert!(
            !database
                .accounts()
                .email_exists("bob@example.com")
                .await
                .unwrap()
        );
        assert!(
            links
                .get(link.token)
                .await
                .unwrap()
                .unwrap()
                .is_valid(Timestamp::now())
        );
    }

    #[tokio::test]
    async fn completing_a_link_can_change_an_existing_account() {
        let database = database().await;
        let links = database.registration_links();
        let account = Account::new("alice@example.com".into());
        database.accounts().save(&account).await.unwrap();

        let link =
            RegistrationLink::add_passkey(account.id, Duration::from_secs(60), Timestamp::now());
        links.save(&link).await.unwrap();

        let outcome = links
            .complete(link.token, |_, existing| {
                let mut account = existing.expect("the account exists");
                account.add_passkey(passkey(b"new-key"), "new".into());
                Ok::<_, crate::error::Error>(account)
            })
            .await
            .unwrap();
        assert!(matches!(outcome, Completion::Completed(_)));

        let stored = database
            .accounts()
            .get_by_id(account.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.passkeys.len(), 1);
    }

    /// A link for an account that was deleted, and whose email was registered
    /// again, must find nothing: the new owner is a different account.
    #[tokio::test]
    async fn a_link_for_a_deleted_account_finds_no_account_even_if_the_email_returned() {
        let database = database().await;
        let links = database.registration_links();
        let old = Account::new("alice@example.com".into());
        database.accounts().save(&old).await.unwrap();

        let link = RegistrationLink::add_passkey(old.id, Duration::from_secs(60), Timestamp::now());
        links.save(&link).await.unwrap();

        database.accounts().delete(old.id).await.unwrap();
        database
            .accounts()
            .save(&Account::new("alice@example.com".into()))
            .await
            .unwrap();

        let outcome = links
            .complete(link.token, |_, existing| {
                assert!(existing.is_none());
                Err(Error::invalid_request("no such account"))
            })
            .await;
        assert!(outcome.is_err());
    }

    /// Two submissions of one link, say a double-clicked button, must not both
    /// register.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn racing_completions_succeed_exactly_once() {
        let directory = tempfile::tempdir().unwrap();
        let config = crate::db::DatabaseConfig {
            path: directory.path().join("bastion.db"),
            backup: None,
        };
        let database = Database::connect(&config).await.unwrap();
        database.migrate().await.unwrap();

        let link = new_link("alice@example.com");
        database.registration_links().save(&link).await.unwrap();

        let mut tasks = Vec::new();
        for _ in 0..6 {
            let database = database.clone();
            let token = link.token;
            tasks.push(tokio::spawn(async move {
                database
                    .registration_links()
                    .complete(token, |link, _| {
                        Ok::<_, crate::error::Error>(Account::with_id(
                            link.account_id(),
                            link.new_account_email().unwrap().to_string(),
                        ))
                    })
                    .await
                    .unwrap()
            }));
        }

        let mut completed = 0;
        for task in tasks {
            match task.await.unwrap() {
                Completion::Completed(_) => completed += 1,
                Completion::Unusable(_) => {}
                Completion::NotFound => panic!("the link exists"),
            }
        }
        assert_eq!(completed, 1);
        assert_eq!(database.accounts().list().await.unwrap().len(), 1);
    }
}
