//! Registration token manager

use crate::models::AccountId;
use crate::models::RegistrationToken;
use bastion_api::RegistrationLinkInfo;

use crate::auth::account::account_not_found;
use crate::config::{Config, RegistrationConfig};
use crate::db::Database;
use crate::db::repos::Completion;
use crate::error::{AuthError, AuthErrorKind, CeremonyType, Error, Result};
use crate::guesses::{Guess, GuessLimiter};
use crate::models::registration::RegistrationMode;
use crate::models::{Account, RegistrationLink};
use crate::passwords::{
    GenerateSecret as _, HashSecret as _, Passcode, Password, PasswordError, PasswordHash,
};

/// The error for a link that does not exist.
pub(crate) fn link_not_found() -> Error {
    AuthError::builder(AuthErrorKind::RegistrationLinkInvalid)
        .context("registration link not found")
        .build()
        .into()
}

/// The error for a link that exists but can no longer be used.
pub(crate) fn link_unusable(link: &RegistrationLink) -> Error {
    AuthError::builder(AuthErrorKind::RegistrationLinkInvalid)
        .account_id(link.account_id())
        .ceremony_type(CeremonyType::Registration)
        .context(if link.used {
            "registration link already used"
        } else {
            "registration link expired"
        })
        .build()
        .into()
}

/// Load a registration link, or fail as an invalid link if there is no such link.
pub async fn load_link(db: &Database, token: RegistrationToken) -> Result<RegistrationLink> {
    db.registration_links()
        .get(token)
        .await?
        .ok_or_else(link_not_found)
}

/// The saved account, or the error for why the link could not be completed.
pub(crate) fn completed(outcome: Completion) -> Result<Account> {
    match outcome {
        Completion::Completed(account) => Ok(account),
        Completion::NotFound => Err(link_not_found()),
        Completion::Unusable(link) => Err(link_unusable(&link)),
    }
}

/// Check the registration code against the link, if the link needs one.
///
/// This verifies a password hash, which is deliberately slow, so it is done
/// before the link is completed rather than while the database is locked.
async fn check_code(link: &RegistrationLink, code: Option<&Passcode>) -> Result<()> {
    let account_id = link.account_id();
    let code_hash = match &link.registration {
        RegistrationMode::NewAccount { code_hash, .. }
        | RegistrationMode::ResetPassword { code_hash, .. } => code_hash.as_ref(),
        RegistrationMode::SetPassword { .. } => None,
        RegistrationMode::AddPasskey { .. } | RegistrationMode::ResetPasskey { .. } => {
            tracing::warn!(%account_id, "Passkey link used on password path");
            return Err(AuthError::builder(AuthErrorKind::RegistrationLinkInvalid)
                .account_id(account_id)
                .ceremony_type(CeremonyType::Registration)
                .context("link not valid for password")
                .build()
                .into());
        }
    };

    let Some(code_hash) = code_hash else {
        return Ok(());
    };
    let Some(code) = code else {
        return Err(AuthError::builder(AuthErrorKind::InvalidCredentials)
            .context("registration code required")
            .build()
            .into());
    };

    code_hash
        .verify_code(code)
        .await
        .map_err(|error| match error {
            PasswordError::Internal(msg) => Error::internal(msg),
            PasswordError::Invalid => AuthError::builder(AuthErrorKind::InvalidCredentials)
                .ceremony_type(CeremonyType::Registration)
                .context("Invalid registration code")
                .account_id(account_id)
                .build()
                .into(),
        })
}

/// What using `link` on the password path does to the account: the new account
/// with this password, or the existing account with its password replaced.
fn account_with_password(
    link: &RegistrationLink,
    existing: Option<Account>,
    hash: PasswordHash,
) -> Result<Account> {
    let mut account = match &link.registration {
        RegistrationMode::NewAccount {
            account,
            email,
            admin,
            ..
        } => {
            if existing.is_some() {
                return Err(AuthError::builder(AuthErrorKind::RegistrationLinkInvalid)
                    .account_id(*account)
                    .ceremony_type(CeremonyType::Registration)
                    .context("link not valid for existing account")
                    .build()
                    .into());
            }
            let mut new = Account::with_id(*account, email.clone());
            new.admin = *admin;
            new
        }
        RegistrationMode::ResetPassword {
            account: account_id,
            ..
        }
        | RegistrationMode::SetPassword {
            account: account_id,
        } => {
            // The link names the account it was issued for. If that account has
            // since been deleted and re-registered under the same email, the
            // link must not reset the new owner's password.
            existing
                .filter(|account| account.id == *account_id)
                .ok_or_else(|| {
                    AuthError::builder(AuthErrorKind::AccountNotFound)
                        .account_id(*account_id)
                        .ceremony_type(CeremonyType::Registration)
                        .context("account not found for password reset")
                        .build()
                })?
        }
        RegistrationMode::AddPasskey { account, .. }
        | RegistrationMode::ResetPasskey { account, .. } => {
            return Err(AuthError::builder(AuthErrorKind::RegistrationLinkInvalid)
                .account_id(*account)
                .ceremony_type(CeremonyType::Registration)
                .context("link not valid for password")
                .build()
                .into());
        }
    };
    account.password = Some(hash);
    Ok(account)
}

/// The account with this id, or the error for it not existing.
async fn existing_account(db: &Database, account: AccountId) -> Result<Account> {
    db.accounts()
        .get_by_id(account)
        .await?
        .ok_or_else(|| account_not_found(account, "account not found for registration link"))
}

/// Wrong codes entered for each registration link. A link is counted only once it is found, so
/// that made-up ones are not.
pub type CodeGuesses = GuessLimiter<RegistrationToken>;

/// Start guessing the code of `link`, before it is checked. `None` if it needs no code, and an
/// error if too many guesses were wrong. The caller forgives the guess once the code is right.
pub(crate) fn guess_code<'g>(
    guesses: &'g CodeGuesses,
    link: &RegistrationLink,
) -> Result<Option<Guess<'g, RegistrationToken>>> {
    if !link.requires_code() {
        return Ok(None);
    }
    let guess = guesses.guess(link.token).ok_or_else(|| {
        let account_id = link.account_id();
        tracing::warn!(%account_id, "Too many wrong registration codes");
        AuthError::builder(AuthErrorKind::TooManyAttempts)
            .account_id(account_id)
            .ceremony_type(CeremonyType::Registration)
            .context("too many wrong registration codes")
            .build()
    })?;
    Ok(Some(guess))
}

/// Manages account CRUD operations and modifications for registration tokens
#[derive(Debug)]
pub struct RegistrationManager {
    config: RegistrationConfig,
    code_guesses: CodeGuesses,
}

struct PasswordInfo {
    code: Passcode,
    hash: PasswordHash,
}

impl PasswordInfo {
    async fn new() -> Result<Self> {
        // Generate random password
        let code = Passcode::generate();
        let hash = code.hash().await?;

        Ok(Self { code, hash })
    }
}

impl RegistrationManager {
    pub fn new(config: &Config) -> Self {
        Self {
            config: config.registration.clone(),
            code_guesses: GuessLimiter::new(
                config.registration.code_guess_limit,
                config.registration.code_guess_window,
            ),
        }
    }

    /// The count of wrong codes, to share with whatever else checks them.
    pub fn code_guesses(&self) -> CodeGuesses {
        self.code_guesses.clone()
    }

    async fn new_account_impl(
        &self,
        db: &Database,
        email: &str,
        admin: bool,
    ) -> Result<RegistrationLinkInfo> {
        // Check if account already exists
        if db.accounts().email_exists(email).await? {
            return Err(crate::error::Error::invalid_request(
                "Account already exists".to_string(),
            ));
        }

        let (link, password) = if admin {
            let password = PasswordInfo::new().await?;
            let link = RegistrationLink::new_admin_account(
                email.to_owned(),
                password.hash.clone(),
                self.config.new_account_ttl,
                db.clock().now(),
            );
            (link, Some(password))
        } else if self.config.allow_insecure {
            let link = RegistrationLink::new_insecure(
                email.to_owned(),
                self.config.new_account_ttl,
                db.clock().now(),
            );
            (link, None)
        } else {
            let password = PasswordInfo::new().await?;
            // Create registration link
            let link = RegistrationLink::new(
                email.to_owned(),
                password.hash.clone(),
                self.config.new_account_ttl,
                db.clock().now(),
            );
            (link, Some(password))
        };

        // Save registration link
        db.registration_links().save(&link).await?;

        Ok(RegistrationLinkInfo {
            account: link.account_id(),
            email: link.new_account_email().unwrap_or(email).to_owned(),
            token: link.token,
            code: password.map(|p| p.code),
        })
    }

    /// Create registration info for a new admin account
    #[tracing::instrument(skip_all)]
    pub async fn new_admin_account(
        &self,
        db: &Database,
        email: &str,
    ) -> Result<RegistrationLinkInfo> {
        tracing::info!("Creating new admin account registration link");
        self.new_account_impl(db, email, true).await
    }

    /// Create registration info for a new account
    #[tracing::instrument(skip_all)]
    pub async fn new_account(&self, db: &Database, email: &str) -> Result<RegistrationLinkInfo> {
        tracing::info!("Creating new account registration link");
        self.new_account_impl(db, email, false).await
    }

    pub async fn reset_password(
        &self,
        db: &Database,
        account: AccountId,
    ) -> Result<RegistrationLinkInfo> {
        tracing::info!("Creating password reset link");

        let email = existing_account(db, account).await?.email;

        let code = (!self.config.allow_insecure).then(Passcode::generate);
        let code_hash = match &code {
            Some(code) => Some(code.hash().await?),
            None => None,
        };

        let link = RegistrationLink::reset_password(
            account,
            code_hash,
            self.config.password_reset_ttl,
            db.clock().now(),
        );

        db.registration_links().save(&link).await?;

        Ok(RegistrationLinkInfo {
            account,
            email,
            token: link.token,
            code,
        })
    }

    pub async fn set_password(
        &self,
        db: &Database,
        account: AccountId,
    ) -> Result<RegistrationLinkInfo> {
        tracing::info!("Creating set password link");

        let email = existing_account(db, account).await?.email;

        let link = RegistrationLink::set_password(
            account,
            self.config.password_reset_ttl,
            db.clock().now(),
        );

        db.registration_links().save(&link).await?;

        Ok(RegistrationLinkInfo {
            account,
            email,
            token: link.token,
            code: None,
        })
    }

    /// Finish password registration
    ///
    /// Checks the link and its code, then creates the account with this password, or
    /// replaces the password of the existing one.
    #[tracing::instrument(skip_all)]
    pub async fn finish_password_registration(
        &self,
        db: &Database,
        token: RegistrationToken,
        code: Option<&Passcode>,
        password: &Password,
    ) -> Result<Account> {
        tracing::debug!("Finishing password registration");

        // Checked here so that every way of setting a password is covered, and
        // first, so that a refusal says nothing about the link.
        if !self.config.allow_password_accounts {
            return Err(AuthError::builder(AuthErrorKind::PasswordsDisabled)
                .ceremony_type(CeremonyType::Registration)
                .context("passwords are disabled")
                .build()
                .into());
        }

        if password.is_too_short() {
            return Err(AuthError::builder(AuthErrorKind::PasswordTooShort)
                .ceremony_type(CeremonyType::Registration)
                .context("password is too short")
                .build()
                .into());
        }

        // Read the link first, to reject a bad one before doing any slow work.
        let link = load_link(db, token).await?;
        if !link.is_valid(db.clock().now()) {
            return Err(link_unusable(&link));
        }

        let guess = guess_code(&self.code_guesses, &link)?;

        // Slow checks happen here, not while the database is locked.
        check_code(&link, code).await?;
        let hash = password.hash().await?;
        if let Some(guess) = guess {
            guess.forgive();
        }

        // Then the account is written and the link spent in one transaction, so
        // a failure cannot leave one without the other, and a link used twice
        // at once completes only once.
        let account = completed(
            db.registration_links()
                .complete(token, |link, existing| {
                    account_with_password(link, existing, hash)
                })
                .await?,
        )?;

        tracing::info!(account_id = %account.id, "Password set for account");

        Ok(account)
    }

    #[tracing::instrument(skip_all, fields(account_id = %account))]
    pub async fn reset_account(
        &self,
        db: &Database,
        account: AccountId,
    ) -> Result<RegistrationLinkInfo> {
        tracing::info!("Creating account reset link");

        let email = existing_account(db, account).await?.email;

        let password = PasswordInfo::new().await?;

        // Create registration link
        let link = RegistrationLink::reset_passkey(
            account,
            password.hash,
            self.config.reset_account_ttl,
            db.clock().now(),
        );

        // Save registration link
        db.registration_links().save(&link).await?;

        Ok(RegistrationLinkInfo {
            account,
            email,
            token: link.token,
            code: Some(password.code),
        })
    }

    pub async fn add_passkey(&self, db: &Database, account: AccountId) -> Result<RegistrationLink> {
        existing_account(db, account).await?;

        let link =
            RegistrationLink::add_passkey(account, self.config.add_passkey_ttl, db.clock().now());

        db.registration_links().save(&link).await?;
        Ok(link)
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use std::time::Duration;

    use super::*;
    use crate::config::Config;
    use uuid::Uuid;

    const TTL: Duration = Duration::from_secs(3600);

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    fn insecure_manager() -> RegistrationManager {
        let mut config = Config::default();
        config.registration.allow_insecure = true;
        config.registration.allow_password_accounts = true;
        RegistrationManager::new(&config)
    }

    async fn hash(password: &str) -> PasswordHash {
        Password::from(password.to_string()).hash().await.unwrap()
    }

    fn kind(error: &Error) -> AuthErrorKind {
        match error {
            Error::Auth(error) => error.kind(),
            other => panic!("expected an auth error, got {other}"),
        }
    }

    #[tokio::test]
    async fn a_new_account_link_creates_an_account_with_the_password() {
        let link =
            RegistrationLink::new_insecure("Alice@Example.com".into(), TTL, Timestamp::now());

        let account = account_with_password(&link, None, hash("hunter2").await).unwrap();
        assert_eq!(account.email, "alice@example.com");
        assert_eq!(account.id, link.account_id());
        assert!(
            account
                .verify_password(&Password::from("hunter2".to_string()))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_new_account_link_refuses_an_existing_account() {
        let link =
            RegistrationLink::new_insecure("alice@example.com".into(), TTL, Timestamp::now());
        let existing = Account::new("alice@example.com".into());

        let error = account_with_password(&link, Some(existing), hash("x").await).unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::RegistrationLinkInvalid);
    }

    #[tokio::test]
    async fn a_reset_link_replaces_the_password_of_the_account_it_was_issued_for() {
        let mut account = Account::new("alice@example.com".into());
        account
            .set_password(&Password::from("old".to_string()))
            .await
            .unwrap();
        let link = RegistrationLink::reset_password(account.id, None, TTL, Timestamp::now());

        let reset = account_with_password(&link, Some(account.clone()), hash("new").await).unwrap();
        assert_eq!(reset.id, account.id);
        assert!(
            reset
                .verify_password(&Password::from("new".to_string()))
                .await
                .is_ok()
        );
        assert!(
            reset
                .verify_password(&Password::from("old".to_string()))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_reset_link_does_not_apply_to_a_different_account_with_the_same_email() {
        let old_owner = Account::new("alice@example.com".into());
        let link = RegistrationLink::reset_password(old_owner.id, None, TTL, Timestamp::now());

        // The account was deleted and registered again: new id, same email.
        let new_owner = Account::new("alice@example.com".into());
        let error = account_with_password(&link, Some(new_owner), hash("x").await).unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::AccountNotFound);

        let error = account_with_password(&link, None, hash("x").await).unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::AccountNotFound);
    }

    #[tokio::test]
    async fn passkey_links_do_not_work_on_the_password_path() {
        let id = AccountId::generate();
        let links = [
            RegistrationLink::add_passkey(id, TTL, Timestamp::now()),
            RegistrationLink::reset_passkey(
                id,
                Passcode::generate().hash().await.unwrap(),
                TTL,
                Timestamp::now(),
            ),
        ];
        for link in links {
            let error = account_with_password(&link, None, hash("x").await).unwrap_err();
            assert_eq!(kind(&error), AuthErrorKind::RegistrationLinkInvalid);
            let error = check_code(&link, None).await.unwrap_err();
            assert_eq!(kind(&error), AuthErrorKind::RegistrationLinkInvalid);
        }
    }

    #[tokio::test]
    async fn the_registration_code_is_checked_when_the_link_needs_one() {
        let code = Passcode::generate();
        let link = RegistrationLink::new(
            "a@example.com".into(),
            code.hash().await.unwrap(),
            TTL,
            Timestamp::now(),
        );

        assert!(check_code(&link, Some(&code)).await.is_ok());

        let missing = check_code(&link, None).await.unwrap_err();
        assert_eq!(kind(&missing), AuthErrorKind::InvalidCredentials);

        let wrong = Passcode::generate();
        let error = check_code(&link, Some(&wrong)).await.unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::InvalidCredentials);

        // A link without a code accepts anything.
        let open = RegistrationLink::new_insecure("a@example.com".into(), TTL, Timestamp::now());
        assert!(check_code(&open, None).await.is_ok());
        assert!(check_code(&open, Some(&wrong)).await.is_ok());
    }

    #[tokio::test]
    async fn finishing_registration_creates_the_account_and_spends_the_link() {
        let db = database().await;
        let manager = insecure_manager();
        let link = manager.new_account(&db, "alice@example.com").await.unwrap();

        let password = Password::from("correct horse battery".to_string());
        let account = manager
            .finish_password_registration(&db, link.token, None, &password)
            .await
            .unwrap();
        assert_eq!(account.email, "alice@example.com");
        assert_eq!(account.id, link.account);

        let stored = db
            .accounts()
            .get_by_email("alice@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.id, account.id);
        assert!(stored.verify_password(&password).await.is_ok());
        assert!(
            db.registration_links()
                .get(link.token)
                .await
                .unwrap()
                .unwrap()
                .used
        );

        // The link cannot be used again.
        let error = manager
            .finish_password_registration(&db, link.token, None, &password)
            .await
            .unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::RegistrationLinkInvalid);
    }

    #[tokio::test]
    async fn a_wrong_code_neither_creates_an_account_nor_spends_the_link() {
        let db = database().await;
        let mut config = Config::default();
        config.registration.allow_password_accounts = true;
        let manager = RegistrationManager::new(&config);
        let link = manager.new_account(&db, "alice@example.com").await.unwrap();
        let code = link.code.clone().expect("a secure link has a code");

        let password = Password::from("correct horse battery".to_string());
        let error = manager
            .finish_password_registration(&db, link.token, Some(&Passcode::generate()), &password)
            .await
            .unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::InvalidCredentials);
        assert!(
            !db.accounts()
                .email_exists("alice@example.com")
                .await
                .unwrap()
        );

        // The right code still works afterwards.
        manager
            .finish_password_registration(&db, link.token, Some(&code), &password)
            .await
            .unwrap();
        assert!(
            db.accounts()
                .email_exists("alice@example.com")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn a_failed_reset_leaves_its_link_usable() {
        let db = database().await;
        let manager = insecure_manager();

        let original = Account::new("alice@example.com".into());
        db.accounts().save(&original).await.unwrap();
        let link = manager.set_password(&db, original.id).await.unwrap();

        // The account is replaced before the link is used.
        db.accounts().delete(original.id).await.unwrap();
        let replacement = Account::new("alice@example.com".into());
        db.accounts().save(&replacement).await.unwrap();

        let password = Password::from("correct horse battery".to_string());
        let error = manager
            .finish_password_registration(&db, link.token, None, &password)
            .await
            .unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::AccountNotFound);

        // The new account's password was not touched, and the link is unspent.
        let current = db
            .accounts()
            .get_by_id(replacement.id)
            .await
            .unwrap()
            .unwrap();
        assert!(current.password.is_none());
        assert!(
            !db.registration_links()
                .get(link.token)
                .await
                .unwrap()
                .unwrap()
                .used
        );
    }

    #[tokio::test]
    async fn links_for_an_unknown_account_are_not_created() {
        let db = database().await;
        let manager = insecure_manager();
        let nobody = AccountId::generate();

        let error = manager.reset_password(&db, nobody).await.unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::AccountNotFound);
        let error = manager.set_password(&db, nobody).await.unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::AccountNotFound);
        let error = manager.reset_account(&db, nobody).await.unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::AccountNotFound);
        let error = manager.add_passkey(&db, nobody).await.unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::AccountNotFound);
    }

    #[tokio::test]
    async fn reset_links_are_sent_to_the_accounts_own_address() {
        let db = database().await;
        let manager = insecure_manager();
        let account = Account::new("alice@example.com".into());
        db.accounts().save(&account).await.unwrap();

        let link = manager.reset_password(&db, account.id).await.unwrap();
        assert_eq!(link.account, account.id);
        assert_eq!(link.email, "alice@example.com");
    }

    #[tokio::test]
    async fn an_unknown_link_is_an_invalid_link() {
        let db = database().await;
        let error = insecure_manager()
            .finish_password_registration(
                &db,
                Uuid::now_v7().into(),
                None,
                &Password::from("correct horse battery".to_string()),
            )
            .await
            .unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::RegistrationLinkInvalid);
    }

    #[tokio::test]
    async fn a_reset_link_needs_a_code_unless_registration_is_insecure() {
        let db = database().await;
        let account = Account::new("alice@example.com".into());
        db.accounts().save(&account).await.unwrap();

        for allow_insecure in [false, true] {
            let mut config = Config::default();
            config.registration.allow_insecure = allow_insecure;
            let manager = RegistrationManager::new(&config);

            let info = manager.reset_password(&db, account.id).await.unwrap();
            let link = load_link(&db, info.token).await.unwrap();

            assert_eq!(info.code.is_some(), !allow_insecure);
            assert_eq!(link.requires_code(), !allow_insecure);
        }
    }

    #[tokio::test]
    async fn no_password_is_set_when_password_accounts_are_disabled() {
        let db = database().await;
        let mut config = Config::default();
        config.registration.allow_insecure = true;
        config.registration.allow_password_accounts = false;
        let manager = RegistrationManager::new(&config);
        let email = "alice@example.com";
        let link = manager.new_account(&db, email).await.unwrap();

        let error = manager
            .finish_password_registration(
                &db,
                link.token,
                None,
                &Password::from("a-good-password".to_string()),
            )
            .await
            .unwrap_err();

        assert_eq!(kind(&error), AuthErrorKind::PasswordsDisabled);
        assert!(!db.accounts().email_exists(email).await.unwrap());
        assert!(
            load_link(&db, link.token)
                .await
                .unwrap()
                .is_valid(Timestamp::now())
        );
    }

    #[tokio::test]
    async fn a_short_password_is_refused_and_does_not_spend_the_link() {
        let db = database().await;
        let manager = insecure_manager();
        let link = manager.new_account(&db, "alice@example.com").await.unwrap();
        let finish = async |password: &str| {
            let password = Password::from(password.to_string());
            manager
                .finish_password_registration(&db, link.token, None, &password)
                .await
        };

        // Eleven characters, though more bytes.
        let error = finish("ééééééééééé").await.unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::PasswordTooShort);
        finish("twelve chars").await.unwrap();
    }
}
