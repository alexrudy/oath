//! Passkey authentication using WebAuthn

use crate::auth::registration::{CodeGuesses, completed, guess_code, link_unusable, load_link};
use crate::config::Config;
use crate::db::Database;
use crate::error::{AuthError, AuthErrorKind, CeremonyType, Error, Result};
use crate::models::AccountId;
use crate::models::RegistrationToken;
use crate::models::registration::RegistrationMode;
use crate::models::{Account, RegistrationLink};
use crate::passwords::{Passcode, PasswordError};
use webauthn_rs::prelude::*;
use webauthn_rs_proto::ResidentKeyRequirement;

/// What using `link` on the passkey path does to the account: the new account
/// with this passkey, or the existing account with the passkey added.
fn account_with_passkey(
    link: &RegistrationLink,
    existing: Option<Account>,
    passkey: Passkey,
    name: String,
) -> Result<Account> {
    let missing_account = |account_id: AccountId| {
        AuthError::builder(AuthErrorKind::AccountNotFound)
            .account_id(account_id)
            .ceremony_type(CeremonyType::Registration)
            .context("account not found for passkey addition")
            .build()
    };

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
        RegistrationMode::AddPasskey {
            account: account_id,
        }
        | RegistrationMode::ResetPasskey {
            account: account_id,
            ..
        } => {
            // The link names the account it was issued for. If that account has
            // since been deleted and re-registered under the same email, the
            // link must not add a passkey to the new owner's account.
            existing
                .filter(|account| account.id == *account_id)
                .ok_or_else(|| missing_account(*account_id))?
        }
        RegistrationMode::ResetPassword { account, .. }
        | RegistrationMode::SetPassword { account } => {
            tracing::warn!(account_id = %account, "Password link used on passkey path");
            return Err(AuthError::builder(AuthErrorKind::RegistrationLinkInvalid)
                .account_id(*account)
                .ceremony_type(CeremonyType::Registration)
                .context("link not valid for passkey addition")
                .build()
                .into());
        }
    };
    account.add_passkey(passkey, name);
    Ok(account)
}

/// An existing account a link is for. Errors if the account is gone.
async fn existing_account(db: &Database, account_id: AccountId) -> Result<Account> {
    db.accounts().get_by_id(account_id).await?.ok_or_else(|| {
        AuthError::builder(AuthErrorKind::AccountNotFound)
            .account_id(account_id)
            .ceremony_type(CeremonyType::Registration)
            .context("account not found to register a passkey")
            .build()
            .into()
    })
}

/// Manages WebAuthn passkey registration and authentication
#[derive(Debug)]
pub struct PasskeyManager {
    webauthn: Webauthn,
    code_guesses: CodeGuesses,
}

/// The error for a link that needs a registration code when the request has none.
fn missing_code() -> Error {
    AuthError::builder(AuthErrorKind::InvalidCredentials)
        .ceremony_type(CeremonyType::Registration)
        .context("registration code required")
        .build()
        .into()
}

impl PasskeyManager {
    /// Create a new passkey manager. `code_guesses` is the count which password registration
    /// keeps, so that a guesser gets no more by using both.
    pub fn new(config: &Config, code_guesses: CodeGuesses) -> Result<Self> {
        let rp_id = config.webauthn.rp_id.clone();
        let rp_origin = Url::parse(&config.webauthn.origin)
            .map_err(|e| Error::config(format!("Invalid WebAuthn origin: {}", e)))?;

        let builder = WebauthnBuilder::new(&rp_id, &rp_origin)
            .map_err(|e| Error::config(format!("Failed to create WebAuthn builder: {}", e)))?;

        let webauthn = builder
            .rp_name(&config.webauthn.rp_name)
            .build()
            .map_err(|e| Error::config(format!("Failed to build WebAuthn: {}", e)))?;

        Ok(Self {
            webauthn,
            code_guesses,
        })
    }

    /// Start passkey registration ceremony
    ///
    /// Validates the registration link and temporary password, then initiates
    /// the WebAuthn registration ceremony. Returns the id of the account the
    /// ceremony is for, which is also its WebAuthn user handle.
    #[tracing::instrument(skip_all)]
    pub async fn start_token_registration(
        &self,
        db: &Database,
        token: RegistrationToken,
        registration_code: Option<&Passcode>,
    ) -> Result<(AccountId, CreationChallengeResponse, PasskeyRegistration)> {
        tracing::debug!("Starting passkey registration");

        // Load registration link
        let link = load_link(db, token).await?;

        // Validate link
        if !link.is_valid(db.clock().now()) {
            let kind = if link.used {
                AuthErrorKind::RegistrationLinkUsed
            } else {
                AuthErrorKind::RegistrationLinkInvalid
            };
            return Err(AuthError::builder(kind)
                .account_id(link.account_id())
                .ceremony_type(CeremonyType::Registration)
                .context(if link.used {
                    "registration link already used"
                } else {
                    "registration link expired or invalid"
                })
                .build()
                .into());
        }

        // The WebAuthn user handle is the account id. The email is only the name
        // the authenticator shows, so it is looked up here for an existing
        // account.
        let account_id = link.account_id();
        let guess = guess_code(&self.code_guesses, &link)?;

        // The authenticator refuses to register while it holds one of these.
        let mut exclude = None;
        let user_name = match &link.registration {
            RegistrationMode::NewAccount {
                email, code_hash, ..
            } => {
                if let Some(code_hash) = code_hash {
                    code_hash
                        .verify_code(registration_code.ok_or_else(missing_code)?)
                        .await
                        .map_err(|err| match err {
                            PasswordError::Internal(msg) => crate::error::Error::internal(msg),
                            PasswordError::Invalid => {
                                AuthError::builder(AuthErrorKind::InvalidCredentials)
                                    .ceremony_type(CeremonyType::Registration)
                                    .account_id(account_id)
                                    .context("password verification failed")
                                    .build()
                                    .into()
                            }
                        })?;
                }

                // Check if account already exists
                if db.accounts().email_exists(email).await? {
                    return Err(Error::invalid_request("Account already exists"));
                }

                email.clone()
            }

            RegistrationMode::ResetPasskey { account, code_hash } => {
                code_hash
                    .verify_code(registration_code.ok_or_else(missing_code)?)
                    .await
                    .map_err(|err| match err {
                        PasswordError::Internal(msg) => crate::error::Error::internal(msg),
                        PasswordError::Invalid => {
                            AuthError::builder(AuthErrorKind::InvalidCredentials)
                                .ceremony_type(CeremonyType::Registration)
                                .account_id(*account)
                                .context("password verification failed")
                                .build()
                                .into()
                        }
                    })?;

                existing_account(db, *account).await?.email
            }
            RegistrationMode::AddPasskey { account } => {
                let account = existing_account(db, *account).await?;
                // Not for a reset: that replaces the passkeys, so the same
                // authenticator may register again.
                let held = account.passkeys.iter();
                exclude = Some(held.map(|p| p.passkey.cred_id().clone()).collect());
                account.email
            }
            RegistrationMode::ResetPassword { account, .. }
            | RegistrationMode::SetPassword { account } => {
                return Err(AuthError::builder(AuthErrorKind::RegistrationLinkInvalid)
                    .account_id(*account)
                    .ceremony_type(CeremonyType::Registration)
                    .context("link not valid for passkey addition")
                    .build()
                    .into());
            }
        };

        if let Some(guess) = guess {
            guess.forgive();
        }

        // Start WebAuthn registration
        let (mut challenge, registration_state) = self.webauthn.start_passkey_registration(
            account_id.uuid(),
            &user_name,
            &user_name,
            exclude,
        )?;

        // Signing in with autofill, or with no email, needs a discoverable
        // passkey, which `webauthn-rs` asks authenticators not to make. Ask for
        // one, but accept the passkey of an authenticator which can't.
        if let Some(selection) = &mut challenge.public_key.authenticator_selection {
            selection.resident_key = Some(ResidentKeyRequirement::Preferred);
        }

        tracing::debug!(%account_id, "Registration challenge created");

        Ok((account_id, challenge, registration_state))
    }

    /// Finish passkey registration ceremony
    ///
    /// Verifies the credential from the browser and creates the account.
    #[tracing::instrument(skip_all)]
    pub async fn finish_token_registration(
        &self,
        db: &Database,
        token: RegistrationToken,
        reg: &RegisterPublicKeyCredential,
        state: PasskeyRegistration,
        name: &str,
    ) -> Result<Account> {
        tracing::debug!("Finishing passkey registration");

        // Read the link first, to reject a bad one before doing any slow work.
        let link = load_link(db, token).await?;
        if !link.is_valid(db.clock().now()) {
            return Err(link_unusable(&link));
        }

        // Verify the credential, before the database is locked.
        let passkey = self.webauthn.finish_passkey_registration(reg, &state)?;
        let name = name.to_string();

        // Then the account is written and the link spent in one transaction, so
        // a failure cannot leave one without the other, and a link used twice
        // at once completes only once.
        let account = completed(
            db.registration_links()
                .complete(token, move |link, existing| {
                    account_with_passkey(link, existing, passkey, name)
                })
                .await?,
        )?;

        tracing::info!(account_id = %account.id, "Passkey set for account");

        Ok(account)
    }

    /// Start passkey authentication ceremony
    ///
    /// Initiates WebAuthn authentication for the account with this email: the
    /// email is only how a person says who they are. Returns the id of the
    /// account, which the rest of the ceremony uses.
    #[tracing::instrument(skip_all)]
    pub async fn start_authentication(
        &self,
        db: &Database,
        email: &str,
    ) -> Result<(AccountId, RequestChallengeResponse, PasskeyAuthentication)> {
        tracing::debug!("Starting passkey authentication");

        // Load account
        let account: Account = db.accounts().get_by_email(email).await?.ok_or_else(|| {
            AuthError::builder(AuthErrorKind::AccountNotFound)
                .email(email)
                .ceremony_type(CeremonyType::Authentication)
                .context("account not found for authentication")
                .build()
        })?;

        // Check if account is active
        if !account.is_active() {
            return Err(AuthError::builder(AuthErrorKind::InvalidCredentials)
                .account_id(account.id)
                .ceremony_type(CeremonyType::Authentication)
                .context("account is disabled")
                .build()
                .into());
        }

        // Get passkeys for authentication
        let passkeys = account.passkeys();

        if passkeys.is_empty() {
            return Err(Error::invalid_request("Account has no registered passkeys"));
        }

        // Start WebAuthn authentication
        let (challenge, auth_state) = self.webauthn.start_passkey_authentication(&passkeys)?;

        tracing::debug!(account_id = %account.id, "Authentication challenge created");

        Ok((account.id, challenge, auth_state))
    }

    /// Start a passkey authentication ceremony that does not know the account.
    ///
    /// The browser offers the passkeys it holds for this site, and the one the
    /// person picks says which account is signing in.
    #[tracing::instrument(skip_all)]
    pub fn start_discoverable_authentication(
        &self,
    ) -> Result<(RequestChallengeResponse, DiscoverableAuthentication)> {
        Ok(self.webauthn.start_discoverable_authentication()?)
    }

    /// Finish a discoverable authentication ceremony.
    ///
    /// The credential names the account it belongs to. That account must exist,
    /// be active and hold the credential, or the ceremony fails.
    #[tracing::instrument(skip_all)]
    pub async fn finish_discoverable_authentication(
        &self,
        db: &Database,
        auth: &PublicKeyCredential,
        state: DiscoverableAuthentication,
    ) -> Result<Account> {
        let invalid = |context: &'static str, account_id: Option<AccountId>| {
            let mut error = AuthError::builder(AuthErrorKind::InvalidCredentials);
            if let Some(account_id) = account_id {
                error = error.account_id(account_id);
            }
            Error::from(
                error
                    .ceremony_type(CeremonyType::Authentication)
                    .context(context)
                    .build(),
            )
        };

        let (user_id, credential_id) = self
            .webauthn
            .identify_discoverable_authentication(auth)
            .map_err(|_| invalid("credential does not name an account", None))?;
        let account_id = AccountId::new(user_id);

        let account = db
            .accounts()
            .get_by_id(account_id)
            .await?
            .ok_or_else(|| invalid("account not found for passkey", Some(account_id)))?;
        if !account.is_active() {
            return Err(invalid("account is disabled", Some(account_id)));
        }
        let passkey = account
            .passkeys
            .iter()
            .find(|stored| stored.passkey.cred_id().as_slice() == credential_id)
            .map(|stored| &stored.passkey)
            .ok_or_else(|| invalid("passkey not registered to account", Some(account_id)))?;

        let auth_result = self
            .webauthn
            .finish_discoverable_authentication_v2(auth, state, passkey)?;

        let account = self
            .record_authentication(db, account_id, &auth_result)
            .await?;
        tracing::info!(%account_id, "Discoverable authentication successful");
        Ok(account)
    }

    /// Store the passkey's new counter, if it changed, and return the account.
    async fn record_authentication(
        &self,
        db: &Database,
        account_id: AccountId,
        auth_result: &AuthenticationResult,
    ) -> Result<Account> {
        let account = if auth_result.needs_update() {
            // Update the passkey counter on the stored account itself, so a
            // concurrent change to the account is not overwritten.
            db.accounts()
                .update(account_id, |account| {
                    account.update_passkey(auth_result)?;
                    Ok::<_, Error>(account.clone())
                })
                .await?
        } else {
            db.accounts().get_by_id(account_id).await?
        };
        account.ok_or_else(|| {
            AuthError::builder(AuthErrorKind::AccountNotFound)
                .account_id(account_id)
                .ceremony_type(CeremonyType::Authentication)
                .context("account not found for authentication completion")
                .build()
                .into()
        })
    }

    /// Finish passkey authentication ceremony
    ///
    /// Verifies the authentication assertion and updates the account.
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn finish_authentication(
        &self,
        db: &Database,
        account_id: AccountId,
        auth: &PublicKeyCredential,
        state: PasskeyAuthentication,
    ) -> Result<Account> {
        tracing::debug!(%account_id, "Finishing passkey authentication");

        // Verify the authentication
        let auth_result = self.webauthn.finish_passkey_authentication(auth, &state)?;
        let account = self
            .record_authentication(db, account_id, &auth_result)
            .await?;

        tracing::info!(%account_id, "Authentication successful");

        Ok(account)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::guesses::GuessLimiter;
    use crate::passwords::{GenerateSecret as _, HashSecret as _};
    use jiff::Timestamp;

    #[test]
    fn test_passkey_manager_creation() {
        let config = Config::default();
        let manager = PasskeyManager::new(&config, GuessLimiter::new(0, TTL));
        assert!(manager.is_ok());
    }

    const TTL: std::time::Duration = std::time::Duration::from_secs(3600);

    fn kind(error: &Error) -> AuthErrorKind {
        match error {
            Error::Auth(error) => error.kind(),
            other => panic!("expected an auth error, got {other}"),
        }
    }

    #[test]
    fn a_new_account_link_creates_an_account_with_the_passkey() {
        let link =
            RegistrationLink::new_insecure("Alice@Example.com".into(), TTL, Timestamp::now());

        let account = account_with_passkey(
            &link,
            None,
            crate::db::testing::passkey(b"laptop-key"),
            "laptop".into(),
        )
        .unwrap();
        assert_eq!(account.email, "alice@example.com");
        assert_eq!(account.id, link.account_id());
        assert_eq!(account.passkeys.len(), 1);
        assert_eq!(account.passkeys[0].name, "laptop");
    }

    #[tokio::test]
    async fn an_administrators_link_creates_an_administrator() {
        let hash = Passcode::generate().hash().await.unwrap();
        let link = RegistrationLink::new_admin_account(
            "root@example.com".into(),
            hash,
            TTL,
            Timestamp::now(),
        );

        let account = account_with_passkey(
            &link,
            None,
            crate::db::testing::passkey(b"laptop-key"),
            "laptop".into(),
        )
        .unwrap();

        assert!(account.admin);
    }

    #[test]
    fn a_new_account_link_refuses_an_existing_account() {
        let link =
            RegistrationLink::new_insecure("alice@example.com".into(), TTL, Timestamp::now());
        let existing = Account::new("alice@example.com".into());

        let error = account_with_passkey(
            &link,
            Some(existing),
            crate::db::testing::passkey(b"laptop-key"),
            "laptop".into(),
        )
        .unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::RegistrationLinkInvalid);
    }

    #[tokio::test]
    async fn add_and_reset_links_add_a_passkey_to_the_account_they_were_issued_for() {
        let account = Account::new("alice@example.com".into());
        let links = [
            RegistrationLink::add_passkey(account.id, TTL, Timestamp::now()),
            RegistrationLink::reset_passkey(
                account.id,
                Passcode::generate().hash().await.unwrap(),
                TTL,
                Timestamp::now(),
            ),
        ];

        for link in links {
            let updated = account_with_passkey(
                &link,
                Some(account.clone()),
                crate::db::testing::passkey(b"new-key--"),
                "new".into(),
            )
            .unwrap();
            assert_eq!(updated.id, account.id);
            assert_eq!(updated.passkeys.len(), 1);
        }
    }

    #[test]
    fn a_passkey_link_does_not_apply_to_a_different_account_with_the_same_email() {
        let old_owner = Account::new("alice@example.com".into());
        let link = RegistrationLink::add_passkey(old_owner.id, TTL, Timestamp::now());

        // The account was deleted and registered again: new id, same email.
        let new_owner = Account::new("alice@example.com".into());
        for existing in [Some(new_owner), None] {
            let error = account_with_passkey(
                &link,
                existing,
                crate::db::testing::passkey(b"new-key--"),
                "new".into(),
            )
            .unwrap_err();
            assert_eq!(kind(&error), AuthErrorKind::AccountNotFound);
        }
    }

    #[test]
    fn a_password_reset_link_does_not_work_on_the_passkey_path() {
        let link =
            RegistrationLink::reset_password(AccountId::generate(), None, TTL, Timestamp::now());

        let error = account_with_passkey(
            &link,
            None,
            crate::db::testing::passkey(b"new-key--"),
            "new".into(),
        )
        .unwrap_err();
        assert_eq!(kind(&error), AuthErrorKind::RegistrationLinkInvalid);
    }

    #[tokio::test]
    async fn test_start_registration_invalid_link() {
        let config = Config::default();
        let manager = PasskeyManager::new(&config, GuessLimiter::new(0, TTL)).unwrap();
        let db = Database::in_memory().await.unwrap();
        db.migrate().await.unwrap();

        let result = manager
            .start_token_registration(&db, Uuid::now_v7().into(), Some(&Passcode::generate()))
            .await;

        // Should fail because registration link doesn't exist
        assert!(result.is_err());
    }
}
