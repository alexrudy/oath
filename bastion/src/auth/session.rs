//! Session management for WebAuthn ceremonies and user sessions

use crate::models::AccountId;
use crate::models::{RegistrationToken, SessionId};
use std::time::Duration;

use crate::config::Config;
use crate::db::Database;
use crate::error::{AuthError, AuthErrorKind, CeremonyType, Error, Result};
use crate::models::{AuthenticationSession, RegistrationSession};

use crate::models::AuthenticationState;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, PasskeyAuthentication, PasskeyRegistration,
};

/// Manages WebAuthn ceremony sessions and user sessions
#[derive(Debug)]
pub struct SessionManager {
    session_timeout: Duration,
}

impl SessionManager {
    /// Create a new session manager
    pub fn new(config: &Config) -> Self {
        Self {
            session_timeout: config.webauthn.session_timeout,
        }
    }

    /// Store registration ceremony state
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn store_registration_state(
        &self,
        db: &Database,
        token: RegistrationToken,
        account_id: AccountId,
        passkey: String,
        return_to: Option<String>,
        state: &PasskeyRegistration,
    ) -> Result<RegistrationSession> {
        tracing::debug!("Storing registration state");

        let session = RegistrationSession::new(
            account_id,
            passkey,
            self.session_timeout,
            return_to,
            db.clock().now(),
        );
        db.sessions()
            .store_registration(token, &session, state)
            .await?;

        Ok(session)
    }

    /// Load registration ceremony state
    #[tracing::instrument(skip_all)]
    pub async fn load_registration_state(
        &self,
        db: &Database,
        token: RegistrationToken,
    ) -> Result<(RegistrationSession, PasskeyRegistration)> {
        tracing::debug!("Loading registration state");

        let (session, state) = db
            .sessions()
            .load_registration(token)
            .await?
            .ok_or_else(|| {
                Error::from(
                    AuthError::builder(AuthErrorKind::SessionExpired)
                        .ceremony_type(CeremonyType::Registration)
                        .context("registration session not found (expired or never started)")
                        .build(),
                )
            })?;

        // Check expiration
        if session.is_expired(db.clock().now()) {
            db.sessions().delete_registration(token).await?;
            return Err(AuthError::builder(AuthErrorKind::SessionExpired)
                .account_id(session.account_id)
                .ceremony_type(CeremonyType::Registration)
                .context("registration session expired")
                .build()
                .into());
        }

        Ok((session, state))
    }

    /// Delete registration ceremony state
    #[tracing::instrument(skip_all)]
    pub async fn delete_registration_state(
        &self,
        db: &Database,
        token: RegistrationToken,
    ) -> Result<()> {
        tracing::debug!("Deleting registration state");

        Ok(db.sessions().delete_registration(token).await?)
    }

    /// Store authentication ceremony state
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn store_authentication_state(
        &self,
        db: &Database,
        account_id: AccountId,
        return_to: Option<String>,
        state: &PasskeyAuthentication,
    ) -> Result<AuthenticationSession> {
        tracing::debug!("Storing authentication state");

        let session = AuthenticationSession::new(
            account_id,
            self.session_timeout,
            return_to,
            db.clock().now(),
        );
        db.sessions()
            .store_authentication(&session, &AuthenticationState::Account(state.clone()))
            .await?;

        Ok(session)
    }

    /// Store the state of a ceremony that does not know the account yet. It
    /// expires, and is swept, like any other authentication ceremony.
    #[tracing::instrument(skip_all)]
    pub async fn store_discoverable_state(
        &self,
        db: &Database,
        return_to: Option<String>,
        state: &DiscoverableAuthentication,
    ) -> Result<AuthenticationSession> {
        tracing::debug!("Storing discoverable authentication state");

        let session = AuthenticationSession::new_discoverable(
            self.session_timeout,
            return_to,
            db.clock().now(),
        );
        db.sessions()
            .store_authentication(&session, &AuthenticationState::Discoverable(state.clone()))
            .await?;

        Ok(session)
    }

    /// Load authentication ceremony state
    #[tracing::instrument(skip_all)]
    pub async fn load_authentication_state(
        &self,
        db: &Database,
        session_id: SessionId,
    ) -> Result<(AuthenticationSession, AuthenticationState)> {
        tracing::debug!("Loading authentication state");

        let (session, state) = db
            .sessions()
            .load_authentication(session_id)
            .await?
            .ok_or_else(|| {
                Error::from(
                    AuthError::builder(AuthErrorKind::SessionExpired)
                        .ceremony_type(CeremonyType::Authentication)
                        .context("authentication session not found (expired or never started)")
                        .build(),
                )
            })?;

        // Check expiration
        if session.is_expired(db.clock().now()) {
            db.sessions().delete_authentication(session_id).await?;
            let mut error = AuthError::builder(AuthErrorKind::SessionExpired);
            if let Some(account_id) = session.account_id {
                error = error.account_id(account_id);
            }
            return Err(error
                .ceremony_type(CeremonyType::Authentication)
                .context("authentication session expired")
                .build()
                .into());
        }

        Ok((session, state))
    }

    /// Delete authentication ceremony state
    #[tracing::instrument(skip_all)]
    pub async fn delete_authentication_state(
        &self,
        db: &Database,
        session_id: SessionId,
    ) -> Result<()> {
        tracing::debug!("Deleting authentication state");

        Ok(db.sessions().delete_authentication(session_id).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::db::testing::{passkey, webauthn};
    use jiff::Timestamp;
    use uuid::Uuid;

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    #[test]
    fn test_session_manager_creation() {
        let config = Config::default();
        let _manager = SessionManager::new(&config);
    }

    #[tokio::test]
    async fn test_session_not_found() {
        let config = Config::default();
        let manager = SessionManager::new(&config);
        let db = database().await;

        let result = manager
            .load_authentication_state(&db, Uuid::now_v7().into())
            .await;

        assert!(result.is_err());

        let result = manager
            .load_registration_state(&db, Uuid::now_v7().into())
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_authentication_state_round_trip_and_delete() {
        let manager = SessionManager::new(&Config::default());
        let db = database().await;
        let (_, state) = webauthn()
            .start_passkey_authentication(&[passkey(b"credential")])
            .unwrap();

        let account_id = AccountId::generate();
        let session = manager
            .store_authentication_state(&db, account_id, Some("/next".into()), &state)
            .await
            .unwrap();

        let (loaded, _) = manager
            .load_authentication_state(&db, session.session_id)
            .await
            .unwrap();
        assert_eq!(loaded.account_id, Some(account_id));
        assert_eq!(loaded.return_to.as_deref(), Some("/next"));

        manager
            .delete_authentication_state(&db, session.session_id)
            .await
            .unwrap();
        assert!(
            manager
                .load_authentication_state(&db, session.session_id)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_expired_sessions_are_rejected_and_swept() {
        let config = Config::default();
        let manager = SessionManager::new(&config);
        let db = database().await;
        let (_, state) = webauthn()
            .start_passkey_authentication(&[passkey(b"credential")])
            .unwrap();

        let mut expired = AuthenticationSession::new(
            AccountId::generate(),
            Duration::from_secs(60),
            None,
            Timestamp::now(),
        );
        expired.expires_at = expired.created_at - Duration::from_secs(1);
        db.sessions()
            .store_authentication(&expired, &AuthenticationState::Account(state.clone()))
            .await
            .unwrap();

        // Loading an expired session fails with a session-expired error...
        let error = manager
            .load_authentication_state(&db, expired.session_id)
            .await
            .unwrap_err();
        assert!(
            error.to_string().to_lowercase().contains("expired"),
            "{error}"
        );

        // ...and removes it.
        assert!(
            db.sessions()
                .load_authentication(expired.session_id)
                .await
                .unwrap()
                .is_none()
        );

        // Sweeping removes expired sessions that nobody loaded.
        let mut also_expired = AuthenticationSession::new(
            AccountId::generate(),
            Duration::from_secs(60),
            None,
            Timestamp::now(),
        );
        also_expired.expires_at = also_expired.created_at - Duration::from_secs(1);
        db.sessions()
            .store_authentication(&also_expired, &AuthenticationState::Account(state.clone()))
            .await
            .unwrap();
        db.purge_expired().await.unwrap();
        assert!(
            db.sessions()
                .load_authentication(also_expired.session_id)
                .await
                .unwrap()
                .is_none()
        );
    }
}
