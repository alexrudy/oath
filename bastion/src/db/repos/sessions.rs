use crate::models::AccountId;
use webauthn_rs::prelude::PasskeyRegistration;

use crate::db::entities::{AuthSessionRow, RegistrationSessionRow};
use crate::db::{Database, time};
use crate::error::Result;
use crate::models::{
    AuthenticationSession, AuthenticationState, RegistrationSession, RegistrationToken, SessionId,
};

/// In-flight WebAuthn ceremonies.
///
/// A ceremony's metadata and its WebAuthn state are stored together, so they are
/// written and deleted atomically. Registration ceremonies are keyed by the
/// token of the registration link they belong to; authentication ceremonies by
/// their own session id. Loading does not check expiry: that is the manager's
/// job.
#[derive(Debug, Clone, Copy)]
pub struct Sessions<'a> {
    database: &'a Database,
}

impl<'a> Sessions<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// Store a registration ceremony, replacing any earlier one for this token
    /// (a user who restarts the ceremony starts it afresh).
    pub async fn store_registration(
        &self,
        token: RegistrationToken,
        session: &RegistrationSession,
        state: &PasskeyRegistration,
    ) -> Result<()> {
        let mut db = self.database.handle();
        RegistrationSessionRow::upsert_by_token(token.reveal())
            .session_id(session.session_id.reveal())
            .account_id(session.account_id.uuid())
            .passkey_name(&session.passkey)
            .return_to(session.return_to.clone())
            .state(state.clone())
            .created_at(time::to_db(session.created_at))
            .expires_at(time::to_db(session.expires_at))
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// The registration ceremony for this token, if any.
    pub async fn load_registration(
        &self,
        token: RegistrationToken,
    ) -> Result<Option<(RegistrationSession, PasskeyRegistration)>> {
        let mut db = self.database.handle();
        let row = RegistrationSessionRow::filter_by_token(token.reveal())
            .first()
            .exec(&mut db)
            .await?;
        row.map(|row| {
            let session = RegistrationSession {
                session_id: row.session_id.into(),
                account_id: AccountId::new(row.account_id),
                created_at: time::from_db(row.created_at)?,
                expires_at: time::from_db(row.expires_at)?,
                passkey: row.passkey_name.clone(),
                return_to: row.return_to.clone(),
            };
            Ok((session, (*row.state).clone()))
        })
        .transpose()
    }

    /// Forget the registration ceremony for this token. Not an error if there
    /// is none.
    pub async fn delete_registration(&self, token: RegistrationToken) -> Result<()> {
        let mut db = self.database.handle();
        RegistrationSessionRow::filter_by_token(token.reveal())
            .delete()
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// Store an authentication ceremony, keyed by its session id.
    pub async fn store_authentication(
        &self,
        session: &AuthenticationSession,
        state: &AuthenticationState,
    ) -> Result<()> {
        let mut db = self.database.handle();
        AuthSessionRow::upsert_by_id(session.session_id.reveal())
            .account_id(session.account_id.map(|id| id.uuid()))
            .return_to(session.return_to.clone())
            .state(state.clone())
            .created_at(time::to_db(session.created_at))
            .expires_at(time::to_db(session.expires_at))
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// The authentication ceremony with this session id, if any.
    pub async fn load_authentication(
        &self,
        session_id: SessionId,
    ) -> Result<Option<(AuthenticationSession, AuthenticationState)>> {
        let mut db = self.database.handle();
        let row = AuthSessionRow::filter_by_id(session_id.reveal())
            .first()
            .exec(&mut db)
            .await?;
        row.map(|row| {
            let session = AuthenticationSession {
                session_id: row.id.into(),
                account_id: row.account_id.map(AccountId::new),
                created_at: time::from_db(row.created_at)?,
                expires_at: time::from_db(row.expires_at)?,
                return_to: row.return_to.clone(),
            };
            Ok((session, (*row.state).clone()))
        })
        .transpose()
    }

    /// Forget the authentication ceremony with this session id. Not an error if
    /// there is none.
    pub async fn delete_authentication(&self, session_id: SessionId) -> Result<()> {
        let mut db = self.database.handle();
        AuthSessionRow::filter_by_id(session_id.reveal())
            .delete()
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// Delete every ceremony of either kind that has expired.
    pub async fn delete_expired(&self) -> Result<()> {
        let now = time::to_db(self.database.clock().now());
        let mut db = self.database.handle();
        AuthSessionRow::filter(AuthSessionRow::fields().expires_at().lt(now))
            .delete()
            .exec(&mut db)
            .await?;
        RegistrationSessionRow::filter(RegistrationSessionRow::fields().expires_at().lt(now))
            .delete()
            .exec(&mut db)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use std::time::Duration;

    use super::*;
    use crate::db::testing::{passkey, webauthn};
    use uuid::Uuid;

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    fn registration_state() -> PasskeyRegistration {
        webauthn()
            .start_passkey_registration(Uuid::now_v7(), "alice@example.com", "alice", None)
            .unwrap()
            .1
    }

    fn authentication_state() -> AuthenticationState {
        AuthenticationState::Account(
            webauthn()
                .start_passkey_authentication(&[passkey(b"credential")])
                .unwrap()
                .1,
        )
    }

    fn discoverable_state() -> AuthenticationState {
        AuthenticationState::Discoverable(webauthn().start_discoverable_authentication().unwrap().1)
    }

    #[tokio::test]
    async fn registration_ceremony_round_trips() {
        let database = database().await;
        let sessions = database.sessions();
        let token = RegistrationToken::generate();
        let state = registration_state();
        let account_id = AccountId::generate();
        let session = RegistrationSession::new(
            account_id,
            "laptop".into(),
            Duration::from_secs(600),
            Some("/account".into()),
            Timestamp::now(),
        );
        sessions
            .store_registration(token, &session, &state)
            .await
            .unwrap();

        let (loaded, loaded_state) = sessions.load_registration(token).await.unwrap().unwrap();
        assert_eq!(loaded.session_id, session.session_id);
        assert_eq!(loaded.account_id, account_id);
        assert_eq!(loaded.passkey, "laptop");
        assert_eq!(loaded.return_to.as_deref(), Some("/account"));
        assert_eq!(
            serde_json::to_value(&loaded_state).unwrap(),
            serde_json::to_value(&state).unwrap()
        );

        sessions.delete_registration(token).await.unwrap();
        assert!(sessions.load_registration(token).await.unwrap().is_none());
        // Deleting again is fine.
        sessions.delete_registration(token).await.unwrap();
    }

    #[tokio::test]
    async fn restarting_a_registration_replaces_it() {
        let database = database().await;
        let sessions = database.sessions();
        let token = RegistrationToken::generate();

        for name in ["first", "second"] {
            let session = RegistrationSession::new(
                AccountId::generate(),
                name.into(),
                Duration::from_secs(600),
                None,
                Timestamp::now(),
            );
            sessions
                .store_registration(token, &session, &registration_state())
                .await
                .unwrap();
        }

        let (loaded, _) = sessions.load_registration(token).await.unwrap().unwrap();
        assert_eq!(loaded.passkey, "second");
    }

    #[tokio::test]
    async fn authentication_ceremony_round_trips() {
        let database = database().await;
        let sessions = database.sessions();
        let state = authentication_state();
        let account_id = AccountId::generate();
        let session = AuthenticationSession::new(
            account_id,
            Duration::from_secs(600),
            None,
            Timestamp::now(),
        );
        sessions
            .store_authentication(&session, &state)
            .await
            .unwrap();

        let (loaded, loaded_state) = sessions
            .load_authentication(session.session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.account_id, Some(account_id));
        assert_eq!(loaded.return_to, None);
        assert_eq!(
            serde_json::to_value(&loaded_state).unwrap(),
            serde_json::to_value(&state).unwrap()
        );

        sessions
            .delete_authentication(session.session_id)
            .await
            .unwrap();
        assert!(
            sessions
                .load_authentication(session.session_id)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_discoverable_ceremony_round_trips_without_an_account() {
        let database = database().await;
        let sessions = database.sessions();
        let state = discoverable_state();
        let session = AuthenticationSession::new_discoverable(
            Duration::from_secs(600),
            Some("/next".into()),
            Timestamp::now(),
        );
        sessions
            .store_authentication(&session, &state)
            .await
            .unwrap();

        let (loaded, loaded_state) = sessions
            .load_authentication(session.session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.account_id, None);
        assert_eq!(loaded.return_to.as_deref(), Some("/next"));
        assert!(matches!(loaded_state, AuthenticationState::Discoverable(_)));
    }

    #[tokio::test]
    async fn delete_expired_sweeps_discoverable_ceremonies() {
        let database = database().await;
        let sessions = database.sessions();

        let mut stale = AuthenticationSession::new_discoverable(
            Duration::from_secs(600),
            None,
            Timestamp::now(),
        );
        stale.expires_at = stale.created_at - Duration::from_secs(60);
        let live = AuthenticationSession::new_discoverable(
            Duration::from_secs(600),
            None,
            Timestamp::now(),
        );
        for session in [&stale, &live] {
            sessions
                .store_authentication(session, &discoverable_state())
                .await
                .unwrap();
        }

        database.purge_expired().await.unwrap();

        assert!(
            sessions
                .load_authentication(stale.session_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            sessions
                .load_authentication(live.session_id)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn delete_expired_removes_both_kinds_and_keeps_live_ones() {
        let database = database().await;
        let sessions = database.sessions();

        let mut stale_auth = AuthenticationSession::new(
            AccountId::generate(),
            Duration::from_secs(600),
            None,
            Timestamp::now(),
        );
        stale_auth.expires_at = stale_auth.created_at - Duration::from_secs(60);
        let live_auth = AuthenticationSession::new(
            AccountId::generate(),
            Duration::from_secs(600),
            None,
            Timestamp::now(),
        );
        sessions
            .store_authentication(&stale_auth, &authentication_state())
            .await
            .unwrap();
        sessions
            .store_authentication(&live_auth, &authentication_state())
            .await
            .unwrap();

        let stale_token = RegistrationToken::generate();
        let live_token = RegistrationToken::generate();
        let mut stale_reg = RegistrationSession::new(
            AccountId::generate(),
            "k".into(),
            Duration::from_secs(600),
            None,
            Timestamp::now(),
        );
        stale_reg.expires_at = stale_reg.created_at - Duration::from_secs(60);
        let live_reg = RegistrationSession::new(
            AccountId::generate(),
            "k".into(),
            Duration::from_secs(600),
            None,
            Timestamp::now(),
        );
        sessions
            .store_registration(stale_token, &stale_reg, &registration_state())
            .await
            .unwrap();
        sessions
            .store_registration(live_token, &live_reg, &registration_state())
            .await
            .unwrap();

        sessions.delete_expired().await.unwrap();

        assert!(
            sessions
                .load_authentication(stale_auth.session_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            sessions
                .load_authentication(live_auth.session_id)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            sessions
                .load_registration(stale_token)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            sessions
                .load_registration(live_token)
                .await
                .unwrap()
                .is_some()
        );
    }
}
