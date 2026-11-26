//! Application state management, holding configuration and session state.

use axum::extract::FromRef;
use cookie::Key;
use oath::server::OAuth2RouterConfig;

use crate::config::{ProvidersConfig, SessionsConfig};
use crate::store::{Sessions, StoreError, Stores, Users};
use crate::user::UserProfile;

/// The application state, holding configuration and session state.
#[derive(Debug, Clone)]
pub struct AppState<P = UserProfile> {
    /// The OAuth2 router configuration.
    pub oauth_router: OAuth2RouterConfig,

    /// The OAuth providers to sign in with.
    pub providers: ProvidersConfig,

    /// The cookie key used for session cookies.
    pub cookie_key: Key,

    /// The session store for managing user sessions.
    pub sessions_store: Sessions,

    /// Profiles (display names) of users who have signed in.
    pub users_store: Users<P>,
}

impl<P> AppState<P> {
    /// Creates a new `AppState`, opening the stores configured in
    /// `sessions.store`. Sessions expire after `sessions.ttl`.
    pub async fn new(
        mut router: OAuth2RouterConfig,
        providers: ProvidersConfig,
        sessions: SessionsConfig,
    ) -> Result<Self, StoreError> {
        let ttl = sessions
            .ttl
            .try_into()
            .map_err(|_| StoreError::NegativeTtl)?;
        router.session_ttl = ttl;
        let Stores {
            sessions: sessions_store,
            users: users_store,
        } = sessions.store.open(ttl).await?;
        Ok(Self {
            oauth_router: router,
            providers,
            cookie_key: sessions.key.into(),
            sessions_store,
            users_store,
        })
    }
}

impl<P> FromRef<AppState<P>> for Key {
    fn from_ref(input: &AppState<P>) -> Self {
        input.cookie_key.clone()
    }
}
