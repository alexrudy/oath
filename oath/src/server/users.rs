//! User-store abstraction for the `server` feature.

use std::{convert::Infallible, sync::Arc};

use dashmap::DashMap;
use serde::{Serialize, de::DeserializeOwned};

use super::registry::ProviderId;

/// Storage abstraction for persisted user records.
///
/// Records are keyed by `(provider, username)`: usernames (typically the
/// OIDC `sub`) are only unique per provider, so implementations must keep
/// each provider's users separate.
///
/// One concrete implementation ships with the crate
/// ([`crate::server::JsonFileUserStore`]). Apps with their own user
/// database implement this trait against their existing types.
#[async_trait::async_trait]
pub trait UserStore: Send + Sync + 'static {
    /// The user payload type. Serialized to / from the backing store.
    type Data: Serialize + DeserializeOwned + Send + Sync + 'static;
    /// The error type produced by store operations.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Load the record for `username` at `provider`. Returns `None` if
    /// absent.
    async fn get(
        &self,
        provider: &ProviderId,
        username: &str,
    ) -> Result<Option<Self::Data>, Self::Error>;

    /// Insert or replace the record for `username` at `provider`.
    async fn put(
        &self,
        provider: &ProviderId,
        username: &str,
        data: &Self::Data,
    ) -> Result<(), Self::Error>;
}

/// An in-memory [`UserStore`] of [`UserProfile`]s, keyed by
/// `(provider, username)`.
///
/// Like the session store, it's lost on restart; the two are in step, so
/// every live session has a profile. Cloning shares the same store.
#[derive(Debug, Clone)]
pub struct InMemoryUserStore<P> {
    users: Arc<DashMap<(ProviderId, String), P>>,
}

impl<P> Default for InMemoryUserStore<P> {
    fn default() -> Self {
        Self {
            users: Arc::new(DashMap::new()),
        }
    }
}

impl<P> InMemoryUserStore<P> {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait::async_trait]
impl<P> UserStore for InMemoryUserStore<P>
where
    P: Clone + Sync + Send + Serialize + DeserializeOwned + 'static,
{
    type Data = P;
    type Error = Infallible;

    async fn get(&self, provider: &ProviderId, username: &str) -> Result<Option<P>, Infallible> {
        Ok(self
            .users
            .get(&(provider.clone(), username.to_owned()))
            .map(|entry| entry.clone()))
    }

    async fn put(&self, provider: &ProviderId, username: &str, data: &P) -> Result<(), Infallible> {
        self.users
            .insert((provider.clone(), username.to_owned()), data.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct UserProfile {
        name: String,
    }

    fn google() -> ProviderId {
        ProviderId::new("google").unwrap()
    }

    #[tokio::test]
    async fn store_keeps_providers_apart() {
        let store = InMemoryUserStore::new();
        let okta = ProviderId::new("okta").unwrap();
        let profile = UserProfile {
            name: "Alice".into(),
        };

        store.put(&google(), "abc", &profile).await.unwrap();
        assert_eq!(store.get(&google(), "abc").await.unwrap(), Some(profile));
        assert!(store.get(&okta, "abc").await.unwrap().is_none());
    }
}
