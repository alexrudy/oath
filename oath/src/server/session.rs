//! Signed-in sessions.
//!
//! [`SessionData`] is the per-session payload: the authenticated user's
//! identity. [`SessionStore`] abstracts the backing store;
//! [`InMemorySessionStore`] is the bundled default.

use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dashmap::DashMap;
use rand::TryRng as _;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};

use super::registry::ProviderId;

/// A signed-in session, which the `session` cookie points to.
///
/// A login which is still at the provider is not a session: the browser carries it in the
/// `preauth` cookie, and the store never sees it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SessionData {
    /// Authenticated session pointing to a stored user.
    Authenticated {
        /// Provider that authenticated the user. Data persisted before providers were
        /// tracked gets [`ProviderId::default`].
        #[serde(default)]
        provider: ProviderId,
        /// The persistent user identifier (typically the OIDC `sub`).
        username: String,
    },
}

impl SessionData {
    /// The provider this session belongs to.
    pub fn provider(&self) -> &ProviderId {
        let Self::Authenticated { provider, .. } = self;
        provider
    }
}

/// Opaque random identifier for a session.
///
/// Generated from 32 random bytes encoded as 43-character base64url
/// (no padding) — the same shape as [`crate::StateToken`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(String);

impl SessionId {
    /// Generate a fresh, high-entropy session id.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut bytes)
            .expect("SysRng must provide random bytes");
        Self(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Wrap an existing string. Use only when round-tripping through a
    /// signed cookie value the caller has already validated.
    pub fn from_string(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The underlying string representation.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Storage abstraction for session data.
///
/// Implementations must be safe for concurrent access from multiple
/// async tasks. The trait intentionally does not expose session expiry
/// or eviction policies — those are the implementation's concern.
#[async_trait::async_trait]
pub trait SessionStore: Send + Sync + 'static {
    /// The error type produced by store operations.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Persist a new session and return its fresh id.
    async fn create(&self, data: SessionData) -> Result<SessionId, Self::Error>;

    /// Load the session for `id`, or `None` if it's absent / expired.
    async fn get(&self, id: &SessionId) -> Result<Option<SessionData>, Self::Error>;

    /// Remove the session for `id`. Idempotent.
    async fn delete(&self, id: &SessionId) -> Result<(), Self::Error>;
}

/// How often [`InMemorySessionStore`] looks for expired sessions.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Entry {
    data: SessionData,
    expires_at: jiff::Timestamp,
}

/// Default in-process [`SessionStore`] keyed by [`SessionId`].
///
/// Entries past their TTL are treated as absent on `get`. `create` removes
/// them, at most once a minute.
///
/// For multi-instance deployments, swap in a Redis- or database-backed
/// store implementing [`SessionStore`].
#[derive(Debug, Clone)]
pub struct InMemorySessionStore {
    sessions: Arc<DashMap<SessionId, Entry>>,
    next_sweep: Arc<Mutex<jiff::Timestamp>>,
    ttl: Duration,
}

impl Default for InMemorySessionStore {
    fn default() -> Self {
        Self::new(Duration::from_secs(60 * 60 * 24 * 30))
    }
}

impl InMemorySessionStore {
    /// Create a new in-memory store. Sessions expire after `ttl`.
    pub fn new(ttl: Duration) -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
            next_sweep: Arc::new(Mutex::new(jiff::Timestamp::now() + SWEEP_INTERVAL)),
            ttl,
        }
    }

    fn insert(&self, data: SessionData, now: jiff::Timestamp) -> SessionId {
        if self.sweep_is_due(now) {
            self.sessions.retain(|_, entry| entry.expires_at >= now);
        }
        let id = SessionId::generate();
        let entry = Entry {
            data,
            expires_at: now + self.ttl,
        };
        self.sessions.insert(id.clone(), entry);
        id
    }

    /// Whether it is time to remove expired sessions. Only one caller per interval gets
    /// `true`.
    fn sweep_is_due(&self, now: jiff::Timestamp) -> bool {
        let mut next = self
            .next_sweep
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let due = now >= *next;
        if due {
            *next = now + SWEEP_INTERVAL;
        }
        due
    }
}

#[async_trait::async_trait]
impl SessionStore for InMemorySessionStore {
    type Error = Infallible;

    async fn create(&self, data: SessionData) -> Result<SessionId, Self::Error> {
        Ok(self.insert(data, jiff::Timestamp::now()))
    }

    async fn get(&self, id: &SessionId) -> Result<Option<SessionData>, Self::Error> {
        let now = jiff::Timestamp::now();
        // Lazy eviction: drop expired entries when we see them.
        if let Some(entry) = self.sessions.get(id) {
            if entry.expires_at < now {
                drop(entry);
                self.sessions.remove(id);
                return Ok(None);
            }
            return Ok(Some(entry.data.clone()));
        }
        Ok(None)
    }

    async fn delete(&self, id: &SessionId) -> Result<(), Self::Error> {
        self.sessions.remove(id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_id_generate_is_43_chars() {
        let id = SessionId::generate();
        assert_eq!(id.as_str().len(), 43);
    }

    #[test]
    fn session_id_pairs_are_distinct() {
        let a = SessionId::generate();
        let b = SessionId::generate();
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn in_memory_round_trip() {
        let store = InMemorySessionStore::default();
        let provider = ProviderId::new("google").unwrap();
        let data = SessionData::Authenticated {
            provider: provider.clone(),
            username: "alice".into(),
        };
        let id = store.create(data.clone()).await.unwrap();
        let loaded = store.get(&id).await.unwrap().unwrap();
        let SessionData::Authenticated {
            provider: loaded_provider,
            username,
        } = loaded;
        assert_eq!(username, "alice");
        assert_eq!(loaded_provider, provider);
        store.delete(&id).await.unwrap();
        assert!(store.get(&id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn in_memory_expires_after_ttl() {
        let store = InMemorySessionStore::new(Duration::from_millis(0));
        let id = store
            .create(SessionData::Authenticated {
                provider: ProviderId::default(),
                username: "alice".into(),
            })
            .await
            .unwrap();
        // Any subsequent get sees a stale entry and returns None.
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(store.get(&id).await.unwrap().is_none());
    }

    #[test]
    fn in_memory_forgets_expired_sessions_nobody_asks_for() {
        let store = InMemorySessionStore::new(Duration::from_secs(90));
        let alice = || SessionData::Authenticated {
            provider: ProviderId::default(),
            username: "alice".into(),
        };
        let start = jiff::Timestamp::now();
        store.insert(alice(), start);
        let current = store.insert(alice(), start + Duration::from_secs(61));
        assert_eq!(store.sessions.len(), 2, "neither has expired");

        store.insert(alice(), start + Duration::from_secs(125));
        assert_eq!(store.sessions.len(), 2, "the first has expired");
        assert!(store.sessions.contains_key(&current));
    }

    #[test]
    fn session_data_without_provider_uses_default() {
        let data: SessionData =
            serde_json::from_str(r#"{"kind":"authenticated","username":"alice"}"#).unwrap();
        assert_eq!(data.provider(), &ProviderId::default());
    }

    #[test]
    fn session_data_round_trips_provider() {
        let data = SessionData::Authenticated {
            provider: ProviderId::new("okta").unwrap(),
            username: "alice".into(),
        };
        let json = serde_json::to_string(&data).unwrap();
        let back: SessionData = serde_json::from_str(&json).unwrap();
        assert_eq!(back.provider().as_str(), "okta");
    }
}
