//! An issuer's keys, held and fetched again as they are needed.
//!
//! [`KeyCache`] decides how keys are fetched again, not when: a caller asks for
//! [keys no older than some age](KeyCache::keys_within), or, after a token failed to verify,
//! for [keys newer than the ones it tried](KeyCache::newer_than). Either way one caller
//! fetches at a time, attempts are a cooldown apart, and a fetch that fails or returns an
//! empty set leaves the held keys in place.

use std::{
    fmt,
    sync::{Arc, PoisonError, RwLock},
    time::{Duration, Instant},
};

use jaws::key::{JwkSet, PublicWebKey};
use tokio::sync::Mutex;

/// The shortest time between two attempts to fetch, unless another is set.
const COOLDOWN: Duration = Duration::from_secs(30);

/// A shared key set.
pub type Keys = Arc<JwkSet<PublicWebKey>>;

/// There are no keys to give: none are held, and none could be fetched.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Unavailable(String);

#[derive(Debug, Default)]
struct State {
    keys: Option<Keys>,
    /// When `keys` were fetched or given.
    fetched: Option<Instant>,
    /// When the last fetch started, successful or not.
    attempted: Option<Instant>,
}

/// The keys of one issuer.
pub struct KeyCache {
    /// Says whose keys these are, in logs.
    name: String,
    cooldown: Duration,
    /// Never held across an await.
    state: RwLock<State>,
    /// Held while fetching, so a burst of callers makes one fetch and not many.
    fetching: Mutex<()>,
}

impl fmt::Debug for KeyCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyCache")
            .field("name", &self.name)
            .field("keys", &self.current())
            .finish_non_exhaustive()
    }
}

impl KeyCache {
    /// An empty cache. `name` says whose keys it holds, in logs.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            cooldown: COOLDOWN,
            state: RwLock::default(),
            fetching: Mutex::new(()),
        }
    }

    /// Start with `keys`. This is not an attempt to fetch, so it starts no cooldown.
    pub fn with_keys(self, keys: JwkSet<PublicWebKey>) -> Self {
        {
            let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
            state.keys = Some(Arc::new(keys));
            state.fetched = Some(Instant::now());
        }
        self
    }

    /// Use another shortest time between attempts to fetch.
    pub fn set_cooldown(&mut self, cooldown: Duration) {
        self.cooldown = cooldown;
    }

    /// The keys held now. A fetch replaces the set, so a handle taken here keeps the keys it
    /// was taken with.
    pub fn current(&self) -> Option<Keys> {
        self.read(|state| state.keys.clone())
    }

    /// The keys, fetched first if none are held or they are `max_age` old.
    ///
    /// Old keys are returned as they are while they can't be replaced: during the cooldown,
    /// after a failed fetch, and while another caller is fetching.
    pub async fn keys_within<F, E>(&self, max_age: Duration, fetch: F) -> Result<Keys, Unavailable>
    where
        F: AsyncFnOnce() -> Result<Keys, E>,
        E: fmt::Display,
    {
        let fresh = || {
            self.read(|state| {
                state
                    .fetched
                    .is_some_and(|at| at.elapsed() < max_age)
                    .then(|| state.keys.clone())
                    .flatten()
            })
        };
        if let Some(keys) = fresh() {
            return Ok(keys);
        }

        let _fetching = match self.current() {
            // Old keys still work, so don't wait for whoever is already fetching.
            Some(keys) => match self.fetching.try_lock() {
                Ok(guard) => guard,
                Err(_) => return Ok(keys),
            },
            None => self.fetching.lock().await,
        };
        if let Some(keys) = fresh() {
            return Ok(keys);
        }

        let held = self.current();
        if self.cooling_down() {
            return held.ok_or_else(|| Unavailable("no keys".into()));
        }
        match (self.fetch(fetch).await, held) {
            (Ok(keys), _) => Ok(keys),
            (Err(_), Some(held)) => Ok(held),
            (Err(error), None) => Err(error),
        }
    }

    /// Keys other than `tried`, which did not verify a token: the issuer may have rotated.
    ///
    /// These are the held keys if they were replaced since `tried` was taken, and otherwise
    /// fetched ones. Returns `None` during the cooldown or if the fetch fails.
    pub async fn newer_than<F, E>(&self, tried: &Keys, fetch: F) -> Option<Keys>
    where
        F: AsyncFnOnce() -> Result<Keys, E>,
        E: fmt::Display,
    {
        let _fetching = self.fetching.lock().await;
        if let Some(held) = self.current()
            && !Arc::ptr_eq(&held, tried)
        {
            return Some(held);
        }
        if self.cooling_down() {
            return None;
        }
        self.fetch(fetch).await.ok()
    }

    fn read<T>(&self, read: impl FnOnce(&State) -> T) -> T {
        read(&self.state.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn cooling_down(&self) -> bool {
        self.read(|state| {
            state
                .attempted
                .is_some_and(|at| at.elapsed() < self.cooldown)
        })
    }

    /// Fetch and hold new keys. The caller holds `fetching`.
    async fn fetch<F, E>(&self, fetch: F) -> Result<Keys, Unavailable>
    where
        F: AsyncFnOnce() -> Result<Keys, E>,
        E: fmt::Display,
    {
        self.state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .attempted = Some(Instant::now());

        let result = match fetch().await {
            Ok(keys) if keys.is_empty() => Err(Unavailable("the key set is empty".into())),
            Ok(keys) => Ok(keys),
            Err(error) => Err(Unavailable(error.to_string())),
        };
        match &result {
            Ok(keys) => {
                let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
                state.keys = Some(keys.clone());
                state.fetched = Some(Instant::now());
            }
            Err(error) => {
                tracing::warn!(keys = %self.name, %error, "could not fetch the keys");
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    fn key_set() -> JwkSet<PublicWebKey> {
        serde_json::from_value(crate::tests::github_jwks()).unwrap()
    }

    /// Counts fetches, and returns a new set each time.
    #[derive(Default)]
    struct Source(AtomicUsize);

    impl Source {
        async fn fetch(&self) -> Result<Keys, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            Ok(Arc::new(key_set()))
        }

        fn fetches(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn a_burst_of_callers_makes_one_fetch() {
        let cache = KeyCache::new("test").with_keys(key_set());
        let source = Source::default();
        let tried = cache.current().unwrap();

        let (first, second) = tokio::join!(
            cache.newer_than(&tried, || source.fetch()),
            cache.newer_than(&tried, || source.fetch()),
        );

        assert!(Arc::ptr_eq(&first.unwrap(), &second.unwrap()));
        assert_eq!(source.fetches(), 1);
    }

    #[tokio::test]
    async fn attempts_are_a_cooldown_apart() {
        let mut cache = KeyCache::new("test").with_keys(key_set());
        cache.set_cooldown(HOUR);
        let source = Source::default();

        let tried = cache.current().unwrap();
        assert!(
            cache.newer_than(&tried, || source.fetch()).await.is_some(),
            "keys that were given start no cooldown"
        );

        let tried = cache.current().unwrap();
        assert!(cache.newer_than(&tried, || source.fetch()).await.is_none());
        assert_eq!(source.fetches(), 1);
    }

    #[tokio::test]
    async fn a_bad_fetch_keeps_the_held_keys() {
        let mut cache = KeyCache::new("test").with_keys(key_set());
        cache.set_cooldown(Duration::ZERO);
        let held = cache.current().unwrap();

        for bad in [Err("down".to_owned()), Ok(Keys::default())] {
            assert!(
                cache
                    .newer_than(&held, async || bad.clone())
                    .await
                    .is_none()
            );
            let kept = cache.keys_within(Duration::ZERO, async || bad).await;
            assert!(Arc::ptr_eq(&kept.unwrap(), &held));
        }
    }

    #[tokio::test]
    async fn an_empty_cache_is_unavailable_until_a_fetch_succeeds() {
        let mut cache = KeyCache::new("test");
        cache.set_cooldown(HOUR);
        let down = async || Err::<Keys, _>("down");

        let error = cache.keys_within(HOUR, down).await.unwrap_err();
        assert_eq!(error.to_string(), "down");
        // Within the cooldown the source is not asked.
        let source = Source::default();
        cache
            .keys_within(HOUR, || source.fetch())
            .await
            .unwrap_err();
        assert_eq!(source.fetches(), 0);

        cache.set_cooldown(Duration::ZERO);
        cache.keys_within(HOUR, || source.fetch()).await.unwrap();
        cache.keys_within(HOUR, || source.fetch()).await.unwrap();
        assert_eq!(source.fetches(), 1);
    }
}
