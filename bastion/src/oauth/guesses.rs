//! A limit on wrong guesses of a device's user code (RFC 8628 section 5.1).
//!
//! A user code is short enough to type, so it can be guessed. Only a signed-in person gets to
//! try one, and each account may miss only a few times in a while. The count is kept in
//! memory, per account: a restart forgives the misses, which costs an attacker nothing they
//! would not get by waiting out the window.
//!
//! A right guess does not forgive the misses. Otherwise a guesser could interleave a code
//! of their own, and never be stopped.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::models::AccountId;

/// Entries kept before the ones which have run out are cleared.
const PRUNE_AT: usize = 1024;

#[derive(Debug, Clone)]
pub struct GuessLimiter {
    limit: u32,
    window: Duration,
    misses: Arc<Mutex<HashMap<AccountId, Misses>>>,
}

#[derive(Debug, Clone, Copy)]
struct Misses {
    since: Instant,
    count: u32,
}

impl GuessLimiter {
    /// Allow `limit` misses in each `window`, starting from an account's first miss.
    pub fn new(limit: u32, window: Duration) -> Self {
        Self {
            limit,
            window,
            misses: Arc::default(),
        }
    }

    /// Whether the account has missed too often to be let try again.
    pub fn is_locked(&self, account: AccountId) -> bool {
        self.is_locked_at(account, Instant::now())
    }

    /// Count a wrong guess.
    pub fn record_miss(&self, account: AccountId) {
        self.record_miss_at(account, Instant::now());
    }

    fn is_locked_at(&self, account: AccountId, now: Instant) -> bool {
        let misses = self.misses.lock().expect("guess limiter lock");
        misses.get(&account).is_some_and(|m| {
            self.limit > 0 && now.duration_since(m.since) < self.window && m.count >= self.limit
        })
    }

    fn record_miss_at(&self, account: AccountId, now: Instant) {
        let mut misses = self.misses.lock().expect("guess limiter lock");
        if misses.len() >= PRUNE_AT {
            misses.retain(|_, m| now.duration_since(m.since) < self.window);
        }
        let entry = misses.entry(account).or_insert(Misses {
            since: now,
            count: 0,
        });
        if now.duration_since(entry.since) >= self.window {
            *entry = Misses {
                since: now,
                count: 0,
            };
        }
        entry.count += 1;
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    const WINDOW: Duration = Duration::from_secs(600);

    fn account(n: u128) -> AccountId {
        AccountId::new(Uuid::from_u128(n))
    }

    #[test]
    fn an_account_is_locked_after_its_limit_of_misses() {
        let limiter = GuessLimiter::new(3, WINDOW);
        let start = Instant::now();

        for _ in 0..2 {
            limiter.record_miss_at(account(1), start);
            assert!(!limiter.is_locked_at(account(1), start));
        }
        limiter.record_miss_at(account(1), start);
        assert!(limiter.is_locked_at(account(1), start));
    }

    #[test]
    fn one_accounts_misses_do_not_lock_another() {
        let limiter = GuessLimiter::new(1, WINDOW);
        let start = Instant::now();
        limiter.record_miss_at(account(1), start);

        assert!(limiter.is_locked_at(account(1), start));
        assert!(!limiter.is_locked_at(account(2), start));
    }

    #[test]
    fn the_lock_ends_with_the_window() {
        let limiter = GuessLimiter::new(1, WINDOW);
        let start = Instant::now();
        limiter.record_miss_at(account(1), start);

        assert!(limiter.is_locked_at(account(1), start + WINDOW - Duration::from_secs(1)));
        assert!(!limiter.is_locked_at(account(1), start + WINDOW));

        // A miss after the window starts the count again.
        limiter.record_miss_at(account(1), start + WINDOW);
        assert!(limiter.is_locked_at(account(1), start + WINDOW));
    }

    #[test]
    fn later_misses_do_not_stretch_the_window() {
        let limiter = GuessLimiter::new(2, WINDOW);
        let start = Instant::now();
        limiter.record_miss_at(account(1), start);
        limiter.record_miss_at(account(1), start + WINDOW / 2);
        assert!(limiter.is_locked_at(account(1), start + WINDOW / 2));
        assert!(!limiter.is_locked_at(account(1), start + WINDOW));
    }

    #[test]
    fn a_limit_of_zero_never_locks() {
        // No limit configured: `0` means off, not locked from the start.
        let limiter = GuessLimiter::new(0, WINDOW);
        assert!(!limiter.is_locked_at(account(1), Instant::now()));
    }

    #[test]
    fn clones_share_the_count() {
        let limiter = GuessLimiter::new(1, WINDOW);
        let clone = limiter.clone();
        clone.record_miss(account(1));
        assert!(limiter.is_locked(account(1)));
    }
}
