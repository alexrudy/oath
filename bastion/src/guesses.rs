//! A limit on wrong guesses of something short enough to guess: a password, or a device's
//! user code (RFC 8628 section 5.1).
//!
//! The count is kept in memory: a restart forgives the misses, which costs an attacker
//! nothing they would not get by waiting out the window. The key says whose guesses count
//! together, and must be something a guesser cannot make more of.
//!
//! A right guess is not a miss, but it does not forgive the misses before it. Otherwise a
//! guesser could interleave a right one of their own, and never be stopped.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Entries kept before the ones which have run out are first cleared.
const PRUNE_AT: usize = 1024;

/// The most entries kept. Some keys come from what anyone types, so there is no end of them.
/// Past this the older half is forgotten: filling the table that often costs a guesser far more
/// requests than the guesses it wins back.
const MAX_ENTRIES: usize = 100_000;

#[derive(Debug, Clone)]
pub struct GuessLimiter<K> {
    limit: u32,
    window: Duration,
    misses: Arc<Mutex<Table<K>>>,
}

#[derive(Debug)]
struct Table<K> {
    entries: HashMap<K, Misses>,
    /// How many entries there may be before the next clearing. It grows with what a clearing
    /// leaves, so that a full table is not searched at every guess.
    prune_at: usize,
}

impl<K: Eq + Hash> Table<K> {
    /// Make room, if it is time to: forget what has run out, and then the older half if there
    /// are still too many.
    fn prune(&mut self, now: Instant, window: Duration, max: usize) {
        if self.entries.len() < self.prune_at.min(max) {
            return;
        }
        self.entries
            .retain(|_, m| now.duration_since(m.since) < window);
        if self.entries.len() >= max {
            let mut ages: Vec<Instant> = self.entries.values().map(|m| m.since).collect();
            let middle = ages.len() / 2;
            let (_, &mut cutoff, _) = ages.select_nth_unstable(middle);
            self.entries.retain(|_, m| m.since > cutoff);
        }
        self.prune_at = (self.entries.len() * 2).max(PRUNE_AT);
    }
}

#[derive(Debug, Clone, Copy)]
struct Misses {
    since: Instant,
    count: u32,
}

/// A guess which may be made. It counts as a miss unless it is [forgiven](Guess::forgive).
///
/// It is counted before anyone knows whether it is right, because checking takes time, and
/// many guesses at once must not all pass before the first miss is counted.
#[derive(Debug)]
#[must_use = "a guess counts as a miss unless it is forgiven"]
pub struct Guess<'l, K: Eq + Hash> {
    limiter: &'l GuessLimiter<K>,
    key: K,
    since: Instant,
}

impl<K: Eq + Hash> Guess<'_, K> {
    /// Take the guess back: it was right, or it could not be checked.
    pub fn forgive(self) {
        let mut misses = self.limiter.misses.lock().expect("guess limiter lock");
        // A window which began since does not have this guess in it.
        if let Some(entry) = misses.entries.get_mut(&self.key)
            && entry.since == self.since
        {
            entry.count = entry.count.saturating_sub(1);
        }
    }
}

impl<K: Copy + Eq + Hash> GuessLimiter<K> {
    /// Allow `limit` misses in each `window`, starting from the first miss. A limit of `0`
    /// allows any number.
    pub fn new(limit: u32, window: Duration) -> Self {
        Self {
            limit,
            window,
            misses: Arc::new(Mutex::new(Table {
                entries: HashMap::new(),
                prune_at: PRUNE_AT,
            })),
        }
    }

    /// Make a guess. `None` if `key` has missed too often to be let try again.
    pub fn guess(&self, key: K) -> Option<Guess<'_, K>> {
        self.guess_at(key, Instant::now())
    }

    fn guess_at(&self, key: K, now: Instant) -> Option<Guess<'_, K>> {
        let mut misses = self.misses.lock().expect("guess limiter lock");
        misses.prune(now, self.window, MAX_ENTRIES);
        let fresh = Misses {
            since: now,
            count: 0,
        };
        let entry = misses.entries.entry(key).or_insert(fresh);
        if now.duration_since(entry.since) >= self.window {
            *entry = fresh;
        }
        if self.limit > 0 && entry.count >= self.limit {
            return None;
        }
        entry.count = entry.count.saturating_add(1);
        Some(Guess {
            limiter: self,
            key,
            since: entry.since,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(600);

    /// Guess wrong. Whether the guess was allowed.
    fn miss(limiter: &GuessLimiter<u8>, key: u8, now: Instant) -> bool {
        limiter.guess_at(key, now).is_some()
    }

    #[test]
    fn a_key_is_locked_after_its_limit_of_misses() {
        let limiter = GuessLimiter::new(3, WINDOW);
        let start = Instant::now();
        for _ in 0..3 {
            assert!(miss(&limiter, 1, start));
        }
        assert!(!miss(&limiter, 1, start));
    }

    #[test]
    fn one_keys_misses_do_not_lock_another() {
        let limiter = GuessLimiter::new(1, WINDOW);
        let start = Instant::now();
        assert!(miss(&limiter, 1, start));

        assert!(!miss(&limiter, 1, start));
        assert!(miss(&limiter, 2, start));
    }

    #[test]
    fn the_lock_ends_with_the_window() {
        let limiter = GuessLimiter::new(1, WINDOW);
        let start = Instant::now();
        assert!(miss(&limiter, 1, start));

        assert!(!miss(&limiter, 1, start + WINDOW - Duration::from_secs(1)));
        // The guess after the window starts the count again.
        assert!(miss(&limiter, 1, start + WINDOW));
        assert!(!miss(&limiter, 1, start + WINDOW));
    }

    #[test]
    fn later_misses_do_not_stretch_the_window() {
        let limiter = GuessLimiter::new(2, WINDOW);
        let start = Instant::now();
        assert!(miss(&limiter, 1, start));
        assert!(miss(&limiter, 1, start + WINDOW / 2));
        assert!(!miss(&limiter, 1, start + WINDOW / 2));
        assert!(miss(&limiter, 1, start + WINDOW));
    }

    #[test]
    fn a_right_guess_is_not_a_miss_and_forgives_none() {
        let limiter = GuessLimiter::new(2, WINDOW);
        let start = Instant::now();
        assert!(miss(&limiter, 1, start));
        for _ in 0..5 {
            limiter.guess_at(1, start).expect("one miss left").forgive();
        }
        assert!(miss(&limiter, 1, start));
        assert!(!miss(&limiter, 1, start));
    }

    #[test]
    fn guesses_which_are_still_being_checked_count() {
        let limiter = GuessLimiter::new(2, WINDOW);
        let start = Instant::now();
        let first = limiter.guess_at(1, start).expect("allowed");
        let _second = limiter.guess_at(1, start).expect("allowed");
        assert!(limiter.guess_at(1, start).is_none());

        first.forgive();
        assert!(limiter.guess_at(1, start).is_some());
    }

    #[test]
    fn a_guess_from_the_last_window_takes_nothing_from_this_one() {
        let limiter = GuessLimiter::new(1, WINDOW);
        let start = Instant::now();
        let slow = limiter.guess_at(1, start).expect("allowed");
        assert!(miss(&limiter, 1, start + WINDOW));

        slow.forgive();
        assert!(!miss(&limiter, 1, start + WINDOW));
    }

    #[test]
    fn a_limit_of_zero_never_locks() {
        // No limit configured: `0` means off, not locked from the start.
        let limiter = GuessLimiter::new(0, WINDOW);
        for _ in 0..100 {
            assert!(miss(&limiter, 1, Instant::now()));
        }
    }

    #[test]
    fn clones_share_the_count() {
        let limiter = GuessLimiter::new(1, WINDOW);
        assert!(limiter.clone().guess(1).is_some());
        assert!(limiter.guess(1).is_none());
    }

    fn table(ages: impl IntoIterator<Item = Instant>) -> Table<usize> {
        let entries = ages.into_iter().enumerate();
        Table {
            entries: entries
                .map(|(key, since)| (key, Misses { since, count: 1 }))
                .collect(),
            prune_at: 0,
        }
    }

    #[test]
    fn a_full_table_forgets_its_older_half() {
        let start = Instant::now();
        let mut table = table((0..10).map(|n| start + Duration::from_secs(n)));

        table.prune(start + Duration::from_secs(10), WINDOW, 10);

        let mut kept: Vec<usize> = table.entries.into_keys().collect();
        kept.sort_unstable();
        assert_eq!(kept, [6, 7, 8, 9]);
    }

    #[test]
    fn what_has_run_out_goes_before_what_still_counts() {
        let start = Instant::now();
        let later = start + WINDOW;
        let mut table = table((0..10).map(|n| if n < 5 { start } else { later }));

        table.prune(later, WINDOW, 10);

        let mut kept: Vec<usize> = table.entries.into_keys().collect();
        kept.sort_unstable();
        assert_eq!(kept, [5, 6, 7, 8, 9]);
    }
}
