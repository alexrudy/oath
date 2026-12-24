//! The time, as the server sees it.
//!
//! Everything which decides whether something has expired asks a [`Clock`] rather than
//! the system. In production the clock is the system's. Tests move it forward instead of
//! waiting, which is faster and does not depend on how busy the machine is.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
#[cfg(any(test, feature = "testing"))]
use std::time::Duration;

use jiff::Timestamp;

/// A source of the current time. Clones share one clock.
#[derive(Debug, Clone, Default)]
pub struct Clock {
    /// How far ahead of the system clock this one has been moved, in nanoseconds. Only
    /// tests move it, so in production it stays zero.
    skew: Arc<AtomicI64>,
}

impl Clock {
    /// A clock which tells the system's time.
    pub fn new() -> Self {
        Self::default()
    }

    /// The current time.
    pub fn now(&self) -> Timestamp {
        let skew = self.skew.load(Ordering::Relaxed);
        if skew == 0 {
            return Timestamp::now();
        }
        Timestamp::now() + jiff::SignedDuration::from_nanos(skew)
    }

    /// Move this clock, and every clone of it, forward without waiting.
    #[cfg(any(test, feature = "testing"))]
    pub fn advance(&self, by: Duration) {
        let nanos = i64::try_from(by.as_nanos()).expect("a duration which fits in 292 years");
        self.skew.fetch_add(nanos, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advancing_moves_every_clone() {
        let clock = Clock::new();
        let clone = clock.clone();
        let before = clone.now();

        clock.advance(Duration::from_secs(3600));

        let moved = clone.now().duration_since(before);
        assert!(moved >= jiff::SignedDuration::from_secs(3600), "{moved}");
        assert!(moved < jiff::SignedDuration::from_secs(3660), "{moved}");
    }
}
