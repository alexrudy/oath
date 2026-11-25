//! Conversions between domain timestamps and database columns.
//!
//! Toasty's `jiff` support targets a different major version of `jiff` than the
//! rest of Bastion, so timestamps are stored as `i64` Unix milliseconds instead.
//! Integers also compare and index natively, which keeps expiry cleanup a plain
//! `expires_at < now` filter.
//!
//! Precision below one millisecond is discarded on write.

use jiff::Timestamp;

use crate::error::{Error, Result};

/// Encode a timestamp as Unix milliseconds.
pub fn to_db(timestamp: Timestamp) -> i64 {
    timestamp.as_millisecond()
}

/// Decode Unix milliseconds read from the database.
pub fn from_db(millis: i64) -> Result<Timestamp> {
    Timestamp::from_millisecond(millis)
        .map_err(|error| Error::internal(format!("Invalid stored timestamp {millis}: {error}")))
}

/// The current time, encoded for the database.
pub fn now() -> i64 {
    to_db(Timestamp::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_to_millisecond_precision() {
        let timestamp = Timestamp::from_nanosecond(1_700_000_000_123_456_789).unwrap();
        let decoded = from_db(to_db(timestamp)).unwrap();

        assert_eq!(decoded.as_millisecond(), timestamp.as_millisecond());
        assert_eq!(decoded.as_millisecond(), 1_700_000_000_123);
    }

    #[test]
    fn rejects_out_of_range_values() {
        assert!(from_db(i64::MAX).is_err());
    }

    #[test]
    fn later_times_compare_greater() {
        let earlier = Timestamp::from_second(1_000).unwrap();
        let later = Timestamp::from_second(2_000).unwrap();
        assert!(to_db(earlier) < to_db(later));
    }
}
