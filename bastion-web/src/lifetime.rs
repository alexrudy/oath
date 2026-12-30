//! How long things may live, and how a lifetime is written and read.

use std::time::Duration;

/// Longest allowed token lifetime (14 days). A token configured to last longer is signed for
/// this long.
pub const MAX_TOKEN_LIFETIME: Duration = Duration::from_hours(24 * 14);

/// Writes a lifetime, such as `15m`.
pub const LIFETIME_PRINTER: jiff::fmt::friendly::SpanPrinter =
    jiff::fmt::friendly::SpanPrinter::new();

/// Reads a lifetime, such as `15m`.
pub const LIFETIME_PARSER: jiff::fmt::friendly::SpanParser = jiff::fmt::friendly::SpanParser::new();
