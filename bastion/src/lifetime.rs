//! How a lifetime is written and read.

/// Writes a lifetime, such as `15m`.
pub const LIFETIME_PRINTER: jiff::fmt::friendly::SpanPrinter =
    jiff::fmt::friendly::SpanPrinter::new();

/// Reads a lifetime, such as `15m`.
pub const LIFETIME_PARSER: jiff::fmt::friendly::SpanParser = jiff::fmt::friendly::SpanParser::new();
