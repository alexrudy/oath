//! Compatibility shell for the `telemetry` crate from emporium.
//!
//! The implementation lives in `telemetry`. New code should depend on it
//! directly. This crate re-exports it until nothing depends on `oath-tracing`.

pub use telemetry::*;
