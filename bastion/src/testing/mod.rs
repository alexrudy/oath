//! Test utilities for Bastion.

mod app;

#[cfg(test)]
pub(crate) use self::app::trust_keys;
pub use self::app::{Server, TestApp, TestAppBuilder};
