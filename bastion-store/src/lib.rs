//! What Bastion keeps: the domain models, and the SQLite database which holds them.
//!
//! Toasty is confined to this crate. [`db::repos`] take and return the [`models`], and they do
//! persistence only: who may do what is decided by the crates which call them.

// These types were private to `bastion` until the store became a crate of its own, and not
// all of their fields and variants are documented yet.

// `testing` weakens password hashing and exposes test helpers, so it must never
// reach a deployed binary. A release build is recognized by its lack of debug
// assertions.
#[cfg(all(feature = "testing", not(debug_assertions)))]
compile_error!("bastion-store's `testing` feature can't be used in release builds.");

pub mod clock;
pub mod db;
pub mod error;
/// The domain types which the repositories read and write.
pub mod models;
/// Passwords, one-time codes and their hashes.
pub mod passwords;
pub mod scope;
mod wire;

pub use self::db::Database;
pub use self::error::{Error, Result};
