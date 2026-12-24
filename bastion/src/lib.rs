//! Bastion is a simple OAuth2 Identity provider with Webauthn support

// `testing` weakens password hashing and exposes test helpers, so it must never
// reach a deployed binary. A release build is recognized by its lack of debug
// assertions.
#[cfg(all(feature = "testing", not(debug_assertions)))]
compile_error!(
    "bastion's `testing` feature can't be used in release builds. \
     For the whole workspace, add `--exclude oath-interop`, which enables it."
);

mod auth;
mod bootstrap;
mod cli;
mod clients;
mod config;
mod csrf;
pub mod error;
mod handlers;
mod keyring;
mod keystore;
mod lifetime;
mod listen;
mod mail;
mod oauth;
mod openapi;
mod parameters;
mod server;
mod r#static;
mod templates;
mod views;

#[cfg(test)]
mod e2e;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

// The store, under the names this crate has always used for it.
pub use bastion_store::clock;
pub(crate) use bastion_store::{db, models, passwords, scope};

pub use self::cli::{Cli, Commands, SERVICE};
pub use self::config::Config;
pub use self::db::Database;
pub use bastion_api::AccountId;
