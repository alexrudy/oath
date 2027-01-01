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
mod config;
mod guesses;
mod handlers;
mod listen;
mod mail;
mod metrics;
mod oauth;
mod openapi;
mod server;
mod r#static;
mod views;

#[cfg(test)]
mod e2e;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

// What moved to the web crate, under the names this crate has always used for it.
pub use bastion_web::error;
pub(crate) use bastion_web::{ceilings, clients, csrf, keyring, keystore, templates};

// The store, under the names this crate has always used for it.
pub use bastion_store::clock;
pub(crate) use bastion_store::{db, models, passwords, scope};

pub use self::cli::registrars::RegistrarsCommand;
pub use self::cli::{Cli, Commands, SERVICE};
pub use self::config::Config;
pub use self::db::Database;
pub use bastion_api::AccountId;
