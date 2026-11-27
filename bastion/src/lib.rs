//! Bastion is a simple OAuth2 Identity provider with Webauthn support

mod auth;
mod cli;
mod config;
mod csrf;
// Not consumed until the managers are ported to the database.
#[allow(dead_code, unused_imports)]
mod db;
pub mod error;
mod handlers;
mod keystore;
mod mail;
mod models;
mod oauth;
mod parameters;
mod passwords;
mod server;
mod r#static;
mod templates;
mod views;

#[cfg(test)]
mod e2e;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use self::cli::{Cli, Commands};
pub use self::config::Config;
pub use self::db::Database;
