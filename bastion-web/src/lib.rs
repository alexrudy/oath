//! What Bastion's features share to serve requests: who is calling and what they may do,
//! sessions, CSRF protection, tokens and their keys, errors, the audit log, and rendering.
//!
//! Feature crates build their routes from this crate and [`bastion_store`].

// These items were private to `bastion` until this became a crate of its own, and not all of
// them are documented yet.

pub mod auth;
pub mod ceilings;
pub mod clients;
pub mod config;
/// CSRF protection.
pub mod csrf;
pub mod error;
pub mod handlers;
pub mod keyring;
pub mod keystore;
pub mod lifetime;
pub mod listen;
mod log_fields;
pub mod measure;
pub mod oauth;
pub mod openapi;
pub mod templates;
pub mod views;

// The store, under the names the modules here use for it.
pub use bastion_store::{clock, db, models, passwords, scope};
