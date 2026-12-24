//! Trusted publishing: exchanging an external OIDC token for one of Bastion's, and managing the
//! publishers, ceilings and grants schemas which say what may be exchanged.
//!
//! [`oauth::publishing`] holds the routes and the state they need.

// These items were private to `bastion` until this became a crate of its own, and not all of
// them are documented yet.
#![allow(missing_docs)]

pub mod config;
pub mod oauth;
pub mod parameters;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod views;

// The store and the shared web layer, under the names the modules here use for them.
use bastion_store::{db, models, scope};
use bastion_web::{auth, clients, csrf, error, handlers, lifetime, openapi, templates};
