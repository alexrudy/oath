//! What people may do in each client: the records an administrator keeps of each account's
//! access, which the client's service asks for.
//!
//! [`oauth::people`] holds the routes and the state they need.

// These items were private to `bastion` until this became a crate of its own, and not all of
// them are documented yet.
#![allow(missing_docs)]

pub mod oauth;
pub mod views;

// The store and the shared web layer, under the names the modules here use for them.
use bastion_store::{db, models};
use bastion_web::{auth, clients, csrf, error, handlers, openapi, templates};
