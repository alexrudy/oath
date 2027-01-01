//! Trusted publishing, within the OAuth server.

pub mod api;
pub mod ceiling_web;
pub mod client_grants_web;
pub mod client_tokens;
mod fit;
pub mod grants_web;
pub mod jwks;
pub mod publisher_web;
pub mod publishers;
pub mod publishing;
/// Exchanging an external issuer's token for one of Bastion's.
pub mod trust;

use bastion_web::oauth::pages;
use bastion_web::oauth::token::TokenManager;
