//! OAuth2 implementation

pub mod access;
pub mod account_access_web;
pub mod account_grants;
pub mod api;
pub mod ceiling_web;
pub mod flows;
pub mod gate;
pub mod grants_web;
pub mod guesses;
pub mod handlers;
pub mod jwks;
pub mod metadata;
mod pages;
pub mod people;
mod publisher_web;
pub mod publishers;
pub mod publishing;
pub mod register;
pub mod registrar_web;
pub mod resource;
pub mod router;
pub mod token;
pub mod trust;
pub mod web;

#[cfg(test)]
pub(crate) mod testing;

pub use flows::OAuth2Manager;
pub use router::{create_oauth_api_router, create_oauth_metadata_router, create_oauth_web_router};
pub use token::TokenManager;
pub use web::*;
