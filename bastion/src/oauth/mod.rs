//! OAuth2 implementation

pub use bastion_people::oauth::{account_access_web, account_grants, people};
pub use bastion_publishing::oauth::{
    client_grants_web, client_tokens, publishers, publishing, trust,
};
pub use bastion_web::oauth::{access, token};
pub mod api;
pub mod flows;
pub mod gate;
pub mod handlers;
pub mod metadata;
use bastion_web::oauth::pages;
pub mod prompt;
pub mod register;
pub mod registrar_web;
pub mod resource;
pub mod router;
pub mod web;

#[cfg(test)]
pub(crate) mod testing;

pub use flows::OAuth2Manager;
pub use router::{create_oauth_api_router, create_oauth_metadata_router, create_oauth_web_router};
pub use token::TokenManager;
pub use web::*;
