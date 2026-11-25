//! OAuth2 implementation

pub mod authorize;
pub mod flows;
pub mod handlers;
pub mod jwks;
pub mod metadata;
// pub mod pkce;
pub mod router;
pub mod token;
pub mod trust;
pub mod web;

#[cfg(test)]
pub(crate) mod testing;

pub use authorize::AuthorizationRequest;
pub use flows::OAuth2Manager;
pub use handlers::*;
pub use metadata::openid_configuration;
pub use router::{create_oauth_api_router, create_oauth_metadata_router, create_oauth_web_router};
pub use token::TokenManager;
pub use web::*;
