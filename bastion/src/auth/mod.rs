//! Authentication module for WebAuthn passkey authentication

pub mod account;
pub use bastion_web::auth::{
    access, api_tokens, client_addr, local, middleware, opaque, registrar, state,
};
pub mod api;
pub mod api_token_handlers;
pub mod audit;
pub mod expirations;
pub mod known_browser;
pub mod management;
pub mod passkey;
pub mod registration;
pub mod router;
pub mod session;
pub mod tailscale;
pub mod web;

pub use account::AccountManager;
pub use management::*;
pub use passkey::PasskeyManager;
pub use registration::RegistrationManager;
pub use router::{create_auth_api_router, create_auth_web_router};
pub use session::SessionManager;
pub use web::*;
