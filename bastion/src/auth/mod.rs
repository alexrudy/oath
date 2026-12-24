//! Authentication module for WebAuthn passkey authentication

pub mod access;
pub mod account;
pub mod api;
pub mod api_token_handlers;
pub mod api_tokens;
pub mod audit;
pub mod client_addr;
pub mod local;
pub mod management;
pub mod middleware;
pub mod passkey;
pub mod registrar;
pub mod registration;
pub mod router;
pub mod session;
pub mod state;
pub mod tailscale;
pub mod web;

pub use account::AccountManager;
pub use management::*;
pub use passkey::PasskeyManager;
pub use registration::RegistrationManager;
pub use router::{create_auth_api_router, create_auth_web_router};
pub use session::SessionManager;
pub use web::*;
