//! Shared application state threaded through axum handlers.

use std::sync::Arc;

use axum::extract::FromRef;
use minijinja::Environment;

use serde::Serialize;

use crate::{config::Config, user::AppUser};

/// A provider as shown on the home page.
#[derive(Debug, Clone, Serialize)]
pub struct ProviderLink {
    /// Human-readable name, for the "Sign in with X" button.
    pub name: String,
    /// Path of the provider's login route.
    pub login_path: String,
    /// The redirect URI to register with the provider.
    pub callback_uri: String,
}

/// `axum::extract::State` value handed to every ott handler.
///
/// All fields are cheap to clone — they hold `Arc`s under the hood —
/// so handler signatures can take `State<AppState>` rather than wrap
/// the whole thing in another `Arc`.
#[derive(Debug, Clone, FromRef)]
pub struct AppState {
    pub config: Arc<Config>,
    pub templates: Arc<Environment<'static>>,
    pub state: otool::state::AppState<AppUser>,
}
