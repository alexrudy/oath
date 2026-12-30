//! Signing in, registering and recovering an account.

use crate::models::RegistrationToken;
use std::borrow::Cow;

use serde::Serialize;

use crate::auth::middleware::AuthenticatedUser;
use crate::templates::View;

/// Login page (`login.html`).
///
/// The same view backs the initial `GET` and the wrong-password re-render; the
/// only difference is `error` and the HTTP status the handler attaches.
#[derive(Debug, Serialize)]
pub struct LoginView<'a> {
    pub passwords_allowed: bool,
    pub recovery_enabled: bool,
    pub error: Option<Cow<'a, str>>,
    pub return_to: Option<&'a str>,
    pub csrf: String,
    /// Whether to offer signing in with Tailscale.
    pub tailscale: bool,
    /// The person is signed in, and an app asked for them to do so again.
    pub again: bool,
}

impl View for LoginView<'_> {
    const TEMPLATE: &'static str = "login.html";
}

/// Registration page (`register.html`), also used for "add passkey" and
/// "set password" flows. Inline validation errors re-render this view.
#[derive(Debug, Serialize)]
pub struct RegisterView<'a> {
    pub create: bool,
    /// `"password"` or `"passkey"`.
    pub mode: &'a str,
    pub needs_password: bool,
    /// The fewest characters a new password may have: [`crate::passwords::Password::MIN_LENGTH`].
    pub min_password_length: usize,
    pub email: &'a str,
    pub token: RegistrationToken,
    pub error: Option<Cow<'a, str>>,
    pub csrf: String,
    pub return_to: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<&'a AuthenticatedUser>,
}

impl View for RegisterView<'_> {
    const TEMPLATE: &'static str = "register.html";
}

/// "Check your email" confirmation page (`forgot.html`).
#[derive(Debug, Serialize)]
pub struct ForgotView<'a> {
    /// `"password"` or `"passkey"`.
    pub mode: &'a str,
}

impl View for ForgotView<'_> {
    const TEMPLATE: &'static str = "forgot.html";
}
