//! The Tailscale part of an account page.

use serde::Serialize;

use crate::auth::tailscale::handlers::TailscaleLinkInfo;

/// The Tailscale part of an account page (`tailscale-section.html`).
#[derive(Debug, Serialize)]
pub struct TailscaleSection {
    pub enabled: bool,
    pub links: Vec<TailscaleLinkInfo>,
    /// Whether this session may unlink: it signed in with the account's own credential.
    pub can_change: bool,
    /// Whether this session may link the device it is on: also, it is the person's own page.
    pub can_link: bool,
}
