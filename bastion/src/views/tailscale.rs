//! The Tailscale part of an account page.

use serde::Serialize;

use crate::auth::tailscale::handlers::TailscaleLinkInfo;

/// The Tailscale part of an account page (`tailscale-section.html`).
#[derive(Debug, Serialize)]
pub struct TailscaleSection {
    pub enabled: bool,
    pub links: Vec<TailscaleLinkInfo>,
    /// Whether the viewer may approve the machine they are on: it is their own page.
    pub can_approve: bool,
}
