//! Signing in with Tailscale: see `reference/TAILSCALE.md`.

// The sign-in route that uses these comes later in this series.
#![allow(dead_code)]

mod localapi;
mod macos;
mod whois;

#[allow(unused_imports)]
pub use localapi::{LocalApi, LocalApiError};
#[allow(unused_imports)]
pub use whois::{Identity, Refused};
