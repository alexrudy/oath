//! Typed page views.
//!
//! Each struct here binds a template to its rendering context via the
//! [`View`](crate::templates::View) trait. Handlers build a view and render it
//! with [`Render::view`](crate::templates::Render::view); the field set is the
//! single source of truth for what the template receives, so a page can no
//! longer silently omit a variable (a CSRF token, an error message) the way
//! ad-hoc `context!` calls could.
//!
//! Recoverable form errors are modelled as a *successful* response: the handler
//! re-renders the same view with `error` set, rather than returning an
//! [`Err`](crate::error::Error). Unexpected/terminal errors return `Err` and are
//! rendered by the middleware in [`crate::server`].

pub mod account;
pub mod api_tokens;
pub mod audit;
pub mod clients;
pub mod consent;
pub mod expirations;
pub use bastion_people::views::people;
pub use bastion_publishing::views::{client_grants, publishers};
pub use bastion_web::views::general;
pub mod registrars;
pub mod sign_in;
pub mod tailscale;
