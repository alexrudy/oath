//! Persistence row types.
//!
//! These Toasty models define Bastion's SQLite schema. They are deliberately
//! separate from the domain models in [`crate::models`]: rows are shaped for the
//! database (timestamps as integer milliseconds, structured values as JSON text,
//! relations as foreign keys), while domain models carry behavior and are what
//! the rest of the application uses. Repositories convert between the two.
//!
//! Conventions:
//!
//! * Every timestamp column is `i64` Unix milliseconds. See [`crate::db::time`].
//! * Structured values that are only ever read and written whole are stored as
//!   `toasty::Json<T>` in a `text` column.
//! * Columns that expire carry an `#[index]` so cleanup is a single filtered
//!   delete rather than a scan.
//! * Table names are spelled out with `#[table]` rather than inferred.

#![allow(missing_debug_implementations)]

mod account;
mod api_token;
mod audit;
mod authorization;
mod client;
mod client_token;
mod device;
mod grant;
mod key;
mod mail;
mod passkey;
mod registrar;
mod registration;
mod session;
mod tailscale;
mod token;
mod trust;

pub use account::AccountRow;
pub use api_token::ApiTokenRow;
pub use audit::AuditRow;
pub use authorization::AuthorizationRow;
pub use client::OAuthClientRow;
pub use client_token::ClientTokenRow;
pub use device::DeviceGrantRow;
pub use grant::AuthorizationGrantRow;
pub use key::{COOKIE_KEY, JWT_PRIVATE_KEY, KIND_COOKIE, KIND_PRIVATE, SigningKeyRow, WebKeyRow};
pub use mail::MailOutboxRow;
pub use passkey::PasskeyRow;
pub use registrar::{RegistrarCredentialRow, RegistrarRow};
pub use registration::RegistrationLinkRow;
pub use session::{AuthSessionRow, RegistrationSessionRow};
pub use tailscale::{TailscaleIdentityRow, TailscaleMachineRow};
pub use token::TokenRow;
pub use trust::{
    AccountGrantRow, ClientGrantRow, ClientGrantSchemaRow, TrustedPublisherRow, TrustedTokenRow,
};
