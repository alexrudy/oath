//! Upcoming expirations.

use serde::Serialize;

use crate::auth::middleware::AdminUser;
use crate::templates::View;

/// Something which stops working at a set time.
#[derive(Debug, Serialize)]
pub struct ExpirationRow {
    /// What kind of thing it is, in words.
    pub kind: &'static str,
    pub name: String,
    /// Whose it is: an account, a client or a registrar. A registrar belongs to nobody.
    pub owner: Option<String>,
    /// The page where it is replaced.
    pub href: String,
    pub expires_at: String,
    /// Whole days left, rounded down.
    pub days_left: i64,
    /// `urgent`, `soon` or `later`.
    pub urgency: &'static str,
    /// When it was last used. Nothing if it never was, or if its use is not recorded.
    pub last_used_at: Option<String>,
    /// Whether its use is recorded.
    pub records_use: bool,
}

/// The expirations page (`expirations.html`).
#[derive(Debug, Serialize)]
pub struct ExpirationsView<'a> {
    /// What expires, soonest first.
    pub expirations: Vec<ExpirationRow>,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for ExpirationsView<'_> {
    const TEMPLATE: &'static str = "expirations.html";
}
