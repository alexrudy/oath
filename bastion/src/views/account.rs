//! A person's account page, and the administration of accounts.

use super::people::AccountAccessRow;
use jiff::Timestamp;
use serde::Serialize;
use uuid::Uuid;

use bastion_api::RegistrationLinkInfo;

use super::api_tokens::ApiTokensSection;
use super::consent::ScopeInfo;
use super::tailscale::TailscaleSection;
use crate::auth::middleware::{AdminUser, AuthenticatedUser};
use crate::models::account::AccountInfo;
use crate::models::authorization::AuthorizationInfo;
use crate::templates::View;

/// An application the account has authorized, as its page lists it.
#[derive(Debug, Serialize)]
pub struct AuthorizedApplication {
    pub id: Uuid,
    pub client_name: String,
    pub granted_at: Timestamp,
    pub last_used: Timestamp,
    /// Described as the consent page described them.
    pub scopes: Vec<ScopeInfo>,
}

impl From<AuthorizationInfo> for AuthorizedApplication {
    fn from(authorization: AuthorizationInfo) -> Self {
        Self {
            id: authorization.id,
            client_name: authorization.client_name,
            granted_at: authorization.granted_at,
            last_used: authorization.last_used,
            scopes: authorization.scopes.iter().map(ScopeInfo::new).collect(),
        }
    }
}

/// Account management page (`account.html`).
#[derive(Debug, Serialize)]
pub struct AccountView<'a> {
    pub account: AccountInfo,
    /// What the account holds in each client. Only an administrator can change it.
    pub access: Vec<AccountAccessRow>,
    pub authorizations: Vec<AuthorizedApplication>,
    pub user: &'a AuthenticatedUser,
    pub page: &'static str,
    pub passwords_allowed: bool,
    pub csrf: String,
    /// Only on an administrator's own page.
    pub api_tokens: Option<ApiTokensSection>,
    /// Only when signing in with Tailscale is on, or the account has identities linked.
    pub tailscale: Option<TailscaleSection>,
}

impl View for AccountView<'_> {
    const TEMPLATE: &'static str = "account.html";
}

/// Admin account listing page (`accounts.html`).
#[derive(Debug, Serialize)]
pub struct AccountsView<'a> {
    pub accounts: Vec<AccountInfo>,
    pub user: &'a AdminUser,
    pub page: &'static str,
    pub csrf: String,
}

impl View for AccountsView<'_> {
    const TEMPLATE: &'static str = "accounts.html";
}

/// A single account row (`account-list-item.html`), returned by HTMX toggles.
#[derive(Debug, Serialize)]
pub struct AccountListItemView<'a> {
    pub account: AccountInfo,
    pub user: &'a AuthenticatedUser,
}

impl View for AccountListItemView<'_> {
    const TEMPLATE: &'static str = "account-list-item.html";
}

/// The account detail block (`account-detail-section.html`), returned by HTMX
/// toggles on the detail page.
#[derive(Debug, Serialize)]
pub struct AccountDetailView<'a> {
    pub account: AccountInfo,
    pub user: &'a AuthenticatedUser,
}

impl View for AccountDetailView<'_> {
    const TEMPLATE: &'static str = "account-detail-section.html";
}

/// A generated registration/reset link page (`registration-link.html`).
#[derive(Debug, Serialize)]
pub struct RegistrationLinkView<'a> {
    /// `"Registration"` or `"Reset"`.
    pub kind: &'static str,
    pub link: RegistrationLinkInfo,
    pub origin: &'a str,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RegistrationLinkView<'_> {
    const TEMPLATE: &'static str = "registration-link.html";
}
