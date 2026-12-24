//! What accounts may do in each client.

use std::borrow::Cow;

use oath_grants::Schema;
use serde::Serialize;

use super::grants::GrantFields;
use crate::auth::middleware::AdminUser;
use crate::models::account::AccountInfo;
use crate::models::authorization::OAuthClient;
use crate::templates::View;

/// What one account may do in one client, as a line of a list.
#[derive(Debug, Serialize)]
pub struct AccountAccessRow {
    /// The account.
    pub account_id: String,
    /// What names the account: its display name, else its email address.
    pub account_label: String,
    /// The client.
    pub client_id: String,
    /// The client's display name.
    pub client_name: String,
    /// The grants the record holds.
    pub grants: Vec<GrantFields>,
    /// The roles the record holds.
    pub roles: Vec<String>,
}

/// A client an account may be given access in, with the schema that says what it may be given.
#[derive(Debug, Serialize)]
pub struct AccessClient {
    /// The client's id.
    pub client_id: String,
    /// The client's display name.
    pub client_name: String,
    /// Whether the account has a record there already.
    pub has_record: bool,
}

/// The access of one account, across clients (`account-access.html`).
#[derive(Debug, Serialize)]
pub struct AccountAccessView<'a> {
    /// The account being shown.
    pub account: AccountInfo,
    /// Its records, one for each client.
    pub records: Vec<AccountAccessRow>,
    /// The clients with a grants schema, for adding a record.
    pub clients: Vec<AccessClient>,
    /// The administrator viewing the page.
    pub user: &'a AdminUser,
    /// The navigation entry to mark as current.
    pub page: &'static str,
}

impl View for AccountAccessView<'_> {
    const TEMPLATE: &'static str = "account-access.html";
}

/// The editor for one account's record in one client (`account-access-edit.html`).
#[derive(Debug, Serialize)]
pub struct AccountAccessEditView<'a> {
    /// The account whose record this is.
    pub account: AccountInfo,
    /// The client the record is for.
    pub client: &'a OAuthClient,
    /// The client's grants schema, if it has one.
    pub schema: Option<&'a Schema>,
    /// The roles Bastion defines, which no schema lists.
    pub bastion_roles: [&'static str; 1],
    /// The grants the form holds.
    pub grants: Vec<GrantFields>,
    /// The roles the record holds.
    pub roles: Vec<String>,
    /// Whether a record is stored, so that it may be deleted.
    pub exists: bool,
    /// Why the last submission was refused.
    pub error: Option<Cow<'a, str>>,
    /// The form's CSRF token.
    pub csrf: String,
    /// The administrator viewing the page.
    pub user: &'a AdminUser,
    /// The navigation entry to mark as current.
    pub page: &'static str,
}

impl View for AccountAccessEditView<'_> {
    const TEMPLATE: &'static str = "account-access-edit.html";
}
