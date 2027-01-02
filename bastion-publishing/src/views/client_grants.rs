//! What clients, acting as themselves, may do in each other.

use std::borrow::Cow;

use oath_grants::Schema;
use serde::Serialize;

use super::grants::GrantFields;
use crate::auth::middleware::AdminUser;
use crate::models::authorization::OAuthClient;
use crate::templates::View;

/// What one client may do in another, as a line of the other's page.
#[derive(Debug, Serialize)]
pub struct ClientGrantsRow {
    /// The client which holds the grants.
    pub client_id: String,
    /// Its display name, or its id if it is not registered.
    pub client_name: String,
    /// Why its grants have no effect, in a word or two, if they have none.
    pub inactive: Option<&'static str>,
    /// Whether the editor can show it: a client which exists and can hold grants.
    pub editable: bool,
    /// The grants the record holds.
    pub grants: Vec<GrantFields>,
}

/// The clients which could be given grants in a client (`client-grants-add.html`).
#[derive(Debug, Serialize)]
pub struct ChooseClientView<'a> {
    /// The client the grants would be in.
    pub client: &'a OAuthClient,
    /// Its grants schema, if it has one. Without one nothing can be granted.
    pub schema: Option<Schema>,
    /// The clients which can hold grants and have no record there.
    pub subjects: Vec<OAuthClient>,
    /// The administrator viewing the page.
    pub user: &'a AdminUser,
    /// The navigation entry to mark as current.
    pub page: &'static str,
}

impl View for ChooseClientView<'_> {
    const TEMPLATE: &'static str = "client-grants-add.html";
}

/// The editor for one client's record in another (`client-grants-edit.html`).
#[derive(Debug, Serialize)]
pub struct ClientGrantsEditView<'a> {
    /// The client the grants are in.
    pub client: &'a OAuthClient,
    /// The client which holds them.
    pub subject: &'a OAuthClient,
    /// The grants schema of `client`, if it has one. Without one nothing can be granted.
    pub schema: Option<&'a Schema>,
    /// The grants the form holds.
    pub grants: Vec<GrantFields>,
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

impl View for ClientGrantsEditView<'_> {
    const TEMPLATE: &'static str = "client-grants-edit.html";
}
