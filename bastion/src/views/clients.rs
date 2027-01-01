//! Administering OAuth clients.

use std::borrow::Cow;

use oath_grants::Schema;
use serde::Serialize;

use super::client_grants::ClientGrantsRow;
use super::people::AccountAccessRow;
use super::publishers::PublisherRow;
use crate::auth::middleware::AdminUser;
use crate::models::authorization::OAuthClient;
use crate::templates::View;

/// OAuth client registration form (`register-client.html`).
#[derive(Debug, Serialize)]
pub struct RegisterClientView<'a> {
    pub error: Option<Cow<'a, str>>,
    pub csrf: String,
    pub user: &'a AdminUser,
}

impl View for RegisterClientView<'_> {
    const TEMPLATE: &'static str = "register-client.html";
}

/// OAuth client view (`client.html`).
#[derive(Debug, Serialize)]
pub struct ClientView<'a> {
    pub client: &'a OAuthClient,
    /// The settings form: as stored, or as submitted if that was refused.
    pub fields: ClientFields,
    pub error: Option<Cow<'a, str>>,
    pub publishers: Vec<PublisherRow>,
    /// What the client's managers may configure for its publishers, if they may.
    pub ceiling: Option<bastion_api::PublisherCeiling>,
    /// The client's grants schema, if it has one.
    pub schema: Option<Schema>,
    /// The accounts which hold grants or roles in this client.
    pub accounts: Vec<AccountAccessRow>,
    /// The other clients which hold grants in this client.
    pub client_grants: Vec<ClientGrantsRow>,
    pub user: &'a AdminUser,
    pub page: &'static str,
    pub csrf: String,
}

impl View for ClientView<'_> {
    const TEMPLATE: &'static str = "client.html";
}

/// The editable fields of a client, as the form shows them.
#[derive(Debug, Serialize)]
pub struct ClientFields {
    pub name: String,
    pub domains: Vec<String>,
    /// Exact redirect URIs. Empty if the client is matched by `domains`.
    pub redirect_uris: Vec<String>,
    pub service_scopes: Vec<String>,
    /// The resource servers the client may ask for tokens for.
    pub resources: Vec<String>,
    /// Whether the client may issue device codes.
    pub device: bool,
}

impl From<&OAuthClient> for ClientFields {
    fn from(client: &OAuthClient) -> Self {
        Self {
            name: client.name.clone(),
            domains: client.domains.clone(),
            redirect_uris: client.redirect_uris.clone(),
            service_scopes: client.service_scopes.to_vec_string(),
            resources: client.resources.clone(),
            device: client.may_use_device_flow(),
        }
    }
}

/// OAuth client listing page (`clients.html`).
#[derive(Debug, Serialize)]
pub struct ClientsView<'a> {
    pub clients: Vec<OAuthClient>,
    pub user: &'a AdminUser,
    pub page: &'static str,
    pub csrf: String,
}

impl View for ClientsView<'_> {
    const TEMPLATE: &'static str = "clients.html";
}

/// One-time client secret display (`client-secret.html`).
#[derive(Debug, Serialize)]
pub struct ClientSecretView<'a> {
    pub client_id: &'a str,
    pub client_secret: &'a str,
    /// What kind of secret it is.
    pub label: &'static str,
    pub heading: &'static str,
    pub user: &'a AdminUser,
}

impl View for ClientSecretView<'_> {
    const TEMPLATE: &'static str = "client-secret.html";
}
