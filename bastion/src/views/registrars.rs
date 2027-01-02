//! Administering registrars.

use std::borrow::Cow;

use serde::Serialize;

use crate::auth::middleware::AdminUser;
use crate::templates::View;

/// A registrar, as a row of a list or the head of its page.
#[derive(Debug, Serialize)]
pub struct RegistrarSummary {
    pub id: String,
    pub name: String,
    pub namespaces: String,
    pub operations: String,
    /// `active`, `expired` or `revoked`.
    pub status: &'static str,
    /// When it ends or ended, if it does.
    pub status_detail: Option<String>,
    pub created_at: String,
    /// How many clients are in its namespaces.
    pub clients: usize,
}

/// The registrars page (`registrars.html`).
#[derive(Debug, Serialize)]
pub struct RegistrarsView<'a> {
    pub registrars: Vec<RegistrarSummary>,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RegistrarsView<'_> {
    const TEMPLATE: &'static str = "registrars.html";
}

/// The form for a new registrar (`register-registrar.html`).
#[derive(Debug, Serialize)]
pub struct RegisterRegistrarView<'a> {
    pub error: Option<Cow<'a, str>>,
    pub fields: RegistrarFields,
    /// The namespaces whose ceilings come from files, if any.
    pub file_namespaces: String,
    /// Whether the form asks for no ceiling, because none would be used.
    pub files_only: bool,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RegisterRegistrarView<'_> {
    const TEMPLATE: &'static str = "register-registrar.html";
}

/// The form which edits a registrar's operations and ceiling (`edit-registrar.html`).
#[derive(Debug, Serialize)]
pub struct EditRegistrarView<'a> {
    pub error: Option<Cow<'a, str>>,
    pub registrar: RegistrarSummary,
    pub fields: RegistrarFields,
    /// The registrar's namespaces whose ceilings come from files, if any.
    pub file_namespaces: String,
    /// Whether that is all of them, so that the form has no ceiling.
    pub files_only: bool,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for EditRegistrarView<'_> {
    const TEMPLATE: &'static str = "edit-registrar.html";
}

/// What the new registrar form holds, so a refused form is filled in again.
#[derive(Debug, Serialize)]
pub struct RegistrarFields {
    pub name: String,
    pub namespaces: Vec<String>,
    pub rotate_secret: bool,
    pub publishers: bool,
    pub delete: bool,
    pub service_scopes: Vec<String>,
    pub device: bool,
    pub audit: bool,
    pub resources: Vec<String>,
    pub redirect_hosts: Vec<String>,
    pub confidential: bool,
    pub public: bool,
    pub service_secret: bool,
    pub expires_in_days: String,
    pub credential_days: String,
}

impl Default for RegistrarFields {
    fn default() -> Self {
        Self {
            name: String::new(),
            namespaces: Vec::new(),
            rotate_secret: false,
            publishers: false,
            delete: false,
            service_scopes: Vec::new(),
            device: false,
            audit: false,
            resources: Vec::new(),
            redirect_hosts: Vec::new(),
            confidential: true,
            public: false,
            service_secret: false,
            expires_in_days: String::new(),
            credential_days: "90".to_owned(),
        }
    }
}

/// One credential of a registrar.
#[derive(Debug, Serialize)]
pub struct CredentialRow {
    pub id: String,
    pub name: String,
    pub status: String,
    pub active: bool,
    pub last_used: Option<String>,
}

/// One client in a registrar's namespaces.
#[derive(Debug, Serialize)]
pub struct RegistrarClientRow {
    pub client_id: String,
    pub name: String,
    pub confidential: bool,
    /// Whether it has a secret or a service secret, which enabling would replace.
    pub has_secret: bool,
    pub disabled_reason: Option<String>,
    pub disabled: bool,
    /// What puts it over the registrar's ceiling now, if anything.
    pub over_ceiling: Option<String>,
}

/// A ceiling for a namespace, on a registrar's page.
#[derive(Debug, Serialize)]
pub struct CeilingRow {
    pub namespace: String,
    pub redirect_hosts: String,
    pub kinds: String,
    pub service_scopes: String,
    pub capabilities: String,
    pub resources: String,
}

/// A ceiling which a file holds.
#[derive(Debug, Serialize)]
pub struct FileCeilingRow {
    pub file: String,
    #[serde(flatten)]
    pub row: CeilingRow,
}

/// A registrar key which a file holds.
#[derive(Debug, Serialize)]
pub struct KeyRow {
    pub thumbprint: String,
    pub namespace: String,
    pub operations: String,
    pub file: String,
}

/// A namespace ceiling the registrar stores.
#[derive(Debug, Serialize)]
pub struct StoredCeilingRow {
    /// Whether the files give this namespace's ceiling, so that this one is not used.
    pub from_files: bool,
    #[serde(flatten)]
    pub row: CeilingRow,
}

/// The form which adds or edits a namespace ceiling (`registrar-ceiling.html`).
#[derive(Debug, Serialize)]
pub struct NamespaceCeilingView<'a> {
    pub error: Option<Cow<'a, str>>,
    pub registrar: RegistrarSummary,
    pub namespace: String,
    /// Whether the form is adding, so it asks for the namespace.
    pub new: bool,
    pub fields: RegistrarFields,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for NamespaceCeilingView<'_> {
    const TEMPLATE: &'static str = "registrar-ceiling.html";
}

/// A registrar's page (`registrar.html`).
#[derive(Debug, Serialize)]
pub struct RegistrarView<'a> {
    pub registrar: RegistrarSummary,
    pub ceiling_service_scopes: String,
    pub ceiling_capabilities: String,
    pub ceiling_resources: String,
    pub ceiling_redirect_hosts: String,
    pub ceiling_kinds: String,
    /// Whether every namespace takes its ceiling from files, so that the stored one above is
    /// not used.
    pub files_only: bool,
    /// The registrar's namespaces whose ceilings come from files, if any.
    pub file_namespaces: String,
    pub namespace_ceilings: Vec<StoredCeilingRow>,
    pub file_ceilings: Vec<FileCeilingRow>,
    /// What is wrong with each file or directory left out.
    pub file_errors: Vec<String>,
    pub keys: Vec<KeyRow>,
    /// What is wrong with each key left out on its own.
    pub key_errors: Vec<String>,
    pub credentials: Vec<CredentialRow>,
    pub clients: Vec<RegistrarClientRow>,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RegistrarView<'_> {
    const TEMPLATE: &'static str = "registrar.html";
}

/// The page which says what revoking a registrar would do (`revoke-registrar.html`).
#[derive(Debug, Serialize)]
pub struct RevokeRegistrarView<'a> {
    pub registrar: RegistrarSummary,
    pub clients: Vec<String>,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RevokeRegistrarView<'_> {
    const TEMPLATE: &'static str = "revoke-registrar.html";
}

/// A registrar's credential, shown once (`registrar-secret.html`).
#[derive(Debug, Serialize)]
pub struct RegistrarSecretView<'a> {
    pub registrar_id: String,
    pub registrar_name: String,
    pub namespaces: String,
    pub credential_name: String,
    pub expires: String,
    pub credential: &'a str,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RegistrarSecretView<'_> {
    const TEMPLATE: &'static str = "registrar-secret.html";
}
