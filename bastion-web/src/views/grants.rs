//! Publishers' grants, and the schema they fit.

use std::borrow::Cow;

use oath_grants::{Detail, Schema};
use serde::Serialize;

use bastion_api::ClaimRule;

use crate::auth::middleware::AdminUser;
use crate::models::authorization::OAuthClient;
use crate::templates::View;

/// One grant, as a row of the publisher form.
#[derive(Debug, Default, Clone, Serialize)]
pub struct GrantFields {
    pub kind: String,
    pub pattern: String,
    pub actions: Vec<String>,
}

impl From<&Detail> for GrantFields {
    fn from(detail: &Detail) -> Self {
        Self {
            kind: detail.kind.clone(),
            pattern: detail.identifier.clone(),
            actions: detail.actions.clone(),
        }
    }
}

/// One kind of a grants schema, as a row of its form.
#[derive(Debug, Default, Clone, Serialize)]
pub struct KindFields {
    pub name: String,
    /// The name of the matcher, such as `repository`.
    pub pattern: String,
    /// The actions, in the order they are written.
    pub actions: Vec<String>,
}

/// The editable fields of a grants schema, as the form shows them.
#[derive(Debug, Default, Clone, Serialize)]
pub struct SchemaFields {
    pub kinds: Vec<KindFields>,
    pub default_kind: String,
    /// The roles a person's record may hold, as one line of names the form can edit.
    pub roles: String,
}

impl From<&Schema> for SchemaFields {
    fn from(schema: &Schema) -> Self {
        Self {
            kinds: schema
                .kinds()
                .map(|(name, kind)| KindFields {
                    name: name.to_owned(),
                    pattern: kind.pattern.as_str().to_owned(),
                    actions: kind.actions.clone(),
                })
                .collect(),
            default_kind: schema.default_name().unwrap_or_default().to_owned(),
            roles: schema.roles().collect::<Vec<_>>().join(" "),
        }
    }
}

/// The matchers a kind may use, for a form to offer.
pub const PATTERN_KINDS: [&str; 3] = ["repository", "dns-host", "name-prefix"];

/// A client's grants schema (`grants-schema.html`).
#[derive(Debug, Serialize)]
pub struct GrantsSchemaView<'a> {
    pub client: &'a OAuthClient,
    pub fields: SchemaFields,
    /// Whether the client has a schema stored, as opposed to the form's blank start.
    pub exists: bool,
    pub patterns: [&'static str; 3],
    pub error: Option<Cow<'a, str>>,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for GrantsSchemaView<'_> {
    const TEMPLATE: &'static str = "grants-schema.html";
}

/// One grant of one publisher, as a row of the overview.
#[derive(Debug, Serialize)]
pub struct GrantRow {
    pub client_id: String,
    pub client_name: String,
    pub publisher_id: String,
    pub issuer: String,
    pub claims: Vec<ClaimRule>,
    pub kind: String,
    pub pattern: String,
    pub actions: Vec<String>,
}

/// The grants overview (`grants.html`).
#[derive(Debug, Serialize)]
pub struct GrantsView<'a> {
    pub rows: Vec<GrantRow>,
    /// The clients which have publishers with grants, for the filter to offer.
    pub clients: Vec<(String, String)>,
    pub kinds: Vec<String>,
    pub filter_client: String,
    pub filter_kind: String,
    pub filter_target: String,
    /// Publishers which hold no grants at all.
    pub without_grants: usize,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for GrantsView<'_> {
    const TEMPLATE: &'static str = "grants.html";
}

/// An empty row of the grants editor, offered when the person adds a grant (`grant-row.html`).
#[derive(Debug, Serialize)]
pub struct GrantRowView<'a> {
    pub client: &'a OAuthClient,
    pub schema: &'a Schema,
    pub grant: GrantFields,
}

impl View for GrantRowView<'_> {
    const TEMPLATE: &'static str = "grant-row.html";
}

/// The actions of one kind as checkboxes, offered when the person picks a kind
/// (`grant-actions.html`).
#[derive(Debug, Serialize)]
pub struct GrantActionsView<'a> {
    pub actions: &'a [String],
    pub selected: &'a [String],
}

impl View for GrantActionsView<'_> {
    const TEMPLATE: &'static str = "grant-actions.html";
}

/// An empty kind of the schema editor, offered when the person adds one (`schema-kind.html`).
#[derive(Debug, Serialize)]
pub struct SchemaKindView<'a> {
    pub client_id: &'a str,
    pub patterns: [&'static str; 3],
    pub kind: KindFields,
}

impl View for SchemaKindView<'_> {
    const TEMPLATE: &'static str = "schema-kind.html";
}

/// An empty action input, offered when the person adds an action to a kind
/// (`schema-action.html`).
#[derive(Debug, Serialize)]
pub struct SchemaActionView {}

impl View for SchemaActionView {
    const TEMPLATE: &'static str = "schema-action.html";
}
