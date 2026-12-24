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
    /// The kind of resource the grant is for.
    pub kind: String,
    /// Which resources of that kind.
    pub pattern: String,
    /// What it permits on them.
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
    /// The kind's name.
    pub name: String,
    /// The name of the matcher, such as `repository`.
    pub pattern: String,
    /// The actions, in the order they are written.
    pub actions: Vec<String>,
}

/// The editable fields of a grants schema, as the form shows them.
#[derive(Debug, Default, Clone, Serialize)]
pub struct SchemaFields {
    /// The kinds of resource.
    pub kinds: Vec<KindFields>,
    /// The kind assumed when a grant names none.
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
    /// The client whose schema this is.
    pub client: &'a OAuthClient,
    /// What the form holds.
    pub fields: SchemaFields,
    /// Whether the client has a schema stored, as opposed to the form's blank start.
    pub exists: bool,
    /// The matchers a kind may use.
    pub patterns: [&'static str; 3],
    /// Why the last submission was refused.
    pub error: Option<Cow<'a, str>>,
    /// The form's CSRF token.
    pub csrf: String,
    /// The administrator viewing the page.
    pub user: &'a AdminUser,
    /// The navigation entry to mark as current.
    pub page: &'static str,
}

impl View for GrantsSchemaView<'_> {
    const TEMPLATE: &'static str = "grants-schema.html";
}

/// One grant of one publisher, as a row of the overview.
#[derive(Debug, Serialize)]
pub struct GrantRow {
    /// The client the publisher belongs to.
    pub client_id: String,
    /// The client's display name.
    pub client_name: String,
    /// The publisher.
    pub publisher_id: String,
    /// The issuer whose tokens it trusts.
    pub issuer: String,
    /// The claims a token must carry to be this publisher's.
    pub claims: Vec<ClaimRule>,
    /// The kind of resource the grant is for.
    pub kind: String,
    /// Which resources of that kind.
    pub pattern: String,
    /// What it permits on them.
    pub actions: Vec<String>,
}

/// The grants overview (`grants.html`).
#[derive(Debug, Serialize)]
pub struct GrantsView<'a> {
    /// The grants which pass the filters.
    pub rows: Vec<GrantRow>,
    /// The clients which have publishers with grants, for the filter to offer.
    pub clients: Vec<(String, String)>,
    /// The kinds which grants use, for the filter to offer.
    pub kinds: Vec<String>,
    /// The client filtered by, or empty.
    pub filter_client: String,
    /// The kind filtered by, or empty.
    pub filter_kind: String,
    /// The target filtered by, or empty.
    pub filter_target: String,
    /// Publishers which hold no grants at all.
    pub without_grants: usize,
    /// The administrator viewing the page.
    pub user: &'a AdminUser,
    /// The navigation entry to mark as current.
    pub page: &'static str,
}

impl View for GrantsView<'_> {
    const TEMPLATE: &'static str = "grants.html";
}

/// An empty row of the grants editor, offered when the person adds a grant (`grant-row.html`).
#[derive(Debug, Serialize)]
pub struct GrantRowView<'a> {
    /// The client being edited.
    pub client: &'a OAuthClient,
    /// Its grants schema, which decides what the row offers.
    pub schema: &'a Schema,
    /// The row's fields.
    pub grant: GrantFields,
}

impl View for GrantRowView<'_> {
    const TEMPLATE: &'static str = "grant-row.html";
}

/// The actions of one kind as checkboxes, offered when the person picks a kind
/// (`grant-actions.html`).
#[derive(Debug, Serialize)]
pub struct GrantActionsView<'a> {
    /// The actions the kind allows.
    pub actions: &'a [String],
    /// The actions already chosen.
    pub selected: &'a [String],
}

impl View for GrantActionsView<'_> {
    const TEMPLATE: &'static str = "grant-actions.html";
}

/// An empty kind of the schema editor, offered when the person adds one (`schema-kind.html`).
#[derive(Debug, Serialize)]
pub struct SchemaKindView<'a> {
    /// The client whose schema is being edited.
    pub client_id: &'a str,
    /// The matchers a kind may use.
    pub patterns: [&'static str; 3],
    /// The row's fields.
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
