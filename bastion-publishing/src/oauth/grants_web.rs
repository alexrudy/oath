//! Administration pages for grants: a client's grants schema, and an overview of what every
//! trusted publisher may do.
//!
//! The grants of one publisher are edited on the publisher's own form (see [`super::publisher_web`]).

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use http::StatusCode;
use oath_grants::{Grant, Grants, PatternKind, Schema};
use serde::Deserialize;

use crate::auth::middleware::AdminUser;
use crate::csrf::CsrfToken;
use crate::error::Result;
use crate::models::AuditAction;
use crate::oauth::pages::{client_not_found, missing_value};
use crate::oauth::publishing::PublishingState;
use crate::views::grants::{
    GrantActionsView, GrantFields, GrantRow, GrantRowView, GrantsSchemaView, GrantsView,
    KindFields, PATTERN_KINDS, SchemaActionView, SchemaFields, SchemaKindView,
};
use bastion_api::ClaimRule;

// ============================================================================
// The grants schema of a client
// ============================================================================

/// The form of the schema page. Read from the raw body because each kind repeats three inputs.
#[derive(Debug)]
struct SchemaForm {
    fields: SchemaFields,
    csrf: String,
}

impl SchemaForm {
    fn parse(source: &[u8]) -> Result<Self> {
        let mut kinds: Vec<KindFields> = Vec::new();
        let mut default_kind = String::new();
        let mut roles = String::new();
        let mut csrf = None;

        for (key, value) in form_urlencoded::parse(source).into_owned() {
            match key.as_str() {
                // A kind's name comes first in its row, so it starts the next kind.
                "kind-name" => kinds.push(KindFields {
                    name: value.trim().to_owned(),
                    ..Default::default()
                }),
                "kind-pattern" => {
                    kinds
                        .last_mut()
                        .ok_or_else(|| missing_value("kind-name"))?
                        .pattern = value
                }
                "kind-action" => kinds
                    .last_mut()
                    .ok_or_else(|| missing_value("kind-name"))?
                    .actions
                    .push(value),
                "default-kind" => default_kind = value.trim().to_owned(),
                "roles" => roles = value,
                "csrf" => csrf = Some(value),
                _ => {}
            }
        }
        // A row left blank is not a kind.
        kinds.retain(|kind| {
            !(kind.name.is_empty() && kind.actions.iter().all(|a| a.trim().is_empty()))
        });

        Ok(Self {
            fields: SchemaFields {
                kinds,
                default_kind,
                roles,
            },
            csrf: csrf.ok_or_else(|| missing_value("csrf"))?,
        })
    }
}

/// A name that can sit in the written form of a grant, which is `kind:pattern=a,b`.
fn is_word(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

fn pattern_kind(name: &str) -> Option<PatternKind> {
    match name {
        "repository" => Some(PatternKind::Repository),
        "dns-host" => Some(PatternKind::DnsHost),
        "name-prefix" => Some(PatternKind::NamePrefix),
        _ => None,
    }
}

/// The schema a form describes, or a message fit for the person when it describes none.
fn schema_from_fields(fields: &SchemaFields) -> Result<Schema, String> {
    let mut schema = Schema::new();
    let mut seen = BTreeSet::new();
    for kind in &fields.kinds {
        if !is_word(&kind.name) {
            return Err(format!(
                "{:?} is not a kind name: use letters, digits, `-`, `_` and `.`.",
                kind.name
            ));
        }
        if !seen.insert(kind.name.as_str()) {
            return Err(format!("The kind {} is given more than once.", kind.name));
        }
        let pattern = pattern_kind(&kind.pattern)
            .ok_or_else(|| format!("{:?} is not a pattern type.", kind.pattern))?;

        let mut actions: Vec<&str> = Vec::new();
        for action in kind
            .actions
            .iter()
            .map(|action| action.trim())
            .filter(|action| !action.is_empty())
        {
            if !is_word(action) {
                return Err(format!(
                    "{action:?} is not an action name: use letters, digits, `-`, `_` and `.`."
                ));
            }
            if !actions.contains(&action) {
                actions.push(action);
            }
        }
        if actions.is_empty() {
            return Err(format!("The kind {} needs at least one action.", kind.name));
        }
        schema = schema.kind(kind.name.as_str(), pattern, actions);
    }
    if !fields.default_kind.is_empty() {
        if !seen.contains(fields.default_kind.as_str()) {
            return Err(format!(
                "The default kind {} is not one of the kinds.",
                fields.default_kind
            ));
        }
        schema = schema.default_kind(fields.default_kind.as_str());
    }
    // Roles are separated by spaces or commas.
    for role in fields
        .roles
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|role| !role.is_empty())
    {
        if !is_word(role) {
            return Err(format!(
                "{role:?} is not a role name: use letters, digits, `-`, `_` and `.`."
            ));
        }
        schema = schema.role(role);
    }
    if schema.kinds().next().is_none() && schema.roles().next().is_none() {
        return Err("A schema needs at least one kind of thing or one role.".into());
    }
    Ok(schema)
}

/// Page showing and editing the grants schema of a client.
pub async fn grants_schema_page(
    State(state): State<PublishingState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
) -> Result<Response> {
    let Some(client) = state.db.clients().get(&client_id).await? else {
        return client_not_found(&state.templates, &user, "No such client.".into());
    };
    let stored = state.db.grant_schemas().get(&client_id).await?;
    let fields = match &stored {
        Some(schema) => SchemaFields::from(schema),
        // Something to start from, which the form keeps if the person only wants to look.
        None => SchemaFields {
            kinds: vec![KindFields {
                pattern: "repository".into(),
                actions: vec![String::new()],
                ..Default::default()
            }],
            default_kind: String::new(),
            roles: String::new(),
        },
    };
    let html = state.templates.view(&GrantsSchemaView {
        client: &client,
        fields,
        exists: stored.is_some(),
        patterns: PATTERN_KINDS,
        error: None,
        csrf: csrf.generate(),
        user: &user,
        page: "client",
    })?;
    Ok(html.into_response())
}

/// Save the grants schema of a client.
///
/// Refused, with the form shown back, when it is not a schema or when a publisher, another client
/// or an account holds something in the client that the new schema does not allow, so a stored
/// grant is always one that fits.
#[tracing::instrument(skip_all, fields(client_id = %client_id))]
pub async fn grants_schema_form(
    State(state): State<PublishingState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
    form: Bytes,
) -> Result<Response> {
    let Some(client) = state.db.clients().get(&client_id).await? else {
        return client_not_found(&state.templates, &user, "No such client.".into());
    };
    let form = match SchemaForm::parse(&form) {
        Ok(form) => form,
        Err(bad_request) => return Ok(bad_request.into_response()),
    };
    csrf.verify(&form.csrf)?;

    let refused = |message: String| async {
        let html = state.templates.view(&GrantsSchemaView {
            client: &client,
            fields: form.fields.clone(),
            exists: state.db.grant_schemas().get(&client_id).await?.is_some(),
            patterns: PATTERN_KINDS,
            error: Some(Cow::Owned(message)),
            csrf: csrf.generate(),
            user: &user,
            page: "client",
        })?;
        Ok::<_, crate::error::Error>((StatusCode::BAD_REQUEST, html).into_response())
    };

    let schema = match schema_from_fields(&form.fields) {
        Ok(schema) => schema,
        Err(message) => return refused(message).await,
    };
    if let Err(message) = crate::models::roles::check_schema_roles(&schema) {
        return refused(message).await;
    }
    for publisher in state.db.trusted_publishers().for_client(&client_id).await? {
        if let Err(error) = Grants::from_details(&schema, &publisher.grants) {
            return refused(format!(
                "The grants of publisher {} would no longer fit: {error}. \
                 Change that publisher's grants first.",
                publisher.id
            ))
            .await;
        }
    }

    for record in state.db.client_grants().for_client(&client_id).await? {
        if let Err(error) = Grants::from_details(&schema, &record.grants) {
            return refused(format!(
                "The grants of client {} would no longer fit: {error}. \
                 Change that client's grants first.",
                record.subject
            ))
            .await;
        }
    }

    for record in state.db.account_grants().for_client(&client_id).await? {
        let access = bastion_api::AccountGrants {
            grants: record.grants,
            roles: record.roles,
        };
        if let Err(error) = crate::models::roles::fit(Some(&schema), &access) {
            return refused(format!(
                "The access of account {} would no longer fit: {error}. \
                 Change that account's access first.",
                state.audit.account_label(record.account).await
            ))
            .await;
        }
    }

    tracing::info!(account_id = %user.id(), %client_id, "Setting grants schema");
    state
        .db
        .grant_schemas()
        .set(&client_id, &schema, false)
        .await?;
    state
        .audit
        .record(
            &user.caller(),
            AuditAction::GrantsSchemaSet,
            format!("client {client_id}"),
            None,
        )
        .await;

    Ok(Redirect::to(&format!("/clients/{client_id}/?saved=1")).into_response())
}

// ============================================================================
// Overview of the grants of every publisher
// ============================================================================

/// What the overview is filtered by. Blank means everything.
#[derive(Debug, Default, Deserialize)]
pub struct GrantsQuery {
    #[serde(default)]
    client: String,
    #[serde(default)]
    kind: String,
    /// A name, such as `acme/app`: only the grants that cover it.
    #[serde(default)]
    target: String,
}

/// Page listing the grants of every trusted publisher, which can be narrowed by client, by kind
/// and by a name the grants must cover.
pub async fn grants_page(
    State(state): State<PublishingState>,
    user: AdminUser,
    Query(query): Query<GrantsQuery>,
) -> Result<Response> {
    let names: HashMap<String, String> = state
        .db
        .clients()
        .list()
        .await?
        .into_iter()
        .map(|client| (client.client_id, client.name))
        .collect();
    let publishers = state.db.trusted_publishers().all().await?;

    let target = query.target.trim();
    let mut schemas: HashMap<String, Option<Schema>> = HashMap::new();
    let mut rows = Vec::new();
    let mut clients = BTreeSet::new();
    let mut kinds = BTreeSet::new();
    let mut without_grants = 0;

    for publisher in publishers {
        // A publisher whose client is gone is not shown: deleting a client deletes its
        // publishers, so it can only be a leftover.
        let Some(client_name) = names.get(&publisher.client_id) else {
            continue;
        };
        if !schemas.contains_key(&publisher.client_id) {
            let schema = state.db.grant_schemas().get(&publisher.client_id).await?;
            schemas.insert(publisher.client_id.clone(), schema);
        }
        let schema = schemas[&publisher.client_id].as_ref();

        if publisher.grants.is_empty() {
            if query.client.is_empty() || query.client == publisher.client_id {
                without_grants += 1;
            }
            continue;
        }
        clients.insert(publisher.client_id.clone());
        for detail in &publisher.grants {
            kinds.insert(detail.kind.clone());
        }

        if !query.client.is_empty() && query.client != publisher.client_id {
            continue;
        }
        for detail in &publisher.grants {
            if !query.kind.is_empty() && query.kind != detail.kind {
                continue;
            }
            // Only a grant that is understood can be said to cover a name.
            if !target.is_empty() {
                let covers = schema
                    .and_then(|schema| Grant::from_detail(schema, detail).ok())
                    .is_some_and(|grant| grant.covers(&detail.kind, target));
                if !covers {
                    continue;
                }
            }
            rows.push(GrantRow {
                client_id: publisher.client_id.clone(),
                client_name: client_name.clone(),
                publisher_id: publisher.id.to_string(),
                issuer: publisher.issuer.to_string(),
                claims: publisher
                    .claims
                    .iter()
                    .map(|(key, value)| ClaimRule {
                        key: key.clone(),
                        value: value.clone(),
                    })
                    .collect(),
                kind: detail.kind.clone(),
                pattern: detail.identifier.clone(),
                actions: detail.actions.clone(),
            });
        }
    }
    rows.sort_by(|a, b| {
        (&a.client_id, &a.kind, &a.pattern).cmp(&(&b.client_id, &b.kind, &b.pattern))
    });

    let html = state.templates.view(&GrantsView {
        rows,
        clients: clients
            .into_iter()
            .map(|id| {
                let name = names.get(&id).cloned().unwrap_or_default();
                (id, name)
            })
            .collect(),
        kinds: kinds.into_iter().collect(),
        filter_client: query.client,
        filter_kind: query.kind,
        filter_target: target.to_owned(),
        without_grants,
        user: &user,
        page: "grants",
    })?;
    Ok(html.into_response())
}

// ============================================================================
// Fragments of the grants editor on a publisher's form
// ============================================================================

/// An empty row for the grants editor, for the "Add grant" button to append.
pub async fn grant_row_fragment(
    State(state): State<PublishingState>,
    _user: AdminUser,
    Path(client_id): Path<String>,
) -> Result<Response> {
    let Some(client) = state.db.clients().get(&client_id).await? else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let Some(schema) = state.db.grant_schemas().get(&client_id).await? else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    // The kind a grant means when it names none, else the first.
    let kind = schema
        .default_name()
        .or_else(|| schema.kinds().next().map(|(name, _)| name))
        .unwrap_or_default()
        .to_owned();
    let html = state.templates.view(&GrantRowView {
        client: &client,
        schema: &schema,
        grant: GrantFields {
            kind,
            ..Default::default()
        },
    })?;
    Ok(html.into_response())
}

/// What a kind select asks for when it changes: that kind's actions, as checkboxes.
#[derive(Debug, Deserialize)]
pub struct ActionsQuery {
    #[serde(rename = "grant-kind", default)]
    kind: String,
}

/// The actions of one kind of a client's schema, as checkboxes.
pub async fn grant_actions_fragment(
    State(state): State<PublishingState>,
    _user: AdminUser,
    Path(client_id): Path<String>,
    Query(query): Query<ActionsQuery>,
) -> Result<Response> {
    let Some(schema) = state.db.grant_schemas().get(&client_id).await? else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let Some(kind) = schema.get(&query.kind) else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let html = state.templates.view(&GrantActionsView {
        actions: &kind.actions,
        selected: &[],
    })?;
    Ok(html.into_response())
}

/// An empty kind for the schema editor's "Add kind" button to append.
pub async fn schema_kind_fragment(
    State(state): State<PublishingState>,
    _user: AdminUser,
    Path(client_id): Path<String>,
) -> Result<Response> {
    let html = state.templates.view(&SchemaKindView {
        client_id: &client_id,
        patterns: PATTERN_KINDS,
        kind: KindFields {
            pattern: PATTERN_KINDS[0].to_owned(),
            actions: vec![String::new()],
            ..Default::default()
        },
    })?;
    Ok(html.into_response())
}

/// An empty action input for a kind's "Add action" button to append.
pub async fn schema_action_fragment(
    State(state): State<PublishingState>,
    _user: AdminUser,
) -> Result<Response> {
    Ok(state.templates.view(&SchemaActionView {})?.into_response())
}
