//! Administration pages for what clients, acting as themselves, may do in each other (see
//! `reference/GRANTS.md`).
//!
//! The pages are the web form of the client grants API, and share its checks and its audit.

use std::borrow::Cow;
use std::collections::HashSet;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use bastion_api::ClientGrantsRecord;
use http::StatusCode;
use oath_grants::Schema;

use super::api::client_grants::{fit, may_hold_grants, remove, store};
use crate::auth::middleware::AdminUser;
use crate::csrf::CsrfToken;
use crate::error::Result;
use crate::models::OAuthClient;
use crate::oauth::pages::{client_not_found, missing_value, parse_grants};
use crate::oauth::publishing::PublishingState;
use crate::views::client_grants::{ChooseClientView, ClientGrantsEditView, ClientGrantsRow};
use crate::views::general::ErrorView;
use crate::views::grants::GrantFields;

/// The clients which hold grants in `client`, for its page, sorted by name. They are read one at
/// a time, as a client has few of them.
///
/// A registrar may give grants to an id which is not registered, and they take effect if it ever
/// is, so those are listed too.
pub async fn rows_for_client(
    state: &PublishingState,
    client: &OAuthClient,
) -> Result<Vec<ClientGrantsRow>> {
    let mut rows = Vec::new();
    for record in state
        .db
        .client_grants()
        .for_client(&client.client_id)
        .await?
    {
        let subject = state.db.clients().get(&record.subject).await?;
        let inactive = match &subject {
            None => Some("not registered"),
            Some(subject) if may_hold_grants(subject).is_err() => Some("public"),
            Some(subject) if subject.is_disabled() => Some("disabled"),
            Some(_) => None,
        };
        rows.push(ClientGrantsRow {
            editable: subject
                .as_ref()
                .is_some_and(|subject| may_hold_grants(subject).is_ok()),
            inactive,
            grants: fields(&record),
            client_name: subject.map_or_else(|| record.subject.clone(), |subject| subject.name),
            client_id: record.subject,
        });
    }
    rows.sort_by(|a, b| a.client_name.cmp(&b.client_name));
    Ok(rows)
}

fn fields(record: &ClientGrantsRecord) -> Vec<GrantFields> {
    record.grants.iter().map(GrantFields::from).collect()
}

/// The page to choose which client to give grants in this one: those which can hold grants and
/// have no record here.
pub async fn choose_client_page(
    State(state): State<PublishingState>,
    user: AdminUser,
    Path(client_id): Path<String>,
) -> Result<Response> {
    let Some(client) = state.db.clients().get(&client_id).await? else {
        return client_not_found(&state.templates, &user, "No such client.".into());
    };
    let holders: HashSet<String> = state
        .db
        .client_grants()
        .for_client(&client_id)
        .await?
        .into_iter()
        .map(|record| record.subject)
        .collect();
    let mut subjects = state.db.clients().list().await?;
    subjects.retain(|subject| {
        subject.client_id != client_id
            && may_hold_grants(subject).is_ok()
            && !holders.contains(&subject.client_id)
    });
    subjects.sort_by(|a, b| a.name.cmp(&b.name));

    let html = state.templates.view(&ChooseClientView {
        client: &client,
        schema: state.db.grant_schemas().get(&client_id).await?,
        subjects,
        user: &user,
        page: "client",
    })?;
    Ok(html.into_response())
}

/// The form of the editor. Read from the raw body because each grant repeats its inputs.
#[derive(Debug)]
struct ClientGrantsForm {
    grants: Vec<GrantFields>,
    /// Whether there was no record when the form was shown.
    adding: bool,
    csrf: String,
}

impl ClientGrantsForm {
    fn parse(source: &[u8]) -> Result<Self> {
        let mut grants: Vec<GrantFields> = Vec::new();
        let mut adding = false;
        let mut csrf = None;

        for (key, value) in form_urlencoded::parse(source).into_owned() {
            match key.as_str() {
                // A grant is a kind, then its pattern, then each action ticked: the kind starts
                // the next grant, as the form lists them in order.
                "grant-kind" => grants.push(GrantFields {
                    kind: value,
                    ..Default::default()
                }),
                "grant-pattern" => {
                    grants
                        .last_mut()
                        .ok_or_else(|| missing_value("grant-kind"))?
                        .pattern = value
                }
                "grant-action" => grants
                    .last_mut()
                    .ok_or_else(|| missing_value("grant-kind"))?
                    .actions
                    .push(value),
                "adding" => adding = true,
                "csrf" => csrf = Some(value),
                _ => {}
            }
        }
        Ok(Self {
            grants,
            adding,
            csrf: csrf.ok_or_else(|| missing_value("csrf"))?,
        })
    }
}

/// The two clients of a record, and what may be granted, found or refused as a page.
struct Pair {
    client: OAuthClient,
    subject: OAuthClient,
    /// The grants schema of `client`, if it has one.
    schema: Option<Schema>,
}

async fn pair(
    state: &PublishingState,
    user: &AdminUser,
    client_id: &str,
    subject_id: &str,
) -> Result<std::result::Result<Pair, Response>> {
    let clients = state.db.clients();
    let (Some(client), Some(subject)) = (
        clients.get(client_id).await?,
        clients.get(subject_id).await?,
    ) else {
        return Ok(Err(client_not_found(
            &state.templates,
            user,
            "No such client.".into(),
        )?));
    };
    if let Err(reason) = may_hold_grants(&subject) {
        let html = state.templates.view(&ErrorView {
            error: "Client Cannot Hold Grants".into(),
            error_description: Some(reason.into()),
            user: Some(&user.user),
        })?;
        return Ok(Err((StatusCode::BAD_REQUEST, html).into_response()));
    }
    let schema = state.db.grant_schemas().get(client_id).await?;
    Ok(Ok(Pair {
        client,
        subject,
        schema,
    }))
}

/// The editor as a page, with why the last submission was refused, if it was.
fn editor(
    state: &PublishingState,
    user: &AdminUser,
    csrf: &CsrfToken,
    pair: &Pair,
    grants: Vec<GrantFields>,
    exists: bool,
    refused: Option<(StatusCode, String)>,
) -> Result<Response> {
    let (status, error) = match refused {
        Some((status, message)) => (status, Some(Cow::Owned(message))),
        None => (StatusCode::OK, None),
    };
    let html = state.templates.view(&ClientGrantsEditView {
        client: &pair.client,
        subject: &pair.subject,
        schema: pair.schema.as_ref(),
        grants,
        exists,
        error,
        csrf: csrf.generate(),
        user,
        page: "client",
    })?;
    Ok((status, html).into_response())
}

/// The editor for what one client may do in another.
pub async fn edit_client_grants_page(
    State(state): State<PublishingState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path((client_id, subject_id)): Path<(String, String)>,
) -> Result<Response> {
    let pair = match pair(&state, &user, &client_id, &subject_id).await? {
        Ok(pair) => pair,
        Err(page) => return Ok(page),
    };
    let record = state
        .db
        .client_grants()
        .get(&client_id, &subject_id)
        .await?;
    let grants = record.as_ref().map(fields).unwrap_or_default();
    editor(&state, &user, &csrf, &pair, grants, record.is_some(), None)
}

/// Save what one client may do in another.
///
/// Replaces the record, as the API does, and is refused with the form shown back when it does
/// not fit the client's schema. A form which was shown for a new record does not replace one made
/// since: the editor comes back with what that record holds.
#[tracing::instrument(skip_all, fields(%client_id, %subject_id))]
pub async fn edit_client_grants_form(
    State(state): State<PublishingState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path((client_id, subject_id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Response> {
    let pair = match pair(&state, &user, &client_id, &subject_id).await? {
        Ok(pair) => pair,
        Err(page) => return Ok(page),
    };
    let form = match ClientGrantsForm::parse(&body) {
        Ok(form) => form,
        Err(bad_request) => return Ok(bad_request.into_response()),
    };
    csrf.verify(&form.csrf)?;

    let record = state
        .db
        .client_grants()
        .get(&client_id, &subject_id)
        .await?;
    if let Some(record) = record.as_ref().filter(|_| form.adding) {
        let message = "This client was given grants here after you opened the form. \
                       Nothing was saved: these are the grants it has now."
            .to_owned();
        let refused = Some((StatusCode::CONFLICT, message));
        return editor(&state, &user, &csrf, &pair, fields(record), true, refused);
    }

    // Without a schema there is nothing to read the rows against, and `fit` says so.
    let grants = match &pair.schema {
        Some(schema) => parse_grants(Some(schema), &form.grants, &[]),
        None => Ok(Vec::new()),
    }
    .and_then(|grants| fit(pair.schema.as_ref(), &grants).map(|()| grants));
    let grants = match grants {
        Ok(grants) => grants,
        Err(message) => {
            let refused = Some((StatusCode::BAD_REQUEST, message));
            let exists = record.is_some();
            return editor(&state, &user, &csrf, &pair, form.grants, exists, refused);
        }
    };

    tracing::info!(admin = %user.id(), "Setting client grants");
    store(&state, &user.caller(), &client_id, &subject_id, &grants).await?;
    Ok(Redirect::to(&format!("/clients/{client_id}/?saved=1")).into_response())
}

/// Delete what one client may do in another.
pub async fn delete_client_grants_form(
    State(state): State<PublishingState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path((client_id, subject_id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Response> {
    let form = match ClientGrantsForm::parse(&body) {
        Ok(form) => form,
        Err(bad_request) => return Ok(bad_request.into_response()),
    };
    csrf.verify(&form.csrf)?;
    remove(&state, &user.caller(), &client_id, &subject_id).await?;
    Ok(Redirect::to(&format!("/clients/{client_id}/")).into_response())
}
