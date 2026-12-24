//! Administration pages for what people may do: the grants and roles Bastion keeps for each
//! account in each client (see `reference/PEOPLE_GRANTS.md`).
//!
//! The pages are the web form of the account grants API, and share its checks and its audit.

use std::borrow::Cow;
use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use bastion_api::{AccountGrants, AccountGrantsRecord};
use http::StatusCode;
use oath_grants::Schema;

use crate::auth::middleware::AdminUser;
use crate::csrf::CsrfToken;
use crate::error::{CommonError, Error, Result};
use crate::models::AccountId;
use crate::models::account::AccountInfo;
use crate::models::authorization::OAuthClient;
use crate::models::roles::BASTION_ROLES;
use crate::oauth::pages::{client_not_found, missing_value, parse_grants};
use crate::oauth::people::PeopleState;
use crate::views::general::ErrorView;
use crate::views::grants::GrantFields;
use crate::views::people::{
    AccessClient, AccountAccessEditView, AccountAccessRow, AccountAccessView,
};

/// What names an account to the person looking: its display name, else its email address.
fn label(account: &AccountInfo) -> String {
    account
        .display_name
        .clone()
        .unwrap_or_else(|| account.email.clone())
}

fn row(record: AccountGrantsRecord, account: String, client: &OAuthClient) -> AccountAccessRow {
    AccountAccessRow {
        account_id: record.account.to_string(),
        account_label: account,
        client_id: client.client_id.clone(),
        client_name: client.name.clone(),
        grants: record.grants.iter().map(GrantFields::from).collect(),
        roles: record.roles,
    }
}

/// The accounts which hold something in `client`, for its page. The accounts are read one at a
/// time, as a client has few of them.
pub(super) async fn rows_for_client(
    state: &PeopleState,
    client: &OAuthClient,
) -> Result<Vec<AccountAccessRow>> {
    let mut rows = Vec::new();
    for record in state
        .db
        .account_grants()
        .for_client(&client.client_id)
        .await?
    {
        let name = state.audit.account_label(record.account).await;
        rows.push(row(record, name, client));
    }
    rows.sort_by(|a, b| a.account_label.cmp(&b.account_label));
    Ok(rows)
}

/// What `account` holds in each client, sorted by the client's name.
pub(crate) async fn rows_for_account(
    state: &PeopleState,
    account: &AccountInfo,
    clients: &HashMap<String, OAuthClient>,
) -> Result<Vec<AccountAccessRow>> {
    let name = label(account);
    let mut rows = Vec::new();
    for record in state.db.account_grants().for_account(account.id).await? {
        // A record whose client is gone is a leftover, since deleting a client deletes them.
        if let Some(client) = clients.get(&record.client) {
            rows.push(row(record, name.clone(), client));
        }
    }
    rows.sort_by(|a, b| a.client_name.cmp(&b.client_name));
    Ok(rows)
}

/// Every client, by its id.
pub(crate) async fn clients_by_id(state: &PeopleState) -> Result<HashMap<String, OAuthClient>> {
    Ok(state
        .db
        .clients()
        .list()
        .await?
        .into_iter()
        .map(|client| (client.client_id.clone(), client))
        .collect())
}

fn account_not_found(state: &PeopleState, user: &AdminUser) -> Result<Response> {
    let html = state.templates.view(&ErrorView {
        error: "Account Not Found".into(),
        error_description: Some("No such account.".into()),
        user: Some(&user.user),
    })?;
    Ok((StatusCode::NOT_FOUND, html).into_response())
}

/// The page of one account's access: what it holds in each client, and the clients it could be
/// given something in.
pub async fn account_access_page(
    State(state): State<PeopleState>,
    user: AdminUser,
    Path(account_id): Path<AccountId>,
) -> Result<Response> {
    let Some(account) = state.db.accounts().get_by_id(account_id).await? else {
        return account_not_found(&state, &user);
    };
    let clients = clients_by_id(&state).await?;
    let records = rows_for_account(&state, &account.info(), &clients).await?;

    let mut available = Vec::new();
    for client in clients.values() {
        available.push(AccessClient {
            client_id: client.client_id.clone(),
            client_name: client.name.clone(),
            has_record: records.iter().any(|r| r.client_id == client.client_id),
        });
    }
    available.sort_by(|a, b| a.client_name.cmp(&b.client_name));

    let html = state.templates.view(&AccountAccessView {
        account: account.info(),
        records,
        clients: available,
        user: &user,
        page: "accounts",
    })?;
    Ok(html.into_response())
}

/// The form of the editor. Read from the raw body because each grant repeats its inputs.
#[derive(Debug)]
struct AccessForm {
    grants: Vec<GrantFields>,
    roles: Vec<String>,
    csrf: String,
}

impl AccessForm {
    fn parse(source: &[u8]) -> Result<Self> {
        let mut grants: Vec<GrantFields> = Vec::new();
        let mut roles = Vec::new();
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
                "role" => roles.push(value),
                "csrf" => csrf = Some(value),
                _ => {}
            }
        }
        Ok(Self {
            grants,
            roles,
            csrf: csrf.ok_or_else(|| missing_value("csrf"))?,
        })
    }
}

/// What the editor needs to know about its subject, found or refused as a page.
struct Subject {
    account: AccountInfo,
    client: OAuthClient,
    /// The client's grants schema, if it has one. Without it an account can hold only Bastion's
    /// own roles.
    schema: Option<Schema>,
}

async fn subject(
    state: &PeopleState,
    user: &AdminUser,
    account_id: AccountId,
    client_id: &str,
) -> Result<std::result::Result<Subject, Response>> {
    let Some(account) = state.db.accounts().get_by_id(account_id).await? else {
        return Ok(Err(account_not_found(state, user)?));
    };
    let Some(client) = state.db.clients().get(client_id).await? else {
        return Ok(Err(client_not_found(
            &state.templates,
            user,
            "No such client.".into(),
        )?));
    };
    let schema = state.db.grant_schemas().get(client_id).await?;
    Ok(Ok(Subject {
        account: account.info(),
        client,
        schema,
    }))
}

#[allow(clippy::too_many_arguments)]
fn editor(
    state: &PeopleState,
    user: &AdminUser,
    csrf: &CsrfToken,
    subject: &Subject,
    grants: Vec<GrantFields>,
    roles: Vec<String>,
    exists: bool,
    error: Option<String>,
) -> Result<Response> {
    let status = if error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    let html = state.templates.view(&AccountAccessEditView {
        account: subject.account.clone(),
        client: &subject.client,
        schema: subject.schema.as_ref(),
        bastion_roles: BASTION_ROLES,
        grants,
        roles,
        exists,
        error: error.map(Cow::Owned),
        csrf: csrf.generate(),
        user,
        page: "accounts",
    })?;
    Ok((status, html).into_response())
}

/// The editor for what one account may do in one client.
pub async fn edit_access_page(
    State(state): State<PeopleState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path((account_id, client_id)): Path<(AccountId, String)>,
) -> Result<Response> {
    let subject = match subject(&state, &user, account_id, &client_id).await? {
        Ok(subject) => subject,
        Err(page) => return Ok(page),
    };
    let record = state
        .db
        .account_grants()
        .get(account_id, &client_id)
        .await?;
    let exists = record.is_some();
    let (grants, roles) = match record {
        Some(record) => (
            record.grants.iter().map(GrantFields::from).collect(),
            record.roles,
        ),
        None => (Vec::new(), Vec::new()),
    };
    editor(&state, &user, &csrf, &subject, grants, roles, exists, None)
}

/// Save what one account may do in one client.
///
/// Replaces the record, as the API does, and is refused with the form shown back when it does
/// not fit the client's schema.
#[tracing::instrument(skip_all, fields(%account_id, %client_id))]
pub async fn edit_access_form(
    State(state): State<PeopleState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path((account_id, client_id)): Path<(AccountId, String)>,
    body: Bytes,
) -> Result<Response> {
    let subject = match subject(&state, &user, account_id, &client_id).await? {
        Ok(subject) => subject,
        Err(page) => return Ok(page),
    };
    let form = match AccessForm::parse(&body) {
        Ok(form) => form,
        Err(bad_request) => return Ok(bad_request.into_response()),
    };
    csrf.verify(&form.csrf)?;

    let exists = state
        .db
        .account_grants()
        .get(account_id, &client_id)
        .await?
        .is_some();
    let refuse = |message: String, form: AccessForm| {
        editor(
            &state,
            &user,
            &csrf,
            &subject,
            form.grants,
            form.roles,
            exists,
            Some(message),
        )
    };

    let details = match parse_grants(subject.schema.as_ref(), &form.grants, &[]) {
        Ok(details) => details,
        Err(message) => return refuse(message, form),
    };
    let requested = AccountGrants {
        grants: details,
        roles: form.roles.clone(),
    };
    let access = match crate::models::roles::fit(subject.schema.as_ref(), &requested) {
        Ok(access) => access,
        // `fit` words its refusals for a person already.
        Err(Error::Common(CommonError::InvalidRequest(message))) => {
            return refuse(message, form);
        }
        Err(error) => return Err(error),
    };

    tracing::info!(admin = %user.id(), "Setting account grants");
    super::account_grants::store(&state, &user.caller(), account_id, &client_id, &access).await?;
    Ok(Redirect::to(&format!("/account/{account_id}/access?saved=1")).into_response())
}

/// Delete what one account may do in one client.
pub async fn delete_access_form(
    State(state): State<PeopleState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path((account_id, client_id)): Path<(AccountId, String)>,
    body: Bytes,
) -> Result<Response> {
    let form = match AccessForm::parse(&body) {
        Ok(form) => form,
        Err(bad_request) => return Ok(bad_request.into_response()),
    };
    csrf.verify(&form.csrf)?;
    super::account_grants::remove(&state, &user.caller(), account_id, &client_id).await?;
    Ok(Redirect::to(&format!("/account/{account_id}/access")).into_response())
}
