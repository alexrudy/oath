//! What a person may do in a service: the grants and roles Bastion keeps for an account, one
//! record for each client.
//!
//! A person's token says who they are. The service asks here what that account may do, and
//! Bastion answers from its database on every question, so a change is in the next answer. A
//! service may keep an answer for a short time. See `reference/PEOPLE_GRANTS.md`.

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::response::{IntoResponse as _, Response};
use bastion_api::{AccountAccess, AccountGrants, AccountGrantsRecord};
use http::StatusCode;
use oath_types::token::OAuthErrorResponse;

use crate::auth::access::{AccountsAdmin, AccountsReader, Caller, SelfService};
use crate::db::Database;
use crate::error::{Error, Result};
use crate::handlers::api::{error_message, error_response, json_body, path_params};
use crate::models::roles::{fit, is_bastion_role};
use crate::models::{AccountId, AuditAction};
use crate::oauth::access::ServiceClient;
use crate::oauth::people::PeopleState;

fn account_not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found", "account not found")
}

fn client_not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found", "client not found")
}

fn record_not_found() -> Response {
    error_response(
        StatusCode::NOT_FOUND,
        "not_found",
        "the account has no grants for the client",
    )
}

/// Check each requested record against its client's schema, and return them fitted. Refuses a
/// client which does not exist.
pub async fn fit_all(
    db: &Database,
    requested: &std::collections::BTreeMap<String, AccountGrants>,
) -> Result<Vec<(String, AccountGrants)>> {
    let mut fitted = Vec::new();
    for (client_id, access) in requested {
        if db.clients().get(client_id).await?.is_none() {
            return Err(Error::invalid_request(format!(
                "There is no client {client_id:?}"
            )));
        }
        let schema = db.grant_schemas().get(client_id).await?;
        fitted.push((client_id.clone(), fit(schema.as_ref(), access)?));
    }
    Ok(fitted)
}

fn describe(record: Option<&AccountGrants>) -> String {
    match record {
        Some(record) => serde_json::to_string(record).unwrap_or_else(|_| "?".into()),
        None => "none".into(),
    }
}

fn parts(record: &AccountGrantsRecord) -> AccountGrants {
    AccountGrants {
        grants: record.grants.clone(),
        roles: record.roles.clone(),
    }
}

/// Set the record of `account` for `client_id` to `access`, which must already fit the client's
/// schema, and record the change in the audit log with what it was before.
pub async fn store(
    state: &PeopleState,
    caller: &Caller,
    account: AccountId,
    client_id: &str,
    access: &AccountGrants,
) -> Result<AccountGrantsRecord> {
    let by = caller.to_string();
    let before = state
        .db
        .account_grants()
        .set(account, client_id, access, &by)
        .await?;
    state
        .audit
        .record(
            caller,
            AuditAction::AccountGrantsSet,
            format!(
                "{} in client {client_id}",
                state.audit.account_label(account).await
            ),
            Some(format!(
                "before: {}; after: {}",
                describe(before.as_ref().map(parts).as_ref()),
                describe(Some(access))
            )),
        )
        .await;
    state
        .db
        .account_grants()
        .get(account, client_id)
        .await?
        .ok_or_else(|| Error::internal("the record just set is missing"))
}

/// Delete the record of `account` for `client_id` and audit it. Returns whether there was one.
pub async fn remove(
    state: &PeopleState,
    caller: &Caller,
    account: AccountId,
    client_id: &str,
) -> Result<bool> {
    let Some(before) = state.db.account_grants().delete(account, client_id).await? else {
        return Ok(false);
    };
    state
        .audit
        .record(
            caller,
            AuditAction::AccountGrantsDelete,
            format!(
                "{} in client {client_id}",
                state.audit.account_label(account).await
            ),
            Some(format!("before: {}", describe(Some(&parts(&before))))),
        )
        .await;
    Ok(true)
}

/// Set what an account may do in a client
///
/// Replaces the account's record for the client. The grants and roles must fit the client's
/// grants schema, which the client must have. The change is recorded with what it was before.
#[utoipa::path(
    put,
    path = "/accounts/{id}/grants/{client}",
    tag = "account grants",
    params(
        ("id" = uuid::Uuid, Path, description = "Account id"),
        ("client" = String, Path, description = "Client id"),
    ),
    request_body = AccountGrants,
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 200, description = "The record as set", body = AccountGrantsRecord),
        (status = 400, description = "The request is not valid, or does not fit the schema", body = OAuthErrorResponse),
        (status = 404, description = "No such account or client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn put_account_grants(
    State(state): State<PeopleState>,
    admin: AccountsAdmin,
    path: Result<Path<(AccountId, String)>, PathRejection>,
    body: Result<Json<AccountGrants>, JsonRejection>,
) -> Result<Response> {
    let (account, client_id) = path_params(path)?;
    let requested = json_body(body)?;
    if state.db.accounts().get_by_id(account).await?.is_none() {
        return Ok(account_not_found());
    }
    if state.db.clients().get(&client_id).await?.is_none() {
        return Ok(client_not_found());
    }
    let requests = std::collections::BTreeMap::from([(client_id.clone(), requested)]);
    let (_, access) = fit_all(&state.db, &requests).await?.remove(0);

    let record = store(&state, admin.caller(), account, &client_id, &access).await?;
    Ok(Json(record).into_response())
}

/// Delete what an account may do in a client
#[utoipa::path(
    delete,
    path = "/accounts/{id}/grants/{client}",
    tag = "account grants",
    params(
        ("id" = uuid::Uuid, Path, description = "Account id"),
        ("client" = String, Path, description = "Client id"),
    ),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 204, description = "Done"),
        (status = 404, description = "The account has no record for the client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn delete_account_grants(
    State(state): State<PeopleState>,
    admin: AccountsAdmin,
    path: Result<Path<(AccountId, String)>, PathRejection>,
) -> Result<Response> {
    let (account, client_id) = path_params(path)?;
    if !remove(&state, admin.caller(), account, &client_id).await? {
        return Ok(record_not_found());
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// List what an account may do
///
/// Every client's record for the account.
#[utoipa::path(
    get,
    path = "/accounts/{id}/grants",
    tag = "account grants",
    params(("id" = uuid::Uuid, Path, description = "Account id")),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"]), ("local_token" = ["bastion:admin:accounts:read"]), ("api_token" = ["bastion:admin:accounts:read"])),
    responses(
        (status = 200, description = "The records", body = Vec<AccountGrantsRecord>),
        (status = 404, description = "No such account", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn list_account_grants(
    State(state): State<PeopleState>,
    _: AccountsReader,
    path: Result<Path<AccountId>, PathRejection>,
) -> Result<Response> {
    let account = path_params(path)?;
    if state.db.accounts().get_by_id(account).await?.is_none() {
        return Ok(account_not_found());
    }
    let records = state.db.account_grants().for_account(account).await?;
    Ok(Json(records).into_response())
}

/// List who may do what in a client
///
/// Every account's record for the client.
#[utoipa::path(
    get,
    path = "/clients/{client}/grants",
    tag = "account grants",
    params(("client" = String, Path, description = "Client id")),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"]), ("local_token" = ["bastion:admin:accounts:read"]), ("api_token" = ["bastion:admin:accounts:read"])),
    responses(
        (status = 200, description = "The records", body = Vec<AccountGrantsRecord>),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn list_client_grants(
    State(state): State<PeopleState>,
    _: AccountsReader,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response> {
    let client_id = path_params(path)?;
    if state.db.clients().get(&client_id).await?.is_none() {
        return Ok(client_not_found());
    }
    let records = state.db.account_grants().for_client(&client_id).await?;
    Ok(Json(records).into_response())
}

/// List your own grants
///
/// What the signed-in account may do in each client. Read-only.
#[utoipa::path(
    get,
    path = "/account/grants",
    tag = "account self-service",
    security(("session" = []), ("access_token" = ["bastion:account"])),
    responses(
        (status = 200, description = "The records", body = Vec<AccountGrantsRecord>),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn own_grants(State(state): State<PeopleState>, user: SelfService) -> Result<Response> {
    let records = state.db.account_grants().for_account(user.id()).await?;
    Ok(Json(records).into_response())
}

/// What an account may do in a client
///
/// A service's question about the account behind a person's token. Only the client itself may
/// ask, and only about its own record: a confidential client with its secret, and a public one
/// with its service secret. A disabled or unknown account
/// is not active, and the service treats it as nobody. The answer is read from the
/// database for each question. The service may keep it for a short time, about a minute, and a
/// change takes that long to reach it.
#[utoipa::path(
    get,
    path = "/clients/{client}/accounts/{id}/grants",
    tag = "account grants",
    params(
        ("client" = String, Path, description = "Client id"),
        ("id" = uuid::Uuid, Path, description = "Account id"),
    ),
    security(("client_basic" = [])),
    responses(
        (status = 200, description = "What the account may do in the client", body = AccountAccess),
        (status = 401, description = "The client did not authenticate", body = OAuthErrorResponse),
        (status = 403, description = "The path names another client", body = OAuthErrorResponse),
    ),
)]
pub async fn account_access(
    State(state): State<PeopleState>,
    ServiceClient(client): ServiceClient,
    path: Result<Path<(String, AccountId)>, PathRejection>,
) -> Result<Response> {
    let (client_id, account) = path_params(path)?;
    if client.client_id != client_id {
        tracing::warn!(
            client_id = client.client_id,
            asked = client_id,
            "Client asked about another client's accounts"
        );
        return Ok(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            "a client may only ask about its own accounts",
        ));
    }

    let active = state
        .db
        .accounts()
        .get_by_id(account)
        .await?
        .is_some_and(|account| account.is_active());
    if !active {
        return Ok(Json(AccountAccess::inactive()).into_response());
    }

    let record = state.db.account_grants().get(account, &client_id).await?;
    Ok(Json(AccountAccess {
        active: true,
        grants: record
            .as_ref()
            .map(|r| r.grants.clone())
            .unwrap_or_default(),
        // Bastion's own roles are Bastion's business: the service is not told of them.
        roles: record
            .map(|r| r.roles)
            .unwrap_or_default()
            .into_iter()
            .filter(|role| !is_bastion_role(role))
            .collect(),
    })
    .into_response())
}
