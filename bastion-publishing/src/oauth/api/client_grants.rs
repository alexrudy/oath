//! What a client, acting as itself, may do in another client.
//!
//! The counterpart of an account's grants for a service: its token, from the client
//! credentials grant, says which client it is, and the client it calls asks here what that
//! client may do. See `reference/GRANTS.md`.

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::response::{IntoResponse as _, Response};
use bastion_api::{ClientGrants, ClientGrantsRecord, SubjectAccess};
use http::StatusCode;
use oath_grants::{Detail, Grants, Schema};
use oath_types::token::OAuthErrorResponse;

use super::common::{answered, get_client_or_not_found, visible_client};
use super::policy::may_grant;
use crate::auth::access::Caller;
use crate::auth::registrar::{ClientAccess, ClientRead};
use crate::error::{Error, Result};
use crate::handlers::api::{error_message, error_response, json_body, path_params};
use crate::models::{AuditAction, OAuthClient, Operation};
use crate::oauth::publishing::PublishingState;
use bastion_web::oauth::access::ServiceClient;

fn record_not_found() -> Response {
    error_response(
        StatusCode::NOT_FOUND,
        "not_found",
        "the client has no grants for that client",
    )
}

fn not_your_schema() -> Response {
    error_message(
        StatusCode::FORBIDDEN,
        "access_denied",
        "only an administrator may change grants under a schema that an administrator set",
    )
}

fn describe(record: Option<&ClientGrantsRecord>) -> String {
    match record {
        Some(record) => serde_json::to_string(&record.grants).unwrap_or_else(|_| "?".into()),
        None => "none".into(),
    }
}

/// Whether `subject` can hold grants in another client, or why not, in words for a person.
pub(crate) fn may_hold_grants(subject: &OAuthClient) -> Result<(), &'static str> {
    if subject.is_confidential() {
        Ok(())
    } else {
        Err("Only a confidential client can act as itself, so only one can hold grants")
    }
}

/// The longest id which grants are kept for without a client to go with it.
const MAX_SUBJECT: usize = 255;

/// Whether the caller may give `subject` grants, or the response if not.
///
/// A client which the caller sees must be confidential, and one it answers for must exist, so
/// that a mistake in an id is found. Any other id is taken as it is: what may be done in a
/// client is for whoever controls that client to say, whoever controls the subject. The answer is
/// then the same whether or not there is such a client, as it is on every other route.
async fn check_subject(
    state: &PublishingState,
    access: &ClientAccess,
    subject: &str,
) -> Result<std::result::Result<(), Response>> {
    match get_client_or_not_found(&state.clients, subject).await? {
        Ok(client) if access.sees(&client) => {
            may_hold_grants(&client).map_err(Error::invalid_request)?;
        }
        Err(not_found) if access.answers_for(subject) => return Ok(Err(not_found)),
        _ if subject.len() > MAX_SUBJECT || subject.contains(char::is_control) => {
            return Err(Error::invalid_request("The subject is not a client id"));
        }
        _ => {}
    }
    Ok(Ok(()))
}

/// Whether `grants` fit the schema of the client they are in, or why not, in words for a person.
pub(crate) fn fit(schema: Option<&Schema>, grants: &[Detail]) -> Result<(), String> {
    let schema =
        schema.ok_or("The client has no grants schema, so nothing can be granted in it")?;
    Grants::from_details(schema, grants).map_err(|error| format!("Invalid grants: {error}"))?;
    Ok(())
}

/// Set the record of `subject` in `client_id` to `grants`, which must already [`fit`] the
/// client's schema, and record the change in the audit log with what it was before.
pub(crate) async fn store(
    state: &PublishingState,
    caller: &Caller,
    client_id: &str,
    subject: &str,
    grants: &Vec<Detail>,
) -> Result<()> {
    let before = state
        .db
        .client_grants()
        .set(client_id, subject, grants, &caller.to_string())
        .await?;
    let after = serde_json::to_string(grants).unwrap_or_else(|_| "?".into());
    state
        .audit
        .record(
            caller,
            AuditAction::ClientGrantsSet,
            format!("client {subject} in client {client_id}"),
            Some(format!(
                "before: {}; after: {after}",
                describe(before.as_ref())
            )),
        )
        .await;
    Ok(())
}

/// Delete the record of `subject` in `client_id` and audit it. Returns whether there was one.
pub(crate) async fn remove(
    state: &PublishingState,
    caller: &Caller,
    client_id: &str,
    subject: &str,
) -> Result<bool> {
    let Some(before) = state.db.client_grants().delete(client_id, subject).await? else {
        return Ok(false);
    };
    state
        .audit
        .record(
            caller,
            AuditAction::ClientGrantsDelete,
            format!("client {subject} in client {client_id}"),
            Some(format!("before: {}", describe(Some(&before)))),
        )
        .await;
    Ok(true)
}

/// List what other clients may do in a client
#[utoipa::path(
    get,
    path = "/clients/{id}/client-grants",
    tag = "client grants",
    params(("id" = String, Path, description = "Client id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("local_token" = ["bastion:admin:clients:read"]), ("api_token" = ["bastion:admin:clients:read"])),
    responses(
        (status = 200, description = "The records", body = Vec<ClientGrantsRecord>),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn list_client_subject_grants(
    State(state): State<PublishingState>,
    access: ClientRead,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = access.require(Operation::Publishers) {
        return Ok(response);
    }
    if let Err(response) = visible_client(&state.clients, &access, &client_id).await? {
        return Ok(response);
    }
    let records = state.db.client_grants().for_client(&client_id).await?;
    Ok(Json(records).into_response())
}

/// Set what a client may do in another
///
/// Replaces the record of `subject` in the client. The subject must be a confidential client,
/// since only one can use the client credentials grant, and the grants must fit the client's
/// grants schema. A registrar needs the client in its namespace, and a schema that a registrar
/// set. The subject may be in any namespace: for one outside the registrar's own, the answer
/// does not say whether it exists, and the grants have no effect unless it does and is
/// confidential.
#[utoipa::path(
    put,
    path = "/clients/{id}/client-grants/{subject}",
    tag = "client grants",
    params(
        ("id" = String, Path, description = "Client the grants are in"),
        ("subject" = String, Path, description = "Client which holds them"),
        ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer has `Bastion-Dry-Run: true`"),
    ),
    request_body = ClientGrants,
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 200, description = "The grants as set", body = ClientGrants),
        (status = 400, description = "The request is not valid, or does not fit the schema", body = OAuthErrorResponse),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn put_client_grants(
    State(state): State<PublishingState>,
    admin: ClientAccess,
    path: std::result::Result<Path<(String, String)>, PathRejection>,
    body: std::result::Result<Json<ClientGrants>, JsonRejection>,
) -> Result<Response> {
    let (client_id, subject_id) = path_params(path)?;
    let requested = json_body(body)?;
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state.clients, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }
    if let Err(response) = check_subject(&state, &admin, &subject_id).await? {
        return Ok(response);
    }
    if !may_grant(&state.db, &admin, &client_id).await? {
        admin
            .rejected(
                &state.audit,
                format!("client {client_id}"),
                "client grants set under an administrator's schema",
            )
            .await;
        return Ok(not_your_schema());
    }
    let schema = state.db.grant_schemas().get(&client_id).await?;
    fit(schema.as_ref(), &requested.grants).map_err(Error::invalid_request)?;

    if !admin.dry_run() {
        store(
            &state,
            admin.caller(),
            &client_id,
            &subject_id,
            &requested.grants,
        )
        .await?;
    }

    Ok(answered(&admin, Json(requested).into_response()))
}

/// Delete what a client may do in another
#[utoipa::path(
    delete,
    path = "/clients/{id}/client-grants/{subject}",
    tag = "client grants",
    params(
        ("id" = String, Path, description = "Client the grants are in"),
        ("subject" = String, Path, description = "Client which holds them"),
        ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer has `Bastion-Dry-Run: true`"),
    ),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 204, description = "Done"),
        (status = 404, description = "No such client, or no record", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn delete_client_grants(
    State(state): State<PublishingState>,
    admin: ClientAccess,
    path: std::result::Result<Path<(String, String)>, PathRejection>,
) -> Result<Response> {
    let (client_id, subject_id) = path_params(path)?;
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state.clients, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }
    if !may_grant(&state.db, &admin, &client_id).await? {
        admin
            .rejected(
                &state.audit,
                format!("client {client_id}"),
                "client grants removed under an administrator's schema",
            )
            .await;
        return Ok(not_your_schema());
    }

    let existed = if admin.dry_run() {
        state
            .db
            .client_grants()
            .get(&client_id, &subject_id)
            .await?
            .is_some()
    } else {
        remove(&state, admin.caller(), &client_id, &subject_id).await?
    };
    if !existed {
        return Ok(record_not_found());
    }
    Ok(answered(&admin, StatusCode::NO_CONTENT.into_response()))
}

/// What a client may do in this one
///
/// A service's question about the client behind a client credentials token, whose subject is
/// `client:<id>`. Only the client itself may ask, and only about its own records, as for an
/// account. A subject which is unknown, disabled or public is not active.
#[utoipa::path(
    get,
    path = "/clients/{id}/clients/{subject}/grants",
    tag = "client grants",
    params(
        ("id" = String, Path, description = "Client id"),
        ("subject" = String, Path, description = "Client asked about"),
    ),
    security(("client_basic" = [])),
    responses(
        (status = 200, description = "What the subject may do in the client", body = SubjectAccess),
        (status = 401, description = "The client did not authenticate", body = OAuthErrorResponse),
        (status = 403, description = "The path names another client", body = OAuthErrorResponse),
    ),
)]
pub async fn client_access(
    State(state): State<PublishingState>,
    ServiceClient(client): ServiceClient,
    path: std::result::Result<Path<(String, String)>, PathRejection>,
) -> Result<Response> {
    let (client_id, subject_id) = path_params(path)?;
    if client.client_id != client_id {
        tracing::warn!(
            client_id = client.client_id,
            asked = client_id,
            "Client asked about another client's grants"
        );
        return Ok(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            "a client may only ask about its own grants",
        ));
    }

    let active = state
        .db
        .clients()
        .get(&subject_id)
        .await?
        .is_some_and(|subject| subject.is_confidential() && !subject.is_disabled());
    if !active {
        return Ok(Json(SubjectAccess::inactive()).into_response());
    }

    let record = state
        .db
        .client_grants()
        .get(&client_id, &subject_id)
        .await?;
    Ok(Json(SubjectAccess {
        active: true,
        grants: record.map(|record| record.grants).unwrap_or_default(),
    })
    .into_response())
}
