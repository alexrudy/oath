//! The schema of a client's grants.

use axum::Json;
use axum::extract::Path;
use axum::extract::rejection::JsonRejection;
use axum::response::IntoResponse as _;
use axum::{extract::State, response::Response};
use http::StatusCode;
use oath_grants::{Grants, Schema};
use oath_types::token::OAuthErrorResponse;

use super::common::{answered, visible_client};
use crate::auth::registrar::{ClientAccess, ClientRead};
use crate::error::{Error, Result};
use crate::handlers::api::error_message;
use crate::handlers::api::{error_response, json_body};
use crate::models::AuditAction;
use crate::models::Operation;
use crate::oauth::publishing::PublishingState;

/// The header which says who set a client's grants schema: `administrator` or `registrar`. A
/// registrar may replace only a schema that a registrar set.
pub const SCHEMA_OWNER_HEADER: &str = "Bastion-Schema-Owner";

/// Get the schema of a client's grants
///
/// The kinds of thing and the actions which the client's trusted publishers may be granted.
/// The `Bastion-Schema-Owner` header says who set it: `administrator`, or `registrar`, which
/// may then replace it.
#[utoipa::path(
    get,
    path = "/clients/{id}/grants-schema",
    tag = "trusted publishers",
    params(("id" = String, Path, description = "Client id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("local_token" = ["bastion:admin:clients:read"]), ("api_token" = ["bastion:admin:clients:read"])),
    responses(
        (status = 200, description = "The schema", body = Schema, headers(("Bastion-Schema-Owner" = String, description = "`administrator` or `registrar`"))),
        (status = 404, description = "No such client, or it has no schema", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn get_grants_schema(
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
    Ok(
        match state.db.grant_schemas().get_owned(&client_id).await? {
            Some((schema, registrar_owned)) => (
                [(
                    SCHEMA_OWNER_HEADER,
                    if registrar_owned {
                        "registrar"
                    } else {
                        "administrator"
                    },
                )],
                Json(schema),
            )
                .into_response(),
            None => error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                "the client has no grants schema",
            ),
        },
    )
}

/// Set the schema of a client's grants
///
/// Replaces any schema the client had. A registrar may replace only a schema that none set or
/// that a registrar set, and then owns it: it may set publisher grants under it. It is refused if
/// a publisher, a client or an account holds a grant or role which the new schema does not allow, so that
/// a stored grant is always one which fits.
#[utoipa::path(
    put,
    path = "/clients/{id}/grants-schema",
    tag = "trusted publishers",
    params(("id" = String, Path, description = "Client id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    request_body = Schema,
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 200, description = "The schema as set", body = Schema),
        (status = 400, description = "The request is not valid, or a publisher's grants do not fit", body = OAuthErrorResponse),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn put_grants_schema(
    State(state): State<PublishingState>,
    admin: ClientAccess,
    Path(client_id): Path<String>,
    body: Result<Json<Schema>, JsonRejection>,
) -> Result<Response> {
    let schema = json_body(body)?;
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

    crate::models::roles::check_schema_roles(&schema).map_err(Error::invalid_request)?;

    // A registrar may define a schema which none has, or which a registrar set. Replacing an
    // administrator's would let it grant what the administrator did not allow.
    let registrar = admin.registrar().is_some();
    if registrar
        && state
            .db
            .grant_schemas()
            .get_owned(&client_id)
            .await?
            .is_some_and(|(_, registrar_owned)| !registrar_owned)
    {
        admin
            .rejected(
                &state.audit,
                format!("client {client_id}"),
                "grants schema of an administrator replaced",
            )
            .await;
        return Ok(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            "this schema was set by an administrator: only an administrator may replace it",
        ));
    }

    for publisher in state.db.trusted_publishers().for_client(&client_id).await? {
        Grants::from_details(&schema, &publisher.grants).map_err(|error| {
            Error::invalid_request(format!(
                "The grants of publisher {} do not fit the schema: {error}",
                publisher.id
            ))
        })?;
    }

    for record in state.db.client_grants().for_client(&client_id).await? {
        Grants::from_details(&schema, &record.grants).map_err(|error| {
            Error::invalid_request(format!(
                "The grants of client {} do not fit the schema: {error}",
                record.subject
            ))
        })?;
    }

    for record in state.db.account_grants().for_client(&client_id).await? {
        let access = bastion_api::AccountGrants {
            grants: record.grants,
            roles: record.roles,
        };
        crate::models::roles::fit(Some(&schema), &access).map_err(|error| {
            Error::invalid_request(format!(
                "The grants of account {} do not fit the schema: {error}",
                record.account
            ))
        })?;
    }

    if !admin.dry_run() {
        state
            .db
            .grant_schemas()
            .set(&client_id, &schema, registrar)
            .await?;
        state
            .audit
            .record(
                admin.caller(),
                AuditAction::GrantsSchemaSet,
                format!("client {client_id}"),
                None,
            )
            .await;
    }

    Ok(answered(&admin, Json(schema).into_response()))
}
