//! The ceiling on a client's trusted publishers.

use axum::Json;
use axum::extract::Path;
use axum::extract::rejection::JsonRejection;
use axum::response::IntoResponse as _;
use axum::{extract::State, response::Response};
use bastion_api::PublisherCeiling;
use http::StatusCode;
use oath_types::token::OAuthErrorResponse;

use super::common::{answered, visible_client};
use super::policy::{ceiling_changeable, within_ceiling};
use super::publishing::PublishingState;
use crate::auth::registrar::{ClientAccess, PublisherAccess};
use crate::config::TrustedPublishingConfig;
use crate::error::{Error, Result};
use crate::handlers::api::{error_response, json_body};
use crate::models::AuditAction;
use crate::models::Operation;
use crate::scope::BastionScopeSet as _;

/// Refuse a ceiling that could not do its job, or that names what this server does not have:
/// an issuer it does not trust, or a reserved scope. The message is for a person.
pub(crate) fn check_publisher_ceiling(
    config: &TrustedPublishingConfig,
    ceiling: &PublisherCeiling,
) -> std::result::Result<(), String> {
    ceiling.validate()?;
    if let Some(issuer) = ceiling
        .issuers
        .iter()
        .find(|issuer| !config.issuers.contains_key(*issuer))
    {
        return Err(format!("The issuer {issuer} is not enabled on this server"));
    }
    if let Some(reserved) = ceiling.scopes.reserved() {
        return Err(format!("Reserved scope {reserved} is not allowed"));
    }
    Ok(())
}

/// Get the ceiling on a client's trusted publishers
///
/// What the people who manage the client may configure for its publishers. A client without one
/// has no managers: they may do nothing.
#[utoipa::path(
    get,
    path = "/clients/{id}/publisher-ceiling",
    tag = "trusted publishers",
    params(("id" = String, Path, description = "Client id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 200, description = "The ceiling", body = PublisherCeiling),
        (status = 404, description = "No such client, or it has no ceiling", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn get_publisher_ceiling(
    State(state): State<PublishingState>,
    access: PublisherAccess,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = access.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state.clients, &state.db, &access, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    Ok(match client.publisher_ceiling {
        Some(ceiling) => Json(ceiling).into_response(),
        None => error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "the client has no publisher ceiling",
        ),
    })
}

/// Set the ceiling on a client's trusted publishers
///
/// Replaces it. It needs at least one issuer which this server trusts, one claim whose value is
/// pinned to a prefix, and a longest lifetime. Publishers already above it keep working and are
/// flagged `over_ceiling`. A registrar's own service scopes bound the scopes it may put in one.
#[utoipa::path(
    put,
    path = "/clients/{id}/publisher-ceiling",
    tag = "trusted publishers",
    params(("id" = String, Path, description = "Client id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, and has `Bastion-Dry-Run: true`")),
    request_body = PublisherCeiling,
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 200, description = "The ceiling as set", body = PublisherCeiling),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn put_publisher_ceiling(
    State(state): State<PublishingState>,
    admin: ClientAccess,
    Path(client_id): Path<String>,
    body: Result<Json<PublisherCeiling>, JsonRejection>,
) -> Result<Response> {
    let ceiling = json_body(body)?;
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state.clients, &state.db, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }

    if let Err(response) = ceiling_changeable(&admin, &client) {
        admin
            .rejected(
                &state.audit,
                format!("client {client_id}"),
                "publisher ceiling set by an administrator",
            )
            .await;
        return Ok(response);
    }
    check_publisher_ceiling(&state.trusted, &ceiling).map_err(Error::invalid_request)?;
    if let Err(response) = within_ceiling(&admin, &ceiling.scopes) {
        admin
            .rejected(
                &state.audit,
                format!("client {client_id}"),
                "publisher ceiling scopes over the registrar's ceiling",
            )
            .await;
        return Ok(response);
    }

    if !admin.dry_run() {
        state
            .db
            .clients()
            .update_publisher_ceiling(&client_id, Some(&ceiling), admin.registrar().is_some())
            .await?;
        // The manager keeps clients in a cache, which now holds the old one.
        state.clients.forget_client(&client_id).await;
        state
            .audit
            .record(
                admin.caller(),
                AuditAction::PublisherCeilingSet,
                format!("client {client_id}"),
                serde_json::to_string(&ceiling).ok(),
            )
            .await;
    }
    Ok(answered(&admin, Json(ceiling).into_response()))
}

/// Remove the ceiling on a client's trusted publishers
///
/// The client's managers may then do nothing. Its publishers are unchanged.
#[utoipa::path(
    delete,
    path = "/clients/{id}/publisher-ceiling",
    tag = "trusted publishers",
    params(("id" = String, Path, description = "Client id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, and has `Bastion-Dry-Run: true`")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 204, description = "Done"),
        (status = 404, description = "No such client, or it has no ceiling", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn delete_publisher_ceiling(
    State(state): State<PublishingState>,
    admin: ClientAccess,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state.clients, &state.db, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }
    if client.publisher_ceiling.is_none() {
        return Ok(error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "the client has no publisher ceiling",
        ));
    }
    if let Err(response) = ceiling_changeable(&admin, &client) {
        admin
            .rejected(
                &state.audit,
                format!("client {client_id}"),
                "publisher ceiling set by an administrator",
            )
            .await;
        return Ok(response);
    }
    if !admin.dry_run() {
        state
            .db
            .clients()
            .update_publisher_ceiling(&client_id, None, false)
            .await?;
        state.clients.forget_client(&client_id).await;
        state
            .audit
            .record(
                admin.caller(),
                AuditAction::PublisherCeilingSet,
                format!("client {client_id}"),
                Some("removed".into()),
            )
            .await;
    }
    Ok(answered(&admin, StatusCode::NO_CONTENT.into_response()))
}
