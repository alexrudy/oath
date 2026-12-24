//! Registering, reading, changing and deleting clients.

use axum::Json;
use axum::extract::Path;
use axum::extract::rejection::JsonRejection;
use axum::response::IntoResponse as _;
use axum::{extract::State, response::Response};
use bastion_api::{
    ClientDetails, ClientInfo, PatchClientRequest, PublisherDetail, PutClientRequest,
    RegisterClientRequest, RegisterClientResponse, ServiceSecretResponse,
};
use http::StatusCode;
use oath_types::token::OAuthErrorResponse;
use secret::Secret;

use super::common::{answered, client_not_found, visible_client};
use super::publishers::publisher_detail;
use crate::auth::registrar::ClientAccess;
use crate::error::{Error, Result};
use crate::handlers::api::{error_response, json_body};
use crate::models::{AuditAction, OAuthClient};
use crate::models::{Grant, Operation};
use crate::oauth::flows::{ClientScopes, UpsertClient, check_service_secret_allowed};
use crate::server::AppState;

/// List clients
#[utoipa::path(
    get,
    path = "/clients",
    tag = "clients",
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 200, description = "Every client", body = Vec<ClientInfo>),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn list_clients(State(state): State<AppState>, access: ClientAccess) -> Result<Response> {
    if let Err(response) = access.require(Operation::Register) {
        return Ok(response);
    }
    let clients = state.db.clients().list().await?;

    let client_infos: Vec<ClientInfo> = clients
        .into_iter()
        .filter(|c| access.sees(c))
        .map(ClientInfo::from)
        .collect();

    Ok(Json(client_infos).into_response())
}

impl From<OAuthClient> for ClientInfo {
    fn from(client: OAuthClient) -> Self {
        ClientInfo {
            created_by_registrar: client.registrar.is_some(),
            disabled_at: client.disabled_at,
            client_id: client.client_id,
            name: client.name,
            created_at: client.created_at,
            namespace: client.namespace,
        }
    }
}

/// Get a client
///
/// Includes its trusted publishers.
#[utoipa::path(
    get,
    path = "/clients/{id}",
    tag = "clients",
    params(("id" = String, Path, description = "Client id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 200, description = "The client", body = ClientDetails),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn get_client_details(
    State(state): State<AppState>,
    access: ClientAccess,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = access.require(Operation::Register) {
        return Ok(response);
    }
    let client = match visible_client(&state.oauth_manager, &state.db, &access, &client_id).await? {
        Ok(client) => client,
        Err(err) => return Ok(err),
    };

    // A registrar without the publishers operation is not told of them.
    let publishers = if access.require(Operation::Publishers).is_ok() {
        state
            .db
            .trusted_publishers()
            .for_client(&client.client_id)
            .await?
    } else {
        Vec::new()
    };

    let pubinfo = publishers
        .into_iter()
        .map(|publisher| publisher_detail(publisher, client.publisher_ceiling.as_ref()))
        .collect::<Vec<PublisherDetail>>();

    Ok((
        StatusCode::OK,
        Json(ClientDetails {
            confidential: client.is_confidential(),
            created_by_registrar: client.registrar.is_some(),
            domains: client.domains,
            redirect_uris: client.redirect_uris,
            service_scopes: client.service_scopes,
            resources: client.resources,
            capabilities: client.capabilities,
            secret_set_at: client.secret_set_at,
            service_secret_set_at: client.service_secret_set_at,
            disabled_at: client.disabled_at,
            disabled_reason: client.disabled_reason,
            publisher_ceiling: client.publisher_ceiling,
            namespace: client.namespace,
            client_id: client.client_id,
            name: client.name,
            created_at: client.created_at,
            trusted_publishers: pubinfo,
        }),
    )
        .into_response())
}

/// Delete a client
///
/// Revokes its authorizations and deletes its trusted publishers.
#[utoipa::path(
    delete,
    path = "/clients/{id}",
    tag = "clients",
    params(("id" = String, Path, description = "Client id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 400, description = "A session request which is not JSON", body = OAuthErrorResponse),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn delete_client(
    State(state): State<AppState>,
    admin: ClientAccess,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = admin.require(Operation::Delete) {
        return Ok(response);
    }
    let client = match visible_client(&state.oauth_manager, &state.db, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }
    if admin.dry_run() {
        return Ok(answered(&admin, StatusCode::NO_CONTENT.into_response()));
    }
    if state
        .oauth_manager
        .delete_client(&state.db, &client_id)
        .await?
    {
        state
            .audit(
                admin.caller(),
                AuditAction::ClientDelete,
                format!("client {client_id}"),
                None,
            )
            .await;
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Ok(client_not_found())
    }
}

/// Rotate a client's secret
///
/// The new secret is returned once.
#[utoipa::path(
    post,
    path = "/clients/{id}/secret",
    tag = "clients",
    params(("id" = String, Path, description = "Client id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 200, description = "The new secret", body = RegisterClientResponse),
        (status = 400, description = "A public client has no secret", body = OAuthErrorResponse),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn rotate_client_secret(
    State(state): State<AppState>,
    admin: ClientAccess,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = admin.require(Operation::RotateSecret) {
        return Ok(response);
    }
    let client = match visible_client(&state.oauth_manager, &state.db, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }
    if admin.dry_run() {
        // The new secret is not made, so there is none to show.
        return Ok(answered(
            &admin,
            if client.is_confidential() {
                Json(RegisterClientResponse {
                    client_id,
                    client_secret: None,
                })
                .into_response()
            } else {
                public_client_has_no_secret()
            },
        ));
    }
    match state
        .oauth_manager
        .rotate_secret(&state.db, &client_id)
        .await?
    {
        Some(secret) => {
            state
                .audit(
                    admin.caller(),
                    AuditAction::ClientSecretRotate,
                    format!("client {client_id}"),
                    None,
                )
                .await;
            Ok((
                StatusCode::OK,
                Json(RegisterClientResponse {
                    client_id,
                    client_secret: Some(Secret::from(secret.as_ref().to_string())),
                }),
            )
                .into_response())
        }
        None => Ok(public_client_has_no_secret()),
    }
}

/// Make a client's service secret
///
/// For a public client whose service asks what its accounts may do. Replaces any it has. The
/// client stays public: signing in is unchanged. The secret is returned once.
#[utoipa::path(
    post,
    path = "/clients/{id}/service-secret",
    tag = "clients",
    params(("id" = String, Path, description = "Client id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 200, description = "The new secret", body = ServiceSecretResponse),
        (status = 400, description = "The client is confidential, or registered itself", body = OAuthErrorResponse),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn set_service_secret(
    State(state): State<AppState>,
    admin: ClientAccess,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = admin.require(Operation::Register) {
        return Ok(response);
    }
    let client = match visible_client(&state.oauth_manager, &state.db, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }
    // Making a first secret is part of setting a client up. Replacing one is a rotation.
    if client.service_secret.is_some()
        && let Err(response) = admin.require(Operation::RotateSecret)
    {
        return Ok(response);
    }
    if let Err(response) = admin.check_service_secret() {
        admin
            .rejected(
                &state.access.audit_log(),
                format!("client {client_id}"),
                "outside the registrar's policy",
            )
            .await;
        return Ok(response);
    }
    check_service_secret_allowed(&client)?;
    if admin.dry_run() {
        return Ok(answered(
            &admin,
            Json(ServiceSecretResponse {
                client_id,
                service_secret: None,
            })
            .into_response(),
        ));
    }
    let Some(secret) = state
        .oauth_manager
        .set_service_secret(&state.db, &client_id)
        .await?
    else {
        return Ok(client_not_found());
    };
    state
        .audit(
            admin.caller(),
            AuditAction::ServiceSecretSet,
            format!("client {client_id}"),
            None,
        )
        .await;
    Ok(Json(ServiceSecretResponse {
        client_id,
        service_secret: Some(Secret::from(secret.as_ref().to_string())),
    })
    .into_response())
}

/// Delete a client's service secret
///
/// Its service can no longer ask about its accounts.
#[utoipa::path(
    delete,
    path = "/clients/{id}/service-secret",
    tag = "clients",
    params(("id" = String, Path, description = "Client id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such client, or it has no service secret", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn delete_service_secret(
    State(state): State<AppState>,
    admin: ClientAccess,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = admin.require(Operation::RotateSecret) {
        return Ok(response);
    }
    let client = match visible_client(&state.oauth_manager, &state.db, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }
    let none = || {
        error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "the client has no service secret",
        )
    };
    if client.service_secret.is_none() {
        return Ok(none());
    }
    if admin.dry_run() {
        return Ok(answered(&admin, StatusCode::NO_CONTENT.into_response()));
    }
    if !state
        .oauth_manager
        .remove_service_secret(&state.db, &client_id)
        .await?
    {
        return Ok(none());
    }
    state
        .audit(
            admin.caller(),
            AuditAction::ServiceSecretDelete,
            format!("client {client_id}"),
            None,
        )
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn public_client_has_no_secret() -> Response {
    error_response(
        StatusCode::BAD_REQUEST,
        "invalid_client",
        "a public client has no secret",
    )
}

/// Register a client
///
/// A confidential client's secret is returned once. An id which is taken is
/// refused, never replaced.
#[utoipa::path(
    post,
    path = "/clients",
    tag = "clients",
    params(("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    request_body = RegisterClientRequest,
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 201, description = "Registered", body = RegisterClientResponse),
        (status = 400, description = "The request is not valid, or the id is taken", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[allow(clippy::result_large_err)]
#[tracing::instrument(skip_all)]
pub async fn register_client(
    State(state): State<AppState>,
    actor: ClientAccess,
    body: Result<Json<RegisterClientRequest>, JsonRejection>,
) -> Result<Response> {
    let req = json_body(body)?;
    if let Err(response) = actor.require(Operation::Register) {
        return Ok(response);
    }
    if let Err(response) = actor.check_id(&req.client_id).and_then(|()| {
        actor.check_grant(&Grant {
            confidential: req.confidential,
            service_scopes: &req.service_scopes,
            capabilities: &req.capabilities,
            resources: &req.resources,
            domains: &req.domains,
            redirect_uris: &req.redirect_uris,
        })
    }) {
        actor
            .rejected(
                &state.access.audit_log(),
                format!("client {}", req.client_id),
                "outside the registrar's policy",
            )
            .await;
        return Ok(response);
    }
    tracing::info!(client_id = %req.client_id, "Registering client {}", req.client_id);
    let secret = state
        .oauth_manager
        .register_client_for(
            &state.db,
            &req.client_id,
            &req.domains,
            &req.name,
            req.confidential,
            ClientScopes {
                service: req.service_scopes,
                capabilities: req.capabilities,
                resources: req.resources,
                redirect_uris: req.redirect_uris,
            },
            actor.owner().as_ref(),
            actor.dry_run(),
        )
        .await?;

    if !actor.dry_run() {
        state
            .audit(
                actor.caller(),
                AuditAction::ClientRegister,
                format!("client {}", req.client_id),
                None,
            )
            .await;
    }

    Ok(answered(
        &actor,
        (
            StatusCode::CREATED,
            Json(RegisterClientResponse {
                client_id: req.client_id,
                client_secret: secret.map(|s| Secret::from(s.as_ref().to_string())),
            }),
        )
            .into_response(),
    ))
}

/// Register a client, if it is not registered
///
/// Safe to repeat, so provisioning can be re-run. An existing client is never
/// changed: `200` if its redirect domains and type match, `409` if they don't.
#[utoipa::path(
    put,
    path = "/clients/{id}",
    tag = "clients",
    params(("id" = String, Path, description = "Client id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    request_body = PutClientRequest,
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 201, description = "Registered", body = RegisterClientResponse),
        (status = 200, description = "Already registered. No secret is returned", body = RegisterClientResponse),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 409, description = "The client exists with a different domains or type", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[allow(clippy::result_large_err)]
#[tracing::instrument(skip_all, fields(client_id = %client_id))]
pub async fn register_client_idempotent(
    State(state): State<AppState>,
    actor: ClientAccess,
    Path(client_id): Path<String>,
    body: Result<Json<PutClientRequest>, JsonRejection>,
) -> Result<Response> {
    let req = json_body(body)?;
    if req.client_id.as_ref().is_some_and(|id| *id != client_id) {
        return Err(Error::invalid_request("client_id does not match the path"));
    }
    if let Err(response) = actor.require(Operation::Register) {
        return Ok(response);
    }
    if let Err(response) = actor.check_id(&client_id).and_then(|()| {
        actor.check_grant(&Grant {
            confidential: req.confidential,
            service_scopes: &req.service_scopes,
            capabilities: &req.capabilities,
            resources: &req.resources,
            domains: &req.domains,
            redirect_uris: &req.redirect_uris,
        })
    }) {
        actor
            .rejected(
                &state.access.audit_log(),
                format!("client {client_id}"),
                "outside the registrar's policy",
            )
            .await;
        return Ok(response);
    }
    // A client that exists but is not the registrar's is an id someone else used first.
    if let Some(existing) = state.db.clients().get(&client_id).await? {
        if !actor.sees(&existing) {
            return Ok(error_response(
                StatusCode::CONFLICT,
                "conflict",
                "the client exists with a different domains or type",
            ));
        }
        if let Err(response) = actor.writable(&existing) {
            return Ok(response);
        }
    }

    tracing::info!(%client_id, "Registering client {client_id}");
    let (status, secret) = match state
        .oauth_manager
        .upsert_client_for(
            &state.db,
            &client_id,
            &req.domains,
            &req.name,
            req.confidential,
            ClientScopes {
                service: req.service_scopes,
                capabilities: req.capabilities,
                resources: req.resources,
                redirect_uris: req.redirect_uris,
            },
            actor.owner().as_ref(),
            actor.dry_run(),
        )
        .await?
    {
        UpsertClient::Created(secret) => (StatusCode::CREATED, secret),
        UpsertClient::Exists => (StatusCode::OK, None),
        UpsertClient::Conflict => {
            return Ok(error_response(
                StatusCode::CONFLICT,
                "conflict",
                "the client exists with a different domains or type",
            ));
        }
    };

    if status == StatusCode::CREATED && !actor.dry_run() {
        state
            .audit(
                actor.caller(),
                AuditAction::ClientRegister,
                format!("client {client_id}"),
                None,
            )
            .await;
    }

    Ok(answered(
        &actor,
        (
            status,
            Json(RegisterClientResponse {
                client_id,
                client_secret: secret.map(|s| Secret::from(s.as_ref().to_string())),
            }),
        )
            .into_response(),
    ))
}

/// Change a client
///
/// Only what the body names changes. A client's type cannot: naming the other one is `409`.
#[utoipa::path(
    patch,
    path = "/clients/{id}",
    tag = "clients",
    params(("id" = String, Path, description = "Client id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    request_body = PatchClientRequest,
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 200, description = "The client as changed", body = ClientInfo),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        (status = 409, description = "The body names the other type", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[allow(clippy::result_large_err)]
#[tracing::instrument(skip_all, fields(client_id = %client_id))]
pub async fn patch_client(
    State(state): State<AppState>,
    access: ClientAccess,
    Path(client_id): Path<String>,
    body: Result<Json<PatchClientRequest>, JsonRejection>,
) -> Result<Response> {
    let patch = json_body(body)?;
    if let Err(response) = access.require(Operation::Register) {
        return Ok(response);
    }
    let client = match visible_client(&state.oauth_manager, &state.db, &access, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = access.writable(&client) {
        return Ok(response);
    }
    if patch
        .confidential
        .is_some_and(|confidential| confidential != client.is_confidential())
    {
        return Ok(error_response(
            StatusCode::CONFLICT,
            "conflict",
            "a client's type cannot change",
        ));
    }

    // What the client would be, for the ceiling to judge.
    let domains = patch.domains.as_deref().unwrap_or(&client.domains);
    let service_scopes = patch
        .service_scopes
        .as_ref()
        .unwrap_or(&client.service_scopes);
    let capabilities = patch.capabilities.as_ref().unwrap_or(&client.capabilities);
    let resources = patch.resources.as_deref().unwrap_or(&client.resources);
    let redirect_uris = patch
        .redirect_uris
        .as_deref()
        .unwrap_or(&client.redirect_uris);
    if let Err(response) = access.check_grant(&Grant {
        confidential: client.is_confidential(),
        service_scopes,
        capabilities,
        resources,
        domains,
        redirect_uris,
    }) {
        access
            .rejected(
                &state.access.audit_log(),
                format!("client {client_id}"),
                "outside the registrar's policy",
            )
            .await;
        return Ok(response);
    }

    state
        .oauth_manager
        .patch_client(
            &state.db,
            &client_id,
            patch.name.as_deref(),
            patch.domains.as_deref(),
            patch.redirect_uris.as_deref(),
            patch.service_scopes.clone(),
            patch.capabilities.clone(),
            patch.resources.as_deref(),
            access.dry_run(),
        )
        .await?;
    if !access.dry_run() {
        state
            .audit(
                access.caller(),
                AuditAction::ClientUpdate,
                format!("client {client_id}"),
                None,
            )
            .await;
    }

    // After a dry run, this is the client as it still is.
    let Some(client) = state.db.clients().get(&client_id).await? else {
        return Ok(client_not_found());
    };
    Ok(answered(
        &access,
        Json(ClientInfo::from(client)).into_response(),
    ))
}
