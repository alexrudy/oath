use std::time::Duration;

use axum::Json;
use axum::extract::Path;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::response::IntoResponse as _;
use axum::{extract::State, response::Response};
use bastion_api::{
    CeilingInfo, ClaimRule, ClientDetails, ClientInfo, CreatePublisherRequest, PatchClientRequest,
    PublisherCeiling, PublisherDetail, PutClientRequest, PutPublisher, RegisterClientRequest,
    RegisterClientResponse, RegistrarInfo, ServiceSecretResponse, TrustedTokenInfo,
};
use http::StatusCode;
use jiff::Timestamp;
use oath_grants::{Detail, Grants, Schema};
use oath_types::ScopeSet;
use oath_types::token::OAuthErrorCode;
use oath_types::token::OAuthErrorResponse;
use secret::Secret;

use crate::auth::registrar::{ClientAccess, PublisherAccess};
use crate::error::{Error, Result};
use crate::handlers::api::error_message;
use crate::handlers::api::{error_response, json_body, path_params};
use crate::models::{AuditAction, OAuthClient, PublisherId, TrustedPublisher, TrustedToken};
use crate::models::{Grant, Namespaces, Operation};
use crate::oauth::flows::{ClientScopes, UpsertClient, check_service_secret_allowed};
use crate::oauth::trust::PublisherValues;
use crate::scope::BastionScopeSet as _;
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

impl From<TrustedPublisher> for PublisherDetail {
    fn from(publisher: TrustedPublisher) -> Self {
        PublisherDetail {
            id: publisher.id,
            issuer: publisher.issuer,
            claims: publisher
                .claims
                .into_iter()
                .map(|(key, value)| ClaimRule { key, value })
                .collect(),
            scope: publisher.scopes.to_string(),
            grants: publisher.grants,
            lifetime: publisher.lifetime.as_secs(),
            over_ceiling: None,
        }
    }
}

/// A publisher as the API shows it, flagged if it is over the client's ceiling.
fn publisher_detail(
    publisher: TrustedPublisher,
    ceiling: Option<&PublisherCeiling>,
) -> PublisherDetail {
    let over_ceiling = ceiling.and_then(|ceiling| publisher.over_ceiling(ceiling));
    PublisherDetail {
        over_ceiling,
        ..publisher.into()
    }
}

/// Check that grants fit the client's schema, which they need to have.
async fn check_grants(state: &AppState, client_id: &str, grants: &[Detail]) -> Result<()> {
    if grants.is_empty() {
        return Ok(());
    }
    let schema = state
        .db
        .grant_schemas()
        .get(client_id)
        .await?
        .ok_or_else(|| {
            Error::invalid_request(
                "The client has no grants schema, so its publishers cannot have grants",
            )
        })?;
    Grants::from_details(&schema, grants)
        .map(|_| ())
        .map_err(|error| Error::invalid_request(format!("Invalid grants: {error}")))
}

/// What a request says of itself when it was a dry run: every check was made and nothing was
/// changed.
const DRY_RUN_HEADER: &str = "Bastion-Dry-Run";

/// Mark the answer to a dry run, so that it is not taken for a change. Whatever the request
/// would have answered is otherwise unchanged, except that no secret is made.
fn answered(access: &ClientAccess, mut response: Response) -> Response {
    if access.dry_run() {
        response
            .headers_mut()
            .insert(DRY_RUN_HEADER, http::HeaderValue::from_static("true"));
    }
    response
}

fn client_not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found", "client not found")
}

/// What a caller is told when it may not see a publisher's client: the same as when there is
/// no such publisher, so it cannot tell the two apart.
fn publisher_or_client_missing(_client_missing: Response) -> Response {
    publisher_not_found()
}

/// The `409` for a publisher which the client already has: the same issuer and claims.
fn publisher_exists(existing: &TrustedPublisher) -> Response {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": "conflict",
            "error_description": format!(
                "the client already has publisher {} with this issuer and these claims",
                existing.id
            ),
            "publisher_id": existing.id,
        })),
    )
        .into_response()
}

fn publisher_not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found", "publisher not found")
}

async fn get_client_or_not_found(
    state: &AppState,
    client_id: &str,
) -> Result<Result<OAuthClient, Response>, Error> {
    match state.oauth_manager.client_any(&state.db, client_id).await {
        Ok(client) => Ok(Ok(client)),
        Err(Error::OAuth(error)) if matches!(error.kind(), OAuthErrorCode::InvalidClient) => {
            tracing::debug!("Invalid client: {:?}", error.kind());
            Ok(Err(client_not_found()))
        }
        Err(error) => Err(error),
    }
}

/// The client, if the caller may see it. One it may not is a `404`, the same as one that is
/// not there.
async fn visible_client(
    state: &AppState,
    access: &ClientAccess,
    client_id: &str,
) -> Result<Result<OAuthClient, Response>, Error> {
    match get_client_or_not_found(state, client_id).await? {
        Ok(client) if access.sees(&client) => Ok(Ok(client)),
        Ok(_) => Ok(Err(client_not_found())),
        Err(response) => Ok(Err(response)),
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
    let client = match visible_client(&state, &access, &client_id).await? {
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
    let client = match visible_client(&state, &admin, &client_id).await? {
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
    let client = match visible_client(&state, &admin, &client_id).await? {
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
    let client = match visible_client(&state, &admin, &client_id).await? {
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
                &state,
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
    let client = match visible_client(&state, &admin, &client_id).await? {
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
                &state,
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
                &state,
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

/// For a manager, refuse a publisher beyond the client's publisher ceiling. Anyone else is not
/// held to it.
#[allow(clippy::result_large_err)]
fn within_publisher_ceiling(
    access: &ClientAccess,
    client: &OAuthClient,
    values: &PublisherValues,
) -> Result<(), Response> {
    let Some(ceiling) = access.manager_ceiling(client) else {
        return Ok(());
    };
    match values.over_ceiling(ceiling) {
        Some(reason) => Err(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            format!("over this client's publisher ceiling: {reason}"),
        )),
        None => Ok(()),
    }
}

/// For a registrar, refuse publisher scopes beyond the ceiling's service scopes.
#[allow(clippy::result_large_err)]
fn within_ceiling(access: &ClientAccess, scopes: &ScopeSet) -> Result<(), Response> {
    let Some((registrar, _)) = access.registrar() else {
        return Ok(());
    };
    match scopes
        .iter()
        .find(|scope| !registrar.ceiling.service_scopes.has(scope))
    {
        Some(scope) => Err(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            format!("publisher scope {scope} is over this registrar's ceiling"),
        )),
        None => Ok(()),
    }
}

/// For a manager, refuse a change to a publisher's grants. The ceiling bounds a publisher's
/// issuer, claims, scopes and lifetime, but not its grants, which decide what its tokens may do
/// at the service: a manager sends them back as they are (none, for a new publisher), and an
/// administrator or a registrar sets them.
#[allow(clippy::result_large_err)]
fn grants_unchanged_for_manager(
    access: &ClientAccess,
    current: &[Detail],
    requested: &[Detail],
) -> Result<(), Response> {
    if !access.is_manager() || current == requested {
        return Ok(());
    }
    Err(error_message(
        StatusCode::FORBIDDEN,
        "access_denied",
        "a publisher manager may not change a publisher's grants",
    ))
}

/// For a registrar, refuse to replace or remove a publisher ceiling that an administrator set.
/// An administrator may change any; a registrar only one that none set or a registrar set.
#[allow(clippy::result_large_err)]
fn ceiling_changeable(access: &ClientAccess, client: &OAuthClient) -> Result<(), Response> {
    if access.registrar().is_some()
        && client.publisher_ceiling.is_some()
        && !client.publisher_ceiling_by_registrar
    {
        return Err(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            "this publisher ceiling was set by an administrator: only an administrator may change it",
        ));
    }
    Ok(())
}

/// For a registrar, refuse a change to a publisher's grants, unless the client's schema is
/// one a registrar set.
///
/// A registrar's ceiling is in service scopes, and grants are not bounded by it: under a schema
/// an administrator wrote, a registrar could grant itself any action in it. So a registrar sets
/// grants only under a schema that a registrar set, which is its own to define, and which
/// only reaches the client's own tokens. A registrar replacing a publisher under an
/// administrator's schema must send its grants back as they are, since leaving them out would
/// clear them.
async fn grants_unchanged_for_registrar(
    state: &AppState,
    access: &ClientAccess,
    client_id: &str,
    current: &[Detail],
    requested: &[Detail],
) -> Result<Result<(), Response>, Error> {
    if access.registrar().is_none() || current == requested {
        return Ok(Ok(()));
    }
    let owned = state
        .db
        .grant_schemas()
        .get_owned(client_id)
        .await?
        .is_some_and(|(_, registrar_owned)| registrar_owned);
    if owned {
        return Ok(Ok(()));
    }
    Ok(Err(error_message(
        StatusCode::FORBIDDEN,
        "access_denied",
        "only an administrator may change a publisher's grants under a schema that an administrator set",
    )))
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
    let client = match visible_client(&state, &access, &client_id).await? {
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
                &state,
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

/// List a client's trusted publishers
#[utoipa::path(
    get,
    path = "/clients/{id}/trusted-publishers",
    tag = "trusted publishers",
    params(("id" = String, Path, description = "Client id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 200, description = "The publishers", body = Vec<PublisherDetail>),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn list_publishers(
    State(state): State<AppState>,
    access: PublisherAccess,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = access.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state, &access, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };

    let publishers = state
        .trusted_publisher_manager
        .list_publishers(&client_id)
        .await?
        .into_iter()
        .map(|publisher| publisher_detail(publisher, client.publisher_ceiling.as_ref()))
        .collect::<Vec<PublisherDetail>>();
    Ok(Json(publishers).into_response())
}

/// Refuse a ceiling that could not do its job, or that names what this server does not have:
/// an issuer it does not trust, or a reserved scope. The message is for a person.
pub(crate) fn check_publisher_ceiling(
    config: &crate::config::Config,
    ceiling: &PublisherCeiling,
) -> std::result::Result<(), String> {
    ceiling.validate()?;
    if let Some(issuer) = ceiling
        .issuers
        .iter()
        .find(|issuer| !config.trusted.issuers.contains_key(*issuer))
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
    State(state): State<AppState>,
    access: PublisherAccess,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = access.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state, &access, &client_id).await? {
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
    State(state): State<AppState>,
    admin: ClientAccess,
    Path(client_id): Path<String>,
    body: Result<Json<PublisherCeiling>, JsonRejection>,
) -> Result<Response> {
    let ceiling = json_body(body)?;
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }

    if let Err(response) = ceiling_changeable(&admin, &client) {
        admin
            .rejected(
                &state,
                format!("client {client_id}"),
                "publisher ceiling set by an administrator",
            )
            .await;
        return Ok(response);
    }
    check_publisher_ceiling(&state.config, &ceiling).map_err(Error::invalid_request)?;
    if let Err(response) = within_ceiling(&admin, &ceiling.scopes) {
        admin
            .rejected(
                &state,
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
        state.oauth_manager.forget_client(&client_id).await;
        state
            .audit(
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
    State(state): State<AppState>,
    admin: ClientAccess,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state, &admin, &client_id).await? {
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
                &state,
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
        state.oauth_manager.forget_client(&client_id).await;
        state
            .audit(
                admin.caller(),
                AuditAction::PublisherCeilingSet,
                format!("client {client_id}"),
                Some("removed".into()),
            )
            .await;
    }
    Ok(answered(&admin, StatusCode::NO_CONTENT.into_response()))
}

/// Create a trusted publisher
#[utoipa::path(
    post,
    path = "/clients/{id}/trusted-publishers",
    tag = "trusted publishers",
    params(("id" = String, Path, description = "Client id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    request_body = CreatePublisherRequest,
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 201, description = "Created", body = PublisherDetail),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        (status = 409, description = "The client has a publisher with this issuer and these claims. The answer has its `publisher_id`", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn create_publisher(
    State(state): State<AppState>,
    admin: PublisherAccess,
    Path(client_id): Path<String>,
    body: Result<Json<CreatePublisherRequest>, JsonRejection>,
) -> Result<Response> {
    let request = json_body(body)?;
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    if request
        .client_id
        .as_ref()
        .is_some_and(|id| *id != client_id)
    {
        return Err(Error::invalid_request("client_id does not match the path"));
    }
    let client = match visible_client(&state, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }

    let values = PublisherValues::new(
        &state.config,
        &request.issuer,
        &request.claims,
        request.scope,
        Duration::from_secs(request.lifetime),
    )
    .map_err(Error::invalid_request)?;
    if let Err(response) = within_publisher_ceiling(&admin, &client, &values) {
        tracing::warn!(client_id, caller = %admin.caller(), "Publisher over the ceiling");
        return Ok(response);
    }
    if let Err(response) = grants_unchanged_for_manager(&admin, &[], &request.grants) {
        return Ok(response);
    }
    let PublisherValues {
        issuer,
        claims,
        scopes,
        lifetime,
    } = values;
    if let Err(response) = within_ceiling(&admin, &scopes) {
        admin
            .rejected(
                &state,
                format!("client {client_id}"),
                "publisher scopes over the ceiling",
            )
            .await;
        return Ok(response);
    }

    if let Err(response) =
        grants_unchanged_for_registrar(&state, &admin, &client_id, &[], &request.grants).await?
    {
        admin
            .rejected(
                &state,
                format!("client {client_id}"),
                "publisher grants set by a registrar",
            )
            .await;
        return Ok(response);
    }
    check_grants(&state, &client_id, &request.grants).await?;

    let publisher = TrustedPublisher {
        id: PublisherId::generate(),
        client_id,
        issuer,
        claims,
        scopes,
        grants: request.grants,
        lifetime,
        created_at: Timestamp::now(),
    };
    tracing::info!(client_id = %publisher.client_id, publisher = %publisher.id,
        "Registering trusted publisher");
    if admin.dry_run() {
        // The same check, which is not followed by a write.
        let same = state
            .db
            .trusted_publishers()
            .for_client(&publisher.client_id)
            .await?
            .into_iter()
            .find(|existing| existing.is_same_publisher(&publisher));
        return Ok(answered(
            &admin,
            match same {
                Some(existing) => publisher_exists(&existing),
                None => (
                    StatusCode::CREATED,
                    Json(publisher_detail(
                        publisher,
                        client.publisher_ceiling.as_ref(),
                    )),
                )
                    .into_response(),
            },
        ));
    }
    if let Some(existing) = state
        .db
        .trusted_publishers()
        .create_unless_same(&publisher)
        .await?
    {
        return Ok(publisher_exists(&existing));
    }
    state
        .audit(
            admin.caller(),
            AuditAction::PublisherRegister,
            format!("client {}", publisher.client_id),
            Some(format!("issuer {}", publisher.issuer)),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(publisher_detail(
            publisher,
            client.publisher_ceiling.as_ref(),
        )),
    )
        .into_response())
}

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
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 200, description = "The schema", body = Schema, headers(("Bastion-Schema-Owner" = String, description = "`administrator` or `registrar`"))),
        (status = 404, description = "No such client, or it has no schema", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn get_grants_schema(
    State(state): State<AppState>,
    access: ClientAccess,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = access.require(Operation::Publishers) {
        return Ok(response);
    }
    if let Err(response) = visible_client(&state, &access, &client_id).await? {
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
/// a publisher or an account holds a grant or role which the new schema does not allow, so that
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
    State(state): State<AppState>,
    admin: ClientAccess,
    Path(client_id): Path<String>,
    body: Result<Json<Schema>, JsonRejection>,
) -> Result<Response> {
    let schema = json_body(body)?;
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }

    super::account_grants::check_schema_roles(&schema).map_err(Error::invalid_request)?;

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
                &state,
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

    for record in state.db.account_grants().for_client(&client_id).await? {
        let access = bastion_api::AccountGrants {
            grants: record.grants,
            roles: record.roles,
        };
        super::account_grants::fit(Some(&schema), &access).map_err(|error| {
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
            .audit(
                admin.caller(),
                AuditAction::GrantsSchemaSet,
                format!("client {client_id}"),
                None,
            )
            .await;
    }

    Ok(answered(&admin, Json(schema).into_response()))
}

/// Get a trusted publisher
#[utoipa::path(
    get,
    path = "/clients/{client_id}/trusted-publishers/{publisher_id}",
    tag = "trusted publishers",
    params(("client_id" = String, Path, description = "Client id"), ("publisher_id" = Uuid, Path, description = "Trusted publisher id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 200, description = "The publisher", body = PublisherDetail),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "The client has no such publisher", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn get_publisher(
    State(state): State<AppState>,
    access: PublisherAccess,
    path: Result<Path<(String, PublisherId)>, PathRejection>,
) -> Result<Response> {
    let (client_id, publisher_id) = path_params(path)?;
    if let Err(response) = access.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state, &access, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(publisher_or_client_missing(response)),
    };
    let Some(publisher) = state.db.trusted_publishers().get(publisher_id).await? else {
        return Ok(publisher_not_found());
    };

    if publisher.client_id != client_id {
        return Ok(publisher_not_found());
    }

    let detail = publisher_detail(publisher, client.publisher_ceiling.as_ref());
    Ok((StatusCode::OK, Json(detail)).into_response())
}

/// Replace a trusted publisher's settings
///
/// The issuer is kept if the body names none.
#[utoipa::path(
    put,
    path = "/clients/{client_id}/trusted-publishers/{publisher_id}",
    tag = "trusted publishers",
    params(("client_id" = String, Path, description = "Client id"), ("publisher_id" = Uuid, Path, description = "Trusted publisher id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    request_body = PutPublisher,
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 200, description = "The publisher as changed", body = PublisherDetail),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "The client has no such publisher", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn put_publisher(
    State(state): State<AppState>,
    admin: PublisherAccess,
    path: Result<Path<(String, PublisherId)>, PathRejection>,
    body: Result<Json<PutPublisher>, JsonRejection>,
) -> Result<Response> {
    let (client_id, publisher_id) = path_params(path)?;
    let request = json_body(body)?;
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(publisher_or_client_missing(response)),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }
    if request
        .client_id
        .as_ref()
        .is_some_and(|id| *id != client_id)
    {
        return Err(Error::invalid_request("client_id does not match the path"));
    }

    if request.id.as_ref().is_some_and(|id| *id != publisher_id) {
        return Err(Error::invalid_request("id does not match the path"));
    }

    let Some(mut publisher) = state.db.trusted_publishers().get(publisher_id).await? else {
        return Ok(publisher_not_found());
    };

    if publisher.client_id != client_id {
        return Ok(publisher_not_found());
    }

    let values = PublisherValues::new(
        &state.config,
        request
            .issuer
            .as_deref()
            .unwrap_or_else(|| publisher.issuer.as_str()),
        &request.claims,
        request.scope,
        Duration::from_secs(request.lifetime),
    )
    .map_err(Error::invalid_request)?;
    if let Err(response) = within_publisher_ceiling(&admin, &client, &values) {
        tracing::warn!(client_id, caller = %admin.caller(), "Publisher over the ceiling");
        return Ok(response);
    }
    if let Err(response) = grants_unchanged_for_manager(&admin, &publisher.grants, &request.grants)
    {
        return Ok(response);
    }
    let PublisherValues {
        issuer,
        claims,
        scopes,
        lifetime,
    } = values;

    if let Err(response) = within_ceiling(&admin, &scopes) {
        admin
            .rejected(
                &state,
                format!("client {client_id}"),
                "publisher scopes over the ceiling",
            )
            .await;
        return Ok(response);
    }
    if let Err(response) = grants_unchanged_for_registrar(
        &state,
        &admin,
        &client_id,
        &publisher.grants,
        &request.grants,
    )
    .await?
    {
        admin
            .rejected(
                &state,
                format!("client {client_id}"),
                "publisher grants set by a registrar",
            )
            .await;
        return Ok(response);
    }
    check_grants(&state, &client_id, &request.grants).await?;

    publisher.issuer = issuer;
    publisher.claims = claims;
    publisher.scopes = scopes;
    publisher.grants = request.grants;
    publisher.lifetime = lifetime;

    if !admin.dry_run() {
        state.db.trusted_publishers().store(&publisher).await?;
        state
            .audit(
                admin.caller(),
                AuditAction::PublisherUpdate,
                format!("client {client_id}"),
                Some(format!("issuer {}", publisher.issuer)),
            )
            .await;
    }

    Ok(answered(
        &admin,
        (
            StatusCode::OK,
            Json(publisher_detail(
                publisher,
                client.publisher_ceiling.as_ref(),
            )),
        )
            .into_response(),
    ))
}

/// Delete a trusted publisher
#[utoipa::path(
    delete,
    path = "/clients/{client_id}/trusted-publishers/{publisher_id}",
    tag = "trusted publishers",
    params(("client_id" = String, Path, description = "Client id"), ("publisher_id" = Uuid, Path, description = "Trusted publisher id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "The client has no such publisher", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn delete_publisher(
    State(state): State<AppState>,
    admin: PublisherAccess,
    path: Result<Path<(String, PublisherId)>, PathRejection>,
) -> Result<Response> {
    let (client_id, publisher_id) = path_params(path)?;
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(publisher_or_client_missing(response)),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }
    let Some(publisher) = state.db.trusted_publishers().get(publisher_id).await? else {
        return Ok(publisher_not_found());
    };

    if publisher.client_id != client_id {
        return Ok(publisher_not_found());
    }

    if !admin.dry_run() {
        state.db.trusted_publishers().delete(publisher_id).await?;
        state
            .audit(
                admin.caller(),
                AuditAction::PublisherDelete,
                format!("client {client_id}"),
                Some(format!("issuer {}", publisher.issuer)),
            )
            .await;
    }

    Ok(answered(&admin, StatusCode::NO_CONTENT.into_response()))
}

impl From<TrustedToken> for TrustedTokenInfo {
    fn from(token: TrustedToken) -> Self {
        Self {
            publisher: token.publisher,
            jti: token.jti,
            issued_at: token.issued_at,
            expires_at: token.expires_at,
            minted: token.minted,
            presented: token.presented,
            request: token.request,
        }
    }
}

/// Exchange history of a client's publisher
#[utoipa::path(
    get,
    path = "/clients/{client_id}/trusted-publishers/{publisher_id}/activity",
    tag = "trusted publishers",
    params(("client_id" = String, Path, description = "Client id"), ("publisher_id" = Uuid, Path, description = "Trusted publisher id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 200, description = "The recorded exchanges", body = Vec<TrustedTokenInfo>),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "The client has no such publisher", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn publisher_activity(
    State(state): State<AppState>,
    access: PublisherAccess,
    path: Result<Path<(String, PublisherId)>, PathRejection>,
) -> Result<Response> {
    let (client_id, publisher_id) = path_params(path)?;
    if let Err(response) = access.require(Operation::Publishers) {
        return Ok(response);
    }
    if let Err(response) = visible_client(&state, &access, &client_id).await? {
        return Ok(publisher_or_client_missing(response));
    }
    let Some(publisher) = state.db.trusted_publishers().get(publisher_id).await? else {
        return Ok(publisher_not_found());
    };

    if publisher.client_id != client_id {
        return Ok(publisher_not_found());
    }

    let tokens = state
        .db
        .trusted_tokens()
        .list(publisher_id)
        .await?
        .into_iter()
        .map(TrustedTokenInfo::from)
        .collect::<Vec<_>>();

    Ok(Json(tokens).into_response())
}

/// Exchange history of a publisher
///
/// Names the publisher without its client.
#[utoipa::path(
    get,
    path = "/trusted-publishers/{publisher_id}/activity",
    tag = "trusted publishers",
    params(("publisher_id" = Uuid, Path, description = "Trusted publisher id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 200, description = "The recorded exchanges", body = Vec<TrustedTokenInfo>),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "The client has no such publisher", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn get_publisher_activity(
    State(state): State<AppState>,
    access: PublisherAccess,
    path: Result<Path<PublisherId>, PathRejection>,
) -> Result<Response> {
    let publisher_id = path_params(path)?;
    if let Err(response) = access.require(Operation::Publishers) {
        return Ok(response);
    }
    let Some(publisher) = state.db.trusted_publishers().get(publisher_id).await? else {
        return Ok(publisher_not_found());
    };
    if let Err(response) = visible_client(&state, &access, &publisher.client_id).await? {
        return Ok(publisher_or_client_missing(response));
    }

    let tokens = state
        .db
        .trusted_tokens()
        .list(publisher_id)
        .await?
        .into_iter()
        .map(TrustedTokenInfo::from)
        .collect::<Vec<_>>();

    Ok(Json(tokens).into_response())
}

/// The client administration endpoints, held to `reference/API.md`.
///
/// Requests go through the whole router, because the document is about what a
/// caller sees (who is let in, the status, the JSON) and what changed.
#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum_test::{TestRequest, TestResponse, TestServer};
    use base64::Engine as _;
    use http::{Method, StatusCode, header};
    use oath_testing::jwt::KeySet;
    use oath_types::ScopeSet;
    use serde_json::{Value, json};
    use uuid::Uuid;

    use crate::auth::middleware::{LOCAL_AUDIENCE, LOCAL_SUBJECT};
    use crate::models::{OAuthClient, TrustedIssuer, TrustedPublisher};
    use crate::oauth::testing::{TrustedKeySet as _, publisher};
    use crate::testing::TestApp;

    const DOMAIN: &str = "app.example.com";
    const SCOPE: &str = "bastion:admin:clients";
    const EMAIL: &str = "someone@example.com";
    const PASSWORD: &str = "pw-12345678";

    /// The id of the publisher the shared endpoint tests act on.
    const TARGET: &str = "00000000-0000-7000-8000-000000000001";

    /// The two paths that register a client.
    const REGISTER: [&str; 2] = ["/api/clients", "/api/client/register"];

    const INSUFFICIENT_SCOPE: &str = r#"Bearer error="insufficient_scope""#;

    struct Fixture {
        app: TestApp,
        server: TestServer,
    }

    impl Fixture {
        /// A server which trusts GitHub.
        async fn new() -> Self {
            let app = TestApp::builder()
                .trust(KeySet::trusted().jwks())
                .build()
                .await;
            let mut server = TestServer::new(app.router.clone()).expect("test server");
            server.save_cookies();
            Self { app, server }
        }

        /// Sign in to a new account, so that later requests carry its session.
        async fn sign_in(&mut self, admin: bool) {
            self.app.seed_account(EMAIL, PASSWORD, admin).await;
            let cookie = self.app.login(EMAIL, PASSWORD).await;
            self.server.add_cookie(cookie);
        }

        /// An access token signed by Bastion.
        async fn token(&self, subject: &str, audience: &str, scope: &str) -> String {
            self.app
                .state
                .token_manager
                .generate_token_pair(
                    &self.app.state.db,
                    subject.into(),
                    audience.into(),
                    Some(scope.parse().expect("valid scope")),
                )
                .await
                .expect("sign tokens")
                .access_token
                .revealed()
                .to_owned()
        }

        /// A request from a local script, holding the scope these endpoints need.
        async fn script(&self, method: Method, path: &str) -> TestRequest {
            let token = self.token(LOCAL_SUBJECT, LOCAL_AUDIENCE, SCOPE).await;
            self.server.method(method, path).authorization_bearer(token)
        }

        /// Register a confidential client named after its id, returning its secret.
        async fn confidential(&self, client_id: &str) -> String {
            self.app
                .register_client(client_id, DOMAIN, client_id, true)
                .await
                .expect("confidential clients have a secret")
        }

        /// Register a public client named after its id.
        async fn public(&self, client_id: &str) {
            self.app
                .register_client(client_id, DOMAIN, client_id, false)
                .await;
        }

        async fn stored(&self, client_id: &str) -> Option<OAuthClient> {
            self.app
                .state
                .db
                .clients()
                .get(client_id)
                .await
                .expect("read client")
        }

        async fn store_publisher(&self, client_id: &str) {
            self.app
                .state
                .db
                .trusted_publishers()
                .store(&publisher(client_id))
                .await
                .expect("store publisher");
        }

        async fn publishers(&self, client_id: &str) -> Vec<TrustedPublisher> {
            self.app
                .state
                .db
                .trusted_publishers()
                .for_client(client_id)
                .await
                .expect("list publishers")
        }

        /// Store a publisher for `client_id` with the id [`TARGET`].
        async fn store_target(&self, client_id: &str) {
            let mut target = publisher(client_id);
            target.id = TARGET.parse().expect("valid id");
            self.app
                .state
                .db
                .trusted_publishers()
                .store(&target)
                .await
                .expect("store publisher");
        }

        async fn target(&self) -> Option<TrustedPublisher> {
            self.app
                .state
                .db
                .trusted_publishers()
                .get(TARGET.parse().expect("valid id"))
                .await
                .expect("read publisher")
        }

        /// Present a CI token to the token endpoint, for the client `app`.
        async fn exchange(&self, subject_token: &str, scope: Option<&str>) -> TestResponse {
            let mut form = vec![
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:token-exchange",
                ),
                ("subject_token", subject_token),
                ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
                ("resource", "app"),
            ];
            if let Some(scope) = scope {
                form.push(("scope", scope));
            }
            self.server.post("/api/oauth/token").form(&form).await
        }

        /// Whether the server accepts this secret, presented as the client would.
        async fn accepts_secret(&self, client_id: &str, secret: &str) -> bool {
            let basic =
                base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
            let response = self
                .server
                .post("/api/oauth/introspect")
                .add_header(header::AUTHORIZATION, format!("Basic {basic}"))
                .form(&[("token", "any")])
                .await;
            match response.status_code() {
                StatusCode::OK => true,
                StatusCode::UNAUTHORIZED => false,
                other => panic!("introspect answered {other}: {}", response.text()),
            }
        }

        /// Assert that `app` is the only client, with the secret it was given.
        async fn assert_only_app(&self, secret: &str) {
            let clients = self.app.state.db.clients().list().await.expect("list");
            let ids: Vec<&str> = clients.iter().map(|c| c.client_id.as_str()).collect();
            assert_eq!(ids, ["app"]);
            assert!(clients[0].verify_secret(secret), "the secret changed");
        }
    }

    /// A registration, as the body of `POST` and `PUT`.
    fn registration(client_id: &str) -> Value {
        json!({
            "client_id": client_id,
            "name": client_id,
            "domain": DOMAIN,
            "confidential": true,
        })
    }

    /// The body of a request to create a trusted publisher.
    fn new_publisher() -> Value {
        json!({
            "issuer": "github",
            "claims": [{ "key": "repository", "value": "me/repo" }],
            "scope": "publish read",
            "lifetime": 600,
        })
    }

    /// A ceiling that holds the publishers above: GitHub, repositories of `me/`, publish and read.
    fn ceiling() -> Value {
        json!({
            "issuers": ["github"],
            "claims": [{ "key": "repository", "prefix": "me/" }],
            "max_lifetime": 600,
            "scopes": "publish read",
        })
    }

    /// A new publisher which is not the one `store_target` stores: it has other claims.
    fn another_publisher() -> Value {
        json!({
            "issuer": "github",
            "claims": [{ "key": "repository", "value": "me/another" }],
            "scope": "publish read",
            "lifetime": 600,
        })
    }

    /// The body of a request to change a trusted publisher.
    fn publisher_change() -> Value {
        json!({
            "claims": [{ "key": "environment", "value": "release" }],
            "scope": "publish",
            "lifetime": 300,
        })
    }

    /// Assert an error in the documented shape: the status, and JSON naming the
    /// failure in `error`.
    #[track_caller]
    fn assert_error(response: &TestResponse, status: StatusCode) -> Value {
        assert_eq!(response.status_code(), status, "{}", response.text());
        let body: Value = response.json();
        assert!(body["error"].is_string(), "{body}");
        body
    }

    fn challenge(response: &TestResponse) -> Option<String> {
        response
            .maybe_header(header::WWW_AUTHENTICATE)
            .map(|value| value.to_str().expect("ascii challenge").to_owned())
    }

    // ------------------------------------------------------------------------
    // Who may call (API.md, "Authentication" and section 4)
    // ------------------------------------------------------------------------

    /// Every endpoint in this module, with a body if it takes one. Made in this
    /// order against a client named `app`, each succeeds for an administrator.
    fn endpoints() -> [(Method, &'static str, Option<Value>, StatusCode); 17] {
        [
            (Method::GET, "/api/clients", None, StatusCode::OK),
            (
                Method::POST,
                "/api/clients",
                Some(registration("one")),
                StatusCode::CREATED,
            ),
            (
                Method::POST,
                "/api/client/register",
                Some(registration("two")),
                StatusCode::CREATED,
            ),
            (
                Method::PUT,
                "/api/clients/three",
                Some(registration("three")),
                StatusCode::CREATED,
            ),
            (Method::GET, "/api/clients/app", None, StatusCode::OK),
            (
                Method::GET,
                "/api/clients/app/trusted-publishers",
                None,
                StatusCode::OK,
            ),
            (
                Method::POST,
                "/api/clients/app/trusted-publishers",
                Some(another_publisher()),
                StatusCode::CREATED,
            ),
            (
                Method::GET,
                "/api/clients/app/trusted-publishers/00000000-0000-7000-8000-000000000001",
                None,
                StatusCode::OK,
            ),
            (
                Method::PUT,
                "/api/clients/app/trusted-publishers/00000000-0000-7000-8000-000000000001",
                Some(publisher_change()),
                StatusCode::OK,
            ),
            (
                Method::GET,
                "/api/clients/app/trusted-publishers/00000000-0000-7000-8000-000000000001/activity",
                None,
                StatusCode::OK,
            ),
            (
                Method::GET,
                "/api/trusted-publishers/00000000-0000-7000-8000-000000000001/activity",
                None,
                StatusCode::OK,
            ),
            (
                Method::DELETE,
                "/api/clients/app/trusted-publishers/00000000-0000-7000-8000-000000000001",
                None,
                StatusCode::NO_CONTENT,
            ),
            (
                Method::PUT,
                "/api/clients/app/publisher-ceiling",
                Some(ceiling()),
                StatusCode::OK,
            ),
            (
                Method::GET,
                "/api/clients/app/publisher-ceiling",
                None,
                StatusCode::OK,
            ),
            (
                Method::DELETE,
                "/api/clients/app/publisher-ceiling",
                None,
                StatusCode::NO_CONTENT,
            ),
            (
                Method::POST,
                "/api/clients/app/secret",
                None,
                StatusCode::OK,
            ),
            (
                Method::DELETE,
                "/api/clients/app",
                None,
                StatusCode::NO_CONTENT,
            ),
        ]
    }

    /// Assert that every endpoint refuses a request carrying `credential`, and
    /// that nothing changes. The requests are JSON, so that a session is judged
    /// on who it is and not on what it sends.
    async fn assert_all_refused(
        fx: &Fixture,
        status: StatusCode,
        expected_challenge: Option<&str>,
        credential: impl Fn(TestRequest) -> TestRequest,
    ) {
        let secret = fx.confidential("app").await;
        fx.store_target("app").await;
        let publishers = fx.publishers("app").await;

        for (method, path, body, _) in endpoints() {
            let request = credential(fx.server.method(method.clone(), path));
            let response = request.json(&body).await;

            assert_eq!(
                response.status_code(),
                status,
                "{method} {path}: {}",
                response.text()
            );
            assert!(
                response.json::<Value>()["error"].is_string(),
                "{method} {path}"
            );
            assert_eq!(
                challenge(&response).as_deref(),
                expected_challenge,
                "{method} {path}"
            );
        }

        fx.assert_only_app(&secret).await;
        // Nothing was added, removed or changed.
        assert_eq!(
            format!("{:?}", fx.publishers("app").await),
            format!("{publishers:?}")
        );
    }

    #[tokio::test]
    async fn no_credential_is_401() {
        let fx = Fixture::new().await;

        assert_all_refused(&fx, StatusCode::UNAUTHORIZED, Some("Bearer"), |r| r).await;
    }

    #[tokio::test]
    async fn a_bad_bearer_token_is_401_even_beside_an_administrators_session() {
        let mut fx = Fixture::new().await;
        fx.sign_in(true).await;

        assert_all_refused(
            &fx,
            StatusCode::UNAUTHORIZED,
            Some(r#"Bearer error="invalid_token""#),
            |r| r.authorization_bearer("garbage"),
        )
        .await;
    }

    #[tokio::test]
    async fn a_session_that_is_not_an_administrators_is_403() {
        let mut fx = Fixture::new().await;
        fx.sign_in(false).await;

        assert_all_refused(&fx, StatusCode::FORBIDDEN, None, |r| r).await;
    }

    #[tokio::test]
    async fn a_users_token_is_403_whatever_its_scope() {
        let fx = Fixture::new().await;
        // Even an administrator's own token, claiming the scope.
        let admin = fx.app.seed_account(EMAIL, PASSWORD, true).await;
        let token = fx.token(&admin.id.to_string(), "app", SCOPE).await;

        assert_all_refused(&fx, StatusCode::FORBIDDEN, Some(INSUFFICIENT_SCOPE), |r| {
            r.authorization_bearer(&token)
        })
        .await;
    }

    #[tokio::test]
    async fn a_publishers_token_is_403_whatever_its_scope() {
        let fx = Fixture::new().await;
        let publisher = publisher("app");
        fx.app
            .state
            .db
            .trusted_publishers()
            .store(&publisher)
            .await
            .expect("store publisher");
        let token = fx.token(&publisher.subject(), "app", SCOPE).await;

        assert_all_refused(&fx, StatusCode::FORBIDDEN, Some(INSUFFICIENT_SCOPE), |r| {
            r.authorization_bearer(&token)
        })
        .await;
    }

    #[tokio::test]
    async fn a_local_token_without_the_clients_scope_is_403() {
        let fx = Fixture::new().await;
        let token = fx
            .token(LOCAL_SUBJECT, LOCAL_AUDIENCE, "bastion:admin:accounts")
            .await;

        assert_all_refused(&fx, StatusCode::FORBIDDEN, Some(INSUFFICIENT_SCOPE), |r| {
            r.authorization_bearer(&token)
        })
        .await;
    }

    #[tokio::test]
    async fn a_local_token_with_the_scope_may_call_every_endpoint() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        fx.store_target("app").await;

        for (method, path, body, status) in endpoints() {
            // A bearer token needs no CSRF token, nor a content type.
            let mut request = fx.script(method.clone(), path).await;
            if let Some(body) = body {
                request = request.json(&body);
            }
            let response = request.await;

            assert_eq!(
                response.status_code(),
                status,
                "{method} {path}: {}",
                response.text()
            );
        }
    }

    #[tokio::test]
    async fn an_administrators_session_may_call_every_endpoint() {
        let mut fx = Fixture::new().await;
        fx.sign_in(true).await;
        fx.confidential("app").await;
        fx.store_target("app").await;

        for (method, path, body, status) in endpoints() {
            let request = fx.server.method(method.clone(), path);
            let response = match body {
                Some(body) => request.json(&body),
                None => request.content_type("application/json"),
            }
            .await;

            assert_eq!(
                response.status_code(),
                status,
                "{method} {path}: {}",
                response.text()
            );
        }
    }

    #[tokio::test]
    async fn a_session_may_only_change_things_with_a_json_content_type() {
        let mut fx = Fixture::new().await;
        fx.sign_in(true).await;
        let secret = fx.confidential("app").await;
        fx.store_target("app").await;
        let publishers = format!("{:?}", fx.publishers("app").await);

        for (method, path, ..) in endpoints() {
            if method == Method::GET {
                continue;
            }

            let form = fx
                .server
                .method(method.clone(), path)
                .form(&[("client_id", "intruder"), ("domain", DOMAIN)])
                .await;
            assert_error(&form, StatusCode::BAD_REQUEST);

            let bare = fx.server.method(method, path).await;
            assert_error(&bare, StatusCode::BAD_REQUEST);
        }

        fx.assert_only_app(&secret).await;
        assert_eq!(format!("{:?}", fx.publishers("app").await), publishers);
    }

    // ------------------------------------------------------------------------
    // POST /api/clients and POST /api/client/register
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn registering_a_confidential_client_is_201_with_its_secret() {
        let fx = Fixture::new().await;

        for (path, client_id) in REGISTER.into_iter().zip(["one", "two"]) {
            let mut body = registration(client_id);
            body["name"] = "An app".into();
            let response = fx.script(Method::POST, path).await.json(&body).await;

            assert_eq!(response.status_code(), StatusCode::CREATED, "{path}");
            let body: Value = response.json();
            let secret = body["client_secret"].as_str().expect("a secret");
            assert_eq!(
                body,
                json!({ "client_id": client_id, "client_secret": secret })
            );

            let client = fx.stored(client_id).await.expect("stored");
            assert_eq!(client.name, "An app");
            assert_eq!(client.domains, [DOMAIN]);
            assert!(fx.accepts_secret(client_id, secret).await, "{path}");
        }
    }

    #[tokio::test]
    async fn a_client_is_public_unless_registered_as_confidential() {
        let fx = Fixture::new().await;

        for (path, client_id) in REGISTER.into_iter().zip(["one", "two"]) {
            let response = fx
                .script(Method::POST, path)
                .await
                .json(&json!({ "client_id": client_id, "name": "An app", "domain": DOMAIN }))
                .await;

            assert_eq!(response.status_code(), StatusCode::CREATED, "{path}");
            assert_eq!(response.json::<Value>(), json!({ "client_id": client_id }));
            let client = fx.stored(client_id).await.expect("stored");
            assert!(!client.is_confidential(), "{path}");
        }
    }

    /// `409` is still only proposed here, so today this is a `400`.
    #[tokio::test]
    async fn registering_a_taken_id_is_refused_and_the_client_is_unchanged() {
        let fx = Fixture::new().await;
        let secret = fx.confidential("app").await;

        for path in REGISTER {
            let mut body = registration("app");
            body["domain"] = "evil.example.com".into();
            let response = fx.script(Method::POST, path).await.json(&body).await;

            let error = assert_error(&response, StatusCode::BAD_REQUEST);
            assert_eq!(error["error"], "invalid_request", "{path}");
            assert!(error.get("client_secret").is_none(), "{path}");
        }

        let client = fx.stored("app").await.expect("stored");
        assert_eq!(client.domains, [DOMAIN]);
        assert!(client.verify_secret(&secret));
    }

    #[tokio::test]
    async fn ids_in_the_bastion_namespace_are_refused() {
        let fx = Fixture::new().await;
        let id = "bastion:local";

        for (method, path) in [
            (Method::POST, "/api/clients"),
            (Method::POST, "/api/client/register"),
            (Method::PUT, "/api/clients/bastion:local"),
        ] {
            let response = fx
                .script(method.clone(), path)
                .await
                .json(&registration(id))
                .await;

            assert_error(&response, StatusCode::BAD_REQUEST);
            assert!(fx.stored(id).await.is_none(), "{method} {path}");
        }
    }

    #[tokio::test]
    async fn a_domain_that_is_not_a_host_is_refused() {
        let fx = Fixture::new().await;
        let mut body = registration("app");
        body["domain"] = "https://app.example.com/callback".into();

        for (method, path) in [
            (Method::POST, "/api/clients"),
            (Method::POST, "/api/client/register"),
            (Method::PUT, "/api/clients/app"),
        ] {
            let response = fx.script(method.clone(), path).await.json(&body).await;

            assert_error(&response, StatusCode::BAD_REQUEST);
            assert!(fx.stored("app").await.is_none(), "{method} {path}");
        }
    }

    #[tokio::test]
    async fn a_body_missing_a_field_is_a_400_with_a_json_error() {
        let fx = Fixture::new().await;

        let response = fx
            .script(Method::POST, "/api/clients")
            .await
            .json(&json!({ "client_id": "app" }))
            .await;

        assert_error(&response, StatusCode::BAD_REQUEST);
    }

    // ------------------------------------------------------------------------
    // PUT /api/clients/{id}
    //
    // `client_id` is optional in the body. The tests that send it, other than
    // the mismatch test, send the path's id.
    // ------------------------------------------------------------------------

    /// The example in section 5, which names the client only in the path.
    #[tokio::test]
    async fn put_accepts_the_documented_body() {
        let fx = Fixture::new().await;

        let response = fx
            .script(Method::PUT, "/api/clients/ott")
            .await
            .json(&json!({ "name": "ott", "domain": "127.0.0.1", "confidential": true }))
            .await;

        assert_eq!(
            response.status_code(),
            StatusCode::CREATED,
            "{}",
            response.text()
        );
        let body: Value = response.json();
        assert_eq!(body["client_id"], "ott");
        assert!(body["client_secret"].is_string(), "{body}");
        assert!(fx.stored("ott").await.is_some());
    }

    #[tokio::test]
    async fn put_never_registers_an_id_other_than_the_paths() {
        let fx = Fixture::new().await;

        let response = fx
            .script(Method::PUT, "/api/clients/ott")
            .await
            .json(&registration("other"))
            .await;

        assert_error(&response, StatusCode::BAD_REQUEST);
        assert!(fx.stored("ott").await.is_none());
        assert!(
            fx.stored("other").await.is_none(),
            "PUT /api/clients/ott registered `other`"
        );
    }

    #[tokio::test]
    async fn putting_the_same_client_twice_is_201_then_200_without_a_secret() {
        let fx = Fixture::new().await;

        for (client_id, confidential) in [("app", true), ("spa", false)] {
            let path = format!("/api/clients/{client_id}");
            let mut body = registration(client_id);
            body["confidential"] = confidential.into();

            let first = fx.script(Method::PUT, &path).await.json(&body).await;
            assert_eq!(first.status_code(), StatusCode::CREATED, "{client_id}");
            let secret = first.json::<Value>()["client_secret"]
                .as_str()
                .map(str::to_owned);
            assert_eq!(secret.is_some(), confidential, "{client_id}");
            let created = fx.stored(client_id).await.expect("stored");

            let again = fx.script(Method::PUT, &path).await.json(&body).await;
            assert_eq!(again.status_code(), StatusCode::OK, "{client_id}");
            assert_eq!(again.json::<Value>(), json!({ "client_id": client_id }));
            let kept = fx.stored(client_id).await.expect("stored");
            assert_eq!(kept.created_at, created.created_at);
            if let Some(secret) = secret {
                assert!(kept.verify_secret(&secret), "the secret changed");
            }
        }
    }

    #[tokio::test]
    async fn put_with_a_different_domain_is_409() {
        let fx = Fixture::new().await;
        let secret = fx.confidential("app").await;
        let mut body = registration("app");
        body["domain"] = "other.example.com".into();

        let response = fx
            .script(Method::PUT, "/api/clients/app")
            .await
            .json(&body)
            .await;

        let client = fx.stored("app").await.expect("stored");
        assert_eq!(client.domains, [DOMAIN]);
        assert!(client.verify_secret(&secret));
        assert_error(&response, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn put_that_would_make_a_confidential_client_public_is_409() {
        let fx = Fixture::new().await;
        let secret = fx.confidential("app").await;
        let mut body = registration("app");
        body["confidential"] = false.into();

        let response = fx
            .script(Method::PUT, "/api/clients/app")
            .await
            .json(&body)
            .await;

        let client = fx.stored("app").await.expect("stored");
        assert!(client.verify_secret(&secret));
        assert_error(&response, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn put_that_would_make_a_public_client_confidential_is_409() {
        let fx = Fixture::new().await;
        fx.public("app").await;

        let response = fx
            .script(Method::PUT, "/api/clients/app")
            .await
            .json(&registration("app"))
            .await;

        assert!(!fx.stored("app").await.expect("stored").is_confidential());
        assert_error(&response, StatusCode::CONFLICT);
    }

    // ------------------------------------------------------------------------
    // GET /api/clients
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn listing_shows_every_client_and_no_secrets() {
        let fx = Fixture::new().await;

        let empty = fx.script(Method::GET, "/api/clients").await.await;
        assert_eq!(empty.status_code(), StatusCode::OK);
        assert_eq!(empty.json::<Value>(), json!([]));

        fx.confidential("app").await;
        fx.public("spa").await;
        let app = fx.stored("app").await.expect("stored");
        let spa = fx.stored("spa").await.expect("stored");

        let response = fx.script(Method::GET, "/api/clients").await.await;

        assert_eq!(response.status_code(), StatusCode::OK);
        // The whole body, so that no other field (a secret hash, say) slips in.
        assert_eq!(
            response.json::<Value>(),
            json!([
                {
                    "client_id": "app", "name": "app", "created_at": app.created_at,
                    "created_by_registrar": false,
                },
                {
                    "client_id": "spa", "name": "spa", "created_at": spa.created_at,
                    "created_by_registrar": false,
                },
            ])
        );
    }

    // ------------------------------------------------------------------------
    // GET /api/clients/{id}
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn inspecting_a_client_includes_only_its_own_trusted_publishers() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        fx.public("other").await;
        let created_at = fx.stored("app").await.expect("stored").created_at;

        let response = fx.script(Method::GET, "/api/clients/app").await.await;
        assert_eq!(response.status_code(), StatusCode::OK);
        assert_eq!(
            response.json::<Value>(),
            json!({
                "client_id": "app",
                "name": "app",
                "created_at": created_at,
                "created_by_registrar": false,
                "domains": [DOMAIN],
                "confidential": true,
                // A secret made with the client was set when the client was.
                "secret_set_at": created_at,
                "trusted_publishers": [],
            })
        );

        fx.store_publisher("app").await;
        fx.store_publisher("other").await;
        let id = fx.publishers("app").await[0].id;

        let response = fx.script(Method::GET, "/api/clients/app").await.await;
        assert_eq!(response.status_code(), StatusCode::OK);
        assert_eq!(
            response.json::<Value>()["trusted_publishers"],
            json!([{
                "id": id,
                "issuer": "github",
                "claims": [{ "key": "repository", "value": "me/repo" }],
                "scope": "publish read",
                "lifetime": 600,
            }])
        );
    }

    #[tokio::test]
    async fn a_disabled_client_says_so_and_why() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        let mut client = fx.stored("app").await.expect("stored");
        client.disabled_at = Some(client.created_at);
        client.disabled_reason = Some("credential leaked".into());
        fx.app.state.db.clients().save(&client).await.expect("save");

        let body = fx
            .script(Method::GET, "/api/clients/app")
            .await
            .await
            .json::<Value>();
        assert_eq!(body["disabled_at"], json!(client.created_at));
        assert_eq!(body["disabled_reason"], "credential leaked");

        let list = fx
            .script(Method::GET, "/api/clients")
            .await
            .await
            .json::<Value>();
        assert_eq!(list[0]["disabled_at"], json!(client.created_at));
    }

    #[tokio::test]
    async fn inspecting_an_unknown_client_is_404() {
        let fx = Fixture::new().await;

        let response = fx.script(Method::GET, "/api/clients/ghost").await.await;

        assert_error(&response, StatusCode::NOT_FOUND);
    }

    /// `error` is a code; prose belongs in `error_description`.
    #[tokio::test]
    async fn the_unknown_client_error_is_a_code_not_a_sentence() {
        let fx = Fixture::new().await;

        let response = fx.script(Method::GET, "/api/clients/ghost").await.await;

        let body: Value = response.json();
        let code = body["error"].as_str().expect("an error");
        assert!(
            code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "not an error code: {code:?}"
        );
    }

    // ------------------------------------------------------------------------
    // DELETE /api/clients/{id}
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn deleting_a_client_removes_it_and_its_publishers() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        fx.confidential("kept").await;
        fx.store_publisher("app").await;

        let response = fx.script(Method::DELETE, "/api/clients/app").await.await;

        assert_eq!(response.status_code(), StatusCode::NO_CONTENT);
        assert_eq!(response.text(), "");
        assert!(fx.stored("app").await.is_none());
        assert!(fx.stored("kept").await.is_some());
        let publishers = fx.app.state.db.trusted_publishers().for_client("app").await;
        assert!(publishers.expect("list publishers").is_empty());
        let inspect = fx.script(Method::GET, "/api/clients/app").await.await;
        assert_error(&inspect, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn deleting_a_client_revokes_its_authorizations() {
        let fx = Fixture::new().await;
        let account = fx.app.seed_account(EMAIL, PASSWORD, false).await;
        let authorizations = fx.app.state.db.authorizations();
        for client_id in ["app", "kept"] {
            fx.confidential(client_id).await;
            authorizations
                .grant(account.id, client_id, &ScopeSet::new())
                .await
                .expect("grant");
        }

        let response = fx.script(Method::DELETE, "/api/clients/app").await.await;

        assert_eq!(response.status_code(), StatusCode::NO_CONTENT);
        let left = authorizations.list(account.id).await.expect("list");
        let left: Vec<&str> = left.iter().map(|a| a.client_id.as_str()).collect();
        assert_eq!(left, ["kept"]);
    }

    #[tokio::test]
    async fn a_deleted_clients_secret_stops_working_at_once() {
        let fx = Fixture::new().await;
        let secret = fx.confidential("app").await;
        // Also puts the client in the server's cache.
        assert!(fx.accepts_secret("app", &secret).await);

        fx.script(Method::DELETE, "/api/clients/app").await.await;

        assert!(!fx.accepts_secret("app", &secret).await);
    }

    #[tokio::test]
    async fn deleting_an_unknown_client_is_404() {
        let fx = Fixture::new().await;

        let response = fx.script(Method::DELETE, "/api/clients/ghost").await.await;

        assert_error(&response, StatusCode::NOT_FOUND);
    }

    // ------------------------------------------------------------------------
    // POST /api/clients/{id}/secret
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn rotating_returns_a_new_secret_once() {
        let fx = Fixture::new().await;
        let old = fx.confidential("app").await;

        let response = fx
            .script(Method::POST, "/api/clients/app/secret")
            .await
            .await;

        assert_eq!(response.status_code(), StatusCode::OK);
        let body: Value = response.json();
        let new = body["client_secret"].as_str().expect("a secret");
        assert_eq!(body, json!({ "client_id": "app", "client_secret": new }));
        assert_ne!(new, old);

        let client = fx.stored("app").await.expect("stored");
        assert!(client.verify_secret(new));
        assert!(!client.verify_secret(&old));

        let inspect = fx.script(Method::GET, "/api/clients/app").await.await;
        assert!(!inspect.text().contains(new), "the secret is shown again");
    }

    #[tokio::test]
    async fn a_rotated_secret_takes_effect_at_once() {
        let fx = Fixture::new().await;
        let old = fx.confidential("app").await;
        assert!(fx.accepts_secret("app", &old).await);

        let response = fx
            .script(Method::POST, "/api/clients/app/secret")
            .await
            .await;
        let body: Value = response.json();
        let new = body["client_secret"].as_str().expect("a secret");

        assert!(
            !fx.accepts_secret("app", &old).await,
            "the old secret still works"
        );
        assert!(
            fx.accepts_secret("app", new).await,
            "the new secret is refused"
        );
    }

    #[tokio::test]
    async fn a_public_client_has_no_secret_to_rotate() {
        let fx = Fixture::new().await;
        fx.public("spa").await;

        let response = fx
            .script(Method::POST, "/api/clients/spa/secret")
            .await
            .await;

        let error = assert_error(&response, StatusCode::BAD_REQUEST);
        assert!(error.get("client_secret").is_none());
        assert!(!fx.stored("spa").await.expect("stored").is_confidential());
    }

    #[tokio::test]
    async fn rotating_an_unknown_clients_secret_is_404() {
        let fx = Fixture::new().await;

        let response = fx
            .script(Method::POST, "/api/clients/ghost/secret")
            .await
            .await;

        assert_error(&response, StatusCode::NOT_FOUND);
    }

    // ------------------------------------------------------------------------
    // GET /api/clients/{id}/trusted-publishers
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn listing_publishers_shows_only_the_clients_own() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        fx.public("other").await;
        let path = "/api/clients/app/trusted-publishers";

        let empty = fx.script(Method::GET, path).await.await;
        assert_eq!(empty.status_code(), StatusCode::OK);
        assert_eq!(empty.json::<Value>(), json!([]));

        fx.store_publisher("app").await;
        fx.store_publisher("other").await;
        let id = fx.publishers("app").await[0].id;

        let response = fx.script(Method::GET, path).await.await;

        assert_eq!(response.status_code(), StatusCode::OK);
        assert_eq!(
            response.json::<Value>(),
            json!([{
                "id": id,
                "issuer": "github",
                "claims": [{ "key": "repository", "value": "me/repo" }],
                "scope": "publish read",
                "lifetime": 600,
            }])
        );
    }

    #[tokio::test]
    async fn a_ceiling_is_set_read_and_removed() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        let path = "/api/clients/app/publisher-ceiling";

        let none = fx.script(Method::GET, path).await.await;
        assert_eq!(none.status_code(), StatusCode::NOT_FOUND);

        let set = fx.script(Method::PUT, path).await.json(&ceiling()).await;
        assert_eq!(set.status_code(), StatusCode::OK, "{}", set.text());
        assert_eq!(set.json::<Value>(), ceiling());

        let got = fx.script(Method::GET, path).await.await;
        assert_eq!(got.json::<Value>(), ceiling());
        let details = fx.script(Method::GET, "/api/clients/app").await.await;
        assert_eq!(details.json::<Value>()["publisher_ceiling"], ceiling());

        let removed = fx.script(Method::DELETE, path).await.await;
        assert_eq!(removed.status_code(), StatusCode::NO_CONTENT);
        let again = fx.script(Method::DELETE, path).await.await;
        assert_eq!(again.status_code(), StatusCode::NOT_FOUND);
        let details = fx.script(Method::GET, "/api/clients/app").await.await;
        assert!(details.json::<Value>().get("publisher_ceiling").is_none());
    }

    #[tokio::test]
    async fn a_dry_run_ceiling_changes_nothing() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        let path = "/api/clients/app/publisher-ceiling";

        let dry = fx
            .script(Method::PUT, &format!("{path}?dry_run=true"))
            .await
            .json(&ceiling())
            .await;
        assert_eq!(dry.status_code(), StatusCode::OK, "{}", dry.text());
        assert_eq!(dry.header("Bastion-Dry-Run"), "true");
        let got = fx.script(Method::GET, path).await.await;
        assert_eq!(got.status_code(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_ceiling_which_could_not_do_its_job_is_refused() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        let path = "/api/clients/app/publisher-ceiling";

        let with = |change: &dyn Fn(&mut Value)| {
            let mut body = ceiling();
            change(&mut body);
            body
        };
        let bad = [
            ("no issuer", with(&|b| b["issuers"] = json!([]))),
            (
                "an issuer which is not enabled",
                with(&|b| b["issuers"] = json!(["gitlab"])),
            ),
            (
                "no pinned claim",
                with(&|b| b["claims"] = json!([{ "key": "repository" }])),
            ),
            ("no lifetime", with(&|b| b["max_lifetime"] = json!(0))),
            (
                "a reserved scope",
                with(&|b| b["scopes"] = json!("publish bastion:admin:clients")),
            ),
        ];
        for (what, body) in bad {
            let response = fx.script(Method::PUT, path).await.json(&body).await;
            assert_eq!(
                response.status_code(),
                StatusCode::BAD_REQUEST,
                "{what}: {}",
                response.text()
            );
        }
        let got = fx.script(Method::GET, path).await.await;
        assert_eq!(
            got.status_code(),
            StatusCode::NOT_FOUND,
            "nothing was stored"
        );
    }

    #[tokio::test]
    async fn a_publisher_over_the_ceiling_is_flagged_and_keeps_working() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        fx.store_publisher("app").await;
        let id = fx.publishers("app").await[0].id;
        let list = "/api/clients/app/trusted-publishers";
        let one = format!("{list}/{id}");

        // No ceiling, nothing to be over.
        let before = fx.script(Method::GET, list).await.await.json::<Value>();
        assert!(before[0].get("over_ceiling").is_none());

        // Within it.
        let set = fx
            .script(Method::PUT, "/api/clients/app/publisher-ceiling")
            .await
            .json(&ceiling())
            .await;
        assert_eq!(set.status_code(), StatusCode::OK);
        let within = fx.script(Method::GET, &one).await.await.json::<Value>();
        assert!(within.get("over_ceiling").is_none(), "{within}");

        // Lowered below it: flagged in the list, the one, and the client's details.
        let mut lower = ceiling();
        lower["scopes"] = json!("read");
        let set = fx
            .script(Method::PUT, "/api/clients/app/publisher-ceiling")
            .await
            .json(&lower)
            .await;
        assert_eq!(set.status_code(), StatusCode::OK);
        let listed = fx.script(Method::GET, list).await.await.json::<Value>();
        let reason = listed[0]["over_ceiling"].as_str().expect("flagged");
        assert!(reason.contains("publish"), "{reason}");
        let single = fx.script(Method::GET, &one).await.await.json::<Value>();
        assert_eq!(single["over_ceiling"], listed[0]["over_ceiling"]);
        let details = fx.script(Method::GET, "/api/clients/app").await.await;
        assert_eq!(
            details.json::<Value>()["trusted_publishers"][0]["over_ceiling"],
            listed[0]["over_ceiling"]
        );
        // It is still there.
        assert_eq!(fx.publishers("app").await.len(), 1);
    }

    /// A person with the role `bastion:publishers` on `app`, and a token for them with the
    /// scope. `app` has the ceiling `ceiling()` if `with_ceiling`.
    async fn manager(fx: &Fixture, with_ceiling: bool) -> String {
        fx.confidential("app").await;
        let account = fx
            .app
            .seed_account("manager@example.com", "pw-12345678", false)
            .await;
        fx.app
            .state
            .db
            .account_grants()
            .set(
                account.id,
                "app",
                &bastion_api::AccountGrants {
                    grants: Vec::new(),
                    roles: vec![super::super::account_grants::PUBLISHERS_ROLE.to_owned()],
                },
                "test",
            )
            .await
            .expect("grant the role");
        if with_ceiling {
            let set = fx
                .script(Method::PUT, "/api/clients/app/publisher-ceiling")
                .await
                .json(&ceiling())
                .await;
            assert_eq!(set.status_code(), StatusCode::OK, "{}", set.text());
        }
        fx.token(&account.id.to_string(), "app", "bastion:client:publishers")
            .await
    }

    #[tokio::test]
    async fn a_manager_reads_and_manages_publishers_within_the_ceiling() {
        let fx = Fixture::new().await;
        let token = manager(&fx, true).await;
        let list = "/api/clients/app/trusted-publishers";

        let created = fx
            .server
            .post(list)
            .authorization_bearer(&token)
            .json(&new_publisher())
            .await;
        assert_eq!(
            created.status_code(),
            StatusCode::CREATED,
            "{}",
            created.text()
        );
        let id = created.json::<Value>()["id"].as_str().unwrap().to_owned();
        assert_eq!(fx.publishers("app").await.len(), 1);

        let listed = fx.server.get(list).authorization_bearer(&token).await;
        assert_eq!(listed.status_code(), StatusCode::OK);
        assert_eq!(listed.json::<Value>().as_array().unwrap().len(), 1);
        let one = format!("{list}/{id}");
        let got = fx.server.get(&one).authorization_bearer(&token).await;
        assert_eq!(got.status_code(), StatusCode::OK);
        let activity = fx
            .server
            .get(&format!("{one}/activity"))
            .authorization_bearer(&token)
            .await;
        assert_eq!(activity.status_code(), StatusCode::OK);

        let mut change = new_publisher();
        change["scope"] = json!("read");
        let changed = fx
            .server
            .put(&one)
            .authorization_bearer(&token)
            .json(&change)
            .await;
        assert_eq!(changed.status_code(), StatusCode::OK, "{}", changed.text());

        let deleted = fx.server.delete(&one).authorization_bearer(&token).await;
        assert_eq!(deleted.status_code(), StatusCode::NO_CONTENT);
        assert!(fx.publishers("app").await.is_empty());

        // The ceiling is readable, so that a page can show the limits.
        let read = fx
            .server
            .get("/api/clients/app/publisher-ceiling")
            .authorization_bearer(&token)
            .await;
        assert_eq!(read.json::<Value>(), ceiling());
    }

    #[tokio::test]
    async fn a_manager_may_not_go_beyond_the_ceiling() {
        let fx = Fixture::new().await;
        let token = manager(&fx, true).await;
        let list = "/api/clients/app/trusted-publishers";

        let with = |change: &dyn Fn(&mut Value)| {
            let mut body = new_publisher();
            change(&mut body);
            body
        };
        let over = [
            (
                "another repository",
                with(&|b| b["claims"] = json!([{ "key": "repository", "value": "evil/repo" }])),
            ),
            (
                "no repository claim",
                with(&|b| b["claims"] = json!([{ "key": "ref", "value": "main" }])),
            ),
            (
                "a scope beyond",
                with(&|b| b["scope"] = json!("publish admin")),
            ),
            ("a longer lifetime", with(&|b| b["lifetime"] = json!(601))),
        ];
        for (what, body) in over {
            let response = fx
                .server
                .post(list)
                .authorization_bearer(&token)
                .json(&body)
                .await;
            assert_eq!(
                response.status_code(),
                StatusCode::FORBIDDEN,
                "{what}: {}",
                response.text()
            );
            assert!(response.text().contains("ceiling"), "{what}");
        }
        assert!(fx.publishers("app").await.is_empty());

        // A change to an existing publisher is held to it as well.
        fx.store_target("app").await;
        let one = format!("{list}/{TARGET}");
        let before = fx.target().await.expect("stored");
        let mut change = new_publisher();
        change["lifetime"] = json!(601);
        let response = fx
            .server
            .put(&one)
            .authorization_bearer(&token)
            .json(&change)
            .await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            format!("{:?}", fx.target().await),
            format!("{:?}", Some(before))
        );
    }

    #[tokio::test]
    async fn a_manager_may_do_nothing_to_a_client_without_a_ceiling() {
        let fx = Fixture::new().await;
        let token = manager(&fx, false).await;
        fx.store_target("app").await;
        let list = "/api/clients/app/trusted-publishers";

        // It may look.
        let listed = fx.server.get(list).authorization_bearer(&token).await;
        assert_eq!(listed.status_code(), StatusCode::OK);

        for (method, path, body) in [
            (Method::POST, list.to_owned(), Some(new_publisher())),
            (
                Method::PUT,
                format!("{list}/{TARGET}"),
                Some(publisher_change()),
            ),
            (Method::DELETE, format!("{list}/{TARGET}"), None),
        ] {
            let request = fx
                .server
                .method(method.clone(), &path)
                .authorization_bearer(&token);
            let response = match body {
                Some(body) => request.json(&body).await,
                None => request.await,
            };
            assert_eq!(
                response.status_code(),
                StatusCode::FORBIDDEN,
                "{method} {path}: {}",
                response.text()
            );
        }
        assert_eq!(fx.publishers("app").await.len(), 1);
    }

    #[tokio::test]
    async fn a_manager_reaches_only_the_clients_it_holds_the_role_on() {
        let fx = Fixture::new().await;
        let token = manager(&fx, true).await;
        fx.public("other").await;
        fx.store_publisher("other").await;

        let response = fx
            .server
            .get("/api/clients/other/trusted-publishers")
            .authorization_bearer(&token)
            .await;
        assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
        let response = fx
            .server
            .post("/api/clients/other/trusted-publishers")
            .authorization_bearer(&token)
            .json(&new_publisher())
            .await;
        assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
        assert_eq!(fx.publishers("other").await.len(), 1);
    }

    #[tokio::test]
    async fn a_manager_reaches_nothing_but_publishers() {
        let fx = Fixture::new().await;
        let token = manager(&fx, true).await;
        let ceiling_before = fx
            .script(Method::GET, "/api/clients/app/publisher-ceiling")
            .await
            .await
            .json::<Value>();

        for (method, path, body) in [
            (Method::GET, "/api/clients", None),
            (Method::GET, "/api/clients/app", None),
            (
                Method::PUT,
                "/api/clients/app/publisher-ceiling",
                Some(ceiling()),
            ),
            (Method::DELETE, "/api/clients/app/publisher-ceiling", None),
            (Method::GET, "/api/clients/app/grants-schema", None),
            (
                Method::PUT,
                "/api/clients/app/grants-schema",
                Some(json!({ "kinds": {} })),
            ),
            (Method::POST, "/api/clients/app/secret", None),
            (Method::DELETE, "/api/clients/app", None),
            (Method::GET, "/api/registrar", None),
            (Method::GET, "/api/accounts", None),
        ] {
            let request = fx
                .server
                .method(method.clone(), path)
                .authorization_bearer(&token);
            let response = match body {
                Some(body) => request.json(&body).await,
                None => request.await,
            };
            assert_eq!(
                response.status_code(),
                StatusCode::FORBIDDEN,
                "{method} {path}: {}",
                response.text()
            );
        }
        let after = fx
            .script(Method::GET, "/api/clients/app/publisher-ceiling")
            .await
            .await
            .json::<Value>();
        assert_eq!(after, ceiling_before);
        assert!(
            fx.app
                .state
                .db
                .clients()
                .get("app")
                .await
                .unwrap()
                .is_some(),
            "the client is still there"
        );
    }

    #[tokio::test]
    async fn the_scope_and_the_role_are_each_needed() {
        let fx = Fixture::new().await;
        let _ = manager(&fx, true).await;
        let list = "/api/clients/app/trusted-publishers";

        // The role without the scope.
        let account = fx
            .app
            .state
            .db
            .accounts()
            .get_by_email("manager@example.com")
            .await
            .unwrap()
            .expect("the manager");
        let token = fx.token(&account.id.to_string(), "app", "openid").await;
        let response = fx.server.get(list).authorization_bearer(&token).await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

        // The scope without the role.
        let other = fx
            .app
            .seed_account("other@example.com", "pw-12345678", false)
            .await;
        let token = fx
            .token(&other.id.to_string(), "app", "bastion:client:publishers")
            .await;
        let response = fx.server.get(list).authorization_bearer(&token).await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

        // A disabled account's token no longer does.
        let token = fx
            .token(&account.id.to_string(), "app", "bastion:client:publishers")
            .await;
        fx.app
            .state
            .account_manager
            .disable_account(&fx.app.state.db, account.id)
            .await
            .expect("disable");
        let response = fx.server.get(list).authorization_bearer(&token).await;
        assert!(
            response.status_code() == StatusCode::FORBIDDEN
                || response.status_code() == StatusCode::UNAUTHORIZED,
            "{}",
            response.status_code()
        );
    }

    #[tokio::test]
    async fn a_dry_run_delete_of_the_ceiling_changes_nothing() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        let path = "/api/clients/app/publisher-ceiling";
        fx.script(Method::PUT, path).await.json(&ceiling()).await;

        let dry = fx
            .script(Method::DELETE, &format!("{path}?dry_run=true"))
            .await
            .await;
        assert_eq!(dry.status_code(), StatusCode::NO_CONTENT);
        assert_eq!(dry.header("Bastion-Dry-Run"), "true");
        let got = fx.script(Method::GET, path).await.await;
        assert_eq!(got.json::<Value>(), ceiling(), "the ceiling is still there");

        let real = fx.script(Method::DELETE, path).await.await;
        assert_eq!(real.status_code(), StatusCode::NO_CONTENT);
        let got = fx.script(Method::GET, path).await.await;
        assert_eq!(got.status_code(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_manager_may_not_set_or_change_a_publishers_grants() {
        let fx = Fixture::new().await;
        let token = manager(&fx, true).await;
        let list = "/api/clients/app/trusted-publishers";
        let grants = json!([{ "type": "repository", "identifier": "*", "actions": ["write"] }]);

        let mut with_grants = new_publisher();
        with_grants["grants"] = grants.clone();
        let response = fx
            .server
            .post(list)
            .authorization_bearer(&token)
            .json(&with_grants)
            .await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
        assert!(response.text().contains("grants"), "{}", response.text());
        assert!(fx.publishers("app").await.is_empty());

        // Nor on a publisher which is there.
        fx.store_target("app").await;
        let one = format!("{list}/{TARGET}");
        let mut change = new_publisher();
        change["grants"] = grants;
        let response = fx
            .server
            .put(&one)
            .authorization_bearer(&token)
            .json(&change)
            .await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
        assert!(fx.target().await.expect("stored").grants.is_empty());
    }

    #[tokio::test]
    async fn writing_a_publisher_over_the_ceiling_says_so_in_the_answer() {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        let mut lowest = ceiling();
        lowest["scopes"] = json!("read");
        let set = fx
            .script(Method::PUT, "/api/clients/app/publisher-ceiling")
            .await
            .json(&lowest)
            .await;
        assert_eq!(set.status_code(), StatusCode::OK);

        // An administrator is not held to the ceiling, and is told when a publisher is over it.
        let created = fx
            .script(Method::POST, "/api/clients/app/trusted-publishers")
            .await
            .json(&new_publisher())
            .await;
        assert_eq!(
            created.status_code(),
            StatusCode::CREATED,
            "{}",
            created.text()
        );
        let created = created.json::<Value>();
        assert!(created["over_ceiling"].is_string(), "{created}");

        let id = created["id"].as_str().unwrap().to_owned();
        let changed = fx
            .script(
                Method::PUT,
                &format!("/api/clients/app/trusted-publishers/{id}"),
            )
            .await
            .json(&new_publisher())
            .await;
        assert_eq!(changed.status_code(), StatusCode::OK, "{}", changed.text());
        assert!(changed.json::<Value>()["over_ceiling"].is_string());

        // Within it, nothing is said.
        let mut within = new_publisher();
        within["scope"] = json!("read");
        within["claims"] = json!([{ "key": "repository", "value": "me/other" }]);
        let created = fx
            .script(Method::POST, "/api/clients/app/trusted-publishers")
            .await
            .json(&within)
            .await;
        assert_eq!(created.status_code(), StatusCode::CREATED);
        assert!(created.json::<Value>().get("over_ceiling").is_none());
    }

    #[tokio::test]
    async fn listing_an_unknown_clients_publishers_is_404() {
        let fx = Fixture::new().await;

        let response = fx
            .script(Method::GET, "/api/clients/ghost/trusted-publishers")
            .await
            .await;

        let error = assert_error(&response, StatusCode::NOT_FOUND);
        assert_eq!(error["error"], "not_found");
    }

    // ------------------------------------------------------------------------
    // POST /api/clients/{id}/trusted-publishers
    //
    // A publisher is held to the same rules as one made with the web form.
    // ------------------------------------------------------------------------

    /// A server with a client named `app`.
    async fn publisher_fixture() -> Fixture {
        let fx = Fixture::new().await;
        fx.confidential("app").await;
        fx
    }

    /// Assert that creating a publisher from `body` is a `400` which stores nothing.
    async fn assert_publisher_refused(body: Value) {
        let fx = publisher_fixture().await;

        let response = fx
            .script(Method::POST, "/api/clients/app/trusted-publishers")
            .await
            .json(&body)
            .await;

        assert_error(&response, StatusCode::BAD_REQUEST);
        assert!(fx.publishers("app").await.is_empty(), "{body}");
    }

    #[tokio::test]
    async fn creating_a_publisher_is_201_and_stores_it() {
        let fx = publisher_fixture().await;
        let path = "/api/clients/app/trusted-publishers";

        let response = fx
            .script(Method::POST, path)
            .await
            .json(&new_publisher())
            .await;

        assert_eq!(
            response.status_code(),
            StatusCode::CREATED,
            "{}",
            response.text()
        );
        let stored = fx.publishers("app").await;
        assert_eq!(stored.len(), 1);
        let publisher = &stored[0];
        assert_eq!(publisher.client_id, "app");
        assert_eq!(publisher.issuer, TrustedIssuer::GITHUB);
        assert_eq!(
            publisher.claims,
            [("repository".to_string(), "me/repo".to_string())].into()
        );
        assert_eq!(publisher.scopes.to_string(), "publish read");
        assert_eq!(publisher.lifetime, Duration::from_secs(600));

        let created: Value = response.json();
        assert_eq!(
            created,
            json!({
                "id": publisher.id,
                "issuer": "github",
                "claims": [{ "key": "repository", "value": "me/repo" }],
                "scope": "publish read",
                "lifetime": 600,
            })
        );
        let listed = fx.script(Method::GET, path).await.await;
        assert_eq!(listed.json::<Value>(), json!([created]));
    }

    // ------------------------------------------------------------------------
    // Grants
    // ------------------------------------------------------------------------

    /// A schema with one kind, as a service would describe itself.
    fn repository_schema() -> Value {
        json!({
            "kinds": {
                "repository": {
                    "pattern": "repository",
                    "actions": ["read", "publish"],
                },
            },
            "default_kind": "repository",
        })
    }

    async fn set_schema(fx: &Fixture, schema: &Value) -> TestResponse {
        fx.script(Method::PUT, "/api/clients/app/grants-schema")
            .await
            .json(schema)
            .await
    }

    fn with_grants(grants: Value) -> Value {
        let mut body = new_publisher();
        body["grants"] = grants;
        body
    }

    #[tokio::test]
    async fn a_client_has_no_schema_until_one_is_set() {
        let fx = publisher_fixture().await;
        let path = "/api/clients/app/grants-schema";

        let response = fx.script(Method::GET, path).await.await;
        assert_error(&response, StatusCode::NOT_FOUND);

        let set = set_schema(&fx, &repository_schema()).await;
        assert_eq!(set.status_code(), StatusCode::OK, "{}", set.text());

        let response = fx.script(Method::GET, path).await.await;
        assert_eq!(response.json::<Value>(), repository_schema());
    }

    #[tokio::test]
    async fn a_schema_for_an_unknown_client_is_404() {
        let fx = publisher_fixture().await;
        let response = fx
            .script(Method::PUT, "/api/clients/ghost/grants-schema")
            .await
            .json(&repository_schema())
            .await;
        assert_error(&response, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_publisher_has_grants_which_fit_the_clients_schema() {
        let fx = publisher_fixture().await;
        set_schema(&fx, &repository_schema()).await;
        let grants = json!([
            { "type": "repository", "identifier": "me/*", "actions": ["read", "publish"] },
        ]);

        let response = fx
            .script(Method::POST, "/api/clients/app/trusted-publishers")
            .await
            .json(&with_grants(grants.clone()))
            .await;

        assert_eq!(
            response.status_code(),
            StatusCode::CREATED,
            "{}",
            response.text()
        );
        assert_eq!(response.json::<Value>()["grants"], grants);
        assert_eq!(fx.publishers("app").await[0].grants.len(), 1);
    }

    #[tokio::test]
    async fn grants_which_do_not_fit_are_refused() {
        let unknown_action = json!([
            { "type": "repository", "identifier": "me/*", "actions": ["admin"] },
        ]);
        let unknown_kind = json!([
            { "type": "volume", "identifier": "*", "actions": ["read"] },
        ]);
        let bad_pattern = json!([
            { "type": "repository", "identifier": "not-a-repository", "actions": ["read"] },
        ]);
        let nothing = json!([
            { "type": "repository", "identifier": "me/*", "actions": [] },
        ]);

        for grants in [unknown_action, unknown_kind, bad_pattern, nothing] {
            let fx = publisher_fixture().await;
            set_schema(&fx, &repository_schema()).await;

            let response = fx
                .script(Method::POST, "/api/clients/app/trusted-publishers")
                .await
                .json(&with_grants(grants.clone()))
                .await;

            assert_error(&response, StatusCode::BAD_REQUEST);
            assert!(fx.publishers("app").await.is_empty(), "{grants}");
        }
    }

    #[tokio::test]
    async fn a_client_with_no_schema_takes_no_grants() {
        let fx = publisher_fixture().await;
        let response = fx
            .script(Method::POST, "/api/clients/app/trusted-publishers")
            .await
            .json(&with_grants(json!([
                { "type": "repository", "identifier": "me/*", "actions": ["read"] },
            ])))
            .await;

        assert_error(&response, StatusCode::BAD_REQUEST);
        assert!(fx.publishers("app").await.is_empty());
    }

    #[tokio::test]
    async fn a_schema_which_a_publishers_grants_do_not_fit_is_refused() {
        let fx = publisher_fixture().await;
        set_schema(&fx, &repository_schema()).await;
        fx.script(Method::POST, "/api/clients/app/trusted-publishers")
            .await
            .json(&with_grants(json!([
                { "type": "repository", "identifier": "me/*", "actions": ["publish"] },
            ])))
            .await;

        let narrower = json!({
            "kinds": { "repository": { "pattern": "repository", "actions": ["read"] } },
            "default_kind": "repository",
        });
        let response = set_schema(&fx, &narrower).await;

        assert_error(&response, StatusCode::BAD_REQUEST);
        let kept = fx
            .script(Method::GET, "/api/clients/app/grants-schema")
            .await
            .await;
        assert_eq!(kept.json::<Value>(), repository_schema());
    }

    #[tokio::test]
    async fn replacing_a_publisher_replaces_its_grants() {
        let fx = publisher_fixture().await;
        set_schema(&fx, &repository_schema()).await;
        let created = fx
            .script(Method::POST, "/api/clients/app/trusted-publishers")
            .await
            .json(&with_grants(json!([
                { "type": "repository", "identifier": "me/*", "actions": ["read"] },
            ])))
            .await;
        let id = created.json::<Value>()["id"].as_str().unwrap().to_owned();
        let path = format!("/api/clients/app/trusted-publishers/{id}");

        let mut change = publisher_change();
        change["grants"] = json!([
            { "type": "repository", "identifier": "me/app", "actions": ["publish"] },
        ]);
        let response = fx.script(Method::PUT, &path).await.json(&change).await;
        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "{}",
            response.text()
        );
        assert_eq!(response.json::<Value>()["grants"], change["grants"]);

        let mut cleared = publisher_change();
        cleared.as_object_mut().unwrap().remove("grants");
        let response = fx.script(Method::PUT, &path).await.json(&cleared).await;
        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "{}",
            response.text()
        );
        assert!(response.json::<Value>().get("grants").is_none());
    }

    #[tokio::test]
    async fn creating_a_publisher_accepts_a_client_id_matching_the_path() {
        let fx = publisher_fixture().await;
        let mut body = new_publisher();
        body["client_id"] = "app".into();

        let response = fx
            .script(Method::POST, "/api/clients/app/trusted-publishers")
            .await
            .json(&body)
            .await;

        assert_eq!(
            response.status_code(),
            StatusCode::CREATED,
            "{}",
            response.text()
        );
        assert_eq!(fx.publishers("app").await.len(), 1);
    }

    #[tokio::test]
    async fn creating_a_publisher_for_another_client_than_the_paths_is_400() {
        let fx = publisher_fixture().await;
        fx.public("other").await;
        let mut body = new_publisher();
        body["client_id"] = "other".into();

        let response = fx
            .script(Method::POST, "/api/clients/app/trusted-publishers")
            .await
            .json(&body)
            .await;

        assert_error(&response, StatusCode::BAD_REQUEST);
        assert!(fx.publishers("app").await.is_empty());
        assert!(fx.publishers("other").await.is_empty());
    }

    #[tokio::test]
    async fn creating_a_publisher_for_an_unknown_client_is_404() {
        let fx = publisher_fixture().await;

        let response = fx
            .script(Method::POST, "/api/clients/ghost/trusted-publishers")
            .await
            .json(&new_publisher())
            .await;

        assert!(
            fx.publishers("ghost").await.is_empty(),
            "stored a publisher for a client which does not exist"
        );
        assert_error(&response, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_publisher_body_missing_a_field_is_a_400_with_a_json_error() {
        assert_publisher_refused(json!({ "issuer": "github" })).await;
    }

    #[tokio::test]
    async fn a_publisher_with_an_unknown_issuer_is_refused() {
        let mut body = new_publisher();
        body["issuer"] = "gitlab".into();

        assert_publisher_refused(body).await;
    }

    #[tokio::test]
    async fn a_publisher_with_an_issuer_this_server_does_not_trust_is_refused() {
        // The default configuration enables no issuer.
        let app = TestApp::spawn().await;
        let server = TestServer::new(app.router.clone()).expect("test server");
        let fx = Fixture { app, server };
        fx.confidential("app").await;

        let response = fx
            .script(Method::POST, "/api/clients/app/trusted-publishers")
            .await
            .json(&new_publisher())
            .await;

        assert_error(&response, StatusCode::BAD_REQUEST);
        assert!(fx.publishers("app").await.is_empty());
    }

    /// It would trust every workload its issuer vouches for.
    #[tokio::test]
    async fn a_publisher_requiring_no_claims_is_refused() {
        let mut body = new_publisher();
        body["claims"] = json!([]);

        assert_publisher_refused(body).await;
    }

    /// SCOPES.md, "What keeps them reserved".
    #[tokio::test]
    async fn a_publisher_with_a_reserved_scope_is_refused() {
        let mut body = new_publisher();
        body["scope"] = format!("publish {SCOPE}").into();

        assert_publisher_refused(body).await;
    }

    #[tokio::test]
    async fn a_publisher_with_a_blank_claim_is_refused() {
        let mut body = new_publisher();
        body["claims"] = json!([{ "key": "repository", "value": " " }]);

        assert_publisher_refused(body).await;
    }

    #[tokio::test]
    async fn a_publisher_naming_a_claim_twice_is_refused() {
        let mut body = new_publisher();
        body["claims"] = json!([
            { "key": "repository", "value": "me/repo" },
            { "key": "repository", "value": "me/other" },
        ]);

        assert_publisher_refused(body).await;
    }

    #[tokio::test]
    async fn a_publisher_with_a_lifetime_over_a_day_is_refused() {
        let mut body = new_publisher();
        body["lifetime"] = (24 * 60 * 60 + 1).into();

        assert_publisher_refused(body).await;
    }

    // ------------------------------------------------------------------------
    // GET, PUT, DELETE /api/clients/{id}/trusted-publishers/{pid}
    // ------------------------------------------------------------------------

    const TARGET_PATH: &str =
        "/api/clients/app/trusted-publishers/00000000-0000-7000-8000-000000000001";

    /// A server where `app` has the publisher [`TARGET`].
    async fn target_fixture() -> Fixture {
        let fx = publisher_fixture().await;
        fx.store_target("app").await;
        fx
    }

    /// Assert that changing the publisher to `body` is a `400` which changes nothing.
    async fn assert_change_refused(body: Value) {
        let fx = target_fixture().await;
        let before = format!("{:?}", fx.target().await);

        let response = fx.script(Method::PUT, TARGET_PATH).await.json(&body).await;

        assert_error(&response, StatusCode::BAD_REQUEST);
        assert_eq!(format!("{:?}", fx.target().await), before, "{body}");
    }

    #[tokio::test]
    async fn inspecting_a_publisher_shows_its_settings() {
        let fx = target_fixture().await;

        let response = fx.script(Method::GET, TARGET_PATH).await.await;

        assert_eq!(response.status_code(), StatusCode::OK);
        assert_eq!(
            response.json::<Value>(),
            json!({
                "id": TARGET,
                "issuer": "github",
                "claims": [{ "key": "repository", "value": "me/repo" }],
                "scope": "publish read",
                "lifetime": 600,
            })
        );
    }

    /// Whether the publisher does not exist, or belongs to another client.
    #[tokio::test]
    async fn a_publisher_the_client_does_not_have_is_404_and_untouched() {
        let fx = publisher_fixture().await;
        fx.public("other").await;
        fx.store_target("other").await;
        let before = format!("{:?}", fx.target().await);
        let missing = format!("/api/clients/app/trusted-publishers/{}", Uuid::now_v7());
        let ghost = format!("/api/clients/ghost/trusted-publishers/{TARGET}");

        for path in [TARGET_PATH, &missing, &ghost] {
            for (method, suffix) in [
                (Method::GET, ""),
                (Method::PUT, ""),
                (Method::DELETE, ""),
                (Method::GET, "/activity"),
            ] {
                let response = fx
                    .script(method.clone(), &format!("{path}{suffix}"))
                    .await
                    .json(&publisher_change())
                    .await;

                let error = assert_error(&response, StatusCode::NOT_FOUND);
                assert_eq!(error["error"], "not_found", "{method} {path}{suffix}");
            }
        }

        assert_eq!(format!("{:?}", fx.target().await), before);
    }

    /// API.md, "Errors": everything under `/api` answers errors with JSON.
    #[tokio::test]
    async fn a_publisher_id_that_is_not_a_uuid_is_a_json_error() {
        let fx = publisher_fixture().await;
        let path = "/api/clients/app/trusted-publishers/nonsense";

        for (method, path) in [
            (Method::GET, path.to_string()),
            (Method::PUT, path.to_string()),
            (Method::DELETE, path.to_string()),
            (Method::GET, format!("{path}/activity")),
            (
                Method::GET,
                "/api/trusted-publishers/nonsense/activity".to_string(),
            ),
        ] {
            let response = fx
                .script(method.clone(), &path)
                .await
                .json(&publisher_change())
                .await;

            let error = assert_error(&response, StatusCode::BAD_REQUEST);
            assert_eq!(error["error"], "invalid_request", "{method} {path}");
        }
    }

    #[tokio::test]
    async fn changing_a_publisher_replaces_its_settings() {
        let fx = target_fixture().await;
        let created_at = fx.target().await.expect("stored").created_at;

        let response = fx
            .script(Method::PUT, TARGET_PATH)
            .await
            .json(&publisher_change())
            .await;

        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "{}",
            response.text()
        );
        let expected = json!({
            "id": TARGET,
            "issuer": "github",
            "claims": [{ "key": "environment", "value": "release" }],
            "scope": "publish",
            "lifetime": 300,
        });
        assert_eq!(response.json::<Value>(), expected);
        let inspect = fx.script(Method::GET, TARGET_PATH).await.await;
        assert_eq!(inspect.json::<Value>(), expected);
        assert_eq!(fx.target().await.expect("stored").created_at, created_at);
    }

    /// A `PUT` of what is already there succeeds, so provisioning can be re-run.
    #[tokio::test]
    async fn putting_back_what_was_inspected_changes_nothing() {
        let fx = target_fixture().await;
        let current = fx
            .script(Method::GET, TARGET_PATH)
            .await
            .await
            .json::<Value>();

        let response = fx
            .script(Method::PUT, TARGET_PATH)
            .await
            .json(&current)
            .await;

        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "{}",
            response.text()
        );
        assert_eq!(response.json::<Value>(), current);
    }

    #[tokio::test]
    async fn a_claims_value_can_be_changed() {
        let fx = target_fixture().await;
        let mut body = publisher_change();
        body["claims"] = json!([{ "key": "repository", "value": "me/moved" }]);

        let response = fx.script(Method::PUT, TARGET_PATH).await.json(&body).await;

        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "{}",
            response.text()
        );
        assert_eq!(
            fx.target().await.expect("stored").claims,
            [("repository".to_string(), "me/moved".to_string())].into()
        );
    }

    #[tokio::test]
    async fn a_change_may_not_move_the_publisher_to_another_id_or_client() {
        for (field, value) in [
            ("id", Uuid::now_v7().to_string()),
            ("client_id", "other".to_string()),
        ] {
            let mut body = publisher_change();
            body[field] = value.into();

            assert_change_refused(body).await;
        }
    }

    #[tokio::test]
    async fn a_change_to_an_unknown_issuer_is_refused() {
        let mut body = publisher_change();
        body["issuer"] = "gitlab".into();

        assert_change_refused(body).await;
    }

    #[tokio::test]
    async fn a_change_to_an_issuer_this_server_does_not_trust_is_refused() {
        // The default configuration enables no issuer.
        let app = TestApp::spawn().await;
        let server = TestServer::new(app.router.clone()).expect("test server");
        let fx = Fixture { app, server };
        fx.confidential("app").await;
        fx.store_target("app").await;
        let mut body = publisher_change();
        body["issuer"] = "github".into();

        let response = fx.script(Method::PUT, TARGET_PATH).await.json(&body).await;

        assert_error(&response, StatusCode::BAD_REQUEST);
        assert_eq!(
            fx.target().await.expect("stored").scopes.to_string(),
            "publish read"
        );
    }

    #[tokio::test]
    async fn a_change_adding_a_reserved_scope_is_refused() {
        let mut body = publisher_change();
        body["scope"] = format!("publish {SCOPE}").into();

        assert_change_refused(body).await;
    }

    #[tokio::test]
    async fn a_change_to_a_lifetime_over_a_day_is_refused() {
        let mut body = publisher_change();
        body["lifetime"] = (24 * 60 * 60 + 1).into();

        assert_change_refused(body).await;
    }

    #[tokio::test]
    async fn a_change_with_a_blank_claim_is_refused() {
        let mut body = publisher_change();
        body["claims"] = json!([{ "key": "environment", "value": " " }]);

        assert_change_refused(body).await;
    }

    #[tokio::test]
    async fn a_change_removing_every_claim_is_refused() {
        let mut body = publisher_change();
        body["claims"] = json!([]);

        assert_change_refused(body).await;
    }

    #[tokio::test]
    async fn a_change_missing_a_field_is_a_400_with_a_json_error() {
        assert_change_refused(json!({ "lifetime": 300 })).await;
    }

    #[tokio::test]
    async fn deleting_a_publisher_removes_it_alone() {
        let fx = target_fixture().await;
        fx.store_publisher("app").await;

        let response = fx.script(Method::DELETE, TARGET_PATH).await.await;

        assert_eq!(
            response.status_code(),
            StatusCode::NO_CONTENT,
            "{}",
            response.text()
        );
        assert_eq!(response.text(), "");
        assert!(fx.target().await.is_none());
        assert_eq!(fx.publishers("app").await.len(), 1);
        assert!(fx.stored("app").await.is_some());
        let again = fx.script(Method::DELETE, TARGET_PATH).await.await;
        assert_error(&again, StatusCode::NOT_FOUND);
    }

    // ------------------------------------------------------------------------
    // GET /api/trusted-publishers/{pid}/activity, and the same under a client
    // ------------------------------------------------------------------------

    const ACTIVITY: [&str; 2] = [
        "/api/trusted-publishers/00000000-0000-7000-8000-000000000001/activity",
        "/api/clients/app/trusted-publishers/00000000-0000-7000-8000-000000000001/activity",
    ];

    /// The publisher's history, which both paths must agree on.
    async fn activity(fx: &Fixture) -> Vec<Value> {
        let mut histories = Vec::new();
        for path in ACTIVITY {
            let response = fx.script(Method::GET, path).await.await;
            assert_eq!(response.status_code(), StatusCode::OK, "{path}");
            histories.push(response.json::<Vec<Value>>());
        }
        assert_eq!(histories[0], histories[1]);
        histories.remove(0)
    }

    #[tokio::test]
    async fn an_unused_publisher_has_no_activity() {
        let fx = target_fixture().await;

        assert!(activity(&fx).await.is_empty());
    }

    #[tokio::test]
    async fn activity_of_an_unknown_publisher_is_404() {
        let fx = publisher_fixture().await;
        let path = format!("/api/trusted-publishers/{}/activity", Uuid::now_v7());

        let response = fx.script(Method::GET, &path).await.await;

        assert_error(&response, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn activity_shows_an_exchange_without_either_token() {
        let fx = target_fixture().await;
        let subject_token = KeySet::trusted().token("http://localhost", "used");
        let exchange = fx.exchange(&subject_token, None).await;
        assert_eq!(
            exchange.status_code(),
            StatusCode::OK,
            "{}",
            exchange.text()
        );
        let access_token = exchange.json::<Value>()["access_token"]
            .as_str()
            .expect("an access token")
            .to_owned();

        let history = activity(&fx).await;

        assert_eq!(history.len(), 1);
        assert_eq!(history[0]["publisher"], TARGET);
        assert_eq!(history[0]["jti"], "used");
        assert_eq!(
            history[0]["presented"]["subject"],
            "repo:me/repo:ref:refs/heads/main"
        );
        assert_eq!(history[0]["minted"]["scope"], "publish read");

        // Neither token, nor the signature which would let one be rebuilt.
        let text = Value::from(history).to_string();
        for token in [subject_token, access_token] {
            let signature = token.rsplit('.').next().expect("a signature");
            assert!(!text.contains(signature), "{text}");
        }
    }

    #[tokio::test]
    async fn activity_includes_an_exchange_refused_for_its_scope() {
        let fx = target_fixture().await;
        let subject_token = KeySet::trusted().token("http://localhost", "greedy");
        let exchange = fx.exchange(&subject_token, Some("admin")).await;
        assert_error(&exchange, StatusCode::BAD_REQUEST);

        let history = activity(&fx).await;

        assert_eq!(history.len(), 1);
        assert_eq!(history[0]["jti"], "greedy");
        assert!(history[0]["minted"].is_null(), "{}", history[0]);
    }

    /// Anyone holding a used token can present it again and again, so recording
    /// that would let them fill the database.
    #[tokio::test]
    async fn replaying_a_token_adds_nothing_to_the_activity() {
        let fx = target_fixture().await;
        let subject_token = KeySet::trusted().token("http://localhost", "twice");
        fx.exchange(&subject_token, None).await;
        let before = activity(&fx).await;
        assert_eq!(before.len(), 1);

        for _ in 0..3 {
            let replay = fx.exchange(&subject_token, None).await;
            assert_error(&replay, StatusCode::BAD_REQUEST);
        }

        let after = activity(&fx).await;
        assert_eq!(after.len(), 1, "{after:?}");
        assert_eq!(after[0]["minted"], before[0]["minted"]);
    }
}

/// Describe the registrar
///
/// What the calling registrar is: its namespaces, operations and ceiling, and when its
/// credential ends, so a host can warn before it is refused and can check what it declares
/// before sending it. Only a registrar's credential reaches it.
#[utoipa::path(
    get,
    path = "/registrar",
    tag = "clients",
    security(("registrar" = [])),
    responses(
        (status = 200, description = "The registrar", body = RegistrarInfo),
        (status = 403, description = "The caller is not a registrar", body = OAuthErrorResponse),
        (status = 401, description = "No credential, or a bad one", body = OAuthErrorResponse),
    ),
)]
pub async fn get_registrar(access: ClientAccess) -> Result<Response> {
    let Some((registrar, _)) = access.registrar() else {
        return Ok(error_response(
            StatusCode::FORBIDDEN,
            "access_denied",
            "only a registrar has this",
        ));
    };
    let ceiling = &registrar.ceiling;
    Ok(Json(RegistrarInfo {
        name: registrar.name.clone(),
        namespaces: match &registrar.namespaces {
            Namespaces::Any => vec!["*".to_owned()],
            Namespaces::Only(names) => names.iter().cloned().collect(),
        },
        operations: registrar
            .operations
            .iter()
            .map(|operation| operation.to_string())
            .collect(),
        ceiling: CeilingInfo {
            service_scopes: ceiling.service_scopes.clone(),
            capabilities: ceiling.capabilities.clone(),
            resources: ceiling.resources.clone(),
            redirect_hosts: ceiling.redirect_hosts.clone(),
            confidential: ceiling.confidential,
            public: ceiling.public,
            service_secret: ceiling.service_secret,
        },
        expires_at: registrar.expires_at,
        credential_expires_at: access.credential().and_then(|c| c.expires_at),
    })
    .into_response())
}
