//! The endpoints for client tokens. See `reference/CLIENT_TOKENS.md`.

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{FromRef, FromRequestParts, Path, State};
use axum::response::{IntoResponse as _, Response};
use bastion_api::{
    CheckClientTokenRequest, CreateClientTokenRequest, CreateClientTokenResponse, TokenAccess,
};
use http::StatusCode;
use http::request::Parts;
use oath_types::token::OAuthErrorResponse;

use super::common::get_client_or_not_found;
use crate::auth::access::{Caller, ClientsAdmin, ClientsReader, RecentAdmin, mark_checked};
use crate::auth::middleware::bearer_token;
use crate::auth::opaque::parse_ttl;
use crate::error::{Error, Result};
use crate::handlers::api::{error_message, error_response, json_body, path_params};
use crate::models::{AuditAction, ClientTokenInfo, TokenId};
use crate::oauth::client_tokens::{self, NewClientToken};
use crate::oauth::publishing::PublishingState;
use bastion_web::oauth::access::ServiceClient;

/// The client token which made the request. Nothing else is accepted, and no other route of
/// Bastion's API takes one.
#[derive(Debug)]
pub struct CurrentClientToken(ClientTokenInfo);

impl<St> FromRequestParts<St> for CurrentClientToken
where
    PublishingState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let state = PublishingState::from_ref(state);
        mark_checked(parts);
        let token = bearer_token(&parts.headers)?.ok_or_else(Error::unauthorized)?;
        client_tokens::authenticate(&state.client_tokens, &state.db, token)
            .await
            .map(Self)
    }
}

/// Create a client token
///
/// A bearer token for one client, with scopes and grants of its own. Only for an administrator
/// who signed in within the last 10 minutes. No bearer token can create one. The token is sent
/// once.
#[utoipa::path(
    post,
    path = "/clients/{id}/tokens",
    tag = "client tokens",
    params(("id" = String, Path, description = "Client the token is for")),
    request_body = CreateClientTokenRequest,
    security(("session" = [])),
    responses(
        (status = 201, description = "The token", body = CreateClientTokenResponse),
        (status = 400, description = "The request is not valid, the grants do not fit the client's schema, or client tokens are not enabled", body = OAuthErrorResponse),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn create_client_token(
    State(state): State<PublishingState>,
    admin: RecentAdmin,
    path: Result<Path<String>, PathRejection>,
    body: Result<Json<CreateClientTokenRequest>, JsonRejection>,
) -> Result<Response> {
    let client_id = path_params(path)?;
    let request = json_body(body)?;
    if let Err(response) = get_client_or_not_found(&state.clients, &client_id).await? {
        return Ok(response);
    }

    let new = NewClientToken {
        client: client_id,
        created_by: admin.account(),
        name: request.name,
        scope: request.scope,
        grants: request.grants,
        ttl: parse_ttl(request.ttl.as_deref())?,
    };
    let (info, token) = client_tokens::issue(&state.client_tokens, &state.db, new).await?;
    let grants = serde_json::to_string(&info.grants).unwrap_or_else(|_| "?".into());
    state
        .audit
        .record(
            &Caller::Session {
                account: admin.account(),
            },
            AuditAction::ClientTokenCreate,
            describe(&info),
            Some(format!(
                "name {:?}, scope {:?}, grants {grants}",
                info.name,
                info.scope.to_string()
            )),
        )
        .await;
    Ok((
        StatusCode::CREATED,
        Json(CreateClientTokenResponse { token, info }),
    )
        .into_response())
}

/// A token as the audit log names it.
fn describe(info: &ClientTokenInfo) -> String {
    format!("client token {} for client {}", info.id, info.client)
}

/// List a client's tokens
///
/// Including revoked and expired ones still on record. Never the tokens themselves.
#[utoipa::path(
    get,
    path = "/clients/{id}/tokens",
    tag = "client tokens",
    params(("id" = String, Path, description = "Client id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("local_token" = ["bastion:admin:clients:read"]), ("api_token" = ["bastion:admin:clients:read"])),
    responses(
        (status = 200, description = "The tokens", body = Vec<ClientTokenInfo>),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn list_client_tokens(
    State(state): State<PublishingState>,
    _: ClientsReader,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response> {
    let client_id = path_params(path)?;
    if let Err(response) = get_client_or_not_found(&state.clients, &client_id).await? {
        return Ok(response);
    }
    Ok(Json(state.db.client_tokens().for_client(&client_id).await?).into_response())
}

/// Revoke a client token
///
/// For good, along with every JWT it was exchanged for.
#[utoipa::path(
    delete,
    path = "/clients/{id}/tokens/{token}",
    tag = "client tokens",
    params(
        ("id" = String, Path, description = "Client id"),
        ("token" = Uuid, Path, description = "Token id"),
    ),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 204, description = "Revoked"),
        (status = 400, description = "Not a token id, or a session request which is not JSON", body = OAuthErrorResponse),
        (status = 404, description = "The client has no such token", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn revoke_client_token(
    State(state): State<PublishingState>,
    admin: ClientsAdmin,
    path: Result<Path<(String, TokenId)>, PathRejection>,
) -> Result<Response> {
    let (client_id, id) = path_params(path)?;
    let Some(info) = state
        .db
        .client_tokens()
        .revoke(id, Some(&client_id))
        .await?
    else {
        return Ok(error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "client token not found",
        ));
    };
    tracing::info!(token = %id, client_id, caller = %admin.caller(), "Revoked a client token");
    state
        .audit
        .record(
            admin.caller(),
            AuditAction::ClientTokenRevoke,
            describe(&info),
            None,
        )
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Revoke the client token in use
///
/// A token revokes itself. This is the one route which accepts a client token.
#[utoipa::path(
    delete,
    path = "/client-tokens/current",
    tag = "client tokens",
    security(("client_token" = [])),
    responses(
        (status = 204, description = "Revoked"),
        (status = 401, description = "Not a client token which works", body = OAuthErrorResponse),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn revoke_current_client_token(
    State(state): State<PublishingState>,
    CurrentClientToken(info): CurrentClientToken,
) -> Result<StatusCode> {
    state.db.client_tokens().revoke(info.id, None).await?;
    tracing::info!(token = %info.id, client_id = %info.client, "A client token revoked itself");
    state
        .audit
        .record_as(
            None,
            format!("client token {} ({:?})", info.id, info.name),
            AuditAction::ClientTokenRevoke,
            describe(&info),
            Some("revoked itself".into()),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Ask what a client token may do
///
/// A service's question about a token it was sent. Only the client itself may ask, as for an
/// account. A token which is unknown, revoked, expired or for another client is not active, and
/// the answer does not say which.
#[utoipa::path(
    post,
    path = "/clients/{id}/tokens/check",
    tag = "client tokens",
    params(("id" = String, Path, description = "Client id")),
    request_body = CheckClientTokenRequest,
    security(("client_basic" = [])),
    responses(
        (status = 200, description = "What the token may do in the client", body = TokenAccess),
        (status = 401, description = "The client did not authenticate", body = OAuthErrorResponse),
        (status = 403, description = "The path names another client", body = OAuthErrorResponse),
    ),
)]
pub async fn check_client_token(
    State(state): State<PublishingState>,
    ServiceClient(client): ServiceClient,
    path: Result<Path<String>, PathRejection>,
    body: Result<Json<CheckClientTokenRequest>, JsonRejection>,
) -> Result<Response> {
    let client_id = path_params(path)?;
    if client.client_id != client_id {
        tracing::warn!(
            client_id = client.client_id,
            asked = client_id,
            "Client asked about another client's tokens"
        );
        return Ok(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            "a client may only ask about its own tokens",
        ));
    }
    let request = json_body(body)?;
    let access = client_tokens::check(
        &state.client_tokens,
        &state.db,
        &client_id,
        request.token.revealed(),
    )
    .await?;
    Ok(Json(access).into_response())
}
