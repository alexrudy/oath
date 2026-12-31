//! What a registrar is told about itself, and what an administrator is told about registrars.

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse as _;
use axum::response::Response;
use bastion_api::{CeilingInfo, RegistrarCredentialInfo, RegistrarDetails, RegistrarInfo};
use http::StatusCode;
use oath_types::token::OAuthErrorResponse;

use crate::auth::access::ClientsReader;
use crate::auth::registrar::ClientAccess;
use crate::db::Database;
use crate::error::Result;
use crate::handlers::api::{error_response, path_params};
use crate::models::{Namespaces, Registrar, RegistrarId};
use crate::server::AppState;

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
    Ok(Json(RegistrarInfo {
        name: registrar.name.clone(),
        namespaces: namespaces(registrar),
        operations: operations(registrar),
        ceiling: ceiling(registrar),
        expires_at: registrar.expires_at,
        credential_expires_at: access.credential().and_then(|c| c.expires_at),
    })
    .into_response())
}

fn namespaces(registrar: &Registrar) -> Vec<String> {
    match &registrar.namespaces {
        Namespaces::Any => vec!["*".to_owned()],
        Namespaces::Only(names) => names.iter().cloned().collect(),
    }
}

fn operations(registrar: &Registrar) -> Vec<String> {
    registrar
        .operations
        .iter()
        .map(|operation| operation.to_string())
        .collect()
}

fn ceiling(registrar: &Registrar) -> CeilingInfo {
    let ceiling = &registrar.ceiling;
    CeilingInfo {
        service_scopes: ceiling.service_scopes.clone(),
        capabilities: ceiling.capabilities.clone(),
        resources: ceiling.resources.clone(),
        redirect_hosts: ceiling.redirect_hosts.clone(),
        confidential: ceiling.confidential,
        public: ceiling.public,
        service_secret: ceiling.service_secret,
    }
}

async fn details(db: &Database, registrar: Registrar) -> Result<RegistrarDetails> {
    let credentials = db.registrars().credentials(registrar.id).await?;
    let clients = db.registrars().clients_of(&registrar).await?;
    Ok(RegistrarDetails {
        id: registrar.id.uuid(),
        namespaces: namespaces(&registrar),
        operations: operations(&registrar),
        ceiling: ceiling(&registrar),
        name: registrar.name,
        created_at: registrar.created_at,
        expires_at: registrar.expires_at,
        revoked_at: registrar.revoked_at,
        credentials: credentials
            .into_iter()
            .map(|credential| RegistrarCredentialInfo {
                id: credential.id,
                name: credential.name,
                created_at: credential.created_at,
                expires_at: credential.expires_at,
                last_used_at: credential.last_used_at,
                revoked_at: credential.revoked_at,
            })
            .collect(),
        clients,
    })
}

/// List registrars
///
/// Each with its ceiling, credentials and clients, including revoked and expired ones. Never a
/// credential's secret. A registrar cannot call this: it has `GET /api/registrar`.
#[utoipa::path(
    get,
    path = "/registrars",
    tag = "registrars",
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("local_token" = ["bastion:admin:clients:read"]), ("api_token" = ["bastion:admin:clients:read"])),
    responses(
        (status = 200, description = "Every registrar, by name", body = Vec<RegistrarDetails>),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn list_registrars(
    State(state): State<AppState>,
    _: ClientsReader,
) -> Result<Json<Vec<RegistrarDetails>>> {
    let mut registrars = Vec::new();
    for registrar in state.db.registrars().list().await? {
        registrars.push(details(&state.db, registrar).await?);
    }
    Ok(Json(registrars))
}

/// Get a registrar
#[utoipa::path(
    get,
    path = "/registrars/{id}",
    tag = "registrars",
    params(("id" = Uuid, Path, description = "Registrar id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("local_token" = ["bastion:admin:clients:read"]), ("api_token" = ["bastion:admin:clients:read"])),
    responses(
        (status = 200, description = "The registrar", body = RegistrarDetails),
        (status = 400, description = "Not a registrar id", body = OAuthErrorResponse),
        (status = 404, description = "No such registrar", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn get_registrar_details(
    State(state): State<AppState>,
    _: ClientsReader,
    path: std::result::Result<Path<RegistrarId>, PathRejection>,
) -> Result<Response> {
    let id = path_params(path)?;
    let Some(registrar) = state.db.registrars().get(id).await? else {
        return Ok(error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "registrar not found",
        ));
    };
    Ok(Json(details(&state.db, registrar).await?).into_response())
}
