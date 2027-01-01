//! What a registrar is told about itself, and what an administrator is told about registrars.

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse as _;
use axum::response::Response;
use bastion_api::{
    CeilingInfo, FileCeilingInfo, RegistrarCredentialInfo, RegistrarDetails, RegistrarInfo,
    RegistrarKeyInfo,
};
use http::StatusCode;
use oath_types::token::OAuthErrorResponse;

use crate::auth::access::ClientsReader;
use crate::auth::registrar::ClientAccess;
use crate::ceilings::CeilingFiles;
use crate::error::Result;
use crate::handlers::api::{error_response, path_params};
use crate::models::{Ceiling, Namespaces, Operations, Registrar, RegistrarId};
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
    // Only a registrar gets this far, and it has a ceiling.
    let held = ceiling(access.ceiling().unwrap_or(&registrar.ceiling));
    Ok(Json(RegistrarInfo {
        name: registrar.name.clone(),
        namespaces: namespaces(registrar),
        operations: operations(&registrar.operations),
        ceiling: held,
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

fn operations(operations: &Operations) -> Vec<String> {
    operations
        .iter()
        .map(|operation| operation.to_string())
        .collect()
}

fn ceiling(ceiling: &Ceiling) -> CeilingInfo {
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

/// The file entries which bear on a namespace the registrar holds, and what is wrong with the
/// files left out.
fn file_ceilings(
    files: &CeilingFiles,
    registrar: &Registrar,
) -> (Vec<FileCeilingInfo>, Vec<String>) {
    let (entries, errors) = files.entries_for(&registrar.namespaces);
    for error in &errors {
        tracing::error!(%error, "Left a file out of a registrar ceiling");
    }
    let entries = entries
        .into_iter()
        .map(|entry| FileCeilingInfo {
            namespace: entry.namespace,
            file: entry.file.display().to_string(),
            ceiling: ceiling(&entry.ceiling),
        })
        .collect();
    (entries, errors.iter().map(ToString::to_string).collect())
}

async fn details(state: &AppState, registrar: Registrar) -> Result<RegistrarDetails> {
    let db = &state.db;
    let files = &state.access.ceiling_files;
    let (file_ceilings, mut file_errors) = file_ceilings(files, &registrar);
    let (keys, key_errors) = files.keys_of(&registrar.name);
    file_errors.extend(key_errors.iter().map(ToString::to_string));
    let keys = keys
        .into_iter()
        .map(|key| RegistrarKeyInfo {
            thumbprint: key.key.thumbprint().to_owned(),
            operations: operations(&key.operations),
            namespace: key.namespace,
            file: key.file.display().to_string(),
        })
        .collect();
    let credentials = db.registrars().credentials(registrar.id).await?;
    let clients = db.registrars().clients_of(&registrar).await?;
    Ok(RegistrarDetails {
        id: registrar.id.uuid(),
        namespaces: namespaces(&registrar),
        operations: operations(&registrar.operations),
        ceiling: ceiling(&registrar.ceiling),
        namespace_ceilings: registrar
            .namespace_ceilings
            .iter()
            .map(|(namespace, more)| (namespace.clone(), ceiling(more)))
            .collect(),
        file_namespaces: namespaces(&registrar)
            .into_iter()
            .filter(|namespace| files.manages(namespace))
            .collect(),
        file_ceilings,
        keys,
        file_errors,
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
        registrars.push(details(&state, registrar).await?);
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
    Ok(Json(details(&state, registrar).await?).into_response())
}
