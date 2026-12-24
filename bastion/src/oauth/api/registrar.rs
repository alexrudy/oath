//! What a registrar is told about itself.

use axum::Json;
use axum::response::IntoResponse as _;
use axum::response::Response;
use bastion_api::{CeilingInfo, RegistrarInfo};
use http::StatusCode;
use oath_types::token::OAuthErrorResponse;

use crate::auth::registrar::ClientAccess;
use crate::error::Result;
use crate::handlers::api::error_response;
use crate::models::Namespaces;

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
