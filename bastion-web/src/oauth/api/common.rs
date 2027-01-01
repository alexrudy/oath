//! What the endpoints share: finding the client a caller may see, and marking dry runs.

use axum::response::Response;
use http::StatusCode;
use oath_types::token::OAuthErrorCode;

use crate::auth::registrar::ClientAccess;
use crate::clients::ClientRegistry;
use crate::error::{Error, Result};
use crate::handlers::api::error_response;
use crate::models::OAuthClient;

/// What a request says of itself when it was a dry run: every check was made and nothing was
/// changed.
const DRY_RUN_HEADER: &str = "Bastion-Dry-Run";

/// Mark the answer to a dry run, so that it is not taken for a change. Whatever the request
/// would have answered is otherwise unchanged, except that no secret is made.
pub fn answered(access: &ClientAccess, mut response: Response) -> Response {
    if access.dry_run() {
        response
            .headers_mut()
            .insert(DRY_RUN_HEADER, http::HeaderValue::from_static("true"));
    }
    response
}

/// The response for a client which does not exist, or which the caller may not see.
pub fn client_not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found", "client not found")
}

/// The client, disabled or not, or the response when it does not exist.
pub async fn get_client_or_not_found(
    clients: &ClientRegistry,
    client_id: &str,
) -> Result<Result<OAuthClient, Response>, Error> {
    match clients.client_any(client_id).await {
        Ok(client) => Ok(Ok(client)),
        Err(Error::OAuth(error)) if matches!(error.kind(), OAuthErrorCode::InvalidClient) => {
            tracing::debug!("Invalid client: {}", error.kind());
            Ok(Err(client_not_found()))
        }
        Err(error) => Err(error),
    }
}

/// The client, if the caller may see it. One it may not is a `404`, the same as one that is
/// not there.
pub async fn visible_client(
    clients: &ClientRegistry,
    access: &ClientAccess,
    client_id: &str,
) -> Result<Result<OAuthClient, Response>, Error> {
    match get_client_or_not_found(clients, client_id).await? {
        Ok(client) if access.sees(&client) => Ok(Ok(client)),
        Ok(_) => Ok(Err(client_not_found())),
        Err(response) => Ok(Err(response)),
    }
}
