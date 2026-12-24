//! What the pages of more than one feature use.

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use oath_grants::{Detail, Grant, Schema};
use oath_types::token::OAuthErrorCode;

use crate::auth::middleware::AdminUser;
use crate::clients::ClientRegistry;
use crate::error::{Error, Result};
use crate::models::OAuthClient;
use crate::templates::Render;
use crate::views::general::ErrorView;
use crate::views::grants::GrantFields;

/// A client that is not found, as an HTML page.
pub fn client_not_found(
    templates: &Render,
    user: &AdminUser,
    description: String,
) -> Result<Response> {
    let html = templates.view(&ErrorView {
        error: "Client Not Found".into(),
        error_description: Some(description.into()),
        user: Some(&user.user),
    })?;
    Ok((StatusCode::NOT_FOUND, html).into_response())
}

/// The error for a form which lacks the field `key`.
pub fn missing_value(key: &str) -> Error {
    Error::invalid_request(format!("Missing {key}"))
}

/// Read the grants of a publisher form against the client's schema.
///
/// Without a schema a publisher cannot be given grants, but the grants it already has are
/// kept: the form has no way to show them, so its silence about them is not a request to clear
/// them.
pub fn parse_grants(
    schema: Option<&Schema>,
    rows: &[GrantFields],
    current: &[Detail],
) -> Result<Vec<Detail>, String> {
    // A row with no pattern and no action ticked was never filled in.
    let rows: Vec<&GrantFields> = rows
        .iter()
        .filter(|row| !(row.pattern.trim().is_empty() && row.actions.is_empty()))
        .collect();
    let Some(schema) = schema else {
        if rows.is_empty() {
            return Ok(current.to_vec());
        }
        return Err(
            "This client has no grants schema, so its publishers cannot have grants. \
            Set the schema first."
                .into(),
        );
    };
    rows.into_iter()
        .map(|row| {
            Grant::new(
                schema,
                &row.kind,
                row.pattern.trim(),
                row.actions.iter().map(String::as_str),
            )
            .map(|grant| grant.to_detail(schema))
            .map_err(|error| format!("Invalid grant: {error}"))
        })
        .collect()
}

/// Look up a client, or the 404 page to send instead.
pub async fn client_or_not_found(
    clients: &ClientRegistry,
    templates: &Render,
    user: &AdminUser,
    client_id: &str,
) -> Result<std::result::Result<OAuthClient, Response>> {
    match clients.client_any(client_id).await {
        Ok(client) => Ok(Ok(client)),
        Err(Error::OAuth(error)) if matches!(error.kind(), OAuthErrorCode::InvalidClient) => {
            tracing::debug!("Invalid client: {:?}", error.kind());
            Ok(Err(client_not_found(templates, user, error.to_string())?))
        }
        Err(error) => Err(error),
    }
}
