//! What the handlers of the JSON API (`/api`) share: reading requests and answering
//! errors in the shape `reference/API.md` describes.

use axum::Json;
use axum::extract::Path;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::response::{IntoResponse as _, Response};
use http::StatusCode;
use serde::Serialize;

use crate::error::{Error, Result};

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_description: Option<&'static str>,
}

/// An error which has no [`Error`] of its own, such as a `404` or `409`.
pub(crate) fn error_response(
    status: StatusCode,
    error: &'static str,
    description: &'static str,
) -> Response {
    let body = ErrorResponse {
        error,
        error_description: Some(description),
    };
    (status, Json(body)).into_response()
}

/// The request body, or a `400` in the API's JSON error shape if it can't be read.
pub(crate) fn json_body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T> {
    body.map(|Json(body)| body)
        .map_err(|rejection| Error::invalid_request(rejection.body_text()))
}

/// The path parameters, or a `400` in the API's JSON error shape if they can't be read.
pub(crate) fn path_params<T>(path: Result<Path<T>, PathRejection>) -> Result<T> {
    path.map(|Path(params)| params)
        .map_err(|rejection| Error::invalid_request(rejection.body_text()))
}
