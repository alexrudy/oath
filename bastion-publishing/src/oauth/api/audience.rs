//! The audience a workload's token must be for.

use axum::Json;
use axum::extract::State;
use serde::Serialize;

use crate::error::Result;
use crate::oauth::publishing::PublishingState;

/// The audience an external token must be issued for, to be exchanged here.
#[derive(utoipa::ToSchema, Debug, Serialize)]
pub struct AudienceResponse {
    audience: String,
}

/// Trusted publishing audience
///
/// The `aud` an external OIDC token must carry to be exchanged here.
#[utoipa::path(
    get,
    path = "/trusted-publishing/audience",
    tag = "trusted publishers",
    responses(
        (status = 200, description = "The audience", body = AudienceResponse),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn audience(State(state): State<PublishingState>) -> Result<Json<AudienceResponse>> {
    Ok(Json(AudienceResponse {
        audience: state.audience.clone(),
    }))
}
