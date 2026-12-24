//! What routes guarded by this crate's extractors say of themselves.

use oath_types::token::OAuthErrorResponse;
use utoipa::IntoResponses;

/// The refusals of a route which takes an access extractor (see [`crate::auth::access`]).
#[derive(Debug, IntoResponses)]
#[allow(dead_code)] // only describes responses
pub enum AccessErrors {
    /// No credential, or a bad one
    #[response(status = 401)]
    Unauthorized(OAuthErrorResponse),

    /// Authenticated, but not allowed
    #[response(status = 403)]
    Forbidden(OAuthErrorResponse),
}
