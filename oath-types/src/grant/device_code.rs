//! RFC 8628 — Device Authorization grant.
//!
//! The flow has two halves: `oath::TokenEndpoint::start_device_flow`
//! makes the device authorization request and returns a
//! [`DeviceAuthorizationResponse`] containing the user code; then
//! `oath::TokenEndpoint::poll_device_token` polls the token
//! endpoint until the user authorizes, denies, or the code expires.
//!
//! Device-flow-specific OAuth2 error codes (RFC 8628 §3.5) appear as
//! [`OAuthErrorCode::Other`](crate::token::OAuthErrorCode::Other) with the string values
//! `authorization_pending`, `slow_down`, `access_denied`, and
//! `expired_token`. The two polling-control codes are handled inside the
//! polling loop; the rest surface as `oath::Error::TokenError`.

use secret::Secret;
use serde::{Deserialize, Serialize};

use crate::ScopeSet;

use super::{ClientCredentials, IntoFields};

/// Token-endpoint request using the device-code grant.
#[derive(Debug, Clone)]
pub struct DeviceCodeRequest {
    /// The device code returned by [`DeviceAuthorizationResponse`].
    pub device_code: Secret,

    /// The client making the request, when a server reads it from the request. A
    /// client that sends this request does not set it: the token endpoint adds the
    /// client's credentials to every request it makes.
    pub client_credentials: Option<ClientCredentials>,
}

impl DeviceCodeRequest {
    /// Build a request from a device code returned by
    /// [`DeviceAuthorizationResponse`].
    pub fn new(device_code: impl Into<Secret>) -> Self {
        Self {
            device_code: device_code.into(),
            client_credentials: None,
        }
    }
}

impl IntoFields for DeviceCodeRequest {
    fn into_fields(self) -> Vec<(&'static str, String)> {
        vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:device_code".to_owned(),
            ),
            ("device_code", self.device_code.revealed().to_owned()),
        ]
    }
}

/// Request to the device authorization endpoint (RFC 8628 §3.1), as a server reads it.
///
/// A client authenticates as it does at the token endpoint: with HTTP Basic, or with
/// `client_id` and `client_secret` in the form.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DeviceAuthorizationRequest {
    /// Client ID.
    pub client_id: Option<String>,

    /// Client secret, for a confidential client that does not use HTTP Basic.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub client_secret: Option<Secret>,

    /// The scope the device asks for.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub scope: Option<ScopeSet>,

    /// The resource server the tokens are for (RFC 8707). A client may name only one.
    pub resource: Option<String>,
}

/// Response from the device authorization endpoint (RFC 8628 §3.2).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DeviceAuthorizationResponse {
    /// The device verification code (kept secret — used only for polling).
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub device_code: Secret,
    /// The end-user verification code, displayed to the user.
    pub user_code: String,
    /// The URL the user visits to enter their code.
    pub verification_uri: String,
    /// Optional URL that pre-fills the user code via a query string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_uri_complete: Option<String>,
    /// Lifetime of the device + user code in seconds.
    pub expires_in: u64,
    /// Minimum interval between successive polls, in seconds. Defaults to 5.
    #[serde(default = "default_interval")]
    pub interval: u64,
}

fn default_interval() -> u64 {
    5
}
