//! OAuth2 grant request/response types

mod authorization_code;
mod client_credentials;
mod device_code;
mod refresh;

pub use authorization_code::AuthorizationCodeRequest;
pub use client_credentials::ClientCredentialsRequest;
pub use device_code::{DeviceAuthorizationResponse, DeviceCodeRequest};
use http::Uri;
pub use refresh::RefreshRequest;

/// Trait for types that can be converted into a list of fields for use in an OAuth2 request.
pub trait IntoFields {
    /// Converts the type into a list of fields for form/url encoding.
    fn into_fields(self) -> Vec<(&'static str, String)>;
}

/// A token-endpoint request, dispatching to one of the supported grants.
///
/// Use the [`From`] impls on the inner grant types to construct.
#[derive(Debug, Clone)]
pub enum TokenRequest {
    /// Client Credentials grant (RFC 6749 §4.4).
    ClientCredentials(ClientCredentialsRequest),
    /// Authorization Code grant (RFC 6749 §4.1.3), optionally with PKCE.
    AuthorizationCode(AuthorizationCodeRequest),
    /// Refresh Token grant (RFC 6749 §6).
    Refresh(RefreshRequest),
    /// Device Authorization grant (RFC 8628 §3.4).
    DeviceCode(DeviceCodeRequest),
}

impl TokenRequest {
    /// Build the grant-specific form fields. `endpoint_redirect` is the
    /// `redirect_uri` configured on the token endpoint; the
    /// `authorization_code` grant uses it when present, unless the
    /// request carries its own override.
    pub fn build_fields(self, endpoint_redirect: Option<&Uri>) -> Vec<(&'static str, String)> {
        match self {
            Self::ClientCredentials(r) => r.into_fields(),
            Self::AuthorizationCode(r) => {
                let redirect = r.redirect_uri.clone();
                let mut fields = r.into_fields();
                if let Some(uri) = redirect.as_ref().or(endpoint_redirect) {
                    fields.push(("redirect_uri", uri.to_string()));
                }
                fields
            }
            Self::Refresh(r) => r.into_fields(),
            Self::DeviceCode(r) => r.into_fields(),
        }
    }
}

impl From<ClientCredentialsRequest> for TokenRequest {
    fn from(r: ClientCredentialsRequest) -> Self {
        Self::ClientCredentials(r)
    }
}

impl From<AuthorizationCodeRequest> for TokenRequest {
    fn from(r: AuthorizationCodeRequest) -> Self {
        Self::AuthorizationCode(r)
    }
}

impl From<RefreshRequest> for TokenRequest {
    fn from(r: RefreshRequest) -> Self {
        Self::Refresh(r)
    }
}

impl From<DeviceCodeRequest> for TokenRequest {
    fn from(r: DeviceCodeRequest) -> Self {
        Self::DeviceCode(r)
    }
}
