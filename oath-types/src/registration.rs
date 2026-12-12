//! OAuth 2.0 Dynamic Client Registration (RFC 7591) wire types.
//!
//! [`ClientRegistrationRequest`] is what a client posts to a registration endpoint,
//! [`ClientRegistrationResponse`] is what it gets back on success, and
//! [`RegistrationErrorResponse`] is what it gets back on a refusal. A server and a client
//! share these types, so the two cannot drift apart.
//!
//! Only the metadata that a server is likely to honour is named. Anything else a client sends
//! is kept in `extra`, so a server can refuse what it cannot honour instead of ignoring it.

use serde::{Deserialize, Serialize};

use crate::ExtraFields;

/// The client metadata a client sends to register (RFC 7591 §2).
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClientRegistrationRequest {
    /// Where the authorization server may send the user back to.
    #[serde(default)]
    pub redirect_uris: Vec<String>,

    /// How the client authenticates at the token endpoint. `none` for a public client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,

    /// The grant types the client will use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,

    /// The response types the client will use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_types: Option<Vec<String>>,

    /// A name for the client, to show to a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,

    /// The scopes the client will ask for, separated by spaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,

    /// A URL of a page about the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,

    /// The client's public keys, which a server may not be able to use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<Object>))]
    pub jwks: Option<serde_json::Value>,

    /// A URL of the client's public keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,

    /// A signed statement about the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_statement: Option<String>,

    /// Every other field of the request.
    #[serde(flatten)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Object))]
    pub extra: ExtraFields,
}

/// What a server answers to a registration (RFC 7591 §3.2.1): the metadata it registered,
/// with the client's identity.
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientRegistrationResponse {
    /// The client's identifier.
    pub client_id: String,

    /// When the identifier was issued, in seconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id_issued_at: Option<i64>,

    /// The metadata as registered, which may differ from the request.
    #[serde(flatten)]
    pub metadata: ClientRegistrationRequest,
}

/// Why a registration was refused (RFC 7591 §3.2.2).
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationErrorCode {
    /// A redirect URI is not acceptable.
    InvalidRedirectUri,
    /// Some other metadata is not acceptable.
    InvalidClientMetadata,
    /// The software statement is not valid.
    InvalidSoftwareStatement,
    /// The software statement is valid, but not approved.
    UnapprovedSoftwareStatement,
}

/// The body of a refused registration.
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationErrorResponse {
    /// What was wrong, as a code.
    pub error: RegistrationErrorCode,

    /// What was wrong, in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

impl RegistrationErrorResponse {
    /// A refusal with a description.
    pub fn new(error: RegistrationErrorCode, description: impl Into<String>) -> Self {
        Self {
            error,
            error_description: Some(description.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_fields_are_kept() {
        let request: ClientRegistrationRequest =
            serde_json::from_str(r#"{"redirect_uris":["https://a/cb"],"tos_uri":"https://a/tos"}"#)
                .unwrap();
        assert_eq!(request.redirect_uris, ["https://a/cb"]);
        assert!(request.extra.contains_key("tos_uri"));
    }

    #[test]
    fn a_response_is_flat() {
        let response = ClientRegistrationResponse {
            client_id: "abc".into(),
            client_id_issued_at: Some(1),
            metadata: ClientRegistrationRequest {
                client_name: Some("App".into()),
                ..Default::default()
            },
        };
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["client_id"], "abc");
        assert_eq!(json["client_name"], "App");
        let back: ClientRegistrationResponse = serde_json::from_value(json).unwrap();
        assert_eq!(back, response);
    }

    #[test]
    fn error_codes_are_snake_case() {
        let json = serde_json::to_string(&RegistrationErrorResponse::new(
            RegistrationErrorCode::InvalidRedirectUri,
            "no",
        ))
        .unwrap();
        assert!(json.contains(r#""error":"invalid_redirect_uri""#));
    }
}
