//! RFC 6749 §4.4 — Client Credentials grant.

use base64::Engine as _;
use http::HeaderMap;
use secret::Secret;
use serde::{Deserialize, Serialize};

use crate::scopes::ScopeSet;

use super::IntoFields;

#[derive(Debug, Clone, thiserror::Error)]
pub enum InvalidClientCredentials {
    #[error("invalid Authorization header")]
    InvalidAuthorizationHeader,

    #[error("invalid Basic credentials")]
    InvalidBasicCredentials,

    #[error("client_id mismatch in Basic auth")]
    ClientIdMismatch,

    #[error("client_id not provided")]
    MissingClientId,
}

/// A client's id and secret, as a client presents them to authenticate or, for a
/// public client, only to say who it is.
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientCredentials {
    /// The client ID used to identify the client.
    pub client_id: String,

    /// The client secret used to authenticate the client.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub client_secret: Option<Secret>,
}

impl ClientCredentials {
    /// Extracts the client credentials from the request.
    pub fn extract_any(headers: &HeaderMap) -> Result<Option<Self>, InvalidClientCredentials> {
        if let Some(value) = headers.get(http::header::AUTHORIZATION) {
            let value = value
                .to_str()
                .map_err(|_| InvalidClientCredentials::InvalidAuthorizationHeader)?;
            if let Some(b64) = value
                .strip_prefix("Basic ")
                .or_else(|| value.strip_prefix("basic "))
            {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .map_err(|_| InvalidClientCredentials::InvalidBasicCredentials)?;
                let decoded = String::from_utf8(decoded)
                    .map_err(|_| InvalidClientCredentials::InvalidBasicCredentials)?;
                let (id, secret) = decoded
                    .split_once(':')
                    .ok_or(InvalidClientCredentials::InvalidBasicCredentials)?;
                // RFC 6749 §2.3.1: client_id and secret are form-url-encoded in Basic auth.
                let id = percent_encoding::percent_decode_str(id)
                    .decode_utf8()
                    .map_err(|_| InvalidClientCredentials::InvalidBasicCredentials)?;

                if secret.is_empty() {
                    return Ok(Some(ClientCredentials {
                        client_id: id.into_owned(),
                        client_secret: None,
                    }));
                }

                let secret = percent_encoding::percent_decode_str(secret)
                    .decode_utf8()
                    .map_err(|_| InvalidClientCredentials::InvalidBasicCredentials)?;
                return Ok(Some(ClientCredentials {
                    client_id: id.into_owned(),
                    client_secret: Some(secret.into_owned().into()),
                }));
            }
        }
        Ok(None)
    }

    /// Extracts the client credentials from the request, only if they match this client's ID.
    pub fn extract(&self, headers: &HeaderMap) -> Result<Self, InvalidClientCredentials> {
        let credentials = ClientCredentials::extract_any(headers)?.unwrap_or_else(|| self.clone());

        if credentials.client_id != self.client_id {
            return Err(InvalidClientCredentials::ClientIdMismatch);
        }
        Ok(credentials)
    }

    /// Encodes the client credentials as a `Basic` authorization header value.
    pub fn encode(&self) -> http::HeaderValue {
        use base64::prelude::BASE64_STANDARD;
        use base64::write::EncoderWriter;
        use std::io::Write;

        let mut buf = b"Basic ".to_vec();
        {
            let mut encoder = EncoderWriter::new(&mut buf, &BASE64_STANDARD);
            let _ = write!(encoder, "{}:", self.client_id);
            if let Some(password) = self.client_secret.as_ref().map(Secret::revealed) {
                let _ = write!(encoder, "{password}");
            }
        }
        let mut header =
            http::HeaderValue::from_bytes(&buf).expect("base64 is always valid HeaderValue");
        header.set_sensitive(true);
        header
    }
}

/// Request a token via the Client Credentials grant.
///
/// Used when the client is acting on its own behalf (machine-to-machine)
/// rather than on behalf of a resource owner.
#[derive(Debug, Clone, Default)]
pub struct ClientCredentialsRequest {
    /// The scope of the request.
    pub scope: Option<ScopeSet>,

    /// The resource servers the tokens are for (RFC 8707). Each is sent as its own
    /// `resource` field; a server may accept only one.
    pub resources: Vec<String>,

    /// The client credentials.
    pub client_credentials: Option<ClientCredentials>,
}

impl ClientCredentialsRequest {
    /// Build a request with no scopes.
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a scope set to the request.
    pub fn scope(mut self, scope: ScopeSet) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Ask for tokens for `resource` (RFC 8707): an absolute URI with no fragment.
    ///
    /// May be called more than once; a server may accept only one resource.
    pub fn resource(mut self, resource: impl Into<String>) -> Self {
        self.resources.push(resource.into());
        self
    }
}

impl IntoFields for ClientCredentialsRequest {
    fn into_fields(self) -> Vec<(&'static str, String)> {
        let mut fields = Vec::with_capacity(2);
        fields.push(("grant_type", "client_credentials".to_owned()));
        if let Some(scope) = self.scope {
            fields.push(("scope", scope.to_string()));
        }
        for resource in self.resources {
            fields.push(("resource", resource));
        }
        fields
    }
}
