//! OIDC Discovery 1.0 / RFC 8414 metadata.
//!
//! [`ProviderMetadata`] models the JSON document a provider publishes
//! at `<issuer>/.well-known/openid-configuration`.

use http::Uri;

use serde::{Deserialize, Serialize};

use crate::uri::{InvalidUri, opt_uri, parse_uri};

/// Maps an endpoint kind to the field type.
macro_rules! endpoint_ty {
    (required, $ty:ty) => { $ty };
    (optional, $ty:ty) => { Option<$ty> };
}

/// Maps an endpoint kind to the parser for the raw field.
macro_rules! endpoint_parse {
    (required, $value:expr, $name:expr) => {
        parse_uri($value, $name)
    };
    (optional, $value:expr, $name:expr) => {
        opt_uri($value, $name)
    };
}

macro_rules! build_endpoint {
    (required, $value:expr, $name:expr) => {
        $value.ok_or(MissingRequiredUri($name))?
    };
    (optional, $value:expr, $name:expr) => {
        $value
    };
}

macro_rules! into_builder {
    (required, $value:expr) => {
        Some($value)
    };
    (optional, $value:expr) => {
        $value
    };
}

/// Defines `ProviderEndpoints` (over `String`, serde-enabled) and
/// `ProviderUri` (over `Uri`) from a single field list, plus
/// `ProviderEndpoints::validate` and per-field `*_uri` accessors.
///
/// Each entry is `<required|optional> <field>, <accessor> => "doc"`.
macro_rules! provider_endpoints {
    // Muncher: emit the `String` struct. Macros can't be invoked in field
    // position, so the fields are accumulated as raw tokens.
    (@fields { $($acc:tt)* }) => {
        /// OIDC provider endpoints, in raw form as returned by the provider.
        #[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
        #[derive(Debug, Clone, Serialize, Deserialize)]
        pub struct ProviderEndpoints {
            $($acc)*
        }
    };
    (@fields { $($acc:tt)* } required $field:ident, $accessor:ident => $doc:literal $(, $($rest:tt)*)?) => {
        provider_endpoints!(@fields {
            $($acc)*
            #[doc = $doc]
            pub $field: String,
        } $($($rest)*)?);
    };
    (@fields { $($acc:tt)* } optional $field:ident, $accessor:ident => $doc:literal $(, $($rest:tt)*)?) => {
        provider_endpoints!(@fields {
            $($acc)*
            #[serde(default, skip_serializing_if = "Option::is_none")]
            #[doc = $doc]
            pub $field: Option<String>,
        } $($($rest)*)?);
    };

    ( $( $kind:ident $field:ident, $accessor:ident => $doc:literal ),* $(,)? ) => {
        provider_endpoints!(@fields {} $( $kind $field, $accessor => $doc ),*);

        /// OIDC provider endpoints, parsed into [`Uri`]s.
        #[derive(Debug, Clone)]
        pub struct ProviderUri {
            $(
                #[doc = $doc]
                pub $field: endpoint_ty!($kind, Uri),
            )*
        }

        impl ProviderUri {

            /// Create a [`ProviderUriBuilder`] from this [`ProviderUri`].
            pub fn builder(self) -> ProviderUriBuilder {
                ProviderUriBuilder {
                    $(
                        $field: into_builder!($kind, self.$field),
                    )*
                }
            }
        }

        impl ProviderEndpoints {
            /// Parse every endpoint into a [`Uri`].
            pub fn validate(&self) -> Result<ProviderUri, InvalidUri> {
                Ok(ProviderUri {
                    $( $field: endpoint_parse!($kind, &self.$field, stringify!($field))?, )*
                })
            }

            $(
                #[doc = $doc]
                pub fn $accessor(&self) -> Result<endpoint_ty!($kind, Uri), InvalidUri> {
                    endpoint_parse!($kind, &self.$field, stringify!($field))
                }
            )*
        }

        /// Builder for [`ProviderUri`].
        #[derive(Debug, Default, Clone)]
        pub struct ProviderUriBuilder {
            $(
                #[doc = $doc]
                pub $field: Option<Uri>,
            )*
        }

        impl ProviderUriBuilder {

            /// Create a new [`ProviderUriBuilder`] with default values.
            pub fn new() -> Self {
                Self::default()
            }

            /// Build a [`ProviderUri`] from the current state, returning an error if any required fields are missing.
            pub fn build(self) -> Result<ProviderUri, MissingRequiredUri> {
                Ok(ProviderUri {
                    $(
                        $field: build_endpoint!($kind, self.$field, stringify!($field)),
                    )*
                })
            }

            $(
                #[doc = $doc]
                pub fn $field(self, $field: Uri) -> Self {
                    Self { $field: Some($field), ..self }
                }
            )*
        }
    };
}

/// Provider endpoints validation error.
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
#[error("missing required uri: {0}")]
pub struct MissingRequiredUri(pub &'static str);

provider_endpoints! {
    optional discovery_endpoint, discovery_uri => "OIDC Discovery endpoint",
    optional authorization_endpoint, authorization_uri => "/authorize URL. REQUIRED for the authorization-code flow.",
    required token_endpoint, token_uri => "/token URL. REQUIRED for all flows.",
    optional device_authorization_endpoint, device_authorization_uri => "RFC 8628 device authorization endpoint, if the provider supports the device flow.",
    optional userinfo_endpoint, userinfo_uri => "/userinfo URL. Useful for non-id_token-bearing flows or to fetch claims beyond what the id_token carries.",
    optional revocation_endpoint, revocation_uri => "RFC 7009 token revocation endpoint.",
    optional introspection_endpoint, introspection_uri => "/introspect URL. Useful for verifying the validity of an access token.",
    optional registration_endpoint, registration_uri => "RFC 7591 client registration endpoint.",
    optional end_session_endpoint, end_session_uri => "OIDC end session endpoint.",
    optional jwks_uri, jwks_uri_parsed => "JWKS endpoint",
}

/// A subset of the OIDC Discovery / RFC 8414 metadata document.
///
/// Fields the spec marks REQUIRED — `issuer` and `token_endpoint` —
/// fail deserialization when absent. Everything else is `Option`-typed
/// or defaults empty. Unknown fields are ignored.
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderMetadata {
    /// The issuer identifier the provider asserts. Required by OIDC.
    pub issuer: String,

    /// Endpoints the provider supports.
    #[serde(flatten)]
    pub endpoints: ProviderEndpoints,

    /// Scopes the provider advertises support for.
    #[serde(default)]
    pub scopes_supported: Vec<String>,

    /// `response_type` values the provider supports.
    #[serde(default)]
    pub response_types_supported: Vec<String>,

    /// `grant_type` values the provider supports.
    #[serde(default)]
    pub grant_types_supported: Vec<String>,

    /// `subject_type` values the provider supports.
    #[serde(default)]
    pub subject_types_supported: Vec<String>,

    /// JWS algorithms supported by the provider for ID Tokens.
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<String>,

    /// PKCE `code_challenge_method` values supported. `oath`'s
    /// authorization-code flow defaults to `S256`.
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,

    /// Client authentication methods supported at the token endpoint.
    /// Common values: `client_secret_basic`, `client_secret_post`,
    /// `none`.
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,

    /// Client authentication methods supported at the revocation endpoint.
    /// Common values: `client_secret_basic`, `client_secret_post`,
    /// `none`.
    #[serde(default)]
    pub revocation_endpoint_auth_methods_supported: Vec<String>,

    /// Client authentication methods supported at the introspection endpoint.
    /// Common values: `client_secret_basic`, `client_secret_post`,
    /// `none`.
    #[serde(default)]
    pub introspection_endpoint_auth_methods_supported: Vec<String>,

    /// RFC 9207: whether the provider includes an `iss` parameter in
    /// authorization responses. When `true`, clients must reject
    /// responses without one.
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,

    /// Claims supported by the provider.
    #[serde(default)]
    pub claims_supported: Vec<String>,
}

impl ProviderMetadata {
    /// Compute the OIDC well-known URL for an issuer:
    /// `<issuer>/.well-known/openid-configuration`.
    ///
    /// Per OIDC Discovery 1.0 §4 the path is appended to the issuer
    /// URL as-is (the issuer may itself contain a path, e.g.
    /// `https://example.com/realms/foo`).
    pub fn well_known_url(issuer: &Uri) -> Uri {
        let s = issuer.to_string();
        let trimmed = s.trim_end_matches('/');
        format!("{trimmed}/.well-known/openid-configuration")
            .parse()
            .expect("issuer Uri + known path is a valid Uri")
    }

    /// Parse the `issuer` field as a [`Uri`].
    pub fn issuer_uri(&self) -> Result<Uri, InvalidUri> {
        parse_uri(&self.issuer, "issuer")
    }

    /// Parse `token_endpoint` as a [`Uri`].
    pub fn token_uri(&self) -> Result<Uri, InvalidUri> {
        self.endpoints.token_uri()
    }

    /// Parse `authorization_endpoint` as a [`Uri`], if present.
    pub fn authorization_uri(&self) -> Result<Option<Uri>, InvalidUri> {
        self.endpoints.authorization_uri()
    }

    /// Parse `device_authorization_endpoint` as a [`Uri`], if present.
    pub fn device_authorization_uri(&self) -> Result<Option<Uri>, InvalidUri> {
        self.endpoints.device_authorization_uri()
    }

    /// Parse `introspection_endpoint` as a [`Uri`], if present.
    pub fn introspection_uri(&self) -> Result<Option<Uri>, InvalidUri> {
        self.endpoints.introspection_uri()
    }

    /// Parse `userinfo_endpoint` as a [`Uri`], if present.
    pub fn userinfo_uri(&self) -> Result<Option<Uri>, InvalidUri> {
        self.endpoints.userinfo_uri()
    }

    /// Returns `true` if the provider supports ID tokens in any of the response types.
    pub fn supports_id_token(&self) -> bool {
        self.response_types_supported
            .iter()
            .flat_map(|response| response.split_whitespace())
            .any(|t| t == "id_token")
    }
}

#[cfg(test)]
mod tests {
    use crate::PreserveFields;

    use super::*;

    #[test]
    fn well_known_url_appends_path() {
        let issuer: Uri = "https://accounts.google.com".parse().unwrap();
        assert_eq!(
            ProviderMetadata::well_known_url(&issuer).to_string(),
            "https://accounts.google.com/.well-known/openid-configuration",
        );
    }

    #[test]
    fn well_known_url_strips_trailing_slash() {
        let issuer: Uri = "https://accounts.google.com/".parse().unwrap();
        assert_eq!(
            ProviderMetadata::well_known_url(&issuer).to_string(),
            "https://accounts.google.com/.well-known/openid-configuration",
        );
    }

    #[test]
    fn well_known_url_preserves_issuer_path() {
        let issuer: Uri = "https://example.com/realms/main".parse().unwrap();
        assert_eq!(
            ProviderMetadata::well_known_url(&issuer).to_string(),
            "https://example.com/realms/main/.well-known/openid-configuration",
        );
    }

    #[test]
    fn deserializes_google_shaped_metadata() {
        // Trimmed real-shape response.
        let body = r#"{
            "issuer": "https://accounts.google.com",
            "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
            "device_authorization_endpoint": "https://oauth2.googleapis.com/device/code",
            "token_endpoint": "https://oauth2.googleapis.com/token",
            "userinfo_endpoint": "https://openidconnect.googleapis.com/v1/userinfo",
            "revocation_endpoint": "https://oauth2.googleapis.com/revoke",
            "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
            "response_types_supported": ["code", "token", "id_token"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "scopes_supported": ["openid", "email", "profile"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["plain", "S256"],
            "claims_supported": ["sub", "email", "name"],
            "google_specific_field": "some value"
        }"#;
        let meta: PreserveFields<ProviderMetadata> = serde_json::from_str(body).unwrap();
        let (metadata, extra) = meta.into_parts();

        assert_eq!(metadata.issuer, "https://accounts.google.com");
        assert_eq!(
            metadata.endpoints.token_endpoint,
            "https://oauth2.googleapis.com/token",
        );
        assert_eq!(
            metadata.authorization_uri().unwrap().unwrap().to_string(),
            "https://accounts.google.com/o/oauth2/v2/auth",
        );
        assert_eq!(
            metadata
                .device_authorization_uri()
                .unwrap()
                .unwrap()
                .to_string(),
            "https://oauth2.googleapis.com/device/code",
        );
        assert!(
            metadata
                .code_challenge_methods_supported
                .iter()
                .any(|m| m == "S256"),
        );
        // Unknown fields land in `extra`.
        assert!(extra.contains_key("google_specific_field"));
    }

    #[test]
    fn missing_token_endpoint_fails_parse() {
        let body = r#"{"issuer":"https://x"}"#;
        let err = serde_json::from_str::<ProviderMetadata>(body).unwrap_err();
        assert!(err.to_string().contains("token_endpoint"));
    }
}
