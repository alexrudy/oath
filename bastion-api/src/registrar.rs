//! A registrar describing itself: `GET /api/registrar`.

use jiff::Timestamp;
use oath_types::ScopeSet;
use serde::{Deserialize, Serialize};

/// What a registrar may give a client: the most any client of its own may have.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CeilingInfo {
    /// The scopes a client may get for itself with the client credentials grant.
    #[serde(default, skip_serializing_if = "ScopeSet::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub service_scopes: ScopeSet,

    /// What a client may do besides the authorization code flow.
    #[serde(default, skip_serializing_if = "ScopeSet::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub capabilities: ScopeSet,

    /// The resource servers (RFC 8707) a client may ask for tokens for: exact URIs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,

    /// The hosts a client's redirect domains may be: exact, or `*.example.com` for any host
    /// below one.
    #[serde(default)]
    pub redirect_hosts: Vec<String>,

    /// Whether it may make confidential clients.
    #[serde(default)]
    pub confidential: bool,

    /// Whether it may make public clients.
    #[serde(default)]
    pub public: bool,

    /// Whether it may give a public client a service secret.
    #[serde(default)]
    pub service_secret: bool,
}

/// A registrar, as it sees itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegistrarInfo {
    /// Its name.
    pub name: String,

    /// The namespaces it may act in, or `["*"]` for any.
    pub namespaces: Vec<String>,

    /// What it may do: `register` and whatever else it was given (`rotate_secret`,
    /// `publishers`, `delete`).
    pub operations: Vec<String>,

    /// What it may give a client.
    pub ceiling: CeilingInfo,

    /// When the registrar itself ends. Absent if it does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub expires_at: Option<Timestamp>,

    /// When the credential of this request ends. Absent if it does not. Nothing else tells a
    /// registrar that it is about to be refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub credential_expires_at: Option<Timestamp>,
}
