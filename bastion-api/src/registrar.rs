//! Registrars: one describing itself (`GET /api/registrar`), and all of them as an administrator
//! sees them (`GET /api/registrars`).

use std::collections::BTreeMap;

use jiff::Timestamp;
use oath_types::ScopeSet;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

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

/// A ceiling which a file of the server's holds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FileCeilingInfo {
    /// The namespace it is for, with everything inside it.
    pub namespace: String,

    /// The file it is in, as the server knows it.
    pub file: String,

    /// What it allows.
    pub ceiling: CeilingInfo,
}

/// A registrar key which a file of the server's holds: its public half lets whoever has the
/// other act as the registrar.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegistrarKeyInfo {
    /// The RFC 7638 thumbprint of the key, which names it in the audit log.
    pub thumbprint: String,

    /// The namespace it may act in, with everything inside it. It also reaches the client which
    /// has this as its id.
    pub namespace: String,

    /// What it may do, if the registrar may: `register` and whatever else the file gives it.
    pub operations: Vec<String>,

    /// The file it is in, as the server knows it.
    pub file: String,
}

/// A registrar, as an administrator sees it. Never a credential's secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegistrarDetails {
    /// Names the registrar.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = Uuid))]
    pub id: Uuid,

    /// The name an administrator gave it.
    pub name: String,

    /// The namespaces it may act in, or `["*"]` for any.
    pub namespaces: Vec<String>,

    /// What it may do: `register` and whatever else it was given (`rotate_secret`,
    /// `publishers`, `delete`).
    pub operations: Vec<String>,

    /// What it may give a client in a namespace which is not in `file_namespaces`.
    pub ceiling: CeilingInfo,

    /// What it may give besides, by namespace: each also holds for the namespaces inside.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub namespace_ceilings: BTreeMap<String, CeilingInfo>,

    /// Which of its namespaces take their ceilings from the server's files instead.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_namespaces: Vec<String>,

    /// The entries of those files which bear on its namespaces. A client's ceiling is the
    /// union of those for its namespace and the ones above it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_ceilings: Vec<FileCeilingInfo>,

    /// The keys in those files which act as it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<RegistrarKeyInfo>,

    /// What is wrong with each file, directory or key which is left out of those.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_errors: Vec<String>,

    /// When it was created.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub created_at: Timestamp,

    /// When it ends or ended. Absent if it does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub expires_at: Option<Timestamp>,

    /// When it was revoked, if it has been.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub revoked_at: Option<Timestamp>,

    /// Its credentials, oldest first, with those which no longer work.
    pub credentials: Vec<RegistrarCredentialInfo>,

    /// The ids of the clients in its namespaces, whoever made them: those which revoking it
    /// disables.
    pub clients: Vec<String>,
}

/// One credential of a registrar. Never its secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegistrarCredentialInfo {
    /// Names the credential.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = Uuid))]
    pub id: Uuid,

    /// The name which tells it apart from the registrar's others.
    pub name: String,

    /// When it was issued.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub created_at: Timestamp,

    /// When it ends or ended. Absent if it does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub expires_at: Option<Timestamp>,

    /// When it was last used, to within a minute. Absent if it never was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub last_used_at: Option<Timestamp>,

    /// When it was revoked, if it has been.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub revoked_at: Option<Timestamp>,
}
