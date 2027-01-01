//! Client administration: `/api/clients`.

use jiff::Timestamp;
use oath_types::ScopeSet;
use secret::Secret;
use serde::{Deserialize, Deserializer, Serialize};

use crate::publishers::PublisherDetail;

/// Read a list, or a single string as a list of one: what `domain` was before a client
/// could have several.
fn one_or_many<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }

    Ok(match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(domain) => vec![domain],
        OneOrMany::Many(domains) => domains,
    })
}

/// The body of `POST /api/clients`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegisterClientRequest {
    /// The id the client will have.
    pub client_id: String,

    /// The hosts its redirect URIs may have: one of these, and at least one. For a
    /// confidential client, `*.example.com` is any host below one, over https. A request may
    /// still name a single `domain`.
    #[serde(alias = "domain", deserialize_with = "one_or_many")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Vec<String>))]
    pub domains: Vec<String>,

    /// Exact redirect URIs (`https` with a host, or `http` loopback), each on one of the
    /// `domains`. Empty, the default, means any URI on those hosts. A client with some is
    /// sent only to these, and a registrar's ceiling judges their hosts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,

    /// The name shown to people.
    pub name: String,

    /// Whether the client has a secret.
    #[serde(default)]
    pub confidential: bool,

    /// What the client may ask for itself with the client credentials grant. Empty,
    /// the default, means it may not use that grant. A confidential client only.
    #[serde(default, skip_serializing_if = "ScopeSet::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub service_scopes: ScopeSet,

    /// The resource servers (RFC 8707) the client may ask for tokens for: absolute URIs with
    /// no fragment. Empty, the default, means it may ask for none, and its tokens are for
    /// itself. Only an administrator sets this, not a registrar.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,

    /// What the client may do besides the authorization code flow: `bastion:admin:device`
    /// lets it issue device codes (RFC 8628). Empty, the default, means nothing. Unlike
    /// `service_scopes` it is for public clients too, and no token ever holds it.
    #[serde(default, skip_serializing_if = "ScopeSet::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub capabilities: ScopeSet,
}

/// Response returned after registering a client (the secret is shown only once).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegisterClientResponse {
    /// The client's id.
    pub client_id: String,

    /// The new secret, if one was just made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub client_secret: Option<Secret>,
}

/// The answer to `POST /api/clients/{id}/service-secret` (the secret is shown only once).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ServiceSecretResponse {
    /// The client's id.
    pub client_id: String,

    /// The new secret. Absent only from the answer to a dry run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub service_secret: Option<Secret>,
}

/// The body of `PUT /api/clients/{id}`: the client is named by the path.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PutClientRequest {
    /// Optional, but if given it must agree with the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,

    /// The hosts its redirect URIs may have: one of these, and at least one. For a
    /// confidential client, `*.example.com` is any host below one, over https. A request may
    /// still name a single `domain`.
    #[serde(alias = "domain", deserialize_with = "one_or_many")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Vec<String>))]
    pub domains: Vec<String>,

    /// Exact redirect URIs (`https` with a host, or `http` loopback), each on one of the
    /// `domains`. Empty, the default, means any URI on those hosts. A client with some is
    /// sent only to these, and a registrar's ceiling judges their hosts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,

    /// The name shown to people.
    pub name: String,

    /// Whether the client has a secret.
    #[serde(default)]
    pub confidential: bool,

    /// What the client may ask for itself with the client credentials grant. Empty,
    /// the default, means it may not use that grant. A confidential client only.
    #[serde(default, skip_serializing_if = "ScopeSet::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub service_scopes: ScopeSet,

    /// The resource servers (RFC 8707) the client may ask for tokens for: absolute URIs with
    /// no fragment. Empty, the default, means it may ask for none, and its tokens are for
    /// itself. Only an administrator sets this, not a registrar.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,

    /// What the client may do besides the authorization code flow: `bastion:admin:device`
    /// lets it issue device codes (RFC 8628). Empty, the default, means nothing. Unlike
    /// `service_scopes` it is for public clients too, and no token ever holds it.
    #[serde(default, skip_serializing_if = "ScopeSet::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub capabilities: ScopeSet,
}

/// The body of `PATCH /api/clients/{id}`: only what it names is changed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PatchClientRequest {
    /// The name shown to people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Replaces the hosts its redirect URIs may have.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,

    /// Replaces its exact redirect URIs. An empty list returns it to any URI on its hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,

    /// Replaces what it may ask for itself with the client credentials grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub service_scopes: Option<ScopeSet>,

    /// Replaces the resource servers (RFC 8707) it may ask for tokens for. Only an
    /// administrator may, not a registrar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Vec<String>>,

    /// Replaces what it may do besides the authorization code flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub capabilities: Option<ScopeSet>,

    /// A client's type cannot change. If given, it must be what the client is, or the answer
    /// is `409`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidential: Option<bool>,
}

/// A client, as listed
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ClientInfo {
    /// The client's id.
    pub client_id: String,

    /// The name shown to people.
    pub name: String,

    /// When the client was registered.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub created_at: Timestamp,

    /// The namespace of a client a registrar made. Absent for any other.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub namespace: String,

    /// Whether a registrar made the client, and not an administrator or the client itself.
    /// A registrar which prunes clients it no longer declares removes only these.
    #[serde(default)]
    pub created_by_registrar: bool,

    /// When the client was disabled, if it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub disabled_at: Option<Timestamp>,
}

/// A client, what it is, and its trusted publishers
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ClientDetails {
    /// The client's id.
    pub client_id: String,

    /// The name shown to people.
    pub name: String,

    /// When the client was registered.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub created_at: Timestamp,

    /// The namespace of a client a registrar made. Absent for any other.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub namespace: String,

    /// Whether a registrar made the client, and not an administrator or the client itself.
    #[serde(default)]
    pub created_by_registrar: bool,

    /// The hosts its redirect URIs may have.
    #[serde(default)]
    pub domains: Vec<String>,

    /// The exact redirect URIs it is sent to. Absent if it has none, and then any URI on its
    /// hosts will do.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,

    /// Whether the client has a secret. A client's type never changes.
    #[serde(default)]
    pub confidential: bool,

    /// What the client may ask for itself with the client credentials grant.
    #[serde(default, skip_serializing_if = "ScopeSet::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub service_scopes: ScopeSet,

    /// The resource servers (RFC 8707) the client may ask for tokens for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,

    /// What the client may do besides the authorization code flow.
    #[serde(default, skip_serializing_if = "ScopeSet::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub capabilities: ScopeSet,

    /// When a confidential client's secret was made or last rotated. Bastion keeps only a
    /// hash, so this is how a registrar can tell that the secret is not the one it holds.
    /// Absent for a public client, and for a secret older than this record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub secret_set_at: Option<Timestamp>,

    /// When a public client's service secret was made or last rotated. Absent if it has
    /// none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub service_secret_set_at: Option<Timestamp>,

    /// When the client was disabled, if it is. A registrar cannot change a disabled client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub disabled_at: Option<Timestamp>,

    /// Why it was disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_reason: Option<String>,

    /// What the people who manage the client may configure for its publishers. Absent if they
    /// may do nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_ceiling: Option<crate::PublisherCeiling>,

    /// The publishers whose tokens are for this client.
    pub trusted_publishers: Vec<PublisherDetail>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_secret_is_on_the_wire_but_not_in_debug_output() {
        let wire = json!({"client_id": "app", "client_secret": "hunter2"});
        let response: RegisterClientResponse = serde_json::from_value(wire.clone()).unwrap();

        assert!(!format!("{response:?}").contains("hunter2"));
        assert_eq!(serde_json::to_value(&response).unwrap(), wire);
    }

    #[test]
    fn a_client_may_name_one_domain_or_several() {
        let one: RegisterClientRequest = serde_json::from_value(
            json!({"client_id": "app", "name": "App", "domain": "a.example.com"}),
        )
        .unwrap();
        assert_eq!(one.domains, ["a.example.com"]);

        let many: PutClientRequest = serde_json::from_value(
            json!({"name": "App", "domains": ["a.example.com", "b.example.com"]}),
        )
        .unwrap();
        assert_eq!(many.domains, ["a.example.com", "b.example.com"]);

        let wire = serde_json::to_value(&many).unwrap();
        assert_eq!(wire["domains"], json!(["a.example.com", "b.example.com"]));
    }

    #[test]
    fn redirect_uris_are_optional_and_kept_off_the_wire_when_empty() {
        let without: PutClientRequest =
            serde_json::from_value(json!({"name": "App", "domains": ["a.example.com"]})).unwrap();
        assert!(without.redirect_uris.is_empty());
        assert!(
            serde_json::to_value(&without)
                .unwrap()
                .get("redirect_uris")
                .is_none()
        );

        let with: PutClientRequest = serde_json::from_value(json!({
            "name": "App",
            "domains": ["a.example.com"],
            "redirect_uris": ["https://a.example.com/cb"],
        }))
        .unwrap();
        assert_eq!(with.redirect_uris, ["https://a.example.com/cb"]);
    }

    #[test]
    fn a_response_need_not_have_a_secret() {
        let wire = json!({"client_id": "app"});
        let response: RegisterClientResponse = serde_json::from_value(wire.clone()).unwrap();

        assert!(response.client_secret.is_none());
        assert_eq!(serde_json::to_value(&response).unwrap(), wire);
    }
}
