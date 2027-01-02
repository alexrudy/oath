//! A declaration of the clients an application needs: what a service writes down, and what
//! `bastion registrar apply` makes so. See `bastion/reference/REGISTRARS.md`.
//!
//! The types read from TOML or JSON. They hold no credential, so a declaration is safe to
//! keep with the service's source.
//!
//! ```toml
//! namespace = "prd.bintainer"
//!
//! [[clients]]
//! id = "prd.bintainer.ci"
//! name = "Bintainer CI"
//! domains = ["ci.example.com"]
//! confidential = true
//! secret_file = "/run/bintainer/ci-secret"
//!
//! [[clients.publishers]]
//! issuer = "github"
//! claims = [{ key = "repository", value = "me/bintainer" }]
//! scope = "publish:library"
//! lifetime = 600
//! ```

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::PathBuf;

use oath_grants::{Detail, Schema};
use oath_types::ScopeSet;
use serde::{Deserialize, Serialize};

use crate::{ClaimRule, PublisherCeiling};

/// The clients an application needs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    /// The namespace the clients are in, which the registrar acts in. May be left out if
    /// the caller gives it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,

    /// The clients, each of which is made to match.
    #[serde(default)]
    pub clients: Vec<ClientDeclaration>,
}

/// One client, and what it should have.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientDeclaration {
    /// The client's id, which is `<namespace>.<name>`. A leading dot stands for the
    /// namespace: in `prd.app`, `.ci` is `prd.app.ci`.
    pub id: String,

    /// The name shown to people.
    pub name: String,

    /// The hosts its redirect URIs may have. For a confidential client, `*.example.com` is any
    /// host below one, over https.
    pub domains: Vec<String>,

    /// Its exact redirect URIs. Left out, they are not touched: a new client has none, and
    /// one which exists keeps what it has, such as what was set by hand. An empty list
    /// clears them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,

    /// Whether the client has a secret. A client's type never changes.
    #[serde(default)]
    pub confidential: bool,

    /// Where to write the secret of a confidential client which is made, readable only by its
    /// owner. The secret is sent once, so a confidential client must say. A client which
    /// exists keeps its secret, and the file is not touched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_file: Option<PathBuf>,

    /// Where to write a public client's service secret, readable only by its owner. With it,
    /// the client is given a service secret if it has none, and its service asks about its
    /// accounts with that (see `PEOPLE_GRANTS.md`). Left out, the client's service secret is
    /// not touched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_secret_file: Option<PathBuf>,

    /// What it may ask for itself with the client credentials grant. Left out, it is not
    /// touched, as for `redirect_uris`. An empty set clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_scopes: Option<ScopeSet>,

    /// The resource servers (RFC 8707) it may ask for tokens for. Left out, it is not
    /// touched. An empty list clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Vec<String>>,

    /// What it may do besides the authorization code flow. Left out, it is not touched. An
    /// empty set clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<ScopeSet>,

    /// The kinds of thing its publishers may be granted. Left out, the schema is not touched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants_schema: Option<Schema>,

    /// The limits its publishers are expected to stay within. Left out, the ceiling is not
    /// touched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_ceiling: Option<PublisherCeiling>,

    /// The trusted publishers it has. One is found by its issuer and claims. A publisher
    /// which is not listed is not removed.
    #[serde(default)]
    pub publishers: Vec<PublisherDeclaration>,

    /// What other clients, acting as themselves, may do in it. They need the grants schema. A
    /// client which is not listed keeps what it has.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_grants: Vec<ClientGrantsDeclaration>,
}

impl ClientDeclaration {
    /// The id in full, when `namespace` is the one being acted in.
    pub fn full_id(&self, namespace: &str) -> Cow<'_, str> {
        if self.id.starts_with('.') {
            Cow::Owned(format!("{namespace}{}", self.id))
        } else {
            Cow::Borrowed(&self.id)
        }
    }
}

/// What another client may do in the declared one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientGrantsDeclaration {
    /// The id of the client which holds the grants. A leading dot stands for the namespace,
    /// as in [`ClientDeclaration::id`]. It may be in any namespace, and must be confidential for
    /// the grants to have an effect. In this namespace it must exist. In another the server does
    /// not say whether it does, so check the id.
    pub client: String,

    /// What it may do.
    pub grants: Vec<Detail>,
}

/// A trusted publisher of a client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherDeclaration {
    /// The name of the issuer, which the server must trust.
    pub issuer: String,

    /// The claims a token must carry. With the issuer, they say which publisher this is.
    pub claims: Vec<ClaimRule>,

    /// The scopes of the minted token.
    #[serde(default, skip_serializing_if = "ScopeSet::is_empty")]
    pub scope: ScopeSet,

    /// What the minted token may do, as grants.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Detail>,

    /// The lifetime of the minted token, in seconds.
    pub lifetime: u64,
}

impl PublisherDeclaration {
    /// The claims as a set, so that their order does not matter.
    pub fn claim_set(&self) -> BTreeSet<(&str, &str)> {
        self.claims
            .iter()
            .map(|claim| (claim.key.as_str(), claim.value.as_str()))
            .collect()
    }
}

impl Declaration {
    /// The namespace to act in: `given` if there is one, and what the declaration says if
    /// not. If both are there they must agree, so that a flag cannot quietly send a
    /// declaration somewhere its author did not mean.
    pub fn namespace(&self, given: Option<&str>) -> Result<String, String> {
        match (given, self.namespace.as_deref()) {
            (Some(given), Some(declared)) if given != declared => Err(format!(
                "the namespace is {given:?}, and the declaration says {declared:?}"
            )),
            (Some(namespace), _) | (None, Some(namespace)) => Ok(namespace.to_owned()),
            (None, None) => {
                Err("no namespace: name one in the declaration, or with --namespace".into())
            }
        }
    }

    /// Check what can be checked without asking Bastion. The server judges the rest.
    pub fn validate(&self, namespace: &str) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        for client in &self.clients {
            let id = client.full_id(namespace);
            if !seen.insert(id.clone()) {
                return Err(format!("client {id:?} is declared twice"));
            }
            let named = id
                .strip_prefix(namespace)
                .and_then(|rest| rest.strip_prefix('.'))
                .is_some_and(|name| !name.is_empty());
            if !named {
                return Err(format!("client {id:?} is not in the namespace {namespace}"));
            }
            if client.domains.is_empty() {
                return Err(format!("client {id:?} needs at least one domain"));
            }
            match (client.confidential, &client.secret_file) {
                (true, None) => {
                    return Err(format!(
                        "client {id:?} is confidential: say where to write its secret with secret_file"
                    ));
                }
                (false, Some(_)) => {
                    return Err(format!("client {id:?} is public, so it has no secret_file"));
                }
                _ => {}
            }
            if client.confidential && client.service_secret_file.is_some() {
                return Err(format!(
                    "client {id:?} is confidential, so its service asks with the secret in secret_file, not a service_secret_file"
                ));
            }
            let mut subjects = BTreeSet::new();
            for grant in &client.client_grants {
                let subject = if grant.client.starts_with('.') {
                    format!("{namespace}{}", grant.client)
                } else {
                    grant.client.clone()
                };
                if !subjects.insert(subject) {
                    return Err(format!(
                        "client {id:?} declares grants of {:?} twice",
                        grant.client
                    ));
                }
            }
            let mut publishers = BTreeSet::new();
            for publisher in &client.publishers {
                if publisher.claims.is_empty() {
                    return Err(format!(
                        "a publisher of {id:?} needs claims, which say who it is"
                    ));
                }
                if !publishers.insert((publisher.issuer.as_str(), publisher.claim_set())) {
                    return Err(format!(
                        "client {id:?} has two publishers with the same issuer and claims"
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn declared(clients: serde_json::Value) -> Declaration {
        serde_json::from_value(json!({ "namespace": "prd.app", "clients": clients })).unwrap()
    }

    fn ci() -> serde_json::Value {
        json!({
            "id": "prd.app.ci", "name": "CI", "domains": ["ci.example.com"],
            "confidential": true, "secret_file": "/run/app/ci-secret",
        })
    }

    #[test]
    fn a_declaration_is_read_from_either_format() {
        let from_json = declared(json!([ci()]));
        assert_eq!(from_json.clients[0].id, "prd.app.ci");
        assert!(from_json.validate("prd.app").is_ok());
        assert!(
            serde_json::from_value::<Declaration>(json!({"clients": [], "typo": 1})).is_err(),
            "a field which means nothing is a mistake"
        );
    }

    #[test]
    fn the_namespace_is_one_place_or_the_other_and_not_two() {
        let declaration = declared(json!([]));
        assert_eq!(declaration.namespace(None).unwrap(), "prd.app");
        assert_eq!(declaration.namespace(Some("prd.app")).unwrap(), "prd.app");
        assert!(declaration.namespace(Some("prd.other")).is_err());
        assert!(Declaration::default().namespace(None).is_err());
        assert_eq!(Declaration::default().namespace(Some("x")).unwrap(), "x");
    }

    #[test]
    fn what_cannot_be_right_is_refused_before_anything_is_sent() {
        let refused =
            |client: serde_json::Value| declared(json!([client])).validate("prd.app").unwrap_err();
        let with = |key: &str, value: serde_json::Value| {
            let mut client = ci();
            client[key] = value;
            client
        };

        // Not in the namespace, or not named.
        for id in ["prd.other.ci", "prd.app", "prd.app.", "prd.appx.ci", "ci"] {
            assert!(refused(with("id", json!(id))).contains("namespace"), "{id}");
        }
        assert!(refused(with("domains", json!([]))).contains("domain"));
        // A confidential client's secret would be lost, and a public client has none.
        assert!(refused(with("secret_file", json!(null))).contains("secret_file"));
        assert!(refused(with("confidential", json!(false))).contains("public"));
        // Only a public client has a service secret.
        assert!(refused(with("service_secret_file", json!("/run/app/s"))).contains("confidential"));
        assert!(
            declared(json!([ci(), ci()]))
                .validate("prd.app")
                .unwrap_err()
                .contains("twice")
        );
    }

    #[test]
    fn a_leading_dot_stands_for_the_namespace() {
        let mut short = ci();
        short["id"] = json!(".ci");
        let declaration = declared(json!([short]));
        assert_eq!(declaration.clients[0].full_id("stg.app"), "stg.app.ci");
        assert!(declaration.validate("prd.app").is_ok());

        // The same client, written both ways.
        assert!(
            declared(json!([short, ci()]))
                .validate("prd.app")
                .unwrap_err()
                .contains("twice")
        );
        short["id"] = json!(".");
        assert!(declared(json!([short])).validate("prd.app").is_err());
    }

    #[test]
    fn a_publisher_is_its_issuer_and_claims_in_any_order() {
        let publisher = |claims: serde_json::Value| json!({ "issuer": "github", "claims": claims, "scope": "publish:library", "lifetime": 600 });
        let a = json!([{"key": "repository", "value": "me/a"}, {"key": "ref", "value": "main"}]);
        let b = json!([{"key": "ref", "value": "main"}, {"key": "repository", "value": "me/a"}]);
        let mut client = ci();
        client["publishers"] = json!([publisher(a), publisher(b)]);
        assert!(
            declared(json!([client]))
                .validate("prd.app")
                .unwrap_err()
                .contains("same issuer and claims")
        );

        let mut client = ci();
        client["publishers"] = json!([publisher(json!([]))]);
        assert!(declared(json!([client])).validate("prd.app").is_err());
    }
}
