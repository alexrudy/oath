//! Registrars: an authority over the OAuth clients of some namespaces. See
//! `reference/REGISTRARS.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use oath_types::{Scope, ScopeSet};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::redirect::host_matches;
use crate::scope::{BastionScope as _, BastionScopeSet as _};

/// What names a registrar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RegistrarId(Uuid);

impl RegistrarId {
    /// The id held as `id`.
    pub fn new(id: Uuid) -> Self {
        Self(id)
    }

    /// A new id.
    pub fn generate() -> Self {
        Self(Uuid::now_v7())
    }

    /// The id as a UUID.
    pub fn uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for RegistrarId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for RegistrarId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse().map(Self)
    }
}

/// The longest one part of a namespace may be.
pub const MAX_NAMESPACE: usize = 32;

/// The longest a whole namespace may be, with its dots.
pub const MAX_NAMESPACE_PATH: usize = 128;

/// Whether `name` is a namespace: one or more parts joined by `.`, such as `prd.bintainer`.
/// Each part is 1 to 32 lowercase ASCII letters, digits, `-` and `_`, and the whole is at most
/// 128 characters. `bastion` is not a first part, because ids starting `bastion:` are
/// Bastion's own.
pub fn is_namespace(name: &str) -> bool {
    name.len() <= MAX_NAMESPACE_PATH
        && name.split('.').enumerate().all(|(index, part)| {
            !part.is_empty()
                && part.len() <= MAX_NAMESPACE
                && !(index == 0 && part == "bastion")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        })
}

/// Whether `namespace` is `ancestor` or is inside it: `prd.bintainer` is inside `prd`, and
/// `prdx` is not.
pub fn is_within(namespace: &str, ancestor: &str) -> bool {
    namespace == ancestor
        || namespace
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('.'))
}

/// What a registrar may do. `register` is always one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Create, change and read clients.
    Register,
    /// Make a new secret for a confidential client.
    RotateSecret,
    /// Manage trusted publishers and read their activity.
    Publishers,
    /// Delete a client.
    Delete,
}

impl Operation {
    /// Every operation there is.
    pub const ALL: [Operation; 4] = [
        Operation::Register,
        Operation::RotateSecret,
        Operation::Publishers,
        Operation::Delete,
    ];

    /// The name of the operation, as stored and as written in the CLI and API.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::RotateSecret => "rotate_secret",
            Self::Publishers => "publishers",
            Self::Delete => "delete",
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Operation {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|op| op.as_str() == s)
            .ok_or_else(|| {
                format!("{s:?} is not an operation (register, rotate_secret, publishers, delete)")
            })
    }
}

/// The operations of a registrar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operations(BTreeSet<Operation>);

impl Operations {
    /// `register`, and whatever else is named.
    pub fn new(operations: impl IntoIterator<Item = Operation>) -> Self {
        let mut set: BTreeSet<_> = operations.into_iter().collect();
        set.insert(Operation::Register);
        Self(set)
    }

    /// Whether `operation` is one of these.
    pub fn allows(&self, operation: Operation) -> bool {
        self.0.contains(&operation)
    }

    /// The operations held.
    pub fn iter(&self) -> impl Iterator<Item = Operation> + '_ {
        self.0.iter().copied()
    }
}

impl fmt::Display for Operations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<_> = self.0.iter().map(|op| op.as_str()).collect();
        f.write_str(&names.join(" "))
    }
}

impl FromStr for Operations {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.split(|c: char| c.is_whitespace() || c == ',')
            .filter(|part| !part.is_empty())
            .map(str::parse)
            .collect::<Result<Vec<Operation>, _>>()
            .map(Self::new)
    }
}

/// The namespaces a registrar may act in: some names, or any. A name holds the namespace
/// itself and every namespace inside it, so a registrar with `prd` may act in `prd.bintainer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Namespaces {
    /// `*`: every namespace.
    Any,
    /// These, and what is inside them.
    Only(BTreeSet<String>),
}

impl Namespaces {
    /// Whether a client id may be made under `namespace`.
    pub fn allows(&self, namespace: &str) -> bool {
        match self {
            Self::Any => is_namespace(namespace),
            Self::Only(names) => {
                is_namespace(namespace) && names.iter().any(|held| is_within(namespace, held))
            }
        }
    }
}

impl fmt::Display for Namespaces {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Only(names) => f.write_str(&names.iter().cloned().collect::<Vec<_>>().join(" ")),
        }
    }
}

impl FromStr for Namespaces {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|part| !part.is_empty())
            .collect();
        if parts == ["*"] {
            return Ok(Self::Any);
        }
        if parts.is_empty() {
            return Err("a registrar needs at least one namespace, or *".into());
        }
        let mut names = BTreeSet::new();
        for part in parts {
            if !is_namespace(part) {
                return Err(format!(
                    "{part:?} is not a namespace: parts of 1 to {MAX_NAMESPACE} of a-z, 0-9, - and _, joined by `.`, and not starting `bastion`"
                ));
            }
            names.insert(part.to_owned());
        }
        Ok(Self::Only(names))
    }
}

/// What a registrar may give a client: the most any client of its own may have.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ceiling {
    /// The scopes a client may get for itself with the client credentials grant.
    pub service_scopes: ScopeSet,
    /// What a client may do besides the authorization code flow.
    pub capabilities: ScopeSet,
    /// The resource servers (RFC 8707) a client may ask for tokens for: exact URIs.
    pub resources: Vec<String>,
    /// The hosts a client's redirect domains may be: exact, or `*.example.com` for any host
    /// below one.
    pub redirect_hosts: Vec<String>,
    /// Whether it may make confidential clients.
    pub confidential: bool,
    /// Whether it may make public clients.
    pub public: bool,
    /// Whether it may give a public client a service secret, with which the holder reads
    /// what the client's accounts may do.
    pub service_secret: bool,
}

/// What a registrar asks to give a client, for the ceiling to judge.
#[derive(Debug, Clone)]
pub struct Grant<'a> {
    /// Whether the client has a secret.
    pub confidential: bool,
    /// The scopes it may get for itself with the client credentials grant.
    pub service_scopes: &'a ScopeSet,
    /// What it may do besides the authorization code flow.
    pub capabilities: &'a ScopeSet,
    /// The resource servers it may ask for tokens for.
    pub resources: &'a [String],
    /// Its redirect domains.
    pub domains: &'a [String],
    /// Exact redirect URIs. Each one's host is judged like a domain.
    pub redirect_uris: &'a [String],
}

impl Ceiling {
    /// Refuse a ceiling that holds what no ceiling may: a reserved scope, or a capability that
    /// does not exist.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(reserved) = self.service_scopes.reserved() {
            return Err(format!(
                "a ceiling cannot hold the reserved scope {reserved}"
            ));
        }
        if let Some(other) = self
            .capabilities
            .iter()
            .find(|c| **c != Scope::BASTION_DEVICE)
        {
            return Err(format!("{other} is not a capability of a client"));
        }
        crate::models::resource::check_list(&self.resources)
            .map_err(|problem| format!("a ceiling's resources are not valid: {problem}"))?;
        for host in &self.redirect_hosts {
            let bare = host.strip_prefix("*.").unwrap_or(host);
            if bare.is_empty() || bare.contains(['*', '/', ' ']) {
                return Err(format!("{host:?} is not a host or *.host"));
            }
        }
        Ok(())
    }

    /// Add what `other` allows to what this one does.
    pub fn merge(&mut self, other: &Ceiling) {
        fn add(list: &mut Vec<String>, more: &[String]) {
            for item in more {
                if !list.contains(item) {
                    list.push(item.clone());
                }
            }
        }
        for scope in other.service_scopes.iter() {
            if !self.service_scopes.has(scope) {
                self.service_scopes.push(scope.clone());
            }
        }
        for capability in other.capabilities.iter() {
            if !self.capabilities.has(capability) {
                self.capabilities.push(capability.clone());
            }
        }
        add(&mut self.resources, &other.resources);
        add(&mut self.redirect_hosts, &other.redirect_hosts);
        self.confidential |= other.confidential;
        self.public |= other.public;
        self.service_secret |= other.service_secret;
    }

    /// Whether `grant` is within the ceiling. The error says what is over, and is for the
    /// registrar, which already knows its own ceiling.
    pub fn check(&self, grant: &Grant<'_>) -> Result<(), String> {
        if grant.confidential && !self.confidential {
            return Err("this registrar may not make confidential clients".into());
        }
        if !grant.confidential && !self.public {
            return Err("this registrar may not make public clients".into());
        }
        if let Some(scope) = grant
            .service_scopes
            .iter()
            .find(|scope| !self.service_scopes.has(scope))
        {
            return Err(format!(
                "service scope {scope} is over this registrar's ceiling"
            ));
        }
        if let Some(capability) = grant
            .capabilities
            .iter()
            .find(|capability| !self.capabilities.has(capability))
        {
            return Err(format!(
                "capability {capability} is over this registrar's ceiling"
            ));
        }
        if let Some(resource) = grant
            .resources
            .iter()
            .find(|resource| !self.resources.contains(resource))
        {
            return Err(format!(
                "resource {resource} is over this registrar's ceiling"
            ));
        }
        if let Some(domain) = grant.domains.iter().find(|d| !self.allows_host(d)) {
            return Err(format!(
                "redirect domain {domain} is over this registrar's ceiling"
            ));
        }
        for uri in grant.redirect_uris {
            // A URI with no host (a private-use scheme) names nothing the ceiling can judge.
            let allowed = uri
                .parse::<http::Uri>()
                .ok()
                .and_then(|uri| uri.host().map(|host| self.allows_host(host)))
                .unwrap_or(false);
            if !allowed {
                return Err(format!(
                    "redirect URI {uri} is not on a host within this registrar's ceiling"
                ));
            }
        }
        Ok(())
    }

    fn allows_host(&self, domain: &str) -> bool {
        // A domain may carry a port: the ceiling is about the host.
        let host = domain
            .rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
            .map_or(domain, |(host, _)| host);
        // A wildcard domain passes as if `*` were a label: `*.apps.example.com` is covered by
        // itself and by `*.example.com`, and by nothing narrower.
        self.redirect_hosts
            .iter()
            .any(|allowed| host_matches(allowed, host))
    }
}

/// A registrar.
#[derive(Debug, Clone)]
pub struct Registrar {
    /// Names the registrar.
    pub id: RegistrarId,
    /// The name an administrator gave it.
    pub name: String,
    /// The namespaces its clients' ids may be under.
    pub namespaces: Namespaces,
    /// The most any of its clients may be given, in any of its namespaces.
    pub ceiling: Ceiling,
    /// What its clients may be given besides, in a namespace and those inside it.
    pub namespace_ceilings: BTreeMap<String, Ceiling>,
    /// What it may do with its clients.
    pub operations: Operations,
    /// When it was created.
    pub created_at: Timestamp,
    /// When it stops working, if ever.
    pub expires_at: Option<Timestamp>,
    /// When it was revoked, if it has been.
    pub revoked_at: Option<Timestamp>,
}

impl Registrar {
    /// The most a client of `namespace` may be given: [`ceiling`](Self::ceiling), and what
    /// each entry of [`namespace_ceilings`](Self::namespace_ceilings) for `namespace` or one
    /// above it adds.
    pub fn ceiling_for(&self, namespace: &str) -> Ceiling {
        let mut ceiling = self.ceiling.clone();
        for (held, more) in &self.namespace_ceilings {
            if is_within(namespace, held) {
                ceiling.merge(more);
            }
        }
        ceiling
    }

    /// Whether the registrar may act at `now`.
    pub fn is_active(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|end| now < end)
    }
}

/// One credential of a registrar.
#[derive(Debug, Clone)]
pub struct RegistrarCredential {
    /// Names the credential.
    pub id: Uuid,
    /// The registrar it belongs to.
    pub registrar: RegistrarId,
    /// The name which tells it apart from the registrar's other credentials.
    pub name: String,
    /// When it was issued.
    pub created_at: Timestamp,
    /// When it stops working, if ever.
    pub expires_at: Option<Timestamp>,
    /// When it was last presented, if ever.
    pub last_used_at: Option<Timestamp>,
    /// When it was revoked, if it has been.
    pub revoked_at: Option<Timestamp>,
}

impl RegistrarCredential {
    /// Whether the credential is neither revoked nor expired at `now`. This does not check the
    /// registrar.
    pub fn is_active(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|end| now < end)
    }
}

/// Who a client made by a registrar belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// The namespace it is in.
    pub namespace: String,
    /// The registrar that made it.
    pub registrar: RegistrarId,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ceiling() -> Ceiling {
        Ceiling {
            service_scopes: "read".parse().unwrap(),
            capabilities: "bastion:admin:device".parse().unwrap(),
            resources: vec!["https://api.example.com".into()],
            redirect_hosts: vec!["app.example.com".into(), "*.apps.example.com".into()],
            confidential: true,
            public: false,
            service_secret: false,
        }
    }

    fn grant<'a>(confidential: bool, scopes: &'a ScopeSet, domains: &'a [String]) -> Grant<'a> {
        Grant {
            confidential,
            service_scopes: scopes,
            capabilities: scopes,
            resources: &[],
            domains,
            redirect_uris: &[],
        }
    }

    #[test]
    fn namespaces_are_small_and_plain() {
        for good in [
            "bintainer",
            "a",
            "my-app_2",
            "prd.bintainer",
            "a.b.c",
            "bastion-x",
            "x.bastion",
        ] {
            assert!(is_namespace(good), "{good}");
        }
        for bad in [
            "",
            "Bin",
            "a..b",
            ".a",
            "a.",
            ".",
            "bastion",
            "bastion.ci",
            "a.B",
            &["a"; 70].join("."),
            "a b",
            "x".repeat(33).as_str(),
            "é",
        ] {
            assert!(!is_namespace(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_namespace_holds_what_is_inside_it() {
        assert!(is_within("prd", "prd") && is_within("prd.bintainer", "prd"));
        assert!(is_within("prd.a.b", "prd.a") && !is_within("prd.a", "prd.a.b"));
        assert!(!is_within("prdx", "prd") && !is_within("prdx.a", "prd"));
        assert!(!is_within("prd", "prd.bintainer"));

        let held: Namespaces = "prd dev.web".parse().unwrap();
        for allowed in ["prd", "prd.bintainer", "prd.a.b", "dev.web", "dev.web.ci"] {
            assert!(held.allows(allowed), "{allowed}");
        }
        for refused in [
            "", "prdx", "dev", "dev.api", "prd.", "prd..a", "PRD.a", "bastion",
        ] {
            assert!(!held.allows(refused), "{refused:?}");
        }
    }

    #[test]
    fn namespaces_and_operations_parse() {
        assert_eq!("*".parse::<Namespaces>().unwrap(), Namespaces::Any);
        let some: Namespaces = "a, b".parse().unwrap();
        assert!(some.allows("a") && some.allows("b") && !some.allows("c"));
        assert!("".parse::<Namespaces>().is_err());
        assert!("a *".parse::<Namespaces>().is_err());
        assert!(Namespaces::Any.allows("a.b") && !Namespaces::Any.allows("a..b"));
        assert!("a.b".parse::<Namespaces>().is_ok());
        assert!("a..b".parse::<Namespaces>().is_err());
        assert!(Namespaces::Any.allows("anything") && !Namespaces::Any.allows("Not Valid"));

        let ops: Operations = "delete".parse().unwrap();
        assert!(ops.allows(Operation::Register) && ops.allows(Operation::Delete));
        assert!(!ops.allows(Operation::RotateSecret));
        assert!("nope".parse::<Operations>().is_err());
    }

    #[test]
    fn the_ceiling_judges_what_is_asked() {
        let ceiling = ceiling();
        let none = ScopeSet::new();
        let read: ScopeSet = "read".parse().unwrap();
        let write: ScopeSet = "write".parse().unwrap();
        let ok = [
            "app.example.com".to_string(),
            "x.apps.example.com:8443".to_string(),
        ];

        assert!(ceiling.check(&grant(true, &none, &[])).is_ok());
        assert!(ceiling.check(&grant(true, &read, &ok)).is_err()); // capabilities = read
        assert!(
            ceiling
                .check(&Grant {
                    confidential: true,
                    service_scopes: &read,
                    capabilities: &none,
                    resources: &[],
                    domains: &ok,
                    redirect_uris: &[],
                })
                .is_ok()
        );
        // Public clients, scopes and hosts beyond the ceiling.
        assert!(ceiling.check(&grant(false, &none, &[])).is_err());
        assert!(
            ceiling
                .check(&Grant {
                    confidential: true,
                    service_scopes: &write,
                    capabilities: &none,
                    resources: &[],
                    domains: &ok,
                    redirect_uris: &[],
                })
                .is_err()
        );
        for bad in [
            "evil.com",
            "apps.example.com",
            "app.example.com.evil.com",
            "a.b.example.com",
        ] {
            let domains = [bad.to_string()];
            let result = ceiling.check(&Grant {
                confidential: true,
                service_scopes: &none,
                capabilities: &none,
                resources: &[],
                domains: &domains,
                redirect_uris: &[],
            });
            assert!(result.is_err(), "{bad}");
        }
    }

    #[test]
    fn a_ceiling_covers_a_wildcard_domain_no_wider_than_its_own() {
        let ceiling = ceiling();
        for within in ["*.apps.example.com", "*.x.apps.example.com"] {
            assert!(ceiling.allows_host(within), "{within}");
        }
        for over in ["*.example.com", "*.app.example.com", "*.evil.com"] {
            assert!(!ceiling.allows_host(over), "{over}");
        }
    }

    #[test]
    fn a_ceiling_judges_the_host_of_each_exact_redirect_uri() {
        let ceiling = ceiling();
        let none = ScopeSet::new();
        let ok = ["app.example.com".to_string()];
        let within = |uris: &[&str]| {
            let uris: Vec<String> = uris.iter().map(|u| u.to_string()).collect();
            ceiling
                .check(&Grant {
                    confidential: true,
                    service_scopes: &none,
                    capabilities: &none,
                    resources: &[],
                    domains: &ok,
                    redirect_uris: &uris,
                })
                .is_ok()
        };

        assert!(within(&[]));
        assert!(within(&["https://app.example.com/callback"]));
        assert!(within(&["https://x.apps.example.com:8443/cb?a=b"]));
        assert!(!within(&["https://evil.com/callback"]));
        assert!(!within(&["https://app.example.com.evil.com/cb"]));
        // One bad URI refuses the lot, and a URI with no host cannot be judged.
        assert!(!within(&[
            "https://app.example.com/cb",
            "https://evil.com/cb"
        ]));
        assert!(!within(&["com.example.app:/cb"]));
    }

    #[test]
    fn a_ceiling_holds_the_resources_a_client_may_ask_for() {
        let ceiling = ceiling();
        let none = ScopeSet::new();
        let ok = ["app.example.com".to_string()];
        let within = |resources: &[&str]| {
            let resources: Vec<String> = resources.iter().map(|r| r.to_string()).collect();
            ceiling
                .check(&Grant {
                    confidential: true,
                    service_scopes: &none,
                    capabilities: &none,
                    resources: &resources,
                    domains: &ok,
                    redirect_uris: &[],
                })
                .is_ok()
        };

        assert!(within(&[]));
        assert!(within(&["https://api.example.com"]));
        // Exactly, and not by prefix or by host.
        assert!(!within(&["https://api.example.com/v2"]));
        assert!(!within(&["https://other.example.com"]));
        assert!(!within(&[
            "https://api.example.com",
            "https://other.example.com"
        ]));
    }

    #[test]
    fn a_ceiling_holds_only_resources_which_are_uris() {
        for bad in ["api", "https://api.example.com/#top", "https://a b"] {
            let ceiling = Ceiling {
                resources: vec![bad.into()],
                ..ceiling()
            };
            assert!(ceiling.validate().is_err(), "{bad}");
        }
        assert!(ceiling().validate().is_ok());
    }

    #[test]
    fn a_ceiling_never_holds_a_reserved_scope() {
        let reserved = Ceiling {
            service_scopes: "bastion:admin:clients".parse().unwrap(),
            ..Default::default()
        };
        assert!(reserved.validate().is_err());
        let unknown = Ceiling {
            capabilities: "other".parse().unwrap(),
            ..Default::default()
        };
        assert!(unknown.validate().is_err());
        assert!(ceiling().validate().is_ok());
    }
}
