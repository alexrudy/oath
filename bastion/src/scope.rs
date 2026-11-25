//! Scopes: what an access token is allowed to do.
//!
//! In OAuth a scope is a permission that someone *asks for* and someone else
//! *grants*: a client asks, and the user consents (RFC 6749 §3.3). That is the
//! only thing scopes mean here. They are **not** how Bastion decides who may call
//! its own endpoints. That is decided by who the caller is: an administrator's
//! session, a registered client's credentials, a kind of token holder. A scope
//! is requested by the very party it would empower, so it cannot gate anything
//! about that party.
//!
//! The scopes that appear in tokens are of two kinds:
//!
//! * **Scopes Bastion interprets**, the closed set in [`Scope`]. Bastion acts on
//!   them (`openid` makes an ID token, `email` adds the address to it), so they are
//!   typed, documented, advertised in discovery, and described on the consent
//!   page, all from one place.
//! * **Scopes Bastion only carries.** Anything else is the vocabulary of the
//!   service that consumes the token: `publish`, or `publish:pkg`. Bastion
//!   checks them for syntax and subset (a token never gets more than was granted),
//!   and passes them through. It never acts on them, so it has no list of them.
//!   A trusted publisher's administrator chooses which of these its tokens carry.
//!
//! A [`ScopeSet`] holds both kinds, as the space-separated string OAuth uses on
//! the wire. Use [`ScopeSet::has`] to ask for a scope Bastion interprets.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize};

/// A scope that Bastion itself interprets.
///
/// Every other scope is opaque to Bastion: see the [module docs](self).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// `openid`: the client may learn who the user is, and gets an ID token.
    ///
    /// This is the scope an authorization with none requested defaults to, and
    /// the only one `userinfo` needs. It reveals the account's stable id (`sub`)
    /// and nothing else.
    OpenId,

    /// `email`: the ID token and `userinfo` also carry the user's email address.
    ///
    /// Only meaningful with [`Scope::OpenId`]. Emails are not stable identifiers
    /// (a user can change theirs), so clients must key on `sub`, not the address.
    Email,
}

impl Scope {
    /// Every scope Bastion interprets, in the order they are advertised.
    pub const ALL: &'static [Scope] = &[Scope::OpenId, Scope::Email];

    /// The name of the scope on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Scope::OpenId => "openid",
            Scope::Email => "email",
        }
    }

    /// What the scope lets a client do, as the consent page tells the user.
    pub const fn description(self) -> &'static str {
        match self {
            Scope::OpenId => "Verify your identity",
            Scope::Email => "Access your email address",
        }
    }

    /// The scope Bastion interprets with this name, if there is one.
    pub fn from_name(name: &str) -> Option<Scope> {
        Scope::ALL.iter().copied().find(|s| s.as_str() == name)
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A scope that is not a valid scope token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid scope {0:?}: scopes are printable ASCII without '\"' or '\\'")]
pub struct InvalidScope(String);

/// Whether `token` is a scope-token (RFC 6749 §3.3): one or more of
/// `%x21 / %x23-5B / %x5D-7E`, that is, printable ASCII except space, `"` and `\`.
fn is_scope_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}

/// A set of scopes, as the space-separated string OAuth puts on the wire.
///
/// Parsing a string ([`FromStr`], or deserializing) checks each scope is a valid
/// scope token. The `From` conversions do not: they are for scopes Bastion
/// already holds (from its own database, or written in code).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
#[serde(into = "String")]
pub struct ScopeSet(Vec<String>);

impl ScopeSet {
    pub fn add(&mut self, scope: String) {
        debug_assert!(
            scope.find(|c: char| c.is_whitespace()).is_none(),
            "scope must not contain whitespace"
        );

        self.0.push(scope);
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether the set holds this scope, by name.
    pub fn contains(&self, scope: &str) -> bool {
        self.0.iter().any(|s| s == scope)
    }

    /// Whether the set holds a scope that Bastion interprets.
    pub fn has(&self, scope: Scope) -> bool {
        self.contains(scope.as_str())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if this scope set permits the requested scope set.
    pub fn permits_scope_set(&self, requested: &ScopeSet) -> bool {
        requested.0.iter().all(|s| self.0.contains(s))
    }

    pub fn to_vec(&self) -> Vec<String> {
        self.0.clone()
    }

    pub fn iter(&self) -> ScopeIterator<'_> {
        ScopeIterator {
            iter: self.0.iter(),
        }
    }

    /// Parse a single scope token and add it to the set.
    pub fn parse_add(&mut self, scope: &str) -> Result<(), InvalidScope> {
        let scope = scope.trim();
        if scope.is_empty() {
            return Err(InvalidScope(scope.to_string()));
        }
        if !is_scope_token(scope) {
            return Err(InvalidScope(scope.to_string()));
        }
        self.0.push(scope.to_string());
        Ok(())
    }

    /// Parse a space-separated list of scopes, refusing any that is not a valid
    /// scope token.
    pub fn parse(scopes: &str) -> Result<Self, InvalidScope> {
        scopes
            .split_whitespace()
            .map(|scope| {
                is_scope_token(scope)
                    .then(|| scope.to_string())
                    .ok_or_else(|| InvalidScope(scope.to_string()))
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

impl<'de> Deserialize<'de> for ScopeSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let scopes = String::deserialize(deserializer)?;
        ScopeSet::parse(&scopes).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for ScopeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", String::from(self.clone()))
    }
}

impl From<ScopeSet> for String {
    fn from(set: ScopeSet) -> Self {
        set.0.join(" ")
    }
}

impl From<String> for ScopeSet {
    fn from(s: String) -> Self {
        Self(s.split_whitespace().map(|s| s.to_string()).collect())
    }
}

impl From<&str> for ScopeSet {
    fn from(s: &str) -> Self {
        Self::from(s.to_string())
    }
}

impl From<Vec<String>> for ScopeSet {
    fn from(v: Vec<String>) -> Self {
        Self(v)
    }
}

impl From<Vec<&str>> for ScopeSet {
    fn from(v: Vec<&str>) -> Self {
        Self(v.into_iter().map(|s| s.to_string()).collect())
    }
}

impl FromStr for ScopeSet {
    type Err = InvalidScope;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl FromIterator<String> for ScopeSet {
    fn from_iter<T: IntoIterator<Item = String>>(iter: T) -> Self {
        Self(iter.into_iter().collect())
    }
}

#[derive(Debug)]
pub struct ScopeIterator<'a> {
    iter: std::slice::Iter<'a, String>,
}

impl<'a> Iterator for ScopeIterator<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        self.iter.next().map(|s| s.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(scopes: &str) -> ScopeSet {
        ScopeSet::from(scopes)
    }

    #[test]
    fn parses_space_separated_scopes() {
        let scopes = set("openid email profile");
        assert_eq!(scopes.len(), 3);
        assert_eq!(scopes.to_vec(), ["openid", "email", "profile"]);
        assert!(scopes.contains("email"));
        assert!(!scopes.contains("admin"));
    }

    #[test]
    fn any_whitespace_separates_and_extra_whitespace_is_ignored() {
        assert_eq!(set("  a   b\tc\nd  ").to_vec(), ["a", "b", "c", "d"]);
    }

    #[test]
    fn an_empty_string_is_the_empty_set() {
        for empty in ["", "   ", "\t\n"] {
            let scopes = set(empty);
            assert!(scopes.is_empty(), "{empty:?}");
            assert_eq!(scopes.len(), 0);
            assert_eq!(scopes.to_string(), "");
        }
        assert!(ScopeSet::default().is_empty());
    }

    #[test]
    fn displays_and_converts_back_to_a_space_separated_string() {
        let scopes = set("openid  email");
        assert_eq!(scopes.to_string(), "openid email");
        assert_eq!(String::from(scopes), "openid email");
    }

    #[test]
    fn scopes_can_be_added() {
        let mut scopes = ScopeSet::default();
        scopes.add("openid".to_string());
        scopes.add("email".to_string());
        assert_eq!(scopes, set("openid email"));
        assert!(!scopes.is_empty());
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "whitespace")]
    fn a_scope_containing_whitespace_cannot_be_added() {
        ScopeSet::default().add("two words".to_string());
    }

    #[test]
    fn iterates_in_order() {
        let scopes = set("c a b");
        assert_eq!(scopes.iter().collect::<Vec<_>>(), ["c", "a", "b"]);
        assert_eq!(ScopeSet::default().iter().next(), None);
    }

    #[test]
    fn builds_from_the_usual_collections() {
        let expected = set("a b");
        assert_eq!(ScopeSet::from(vec!["a", "b"]), expected);
        assert_eq!(
            ScopeSet::from(vec!["a".to_string(), "b".to_string()]),
            expected
        );
        assert_eq!(ScopeSet::from("a b".to_string()), expected);
        assert_eq!(
            ["a", "b"]
                .into_iter()
                .map(String::from)
                .collect::<ScopeSet>(),
            expected
        );
        assert_eq!("a b".parse::<ScopeSet>().unwrap(), expected);
    }

    #[test]
    fn permits_any_subset_of_itself() {
        let granted = set("publish read");

        assert!(granted.permits_scope_set(&set("publish")));
        assert!(granted.permits_scope_set(&set("read publish")));
        assert!(granted.permits_scope_set(&set("publish read")));
        assert!(granted.permits_scope_set(&ScopeSet::default()));
    }

    #[test]
    fn refuses_anything_beyond_itself() {
        let granted = set("publish read");

        assert!(!granted.permits_scope_set(&set("admin")));
        assert!(!granted.permits_scope_set(&set("publish admin")));
        assert!(!granted.permits_scope_set(&set("publish read admin")));
        assert!(!ScopeSet::default().permits_scope_set(&set("publish")));
        assert!(ScopeSet::default().permits_scope_set(&ScopeSet::default()));
    }

    #[test]
    fn scope_names_are_case_sensitive_and_matched_whole() {
        let granted = set("publish");

        assert!(!granted.permits_scope_set(&set("Publish")));
        assert!(!granted.permits_scope_set(&set("publ")));
        assert!(!granted.permits_scope_set(&set("publisher")));
        assert!(!granted.contains("publ"));
    }

    #[test]
    fn duplicates_are_kept_but_do_not_change_what_is_permitted() {
        let scopes = set("a a b");
        assert_eq!(scopes.len(), 3);
        assert!(set("a b").permits_scope_set(&scopes));
        assert!(scopes.permits_scope_set(&set("b a")));
    }

    #[test]
    fn serializes_as_a_single_string() {
        let scopes = set("openid email");
        assert_eq!(serde_json::to_string(&scopes).unwrap(), r#""openid email""#);

        let back: ScopeSet = serde_json::from_str(r#""openid   email""#).unwrap();
        assert_eq!(back, scopes);

        assert!(serde_json::from_str::<ScopeSet>("[\"openid\"]").is_err());
    }

    #[test]
    fn the_scopes_bastion_interprets_have_names_and_descriptions() {
        assert_eq!(Scope::ALL, [Scope::OpenId, Scope::Email]);
        assert_eq!(Scope::OpenId.as_str(), "openid");
        assert_eq!(Scope::Email.to_string(), "email");
        for scope in Scope::ALL {
            assert!(!scope.description().is_empty(), "{scope}");
        }
    }

    #[test]
    fn a_scope_is_found_by_its_exact_name() {
        for scope in Scope::ALL {
            assert_eq!(Scope::from_name(scope.as_str()), Some(*scope));
        }
        for other in ["", "OpenID", "open", "openid ", "publish", "profile"] {
            assert_eq!(Scope::from_name(other), None, "{other:?}");
        }
    }

    #[test]
    fn a_set_is_asked_about_by_typed_scope() {
        let scopes = set("openid publish:lib");
        assert!(scopes.has(Scope::OpenId));
        assert!(!scopes.has(Scope::Email));
        assert!(!ScopeSet::default().has(Scope::OpenId));
    }

    #[test]
    fn scopes_bastion_does_not_interpret_are_carried_as_they_are() {
        let scopes =
            ScopeSet::parse("openid publish publish:pkg urn:acme:read https://x/y").unwrap();
        assert_eq!(
            scopes.to_vec(),
            [
                "openid",
                "publish",
                "publish:pkg",
                "urn:acme:read",
                "https://x/y"
            ]
        );
        assert!(scopes.contains("publish:pkg"));
        assert!(!scopes.contains("publish:other"));
    }

    #[test]
    fn a_scope_must_be_a_scope_token() {
        // RFC 6749 §3.3: printable ASCII, but not '"' or '\\'.
        for bad in [
            "a\"b",
            "a\\b",
            "caf\u{e9}",
            "a\u{7f}",
            "emoji\u{1F600}",
            "nul\0",
        ] {
            assert!(ScopeSet::parse(bad).is_err(), "{bad:?}");
            assert!(bad.parse::<ScopeSet>().is_err(), "{bad:?}");
        }
        // One bad scope spoils the set, wherever it is.
        assert!(ScopeSet::parse("openid bad\"scope email").is_err());

        let error = ScopeSet::parse("good bad\"one").unwrap_err();
        assert!(error.to_string().contains("bad\\\"one"), "{error}");
    }

    #[test]
    fn deserializing_a_scope_set_checks_each_scope() {
        let ok: ScopeSet = serde_json::from_str(r#""openid publish:pkg""#).unwrap();
        assert_eq!(ok, set("openid publish:pkg"));

        assert!(serde_json::from_str::<ScopeSet>(r#""openid bad\"scope""#).is_err());
        assert!(serde_json::from_str::<ScopeSet>(r#""caf\u00e9""#).is_err());
    }
}
