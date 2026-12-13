//! Patterns: which things of a kind a grant covers.
//!
//! A pattern belongs to a kind, because what counts as one name differs: repositories are
//! `org/repo` and case-sensitive, DNS hosts are case-insensitive and wildcard a whole label, and
//! the names a sysdmon server holds are arbitrary text which a prefix may cover. Each matcher keeps
//! the syntax of the service it came from, so a grant written for that service means what it did.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Which matcher a kind of thing uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum PatternKind {
    /// `*`, `org/*` or `org/repo`: [`RepoPattern`].
    Repository,
    /// `*`, `*.example.com` or `host.example.com`: [`HostPattern`].
    DnsHost,
    /// `*`, `prefix*` or a name: [`PrefixPattern`].
    NamePrefix,
}

impl PatternKind {
    /// Parse `text` as a pattern of this kind.
    pub fn parse(self, text: &str) -> Option<Pattern> {
        match self {
            PatternKind::Repository => text.parse().ok().map(Pattern::Repository),
            PatternKind::DnsHost => text.parse().ok().map(Pattern::DnsHost),
            PatternKind::NamePrefix => text.parse().ok().map(Pattern::NamePrefix),
        }
    }

    /// The name of the matcher, as it is written in a [`Schema`](crate::Schema).
    pub fn as_str(self) -> &'static str {
        match self {
            PatternKind::Repository => "repository",
            PatternKind::DnsHost => "dns-host",
            PatternKind::NamePrefix => "name-prefix",
        }
    }
}

/// A pattern of one of the kinds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Pattern {
    /// See [`RepoPattern`].
    Repository(RepoPattern),
    /// See [`HostPattern`].
    DnsHost(HostPattern),
    /// See [`PrefixPattern`].
    NamePrefix(PrefixPattern),
}

impl Pattern {
    /// Whether the pattern covers the thing named `target`. A `target` which is not a valid name
    /// for the pattern's kind is covered by nothing, not even `*`.
    pub fn matches(&self, target: &str) -> bool {
        match self {
            Pattern::Repository(p) => target.split_once('/').is_some_and(|(org, repo)| {
                valid_name(org) && valid_name(repo) && p.matches(org, repo)
            }),
            Pattern::DnsHost(p) => p.matches(target),
            Pattern::NamePrefix(p) => p.matches(target),
        }
    }

    /// Whether everything `other` covers is also covered by this pattern. Patterns of different
    /// kinds cover nothing of each other.
    pub fn covers(&self, other: &Pattern) -> bool {
        match (self, other) {
            (Pattern::Repository(a), Pattern::Repository(b)) => a.covers(b),
            (Pattern::DnsHost(a), Pattern::DnsHost(b)) => a.covers(b),
            (Pattern::NamePrefix(a), Pattern::NamePrefix(b)) => a.covers(b),
            _ => false,
        }
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Pattern::Repository(p) => p.fmt(f),
            Pattern::DnsHost(p) => p.fmt(f),
            Pattern::NamePrefix(p) => p.fmt(f),
        }
    }
}

/// Text which is not a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidPattern;

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Which repositories a grant covers: `*` (all), `org/*`, or an exact `org/repo`.
///
/// Matching is exact and case-sensitive, like the storage paths it protects. A pattern that
/// differs only in case from the registered name grants nothing, which fails closed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RepoPattern {
    /// Every repository.
    Any,
    /// Every repository of one organization.
    Org(String),
    /// One repository.
    Exact(String, String),
}

impl RepoPattern {
    /// Whether the pattern covers `org/repo`.
    pub fn matches(&self, org: &str, repo: &str) -> bool {
        match self {
            RepoPattern::Any => true,
            RepoPattern::Org(o) => o == org,
            RepoPattern::Exact(o, r) => o == org && r == repo,
        }
    }

    /// Whether the pattern covers at least one repository of `org`.
    pub fn touches_org(&self, org: &str) -> bool {
        match self {
            RepoPattern::Any => true,
            RepoPattern::Org(o) | RepoPattern::Exact(o, _) => o == org,
        }
    }

    /// Whether everything `other` covers is covered by this.
    pub fn covers(&self, other: &RepoPattern) -> bool {
        match (self, other) {
            (RepoPattern::Any, _) => true,
            (RepoPattern::Org(a), RepoPattern::Org(b) | RepoPattern::Exact(b, _)) => a == b,
            (RepoPattern::Exact(..), _) => self == other,
            (RepoPattern::Org(_), RepoPattern::Any) => false,
        }
    }
}

impl FromStr for RepoPattern {
    type Err = InvalidPattern;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "*" {
            return Ok(RepoPattern::Any);
        }
        let (org, repo) = s.split_once('/').ok_or(InvalidPattern)?;
        if !valid_name(org) {
            return Err(InvalidPattern);
        }
        if repo == "*" {
            return Ok(RepoPattern::Org(org.to_owned()));
        }
        if !valid_name(repo) {
            return Err(InvalidPattern);
        }
        Ok(RepoPattern::Exact(org.to_owned(), repo.to_owned()))
    }
}

impl fmt::Display for RepoPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RepoPattern::Any => f.write_str("*"),
            RepoPattern::Org(org) => write!(f, "{org}/*"),
            RepoPattern::Exact(org, repo) => write!(f, "{org}/{repo}"),
        }
    }
}

/// One label of a DNS name: letters, digits and inner hyphens.
fn is_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A DNS name in lower case, or `None` if it is not one.
fn dns_name(text: &str) -> Option<String> {
    (text.len() <= 253 && text.split('.').all(is_label)).then(|| text.to_ascii_lowercase())
}

/// Which DNS hosts a grant covers: `*` (all), `*.example.com`, or one name.
///
/// `*` stands for exactly one whole label, as in a TLS certificate: `*.example.com` covers
/// `stg.example.com`, but neither `example.com` nor `a.stg.example.com`. Names are compared in
/// lower case.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostPattern {
    /// Every host.
    Any,
    /// Every host one label below this name.
    Under(String),
    /// One host.
    Exact(String),
}

impl HostPattern {
    /// Whether the pattern covers `host`, which must itself be a DNS name.
    pub fn matches(&self, host: &str) -> bool {
        let Some(host) = dns_name(host) else {
            return false;
        };
        match self {
            HostPattern::Any => true,
            HostPattern::Under(parent) => {
                host.split_once('.').is_some_and(|(_, rest)| rest == parent)
            }
            HostPattern::Exact(name) => *name == host,
        }
    }

    /// Whether everything `other` covers is covered by this.
    pub fn covers(&self, other: &HostPattern) -> bool {
        match (self, other) {
            (HostPattern::Any, _) => true,
            (HostPattern::Under(_), HostPattern::Under(_)) => self == other,
            (HostPattern::Under(_), HostPattern::Exact(_)) => match other {
                HostPattern::Exact(name) => self.matches(name),
                _ => false,
            },
            (HostPattern::Exact(_), _) => self == other,
            (HostPattern::Under(_), HostPattern::Any) => false,
        }
    }
}

impl FromStr for HostPattern {
    type Err = InvalidPattern;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "*" {
            Ok(HostPattern::Any)
        } else if let Some(parent) = s.strip_prefix("*.") {
            dns_name(parent)
                .map(HostPattern::Under)
                .ok_or(InvalidPattern)
        } else {
            dns_name(s).map(HostPattern::Exact).ok_or(InvalidPattern)
        }
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostPattern::Any => f.write_str("*"),
            HostPattern::Under(parent) => write!(f, "*.{parent}"),
            HostPattern::Exact(name) => f.write_str(name),
        }
    }
}

/// Which names a grant covers, where a name is any text without `*`, `/` or `=`: `*` (all),
/// `prefix*` (names starting with it), or one name.
///
/// Matching is exact and case-sensitive. `/` is refused because it once separated a unit from its
/// host, and reading such a grant as a host's would give more than was meant. `=` ends a name in
/// the written form of a grant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PrefixPattern {
    /// Every name.
    Any,
    /// Names starting with this.
    Prefix(String),
    /// One name.
    Exact(String),
}

impl PrefixPattern {
    /// Whether the pattern covers `name`.
    pub fn matches(&self, name: &str) -> bool {
        match self {
            PrefixPattern::Any => true,
            PrefixPattern::Prefix(prefix) => name.starts_with(prefix.as_str()),
            PrefixPattern::Exact(exact) => name == exact,
        }
    }

    /// Whether everything `other` covers is covered by this.
    pub fn covers(&self, other: &PrefixPattern) -> bool {
        match (self, other) {
            (PrefixPattern::Any, _) => true,
            (PrefixPattern::Prefix(p), PrefixPattern::Prefix(q) | PrefixPattern::Exact(q)) => {
                q.starts_with(p.as_str())
            }
            (PrefixPattern::Exact(_), _) => self == other,
            (PrefixPattern::Prefix(_), PrefixPattern::Any) => false,
        }
    }
}

impl FromStr for PrefixPattern {
    type Err = InvalidPattern;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (name, wildcard) = match s.strip_suffix('*') {
            Some(prefix) => (prefix, true),
            None => (s, false),
        };
        if name.contains(['*', '/', '=']) || (name.is_empty() && !wildcard) {
            return Err(InvalidPattern);
        }
        Ok(match (wildcard, name.is_empty()) {
            (true, true) => PrefixPattern::Any,
            (true, false) => PrefixPattern::Prefix(name.to_owned()),
            (false, _) => PrefixPattern::Exact(name.to_owned()),
        })
    }
}

impl fmt::Display for PrefixPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrefixPattern::Any => f.write_str("*"),
            PrefixPattern::Prefix(prefix) => write!(f, "{prefix}*"),
            PrefixPattern::Exact(name) => f.write_str(name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(text: &str) -> Pattern {
        PatternKind::Repository.parse(text).unwrap()
    }

    fn host(text: &str) -> Pattern {
        PatternKind::DnsHost.parse(text).unwrap()
    }

    fn name(text: &str) -> Pattern {
        PatternKind::NamePrefix.parse(text).unwrap()
    }

    #[test]
    fn repository_patterns_parse_and_match() {
        let any = repo("*");
        let org = repo("alexrudy/*");
        let one = repo("alexrudy/bintainer");

        assert!(any.matches("x/y"));
        assert!(org.matches("alexrudy/anything"));
        assert!(!org.matches("other/anything"));
        assert!(one.matches("alexrudy/bintainer"));
        assert!(!one.matches("alexrudy/other"));
        assert!(!one.matches("Alexrudy/bintainer"), "case-sensitive");
    }

    #[test]
    fn a_name_which_is_not_valid_is_covered_by_nothing() {
        let any = repo("*");
        for bad in ["", "x", "x/", "/y", "a/b/c", "../x", "x/..", "a b/c"] {
            assert!(!any.matches(bad), "{bad:?}");
        }
        assert!(!host("*").matches("not a name"));
        assert!(!host("*").matches(""));
    }

    #[test]
    fn malformed_repository_patterns_are_refused() {
        for bad in [
            "",
            "org",
            "/repo",
            "org/",
            "a/b/c",
            "*/repo",
            "org/re*",
            "../x",
            "org/..",
            "a b/c",
            "org/repo*",
        ] {
            assert!(
                PatternKind::Repository.parse(bad).is_none(),
                "{bad:?} should fail"
            );
        }
    }

    #[test]
    fn patterns_round_trip_through_text() {
        for (kind, text) in [
            (PatternKind::Repository, "*"),
            (PatternKind::Repository, "alexrudy/*"),
            (PatternKind::Repository, "alexrudy/bintainer"),
            (PatternKind::DnsHost, "*.example.com"),
            (PatternKind::DnsHost, "stg.example.com"),
            (PatternKind::NamePrefix, "web-*"),
            (PatternKind::NamePrefix, "Pi Oven"),
        ] {
            assert_eq!(kind.parse(text).unwrap().to_string(), text);
        }
    }

    #[test]
    fn a_dns_wildcard_is_one_whole_label_in_lower_case() {
        let under = host("*.Example.com");
        assert_eq!(under.to_string(), "*.example.com");
        assert!(under.matches("stg.example.com"));
        assert!(under.matches("STG.Example.COM"));
        assert!(!under.matches("example.com"));
        assert!(!under.matches("a.stg.example.com"));
        assert!(host("web-1").matches("Web-1"));
        assert!(!host("web-1").matches("web-10"));

        for bad in [
            "",
            "example-*.com",
            "*.",
            "*example.com",
            "a..b",
            "-a",
            "a_b",
        ] {
            assert!(PatternKind::DnsHost.parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn prefix_patterns_match_whole_names_or_prefixes() {
        assert!(name("*").matches("anything"));
        assert!(name("web-*").matches("web-1"));
        assert!(!name("web-*").matches("db-web-1"));
        assert!(name("web-1").matches("web-1"));
        assert!(!name("web-1").matches("web-10"));
        assert!(!name("web-1").matches("Web-1"));
        assert!(name("Pi Oven").matches("Pi Oven"));

        for bad in ["", "*-web", "w*b", "web**", "a/b", "a=b"] {
            assert!(PatternKind::NamePrefix.parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn a_pattern_covers_what_it_includes() {
        let covers = |a: Pattern, b: Pattern| a.covers(&b);

        assert!(covers(repo("*"), repo("a/*")));
        assert!(covers(repo("a/*"), repo("a/b")));
        assert!(covers(repo("a/b"), repo("a/b")));
        assert!(!covers(repo("a/*"), repo("*")));
        assert!(!covers(repo("a/*"), repo("b/c")));
        assert!(!covers(repo("a/b"), repo("a/*")));

        assert!(covers(host("*"), host("*.example.com")));
        assert!(covers(host("*.example.com"), host("stg.example.com")));
        assert!(covers(host("*.example.com"), host("*.example.com")));
        assert!(!covers(host("*.example.com"), host("a.stg.example.com")));
        assert!(!covers(host("*.example.com"), host("*.stg.example.com")));
        assert!(!covers(host("stg.example.com"), host("*.example.com")));

        assert!(covers(name("*"), name("web-*")));
        assert!(covers(name("web-*"), name("web-1-*")));
        assert!(covers(name("web-*"), name("web-1")));
        assert!(!covers(name("web-1-*"), name("web-*")));
        assert!(!covers(name("web-*"), name("*")));
        assert!(!covers(name("web-1"), name("web-10")));

        assert!(!covers(repo("*"), host("*")), "kinds do not mix");
    }
}
