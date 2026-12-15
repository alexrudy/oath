//! The ceiling on a client's trusted publishers: what the people who manage a client may
//! configure for it. See `bastion/reference/CLIENT_PUBLISHERS.md`.

use std::collections::BTreeMap;

use oath_types::ScopeSet;
use serde::{Deserialize, Serialize};

use crate::trust::TrustedIssuer;

/// A claim every publisher of a client must require, and how much of its value is fixed.
///
/// A publisher that requires `repository` to be anything at all trusts every repository on
/// GitHub, so a bound that is only a key is not enough on its own: see
/// [`PublisherCeiling::validate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ClaimBound {
    /// The claim's name.
    pub key: String,

    /// What the value the publisher requires must begin with. Empty if any value will do.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,
}

/// What the managers of a client may configure for its trusted publishers. An administrator,
/// or a registrar that may manage publishers, sets it. A client with none can have its
/// publishers managed by them only in the sense of nothing: they may do nothing.
///
/// It is checked when a manager writes, so lowering it leaves publishers above it, which are
/// flagged but keep working.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PublisherCeiling {
    /// The issuers a publisher may use. Never empty.
    #[cfg_attr(feature = "utoipa", schema(value_type = Vec<String>))]
    pub issuers: Vec<TrustedIssuer>,

    /// Claims every publisher must require, each with its value bounded to a prefix. At least
    /// one must have a prefix, or a publisher could trust anyone the issuer signs for.
    pub claims: Vec<ClaimBound>,

    /// The longest lifetime of a minted token, in seconds.
    pub max_lifetime: u64,

    /// The scopes a publisher may carry, separated by spaces. Never reserved.
    #[serde(default, skip_serializing_if = "ScopeSet::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub scopes: ScopeSet,
}

impl PublisherCeiling {
    /// Refuse a ceiling that could not do its job: one that allows no issuer, bounds no
    /// claim's value, or allows no lifetime. It does not know which issuers the server trusts
    /// or which scopes are reserved: the server checks those.
    pub fn validate(&self) -> Result<(), String> {
        if self.issuers.is_empty() {
            return Err("a ceiling needs at least one issuer".into());
        }
        for (index, issuer) in self.issuers.iter().enumerate() {
            if self.issuers[..index].contains(issuer) {
                return Err(format!("issuer {issuer} is listed twice"));
            }
        }
        if self.max_lifetime == 0 {
            return Err("max_lifetime must be more than zero seconds".into());
        }
        for (index, bound) in self.claims.iter().enumerate() {
            if bound.key.is_empty() {
                return Err("a claim bound needs a claim name".into());
            }
            if self.claims[..index].iter().any(|b| b.key == bound.key) {
                return Err(format!("claim {:?} is bounded twice", bound.key));
            }
        }
        if !self.claims.iter().any(|bound| !bound.prefix.is_empty()) {
            return Err(
                "a ceiling needs at least one claim whose value begins with a prefix, or its \
                 publishers could trust anyone the issuer signs for"
                    .into(),
            );
        }
        Ok(())
    }

    /// What a publisher with these settings does that the ceiling does not allow, in words for
    /// a person, or `None` if it is within it.
    pub fn violation(
        &self,
        issuer: &TrustedIssuer,
        claims: &BTreeMap<String, String>,
        scopes: &ScopeSet,
        lifetime_secs: u64,
    ) -> Option<String> {
        if !self.issuers.contains(issuer) {
            return Some(format!("issuer {issuer} is not allowed"));
        }
        for bound in &self.claims {
            match claims.get(&bound.key) {
                None => return Some(format!("it does not require the claim {:?}", bound.key)),
                Some(value) if !value.starts_with(&bound.prefix) => {
                    return Some(format!(
                        "claim {:?} must begin with {:?}, and {value:?} does not",
                        bound.key, bound.prefix
                    ));
                }
                Some(_) => {}
            }
        }
        if let Some(scope) = scopes.iter().find(|scope| !self.scopes.has(scope)) {
            return Some(format!("scope {scope} is not allowed"));
        }
        if lifetime_secs > self.max_lifetime {
            return Some(format!(
                "a lifetime of {lifetime_secs} seconds is more than the {} allowed",
                self.max_lifetime
            ));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ceiling() -> PublisherCeiling {
        PublisherCeiling {
            issuers: vec![TrustedIssuer::GITHUB],
            claims: vec![ClaimBound {
                key: "repository".into(),
                prefix: "acme/".into(),
            }],
            max_lifetime: 600,
            scopes: "publish".parse().unwrap(),
        }
    }

    fn claims(repository: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("repository".to_owned(), repository.to_owned())])
    }

    fn check(c: &PublisherCeiling, claims: &BTreeMap<String, String>) -> Option<String> {
        c.violation(
            &TrustedIssuer::GITHUB,
            claims,
            &"publish".parse().unwrap(),
            300,
        )
    }

    #[test]
    fn a_publisher_within_the_ceiling_has_no_violation() {
        assert_eq!(check(&ceiling(), &claims("acme/widgets")), None);
    }

    #[test]
    fn each_limit_is_enforced() {
        let c = ceiling();
        let ok = claims("acme/widgets");
        let github = TrustedIssuer::GITHUB;
        let publish: ScopeSet = "publish".parse().unwrap();

        let other: TrustedIssuer = "my-gitlab".parse().unwrap();
        assert!(c.violation(&other, &ok, &publish, 300).is_some());
        assert!(check(&c, &claims("evil/widgets")).is_some());
        assert!(check(&c, &BTreeMap::new()).is_some(), "a missing claim");
        let admin: ScopeSet = "publish admin".parse().unwrap();
        assert!(c.violation(&github, &ok, &admin, 300).is_some());
        assert!(c.violation(&github, &ok, &publish, 601).is_some());
        assert_eq!(c.violation(&github, &ok, &publish, 600), None);
    }

    #[test]
    fn a_prefix_must_match_from_the_start() {
        assert!(check(&ceiling(), &claims("evil/acme/widgets")).is_some());
    }

    #[test]
    fn a_ceiling_that_could_not_do_its_job_is_refused() {
        assert_eq!(ceiling().validate(), Ok(()));

        let mut c = ceiling();
        c.issuers.clear();
        assert!(c.validate().is_err());

        let mut c = ceiling();
        c.issuers.push(TrustedIssuer::GITHUB);
        assert!(c.validate().is_err());

        let mut c = ceiling();
        c.max_lifetime = 0;
        assert!(c.validate().is_err());

        let mut c = ceiling();
        c.claims[0].prefix.clear();
        assert!(c.validate().is_err(), "no claim is pinned");

        let mut c = ceiling();
        c.claims.clear();
        assert!(c.validate().is_err());

        let mut c = ceiling();
        c.claims.push(c.claims[0].clone());
        assert!(c.validate().is_err());
    }

    #[test]
    fn it_reads_and_writes_the_wire_form() {
        let wire = serde_json::json!({
            "issuers": ["github"],
            "claims": [{"key": "repository", "prefix": "acme/"}],
            "max_lifetime": 600,
            "scopes": "publish",
        });
        let c: PublisherCeiling = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(c, ceiling());
        assert_eq!(serde_json::to_value(&c).unwrap(), wire);
    }
}
