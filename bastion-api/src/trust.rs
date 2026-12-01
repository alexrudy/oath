//! Trusted issuers.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// The name of an external OIDC issuer that Bastion may be configured to trust: the `<name>`
/// of a `[trusted.issuers.<name>]` section, which says where the issuer is.
///
/// A publisher records this name, and it is part of the `sub` of the publisher's tokens, so it
/// is kept to lower-case letters, digits, `-` and `_`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TrustedIssuer(Cow<'static, str>);

impl TrustedIssuer {
    /// GitHub Actions, whose `iss` URL need not be configured.
    pub const GITHUB: Self = Self(Cow::Borrowed("github"));

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A string that cannot name a [`TrustedIssuer`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid issuer name {0:?}: use lower-case letters, digits, `-` and `_`")]
pub struct InvalidIssuerName(String);

impl TryFrom<String> for TrustedIssuer {
    type Error = InvalidIssuerName;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_".contains(c);
        if name.is_empty() || !name.chars().all(allowed) {
            return Err(InvalidIssuerName(name));
        }
        Ok(Self(Cow::Owned(name)))
    }
}

impl From<TrustedIssuer> for String {
    fn from(issuer: TrustedIssuer) -> Self {
        issuer.0.into_owned()
    }
}

impl FromStr for TrustedIssuer {
    type Err = InvalidIssuerName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s.to_owned())
    }
}

impl fmt::Display for TrustedIssuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuers_parse_from_any_safe_name() {
        assert_eq!(
            "github".parse::<TrustedIssuer>().unwrap(),
            TrustedIssuer::GITHUB
        );
        for name in ["gitlab", "my-ci_2"] {
            assert_eq!(name.parse::<TrustedIssuer>().unwrap().as_str(), name);
        }
        // A `:` would be read as the end of the name in a token's `sub`.
        for bad in ["", "GitHub", "github ", "a:b", "a.b", "a/b"] {
            assert!(bad.parse::<TrustedIssuer>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn issuers_serialize_by_name() {
        assert_eq!(
            serde_json::to_string(&TrustedIssuer::GITHUB).unwrap(),
            r#""github""#
        );
        assert_eq!(
            serde_json::from_str::<TrustedIssuer>(r#""other""#)
                .unwrap()
                .as_str(),
            "other"
        );
        assert!(serde_json::from_str::<TrustedIssuer>(r#""not a name""#).is_err());
    }
}
