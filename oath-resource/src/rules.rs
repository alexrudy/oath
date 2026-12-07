//! Matching the claims of a token which is not about a person, such as a CI job's.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Claims that, with `repository`, may pin a rule. A rule that names only the repository would
/// admit any branch or pull-request workflow in it.
const PINNING_CLAIMS: [&str; 3] = ["ref", "environment", "job_workflow_ref"];

/// A rule would admit more than it was clearly meant to.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClaimMatchError {
    /// It names no claims.
    #[error("a rule must match at least one claim")]
    Empty,
    /// A name or value is empty, or has a `*`.
    #[error("rule claims match exactly; empty values and `*` are not allowed")]
    Inexact,
    /// It does not narrow a repository to a branch, environment or workflow.
    #[error(
        "a rule must match `repository` and at least one of `ref`, `environment` or \
         `job_workflow_ref`, or any workflow on any branch of the repository could use it"
    )]
    Unpinned,
}

/// Claims which a token must have, each with exactly this value. No wildcards.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClaimMatch(BTreeMap<String, String>);

impl<K: Into<String>, V: Into<String>> FromIterator<(K, V)> for ClaimMatch {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(claims: I) -> Self {
        Self(
            claims
                .into_iter()
                .map(|(name, value)| (name.into(), value.into()))
                .collect(),
        )
    }
}

impl ClaimMatch {
    /// The claims, by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    /// Check that every claim is exact, and that there is at least one.
    pub fn validate(&self) -> Result<(), ClaimMatchError> {
        if self.0.is_empty() {
            return Err(ClaimMatchError::Empty);
        }
        let inexact = |(name, value): (&String, &String)| {
            name.is_empty() || value.is_empty() || value.contains('*')
        };
        if self.0.iter().any(inexact) {
            return Err(ClaimMatchError::Inexact);
        }
        Ok(())
    }

    /// As [`validate`](Self::validate), and require what a CI job's token needs to be told
    /// from others of its platform: `repository`, narrowed by a `ref`, `environment` or
    /// `job_workflow_ref`. These are GitHub Actions' names.
    pub fn validate_pinned(&self) -> Result<(), ClaimMatchError> {
        self.validate()?;
        if !self.0.contains_key("repository")
            || !PINNING_CLAIMS.iter().any(|c| self.0.contains_key(*c))
        {
            return Err(ClaimMatchError::Unpinned);
        }
        Ok(())
    }

    /// Whether a token with `claims` matches, looking for each claim under `prefix`. A rule
    /// with no claims matches nothing.
    ///
    /// The prefix is for a provider which copies another platform's claims into its own tokens:
    /// Bastion forwards them as `fwd:repository`, `fwd:ref`. With a prefix, only the prefixed
    /// names are read, so a token's plain claims, which a job may be able to influence, are
    /// never mistaken for the forwarded ones.
    pub fn matches(&self, claims: &Map<String, Value>, prefix: &str) -> bool {
        !self.0.is_empty()
            && self.0.iter().all(|(name, want)| {
                let name = format!("{prefix}{name}");
                claims.get(&name).and_then(Value::as_str) == Some(want)
            })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn claims(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn every_claim_must_match_exactly_under_the_prefix() {
        let rule: ClaimMatch = [("repository", "me/app"), ("ref", "refs/heads/main")]
            .into_iter()
            .collect();
        let plain = claims(json!({ "repository": "me/app", "ref": "refs/heads/main" }));
        let forwarded = claims(json!({ "fwd:repository": "me/app", "fwd:ref": "refs/heads/main" }));

        assert!(rule.matches(&plain, ""));
        assert!(rule.matches(&forwarded, "fwd:"));
        assert!(!rule.matches(&plain, "fwd:"), "plain is not forwarded");
        assert!(!rule.matches(&forwarded, ""));
        let other = claims(json!({ "repository": "me/app", "ref": "refs/heads/other" }));
        assert!(!rule.matches(&other, ""));
        let missing = claims(json!({ "repository": "me/app" }));
        assert!(!rule.matches(&missing, ""));
        let not_text = claims(json!({ "repository": "me/app", "ref": ["refs/heads/main"] }));
        assert!(!rule.matches(&not_text, ""));

        assert!(!ClaimMatch::default().matches(&plain, ""));
    }

    #[test]
    fn rules_which_admit_too_much_are_refused() {
        let rule = |claims: &[(&str, &str)]| -> ClaimMatch { claims.iter().copied().collect() };

        assert_eq!(rule(&[]).validate(), Err(ClaimMatchError::Empty));
        assert_eq!(
            rule(&[("sub", "*")]).validate(),
            Err(ClaimMatchError::Inexact)
        );
        assert_eq!(
            rule(&[("sub", "")]).validate(),
            Err(ClaimMatchError::Inexact)
        );
        assert_eq!(rule(&[("sub", "x")]).validate(), Ok(()));
        assert_eq!(
            rule(&[("repository", "me/app")]).validate_pinned(),
            Err(ClaimMatchError::Unpinned)
        );
        assert_eq!(
            rule(&[("ref", "refs/heads/main")]).validate_pinned(),
            Err(ClaimMatchError::Unpinned)
        );
        assert_eq!(
            rule(&[("repository", "me/app"), ("environment", "prod")]).validate_pinned(),
            Ok(())
        );
    }
}
