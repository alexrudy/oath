//! Which external OIDC issuers are trusted, and how.

use std::{collections::HashMap, time::Duration};

use serde::{Deserialize, Serialize};

pub use bastion_web::config::ClientTokensConfig;

use crate::models::TrustedIssuer;
use crate::oauth::trust::ExpectedParameters;

/// How Bastion trusts one external OIDC issuer.
///
/// The section is named by the [`TrustedIssuer`]. The issuer's signing keys are found by OIDC discovery (`{iss}/.well-known/openid-configuration`),
/// so nothing more need be configured; `jwks_uri` overrides that for an issuer
/// which does not publish a discovery document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedIssuerConfig {
    /// The issuer's URL: exactly the `iss` its tokens carry. Required, except for `github`.
    #[serde(default)]
    pub iss: Option<String>,

    /// Expected claims for the trusted issuer.
    #[serde(default)]
    pub claims: ExpectedParameters,

    /// Claims of the issuer's tokens to copy into the tokens Bastion mints for
    /// its publishers, by name. A claim the token lacks is skipped. These may
    /// not be claims Bastion sets itself (`sub`, `aud`, `scope` and so on).
    #[serde(default)]
    pub forward_claims: Vec<String>,

    /// The JWKS URI for the trusted issuer, instead of the one its discovery
    /// document names.
    #[serde(default)]
    pub jwks_uri: Option<String>,

    /// How often the issuer's keys are fetched again. Keys are also fetched
    /// early when a token is signed by a key Bastion does not know, so this
    /// only bounds how long a withdrawn key stays trusted.
    #[serde(default = "default_jwks_refresh", with = "humantime_serde")]
    pub refresh: Duration,
}

fn default_jwks_refresh() -> Duration {
    Duration::from_hours(1)
}

impl Default for TrustedIssuerConfig {
    fn default() -> Self {
        Self {
            iss: None,
            claims: ExpectedParameters::default(),
            forward_claims: Vec::new(),
            jwks_uri: None,
            refresh: default_jwks_refresh(),
        }
    }
}

/// The `iss` of GitHub Actions tokens.
pub const GITHUB_ISS: &str = "https://token.actions.githubusercontent.com";

impl TrustedIssuerConfig {
    /// The `iss` URL of `issuer`, whose configuration this is: as configured, or the
    /// well-known one.
    pub fn iss_for(&self, issuer: &TrustedIssuer) -> Option<&str> {
        self.iss
            .as_deref()
            .or_else(|| (*issuer == TrustedIssuer::GITHUB).then_some(GITHUB_ISS))
    }
}

/// The `trusted` section of the configuration: which external issuers' tokens may be exchanged.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TrustedPublishingConfig {
    /// Map of trusted issuers to their configuration.
    pub issuers: HashMap<TrustedIssuer, TrustedIssuerConfig>,
}
