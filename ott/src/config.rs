//! ott's configuration: the shared `otool` shape, loaded from an optional
//! TOML file and `OTT_*` environment variables (see
//! [`otool::config::load`]).
//!
//! Providers are `[provider]` (mounted at `/auth/login`) and
//! `[providers.<id>]` (mounted at `/auth/<id>/login`). Each provider's
//! `external_origin` is the public origin its redirect URI lives under.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;

use oath::server::{OAuth2RouterConfig, ProviderId};
use otool::config::{OAuthProviderConfig, ProvidersConfig, ServerConfig, SessionsConfig};
use otool::telemetry::TracingConfig;
use serde::{Deserialize, Serialize};
use service_config::Loaded;

/// Resolved runtime configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Router settings: scopes, route prefix, cookie names and flags.
    pub oath: OAuth2RouterConfig,

    /// The provider mounted at `/auth/login`.
    pub provider: Option<OAuthProviderConfig>,

    /// Other providers by ID, each mounted at `/auth/<id>/login`.
    pub providers: BTreeMap<ProviderId, OAuthProviderConfig>,

    /// Which of `providers` serves `/auth/login`.
    pub default_provider: Option<ProviderId>,

    /// Cookie key, session lifetime, and where sessions are stored.
    pub sessions: SessionsConfig,

    /// Where the HTTP listener binds.
    pub server: ServerConfig,

    /// Console and file logging.
    pub tracing: TracingConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            oath: OAuth2RouterConfig::default(),
            provider: None,
            providers: BTreeMap::new(),
            default_provider: None,
            sessions: SessionsConfig::default(),
            server: ServerConfig {
                bind_addr: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 3000),
            },
            tracing: TracingConfig::with_filter("info,ott=debug,tower_http=info"),
        }
    }
}

impl Config {
    /// Load configuration from an optional file, overridden by `OTT_*`
    /// environment variables.
    pub fn load(path: Option<&Path>) -> Result<Loaded<Self>, ::config::ConfigError> {
        otool::config::load("OTT", path)
    }

    /// The providers people sign in with.
    pub fn providers_config(&self) -> ProvidersConfig {
        ProvidersConfig {
            provider: self.provider.clone(),
            providers: self.providers.clone(),
            default_provider: self.default_provider.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A provider's own settings are reported too, not only those at the top.
    #[test]
    fn unknown_settings_are_named() {
        let settings = ::config::Config::builder()
            .add_source(::config::File::from_str(
                r#"
                default_provder = "google"
                [providers.google]
                client_id = "g"
                provider_name = "Google"
                skip_isuer_validation = true
                [providers.google.endpoints]
                issuer = "https://accounts.google.com"
                [server]
                bind_adr = "127.0.0.1:80"
                "#,
                ::config::FileFormat::Toml,
            ))
            .build()
            .unwrap();
        let loaded: Loaded<Config> = service_config::deserialize(settings).unwrap();

        assert_eq!(loaded.config.providers.len(), 1);
        let mut unknown: Vec<_> = loaded.unknown.iter().collect();
        unknown.sort_unstable();
        assert_eq!(
            unknown,
            [
                "default_provder",
                "providers.google.skip_isuer_validation",
                "server.bind_adr"
            ]
        );
    }

    fn from_env(vars: &[(&str, &str)]) -> Config {
        ::config::Config::builder()
            .add_source(
                otool::config::env_source("OTT").source(Some(
                    vars.iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                )),
            )
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap()
    }

    #[test]
    fn defaults_bind_to_port_3000() {
        let config = from_env(&[]);
        assert_eq!(config.server.bind_addr.to_string(), "127.0.0.1:3000");
    }

    #[test]
    fn providers_and_server_from_env() {
        let config = from_env(&[
            ("OTT_PROVIDER__CLIENT_ID", "42"),
            ("OTT_PROVIDER__PROVIDER_NAME", "Idp"),
            ("OTT_PROVIDER__ENDPOINTS__ISSUER", "https://idp.example.com"),
            ("OTT_PROVIDERS__GOOGLE__CLIENT_ID", "g"),
            ("OTT_PROVIDERS__GOOGLE__PROVIDER_NAME", "Google"),
            (
                "OTT_PROVIDERS__GOOGLE__ENDPOINTS__ISSUER",
                "https://accounts.google.com",
            ),
            ("OTT_SERVER__BIND_ADDR", "127.0.0.1:4000"),
            ("OTT_OATH__SECURE_COOKIES", "false"),
        ]);
        assert_eq!(config.provider.as_ref().unwrap().client_id, "42");
        assert!(config.providers.contains_key(&"google".parse().unwrap()));
        assert_eq!(config.server.bind_addr.to_string(), "127.0.0.1:4000");
        assert!(!config.oath.secure_cookies);
        assert!(config.providers_config().validate().is_ok());
    }
}
