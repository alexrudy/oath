//! ott's configuration: the shared `otool` shape, loaded from an optional
//! TOML file and `OTT_*` environment variables (see
//! [`otool::config::load`]).
//!
//! Providers are `[provider]` (mounted at `/auth/login`) and
//! `[providers.<id>]` (mounted at `/auth/<id>/login`). Each provider's
//! `external_origin` is the public origin its redirect URI lives under.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;

use oath::server::OAuth2RouterConfig;
use otool::config::{ProvidersConfig, ServerConfig, SessionsConfig};
use otool::telemetry::TracingConfig;
use serde::{Deserialize, Serialize};

/// Resolved runtime configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Router settings: scopes, route prefix, cookie names and flags.
    pub oath: OAuth2RouterConfig,

    /// `[provider]`, `[providers.<id>]`, and `default_provider`.
    #[serde(flatten)]
    pub providers: ProvidersConfig,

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
            providers: ProvidersConfig::default(),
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
    pub fn load(path: Option<&Path>) -> Result<Self, ::config::ConfigError> {
        otool::config::load("OTT", path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(config.providers.provider.as_ref().unwrap().client_id, "42");
        assert!(
            config
                .providers
                .providers
                .contains_key(&"google".parse().unwrap())
        );
        assert_eq!(config.server.bind_addr.to_string(), "127.0.0.1:4000");
        assert!(!config.oath.secure_cookies);
        assert!(config.providers.validate().is_ok());
    }
}
