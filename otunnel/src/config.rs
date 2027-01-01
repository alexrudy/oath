use std::{collections::BTreeMap, path::Path, time::Duration};

use config::ConfigError;
use hyperdriver::client::conn::transport::tcp::TcpTransportConfig;
use oath::server::{OAuth2RouterConfig, ProviderId};
use otool::config::{OAuthProviderConfig, ProvidersConfig, ServerConfig, SessionsConfig};
use serde::{Deserialize, Serialize};
use service_config::Loaded;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub oath: OAuth2RouterConfig,

    /// The provider mounted at `/auth/login`.
    #[serde(default)]
    pub provider: Option<OAuthProviderConfig>,

    /// Other providers by ID, each mounted at `/auth/<id>/login`.
    #[serde(default)]
    pub providers: BTreeMap<ProviderId, OAuthProviderConfig>,

    /// Which of `providers` serves `/auth/login`.
    #[serde(default)]
    pub default_provider: Option<ProviderId>,

    #[serde(skip, default)]
    pub tcp: TcpTransportConfig,

    #[serde(default)]
    pub sessions: SessionsConfig,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    /// Console and file logging.
    #[serde(default)]
    pub tracing: otool::telemetry::TracingConfig,
}

impl Config {
    /// Load configuration from an optional file, overridden by
    /// `OTUNNEL_*` environment variables (see [`otool::config::env_source`]).
    pub fn load(path: Option<&Path>) -> Result<Loaded<Self>, ConfigError> {
        otool::config::load("OTUNNEL", path)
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

#[derive(Debug, Clone, Serialize, Deserialize)]
// An unknown key is an error, so that a misspelled `required_role` can't let everyone in.
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    /// The role in Bastion which an account needs to reach the upstream. Without one, anyone
    /// who is signed in may.
    pub required_role: Option<String>,

    /// How long to keep Bastion's answer about a person's roles, such as `60s`. Without it,
    /// Bastion is asked on every request.
    #[serde(with = "jiff::fmt::serde::unsigned_duration::friendly::compact::optional")]
    pub role_cache: Option<Duration>,

    /// Whether HTTP upgrades, such as WebSockets, are passed through to the upstream. When
    /// false, an upgrade request is forwarded without its `Upgrade` header, so the upstream
    /// can't switch protocols. Default: true.
    pub allow_upgrades: bool,

    /// The header which tells the upstream who is signed in, by the `sub` from their provider.
    #[serde(default)]
    pub identity_header: Option<String>,

    /// The header which tells the upstream the ID of the provider the person signed in with. A
    /// `sub` is only unique within one provider.
    #[serde(default)]
    pub provider_header: Option<String>,

    /// The header which tells the upstream the person's display name, as percent-encoded UTF-8.
    /// It is not sent for someone whose name isn't known.
    #[serde(default)]
    pub name_header: Option<String>,

    #[serde(default)]
    pub forwarded_header: bool,

    #[serde(default)]
    pub x_forwarded_for: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            required_role: None,
            role_cache: None,
            allow_upgrades: true,
            identity_header: None,
            provider_header: None,
            name_header: None,
            forwarded_header: false,
            x_forwarded_for: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A provider's own settings are reported too, not only those at the top.
    #[test]
    fn unknown_settings_are_named() {
        let settings = config::Config::builder()
            .add_source(config::File::from_str(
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
                config::FileFormat::Toml,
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

    const SESSION_KEY: &str =
        "TEhlfrAGb3U1RoQ2zL8xaFOnHJ/Eg4Uf8ASXCUNi50tYW2nXG2Ud3cR+L7XQSwPkgn4Or1nYtwccNSYFwZubfQ";

    /// The config is logged at startup with `{:?}`; secrets must not appear.
    #[test]
    fn debug_output_redacts_secrets() {
        let config: Config = config::Config::builder()
            .add_source(config::File::from_str(
                &format!(
                    r#"
                [provider]
                client_id = "otunnel"
                client_secret = "root-client-secret"
                provider_name = "Bastion"
                [provider.endpoints]
                issuer = "https://idp.example.com"

                [providers.google]
                client_id = "g"
                client_secret = "google-client-secret"
                provider_name = "Google"
                [providers.google.endpoints]
                issuer = "https://accounts.google.com"

                [sessions]
                key = "{SESSION_KEY}"
                "#
                ),
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();

        let debug = format!("{config:?}");
        for secret in ["root-client-secret", "google-client-secret", SESSION_KEY] {
            assert!(!debug.contains(secret), "{secret} leaked: {debug}");
        }
        assert!(debug.contains("otunnel"), "non-secret fields still shown");
    }

    /// Ignoring it would let in everyone who can sign in.
    #[test]
    fn a_misspelled_required_role_is_an_error() {
        let load = |key: &str| {
            let vars = [(key.to_owned(), "reader".to_owned())]
                .into_iter()
                .collect();
            config::Config::builder()
                .add_source(otool::config::env_source("OTUNNEL").source(Some(vars)))
                .build()
                .unwrap()
                .try_deserialize::<Config>()
        };
        let config = load("OTUNNEL_PROXY__REQUIRED_ROLE").unwrap();
        assert_eq!(config.proxy.required_role.as_deref(), Some("reader"));

        assert_eq!(config.proxy.role_cache, None);

        let error = load("OTUNNEL_PROXY__REQUIRE_ROLE").unwrap_err();
        assert!(error.to_string().contains("require_role"), "{error}");
    }

    /// WebSockets work unless they are turned off.
    #[test]
    fn upgrades_are_allowed_by_default() {
        let from_file = |toml: &str| -> Config {
            config::Config::builder()
                .add_source(config::File::from_str(toml, config::FileFormat::Toml))
                .build()
                .unwrap()
                .try_deserialize()
                .unwrap()
        };
        assert!(from_file("").proxy.allow_upgrades);
        assert!(
            from_file("[proxy]\nrole_cache = \"60s\"")
                .proxy
                .allow_upgrades
        );

        let vars = [(
            "OTUNNEL_PROXY__ALLOW_UPGRADES".to_owned(),
            "false".to_owned(),
        )]
        .into_iter()
        .collect();
        let config: Config = config::Config::builder()
            .add_source(otool::config::env_source("OTUNNEL").source(Some(vars)))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert!(!config.proxy.allow_upgrades);
    }

    #[test]
    fn multi_provider_config_from_env_only() {
        let vars = [
            ("OTUNNEL_PROVIDER__CLIENT_ID", "42"),
            ("OTUNNEL_PROVIDER__PROVIDER_NAME", "Bastion"),
            (
                "OTUNNEL_PROVIDER__EXTERNAL_ORIGIN",
                "https://tunnel.example.com",
            ),
            (
                "OTUNNEL_PROVIDER__ENDPOINTS__ISSUER",
                "https://idp.example.com",
            ),
            ("OTUNNEL_PROVIDERS__GOOGLE__CLIENT_ID", "g"),
            ("OTUNNEL_PROVIDERS__GOOGLE__PROVIDER_NAME", "Google"),
            (
                "OTUNNEL_PROVIDERS__GOOGLE__EXTERNAL_ORIGIN",
                "https://tunnel.example.com",
            ),
            ("OTUNNEL_PROVIDERS__GOOGLE__SKIP_ISSUER_VALIDATION", "true"),
            (
                "OTUNNEL_PROVIDERS__GOOGLE__ENDPOINTS__ISSUER",
                "https://accounts.google.com",
            ),
            ("OTUNNEL_SERVER__BIND_ADDR", "127.0.0.1:3030"),
            ("OTUNNEL_PROXY__ROLE_CACHE", "60s"),
            ("OTUNNEL_SESSIONS__KEY", SESSION_KEY),
        ];
        let config: Config = config::Config::builder()
            .add_source(
                otool::config::env_source("OTUNNEL").source(Some(
                    vars.iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                )),
            )
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();

        let root = config.provider.as_ref().unwrap();
        assert_eq!(root.client_id, "42");
        let google = &config.providers[&"google".parse().unwrap()];
        assert!(google.skip_issuer_validation);
        assert_eq!(config.server.bind_addr.to_string(), "127.0.0.1:3030");
        assert_eq!(config.proxy.role_cache, Some(Duration::from_secs(60)));
        assert!(config.providers_config().validate().is_ok());
    }
}
