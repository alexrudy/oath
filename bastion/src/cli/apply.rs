//! `bastion apply`: make the clients a declaration file describes, as a registrar.
//!
//! This talks to a Bastion server over HTTP and opens neither its database nor its
//! configuration, so a service's host can run it with nothing but a registrar credential.

use std::path::PathBuf;

use bastion_api::Declaration;
use bastion_api::client::{self, Client, SecretPolicy, TokenSource};
use clap::{Args, ValueEnum};
use http::Uri;
use secret::Secret;

use crate::error::{Error, Result};

/// The arguments of `bastion apply`.
#[derive(Debug, Args)]
pub struct ApplyCommand {
    /// The declaration, in TOML or JSON by its extension
    #[arg(value_name = "FILE")]
    file: PathBuf,

    /// The Bastion to ask, such as `https://bastion.example.com`
    #[arg(long, env = "BASTION_URL", value_parser = server_url)]
    url: Uri,

    /// A file holding the registrar's credential
    #[arg(long, value_name = "FILE", env = "BASTION_REGISTRAR_TOKEN_FILE")]
    token_file: Option<PathBuf>,

    /// The registrar's credential itself. Prefer a file: arguments can be seen by other users
    #[arg(long, env = "BASTION_REGISTRAR_TOKEN", hide_env_values = true)]
    token: Option<String>,

    /// A file holding a registrar key, in place of a credential. `bastion registrars keygen`
    /// makes one
    #[arg(long, value_name = "FILE", env = "BASTION_REGISTRAR_KEY_FILE")]
    key_file: Option<PathBuf>,

    /// The issuer of the Bastion at `--url`, which the key's tokens are for, if it is not
    /// `--url` itself
    #[arg(long, env = "BASTION_ISSUER")]
    issuer: Option<String>,

    /// The namespace to act in, if the declaration does not say
    #[arg(long, env = "BASTION_NAMESPACE")]
    namespace: Option<String>,

    /// What to do about the secret of a confidential client which exists
    #[arg(long, value_enum, default_value_t = Secrets::Keep)]
    secrets: Secrets,

    /// Make every check and change nothing
    #[arg(long)]
    dry_run: bool,
}

/// What `--secrets` may be.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum Secrets {
    /// Leave it, and warn if its file is missing
    Keep,
    /// Make a new secret if its file is missing, and write it there
    ReplaceMissing,
    /// Make a new secret for every secret file the declaration names, and write it there. The
    /// old secret stops working at once
    Rotate,
}

impl From<Secrets> for SecretPolicy {
    fn from(secrets: Secrets) -> Self {
        match secrets {
            Secrets::Keep => Self::Keep,
            Secrets::ReplaceMissing => Self::ReplaceMissing,
            Secrets::Rotate => Self::Rotate,
        }
    }
}

impl ApplyCommand {
    /// Execute the apply command. Exits with status 1, after saying what happened, if any
    /// client could not be made as declared.
    pub async fn execute(self) -> Result<()> {
        let declaration = self.read()?;
        let namespace = declaration
            .namespace(self.namespace.as_deref())
            .map_err(Error::invalid_request)?;
        declaration
            .validate(&namespace)
            .map_err(Error::invalid_request)?;

        let token = self.credential()?;
        let transport = hyperdriver::Client::build_tcp_http().build_service();
        let client = Client::new(transport, self.url.clone(), token)
            .in_namespace(namespace)
            .secrets(self.secrets.into())
            .dry_run(self.dry_run);
        let report = client.apply(&declaration).await;

        print!("{report}");
        let unreachable = report
            .clients
            .iter()
            .flat_map(|client| {
                client
                    .error
                    .iter()
                    .chain(client.publisher_errors.iter().map(|(_, error)| error))
            })
            .any(|error| matches!(error, client::Error::Transport(_)));
        if unreachable {
            eprintln!(
                "could not talk to the server at {}: check --url (or BASTION_URL)",
                self.url
            );
        }
        if !report.is_ok() {
            std::process::exit(1);
        }
        Ok(())
    }

    /// What to authenticate with: a credential, or a key which signs for itself.
    fn credential(&self) -> Result<TokenSource> {
        match (&self.token_file, &self.token, &self.key_file) {
            (Some(path), None, None) => Ok(TokenSource::file(path)),
            (None, Some(token), None) => Ok(TokenSource::Fixed(Secret::from(token.clone()))),
            (None, None, Some(path)) => {
                let issuer = self.issuer.clone().unwrap_or_else(|| self.url.to_string());
                TokenSource::key_file(path, issuer).map_err(|error| {
                    let cause = std::error::Error::source(&error)
                        .map_or_else(String::new, |cause| format!(": {cause}"));
                    Error::invalid_request(format!("{error}{cause}"))
                })
            }
            (None, None, None) => Err(Error::invalid_request(
                "no credential: use --key-file or --token-file, or BASTION_REGISTRAR_KEY_FILE \
                 or BASTION_REGISTRAR_TOKEN_FILE",
            )),
            _ => Err(Error::invalid_request(
                "give one of --key-file, --token-file and --token (they are also read from \
                 BASTION_REGISTRAR_KEY_FILE, BASTION_REGISTRAR_TOKEN_FILE and \
                 BASTION_REGISTRAR_TOKEN)",
            )),
        }
    }

    fn read(&self) -> Result<Declaration> {
        let text = std::fs::read_to_string(&self.file).map_err(|error| {
            Error::invalid_request(format!("reading {}: {error}", self.file.display()))
        })?;
        parse(&self.file, &text)
    }
}

/// Parse `--url`: an `http` or `https` URL with a host.
fn server_url(value: &str) -> std::result::Result<Uri, String> {
    const EXAMPLE: &str = "such as https://bastion.example.com";
    if value.is_empty() {
        return Err(format!("it is empty: give a URL {EXAMPLE}"));
    }
    if !value.contains("://") {
        return Err(format!(
            "a scheme is required, use https:// or http://, {EXAMPLE}"
        ));
    }
    let url: Uri = value
        .parse()
        .map_err(|error| format!("it is not a URL ({error}): give one {EXAMPLE}"))?;
    if !matches!(url.scheme_str(), Some("http" | "https")) {
        return Err(format!("the scheme must be https or http, {EXAMPLE}"));
    }
    if url.host().is_none_or(str::is_empty) {
        return Err(format!("it has no host: give a URL {EXAMPLE}"));
    }
    if url.query().is_some() {
        return Err(format!("it cannot have a query: give a URL {EXAMPLE}"));
    }
    Ok(url)
}

/// Read a declaration, as TOML or JSON by the extension of the file it came from.
fn parse(path: &std::path::Path, text: &str) -> Result<Declaration> {
    let failed = |error: &dyn std::fmt::Display| {
        Error::invalid_request(format!(
            "{} is not a valid declaration: {error}",
            path.display()
        ))
    };
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("toml") => toml::from_str(text).map_err(|error| failed(&error)),
        Some("json") => serde_json::from_str(text).map_err(|error| failed(&error)),
        _ => Err(Error::invalid_request(format!(
            "{}: a declaration is a .toml or .json file",
            path.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    const TOML: &str = r#"
namespace = "prd.bintainer"

[[clients]]
id = "prd.bintainer.ci"
name = "Bintainer CI"
domains = ["ci.example.com"]
confidential = true
secret_file = "/run/bintainer/ci-secret"
service_scopes = "publish:library"

[clients.publisher_ceiling]
issuers = ["github"]
claims = [{ key = "repository", prefix = "me/" }]
max_lifetime = 900
scopes = "publish:library"

[[clients.publishers]]
issuer = "github"
claims = [{ key = "repository", value = "me/bintainer" }]
scope = "publish:library"
lifetime = 600
"#;

    #[test]
    fn toml_and_json_say_the_same_thing() {
        let from_toml = parse(Path::new("app.toml"), TOML).unwrap();
        let json = serde_json::to_string(&from_toml).unwrap();
        let from_json = parse(Path::new("app.json"), &json).unwrap();
        assert_eq!(from_toml, from_json);
        assert_eq!(from_toml.clients[0].publishers.len(), 1);
        assert!(from_toml.clients[0].publisher_ceiling.is_some());
        from_toml.validate("prd.bintainer").unwrap();
    }

    #[test]
    fn the_url_needs_an_http_scheme_and_a_host() {
        for url in ["http://127.0.0.1:3000", "https://bastion.example.com/base/"] {
            assert!(server_url(url).is_ok(), "{url}");
        }
        for url in ["bastion.example.com", "localhost:3000", "127.0.0.1:3000"] {
            assert!(server_url(url).unwrap_err().contains("scheme"), "{url}");
        }
        for url in [
            "",
            "/path",
            "ftp://example.com",
            "https://",
            "http://x/?a=1",
        ] {
            assert!(server_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn what_is_not_a_declaration_is_refused() {
        assert!(parse(Path::new("app.yaml"), TOML).is_err());
        assert!(parse(Path::new("app.toml"), "clients = 3").is_err());
        assert!(parse(Path::new("app.toml"), "typo = 3").is_err());
    }
}
