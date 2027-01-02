//! `bastion registrars`: create, inspect and revoke registrars, and their credentials. See
//! `reference/REGISTRARS.md`.

use std::io::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use bastion_api::registrar_key::RegistrarKey;
use clap::{Args, Subcommand};
use jiff::Timestamp;
use oath_types::{Scope, ScopeSet};
use uuid::Uuid;

use crate::auth::registrar::{self, NewRegistrar};
use crate::ceilings::CeilingFiles;
use crate::config::Config;
use crate::db::Database;
use crate::error::{Error, Result};
use crate::models::{
    AuditAction, AuditEvent, AuditFilter, Ceiling, NewAuditEvent, Operation, Registrar,
    is_namespace,
};
use crate::scope::BastionScope as _;

/// Registrar subcommands
#[derive(Debug, Subcommand)]
pub enum RegistrarsCommand {
    /// Create a registrar with its first credential, and print the credential. This is the
    /// only time it is shown
    Create(CreateCommand),

    /// List registrars
    List,

    /// Show a registrar, its credentials, and its clients
    Show {
        /// The registrar's name
        name: String,
    },

    /// Revoke a registrar and its credentials, and disable its clients
    ///
    /// Every client in a namespace the registrar holds is disabled, whoever made it, and its
    /// authorizations and refresh tokens are revoked, in one transaction.
    Revoke {
        /// The registrar's name
        name: String,
        /// List the clients which would be disabled, and change nothing
        #[arg(long)]
        dry_run: bool,
        /// Why, for the record
        #[arg(long, default_value = "registrar revoked")]
        reason: String,
    },

    /// What a registrar has done, from the audit log
    Activity {
        /// The registrar's name
        name: String,
        /// Only since this time, such as `2026-01-01T00:00:00Z`
        #[arg(long)]
        since: Option<Timestamp>,
    },

    /// Make a registrar key for one service, and print its entry for a ceiling file
    ///
    /// The private key is written to `--key-file`. This uses no server, database or
    /// configuration.
    Keygen(KeygenCommand),

    /// Add and revoke credentials
    #[command(subcommand)]
    Credential(CredentialCommand),
}

/// Credential subcommands
#[derive(Debug, Subcommand)]
pub enum CredentialCommand {
    /// Add a credential to a registrar, and print it. This is the only time it is shown
    Add {
        registrar: String,
        /// A label for it
        #[arg(long)]
        name: String,
        /// How long it lasts, such as `30d`. Defaults to 90 days
        #[arg(long, value_parser = humantime::parse_duration)]
        ttl: Option<Duration>,
    },
    /// Revoke one credential and nothing else
    Revoke { id: Uuid },
}

/// The arguments of `bastion registrars keygen`.
#[derive(Debug, Args)]
pub struct KeygenCommand {
    /// The registrar the key acts as
    #[arg(long)]
    registrar: String,

    /// The namespace the key may act in, such as `prd.bintainer`. It also reaches the client
    /// with this id
    #[arg(long)]
    namespace: String,

    /// An operation besides `register`: rotate_secret, publishers, delete (repeatable)
    #[arg(long = "operation")]
    operations: Vec<Operation>,

    /// Where to write the private key. A file which exists is not replaced
    #[arg(long, value_name = "FILE")]
    key_file: PathBuf,
}

impl KeygenCommand {
    /// Execute the keygen command.
    pub fn execute(self) -> Result<()> {
        print!("{}", self.generate()?);
        eprintln!("Wrote the private key to {}", self.key_file.display());
        Ok(())
    }

    /// Write the private key, and return the entry for its public half.
    fn generate(&self) -> Result<String> {
        if !is_namespace(&self.namespace) {
            return Err(Error::invalid_request(format!(
                "{:?} is not a namespace",
                self.namespace
            )));
        }
        let failed = |error: &dyn std::fmt::Display| {
            Error::invalid_request(format!("making a key: {error}"))
        };
        let (key, pem) = RegistrarKey::generate().map_err(|e| failed(&e))?;
        let public = key.public().to_pem().map_err(|e| failed(&e))?;

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        options
            .open(&self.key_file)
            .and_then(|mut file| {
                file.write_all(pem.revealed().as_bytes())?;
                file.sync_all()
            })
            .map_err(|error| {
                Error::invalid_request(format!("writing {}: {error}", self.key_file.display()))
            })?;

        let mut entry = format!(
            "[[key]]\nregistrar = {}\nnamespace = {}\n",
            toml::Value::from(self.registrar.as_str()),
            toml::Value::from(self.namespace.as_str()),
        );
        if !self.operations.is_empty() {
            let operations: Vec<_> = self.operations.iter().map(|op| op.as_str()).collect();
            entry.push_str(&format!("operations = {}\n", toml::Value::from(operations)));
        }
        entry.push_str(&format!("public_key = \"\"\"\n{public}\"\"\"\n"));
        Ok(entry)
    }
}

/// The arguments of `bastion registrars create`.
#[derive(Debug, Args)]
pub struct CreateCommand {
    /// The registrar's name, such as the host's name
    name: String,

    /// A namespace it may act in (repeatable), or `*` for any
    #[arg(long = "namespace", required = true)]
    namespaces: Vec<String>,

    /// An operation besides `register`: rotate_secret, publishers, delete (repeatable)
    #[arg(long = "operation")]
    operations: Vec<Operation>,

    /// A scope its clients may get for themselves with the client credentials grant
    /// (repeatable)
    #[arg(long = "service-scope")]
    service_scopes: Vec<ScopeSet>,

    /// Let its clients use the device flow
    #[arg(long)]
    device: bool,

    /// Let its clients' services add to Bastion's audit log
    #[arg(long)]
    audit: bool,

    /// A resource server its clients may ask for tokens for (RFC 8707): an exact absolute URI
    /// (repeatable)
    #[arg(long = "resource")]
    resources: Vec<String>,

    /// A host its clients' redirect domains may have: `host`, or `*.host` for any below it
    /// (repeatable). Needed unless every namespace takes its ceiling from files
    #[arg(long = "redirect-host")]
    redirect_hosts: Vec<String>,

    /// It may make confidential clients
    #[arg(long)]
    confidential: bool,

    /// It may make public clients
    #[arg(long)]
    public: bool,

    /// It may give a public client a service secret, which reads what its accounts may do
    #[arg(long)]
    service_secret: bool,

    /// When the registrar itself ends, such as `1y`. By default it does not
    #[arg(long, value_parser = humantime::parse_duration)]
    expires_in: Option<Duration>,

    /// How long its first credential lasts. Defaults to 90 days
    #[arg(long, value_parser = humantime::parse_duration)]
    ttl: Option<Duration>,
}

impl RegistrarsCommand {
    /// Execute the registrars command
    pub async fn execute(self, config: &Config, db: &Database) -> Result<()> {
        let files = CeilingFiles::new(&config.registrar)
            .map_err(|error| Error::config(error.to_string()))?;
        match self {
            Self::Create(command) => command.execute(db, &files).await,
            Self::Keygen(command) => command.execute(),
            Self::List => list(db).await,
            Self::Show { name } => show(db, &files, &name).await,
            Self::Revoke {
                name,
                dry_run,
                reason,
            } => revoke(db, &name, dry_run, &reason).await,
            Self::Activity { name, since } => activity(db, &name, since).await,
            Self::Credential(CredentialCommand::Add {
                registrar,
                name,
                ttl,
            }) => {
                let registrar = find(db, &registrar).await?;
                let (credential, secret) = add_credential(db, &registrar, &name, ttl).await?;
                println!("{}", secret.revealed());
                eprintln!(
                    "Credential {} expires {}",
                    credential.id,
                    credential
                        .expires_at
                        .map_or("never".to_owned(), |at| at.to_string())
                );
                Ok(())
            }
            Self::Credential(CredentialCommand::Revoke { id }) => {
                if !db.registrars().revoke_credential(id).await? {
                    return Err(Error::invalid_request(format!("no credential {id}")));
                }
                record(
                    db,
                    AuditAction::CredentialRevoke,
                    format!("credential {id}"),
                    None,
                )
                .await;
                println!("Revoked credential {id}");
                Ok(())
            }
        }
    }
}

impl CreateCommand {
    async fn execute(self, db: &Database, files: &CeilingFiles) -> Result<()> {
        let ceiling = Ceiling {
            service_scopes: self
                .service_scopes
                .iter()
                .flat_map(|set| set.iter().cloned())
                .collect(),
            capabilities: [
                (self.device, Scope::BASTION_DEVICE),
                (self.audit, Scope::BASTION_AUDIT_APPEND),
            ]
            .into_iter()
            .filter_map(|(allowed, capability)| allowed.then_some(capability))
            .collect(),
            resources: self.resources,
            redirect_hosts: self.redirect_hosts,
            confidential: self.confidential,
            public: self.public,
            service_secret: self.service_secret,
        };
        let (registrar, credential, secret) = registrar::create(
            db,
            files,
            NewRegistrar {
                name: self.name,
                namespaces: self.namespaces.join(" "),
                operations: self.operations,
                ceiling,
                expires_in: self.expires_in,
                credential_ttl: self.ttl,
            },
        )
        .await?;
        record(
            db,
            AuditAction::RegistrarCreate,
            format!("registrar {}", registrar.name),
            Some(format!(
                "namespaces {}; operations {}",
                registrar.namespaces, registrar.operations
            )),
        )
        .await;
        record(
            db,
            AuditAction::CredentialCreate,
            format!("registrar {}", registrar.name),
            Some(format!("credential {} (initial)", credential.id)),
        )
        .await;

        println!("{}", secret.revealed());
        eprintln!(
            "Registrar {} ({}), credential {} expires {}",
            registrar.name,
            registrar.id,
            credential.id,
            credential
                .expires_at
                .map_or("never".to_owned(), |at| at.to_string())
        );
        Ok(())
    }
}

async fn add_credential(
    db: &Database,
    registrar: &Registrar,
    name: &str,
    ttl: Option<Duration>,
) -> Result<(crate::models::RegistrarCredential, secret::Secret)> {
    let made = registrar::issue(
        db,
        registrar,
        name,
        Some(ttl.unwrap_or(registrar::DEFAULT_CREDENTIAL_TTL)),
    )
    .await?;
    record(
        db,
        AuditAction::CredentialCreate,
        format!("registrar {}", registrar.name),
        Some(format!("credential {} ({name})", made.0.id)),
    )
    .await;
    Ok(made)
}

async fn find(db: &Database, name: &str) -> Result<Registrar> {
    db.registrars()
        .get_by_name(name)
        .await?
        .ok_or_else(|| Error::invalid_request(format!("no registrar named '{name}'")))
}

fn state(registrar: &Registrar, now: Timestamp) -> String {
    match (registrar.revoked_at, registrar.expires_at) {
        (Some(at), _) => format!("revoked {at}"),
        (None, Some(end)) if end <= now => format!("expired {end}"),
        (None, Some(end)) => format!("active until {end}"),
        (None, None) => "active".to_owned(),
    }
}

async fn list(db: &Database) -> Result<()> {
    let registrars = db.registrars().list().await?;
    if registrars.is_empty() {
        println!("No registrars.");
    }
    let now = Timestamp::now();
    for registrar in registrars {
        println!(
            "{}  namespaces: {}  operations: {}  {}",
            registrar.name,
            registrar.namespaces,
            registrar.operations,
            state(&registrar, now)
        );
    }
    Ok(())
}

async fn show(db: &Database, files: &CeilingFiles, name: &str) -> Result<()> {
    let registrar = find(db, name).await?;
    let now = Timestamp::now();
    println!(
        "{} ({})  {}",
        registrar.name,
        registrar.id,
        state(&registrar, now)
    );
    println!("  namespaces: {}", registrar.namespaces);
    println!("  operations: {}", registrar.operations);
    if !files.manages_all(&registrar.namespaces) {
        println!("  ceiling: {}", describe(&registrar.ceiling));
        for (namespace, ceiling) in &registrar.namespace_ceilings {
            if !files.manages(namespace) {
                println!("  ceiling added for {namespace}: {}", describe(ceiling));
            }
        }
    }
    let (entries, errors) = files.entries_for(&registrar.namespaces);
    for entry in entries {
        println!(
            "  ceiling for {} from {}: {}",
            entry.namespace,
            entry.file.display(),
            describe(&entry.ceiling)
        );
    }
    for error in errors {
        println!("  left out of the ceiling: {error}");
    }
    let (keys, errors) = files.keys_of(&registrar.name);
    for key in &keys {
        println!(
            "  key for {} from {}: {}  {}",
            key.namespace,
            key.file.display(),
            key.operations,
            key.key.thumbprint()
        );
    }
    for error in errors {
        println!("  left out of the keys: {error}");
    }
    println!("  credentials:");
    for credential in db.registrars().credentials(registrar.id).await? {
        let status = match (credential.revoked_at, credential.expires_at) {
            (Some(at), _) => format!("revoked {at}"),
            (None, Some(end)) if end <= now => format!("expired {end}"),
            (None, Some(end)) => format!("expires {end}"),
            (None, None) => "no expiry".to_owned(),
        };
        let used = credential
            .last_used_at
            .map_or("never used".to_owned(), |at| format!("last used {at}"));
        println!(
            "    {}  {}  {status}  {used}",
            credential.id, credential.name
        );
    }

    println!("  clients:");
    let held = db.registrars().clients_of(&registrar).await?;
    for client_id in held {
        let Some(client) = db.clients().get(&client_id).await? else {
            continue;
        };
        let mut notes = Vec::new();
        if client.is_disabled() {
            notes.push("disabled".to_owned());
        }
        let ceiling = files.client_ceiling(&client, &registrar, &keys);
        if let Err(over) = ceiling.check(&crate::models::Grant {
            confidential: client.is_confidential(),
            service_scopes: &client.service_scopes,
            capabilities: &client.capabilities,
            resources: &client.resources,
            domains: &client.domains,
            redirect_uris: &client.redirect_uris,
        }) {
            notes.push(format!("over the ceiling: {over}"));
        }
        println!(
            "    {}  {}  {}",
            client.client_id,
            client.name,
            notes.join("; ")
        );
    }
    Ok(())
}

fn describe(ceiling: &Ceiling) -> String {
    format!(
        "service scopes [{}], capabilities [{}], resources [{}], redirect hosts [{}], confidential {}, public {}, service secrets {}",
        ceiling.service_scopes,
        ceiling.capabilities,
        ceiling.resources.join(", "),
        ceiling.redirect_hosts.join(", "),
        ceiling.confidential,
        ceiling.public,
        ceiling.service_secret,
    )
}

async fn revoke(db: &Database, name: &str, dry_run: bool, reason: &str) -> Result<()> {
    let registrar = find(db, name).await?;
    let revoked = db
        .registrars()
        .revoke(registrar.id, reason, dry_run)
        .await?
        .ok_or_else(|| Error::invalid_request(format!("no registrar named '{name}'")))?;

    if dry_run {
        println!(
            "Revoking {name} would disable {} clients:",
            revoked.clients.len()
        );
    } else {
        println!(
            "Revoked {name}, and disabled {} clients:",
            revoked.clients.len()
        );
        record(
            db,
            AuditAction::RegistrarRevoke,
            format!("registrar {name}"),
            Some(format!("{reason}; disabled {}", revoked.clients.join(", "))),
        )
        .await;
    }
    for client in revoked.clients {
        println!("  {client}");
    }
    Ok(())
}

/// How many entries of the audit log [`activity`] reads at a time.
const ACTIVITY_PAGE: usize = 1000;

async fn activity(db: &Database, name: &str, since: Option<Timestamp>) -> Result<()> {
    let registrar = find(db, name).await?;
    let mine = format!("registrar {} (", registrar.name);
    let theirs = format!("registrar {}", registrar.name);

    let too_old = |event: &AuditEvent| since.is_some_and(|since| event.at < since);

    let mut events = Vec::new();
    let mut before = None;
    loop {
        let page = db
            .audit()
            .page(&AuditFilter::default(), before, ACTIVITY_PAGE)
            .await?;
        // Entries are in order of time, so after one which is too old the rest are too.
        let done = page.older.is_none() || page.events.last().is_some_and(too_old);
        before = page.older;
        events.extend(page.events.into_iter().filter(|event| {
            // A service's entry may use the same words.
            event.client_id.is_none()
                && !too_old(event)
                && (event.actor.starts_with(&mine) || event.target == theirs)
        }));
        if done {
            break;
        }
    }

    for event in events.into_iter().rev() {
        println!(
            "{}  {}  {}  {}  {}",
            event.at,
            event.action,
            event.actor,
            event.target,
            event.detail.unwrap_or_default()
        );
    }
    Ok(())
}

/// Record an administrator's action at the command line.
async fn record(db: &Database, action: AuditAction, target: String, detail: Option<String>) {
    let event = NewAuditEvent {
        actor_account: None,
        actor: "bastion command line".to_owned(),
        action,
        target,
        detail,
    };
    if let Err(error) = db.audit().record(&event).await {
        tracing::error!(%error, "Failed to write the audit log");
    }
}

/// Disable the clients which a key for `namespace` can reach.
pub(crate) async fn disable_clients(
    db: &Database,
    namespace: &str,
    dry_run: bool,
    reason: &str,
) -> Result<()> {
    if !is_namespace(namespace) {
        return Err(Error::invalid_request(format!(
            "{namespace:?} is not a namespace"
        )));
    }
    let clients = db
        .registrars()
        .disable_clients(namespace, reason, dry_run)
        .await?;
    if dry_run {
        println!("This would disable {} clients:", clients.len());
    } else {
        println!("Disabled {} clients:", clients.len());
    }
    for client_id in clients {
        println!("  {client_id}");
        if !dry_run {
            record(
                db,
                AuditAction::ClientDisable,
                format!("client {client_id}"),
                Some(reason.to_owned()),
            )
            .await;
        }
    }
    Ok(())
}

/// Record that an administrator enabled a client.
pub(crate) async fn record_enable(db: &Database, client_id: &str, detail: String) {
    record(
        db,
        AuditAction::ClientEnable,
        format!("client {client_id}"),
        Some(detail),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_prints_an_entry_which_bastion_reads() {
        let directory = tempfile::tempdir().unwrap();
        let ceilings = tempfile::tempdir().unwrap();
        let command = KeygenCommand {
            registrar: "host \"a\"".into(),
            namespace: "prd.app".into(),
            operations: vec![Operation::Delete],
            key_file: directory.path().join("app.key"),
        };
        let entry = command.generate().unwrap();
        std::fs::write(ceilings.path().join("app.toml"), entry).unwrap();

        let mut config = crate::config::RegistrarConfig::default();
        config
            .files
            .insert("prd".into(), ceilings.path().to_owned());
        let files = CeilingFiles::new(&config).unwrap();
        assert!(files.problems().is_empty(), "{:?}", files.problems());
        let (keys, _) = files.keys_of("host \"a\"");
        assert!(keys[0].operations.allows(Operation::Delete));

        let pem = std::fs::read_to_string(&command.key_file).unwrap();
        let key = RegistrarKey::from_pem(&pem).unwrap();
        assert_eq!(key.public().thumbprint(), keys[0].key.thumbprint());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = command.key_file.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // A key which exists is not replaced.
        assert!(command.generate().is_err());
        assert_eq!(std::fs::read_to_string(&command.key_file).unwrap(), pem);
    }
}
