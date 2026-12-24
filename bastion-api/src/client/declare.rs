//! Making a [`Declaration`] so: [`Client::apply`].
//!
//! A registrar's client reads what exists and writes only what differs, so running it again
//! changes nothing and is safe to do at every start. It never removes anything: a client, a
//! publisher, a schema or a ceiling which the declaration leaves out stays as it is.

use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use http::StatusCode;
use oath_types::ScopeSet;
use secret::Secret;

use super::{BoxError, Client, Error, PutClient, SecretPolicy};
use crate::{
    ClientDeclaration, ClientDetails, CreatePublisherRequest, Declaration, PatchClientRequest,
    PublisherDeclaration, PublisherDetail, PutClientRequest, PutPublisher,
};

/// What was done, or in a dry run what would be, about one thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// It did not exist.
    Created,
    /// It existed and was different.
    Updated,
    /// It was as declared.
    Unchanged,
}

impl Action {
    fn word(self, dry_run: bool) -> &'static str {
        match (self, dry_run) {
            (Self::Created, false) => "created",
            (Self::Created, true) => "would create",
            (Self::Updated, false) => "updated",
            (Self::Updated, true) => "would update",
            (Self::Unchanged, _) => "unchanged",
        }
    }
}

/// What happened to one declared client.
#[derive(Debug)]
pub struct ClientReport {
    /// The client's id.
    pub client_id: String,
    /// The client itself. `None` if it could not be read or made.
    pub client: Option<Action>,
    /// Its grants schema, if the declaration has one.
    pub schema: Option<Action>,
    /// Its publisher ceiling, if the declaration has one.
    pub ceiling: Option<Action>,
    /// Its publishers: a description of each, and what happened to it.
    pub publishers: Vec<(String, Action)>,
    /// The file the secret of a client which was made, or whose secret was replaced, was
    /// written to.
    pub secret_file: Option<PathBuf>,
    /// Whether the secret of a client which exists was replaced (or would be, in a dry run).
    pub rotated: bool,
    /// Things to know which are not failures.
    pub warnings: Vec<String>,
    /// What stopped the rest of this client, if anything did.
    pub error: Option<Error>,
}

impl ClientReport {
    fn new(client_id: &str) -> Self {
        Self {
            client_id: client_id.to_owned(),
            client: None,
            schema: None,
            ceiling: None,
            publishers: Vec::new(),
            secret_file: None,
            rotated: false,
            warnings: Vec::new(),
            error: None,
        }
    }

    /// Whether anything was, or would be, changed.
    pub fn changed(&self) -> bool {
        self.rotated
            || [self.client, self.schema, self.ceiling]
                .into_iter()
                .flatten()
                .chain(self.publishers.iter().map(|(_, action)| *action))
                .any(|action| action != Action::Unchanged)
    }
}

/// What applying a declaration did.
#[derive(Debug)]
pub struct Report {
    /// Whether this was a dry run, in which nothing was changed.
    pub dry_run: bool,
    /// Each declared client, in the order declared.
    pub clients: Vec<ClientReport>,
}

impl Report {
    /// Whether every client was made as declared.
    pub fn is_ok(&self) -> bool {
        self.clients.iter().all(|client| client.error.is_none())
    }

    /// Whether anything was, or would be, changed.
    pub fn changed(&self) -> bool {
        self.clients.iter().any(ClientReport::changed)
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dry = self.dry_run;
        for client in &self.clients {
            write!(f, "{}:", client.client_id)?;
            let mut parts = Vec::new();
            if let Some(action) = client.client {
                parts.push(format!("client {}", action.word(dry)));
            }
            if let Some(action) = client.schema {
                parts.push(format!("grants schema {}", action.word(dry)));
            }
            if let Some(action) = client.ceiling {
                parts.push(format!("publisher ceiling {}", action.word(dry)));
            }
            if client.rotated {
                parts.push(format!(
                    "secret {}",
                    if dry { "would be replaced" } else { "replaced" }
                ));
            }
            for (publisher, action) in &client.publishers {
                parts.push(format!("publisher {publisher} {}", action.word(dry)));
            }
            writeln!(f, " {}", parts.join(", "))?;
            if let Some(path) = &client.secret_file {
                writeln!(f, "  secret written to {}", path.display())?;
            }
            for warning in &client.warnings {
                writeln!(f, "  warning: {warning}")?;
            }
            if let Some(error) = &client.error {
                write!(f, "  failed: {error}")?;
                let mut source = std::error::Error::source(error);
                while let Some(cause) = source {
                    write!(f, ": {cause}")?;
                    source = cause.source();
                }
                writeln!(f)?;
            }
        }
        Ok(())
    }
}

impl<S, B> Client<S>
where
    S: tower::Service<http::Request<hyperdriver::Body>, Response = http::Response<B>> + Clone,
    S::Error: Into<BoxError>,
    B: http_body::Body,
    B::Error: Into<BoxError>,
{
    /// Make the clients in `declaration` as declared, in the namespace this client acts in.
    ///
    /// Every client is tried, and what went wrong with one is in its report. Check
    /// [`Report::is_ok`].
    ///
    /// The secret of a client which is made is written to its `secret_file` as soon as it is
    /// known, since it is sent only once. In a dry run (see [`Client::dry_run`]) the server
    /// makes every check, nothing is written, and what a client which would be made would
    /// need is not asked of the server.
    pub async fn apply(&self, declaration: &Declaration) -> Report {
        let mut clients = Vec::with_capacity(declaration.clients.len());
        for declared in &declaration.clients {
            let mut report = ClientReport::new(&declared.id);
            if let Err(error) = self.apply_client(declared, &mut report).await {
                report.error = Some(error);
            }
            clients.push(report);
        }
        Report {
            dry_run: self.dry_run,
            clients,
        }
    }

    async fn apply_client(
        &self,
        declared: &ClientDeclaration,
        report: &mut ClientReport,
    ) -> Result<(), Error> {
        let id = declared.id.as_str();

        let mut existing = self.find_client(id).await?;
        if existing.is_none() {
            let request = PutClientRequest {
                client_id: None,
                domains: declared.domains.clone(),
                redirect_uris: declared.redirect_uris.clone().unwrap_or_default(),
                name: declared.name.clone(),
                confidential: declared.confidential,
                service_scopes: declared.service_scopes.clone().unwrap_or_default(),
                resources: declared.resources.clone().unwrap_or_default(),
                capabilities: declared.capabilities.clone().unwrap_or_default(),
            };
            match self.put_client_as(id, &request).await? {
                PutClient::Created { secret } => {
                    report.client = Some(Action::Created);
                    self.keep_secret(declared, secret, report)?;
                }
                // Made by someone else since it was looked for.
                PutClient::Existed => existing = self.find_client(id).await?,
            }
        }

        let mut is_new = report.client == Some(Action::Created);
        if let Some(details) = &existing {
            report.client = Some(self.update_client(declared, details, report).await?);
            is_new = false;
        }

        // What follows is about a client which exists. A dry run did not make it, so the
        // server cannot be asked, and everything declared for it would be new.
        let found = if is_new && self.dry_run {
            None
        } else if is_new {
            self.find_client(id).await?
        } else {
            existing
        };
        let details = found.as_ref();
        let would_be_new = is_new && self.dry_run;

        if would_be_new {
            // The server has no such client to check these against, so all it can be told is
            // that they would be made.
            report.schema = declared.grants_schema.as_ref().map(|_| Action::Created);
            report.ceiling = declared.publisher_ceiling.as_ref().map(|_| Action::Created);
            report.publishers = declared
                .publishers
                .iter()
                .map(|publisher| (describe(publisher), Action::Created))
                .collect();
            return Ok(());
        }

        if let Some(schema) = &declared.grants_schema {
            let current = self.get_grants_schema(id).await?;
            report.schema = Some(match current {
                Some(current) if current == *schema => Action::Unchanged,
                current => {
                    self.put_grants_schema(id, schema).await?;
                    action_for(current.is_some())
                }
            });
        }

        if let Some(ceiling) = &declared.publisher_ceiling {
            let current = details.and_then(|details| details.publisher_ceiling.as_ref());
            report.ceiling = Some(match current {
                Some(current) if current == ceiling => Action::Unchanged,
                current => {
                    self.put_publisher_ceiling(id, ceiling).await?;
                    action_for(current.is_some())
                }
            });
        }

        let current: &[PublisherDetail] = details.map_or(&[], |d| &d.trusted_publishers);
        for publisher in &declared.publishers {
            let action = self.apply_publisher(id, publisher, current).await?;
            report.publishers.push((describe(publisher), action));
        }
        Ok(())
    }

    /// The client, or `None` if there is none the caller may see.
    async fn find_client(&self, id: &str) -> Result<Option<ClientDetails>, Error> {
        match self.get_client(id).await {
            Ok(details) => Ok(Some(details)),
            Err(error) if error.status() == Some(StatusCode::NOT_FOUND) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Change `details` to be `declared`, if they differ.
    async fn update_client(
        &self,
        declared: &ClientDeclaration,
        details: &ClientDetails,
        report: &mut ClientReport,
    ) -> Result<Action, Error> {
        let mut patch = PatchClientRequest::default();
        let mut changed = false;
        let mut differs = |is_different: bool| {
            changed |= is_different;
            is_different
        };
        if differs(details.name != declared.name) {
            patch.name = Some(declared.name.clone());
        }
        if differs(details.domains != declared.domains) {
            patch.domains = Some(declared.domains.clone());
        }
        // What the declaration leaves out is not its to change: it may have been set by hand.
        if let Some(uris) = &declared.redirect_uris
            && differs(details.redirect_uris != *uris)
        {
            patch.redirect_uris = Some(uris.clone());
        }
        if let Some(scopes) = &declared.service_scopes
            && differs(!same_scopes(&details.service_scopes, scopes))
        {
            patch.service_scopes = Some(scopes.clone());
        }
        if let Some(resources) = &declared.resources
            && differs(details.resources != *resources)
        {
            patch.resources = Some(resources.clone());
        }
        if let Some(capabilities) = &declared.capabilities
            && differs(!same_scopes(&details.capabilities, capabilities))
        {
            patch.capabilities = Some(capabilities.clone());
        }
        // A client's type does not change. Naming the other is how the server says so.
        if differs(details.confidential != declared.confidential) {
            patch.confidential = Some(declared.confidential);
        }

        let action = if changed {
            self.patch_client(&declared.id, &patch).await?;
            Action::Updated
        } else {
            Action::Unchanged
        };
        self.replace_secret(declared, details, report).await?;
        Ok(action)
    }

    /// Make a new secret for a client which exists, if the policy says to: always, or only
    /// when the file which should hold it is gone. Otherwise say that the file is gone.
    async fn replace_secret(
        &self,
        declared: &ClientDeclaration,
        details: &ClientDetails,
        report: &mut ClientReport,
    ) -> Result<(), Error> {
        if !(declared.confidential && details.confidential) {
            return Ok(());
        }
        let missing = declared
            .secret_file
            .as_deref()
            .is_some_and(|path| !path.exists());
        let replace = match self.secrets {
            SecretPolicy::Rotate => true,
            SecretPolicy::ReplaceMissing => missing,
            SecretPolicy::Keep => false,
        };
        if !replace {
            if missing {
                report.warnings.push(
                    "the client exists, and its secret file does not: Bastion cannot send the secret again, so replace it with --secrets replace-missing"
                        .to_owned(),
                );
            }
            return Ok(());
        }
        // A dry run has no secret to write, and rotating would end the one in use.
        report.rotated = true;
        if self.dry_run {
            return Ok(());
        }
        let secret = self.rotate_client_secret(&declared.id).await?;
        self.keep_secret(declared, Some(secret), report)
    }

    /// Write the secret of a client which was made.
    fn keep_secret(
        &self,
        declared: &ClientDeclaration,
        secret: Option<Secret>,
        report: &mut ClientReport,
    ) -> Result<(), Error> {
        if self.dry_run || !declared.confidential {
            return Ok(());
        }
        let (Some(secret), Some(path)) = (secret, declared.secret_file.as_deref()) else {
            return Err(Error::Request(
                "the client was made, but there was no secret and file to keep it in".into(),
            ));
        };
        write_secret(path, &secret).map_err(|source| Error::SecretFile {
            path: path.to_owned(),
            source,
        })?;
        report.secret_file = Some(path.to_owned());
        Ok(())
    }

    /// Make one publisher so, given the client's publishers as they are.
    async fn apply_publisher(
        &self,
        client_id: &str,
        declared: &PublisherDeclaration,
        current: &[PublisherDetail],
    ) -> Result<Action, Error> {
        let found = current.iter().find(|publisher| {
            publisher.issuer.as_str() == declared.issuer
                && publisher
                    .claims
                    .iter()
                    .map(|claim| (claim.key.as_str(), claim.value.as_str()))
                    .collect::<std::collections::BTreeSet<_>>()
                    == declared.claim_set()
        });
        let Some(found) = found else {
            self.create_publisher(
                client_id,
                &CreatePublisherRequest {
                    client_id: None,
                    issuer: declared.issuer.clone(),
                    claims: declared.claims.clone(),
                    scope: declared.scope.clone(),
                    grants: declared.grants.clone(),
                    lifetime: declared.lifetime,
                },
            )
            .await?;
            return Ok(Action::Created);
        };

        let scope_is_same = found
            .scope
            .parse::<ScopeSet>()
            .is_ok_and(|scope| same_scopes(&scope, &declared.scope));
        if scope_is_same && found.grants == declared.grants && found.lifetime == declared.lifetime {
            return Ok(Action::Unchanged);
        }
        self.put_publisher(
            client_id,
            found.id,
            &PutPublisher {
                id: None,
                client_id: None,
                issuer: Some(declared.issuer.clone()),
                claims: declared.claims.clone(),
                scope: declared.scope.clone(),
                grants: declared.grants.clone(),
                lifetime: declared.lifetime,
            },
        )
        .await?;
        Ok(Action::Updated)
    }
}

fn action_for(existed: bool) -> Action {
    if existed {
        Action::Updated
    } else {
        Action::Created
    }
}

/// Whether two sets have the same scopes, in any order.
fn same_scopes(a: &ScopeSet, b: &ScopeSet) -> bool {
    a.permits_scope_set(b) && b.permits_scope_set(a)
}

/// A publisher, as a person would name it: its issuer and claims.
fn describe(publisher: &PublisherDeclaration) -> String {
    let claims: Vec<String> = publisher
        .claims
        .iter()
        .map(|claim| format!("{}={}", claim.key, claim.value))
        .collect();
    format!("{} [{}]", publisher.issuer, claims.join(", "))
}

/// Write `secret` to `path`, readable only by its owner, replacing what is there. It is
/// written beside the file and renamed into place, so nobody reads part of it.
fn write_secret(path: &Path, secret: &Secret) -> std::io::Result<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(directory)?;

    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let temporary = directory.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4()));
    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        writeln!(file, "{}", secret.revealed())?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    })();
    if written.is_err() {
        // Best effort: the error which matters is the one being returned.
        let _ = std::fs::remove_file(&temporary);
    }
    written
}
