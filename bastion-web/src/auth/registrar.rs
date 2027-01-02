//! Registrars: credentials, and the extractor which lets them use the client routes. See
//! `reference/REGISTRARS.md`.
//!
//! A registrar's credential is `bastion_reg_` and 32 random bytes as base64url, held as its
//! SHA-256 like an API token. Only [`ClientAccess`] reads one: everything else sees a bearer
//! value with this prefix as a token that does not verify, so a registrar never passes a route
//! that wants an administrator, an account or `userinfo`.
//!
//! The other credential is a [token](RegistrarToken) signed with a registrar key, whose public
//! half is in a ceiling file. It acts as the registrar the file names, and reaches only the
//! clients of the key's namespace, and the one client which has that namespace as its id.

// A refusal is a ready-made response, which the handlers return as it is.
#![allow(clippy::result_large_err)]

use std::ops::Deref;
use std::time::Duration;

use axum::extract::{FromRef, FromRequestParts};
use axum::response::{IntoResponse as _, Response};
use bastion_api::registrar_key::RegistrarToken;
use http::StatusCode;
use http::request::Parts;
use secret::Secret;
use uuid::Uuid;

use super::access::{
    Account, Admin, AdminScope, Caller, ClientPublishers, Clients, ReadsClients, Via, mark_checked,
};
use super::middleware::bearer_token;
use super::opaque;
use crate::auth::audit::AuditLog;
use crate::auth::state::AccessState;
use crate::ceilings::{CeilingFiles, FileKey};
use crate::db::Database;
use crate::error::{Error, Result};
use crate::handlers::api::{error_message, error_response};
use crate::models::Owner;
use crate::models::{
    AuditAction, Ceiling, Grant, Namespaces, OAuthClient, Operation, Operations, Registrar,
    RegistrarCredential, RegistrarId, is_namespace,
};

/// What every registrar credential begins with.
pub const PREFIX: &str = "bastion_reg_";

/// The header which says which namespace a request acts in.
pub const NAMESPACE_HEADER: &str = "bastion-namespace";

/// The header with which a client's service shows that a publisher manager's request comes
/// from it: the client's secret, or a public client's service secret.
pub const SERVICE_SECRET_HEADER: &str = "bastion-service-secret";

/// The default life of a credential, since one without an end is the one nobody replaces.
pub const DEFAULT_CREDENTIAL_TTL: Duration = Duration::from_hours(24 * 90);

/// What a new registrar is to be.
#[derive(Debug, Clone)]
pub struct NewRegistrar {
    /// Its name, such as the host's.
    pub name: String,
    /// The namespaces it may act in: names separated by spaces or commas, or `*`.
    pub namespaces: String,
    /// The operations besides `register`.
    pub operations: Vec<Operation>,
    /// What it may give a client.
    pub ceiling: Ceiling,
    /// When the registrar itself ends. Never, if not given.
    pub expires_in: Option<Duration>,
    /// How long its first credential lasts. [`DEFAULT_CREDENTIAL_TTL`] if not given.
    pub credential_ttl: Option<Duration>,
}

/// Refuse a ceiling no registrar could use: one that holds what no ceiling may, or that lets it
/// make no client at all.
pub fn check_ceiling(ceiling: &Ceiling) -> Result<()> {
    ceiling.validate().map_err(Error::invalid_request)?;
    if !ceiling.confidential && !ceiling.public {
        return Err(Error::invalid_request(
            "a registrar needs to be allowed confidential or public clients, or it can make none",
        ));
    }
    if ceiling.redirect_hosts.is_empty() {
        return Err(Error::invalid_request(
            "a registrar needs at least one redirect host in its ceiling",
        ));
    }
    Ok(())
}

/// Make a registrar and its first credential. The [`Secret`] is the only copy.
///
/// A registrar whose namespaces all take their ceilings from files is stored with none.
///
/// Everything the caller can get wrong is a `400` with a message for the administrator.
pub async fn create(
    db: &Database,
    ceiling_files: &CeilingFiles,
    new: NewRegistrar,
) -> Result<(Registrar, RegistrarCredential, Secret)> {
    let namespaces = new
        .namespaces
        .parse::<Namespaces>()
        .map_err(Error::invalid_request)?;
    let ceiling = if ceiling_files.manages_all(&namespaces) {
        Ceiling::default()
    } else {
        check_ceiling(&new.ceiling)?;
        new.ceiling
    };
    let name = new.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(Error::invalid_request(
            "a name of 1 to 100 characters is needed",
        ));
    }

    let now = db.clock().now();
    let registrar = Registrar {
        id: RegistrarId::generate(),
        name,
        namespaces,
        ceiling,
        namespace_ceilings: Default::default(),
        operations: Operations::new(new.operations),
        created_at: now,
        expires_at: new.expires_in.map(|ttl| now + ttl),
        revoked_at: None,
    };
    if !db.registrars().create(&registrar).await? {
        return Err(Error::invalid_request(format!(
            "a registrar named '{}' exists",
            registrar.name
        )));
    }
    let (credential, secret) = issue(
        db,
        &registrar,
        "initial",
        Some(new.credential_ttl.unwrap_or(DEFAULT_CREDENTIAL_TTL)),
    )
    .await?;
    Ok((registrar, credential, secret))
}

/// Make a credential for `registrar` and record it. The [`Secret`] is the only copy.
pub async fn issue(
    db: &Database,
    registrar: &Registrar,
    name: &str,
    ttl: Option<Duration>,
) -> Result<(RegistrarCredential, Secret)> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(Error::invalid_request(
            "a name of 1 to 100 characters is needed",
        ));
    }
    let secret = opaque::generate(PREFIX)?;
    let created_at = db.clock().now();
    let credential = RegistrarCredential {
        id: Uuid::now_v7(),
        registrar: registrar.id,
        name: name.to_owned(),
        created_at,
        expires_at: ttl.map(|ttl| created_at + ttl),
        last_used_at: None,
        revoked_at: None,
    };
    db.registrars()
        .add_credential(&credential, &opaque::hash(secret.revealed()))
        .await?;
    Ok((credential, secret))
}

/// The registrar and credential a bearer value is, if both still work. Every refusal is the
/// same `401`.
pub async fn authenticate(db: &Database, token: &str) -> Result<(Registrar, RegistrarCredential)> {
    let refused = |reason: &str| {
        tracing::debug!(reason, "Registrar credential rejected");
        Error::unauthorized()
    };
    let now = db.clock().now();

    let Some(credential) = db
        .registrars()
        .find_credential(&opaque::hash(token))
        .await?
    else {
        return Err(refused("unknown"));
    };
    if !credential.is_active(now) {
        return Err(refused("revoked or expired"));
    }
    let Some(registrar) = db.registrars().get(credential.registrar).await? else {
        return Err(refused("no such registrar"));
    };
    if !registrar.is_active(now) {
        return Err(refused("registrar revoked or expired"));
    }
    if let Err(error) = db.registrars().used(&credential).await {
        tracing::warn!(%error, credential = %credential.id, "Failed to record the use of a registrar credential");
    }
    Ok((registrar, credential))
}

/// The registrar which a token signed with a registrar key acts as, [narrowed](FileKey::narrow)
/// to what the key may do, and the key. Every refusal is the same `401`.
async fn authenticate_key(access: &AccessState, token: &str) -> Result<(Registrar, FileKey)> {
    let refused = |reason: &dyn std::fmt::Display| {
        tracing::info!(%reason, "Registrar key rejected");
        Error::unauthorized()
    };
    let now = access.db.clock().now();

    let token = RegistrarToken::parse(token).map_err(|e| refused(&e))?;
    let thumbprint = token
        .thumbprint()
        .ok_or_else(|| refused(&"the token names no key"))?;
    let key = access.ceiling_files.key(thumbprint).ok_or_else(|| {
        refused(&format_args!(
            "no usable file has the key {:?}",
            thumbprint.chars().take(64).collect::<String>()
        ))
    })?;
    token
        .verify(&key.key, access.token_manager.issuer(), now)
        .map_err(|e| refused(&e))?;

    // The token is good, so what is wrong from here is for an administrator to put right.
    let unusable = |problem: &str| {
        refused(&format_args!(
            "the key for {} in {} names the registrar {:?}, which {problem}",
            key.namespace,
            key.file.display(),
            key.registrar
        ))
    };
    let registrar = access
        .db
        .registrars()
        .get_by_name(&key.registrar)
        .await?
        .ok_or_else(|| unusable("does not exist"))?;
    if !registrar.is_active(now) {
        return Err(unusable("is revoked or has expired"));
    }
    if !registrar.namespaces.allows(&key.namespace) {
        return Err(unusable("does not hold the namespace"));
    }
    Ok((registrar, key))
}

/// What a caller of the client routes may reach.
#[derive(Debug, Clone)]
pub enum ClientScope {
    /// Every client: an administrator.
    All,
    /// The clients of one namespace, within a registrar's policy.
    Namespace {
        /// The registrar acting.
        registrar: Box<Registrar>,
        /// The namespace.
        namespace: String,
        /// The one client of it which may be reached, for a registrar key acting in the
        /// namespace above its own.
        only: Option<String>,
        /// The ceiling on its clients here, which the files may give instead of the
        /// registrar.
        ceiling: Box<Ceiling>,
        /// Whether a file, or the directory, was left out of the ceiling.
        skipped: bool,
    },
    /// The one client a person manages the publishers of: the client their token was issued
    /// to. Only the publisher routes ([`PublisherAccess`]) ever make this, and it may do
    /// nothing else.
    Manager {
        /// The client.
        client: String,
    },
}

/// A caller of the client routes, and what it may reach. Take this instead of
/// [`ClientsAdmin`](super::access::ClientsAdmin) where a registrar may also call.
///
/// An administrator passes as it does for [`ClientsAdmin`](super::access::ClientsAdmin). A
/// bearer with the registrar prefix, or signed with a registrar key, is a registrar, which must say its namespace in
/// `Bastion-Namespace` and may only reach the clients of it, within its ceiling and operations.
#[derive(Debug)]
pub struct ClientAccess {
    caller: Caller,
    scope: ClientScope,
    /// The registrar's credential, for a registrar which used one and not a key.
    credential: Option<RegistrarCredential>,
    /// Whether the request is a dry run (`?dry_run=true`): every check is made and nothing
    /// is changed.
    dry_run: bool,
}

/// Whether the query asks for a dry run. A value which is neither `true` nor `false` is
/// refused, since a typo must not turn a dry run into a real change.
#[allow(clippy::result_large_err)]
fn dry_run_requested(query: Option<&str>) -> std::result::Result<bool, Response> {
    let mut dry_run = false;
    for pair in query.unwrap_or_default().split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name != "dry_run" {
            continue;
        }
        dry_run = match value {
            "true" => true,
            "false" => false,
            _ => {
                return Err(error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "dry_run must be true or false",
                ));
            }
        };
    }
    Ok(dry_run)
}

impl ClientAccess {
    /// Who is calling, for logs and audit records.
    pub fn caller(&self) -> &Caller {
        &self.caller
    }

    /// The registrar and namespace, if the caller is a registrar.
    pub fn registrar(&self) -> Option<(&Registrar, &str)> {
        match &self.scope {
            ClientScope::All | ClientScope::Manager { .. } => None,
            ClientScope::Namespace {
                registrar,
                namespace,
                ..
            } => Some((registrar, namespace)),
        }
    }

    /// Whether this is a dry run: the handler makes every check, and changes nothing.
    pub fn dry_run(&self) -> bool {
        self.dry_run
    }

    /// The credential this request used, if the caller is a registrar and did not use a key.
    pub fn credential(&self) -> Option<&RegistrarCredential> {
        self.credential.as_ref()
    }

    /// Whether the caller may see and change `client`.
    pub fn sees(&self, client: &OAuthClient) -> bool {
        match &self.scope {
            ClientScope::All => true,
            ClientScope::Namespace {
                namespace, only, ..
            } => {
                !client.namespace.is_empty()
                    && client.namespace == *namespace
                    && only.as_ref().is_none_or(|only| client.client_id == *only)
            }
            ClientScope::Manager { client: managed } => client.client_id == *managed,
        }
    }

    /// Whether a client with this id is one the caller answers for: it could make it, or would
    /// see it if it had. To the caller such an id which is not there is a mistake, and any other
    /// is not its business.
    pub fn answers_for(&self, client_id: &str) -> bool {
        match &self.scope {
            ClientScope::All => true,
            ClientScope::Namespace { .. } => self.check_id(client_id).is_ok(),
            ClientScope::Manager { client: managed } => client_id == managed,
        }
    }

    /// Refuse a registrar which may not do `operation`. An administrator may do all.
    pub fn require(&self, operation: Operation) -> std::result::Result<(), Response> {
        match &self.scope {
            ClientScope::Namespace { registrar, .. } if !registrar.operations.allows(operation) => {
                Err(error_message(
                    StatusCode::FORBIDDEN,
                    "access_denied",
                    format!("this registrar may not {operation}"),
                ))
            }
            ClientScope::Manager { .. } if operation != Operation::Publishers => {
                Err(error_message(
                    StatusCode::FORBIDDEN,
                    "access_denied",
                    "a publisher manager may only manage publishers",
                ))
            }
            _ => Ok(()),
        }
    }

    /// Refuse a registrar's change to a client that is disabled. Only an administrator
    /// can enable it again.
    pub fn writable(&self, client: &OAuthClient) -> std::result::Result<(), Response> {
        let not_an_administrator =
            self.registrar().is_some() || matches!(self.scope, ClientScope::Manager { .. });
        if not_an_administrator && client.is_disabled() {
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "access_denied",
                "this client is disabled: an administrator must enable it",
            ));
        }
        Ok(())
    }

    /// For a registrar, refuse an id that is not `<namespace>.<name>` for its namespace, or
    /// is not the one client a registrar key may reach there.
    pub fn check_id(&self, client_id: &str) -> std::result::Result<(), Response> {
        if let ClientScope::Namespace {
            only: Some(only), ..
        } = &self.scope
        {
            return if client_id == only {
                Ok(())
            } else {
                Err(error_message(
                    StatusCode::FORBIDDEN,
                    "access_denied",
                    format!("this key may only name the client {only} here"),
                ))
            };
        }
        let Some((_, namespace)) = self.registrar() else {
            return Ok(());
        };
        let named = client_id
            .strip_prefix(namespace)
            .and_then(|rest| rest.strip_prefix('.'))
            .is_some_and(|name| !name.is_empty());
        if named {
            Ok(())
        } else {
            Err(error_message(
                StatusCode::FORBIDDEN,
                "access_denied",
                format!("a client id must be {namespace}.<name>"),
            ))
        }
    }

    /// For a registrar, the ceiling on its clients in this namespace.
    pub fn ceiling(&self) -> Option<&Ceiling> {
        match &self.scope {
            ClientScope::All | ClientScope::Manager { .. } => None,
            ClientScope::Namespace { ceiling, .. } => Some(ceiling),
        }
    }

    /// The refusal of what is over the ceiling, for `reason`. It says if a file was left out
    /// of the ceiling, since that may be why. Which file and why are for the administrator.
    pub fn over_ceiling(&self, reason: impl Into<String>) -> Response {
        let mut reason = reason.into();
        if matches!(self.scope, ClientScope::Namespace { skipped: true, .. }) {
            reason.push_str(
                " (a ceiling file for this namespace could not be used: an administrator can \
                 see why on the registrar's page)",
            );
        }
        error_message(StatusCode::FORBIDDEN, "access_denied", reason)
    }

    /// For a registrar, refuse what is over its ceiling.
    pub fn check_grant(&self, grant: &Grant<'_>) -> std::result::Result<(), Response> {
        let Some(ceiling) = self.ceiling() else {
            return Ok(());
        };
        ceiling
            .check(grant)
            .map_err(|reason| self.over_ceiling(reason))
    }

    /// For a registrar, refuse to give a service secret unless its ceiling allows it.
    pub fn check_service_secret(&self) -> std::result::Result<(), Response> {
        match self.ceiling() {
            Some(ceiling) if !ceiling.service_secret => {
                Err(self.over_ceiling("this registrar may not give clients service secrets"))
            }
            _ => Ok(()),
        }
    }

    /// For a registrar, the namespace and registrar a new client belongs to.
    pub fn owner(&self) -> Option<Owner> {
        self.registrar().map(|(registrar, namespace)| Owner {
            namespace: namespace.to_owned(),
            registrar: registrar.id,
        })
    }

    /// Record a refusal a registrar earned, which is the first sign of a host that has been
    /// taken over. Nothing is recorded for an administrator.
    pub async fn rejected(&self, log: &AuditLog, target: impl Into<String>, reason: &str) {
        // A dry run changes nothing, and a record of it would be one.
        if self.registrar().is_some() && !self.dry_run {
            log.record(
                &self.caller,
                AuditAction::RegistrarRejected,
                target,
                Some(reason.to_owned()),
            )
            .await;
        }
    }
}

impl<St> FromRequestParts<St> for ClientAccess
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &St,
    ) -> std::result::Result<Self, Self::Rejection> {
        Self::extract::<Clients, St>(parts, state).await
    }
}

impl ClientAccess {
    /// The caller, where an administrator's token needs the scope `S`.
    async fn extract<S, St>(parts: &mut Parts, state: &St) -> std::result::Result<Self, Response>
    where
        S: AdminScope,
        AccessState: FromRef<St>,
        St: Send + Sync,
    {
        let access = AccessState::from_ref(state);
        let dry_run = dry_run_requested(parts.uri.query())?;
        let bearer = bearer_token(&parts.headers).map_err(|e| e.into_response())?;
        let Some(token) =
            bearer.filter(|token| token.starts_with(PREFIX) || RegistrarToken::is_one(token))
        else {
            let admin = Admin::<S>::from_request_parts(parts, state)
                .await
                .map_err(|e| e.into_response())?;
            return Ok(Self {
                caller: admin.caller().clone(),
                scope: ClientScope::All,
                credential: None,
                dry_run,
            });
        };
        mark_checked(parts);

        let (registrar, credential, key) = if token.starts_with(PREFIX) {
            let (registrar, credential) = authenticate(&access.db, token)
                .await
                .map_err(|e| e.into_response())?;
            (registrar, Some(credential), None)
        } else {
            let (registrar, key) = authenticate_key(&access, token)
                .await
                .map_err(|e| e.into_response())?;
            (registrar, None, Some(key))
        };

        let namespace = parts
            .headers
            .get(NAMESPACE_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let Some(namespace) = namespace else {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Bastion-Namespace is required",
            ));
        };
        let caller = Caller::Registrar {
            registrar: registrar.id,
            name: registrar.name.clone(),
            namespace: namespace.to_owned(),
            key: key.as_ref().map(|key| key.key.thumbprint().to_owned()),
        };
        // A key reaches the client named after its namespace, which is in the namespace
        // above. The registrar and the files must both hold that one too.
        let only = key
            .as_ref()
            .filter(|key| {
                key.outer() == Some(namespace)
                    && registrar.namespaces.allows(namespace)
                    && access.ceiling_files.manages(namespace)
            })
            .map(|key| key.namespace.clone());
        let registrar = match &key {
            Some(key) => key.narrow(registrar),
            None => registrar,
        };
        if !is_namespace(namespace) || !(only.is_some() || registrar.namespaces.allows(namespace)) {
            tracing::warn!(registrar = %registrar.name, namespace, "Namespace refused");
            access
                .audit_log()
                .record(
                    &caller,
                    AuditAction::RegistrarRejected,
                    format!("namespace {namespace}"),
                    Some("the registrar does not hold this namespace".into()),
                )
                .await;
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "access_denied",
                "this registrar does not hold that namespace",
            ));
        }

        let namespace = namespace.to_owned();
        // The one client takes the entries for its own id as a namespace, so that what it
        // alone needs is not in an entry which every client beside it shares.
        let bounded_by = only.as_deref().unwrap_or(&namespace);
        let resolved = access
            .ceiling_files
            .ceiling(bounded_by, &registrar.ceiling_for(bounded_by));
        for error in &resolved.skipped {
            tracing::error!(%error, "Left a file out of a registrar ceiling");
        }
        Ok(Self {
            caller,
            scope: ClientScope::Namespace {
                registrar: Box::new(registrar),
                namespace,
                only,
                ceiling: Box::new(resolved.ceiling),
                skipped: !resolved.skipped.is_empty(),
            },
            credential,
            dry_run,
        })
    }
}

/// The caller of a publisher route: whoever may use the client routes ([`ClientAccess`]), or a
/// publisher manager. A manager is a person's token which holds `bastion:client:publishers`,
/// for an account that has the `bastion:publishers` role on the client the token was issued
/// to, on a request which carries that client's secret in [`SERVICE_SECRET_HEADER`].
///
/// The secret means the client's service makes the request, so whatever it checks first (who
/// owns a repository, say) cannot be skipped by a person calling Bastion with their token.
///
/// A manager reaches only that client (anything else is a `404`, as it is for a registrar) and
/// may only manage publishers, which it may configure as an administrator may. A route which takes [`ClientAccess`] instead refuses a manager outright, so the
/// ceiling, the grants schema, secrets and everything else stay out of its reach: a handler has
/// to ask for this type to be reachable by one.
#[derive(Debug)]
pub struct PublisherAccess(ClientAccess);

impl Deref for PublisherAccess {
    type Target = ClientAccess;

    fn deref(&self) -> &ClientAccess {
        &self.0
    }
}

impl<St> FromRequestParts<St> for PublisherAccess
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &St,
    ) -> std::result::Result<Self, Self::Rejection> {
        Self::extract::<Clients, St>(parts, state).await
    }
}

impl PublisherAccess {
    /// The caller, where an administrator's token needs the scope `S`.
    async fn extract<S, St>(parts: &mut Parts, state: &St) -> std::result::Result<Self, Response>
    where
        S: AdminScope,
        AccessState: FromRef<St>,
        St: Send + Sync,
    {
        let access = AccessState::from_ref(state);
        let dry_run = dry_run_requested(parts.uri.query())?;
        // Whoever the client routes accept is accepted here, and a refusal is theirs.
        let refused = match ClientAccess::extract::<S, St>(parts, state).await {
            Ok(access) => return Ok(Self(access)),
            Err(refused) => refused,
        };

        // Otherwise, a person's token with the scope: never a session, whose reach is an
        // administrator's.
        let Ok(account) = Account::<ClientPublishers>::from_request_parts(parts, state).await
        else {
            return Err(refused);
        };
        if account.via() != Via::Token {
            return Err(refused);
        }
        let Some(client) = account.client().map(str::to_owned) else {
            return Err(refused);
        };
        let account = account.id();
        let active = access
            .db
            .accounts()
            .get_by_id(account)
            .await
            .map_err(|e| Error::from(e).into_response())?
            .is_some_and(|account| account.is_active());
        if !active {
            return Err(refused);
        }
        let has_role = access
            .db
            .account_grants()
            .for_account(account)
            .await
            .map_err(|e| Error::from(e).into_response())?
            .into_iter()
            .any(|record| {
                record.client == client
                    && record
                        .roles
                        .iter()
                        .any(|role| role == crate::models::roles::PUBLISHERS_ROLE)
            });
        // A token with the scope and no role on its client is what it was before: refused.
        if !has_role {
            return Err(refused);
        }

        let from_service = match parts
            .headers
            .get(SERVICE_SECRET_HEADER)
            .and_then(|value| value.to_str().ok())
        {
            Some(secret) => {
                let found = access
                    .db
                    .clients()
                    .get(&client)
                    .await
                    .map_err(|e| Error::from(e).into_response())?;
                match found {
                    Some(found) => found.verify_service(secret).await,
                    None => false,
                }
            }
            None => false,
        };
        if !from_service {
            tracing::debug!(client_id = %client, "A publisher manager without the service secret");
            return Err(error_response(
                StatusCode::FORBIDDEN,
                "access_denied",
                "publishers are managed through the client's own service, which sends its \
                 secret in Bastion-Service-Secret",
            ));
        }

        Ok(Self(ClientAccess {
            caller: Caller::Manager { account },
            scope: ClientScope::Manager { client },
            credential: None,
            dry_run,
        }))
    }
}

/// A caller of a client route which only reads: whoever [`ClientAccess`] accepts, and an
/// administrator's token which may read clients and not change them.
///
/// A route which changes something must take [`ClientAccess`].
#[derive(Debug)]
pub struct ClientRead(ClientAccess);

impl Deref for ClientRead {
    type Target = ClientAccess;

    fn deref(&self) -> &ClientAccess {
        &self.0
    }
}

impl<St> FromRequestParts<St> for ClientRead
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &St,
    ) -> std::result::Result<Self, Self::Rejection> {
        ClientAccess::extract::<ReadsClients, St>(parts, state)
            .await
            .map(Self)
    }
}

/// A caller of a publisher route which only reads: whoever [`PublisherAccess`] accepts, and an
/// administrator's token which may read clients and not change them.
///
/// A route which changes something must take [`PublisherAccess`].
#[derive(Debug)]
pub struct PublisherRead(PublisherAccess);

impl Deref for PublisherRead {
    type Target = PublisherAccess;

    fn deref(&self) -> &PublisherAccess {
        &self.0
    }
}

impl<St> FromRequestParts<St> for PublisherRead
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &St,
    ) -> std::result::Result<Self, Self::Rejection> {
        PublisherAccess::extract::<ReadsClients, St>(parts, state)
            .await
            .map(Self)
    }
}

#[cfg(test)]
mod tests {
    use data_encoding::BASE64URL_NOPAD;

    use super::*;

    #[test]
    fn a_credential_is_the_prefix_and_43_characters_of_base64url() {
        let secret = opaque::generate(PREFIX).unwrap();
        let random = secret.revealed().strip_prefix(PREFIX).expect("the prefix");
        assert_eq!(random.len(), 43);
        assert_eq!(BASE64URL_NOPAD.decode(random.as_bytes()).unwrap().len(), 32);
        assert_ne!(
            secret.revealed(),
            opaque::generate(PREFIX).unwrap().revealed()
        );
    }

    #[test]
    fn the_prefix_is_not_the_api_tokens() {
        assert!(!PREFIX.starts_with(super::super::api_tokens::PREFIX));
        assert!(!super::super::api_tokens::PREFIX.starts_with(PREFIX));
    }
}
