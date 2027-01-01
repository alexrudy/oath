//! Extractors that authenticate a caller of Bastion's own API **and check its scope**.
//!
//! A handler that takes one of these has a caller that has already passed the check. There is no
//! `require_scope` call to forget, and a route cannot name a scope that doesn't belong on it:
//! `Admin<Openid>` does not compile.
//!
//! | Extractor | Accepts | Scope parameter |
//! |---|---|---|
//! | [`Admin<S>`] | an administrator's **session**, or the **local** token or an **API token** holding `S` | [`AdminScope`] |
//! | [`Account<S>`] | any active **session**, or a **user's** token holding `S` | [`AccountScope`] |
//! | [`UserToken<S>`] | a **user's** token holding `S`; never a session | [`ProtocolScope`] |
//!
//! Two more serve API tokens themselves: [`RecentAdmin`] is an administrator who has just
//! signed in (who alone may create one), and [`CurrentApiToken`] is the API token which
//! made the request (so that it may revoke itself).
//!
//! The scope is a zero-sized marker type (see `scopes!`), because the stable alternative,
//! a const generic `&'static str`, does not exist yet. The markers are Bastion's own, closed
//! set of scopes (`SCOPES.md`): scopes that belong to other services pass through Bastion
//! unchecked.
//!
//! # Failing closed
//!
//! Each extractor refuses on the first thing it does not like:
//!
//! * A bearer token, if there is one, is the **only** credential considered. If it is bad the
//!   request is a `401`; there is no fall back to the cookie.
//! * The caller's *kind* is checked before its scope, so a user's or a publisher's token never
//!   passes an administrative route, whatever scopes it carries.
//! * A missing scope is a `403` with no hint of what it should have been.
//! * A request authenticated by cookie that changes state must be JSON (which a cross-site
//!   form cannot send), so the JSON API needs no CSRF token and cannot forget one.
//!
//! # A route with no extractor
//!
//! The types protect the routes that use them. A route that takes none is open, and nothing
//! in the types notices. [`audit`] is a layer that does: install it with
//! [`Router::route_layer`](axum::Router::route_layer), mark the routes that are meant to be
//! open with [`public`], and any route whose handler never made an access decision answers
//! `500` and logs an error. It *detects* an unprotected route (the handler has run by then)
//! rather than preventing one; the point is that it is loud, and fails in tests.

// Not every extractor and accessor here is used by a route yet; some are only exercised
// by tests.
#![allow(dead_code)]

use crate::auth::state::AccessState;
use crate::models::{AccountId, TokenId};
use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::{FromRef, FromRequestParts, Request};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::header::CONTENT_TYPE;
use http::request::Parts;
use http::{HeaderMap, Method, StatusCode};
use oath_types::{Scope, ScopeSet};

use super::middleware::{AuthenticatedActor, AuthenticatedUser, Principal, actor, bearer_token};
use crate::error::Error;
use crate::scope::BastionScope;

mod sealed {
    pub trait Sealed {}
}

/// What a route needs a token to hold. Implemented by the markers made by `scopes!` and by
/// [`All`] and [`Any`]; nothing else can implement it.
pub trait ScopeRequirement: sealed::Sealed + 'static {
    /// Whether `granted` satisfies the requirement.
    fn satisfied_by(granted: &ScopeSet) -> bool;

    /// The scopes the requirement names.
    fn scopes() -> Vec<Scope>;

    /// The requirement in words, for logs. Never for a response: an administrative scope is not
    /// something to tell a caller who lacks it.
    fn describe() -> String {
        join(&Self::scopes(), " ")
    }
}

/// A scope a user grants an OpenID Connect client (`openid`, `email`).
pub trait ProtocolScope: ScopeRequirement {}

/// A self-service scope: a user grants it to a client to act on the user's own account
/// (`bastion:account`).
pub trait AccountScope: ScopeRequirement {}

/// An administrative scope. These are [reserved](BastionScope::is_reserved): only Bastion puts them in
/// a token, and only the local-access token and administrators' API tokens hold them.
pub trait AdminScope: ScopeRequirement {}

fn join(scopes: &[Scope], separator: &str) -> String {
    scopes
        .iter()
        .map(Scope::as_str)
        .collect::<Vec<_>>()
        .join(separator)
}

/// How a scope may come to be in a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeClass {
    /// Granted by the user, on the consent page.
    Protocol,
    /// Granted by the user, on the consent page, to act on the user's own account.
    SelfService,
    /// Never granted by OAuth. Only Bastion grants it, to the local token or an API token.
    Administrative,
}

/// Declare scope markers, once, with everything that must agree about them.
///
/// Each line is `Marker => SCOPE, ClassTrait, ScopeClass::Variant;` and makes a marker type
/// that is a [`ScopeRequirement`] of exactly that scope, and a member of the class. A test
/// checks that the class agrees with [`BastionScope::is_reserved`], which is what every place a
/// scope enters a token consults, so a scope cannot be an administrative requirement here
/// and grantable there.
macro_rules! scopes {
    ($($(#[$meta:meta])* $name:ident => $scope:expr, $class:ident, $kind:ident;)*) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Copy)]
            pub struct $name;

            impl sealed::Sealed for $name {}

            impl ScopeRequirement for $name {
                fn satisfied_by(granted: &ScopeSet) -> bool {
                    granted.has(&$scope)
                }

                fn scopes() -> Vec<Scope> {
                    vec![$scope]
                }
            }

            impl $class for $name {}
        )*

        /// Every marker, with its scope and class.
        #[cfg(test)]
        fn markers() -> Vec<(&'static str, Scope, ScopeClass)> {
            vec![$((stringify!($name), $scope, ScopeClass::$kind)),*]
        }
    };
}

scopes! {
    /// `openid`.
    Openid => Scope::OPENID, ProtocolScope, Protocol;
    /// `email`.
    Email => Scope::EMAIL, ProtocolScope, Protocol;
    /// `bastion:account`: a user's token managing the user's own account.
    AccountSelf => Scope::BASTION_ACCOUNT, AccountScope, SelfService;
    /// `bastion:client:publishers`: a user's token managing the trusted publishers of the
    /// client it was issued to.
    ClientPublishers => Scope::BASTION_CLIENT_PUBLISHERS, AccountScope, SelfService;
    /// `bastion:admin:clients`: OAuth clients and their trusted publishers.
    Clients => Scope::BASTION_CLIENTS, AdminScope, Administrative;
    /// `bastion:admin:accounts`: accounts and their registration links.
    Accounts => Scope::BASTION_ACCOUNTS, AdminScope, Administrative;
    /// `bastion:admin:clients:read`: reading what [`Clients`] manages. A route which only reads
    /// takes [`ClientsReader`], since this marker alone would refuse a holder of [`Clients`].
    ClientsRead => Scope::BASTION_CLIENTS_READ, AdminScope, Administrative;
    /// `bastion:admin:accounts:read`: reading what [`Accounts`] manages. A route which only
    /// reads takes [`AccountsReader`].
    AccountsRead => Scope::BASTION_ACCOUNTS_READ, AdminScope, Administrative;
}

/// Every one of a tuple of requirements: `All<(Clients, Accounts)>`. A type-level combinator.
#[derive(Debug)]
pub struct All<T>(PhantomData<fn() -> T>);

/// At least one of a tuple of requirements: `Any<(Clients, Accounts)>`. A type-level combinator.
#[derive(Debug)]
pub struct Any<T>(PhantomData<fn() -> T>);

macro_rules! combine {
    ($($t:ident),+) => {
        impl<$($t: ScopeRequirement),+> sealed::Sealed for All<($($t,)+)> {}
        impl<$($t: ScopeRequirement),+> sealed::Sealed for Any<($($t,)+)> {}

        impl<$($t: ScopeRequirement),+> ScopeRequirement for All<($($t,)+)> {
            fn satisfied_by(granted: &ScopeSet) -> bool {
                true $(&& $t::satisfied_by(granted))+
            }

            fn scopes() -> Vec<Scope> {
                let mut scopes = Vec::new();
                $(scopes.extend($t::scopes());)+
                scopes
            }
        }

        impl<$($t: ScopeRequirement),+> ScopeRequirement for Any<($($t,)+)> {
            fn satisfied_by(granted: &ScopeSet) -> bool {
                false $(|| $t::satisfied_by(granted))+
            }

            fn scopes() -> Vec<Scope> {
                let mut scopes = Vec::new();
                $(scopes.extend($t::scopes());)+
                scopes
            }

            fn describe() -> String {
                join(&Self::scopes(), " or ")
            }
        }

        // A combination is of a class when everything in it is.
        impl<$($t: ProtocolScope),+> ProtocolScope for All<($($t,)+)> {}
        impl<$($t: ProtocolScope),+> ProtocolScope for Any<($($t,)+)> {}
        impl<$($t: AccountScope),+> AccountScope for All<($($t,)+)> {}
        impl<$($t: AccountScope),+> AccountScope for Any<($($t,)+)> {}
        impl<$($t: AdminScope),+> AdminScope for All<($($t,)+)> {}
        impl<$($t: AdminScope),+> AdminScope for Any<($($t,)+)> {}
    };
}

combine!(A, B);
combine!(A, B, C);
combine!(A, B, C, D);

/// Clients and trusted publishers.
pub type ClientsAdmin = Admin<Clients>;

/// Accounts and registration links.
pub type AccountsAdmin = Admin<Accounts>;

/// Either scope which lets a token read clients.
pub type ReadsClients = Any<(Clients, ClientsRead)>;

/// Whoever may read clients, trusted publishers and registrars. Only for a route which changes
/// nothing.
pub type ClientsReader = Admin<ReadsClients>;

/// Whoever may read accounts. Only for a route which changes nothing.
pub type AccountsReader = Admin<Any<(Accounts, AccountsRead)>>;

/// A person, or a token acting for them, managing their own account.
pub type SelfService = Account<AccountSelf>;

/// A user's token that carries `openid`.
pub type OpenidUser = UserToken<Openid>;

// ----------------------------------------------------------------------------
// The audit layer
// ----------------------------------------------------------------------------

/// Whether a request's handler made an access decision. Shared between the [`audit`] layer,
/// which makes it, and the extractors, which set it.
#[derive(Debug, Clone, Default)]
struct Checked(Arc<AtomicBool>);

impl Checked {
    fn mark(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn is_marked(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Note that an access decision is being made for this request, pass or fail. (If it fails the
/// handler does not run, and the response is the refusal.)
pub fn mark_checked(parts: &Parts) {
    if let Some(checked) = parts.extensions.get::<Checked>() {
        checked.mark();
    }
}

/// A layer that refuses a response whose handler never made an access decision.
///
/// Install it on the routes with [`Router::route_layer`](axum::Router::route_layer), after
/// adding them: that applies it only to requests that matched a route, so an unknown path is
/// an ordinary `404` and not a fault. A handler has decided access if it took an extractor from
/// this module, or the route is marked [`public`]. One that did neither is a route someone
/// forgot to protect: it answers `500` and logs an error naming it.
pub async fn audit(mut request: Request, next: Next) -> Response {
    let checked = Checked::default();
    request.extensions_mut().insert(checked.clone());
    let method = request.method().clone();
    let path = request.uri().path().to_owned();

    let response = next.run(request).await;

    if checked.is_marked() {
        return response;
    }
    tracing::error!(
        %method,
        %path,
        "UNPROTECTED ROUTE: the handler made no access decision. Take an access extractor, \
         or mark the route `public` if it is meant to be open"
    );
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

/// Mark a route as meant to be open to anyone, for the [`audit`] layer.
///
/// `get(handler).layer(axum::middleware::from_fn(public))`
pub async fn public(request: Request, next: Next) -> Response {
    if let Some(checked) = request.extensions().get::<Checked>() {
        checked.mark();
    }
    next.run(request).await
}

// ----------------------------------------------------------------------------
// Credentials
// ----------------------------------------------------------------------------

/// A session (cookie) caller. State-changing requests must be JSON: that is what a cross-site
/// form cannot send without a preflight, so no CSRF token is needed.
async fn session(parts: &mut Parts, state: &AccessState) -> Result<AuthenticatedUser, Error> {
    let user = super::middleware::cookie_user(parts, state)
        .await?
        .ok_or_else(Error::unauthorized)?;

    let safe = matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe && !is_json(&parts.headers) {
        tracing::debug!(method = %parts.method, "Session request that changes state is not JSON");
        return Err(Error::csrf(
            "a request authenticated by session must be JSON",
        ));
    }
    Ok(user)
}

/// Whether the request body is declared to be JSON.
fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .is_some_and(|essence| {
            essence.eq_ignore_ascii_case("application/json")
                || essence
                    .rsplit_once('+')
                    .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("json"))
        })
}

/// The token's actor, if the request has a bearer token. A bad one is an error.
async fn bearer(parts: &Parts, state: &AccessState) -> Result<Option<AuthenticatedActor>, Error> {
    let Some(token) = bearer_token(&parts.headers)? else {
        return Ok(None);
    };
    let locality = state.local_policy.check(&parts.headers, &parts.extensions);
    Ok(Some(
        actor(token, locality, state)
            .await?
            .ok_or_else(Error::unauthorized)?,
    ))
}

// ----------------------------------------------------------------------------
// Admin
// ----------------------------------------------------------------------------

/// Who an [`Admin`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// An administrator signed in to the web UI.
    Session {
        /// Their account.
        account: AccountId,
    },
    /// A script holding the local-access token.
    Local {
        /// The token's id.
        token: TokenId,
    },
    /// A script holding an administrator's API token.
    ApiToken {
        /// The administrator the token acts for.
        account: AccountId,
        /// The token's id.
        token: TokenId,
    },
    /// A person's token holding `bastion:client:publishers`, issued to a client on which the
    /// account has the `bastion:publishers` role, and sent by that client's service. Never an [`Admin`], and only
    /// [`PublisherAccess`](super::registrar::PublisherAccess) makes one.
    Manager {
        /// The account.
        account: AccountId,
    },
    /// A host holding a registrar's credential, acting in one namespace. Never an
    /// [`Admin`]: see [`super::registrar`].
    Registrar {
        /// The registrar.
        registrar: crate::models::RegistrarId,
        /// Its name, so a log line says which host it is.
        name: String,
        /// The namespace the request declared.
        namespace: String,
        /// The thumbprint of the registrar key which signed the request's token, if one did.
        key: Option<String>,
    },
}

impl fmt::Display for Caller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Caller::Session { account } => write!(f, "session:{account}"),
            Caller::Local { token } => write!(f, "local:{token}"),
            Caller::ApiToken { account, token } => {
                write!(f, "api-token:{token} account:{account}")
            }
            Caller::Manager { account } => write!(f, "manager:{account}"),
            Caller::Registrar {
                registrar,
                name,
                namespace,
                key,
            } => {
                write!(f, "registrar:{registrar} ({name}) namespace:{namespace}")?;
                match key {
                    Some(key) => write!(f, " key:{key}"),
                    None => Ok(()),
                }
            }
        }
    }
}

/// An administrator: a signed-in administrator, or the local-access token or an
/// administrator's API token holding the scope `S`.
///
/// Only [`AdminScope`]s: a user's or a publisher's token is refused, whatever it holds.
pub struct Admin<S: AdminScope> {
    caller: Caller,
    granted: Option<ScopeSet>,
    _scope: PhantomData<fn() -> S>,
}

impl<S: AdminScope> fmt::Debug for Admin<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admin")
            .field("requires", &S::describe())
            .field("caller", &self.caller)
            .finish()
    }
}

impl<S: AdminScope> Admin<S> {
    /// Who is calling, for logs and audit records.
    pub fn caller(&self) -> &Caller {
        &self.caller
    }

    /// The administrator's account, or `None` for the local token.
    pub fn account(&self) -> Option<AccountId> {
        match self.caller {
            Caller::Session { account } | Caller::ApiToken { account, .. } => Some(account),
            Caller::Local { .. } | Caller::Registrar { .. } | Caller::Manager { .. } => None,
        }
    }

    /// Refuse an API token, for something which would create or take over an
    /// administrator. Revoking the token would not take back the access that made.
    pub fn refuse_api_token(&self) -> Result<(), Error> {
        match self.caller {
            Caller::Session { .. } | Caller::Local { .. } => Ok(()),
            Caller::ApiToken { .. } | Caller::Registrar { .. } | Caller::Manager { .. } => {
                tracing::warn!(
                    caller = %self.caller,
                    "An API token may not create or take over an administrator"
                );
                Err(Error::forbidden())
            }
        }
    }

    /// Whether the caller holds `scope`.
    ///
    /// This is a question, not a gate: the route's own scope has already passed. It is for
    /// limits that depend on the data, such as "may only grant what you hold". A signed-in
    /// administrator is not limited by scopes, so holds everything.
    pub fn holds(&self, scope: &Scope) -> bool {
        self.granted
            .as_ref()
            .is_none_or(|granted| granted.has(scope))
    }

    /// Whether the caller holds every scope in `scopes`.
    pub fn holds_all(&self, scopes: &ScopeSet) -> bool {
        scopes.iter().all(|scope| self.holds(scope))
    }
}

impl<S: AdminScope, St> FromRequestParts<St> for Admin<S>
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let state = &AccessState::from_ref(state);
        mark_checked(parts);

        let (caller, granted) = match bearer(parts, state).await? {
            Some(actor) => {
                let caller = match actor.principal {
                    Principal::Local => Caller::Local { token: actor.token },
                    Principal::Administrator(account) => Caller::ApiToken {
                        account,
                        token: actor.token,
                    },
                    Principal::User(_) | Principal::Publisher(_) => {
                        tracing::debug!(principal = %actor.principal, "This token is not an administrator's");
                        return Err(Error::forbidden());
                    }
                };
                if !S::satisfied_by(&actor.scope) {
                    tracing::debug!(
                        required = %S::describe(),
                        %caller,
                        "Token lacks the required scope"
                    );
                    return Err(Error::forbidden());
                }
                if matches!(caller, Caller::ApiToken { .. }) {
                    // Names both the person and the credential.
                    tracing::info!(
                        %caller,
                        method = %parts.method,
                        path = %parts.uri.path(),
                        "Administration by API token"
                    );
                }
                (caller, Some(actor.scope))
            }
            None => {
                let user = session(parts, state).await?;
                if !user.admin {
                    tracing::debug!(account = %user.id, "Session is not an administrator's");
                    return Err(Error::forbidden());
                }
                (Caller::Session { account: user.id }, None)
            }
        };

        Ok(Self {
            caller,
            granted,
            _scope: PhantomData,
        })
    }
}

// ----------------------------------------------------------------------------
// API tokens
// ----------------------------------------------------------------------------

/// An administrator's session whose person signed in recently. Never a bearer token of
/// any kind: this is who may create a credential which outlasts the session.
#[derive(Debug)]
pub struct RecentAdmin {
    account: AccountId,
}

impl RecentAdmin {
    /// The administrator's account.
    pub fn account(&self) -> AccountId {
        self.account
    }
}

impl<St> FromRequestParts<St> for RecentAdmin
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let access = &AccessState::from_ref(state);
        mark_checked(parts);

        // A bad token is a `401` as everywhere. A good one is still not a person.
        if let Some(actor) = bearer(parts, access).await? {
            tracing::debug!(principal = %actor.principal, "A token cannot do what needs a person");
            return Err(Error::forbidden());
        }
        let user = session(parts, access).await?;
        if !user.admin {
            tracing::debug!(account = %user.id, "Session is not an administrator's");
            return Err(Error::forbidden());
        }
        if !user.signed_in_recently(access.db.clock().now()) {
            tracing::debug!(account = %user.id, "Session did not sign in recently");
            return Err(Error::reauthentication_required());
        }
        Ok(Self { account: user.id })
    }
}

/// The API token which made the request, whatever its scope. Nothing else is accepted.
#[derive(Debug)]
pub struct CurrentApiToken {
    id: TokenId,
}

impl CurrentApiToken {
    /// The token's id.
    pub fn id(&self) -> TokenId {
        self.id
    }
}

impl<St> FromRequestParts<St> for CurrentApiToken
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let access = &AccessState::from_ref(state);
        mark_checked(parts);

        let actor = bearer(parts, access)
            .await?
            .ok_or_else(Error::unauthorized)?;
        let Principal::Administrator(_) = actor.principal else {
            tracing::debug!(principal = %actor.principal, "Only an API token is an API token");
            return Err(Error::forbidden());
        };
        Ok(Self { id: actor.token })
    }
}

// ----------------------------------------------------------------------------
// Account
// ----------------------------------------------------------------------------

/// How an [`Account`] caller authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// A person, signed in to the web UI.
    Session,
    /// A client acting for a person, with a token.
    Token,
}

/// An account a caller has been shown to be allowed to manage. A handler gets one from
/// [`Account::manage`] or [`AuthenticatedUser::manage`], so a function that takes one cannot be
/// handed an arbitrary path segment.
///
/// An [`AccountId`] only says which account. This says the caller may manage it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ManagedAccount(AccountId);

impl ManagedAccount {
    /// The one rule for who manages which account, for an `/account/{account}/...` path
    /// segment: anyone manages their own, named `@me` or by its id, and only an administrator
    /// manages another. `admin` is whether the caller may exercise that right here.
    pub fn authorize(segment: &str, caller: AccountId, admin: bool) -> Result<Self, Error> {
        if segment == "@me" {
            return Ok(Self(caller));
        }

        let account: AccountId = segment
            .parse()
            .map_err(|_| Error::invalid_request("an account is identified by its id"))?;
        if account == caller || admin {
            Ok(Self(account))
        } else {
            // Authenticated, but not allowed to manage this account.
            tracing::debug!(%account, %caller, "Not allowed to manage another account");
            Err(Error::forbidden())
        }
    }

    /// The account's id.
    pub fn id(self) -> AccountId {
        self.0
    }
}

impl fmt::Display for ManagedAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A person managing their own account: any active session, or a user's token holding the
/// scope `S` (a client acting for that person).
///
/// A token only ever reaches its own account. The administrator's right to manage any account
/// is a right of the *session*, and is not extended to tokens.
pub struct Account<S: AccountScope> {
    id: AccountId,
    admin: bool,
    via: Via,
    client: Option<String>,
    _scope: PhantomData<fn() -> S>,
}

impl<S: AccountScope> fmt::Debug for Account<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("requires", &S::describe())
            .field("id", &self.id)
            .field("via", &self.via)
            .finish()
    }
}

impl<S: AccountScope> Account<S> {
    /// The caller's own account.
    pub fn id(&self) -> AccountId {
        self.id
    }

    /// How the caller authenticated.
    pub fn via(&self) -> Via {
        self.via
    }

    /// The OAuth client the caller's token was issued to. `None` for a session.
    pub fn client(&self) -> Option<&str> {
        self.client.as_deref()
    }

    /// The account named by an `/account/{account}/...` path segment, if this caller may
    /// manage it: `@me`, or the caller's own id, for anyone; any other account only for an
    /// administrator's session.
    pub fn manage(&self, segment: &str) -> Result<ManagedAccount, Error> {
        ManagedAccount::authorize(segment, self.id, self.admin)
    }
}

impl<S: AccountScope, St> FromRequestParts<St> for Account<S>
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let state = &AccessState::from_ref(state);
        mark_checked(parts);

        let (id, admin, via, client) = match bearer(parts, state).await? {
            Some(actor) => {
                let Principal::User(account) = actor.principal else {
                    tracing::debug!(principal = %actor.principal, "Only a user's token manages an account");
                    return Err(Error::forbidden());
                };
                if !S::satisfied_by(&actor.scope) {
                    tracing::debug!(
                        required = %S::describe(),
                        token = %actor.token,
                        "Token lacks the required scope"
                    );
                    return Err(Error::forbidden());
                }
                (account, false, Via::Token, actor.client)
            }
            None => {
                let user = session(parts, state).await?;
                (user.id, user.admin, Via::Session, None)
            }
        };

        Ok(Self {
            id,
            admin,
            via,
            client,
            _scope: PhantomData,
        })
    }
}

/// A person managing an account by **session**, and never by a token.
///
/// For what changes how the account may be signed in to. Like [`Account`], a request that
/// changes state must be JSON.
pub struct SessionAccount {
    id: AccountId,
    admin: bool,
}

impl fmt::Debug for SessionAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionAccount")
            .field("id", &self.id)
            .finish()
    }
}

impl SessionAccount {
    /// The caller's own account.
    pub fn id(&self) -> AccountId {
        self.id
    }

    /// The account named by an `/account/{account}/...` path segment, if this caller may
    /// manage it: see [`Account::manage`].
    pub fn manage(&self, segment: &str) -> Result<ManagedAccount, Error> {
        ManagedAccount::authorize(segment, self.id, self.admin)
    }

    /// The caller's own account, which only they may name: `@me` or their own id, and not
    /// another account even for an administrator.
    pub fn own(&self, segment: &str) -> Result<ManagedAccount, Error> {
        let account = ManagedAccount::authorize(segment, self.id, false)?;
        debug_assert_eq!(account.id(), self.id);
        Ok(account)
    }
}

impl<St> FromRequestParts<St> for SessionAccount
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let access = &AccessState::from_ref(state);
        mark_checked(parts);

        if bearer(parts, access).await?.is_some() {
            tracing::debug!("A token does not change how an account is signed in to");
            return Err(Error::forbidden());
        }
        let user = session(parts, access).await?;
        Ok(Self {
            id: user.id,
            admin: user.admin,
        })
    }
}

// ----------------------------------------------------------------------------
// UserToken
// ----------------------------------------------------------------------------

/// A user's token holding the scope `S`, and nothing else: a session is not a token, and so is
/// a `401` here. The OpenID Connect `userinfo` endpoint is the example.
pub struct UserToken<S: ProtocolScope> {
    account: AccountId,
    scope: ScopeSet,
    audience: oath_types::token::Audience,
    token: TokenId,
    _scope: PhantomData<fn() -> S>,
}

impl<S: ProtocolScope> fmt::Debug for UserToken<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserToken")
            .field("requires", &S::describe())
            .field("account", &self.account)
            .field("audience", &self.audience)
            .finish()
    }
}

impl<S: ProtocolScope> UserToken<S> {
    /// The account the token is for.
    pub fn account(&self) -> AccountId {
        self.account
    }

    /// Everything the token was granted.
    pub fn scope(&self) -> &ScopeSet {
        &self.scope
    }

    /// The token's audience: the client it was issued to, or the resources it is for.
    pub fn audience(&self) -> &oath_types::token::Audience {
        &self.audience
    }

    /// The token's id, which revokes it.
    pub fn token(&self) -> TokenId {
        self.token
    }

    /// Whether the token was also granted `scope`: a question for what to *return* (the
    /// email, if `email` was granted), not a gate.
    pub fn holds(&self, scope: &Scope) -> bool {
        self.scope.has(scope)
    }
}

impl<S: ProtocolScope, St> FromRequestParts<St> for UserToken<S>
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let access = &AccessState::from_ref(state);
        mark_checked(parts);

        let actor = bearer(parts, access)
            .await?
            .ok_or_else(Error::unauthorized)?;
        let Principal::User(account) = actor.principal else {
            tracing::debug!(principal = %actor.principal, "Only a user's token is a user's");
            return Err(Error::unauthorized());
        };
        if !S::satisfied_by(&actor.scope) {
            tracing::debug!(
                required = %S::describe(),
                token = %actor.token,
                "Token lacks the required scope"
            );
            return Err(Error::forbidden());
        }

        Ok(Self {
            account,
            scope: actor.scope,
            audience: actor.audience,
            token: actor.token,
            _scope: PhantomData,
        })
    }
}

// ----------------------------------------------------------------------------
// UncheckedActor
// ----------------------------------------------------------------------------

/// A token's holder, authenticated, but **granted nothing yet**: for the rare route whose
/// scope is only known at run time.
///
/// It can only be used through [`UncheckedActor::require`], which makes the check. Until that
/// has been called the [`audit`] layer counts the route as unprotected, so forgetting it is
/// caught, though not prevented. Prefer a typed extractor wherever the scope is known.
#[derive(Debug)]
pub struct UncheckedActor {
    actor: AuthenticatedActor,
    checked: Option<Checked>,
}

impl UncheckedActor {
    /// Require `scope` of the token, and get the actor.
    ///
    /// A [reserved](BastionScope::is_reserved) scope is only ever held by a local token or an
    /// API token, so it is also refused to any other kind of actor, whatever the token says.
    pub fn require(&self, scope: &Scope) -> Result<&AuthenticatedActor, Error> {
        if let Some(checked) = &self.checked {
            checked.mark();
        }
        let administers = matches!(
            self.actor.principal,
            Principal::Local | Principal::Administrator(_)
        );
        if scope.is_reserved() && !administers {
            tracing::debug!(%scope, principal = %self.actor.principal, "Reserved scope asked of a token which may not hold one");
            return Err(Error::forbidden());
        }
        self.actor.require_scope(scope)?;
        Ok(&self.actor)
    }
}

impl<St> FromRequestParts<St> for UncheckedActor
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let access = &AccessState::from_ref(state);
        // Authenticating is not yet an access decision, so a success is not marked: only
        // `require` is. A failure is a refusal, and the handler never runs, so it is.
        let actor = match bearer(parts, access).await {
            Ok(Some(actor)) => actor,
            Ok(None) => {
                mark_checked(parts);
                return Err(Error::unauthorized());
            }
            Err(error) => {
                mark_checked(parts);
                return Err(error);
            }
        };
        Ok(Self {
            actor,
            checked: parts.extensions.get::<Checked>().cloned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn set(scopes: &str) -> ScopeSet {
        scopes.parse().unwrap()
    }

    #[test]
    fn a_marker_is_satisfied_by_exactly_its_scope() {
        assert!(Clients::satisfied_by(&set("bastion:admin:clients")));
        assert!(Clients::satisfied_by(&set(
            "openid bastion:admin:clients email"
        )));
        assert!(!Clients::satisfied_by(&set("bastion:admin:accounts")));
        assert!(!Clients::satisfied_by(&set("openid email")));
        assert!(!Clients::satisfied_by(&ScopeSet::new()));
        assert!(
            !Clients::satisfied_by(&set("bastion:admin:clients:read")),
            "a longer scope is another scope"
        );
        assert!(
            !Clients::satisfied_by(&set("bastion")),
            "a prefix is another scope"
        );
    }

    #[test]
    fn all_needs_every_scope_and_any_needs_one() {
        type Both = All<(Clients, Accounts)>;
        type Either = Any<(Clients, Accounts)>;

        assert!(Both::satisfied_by(&set(
            "bastion:admin:clients bastion:admin:accounts"
        )));
        assert!(!Both::satisfied_by(&set("bastion:admin:clients")));
        assert!(!Both::satisfied_by(&ScopeSet::new()));

        assert!(Either::satisfied_by(&set("bastion:admin:accounts")));
        assert!(Either::satisfied_by(&set(
            "bastion:admin:clients bastion:admin:accounts"
        )));
        assert!(!Either::satisfied_by(&set("openid")));
        assert!(!Either::satisfied_by(&ScopeSet::new()));

        assert_eq!(
            Both::describe(),
            "bastion:admin:clients bastion:admin:accounts"
        );
        assert_eq!(
            Either::describe(),
            "bastion:admin:clients or bastion:admin:accounts"
        );
    }

    /// The class a marker is declared in must agree with what the rest of Bastion believes
    /// about the scope: only administrative scopes are reserved, and those are exactly the
    /// ones no OAuth flow may grant.
    #[test]
    fn a_scopes_class_agrees_with_whether_it_is_reserved() {
        for (name, scope, class) in markers() {
            assert_eq!(
                scope.is_reserved(),
                class == ScopeClass::Administrative,
                "{name} ({scope}) is {class:?}"
            );
        }
    }

    #[test]
    fn the_markers_are_distinct_valid_scopes() {
        let markers = markers();
        for (name, scope, _) in &markers {
            assert_eq!(
                Scope::new(scope.as_str().to_owned()).as_ref(),
                Ok(scope),
                "{name}"
            );
        }
        let mut seen = std::collections::HashSet::new();
        for (name, scope, _) in &markers {
            assert!(seen.insert(scope.clone()), "{name} repeats {scope}");
        }
    }

    #[test]
    fn json_content_types() {
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, value.parse().unwrap());
            headers
        };
        assert!(is_json(&with("application/json")));
        assert!(is_json(&with("application/json; charset=utf-8")));
        assert!(is_json(&with("Application/JSON")));
        assert!(is_json(&with("application/problem+json")));

        assert!(!is_json(&with("application/x-www-form-urlencoded")));
        assert!(!is_json(&with("multipart/form-data")));
        assert!(!is_json(&with("text/plain")));
        assert!(!is_json(&with("application/jsonp")));
        assert!(!is_json(&HeaderMap::new()), "no content type at all");
    }

    #[test]
    fn a_caller_is_named_for_the_log() {
        let account = AccountId::new(Uuid::nil());
        assert_eq!(
            Caller::Session { account }.to_string(),
            format!("session:{account}")
        );
        let token = TokenId::new(Uuid::nil());
        assert_eq!(
            Caller::Local { token }.to_string(),
            format!("local:{token}")
        );
        assert_eq!(
            Caller::ApiToken { account, token }.to_string(),
            format!("api-token:{token} account:{account}")
        );
    }
}
