//! Authentication extractors for protecting routes
//!
//! A request is authenticated in one of two ways:
//!
//! * A **session cookie** makes an [`AuthenticatedUser`]: a person using the
//!   web UI. Cookies are sent by browsers on their own, so routes that change
//!   an account take this and nothing else.
//! * A **bearer token** (`Authorization: Bearer ...`) makes an
//!   [`AuthenticatedActor`]: something acting with a token Bastion minted,
//!   limited to the token's scope. That is an OAuth client acting for the
//!   person who authorized it, a trusted publisher's workload, a local script,
//!   or a script holding an administrator's [API token](super::api_tokens).
//!
//! A route that takes either asks for [`Authenticated`]. Each extractor also
//! implements [`OptionalFromRequestParts`], for routes that only vary their
//! response by whether the caller is known: `Option<T>` is `None` when the
//! request carries no credentials of that kind, but a credential that is
//! present and bad is still an error, never a silent downgrade to anonymous.

use super::access::ManagedAccount;
use super::api_tokens;
use super::local::Locality;
use crate::auth::state::AccessState;
use crate::models::{AccountId, PublisherId, TokenId};
use axum::extract::FromRef;
use std::convert::Infallible;
use std::fmt;

use crate::{
    db::{COOKIE_KEY, Database},
    error::Error,
    models::TrustedPublisher,
};

use oath_types::{Scope, ScopeSet, token::OAuthErrorCode};

use axum::{
    extract::{FromRequestParts, OptionalFromRequestParts},
    response::{IntoResponse, IntoResponseParts, Response, ResponseParts},
};
use axum_extra::extract::{
    PrivateCookieJar,
    cookie::{Cookie, Key, SameSite},
};
use der::{SecretDocument, Sequence, asn1::OctetStringRef, zeroize::Zeroizing};
use http::{header::AUTHORIZATION, request::Parts};
use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use time::Duration;

/// Who made a request: a person with a session, or a bearer token's holder.
///
/// No route asks for this yet. The ones that take either want one of the two
/// specifically, and so name it.
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize)]
pub enum Authenticated {
    /// A person, by their session cookie.
    User(AuthenticatedUser),
    /// The holder of a bearer token.
    Actor(AuthenticatedActor),
}

/// Who holds a bearer token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "lowercase")]
pub enum Principal {
    /// A person, through an OAuth client they authorized. The token's subject
    /// is their account.
    User(AccountId),

    /// A trusted publisher's workload. The token's subject is the publisher.
    /// It acts for no account: it acts for the client its token is for.
    Publisher(PublisherId),

    /// Something on the same machine as Bastion, holding the token Bastion wrote for
    /// local scripts. The token's subject is [`LOCAL_SUBJECT`] and its audience is
    /// [`LOCAL_AUDIENCE`]. It acts for no account, and has no identity beyond its
    /// [token](AuthenticatedActor::token).
    ///
    /// This and [`Principal::Administrator`] are the kinds that hold the
    /// administrative scopes.
    Local,

    /// A script holding an administrator's [API token](super::api_tokens). Not
    /// [`Principal::User`], so that it never passes a self-service or `userinfo` route
    /// by accident: it administers, as this account.
    Administrator(AccountId),
}

impl Principal {
    /// The account acted for: a user's own. Nothing else acts for an account.
    ///
    /// An administrator's API token answers `None`: it does not act as the person, and
    /// its account is checked where the token is.
    pub fn account(self) -> Option<AccountId> {
        match self {
            Principal::User(account) => Some(account),
            Principal::Publisher(_) | Principal::Local | Principal::Administrator(_) => None,
        }
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Principal::User(account) => write!(f, "user:{account}"),
            Principal::Publisher(publisher) => write!(f, "publisher:{publisher}"),
            Principal::Local => f.write_str("local"),
            Principal::Administrator(account) => write!(f, "administrator:{account}"),
        }
    }
}

/// The `sub` of Bastion's local-access token. It is not an account id (which is a UUID), nor a
/// `workload:` subject, so it is never mistaken for a person or a publisher.
pub const LOCAL_SUBJECT: &str = "local:bootstrap";

/// The `aud` of Bastion's local-access token. Client ids in the `bastion:` namespace are
/// reserved so that no client can have it.
pub const LOCAL_AUDIENCE: &str = "bastion:local";

/// The audience of an API token, which was issued to no client. Client ids in the
/// `bastion:` namespace are reserved, so that no client can have it.
pub const API_TOKEN_AUDIENCE: &str = "bastion:api-token";

/// Authenticated actor information
///
/// An actor holds a bearer token and acts within the token's scope. A person
/// acts for their account; a publisher's workload acts for the client its token is
/// for. An actor is only as good as the token: a person's account must still be
/// active, and a publisher must still exist.
#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedActor {
    /// Who holds the token.
    pub principal: Principal,

    /// What the token permits. Check it with [`AuthenticatedActor::require_scope`].
    pub scope: ScopeSet,

    /// The token's audience: the resources it was issued for (RFC 8707), if the client asked
    /// for any, and otherwise the OAuth client it was issued to, or for a publisher the
    /// client it was minted for. An API token's is
    /// [`API_TOKEN_AUDIENCE`].
    pub audience: oath_types::token::Audience,

    /// The OAuth client the token was issued to. `None` for an API token, which was issued
    /// to none.
    pub client: Option<String>,

    /// The token's id, which revokes it.
    pub token: TokenId,
}

impl AuthenticatedActor {
    /// Refuse the request unless the token was granted `scope`.
    ///
    /// Only for scopes Bastion interprets. The rest are the vocabulary of the
    /// service that consumes the token, and are for it to check. And this is how a
    /// token is held to what it was *granted*: it is not how Bastion decides who
    /// may call an endpoint (see [`crate::db::scope`]).
    pub fn require_scope(&self, scope: &Scope) -> Result<(), Error> {
        if self.scope.has(scope) {
            Ok(())
        } else {
            // Authenticated, but the token does not allow this.
            tracing::debug!(%scope, token = %self.token, "Token lacks the required scope");
            Err(Error::forbidden())
        }
    }
}

/// Authenticated user information
///
/// A user is their account's `id`. The `email` is carried for display only.
#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedUser {
    /// The account's id.
    pub id: AccountId,
    /// The account's email address, for display.
    pub email: String,

    /// The user's display name.
    pub name: String,
    /// Whether this *session* may administer. It is the account's right, and only when
    /// the person signed in by a method that allows it: a [Tailscale](SignInMethod::Tailscale)
    /// session never may, whatever the account is. So it is `false` there, and every check
    /// of `admin` (and so each admin extractor) refuses it without knowing why.
    pub admin: bool,
    /// How the person signed in, which the cookie carries.
    pub method: SignInMethod,
    /// When the person signed in, which the cookie carries.
    #[serde(skip)]
    signed_in_at: Timestamp,
    /// Whether the session cookie is `Secure`, so that signing out removes it the same way.
    #[serde(skip)]
    secure_cookies: bool,
    #[serde(skip)]
    jar: Option<PrivateCookieJar<Key>>,
}

impl AuthenticatedUser {
    /// The account named by an `/account/{account}/...` path segment, if this user
    /// may manage it: `@me` is the user's own account, and any other account is
    /// for administrators only.
    pub fn manage(&self, segment: &str) -> Result<ManagedAccount, Error> {
        ManagedAccount::authorize(segment, self.id, self.admin)
    }

    /// This user as an administrator. Fails with [`Error::forbidden`] if the session may not
    /// administer.
    pub fn into_admin(self) -> Result<AdminUser, Error> {
        if self.admin {
            Ok(AdminUser { user: self })
        } else {
            // Authenticated, but not an admin.
            Err(Error::forbidden())
        }
    }

    /// Whether the person signed in recently enough to do something that outlasts the
    /// session, such as create an API token.
    pub fn signed_in_recently(&self, now: Timestamp) -> bool {
        now.duration_since(self.signed_in_at) <= RECENT_SIGN_IN
    }

    /// When the person proved who they are, for an app that wants to know (`auth_time`). `None`
    /// for a [Tailscale](SignInMethod::Tailscale) session, which proves whose device it is and
    /// not who is using it.
    pub fn authenticated_at(&self) -> Option<Timestamp> {
        match self.method {
            SignInMethod::Standard => Some(self.signed_in_at),
            SignInMethod::Tailscale => None,
        }
    }

    /// Sign out, by removing the session cookie. `None` if there is no cookie jar to remove it
    /// from.
    pub fn logout(self) -> Option<LogoutUser> {
        self.jar.map(|jar| LogoutUser {
            jar: jar.remove(cookie(self.id, self.signed_in_at, self.secure_cookies)),
        })
    }
}

/// Extract authenticated user from cookies
///
/// This takes the session cookie only. A bearer token never makes a user: see
/// [`AuthenticatedActor`] and [`Authenticated`].
impl<St> FromRequestParts<St> for AuthenticatedUser
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let access = &AccessState::from_ref(state);
        tracing::trace!("Attempting to extract authenticated user from request");
        cookie_user(parts, access)
            .await?
            .ok_or_else(Error::unauthorized)
    }
}

/// As above, for a page that serves signed-out visitors too: `None` without a usable
/// session cookie, whatever bearer token came with the request.
impl<St> OptionalFromRequestParts<St> for AuthenticatedUser
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &St,
    ) -> Result<Option<Self>, Self::Rejection> {
        let access = &AccessState::from_ref(state);
        cookie_user(parts, access).await
    }
}

/// Extract an actor from a bearer token.
impl<St> FromRequestParts<St> for AuthenticatedActor
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let access = &AccessState::from_ref(state);
        bearer_actor(parts, access)
            .await?
            .ok_or_else(Error::unauthorized)
    }
}

impl<St> OptionalFromRequestParts<St> for AuthenticatedActor
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &St,
    ) -> Result<Option<Self>, Self::Rejection> {
        let access = &AccessState::from_ref(state);
        bearer_actor(parts, access).await
    }
}

/// Extract whoever made the request: a bearer token if there is one, else a
/// session cookie.
///
/// A bearer token that is present is the only credential considered. If it is
/// bad, so is the request, even if a valid cookie came with it.
impl<St> FromRequestParts<St> for Authenticated
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let access = &AccessState::from_ref(state);
        authenticate(parts, access)
            .await?
            .ok_or_else(Error::unauthorized)
    }
}

impl<St> OptionalFromRequestParts<St> for Authenticated
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &St,
    ) -> Result<Option<Self>, Self::Rejection> {
        let access = &AccessState::from_ref(state);
        authenticate(parts, access).await
    }
}

#[allow(dead_code)]
async fn authenticate(
    parts: &mut Parts,
    state: &AccessState,
) -> Result<Option<Authenticated>, Error> {
    if let Some(actor) = bearer_actor(parts, state).await? {
        return Ok(Some(Authenticated::Actor(actor)));
    }
    Ok(cookie_user(parts, state).await?.map(Authenticated::User))
}

/// The user a session cookie was issued to.
///
/// `None` if there is no usable cookie, or it is for an account that no longer
/// exists (that is just an expired login; even if the same email is registered
/// again, that is a different account with a different id). A session for an
/// account that is no longer active is an error.
pub async fn cookie_user(
    parts: &mut Parts,
    state: &AccessState,
) -> Result<Option<AuthenticatedUser>, Error> {
    let jar: PrivateCookieJar<Key> = PrivateCookieJar::from_request_parts(parts, state)
        .await
        .unwrap();

    tracing::trace!(
        cookies = jar.iter().count(),
        "Private cookie jar extracted from request",
    );

    let Some(Session {
        account: account_id,
        signed_in_at,
        method,
    }) = read_session(&jar, state.db.clock().now())
    else {
        tracing::debug!("No usable session cookie available");
        return Ok(None);
    };
    tracing::debug!(%account_id, "Session cookie found");

    let Some(account) = state.db.accounts().get_by_id(account_id).await? else {
        tracing::debug!("Session cookie is for an account that no longer exists");
        return Ok(None);
    };

    if !account.status.is_active() {
        return Err(Error::unauthorized());
    }

    telemetry::record_user_id(&parts.extensions, account.id);
    Ok(Some(AuthenticatedUser {
        id: account.id,
        name: account.display_or_email().to_owned(),
        email: account.email,
        admin: account.admin && method.may_administer(),
        method,
        signed_in_at,
        secure_cookies: state.secure_cookies,
        jar: Some(jar),
    }))
}

/// The bearer token of a request, if it carries one.
///
/// `None` when there is no `Authorization` header, or it is for another scheme
/// (HTTP Basic, say), which is not ours to judge. A `Bearer` header that holds
/// no usable token is an error.
pub fn bearer_token(headers: &http::HeaderMap) -> Result<Option<&str>, Error> {
    let Some(value) = headers.get(AUTHORIZATION) else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| Error::unauthorized())?;

    // The scheme is case-insensitive (RFC 9110 §11.1).
    let (scheme, token) = value.split_once(' ').unwrap_or((value, ""));
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Ok(None);
    }

    match token.trim() {
        "" => Err(Error::unauthorized()),
        token => Ok(Some(token)),
    }
}

/// The actor an API token makes, if the token still works.
async fn api_token_actor(token: &str, state: &AccessState) -> Result<AuthenticatedActor, Error> {
    let info = api_tokens::authenticate(&state.api_tokens, &state.db, token).await?;
    Ok(AuthenticatedActor {
        principal: Principal::Administrator(info.account),
        scope: info.scope,
        audience: API_TOKEN_AUDIENCE.to_owned().into(),
        client: None,
        token: info.id,
    })
}

/// Returns the actor that the bearer token represents, if the token is valid.
///
/// A value with the [API token prefix](api_tokens::PREFIX) is looked up as an API token,
/// and any other is verified as a JWT. Neither falls back to the other.
///
/// `locality` is whether the request may use the local-access token: see
/// [`LocalPolicy`](super::local::LocalPolicy).
pub async fn actor(
    token: &str,
    locality: Locality,
    state: &AccessState,
) -> Result<Option<AuthenticatedActor>, Error> {
    if token.starts_with(api_tokens::PREFIX) {
        return api_token_actor(token, state).await.map(Some);
    }

    let claims: oath_types::token::TokenClaims<oath_types::token::OAuthClaims> = state
        .token_manager
        .verify_token(token, &state.db)
        .await
        .map_err(|error| match error {
            // A token that is not good is the caller's problem; anything else
            // (the database, say) is ours, and must not look like a bad token.
            Error::OAuth(ref oauth) if *oauth.kind() == OAuthErrorCode::JwtError => {
                tracing::debug!(%error, "Bearer token rejected");
                Error::unauthorized()
            }
            other => other,
        })?;

    // A refresh token only gets new tokens; it does not authenticate requests.
    if !claims.is_access_token() {
        tracing::debug!(jti = %claims.jti, "Bearer token is not an access token");
        return Err(Error::unauthorized());
    }

    // A token for another resource server is that server's, and is good here only if it
    // names Bastion (RFC 8707). Otherwise whoever receives it there could use it here.
    if claims.is_for_resource() && !claims.aud.contains(state.token_manager.issuer()) {
        tracing::debug!(jti = %claims.jti, aud = %claims.aud, "Bearer token is for another resource");
        return Err(Error::unauthorized());
    }

    let principal = match claims.account_id().map(AccountId::new) {
        // Bastion's own local-access token (see `Principal::Local`). It is named by its
        // subject *and* audience, so a token that has only one of them is nobody's.
        None if claims.sub == LOCAL_SUBJECT => {
            if !claims.aud.is_only(LOCAL_AUDIENCE) {
                tracing::debug!(aud = %claims.aud, "Local token has the wrong audience");
                return Err(Error::unauthorized());
            }
            // The same refusal as for a bad token, so that nothing is learned from it.
            if let Err(reason) = locality {
                tracing::warn!(jti = %claims.jti, %reason, "Local token refused: not local");
                return Err(Error::unauthorized());
            }
            Principal::Local
        }
        Some(account) => Principal::User(account),
        None => {
            let publisher = match TrustedPublisher::id_from_subject(&claims.sub) {
                Some(id) => state.db.trusted_publishers().get(id).await?,
                None => None,
            };
            // The token was minted for the publisher's client. One that names
            // another is not the publisher's, whatever it says it is.
            let Some(publisher) =
                publisher.filter(|publisher| claims.aud.is_only(&publisher.client_id))
            else {
                tracing::debug!(sub = %claims.sub, "Bearer token names no trusted publisher");
                return Err(Error::unauthorized());
            };
            Principal::Publisher(publisher.id)
        }
    };

    // A person's token is only good while their account is.
    if let Some(account) = principal.account() {
        let active = state
            .db
            .accounts()
            .get_by_id(account)
            .await?
            .is_some_and(|account| account.status.is_active());
        if !active {
            tracing::debug!(%account, "Bearer token is for an account that is gone or inactive");
            return Err(Error::unauthorized());
        }
    }

    let claims = claims.into_inner();
    let client = Some(claims.client().to_owned());

    Ok(Some(AuthenticatedActor {
        principal,
        scope: claims.scope.unwrap_or_default(),
        audience: claims.aud,
        client,
        token: TokenId::new(claims.jti),
    }))
}

/// The actor a bearer token makes, if the request carries one.
async fn bearer_actor(
    parts: &Parts,
    state: &AccessState,
) -> Result<Option<AuthenticatedActor>, Error> {
    let Some(token) = bearer_token(&parts.headers)? else {
        return Ok(None);
    };
    let locality = state.local_policy.check(&parts.headers, &parts.extensions);
    let actor = actor(token, locality, state).await?;
    if let Some(Principal::User(account) | Principal::Administrator(account)) =
        actor.as_ref().map(|actor| actor.principal)
    {
        telemetry::record_user_id(&parts.extensions, account);
    }
    Ok(actor)
}

/// Admin user information
#[derive(Debug, Clone, Serialize)]
pub struct AdminUser {
    /// The signed-in person.
    #[serde(flatten)]
    pub user: AuthenticatedUser,
}

impl AdminUser {
    /// The account's id.
    pub fn id(&self) -> AccountId {
        self.user.id
    }

    /// This administrator as the caller of an audited action.
    pub fn caller(&self) -> crate::auth::access::Caller {
        crate::auth::access::Caller::Session {
            account: self.user.id,
        }
    }
}

/// Extract an administrator from cookies
impl<St> FromRequestParts<St> for AdminUser
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let user =
            <AuthenticatedUser as FromRequestParts<St>>::from_request_parts(parts, state).await?;

        user.into_admin()
    }
}

/// A session whose sign-in proves the person: not a [Tailscale](SignInMethod::Tailscale)
/// one. Ask for this where a session changes how the account is signed in to (a passkey, a
/// password), which a device on a tailnet must not do.
#[derive(Debug, Clone, Serialize)]
pub struct StandardUser {
    /// The signed-in person.
    #[serde(flatten)]
    pub user: AuthenticatedUser,
}

impl std::ops::Deref for StandardUser {
    type Target = AuthenticatedUser;

    fn deref(&self) -> &AuthenticatedUser {
        &self.user
    }
}

impl<St> FromRequestParts<St> for StandardUser
where
    AccessState: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        let user =
            <AuthenticatedUser as FromRequestParts<St>>::from_request_parts(parts, state).await?;
        match user.method {
            SignInMethod::Standard => Ok(Self { user }),
            // Authenticated, but not by a method which may do this.
            SignInMethod::Tailscale => Err(Error::forbidden()),
        }
    }
}

/// The name of the session cookie.
pub const COOKIE_NAME: &str = "bastion-id";

/// How long a sign-in lasts. The cookie's `Max-Age` asks the browser to forget it, and
/// the server refuses it after this long whatever the browser did.
const SESSION_LIFETIME: Duration = Duration::hours(48);

/// How lately a person must have signed in for [`AuthenticatedUser::signed_in_recently`].
const RECENT_SIGN_IN: SignedDuration = SignedDuration::from_mins(10);

/// How a person signed in.
///
/// The cookie records it so that a session can be held to what its sign-in proves. The
/// rights of a session are the account's, less what the method does not allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SignInMethod {
    /// The account's own credential: a passkey or a password. All of the account's
    /// rights.
    Standard,

    /// The person's device is on a tailnet that Tailscale says they belong to (see
    /// `reference/TAILSCALE.md`). That identifies a device and not a person, so the session
    /// is for the person's own account only: it may not administer, and it may not change
    /// the account's credentials.
    Tailscale,
}

impl fmt::Display for SignInMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SignInMethod::Standard => "standard",
            SignInMethod::Tailscale => "tailscale",
        })
    }
}

impl SignInMethod {
    /// Whether a session may use an administrator's rights.
    fn may_administer(self) -> bool {
        matches!(self, SignInMethod::Standard)
    }

    /// The cookie's suffix. A [standard](SignInMethod::Standard) session has none, so that
    /// a cookie from before the method was recorded is a standard session, and a cookie
    /// that says `tailscale` is one only this code could have written.
    fn suffix(self) -> Option<&'static str> {
        match self {
            SignInMethod::Standard => None,
            SignInMethod::Tailscale => Some("tailscale"),
        }
    }

    /// `None` for a suffix that is not ours, which is no session at all.
    fn from_suffix(suffix: Option<&str>) -> Option<Self> {
        match suffix {
            None => Some(SignInMethod::Standard),
            Some("tailscale") => Some(SignInMethod::Tailscale),
            Some(_) => None,
        }
    }
}

/// What a session cookie holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Session {
    account: AccountId,
    signed_in_at: Timestamp,
    method: SignInMethod,
}

/// The session in the cookie, if there is one which is still good at `now`. A cookie that
/// does not hold both an account id and a sign-in time (say, one from before sessions
/// recorded the time) is no session at all.
///
/// The value is `account.time`, with `.tailscale` after it for a Tailscale session.
fn read_session(jar: &PrivateCookieJar<Key>, now: Timestamp) -> Option<Session> {
    let cookie = jar.get(COOKIE_NAME)?;
    let (account, rest) = cookie.value().split_once('.')?;
    let (signed_in_at, method) = match rest.split_once('.') {
        Some((signed_in_at, method)) => (signed_in_at, Some(method)),
        None => (rest, None),
    };
    let session = Session {
        account: account.parse().ok()?,
        signed_in_at: Timestamp::from_second(signed_in_at.parse().ok()?).ok()?,
        method: SignInMethod::from_suffix(method)?,
    };
    let age = now.duration_since(session.signed_in_at);
    (age.as_secs() < SESSION_LIFETIME.whole_seconds()).then_some(session)
}

/// What identifies the session of a request's cookie, if it has one which is still good at
/// `now`: the cookie's value. Whether the account still exists is not looked up.
pub(crate) fn session_binding(
    headers: &http::HeaderMap,
    key: &Key,
    now: Timestamp,
) -> Option<String> {
    let jar = PrivateCookieJar::from_headers(headers, key.clone());
    read_session(&jar, now)?;
    Some(jar.get(COOKIE_NAME)?.value().to_owned())
}

/// The session cookie for an account which has just signed in with its own credential.
/// Sessions are keyed by account id, so one does not outlive its account, even if the
/// email is later registered again. `secure` is the server's `secure_cookies`.
pub fn cookie(account_id: AccountId, now: Timestamp, secure: bool) -> Cookie<'static> {
    cookie_signed_in_at(account_id, now, secure)
}

/// The session cookie for a person who has just signed in with Tailscale.
pub fn tailscale_cookie(account_id: AccountId, now: Timestamp, secure: bool) -> Cookie<'static> {
    session_cookie(account_id, SignInMethod::Tailscale, now, secure)
}

/// [`cookie`], for a standard sign-in at a given time.
pub fn cookie_signed_in_at(
    account_id: AccountId,
    signed_in_at: Timestamp,
    secure: bool,
) -> Cookie<'static> {
    session_cookie(account_id, SignInMethod::Standard, signed_in_at, secure)
}

fn session_cookie(
    account_id: AccountId,
    method: SignInMethod,
    signed_in_at: Timestamp,
    secure: bool,
) -> Cookie<'static> {
    let mut value = format!("{account_id}.{}", signed_in_at.as_second());
    if let Some(suffix) = method.suffix() {
        value.push('.');
        value.push_str(suffix);
    }
    Cookie::build((COOKIE_NAME, value))
        .path("/")
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .max_age(SESSION_LIFETIME)
        .build()
}

/// A sign-out, carrying the cookie jar with the session removed, to send with the response.
#[derive(Debug)]
pub struct LogoutUser {
    jar: PrivateCookieJar<Key>,
}

impl IntoResponseParts for LogoutUser {
    type Error = Infallible;

    fn into_response_parts(self, res: ResponseParts) -> Result<ResponseParts, Self::Error> {
        self.jar.into_response_parts(res)
    }
}

impl IntoResponse for LogoutUser {
    fn into_response(self) -> Response {
        (self, ()).into_response()
    }
}

/// The cookie key as the ASN.1 structure it is stored in.
#[derive(Debug, Clone, Sequence)]
pub struct CookieKey<'a> {
    // An OCTET STRING, not an INTEGER: integers drop leading zero bytes, which
    // would make about one key in 256 unreadable.
    data: &'a OctetStringRef,
}

const PEM_LABEL: &str = "COOKIE JAR KEY";

/// Encode a cookie key as PEM, for storage under [`COOKIE_KEY`].
pub fn cookie_key_to_pem(key: &Key) -> Result<Zeroizing<String>, Error> {
    let key = CookieKey {
        data: OctetStringRef::new(key.master())
            .map_err(|error| Error::internal(format!("Invalid cookie key: {error}")))?,
    };
    let doc = SecretDocument::encode_msg(&key)
        .map_err(|error| Error::internal(format!("Invalid cookie key: {error}")))?;
    doc.to_pem(PEM_LABEL, der::pem::LineEnding::default())
        .map_err(|error| Error::internal(format!("Invalid cookie key: {error}")))
}

/// Load the cookie key from the database.
pub async fn read_cookie_key(database: &Database) -> Result<Key, Error> {
    let key_pem =
        database.keys().get(COOKIE_KEY).await?.ok_or_else(|| {
            Error::config("Cookie key not found. Run 'bastion keys generate' first.")
        })?;
    cookie_key_from_pem(&key_pem.pem)
}

/// Decode a cookie key from the PEM written by [`cookie_key_to_pem`].
pub fn cookie_key_from_pem(key_pem: &str) -> Result<Key, Error> {
    let (label, doc) = SecretDocument::from_pem(key_pem)
        .map_err(|error| Error::internal(format!("Invalid cookie key: {error}")))?;

    if label != PEM_LABEL {
        return Err(Error::internal(format!(
            "Invalid cookie key label: {label}"
        )));
    }

    let key: CookieKey = doc
        .decode_msg()
        .map_err(|error| Error::internal(format!("Invalid cookie key: {error}")))?;

    key.data
        .as_bytes()
        .try_into()
        .map_err(|error| Error::internal(format!("Invalid cookie key: {error}")))
}

#[cfg(test)]
mod test {
    use crate::models::{AccountId, TokenId};
    use axum_extra::extract::cookie::SameSite;
    use time::Duration;

    use super::{
        AuthenticatedActor, AuthenticatedUser, COOKIE_NAME, Principal, SignInMethod, bearer_token,
        cookie, cookie_key_from_pem, cookie_key_to_pem, cookie_signed_in_at, read_session,
        session_cookie,
    };
    use axum_extra::extract::PrivateCookieJar;
    use axum_extra::extract::cookie::{Cookie, Key};
    use http::{Request, header::AUTHORIZATION};
    use jiff::{SignedDuration, Timestamp};
    use oath_types::Scope;
    use uuid::Uuid;

    #[test]
    fn cookie_key_round_trips_through_pem() {
        let key = Key::generate();
        let pem = cookie_key_to_pem(&key).unwrap();

        assert!(pem.starts_with("-----BEGIN COOKIE JAR KEY-----"));
        assert_eq!(cookie_key_from_pem(&pem).unwrap().master(), key.master());
    }

    #[test]
    fn cookie_key_with_leading_zero_bytes_round_trips() {
        // A random key starts with 0x00 about once in 256 generations.
        let mut bytes = [0xAB_u8; 64];
        bytes[0] = 0;
        bytes[1] = 0;
        let key = Key::from(&bytes);

        let pem = cookie_key_to_pem(&key).unwrap();
        assert_eq!(cookie_key_from_pem(&pem).unwrap().master(), key.master());
    }

    #[test]
    fn malformed_cookie_key_pem_is_rejected() {
        assert!(cookie_key_from_pem("not a pem").is_err());

        let wrong_label = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        assert!(cookie_key_from_pem(wrong_label).is_err());
    }

    #[test]
    fn cookie_samesite_http_lax() {
        let cookie = cookie(AccountId::generate(), Timestamp::now(), false);
        assert_eq!(cookie.same_site(), Some(SameSite::Lax));
        assert!(cookie.http_only().unwrap());
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.max_age(), Some(Duration::hours(48)));
    }

    #[test]
    fn the_session_cookie_holds_the_account_id_and_when_it_signed_in() {
        let id = AccountId::generate();
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let jar = PrivateCookieJar::new(Key::generate()).add(cookie_signed_in_at(id, now, false));

        let session = read_session(&jar, now).expect("a session");
        assert_eq!(session.account, id);
        assert_eq!(session.signed_in_at, now);
    }

    #[test]
    fn the_session_cookie_holds_how_the_person_signed_in() {
        let id = AccountId::generate();
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let read = |cookie| read_session(&PrivateCookieJar::new(Key::generate()).add(cookie), now);

        assert_eq!(
            read(cookie_signed_in_at(id, now, false)).map(|s| s.method),
            Some(SignInMethod::Standard)
        );
        let tailscale = session_cookie(id, SignInMethod::Tailscale, now, false);
        assert_eq!(
            read(tailscale).map(|s| s.method),
            Some(SignInMethod::Tailscale)
        );
    }

    #[test]
    fn a_cookie_from_before_the_method_was_recorded_is_a_standard_session() {
        // The value is exactly what `cookie` always wrote.
        let id = AccountId::generate();
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let old = Cookie::new(COOKIE_NAME, format!("{id}.{}", now.as_second()));
        let jar = PrivateCookieJar::new(Key::generate()).add(old);

        let session = read_session(&jar, now).expect("a session");
        assert_eq!(session.method, SignInMethod::Standard);
        assert_eq!(session.account, id);
    }

    #[test]
    fn a_cookie_naming_another_method_is_no_session() {
        let id = AccountId::generate();
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        for method in ["", "admin", "standard", "tailscale.x", "Tailscale"] {
            let value = format!("{id}.{}.{method}", now.as_second());
            let jar = PrivateCookieJar::new(Key::generate()).add(Cookie::new(COOKIE_NAME, value));
            assert_eq!(read_session(&jar, now), None, "{method:?}");
        }
    }

    #[test]
    fn only_a_standard_session_may_administer() {
        assert!(SignInMethod::Standard.may_administer());
        assert!(!SignInMethod::Tailscale.may_administer());
    }

    #[test]
    fn a_session_ends_48_hours_after_signing_in() {
        let signed_in = Timestamp::from_second(1_700_000_000).unwrap();
        let jar = PrivateCookieJar::new(Key::generate()).add(cookie_signed_in_at(
            AccountId::generate(),
            signed_in,
            false,
        ));
        let after = |seconds| signed_in + SignedDuration::from_secs(seconds);

        assert!(read_session(&jar, after(48 * 3600 - 1)).is_some());
        assert!(read_session(&jar, after(48 * 3600)).is_none());
    }

    #[test]
    fn a_cookie_without_an_account_id_and_sign_in_time_is_no_session() {
        let jar = PrivateCookieJar::new(Key::generate());
        let now = Timestamp::now();
        assert_eq!(read_session(&jar, now), None);

        // Sessions used to be keyed by email, then by account id alone.
        for value in [
            "alice@example.com".to_owned(),
            AccountId::generate().to_string(),
            format!("{}.yesterday", AccountId::generate()),
        ] {
            let jar = jar.clone().add(Cookie::new(COOKIE_NAME, value.clone()));
            assert_eq!(read_session(&jar, now), None, "{value}");
        }
    }

    fn user(admin: bool) -> AuthenticatedUser {
        AuthenticatedUser {
            id: AccountId::generate(),
            name: "Alice".into(),
            email: "alice@example.com".into(),
            admin,
            method: SignInMethod::Standard,
            signed_in_at: Timestamp::now(),
            secure_cookies: false,
            jar: Some(PrivateCookieJar::new(Key::generate())),
        }
    }

    #[test]
    fn a_user_manages_their_own_account() {
        let user = user(false);
        assert_eq!(user.manage("@me").unwrap().id(), user.id);
        assert_eq!(user.manage(&user.id.to_string()).unwrap().id(), user.id);
    }

    #[test]
    fn a_user_cannot_manage_another_account() {
        let user = user(false);
        let other = Uuid::now_v7().to_string();
        assert!(user.manage(&other).is_err());
    }

    #[test]
    fn an_admin_manages_any_account() {
        let admin = user(true);
        let other = AccountId::generate();
        assert_eq!(admin.manage(&other.to_string()).unwrap().id(), other);
    }

    #[test]
    fn an_account_is_named_by_id_not_email() {
        let admin = user(true);
        assert!(admin.manage("alice@example.com").is_err());
        assert!(admin.manage("").is_err());
    }

    fn headers(authorization: Option<&str>) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        if let Some(value) = authorization {
            headers.insert(AUTHORIZATION, value.parse().unwrap());
        }
        headers
    }

    #[test]
    fn a_bearer_token_is_read_from_the_authorization_header() {
        assert_eq!(
            bearer_token(&headers(Some("Bearer abc"))).unwrap(),
            Some("abc")
        );
        assert_eq!(
            bearer_token(&headers(Some("bearer abc"))).unwrap(),
            Some("abc")
        );
        assert_eq!(
            bearer_token(&headers(Some("BEARER abc"))).unwrap(),
            Some("abc")
        );
        assert_eq!(
            bearer_token(&headers(Some("Bearer   abc  "))).unwrap(),
            Some("abc")
        );
    }

    #[test]
    fn no_authorization_or_another_scheme_is_no_bearer_token() {
        assert_eq!(bearer_token(&headers(None)).unwrap(), None);
        assert_eq!(
            bearer_token(&headers(Some("Basic dXNlcjpwdw=="))).unwrap(),
            None
        );
        assert_eq!(bearer_token(&headers(Some("Bearertoken"))).unwrap(), None);
        assert_eq!(bearer_token(&headers(Some(""))).unwrap(), None);
    }

    #[test]
    fn a_bearer_header_without_a_token_is_refused() {
        for header in ["Bearer", "Bearer ", "bearer    "] {
            assert!(bearer_token(&headers(Some(header))).is_err(), "{header:?}");
        }
    }

    #[test]
    fn an_authorization_header_that_is_not_text_is_refused() {
        let mut request = Request::builder().body(()).unwrap();
        request.headers_mut().insert(
            AUTHORIZATION,
            http::HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
        );
        assert!(bearer_token(request.headers()).is_err());
    }

    fn actor(scope: &str) -> AuthenticatedActor {
        let id = AccountId::generate();
        AuthenticatedActor {
            principal: Principal::User(id),
            scope: scope.parse().unwrap(),
            audience: "web-app".into(),
            client: Some("web-app".into()),
            token: TokenId::new(Uuid::now_v7()),
        }
    }

    #[test]
    fn an_actor_is_held_to_its_scope() {
        let actor = actor("openid publish");
        assert!(actor.require_scope(&Scope::OPENID).is_ok());
        assert!(actor.require_scope(&Scope::EMAIL).is_err());
    }

    #[test]
    fn a_scope_only_the_consumer_understands_grants_nothing_here() {
        // `email` is not implied by anything else, and `publish` is not a scope
        // Bastion interprets, so no scope Bastion checks is satisfied by it.
        let actor = actor("publish");
        for scope in &[Scope::OPENID, Scope::EMAIL] {
            assert!(actor.require_scope(scope).is_err(), "{scope}");
        }
    }

    #[test]
    fn an_actor_with_no_scope_may_do_nothing_that_needs_one() {
        assert!(actor("").require_scope(&Scope::OPENID).is_err());
    }
}
