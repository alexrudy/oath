//! Authentication extractors for protecting routes
//!
//! A request is authenticated in one of two ways:
//!
//! * A **session cookie** makes an [`AuthenticatedUser`]: a person using the
//!   web UI. Cookies are sent by browsers on their own, so routes that change
//!   an account take this and nothing else.
//! * A **bearer token** (`Authorization: Bearer ...`) makes an
//!   [`AuthenticatedActor`]: something acting for an account with a token
//!   Bastion minted, limited to the token's scope. That is an OAuth client
//!   acting for the person who authorized it, or a trusted publisher's
//!   workload.
//!
//! A route that takes either asks for [`Authenticated`]. Each extractor also
//! implements [`OptionalFromRequestParts`], for routes that only vary their
//! response by whether the caller is known: `Option<T>` is `None` when the
//! request carries no credentials of that kind, but a credential that is
//! present and bad is still an error, never a silent downgrade to anonymous.

use std::convert::Infallible;

use crate::{
    db::{Database, entities::COOKIE_KEY},
    error::Error,
    models::TrustedPublisher,
    server::AppState,
};

use oath_types::{Scope, ScopeSet, grant::ClientCredentials, token::OAuthErrorCode};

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
use serde::Serialize;
use time::Duration;
use uuid::Uuid;

/// Who made a request: a person with a session, or a bearer token's holder.
///
/// No route asks for this yet. The ones that take either want one of the two
/// specifically, and so name it.
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize)]
pub enum Authenticated {
    User(AuthenticatedUser),
    Actor(AuthenticatedActor),
}

/// What holds a bearer token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ActorKind {
    /// A person, through an OAuth client they authorized. The token's subject
    /// is their account.
    User,

    /// A trusted publisher's workload. The token's subject is the publisher.
    /// It acts for no account: it acts for the client its token is for.
    Publisher,
}

/// Authenticated actor information
///
/// An actor holds a bearer token and acts within the token's scope. A person
/// acts for their account; a publisher's workload acts for the client its token is
/// for. An actor is only as good as the token: a person's account must still be
/// active, and a publisher must still exist.
#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedActor {
    /// Who holds the token: an account for a [`ActorKind::User`], or the
    /// trusted publisher for a [`ActorKind::Publisher`].
    pub id: Uuid,

    /// The account acted for: a user's own, which is `id`. A publisher acts for
    /// no account.
    pub account: Option<Uuid>,

    pub kind: ActorKind,

    /// What the token permits. Check it with [`AuthenticatedActor::require_scope`].
    pub scope: ScopeSet,

    /// The token's audience: the OAuth client it was issued to, or for a
    /// publisher the client it was minted for.
    pub audience: String,

    /// The token's id, which revokes it.
    pub token: Uuid,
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

    pub async fn into_user(self, state: &AppState) -> Result<Option<AuthenticatedUser>, Error> {
        if matches!(self.kind, ActorKind::User) {
            let id = self.account.ok_or_else(Error::unauthorized)?;

            let Some(account) = state.db.accounts().get_by_id(id).await? else {
                tracing::debug!("Session cookie is for an account that no longer exists");
                return Ok(None);
            };

            if !account.status.is_active() {
                return Err(Error::unauthorized());
            }

            Ok(Some(AuthenticatedUser {
                id: account.id,
                email: account.email,
                admin: account.admin,
                jar: None,
            }))
        } else {
            Ok(None)
        }
    }
}

/// Authenticated user information
///
/// A user is their account's `id`. The `email` is carried for display only.
#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedUser {
    pub id: Uuid,
    pub email: String,
    pub admin: bool,
    #[serde(skip)]
    jar: Option<PrivateCookieJar<Key>>,
}

impl AuthenticatedUser {
    /// The account named by an `/account/{id}/...` path segment, if this user
    /// may manage it: `@me` is the user's own account, and any other account is
    /// for administrators only.
    pub fn manage_account(&self, account: &str) -> Result<Uuid, Error> {
        if account == "@me" {
            return Ok(self.id);
        }

        let account = Uuid::parse_str(account)
            .map_err(|_| Error::invalid_request("an account is identified by its id"))?;
        if account == self.id || self.admin {
            Ok(account)
        } else {
            // Authenticated, but not allowed to manage this account.
            Err(Error::forbidden())
        }
    }

    pub fn into_admin(self) -> Result<AdminUser, Error> {
        if self.admin {
            Ok(AdminUser { user: self })
        } else {
            // Authenticated, but not an admin.
            Err(Error::forbidden())
        }
    }

    pub fn logout(self) -> Option<LogoutUser> {
        self.jar.map(|jar| LogoutUser {
            jar: jar.remove(cookie(self.id)),
        })
    }
}

/// Extract authenticated user from cookies
///
/// This takes the session cookie only. A bearer token never makes a user: see
/// [`AuthenticatedActor`] and [`Authenticated`].
impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        tracing::trace!("Attempting to extract authenticated user from request");

        match bearer_actor(parts, state).await {
            Ok(Some(actor)) => actor
                .into_user(state)
                .await?
                .ok_or_else(Error::unauthorized),
            _ => cookie_user(parts, state)
                .await?
                .ok_or_else(Error::unauthorized),
        }
    }
}

impl OptionalFromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Option<Self>, Self::Rejection> {
        match bearer_actor(parts, state).await {
            Ok(Some(actor)) => Ok(actor.into_user(state).await?),
            _ => Ok(cookie_user(parts, state).await?),
        }
    }
}

/// Extracts a [`SessionUser`] from the request, ignoring Bearer tokens.
#[derive(Debug, Clone)]
pub struct SessionUser(pub AuthenticatedUser);

impl FromRequestParts<AppState> for SessionUser {
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        cookie_user(parts, state)
            .await?
            .ok_or_else(Error::unauthorized)
            .map(SessionUser)
    }
}

impl OptionalFromRequestParts<AppState> for SessionUser {
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(cookie_user(parts, state).await?.map(SessionUser))
    }
}

/// Extract an actor from a bearer token.
impl FromRequestParts<AppState> for AuthenticatedActor {
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        bearer_actor(parts, state)
            .await?
            .ok_or_else(Error::unauthorized)
    }
}

impl OptionalFromRequestParts<AppState> for AuthenticatedActor {
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Option<Self>, Self::Rejection> {
        bearer_actor(parts, state).await
    }
}

/// Extract whoever made the request: a bearer token if there is one, else a
/// session cookie.
///
/// A bearer token that is present is the only credential considered. If it is
/// bad, so is the request, even if a valid cookie came with it.
impl FromRequestParts<AppState> for Authenticated {
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        authenticate(parts, state)
            .await?
            .ok_or_else(Error::unauthorized)
    }
}

impl OptionalFromRequestParts<AppState> for Authenticated {
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Option<Self>, Self::Rejection> {
        authenticate(parts, state).await
    }
}

#[allow(dead_code)]
async fn authenticate(parts: &mut Parts, state: &AppState) -> Result<Option<Authenticated>, Error> {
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
async fn cookie_user(
    parts: &mut Parts,
    state: &AppState,
) -> Result<Option<AuthenticatedUser>, Error> {
    let jar: PrivateCookieJar<Key> = PrivateCookieJar::from_request_parts(parts, state)
        .await
        .unwrap();

    tracing::trace!(
        cookies = jar.iter().count(),
        "Private cookie jar extracted from request",
    );

    let Some(account_id) = session_account_id(&jar) else {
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

    Ok(Some(AuthenticatedUser {
        id: account.id,
        email: account.email,
        admin: account.admin,
        jar: Some(jar),
    }))
}

/// Why a client was not authenticated. It is `401` with a `Basic` challenge,
/// whatever the reason: the response does not say whether the client exists.
#[derive(Debug)]
pub struct BearerRejection(Error);

impl IntoResponse for BearerRejection {
    fn into_response(self) -> Response {
        let mut response = self.0.into_response();
        if response.status() == http::StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                http::header::WWW_AUTHENTICATE,
                http::HeaderValue::from_static(r#"Bearer realm="bastion""#),
            );
        }
        response
    }
}

impl From<Error> for BearerRejection {
    fn from(error: Error) -> Self {
        BearerRejection(error)
    }
}

/// The bearer token of a request, if it carries one.
///
/// `None` when there is no `Authorization` header, or it is for another scheme
/// (HTTP Basic, say), which is not ours to judge. A `Bearer` header that holds
/// no usable token is an error.
pub(crate) fn bearer_token(headers: &http::HeaderMap) -> Result<Option<&str>, Error> {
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

/// Returns the actor that the bearer token represents, if the token is valid.
pub async fn actor(token: &str, state: &AppState) -> Result<Option<AuthenticatedActor>, Error> {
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

    let (id, account, kind) = match claims.account_id() {
        Some(account) => (account, Some(account), ActorKind::User),
        None => {
            let publisher = match TrustedPublisher::id_from_subject(&claims.sub) {
                Some(id) => state.db.trusted_publishers().get(id).await?,
                None => None,
            };
            // The token was minted for the publisher's client. One that names
            // another is not the publisher's, whatever it says it is.
            let Some(publisher) = publisher.filter(|publisher| publisher.client_id == claims.aud)
            else {
                tracing::debug!(sub = %claims.sub, "Bearer token names no trusted publisher");
                return Err(Error::unauthorized());
            };
            (publisher.id, None, ActorKind::Publisher)
        }
    };

    // A person's token is only good while their account is.
    if let Some(account) = account {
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

    Ok(Some(AuthenticatedActor {
        id,
        account,
        kind,
        scope: claims.scope.unwrap_or_default(),
        audience: claims.aud,
        token: claims.jti,
    }))
}

/// The actor a bearer token makes, if the request carries one.
async fn bearer_actor(
    parts: &Parts,
    state: &AppState,
) -> Result<Option<AuthenticatedActor>, Error> {
    let Some(token) = bearer_token(&parts.headers)? else {
        return Ok(None);
    };
    actor(token, state).await
}

/// A registered client that has authenticated with its secret.
///
/// This is a client acting as itself (a resource server asking about a token it
/// was sent, say), not for a user: see [`AuthenticatedActor`] for that. Only
/// confidential clients can authenticate, with HTTP Basic (`client_secret_basic`,
/// RFC 6749 §2.3.1).
#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedClient {
    pub client_id: String,
}

/// Why a client was not authenticated. It is `401` with a `Basic` challenge,
/// whatever the reason: the response does not say whether the client exists.
#[derive(Debug)]
pub struct ClientRejection(Error);

impl IntoResponse for ClientRejection {
    fn into_response(self) -> Response {
        let mut response = self.0.into_response();
        if response.status() == http::StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                http::header::WWW_AUTHENTICATE,
                http::HeaderValue::from_static(r#"Basic realm="bastion", charset="UTF-8""#),
            );
        }
        response
    }
}

impl From<Error> for ClientRejection {
    fn from(error: Error) -> Self {
        ClientRejection(error)
    }
}

impl FromRequestParts<AppState> for AuthenticatedClient {
    type Rejection = ClientRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let creds = ClientCredentials::extract_any(&parts.headers)
            .map_err(|_| Error::unauthorized())?
            .ok_or_else(Error::unauthorized)?;

        // A client that does not exist is refused like one with the wrong secret.
        let client = state
            .oauth_manager
            .authenticate_client(&state.db, &creds)
            .await
            .map_err(|_| Error::unauthorized())?;

        Ok(client)
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedClient {
    pub client_id: String,
    pub confidential: bool,
}

impl FromRequestParts<AppState> for ValidatedClient {
    type Rejection = ClientRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let creds = ClientCredentials::extract_any(&parts.headers)
            .map_err(|_| Error::unauthorized())?
            .ok_or_else(Error::unauthorized)?;

        // A client that does not exist is refused like one with the wrong secret.
        let client = state
            .oauth_manager
            .validate_client(&state.db, &creds)
            .await
            .map_err(|_| Error::unauthorized())?;

        Ok(client)
    }
}

/// Represents the client authentication credentials for an OAuth request.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ClientAuthentication {
    creds: Option<ClientCredentials>,
}

impl ClientAuthentication {
    /// Finishes the client authentication process, returning an authenticated client.
    #[allow(dead_code)]
    pub async fn finish(
        self,
        state: &AppState,
        body: Option<&ClientCredentials>,
    ) -> Result<AuthenticatedClient, ClientRejection> {
        let creds = self.creds.as_ref().or(body).ok_or_else(|| {
            tracing::trace!("no client credentials presented");
            Error::unauthorized()
        })?;
        Ok(state
            .oauth_manager
            .authenticate_client(&state.db, creds)
            .await
            .map_err(|_| {
                tracing::trace!("client authentication failed");
                Error::unauthorized()
            })?)
    }
}

impl<S> FromRequestParts<S> for ClientAuthentication
where
    S: Sync + 'static,
{
    type Rejection = ClientRejection;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let creds =
            ClientCredentials::extract_any(&parts.headers).map_err(|_| Error::unauthorized())?;
        Ok(ClientAuthentication { creds })
    }
}
/// Admin user information
#[derive(Debug, Clone, Serialize)]
pub struct AdminUser {
    #[serde(flatten)]
    pub user: AuthenticatedUser,
}

impl AdminUser {
    pub fn id(&self) -> Uuid {
        self.user.id
    }
}

/// Extract an administrator from cookies
impl FromRequestParts<AppState> for AdminUser {
    type Rejection = Error;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let user =
            <AuthenticatedUser as FromRequestParts<AppState>>::from_request_parts(parts, state)
                .await?;

        user.into_admin()
    }
}

pub const COOKIE_NAME: &str = "bastion-id";

/// The id of the account a session cookie was issued to. A cookie that does not
/// hold an account id (say, one from before sessions were keyed by id) is no
/// session at all.
fn session_account_id(jar: &PrivateCookieJar<Key>) -> Option<Uuid> {
    Uuid::parse_str(jar.get(COOKIE_NAME)?.value()).ok()
}

/// The session cookie for an account. Sessions are keyed by account id, so one
/// does not outlive its account, even if the email is later registered again.
pub fn cookie(account_id: Uuid) -> Cookie<'static> {
    Cookie::build((COOKIE_NAME, account_id.to_string()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(Duration::hours(48))
        .build()
}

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

#[derive(Debug, Clone, Sequence)]
pub struct CookieKey<'a> {
    // An OCTET STRING, not an INTEGER: integers drop leading zero bytes, which
    // would make about one key in 256 unreadable.
    data: OctetStringRef<'a>,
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
    use axum_extra::extract::cookie::SameSite;
    use time::Duration;

    use super::{
        ActorKind, AuthenticatedActor, AuthenticatedUser, COOKIE_NAME, bearer_token, cookie,
        cookie_key_from_pem, cookie_key_to_pem, session_account_id,
    };
    use axum_extra::extract::PrivateCookieJar;
    use axum_extra::extract::cookie::{Cookie, Key};
    use http::{Request, header::AUTHORIZATION};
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
        let cookie = cookie(Uuid::now_v7());
        assert_eq!(cookie.same_site(), Some(SameSite::Lax));
        assert!(cookie.http_only().unwrap());
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.max_age(), Some(Duration::hours(48)));
    }

    #[test]
    fn the_session_cookie_holds_the_account_id() {
        let id = Uuid::now_v7();
        let jar = PrivateCookieJar::new(Key::generate()).add(cookie(id));
        assert_eq!(session_account_id(&jar), Some(id));
    }

    #[test]
    fn a_cookie_that_is_not_an_account_id_is_no_session() {
        let key = Key::generate();
        let jar = PrivateCookieJar::new(key.clone());
        assert_eq!(session_account_id(&jar), None);

        // Sessions used to be keyed by email.
        let jar = jar.add(Cookie::new(COOKIE_NAME, "alice@example.com"));
        assert_eq!(session_account_id(&jar), None);
    }

    fn user(admin: bool) -> AuthenticatedUser {
        AuthenticatedUser {
            id: Uuid::now_v7(),
            email: "alice@example.com".into(),
            admin,
            jar: Some(PrivateCookieJar::new(Key::generate())),
        }
    }

    #[test]
    fn a_user_manages_their_own_account() {
        let user = user(false);
        assert_eq!(user.manage_account("@me").unwrap(), user.id);
        assert_eq!(user.manage_account(&user.id.to_string()).unwrap(), user.id);
    }

    #[test]
    fn a_user_cannot_manage_another_account() {
        let user = user(false);
        let other = Uuid::now_v7().to_string();
        assert!(user.manage_account(&other).is_err());
    }

    #[test]
    fn an_admin_manages_any_account() {
        let admin = user(true);
        let other = Uuid::now_v7();
        assert_eq!(admin.manage_account(&other.to_string()).unwrap(), other);
    }

    #[test]
    fn an_account_is_named_by_id_not_email() {
        let admin = user(true);
        assert!(admin.manage_account("alice@example.com").is_err());
        assert!(admin.manage_account("").is_err());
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
        let id = Uuid::now_v7();
        AuthenticatedActor {
            id,
            account: Some(id),
            kind: ActorKind::User,
            scope: scope.parse().unwrap(),
            audience: "web-app".into(),
            token: Uuid::now_v7(),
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
