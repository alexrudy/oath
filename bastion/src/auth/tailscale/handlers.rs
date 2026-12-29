//! The routes for signing in with Tailscale and for linking identities to accounts.

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{FromRef, Path, State};
use axum::http::{Extensions, HeaderMap};
use axum::response::IntoResponse;
use axum_extra::extract::{PrivateCookieJar, cookie::Key};
use jiff::Timestamp;
use oath_redirect::relative_redirect;
use oath_types::token::OAuthErrorResponse;
use serde::{Deserialize, Serialize};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::auth::access::{SelfService, StandardAccount};
use crate::auth::middleware::tailscale_cookie;
use crate::auth::state::AccessState;
use crate::db::Database;
use crate::db::repos::LinkResult;
use crate::error::{Error, Result};
use crate::handlers::api::{json_body, path_params};
use crate::models::{AccountId, TailscaleLink};

use super::Tailscale;

/// What the Tailscale routes use.
#[derive(Debug, Clone)]
pub struct TailscaleState {
    db: Database,
    /// `None` unless signing in with Tailscale is enabled.
    tailscale: Option<Tailscale>,
}

impl TailscaleState {
    /// Gather what the routes need.
    pub fn new(db: Database, tailscale: Option<Tailscale>) -> Self {
        Self { db, tailscale }
    }
}

/// The routes for signing in with Tailscale, and for linking identities.
///
/// They work under any application state which can produce what they use.
pub fn router<S>() -> OpenApiRouter<S>
where
    S: Clone + Send + Sync + 'static,
    TailscaleState: FromRef<S>,
    AccessState: FromRef<S>,
    Key: FromRef<S>,
{
    OpenApiRouter::new()
        .routes(routes!(sign_in))
        .routes(routes!(list_links, link))
        .routes(routes!(unlink))
}

fn enabled(state: &TailscaleState) -> Result<&Tailscale> {
    state
        .tailscale
        .as_ref()
        .ok_or_else(|| Error::invalid_request("signing in with Tailscale is not enabled"))
}

/// Request to sign in with Tailscale
#[derive(utoipa::ToSchema, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TailscaleSignInRequest {
    /// Where to go after signing in, as the login page was given it (an encoded token). Only
    /// a path on this site is used.
    #[serde(default)]
    pub return_to: Option<String>,
}

/// Response after signing in with Tailscale
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TailscaleSignInResponse {
    /// Id of the account signed in to
    pub account_id: AccountId,
    /// Email address of the account
    pub email: String,
    /// Return URL to redirect to after signing in
    pub return_to: String,
}

/// Sign in with Tailscale
///
/// Signs in the person whose device the request comes from, if their Tailscale identity is
/// linked to an account, and sets the session cookie. The session is for that person's own
/// account only: it does not administer, and it cannot change how the account is signed in
/// to.
#[utoipa::path(
    post,
    path = "/auth/tailscale",
    tag = "tailscale",
    request_body = TailscaleSignInRequest,
    responses(
        (status = 200, description = "Signed in. Sets the session cookie", body = TailscaleSignInResponse),
        (status = 400, description = "Signing in with Tailscale is not enabled", body = OAuthErrorResponse),
        (status = 401, description = "The request is not from a linked person's device", body = OAuthErrorResponse),
        (status = 422, description = "The body could not be read. This answer is plain text"),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn sign_in(
    State(state): State<TailscaleState>,
    State(access): State<AccessState>,
    headers: HeaderMap,
    extensions: Extensions,
    jar: PrivateCookieJar<Key>,
    body: std::result::Result<Json<TailscaleSignInRequest>, JsonRejection>,
) -> Result<impl IntoResponse> {
    let tailscale = enabled(&state)?;
    let request = json_body(body)?;

    let identity = tailscale.identify(&headers, &extensions).await?;

    // Not linked, or linked to an account that is gone or disabled: not signed in, and not
    // told which.
    let account = match state
        .db
        .tailscale()
        .find(&identity.tailnet, identity.user)
        .await?
    {
        Some(link) => state.db.accounts().get_by_id(link.account).await?,
        None => None,
    }
    .filter(|account| account.status.is_active())
    .ok_or_else(|| {
        tracing::info!(
            tailnet = %identity.tailnet,
            "Tailscale sign-in refused: no active account is linked"
        );
        Error::unauthorized()
    })?;

    tracing::info!(account_id = %account.id, tailnet = %identity.tailnet, "Signed in with Tailscale");
    let response = TailscaleSignInResponse {
        account_id: account.id,
        email: account.email,
        return_to: relative_redirect(request.return_to.as_deref(), "/account/@me").into_owned(),
    };
    Ok((
        jar.add(tailscale_cookie(
            account.id,
            state.db.clock().now(),
            access.secure_cookies,
        )),
        Json(response),
    ))
}

/// A Tailscale identity that signs in to an account
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TailscaleLinkInfo {
    /// Names the link, to unlink it
    pub id: Uuid,
    /// The tailnet, such as `example.ts.net`
    pub tailnet: String,
    /// The person's login name when they linked. For display only
    pub login_name: String,
    #[schema(value_type = String, format = DateTime)]
    pub created_at: Timestamp,
}

impl From<TailscaleLink> for TailscaleLinkInfo {
    fn from(link: TailscaleLink) -> Self {
        Self {
            id: link.id,
            tailnet: link.tailnet,
            login_name: link.login_name,
            created_at: link.created_at,
        }
    }
}

/// List an account's Tailscale identities
///
/// An administrator's session may name any account. Anyone else may only name their own.
#[utoipa::path(
    get,
    path = "/account/{account}/tailscale",
    tag = "tailscale",
    params(("account" = String, Path, description = "Account id, or `@me` for the caller's own")),
    security(("session" = []), ("access_token" = ["bastion:account"])),
    responses(
        (status = 200, description = "The linked identities, oldest first", body = Vec<TailscaleLinkInfo>),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn list_links(
    State(state): State<TailscaleState>,
    caller: SelfService,
    path: std::result::Result<Path<String>, PathRejection>,
) -> Result<Json<Vec<TailscaleLinkInfo>>> {
    let account = caller.manage(&path_params(path)?)?;
    let links = state.db.tailscale().list_for(account.id()).await?;
    Ok(Json(links.into_iter().map(Into::into).collect()))
}

/// Link the Tailscale identity of this device to your account
///
/// Takes the identity from the device the request comes from, so it must come over the
/// tailnet. Only the caller's own account: not another, even for an administrator. Needs a
/// session that signed in with the account's own credential, not one that signed in with
/// Tailscale.
#[utoipa::path(
    post,
    path = "/account/{account}/tailscale",
    tag = "tailscale",
    params(("account" = String, Path, description = "`@me`, or the caller's own account id")),
    security(("session" = [])),
    responses(
        (status = 201, description = "Linked. Linking an identity that is already linked is the same", body = TailscaleLinkInfo),
        (status = 400, description = "Signing in with Tailscale is not enabled, or the identity signs in to another account", body = OAuthErrorResponse),
        (status = 401, description = "The request is not from a device on an allowed tailnet", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn link(
    State(state): State<TailscaleState>,
    caller: StandardAccount,
    headers: HeaderMap,
    extensions: Extensions,
    path: std::result::Result<Path<String>, PathRejection>,
) -> Result<(http::StatusCode, Json<TailscaleLinkInfo>)> {
    let tailscale = enabled(&state)?;
    let account = caller.own(&path_params(path)?)?;
    let identity = tailscale.identify(&headers, &extensions).await?;

    let linked = state
        .db
        .tailscale()
        .link(
            account.id(),
            &identity.tailnet,
            identity.user,
            &identity.login_name,
        )
        .await?;
    match linked {
        LinkResult::Linked(link) => {
            tracing::info!(%account, tailnet = %link.tailnet, "Linked a Tailscale identity");
            Ok((http::StatusCode::CREATED, Json(link.into())))
        }
        LinkResult::Taken => Err(Error::invalid_request(
            "this Tailscale identity signs in to another account",
        )),
        LinkResult::NoAccount => Err(Error::unauthorized()),
    }
}

/// Unlink a Tailscale identity from an account
///
/// An administrator's session may name any account. Anyone else may only name their own.
/// Needs a session that signed in with the account's own credential.
#[utoipa::path(
    delete,
    path = "/account/{account}/tailscale/{link}",
    tag = "tailscale",
    params(
        ("account" = String, Path, description = "Account id, or `@me` for the caller's own"),
        ("link" = Uuid, Path, description = "The link's id"),
    ),
    security(("session" = [])),
    responses(
        (status = 204, description = "Unlinked"),
        (status = 404, description = "The account has no such link", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn unlink(
    State(state): State<TailscaleState>,
    caller: StandardAccount,
    path: std::result::Result<Path<(String, Uuid)>, PathRejection>,
) -> Result<http::StatusCode> {
    let (account, link) = path_params(path)?;
    let account = caller.manage(&account)?;

    if state.db.tailscale().unlink(account.id(), link).await? {
        tracing::info!(%account, %link, "Unlinked a Tailscale identity");
        Ok(http::StatusCode::NO_CONTENT)
    } else {
        Ok(http::StatusCode::NOT_FOUND)
    }
}
