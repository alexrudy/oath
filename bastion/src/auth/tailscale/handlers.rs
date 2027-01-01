//! The routes for signing in with Tailscale, and for approving the machines to do it from.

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

use crate::auth::access::{SelfService, SessionAccount};
use crate::auth::middleware::tailscale_cookie;
use crate::auth::state::AccessState;
use crate::db::Database;
use crate::db::repos::{ApproveResult, Device};
use crate::error::{Error, Result};
use crate::handlers::api::{json_body, path_params};
use crate::models::{Account, AccountId, TailscaleLink, TailscaleMachine};

use super::Tailscale;
use bastion_web::measure::{self, SignIn, SignInResult};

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

/// The routes for signing in with Tailscale, and for approving machines.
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
        .routes(routes!(list_links, approve))
        .routes(routes!(unlink))
        .routes(routes!(remove_machine))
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
/// Signs in the person whose machine the request comes from, if they approved the machine, and
/// sets the session cookie. The session is like any other, and also ends when the machine is
/// removed.
#[utoipa::path(
    post,
    path = "/auth/tailscale",
    tag = "tailscale",
    request_body = TailscaleSignInRequest,
    responses(
        (status = 200, description = "Signed in. Sets the session cookie", body = TailscaleSignInResponse),
        (status = 400, description = "Signing in with Tailscale is not enabled", body = OAuthErrorResponse),
        (status = 401, description = "The request is not from an approved machine", body = OAuthErrorResponse),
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

    let (account, machine) = approved(&state, tailscale, &headers, &extensions)
        .await
        .inspect_err(|error| measure::sign_in(SignIn::Tailscale, error))?;
    measure::sign_in(SignIn::Tailscale, SignInResult::Ok);
    let response = TailscaleSignInResponse {
        account_id: account.id,
        email: account.email,
        return_to: relative_redirect(request.return_to.as_deref(), "/account/@me").into_owned(),
    };
    Ok((
        jar.add(tailscale_cookie(
            account.id,
            machine,
            state.db.clock().now(),
            access.secure_cookies,
        )),
        Json(response),
    ))
}

/// The account the request's machine may sign in to, and the id of the machine's approval.
async fn approved(
    state: &TailscaleState,
    tailscale: &Tailscale,
    headers: &HeaderMap,
    extensions: &Extensions,
) -> Result<(Account, Uuid)> {
    let identity = tailscale.identify(headers, extensions).await?;

    // Not linked, not an approved machine, or an account that is gone or disabled: not signed
    // in, and not told which.
    let Some((account, machine)) = state
        .db
        .tailscale()
        .find(&identity.tailnet, identity.user, &identity.node)
        .await?
    else {
        tracing::info!(
            tailnet = %identity.tailnet,
            node = %identity.node,
            "Tailscale sign-in refused: the machine is not approved"
        );
        return Err(Error::unauthorized());
    };
    let account = state
        .db
        .accounts()
        .get_by_id(account)
        .await?
        .filter(|account| account.status.is_active())
        .ok_or_else(|| {
            tracing::info!(%account, "Tailscale sign-in refused: the account is not active");
            Error::unauthorized()
        })?;

    tracing::info!(
        account_id = %account.id,
        tailnet = %identity.tailnet,
        node = %identity.node,
        "Signed in with Tailscale"
    );
    Ok((account, machine))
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
    /// The machines it may sign in from, oldest first. It cannot sign in if there are none
    pub machines: Vec<TailscaleMachineInfo>,
}

/// A machine approved to sign in to an account
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TailscaleMachineInfo {
    /// Names the approval, to remove it
    pub id: Uuid,
    /// The machine's name when it was last approved. For display only
    pub name: String,
    #[schema(value_type = String, format = DateTime)]
    pub created_at: Timestamp,
}

impl From<TailscaleMachine> for TailscaleMachineInfo {
    fn from(machine: TailscaleMachine) -> Self {
        Self {
            id: machine.id,
            name: machine.name,
            created_at: machine.created_at,
        }
    }
}

impl From<TailscaleLink> for TailscaleLinkInfo {
    fn from(link: TailscaleLink) -> Self {
        Self {
            id: link.id,
            tailnet: link.tailnet,
            login_name: link.login_name,
            created_at: link.created_at,
            machines: link.machines.into_iter().map(Into::into).collect(),
        }
    }
}

/// List an account's Tailscale identities, and the machines they sign in from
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

/// Approve this machine to sign in to your account
///
/// Anything running on the machine can then sign in as the caller, with all of the account's
/// rights. Takes the machine and the person's Tailscale identity from the request, so it must
/// come over the tailnet, and links the identity to the account if it is not yet. Only the
/// caller's own account: not another, even for an administrator.
#[utoipa::path(
    post,
    path = "/account/{account}/tailscale",
    tag = "tailscale",
    params(("account" = String, Path, description = "`@me`, or the caller's own account id")),
    security(("session" = [])),
    responses(
        (status = 201, description = "Approved. Approving a machine again is the same", body = TailscaleLinkInfo),
        (status = 400, description = "Signing in with Tailscale is not enabled, or the identity signs in to another account", body = OAuthErrorResponse),
        (status = 401, description = "The request is not from a device on an allowed tailnet", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn approve(
    State(state): State<TailscaleState>,
    caller: SessionAccount,
    headers: HeaderMap,
    extensions: Extensions,
    path: std::result::Result<Path<String>, PathRejection>,
) -> Result<(http::StatusCode, Json<TailscaleLinkInfo>)> {
    let tailscale = enabled(&state)?;
    let account = caller.own(&path_params(path)?)?;
    let identity = tailscale.identify(&headers, &extensions).await?;

    let approved = state
        .db
        .tailscale()
        .approve(
            account.id(),
            Device {
                tailnet: &identity.tailnet,
                user: identity.user,
                login_name: &identity.login_name,
                node: &identity.node,
                node_name: &identity.node_name,
            },
        )
        .await?;
    match approved {
        ApproveResult::Approved(link) => {
            tracing::info!(
                %account,
                tailnet = %link.tailnet,
                node = %identity.node,
                "Approved a machine to sign in with Tailscale"
            );
            Ok((http::StatusCode::CREATED, Json(link.into())))
        }
        ApproveResult::Taken => Err(Error::invalid_request(
            "this Tailscale identity signs in to another account",
        )),
        ApproveResult::NoAccount => Err(Error::unauthorized()),
    }
}

/// Unlink a Tailscale identity from an account
///
/// Removes its machines too, and ends the sessions that signed in from them. An
/// administrator's session may name any account. Anyone else may only name their own.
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
    caller: SessionAccount,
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

/// Remove a machine from a Tailscale identity
///
/// It can no longer sign in, and the sessions that signed in from it end. The identity stays
/// linked. An administrator's session may name any account. Anyone else may only name their
/// own.
#[utoipa::path(
    delete,
    path = "/account/{account}/tailscale/{link}/machines/{machine}",
    tag = "tailscale",
    params(
        ("account" = String, Path, description = "Account id, or `@me` for the caller's own"),
        ("link" = Uuid, Path, description = "The link's id"),
        ("machine" = Uuid, Path, description = "The id of the machine's approval"),
    ),
    security(("session" = [])),
    responses(
        (status = 204, description = "Removed"),
        (status = 404, description = "The link has no such machine", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn remove_machine(
    State(state): State<TailscaleState>,
    caller: SessionAccount,
    path: std::result::Result<Path<(String, Uuid, Uuid)>, PathRejection>,
) -> Result<http::StatusCode> {
    let (account, link, machine) = path_params(path)?;
    let account = caller.manage(&account)?;

    if state
        .db
        .tailscale()
        .remove_machine(account.id(), link, machine)
        .await?
    {
        tracing::info!(%account, %link, %machine, "Removed a machine from signing in with Tailscale");
        Ok(http::StatusCode::NO_CONTENT)
    } else {
        Ok(http::StatusCode::NOT_FOUND)
    }
}
