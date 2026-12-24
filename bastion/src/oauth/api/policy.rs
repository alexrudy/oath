//! What a manager or a registrar may change about a client's publishers.

use axum::response::Response;
use http::StatusCode;
use oath_grants::Detail;
use oath_types::ScopeSet;

use crate::auth::registrar::ClientAccess;
use crate::error::{Error, Result};
use crate::handlers::api::error_message;
use crate::models::OAuthClient;
use crate::oauth::trust::PublisherValues;
use crate::server::AppState;

/// For a manager, refuse a publisher beyond the client's publisher ceiling. Anyone else is not
/// held to it.
#[allow(clippy::result_large_err)]
pub(super) fn within_publisher_ceiling(
    access: &ClientAccess,
    client: &OAuthClient,
    values: &PublisherValues,
) -> Result<(), Response> {
    let Some(ceiling) = access.manager_ceiling(client) else {
        return Ok(());
    };
    match values.over_ceiling(ceiling) {
        Some(reason) => Err(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            format!("over this client's publisher ceiling: {reason}"),
        )),
        None => Ok(()),
    }
}

/// For a registrar, refuse publisher scopes beyond the ceiling's service scopes.
#[allow(clippy::result_large_err)]
pub(super) fn within_ceiling(access: &ClientAccess, scopes: &ScopeSet) -> Result<(), Response> {
    let Some((registrar, _)) = access.registrar() else {
        return Ok(());
    };
    match scopes
        .iter()
        .find(|scope| !registrar.ceiling.service_scopes.has(scope))
    {
        Some(scope) => Err(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            format!("publisher scope {scope} is over this registrar's ceiling"),
        )),
        None => Ok(()),
    }
}

/// For a manager, refuse a change to a publisher's grants. The ceiling bounds a publisher's
/// issuer, claims, scopes and lifetime, but not its grants, which decide what its tokens may do
/// at the service: a manager sends them back as they are (none, for a new publisher), and an
/// administrator or a registrar sets them.
#[allow(clippy::result_large_err)]
pub(super) fn grants_unchanged_for_manager(
    access: &ClientAccess,
    current: &[Detail],
    requested: &[Detail],
) -> Result<(), Response> {
    if !access.is_manager() || current == requested {
        return Ok(());
    }
    Err(error_message(
        StatusCode::FORBIDDEN,
        "access_denied",
        "a publisher manager may not change a publisher's grants",
    ))
}

/// For a registrar, refuse to replace or remove a publisher ceiling that an administrator set.
/// An administrator may change any; a registrar only one that none set or a registrar set.
#[allow(clippy::result_large_err)]
pub(super) fn ceiling_changeable(
    access: &ClientAccess,
    client: &OAuthClient,
) -> Result<(), Response> {
    if access.registrar().is_some()
        && client.publisher_ceiling.is_some()
        && !client.publisher_ceiling_by_registrar
    {
        return Err(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            "this publisher ceiling was set by an administrator: only an administrator may change it",
        ));
    }
    Ok(())
}

/// For a registrar, refuse a change to a publisher's grants, unless the client's schema is
/// one a registrar set.
///
/// A registrar's ceiling is in service scopes, and grants are not bounded by it: under a schema
/// an administrator wrote, a registrar could grant itself any action in it. So a registrar sets
/// grants only under a schema that a registrar set, which is its own to define, and which
/// only reaches the client's own tokens. A registrar replacing a publisher under an
/// administrator's schema must send its grants back as they are, since leaving them out would
/// clear them.
pub(super) async fn grants_unchanged_for_registrar(
    state: &AppState,
    access: &ClientAccess,
    client_id: &str,
    current: &[Detail],
    requested: &[Detail],
) -> Result<Result<(), Response>, Error> {
    if access.registrar().is_none() || current == requested {
        return Ok(Ok(()));
    }
    let owned = state
        .db
        .grant_schemas()
        .get_owned(client_id)
        .await?
        .is_some_and(|(_, registrar_owned)| registrar_owned);
    if owned {
        return Ok(Ok(()));
    }
    Ok(Err(error_message(
        StatusCode::FORBIDDEN,
        "access_denied",
        "only an administrator may change a publisher's grants under a schema that an administrator set",
    )))
}
