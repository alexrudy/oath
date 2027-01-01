//! What a registrar may change about a client's publishers.

use axum::response::Response;
use http::StatusCode;
use oath_grants::Detail;
use oath_types::ScopeSet;

use crate::auth::registrar::ClientAccess;
use crate::db::Database;
use crate::error::{Error, Result};
use crate::handlers::api::error_message;
use crate::models::OAuthClient;

/// For a registrar, refuse publisher scopes beyond the ceiling's service scopes.
#[allow(clippy::result_large_err)]
pub(super) fn within_ceiling(access: &ClientAccess, scopes: &ScopeSet) -> Result<(), Response> {
    let Some(ceiling) = access.ceiling() else {
        return Ok(());
    };
    match scopes
        .iter()
        .find(|scope| !ceiling.service_scopes.has(scope))
    {
        Some(scope) => Err(access.over_ceiling(format!(
            "publisher scope {scope} is over this registrar's ceiling"
        ))),
        None => Ok(()),
    }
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
    db: &Database,
    access: &ClientAccess,
    client_id: &str,
    current: &[Detail],
    requested: &[Detail],
) -> Result<Result<(), Response>, Error> {
    if current == requested || may_grant(db, access, client_id).await? {
        return Ok(Ok(()));
    }
    Ok(Err(error_message(
        StatusCode::FORBIDDEN,
        "access_denied",
        "only an administrator may change a publisher's grants under a schema that an administrator set",
    )))
}

/// Whether the caller may change grants under the client's schema: an administrator under any,
/// and a registrar only under one a registrar set.
pub(super) async fn may_grant(
    db: &Database,
    access: &ClientAccess,
    client_id: &str,
) -> Result<bool, Error> {
    if access.registrar().is_none() {
        return Ok(true);
    }
    Ok(db
        .grant_schemas()
        .get_owned(client_id)
        .await?
        .is_some_and(|(_, registrar_owned)| registrar_owned))
}
