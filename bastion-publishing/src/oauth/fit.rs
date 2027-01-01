//! Whether a client's stored grants would still fit a new schema.

use oath_grants::{Grants, Schema};

use crate::db::Database;
use crate::error::Result;

/// What another client or a working token holds in `client_id` which `schema` does not allow:
/// who holds it, and what is wrong. `None` if everything fits.
///
/// A revoked or expired token is left out, since it can use nothing.
pub(super) async fn misfit(
    db: &Database,
    client_id: &str,
    schema: &Schema,
) -> Result<Option<(String, String)>> {
    let clients = db.client_grants().for_client(client_id).await?;
    let clients = clients
        .into_iter()
        .map(|record| (format!("client {}", record.subject), record.grants));

    let now = db.clock().now();
    let tokens = db.client_tokens().for_client(client_id).await?;
    let tokens = tokens
        .into_iter()
        .filter(|token| token.works_at(now))
        .map(|token| {
            (
                format!("client token {} ({})", token.id, token.name),
                token.grants,
            )
        });

    Ok(clients.chain(tokens).find_map(|(holder, grants)| {
        Grants::from_details(schema, &grants)
            .err()
            .map(|error| (holder, error.to_string()))
    }))
}
