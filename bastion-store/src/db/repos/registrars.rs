use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

use crate::db::entities::{AuthorizationRow, OAuthClientRow, RegistrarCredentialRow, RegistrarRow};
use crate::db::repos::tokens;
use crate::db::{Database, time};
use crate::error::{Error, Result};
use crate::models::{Ceiling, Operations, Registrar, RegistrarCredential, RegistrarId, is_within};

/// How stale `last_used_at` may be, which bounds how often using a credential writes.
const LAST_USED_PRECISION: std::time::Duration = std::time::Duration::from_secs(60);

/// Registrars and their credentials. See `reference/REGISTRARS.md`.
#[derive(Debug, Clone, Copy)]
pub struct Registrars<'a> {
    database: &'a Database,
}

/// What revoking a registrar did, or would do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Revoked {
    /// Whether the registrar was already revoked.
    pub already: bool,
    /// The ids of the clients disabled, or that would be.
    pub clients: Vec<String>,
}

impl<'a> Registrars<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// Record a registrar. Returns whether its name was free.
    pub async fn create(&self, registrar: &Registrar) -> Result<bool> {
        if self.get_by_name(&registrar.name).await?.is_some() {
            return Ok(false);
        }
        let mut db = self.database.handle();
        let created = RegistrarRow::create()
            .id(registrar.id.uuid())
            .name(&registrar.name)
            .namespaces(registrar.namespaces.to_string())
            .ceiling(ceiling_to_column(
                &registrar.ceiling,
                &registrar.namespace_ceilings,
            )?)
            .operations(registrar.operations.to_string())
            .created_at(time::to_db(registrar.created_at))
            .expires_at(registrar.expires_at.map(time::to_db))
            .exec(&mut db)
            .await;
        match created {
            Ok(_) => Ok(true),
            // Another request took the name between the check and the write.
            Err(error) => {
                if self.get_by_name(&registrar.name).await?.is_some() {
                    Ok(false)
                } else {
                    Err(error.into())
                }
            }
        }
    }

    /// The registrar with this id, if there is one.
    pub async fn get(&self, id: RegistrarId) -> Result<Option<Registrar>> {
        let mut db = self.database.handle();
        RegistrarRow::filter_by_id(id.uuid())
            .first()
            .exec(&mut db)
            .await?
            .map(registrar_from_row)
            .transpose()
    }

    /// The registrar with this name, if there is one.
    pub async fn get_by_name(&self, name: &str) -> Result<Option<Registrar>> {
        let mut db = self.database.handle();
        RegistrarRow::filter_by_name(name)
            .first()
            .exec(&mut db)
            .await?
            .map(registrar_from_row)
            .transpose()
    }

    /// Replace what a registrar may do and the ceilings on its clients. Returns whether there is
    /// such a registrar.
    pub async fn set_policy(
        &self,
        id: RegistrarId,
        operations: &Operations,
        ceiling: &Ceiling,
        namespace_ceilings: &BTreeMap<String, Ceiling>,
    ) -> Result<bool> {
        let mut db = self.database.handle();
        if RegistrarRow::filter_by_id(id.uuid())
            .first()
            .exec(&mut db)
            .await?
            .is_none()
        {
            return Ok(false);
        }
        RegistrarRow::update_by_id(id.uuid())
            .operations(operations.to_string())
            .ceiling(ceiling_to_column(ceiling, namespace_ceilings)?)
            .exec(&mut db)
            .await?;
        Ok(true)
    }

    /// Every registrar, by name.
    pub async fn list(&self) -> Result<Vec<Registrar>> {
        let mut db = self.database.handle();
        let mut all = RegistrarRow::all()
            .exec(&mut db)
            .await?
            .into_iter()
            .map(registrar_from_row)
            .collect::<Result<Vec<_>>>()?;
        all.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(all)
    }

    /// Record a credential, by the hash of its secret.
    pub async fn add_credential(&self, credential: &RegistrarCredential, hash: &str) -> Result<()> {
        let mut db = self.database.handle();
        RegistrarCredentialRow::create()
            .id(credential.id)
            .registrar_id(credential.registrar.uuid())
            .name(&credential.name)
            .hash(hash)
            .created_at(time::to_db(credential.created_at))
            .expires_at(credential.expires_at.map(time::to_db))
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// The credential with this hash, whether or not it still works.
    pub async fn find_credential(&self, hash: &str) -> Result<Option<RegistrarCredential>> {
        let mut db = self.database.handle();
        RegistrarCredentialRow::filter_by_hash(hash)
            .first()
            .exec(&mut db)
            .await?
            .map(credential_from_row)
            .transpose()
    }

    /// A registrar's credentials, oldest first.
    pub async fn credentials(&self, registrar: RegistrarId) -> Result<Vec<RegistrarCredential>> {
        let mut db = self.database.handle();
        let mut all = RegistrarCredentialRow::filter_by_registrar_id(registrar.uuid())
            .exec(&mut db)
            .await?
            .into_iter()
            .map(credential_from_row)
            .collect::<Result<Vec<_>>>()?;
        all.sort_by_key(|c| (c.created_at, c.id));
        Ok(all)
    }

    /// Revoke one credential and nothing else. Revoking twice keeps the first time. Returns
    /// whether there is such a credential.
    pub async fn revoke_credential(&self, id: Uuid) -> Result<bool> {
        let mut db = self.database.handle();
        let Some(row) = RegistrarCredentialRow::filter_by_id(id)
            .first()
            .exec(&mut db)
            .await?
        else {
            return Ok(false);
        };
        if row.revoked_at.is_none() {
            RegistrarCredentialRow::update_by_id(row.id)
                .revoked_at(Some(time::to_db(self.database.clock().now())))
                .exec(&mut db)
                .await?;
        }
        Ok(true)
    }

    /// Note that a credential has just been used. Writes only if the record is stale.
    pub async fn used(&self, credential: &RegistrarCredential) -> Result<()> {
        let now = self.database.clock().now();
        if credential
            .last_used_at
            .is_some_and(|last| now < last + LAST_USED_PRECISION)
        {
            return Ok(());
        }
        let mut db = self.database.handle();
        RegistrarCredentialRow::update_by_id(credential.id)
            .last_used_at(Some(time::to_db(now)))
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// The clients in the namespaces `registrar` holds, whoever made them. A client an
    /// administrator made has no namespace and is never among them.
    pub async fn clients_of(&self, registrar: &Registrar) -> Result<Vec<String>> {
        let mut db = self.database.handle();
        clients_in_scope(&mut db, registrar).await
    }

    /// Revoke the registrar and every credential of it, and disable its clients, revoking
    /// their authorizations and refresh tokens: all in one transaction, so that either all of
    /// it happens or none. With `dry_run`, change nothing and say what would be disabled.
    ///
    /// A registrar that is already revoked is revoked again: its clients are disabled again,
    /// which catches one made in its namespaces since.
    pub async fn revoke(
        &self,
        id: RegistrarId,
        reason: &str,
        dry_run: bool,
    ) -> Result<Option<Revoked>> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = RegistrarRow::filter_by_id(id.uuid())
            .first()
            .exec(&mut tx)
            .await?
        else {
            return Ok(None);
        };
        let already = row.revoked_at.is_some();
        let registrar = registrar_from_row(row)?;
        let clients = clients_in_scope(&mut tx, &registrar).await?;
        if dry_run {
            return Ok(Some(Revoked { already, clients }));
        }

        let now = time::to_db(self.database.clock().now());
        if !already {
            RegistrarRow::update_by_id(id.uuid())
                .revoked_at(Some(now))
                .exec(&mut tx)
                .await?;
        }
        RegistrarCredentialRow::filter_by_registrar_id(id.uuid())
            .filter(RegistrarCredentialRow::fields().revoked_at().is_none())
            .update()
            .revoked_at(Some(now))
            .exec(&mut tx)
            .await?;

        for client_id in &clients {
            disable(&mut tx, client_id, now, reason).await?;
        }
        tx.commit().await?;
        Ok(Some(Revoked { already, clients }))
    }

    /// Disable the clients which a registrar key for `namespace` can reach, as
    /// [`revoke`](Self::revoke) does a registrar's: those in it and the namespaces inside it,
    /// and the one which has it as its id. Returns their ids. With `dry_run`, change nothing.
    ///
    /// A client an administrator made has no namespace, and is left alone.
    pub async fn disable_clients(
        &self,
        namespace: &str,
        reason: &str,
        dry_run: bool,
    ) -> Result<Vec<String>> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;
        let rows = OAuthClientRow::all().exec(&mut tx).await?;
        let mut clients: Vec<String> = rows
            .into_iter()
            .filter(|row| {
                !row.namespace.is_empty()
                    && (row.client_id == namespace || is_within(&row.namespace, namespace))
            })
            .map(|row| row.client_id)
            .collect();
        clients.sort();
        if dry_run {
            return Ok(clients);
        }
        let now = time::to_db(self.database.clock().now());
        for client_id in &clients {
            disable(&mut tx, client_id, now, reason).await?;
        }
        tx.commit().await?;
        Ok(clients)
    }

    /// Enable a disabled client. Returns whether there is such a client.
    pub async fn enable_client(&self, client_id: &str) -> Result<bool> {
        let mut db = self.database.handle();
        let Some(row) = OAuthClientRow::filter_by_client_id(client_id)
            .first()
            .exec(&mut db)
            .await?
        else {
            return Ok(false);
        };
        OAuthClientRow::update_by_client_id(row.client_id)
            .disabled_at(None)
            .disabled_reason(None)
            .exec(&mut db)
            .await?;
        Ok(true)
    }
}

/// Disable a client, and revoke its authorizations and tokens, so that enabling it later does
/// not bring back a grant made while whoever could change it was in doubt.
async fn disable(
    db: &mut dyn toasty::Executor,
    client_id: &str,
    now: i64,
    reason: &str,
) -> Result<()> {
    OAuthClientRow::update_by_client_id(client_id)
        .disabled_at(Some(now))
        .disabled_reason(Some(reason.to_owned()))
        .exec(db)
        .await?;
    AuthorizationRow::filter_by_client_id(client_id)
        .delete()
        .exec(db)
        .await?;
    tokens::revoke_client(db, client_id).await
}

async fn clients_in_scope(
    db: &mut dyn toasty::Executor,
    registrar: &Registrar,
) -> Result<Vec<String>> {
    let rows = OAuthClientRow::all().exec(db).await?;
    let mut ids: Vec<String> = rows
        .into_iter()
        .filter(|row| !row.namespace.is_empty() && registrar.namespaces.allows(&row.namespace))
        .map(|row| row.client_id)
        .collect();
    ids.sort();
    Ok(ids)
}

/// The `ceiling` column: a [`Ceiling`]'s fields, and beside them those for namespaces. A
/// version of Bastion which knows nothing of the latter reads the former, which allows less.
#[derive(Default, Serialize, Deserialize)]
struct StoredCeilings {
    #[serde(flatten)]
    ceiling: Ceiling,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    namespaces: BTreeMap<String, Ceiling>,
}

fn ceiling_to_column(ceiling: &Ceiling, namespaces: &BTreeMap<String, Ceiling>) -> Result<String> {
    serde_json::to_string(&StoredCeilings {
        ceiling: ceiling.clone(),
        namespaces: namespaces.clone(),
    })
    .map_err(|e| Error::internal(e.to_string()))
}

fn registrar_from_row(row: RegistrarRow) -> Result<Registrar> {
    let bad = |what: &str, error: String| {
        Error::internal(format!(
            "Stored {what} of registrar {} is invalid: {error}",
            row.name
        ))
    };
    let ceilings: StoredCeilings =
        serde_json::from_str(&row.ceiling).map_err(|e| bad("ceiling", e.to_string()))?;
    Ok(Registrar {
        id: RegistrarId::new(row.id),
        namespaces: row
            .namespaces
            .parse()
            .map_err(|e: String| bad("namespaces", e))?,
        ceiling: ceilings.ceiling,
        namespace_ceilings: ceilings.namespaces,
        operations: row
            .operations
            .parse()
            .map_err(|e: String| bad("operations", e))?,
        created_at: time::from_db(row.created_at)?,
        expires_at: row.expires_at.map(time::from_db).transpose()?,
        revoked_at: row.revoked_at.map(time::from_db).transpose()?,
        name: row.name.clone(),
    })
}

fn credential_from_row(row: RegistrarCredentialRow) -> Result<RegistrarCredential> {
    Ok(RegistrarCredential {
        id: row.id,
        registrar: RegistrarId::new(row.registrar_id),
        name: row.name,
        created_at: time::from_db(row.created_at)?,
        expires_at: row.expires_at.map(time::from_db).transpose()?,
        last_used_at: row.last_used_at.map(time::from_db).transpose()?,
        revoked_at: row.revoked_at.map(time::from_db).transpose()?,
    })
}
