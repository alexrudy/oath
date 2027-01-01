use crate::db::entities::{
    AuthorizationRow, ClientGrantSchemaRow, OAuthClientRow, TrustedPublisherRow, TrustedTokenRow,
};
use crate::db::repos::tokens;
use crate::db::{Database, time};
use crate::error::{Error, Result};
use crate::models::OAuthClient;
use crate::passwords::PasswordHash;

/// Registered OAuth clients.
#[derive(Debug, Clone, Copy)]
pub struct Clients<'a> {
    database: &'a Database,
}

impl<'a> Clients<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// The client with this id, if registered.
    pub async fn get(&self, client_id: &str) -> Result<Option<OAuthClient>> {
        let mut db = self.database.handle();
        let row = OAuthClientRow::filter_by_client_id(client_id)
            .first()
            .exec(&mut db)
            .await?;
        row.map(client_from_row).transpose()
    }

    /// Every registered client, ordered by id. Rows that fail to decode are
    /// logged and skipped.
    pub async fn list(&self) -> Result<Vec<OAuthClient>> {
        let mut db = self.database.handle();
        let rows = OAuthClientRow::all().exec(&mut db).await?;

        let mut clients = Vec::with_capacity(rows.len());
        for row in rows {
            let client_id = row.client_id.clone();
            match client_from_row(row) {
                Ok(client) => clients.push(client),
                Err(error) => tracing::error!(%client_id, %error, "Failed to decode client"),
            }
        }
        clients.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        Ok(clients)
    }

    /// Register the client, unless one with this id is already registered.
    /// Returns whether it was registered.
    ///
    /// A client's id is its identity, so registration never replaces it: replacing it
    /// would hand whoever registers over it the secret and redirect domain of a client
    /// that users have authorized and that publishers mint tokens for. Changing a
    /// registered client is a separate act: see [`Clients::update_settings`].
    pub async fn create(&self, client: &OAuthClient) -> Result<bool> {
        if self.get(&client.client_id).await?.is_some() {
            return Ok(false);
        }

        let mut db = self.database.handle();
        let created = OAuthClientRow::create()
            .client_id(&client.client_id)
            .domain(client.domains.join(" "))
            .name(&client.name)
            .client_secret(
                client
                    .client_secret
                    .as_ref()
                    .map(|hash| hash.as_phc().to_string()),
            )
            .created_at(time::to_db(client.created_at))
            .service_scopes(client.service_scopes.to_string())
            .resources(client.resources.join(" "))
            .capabilities(client.capabilities.to_string())
            .redirect_uris(client.redirect_uris.join(" "))
            .registered_via(client.registered_via.as_str())
            .namespace(&client.namespace)
            .registrar_id(client.registrar.map(|id| id.uuid()))
            .secret_set_at(client.secret_set_at.map(time::to_db))
            .service_secret(
                client
                    .service_secret
                    .as_ref()
                    .map(|hash| hash.as_phc().to_string()),
            )
            .service_secret_set_at(client.service_secret_set_at.map(time::to_db))
            .publisher_ceiling(ceiling_to_db(
                client.publisher_ceiling.as_ref(),
                client.publisher_ceiling_by_registrar,
            )?)
            .disabled_at(client.disabled_at.map(time::to_db))
            .disabled_reason(client.disabled_reason.clone())
            .exec(&mut db)
            .await;

        match created {
            Ok(_) => Ok(true),
            // Another registration can take the id between the check above and
            // this write. The key refuses this one: not a fault, just a refusal.
            Err(error) => {
                if self.get(&client.client_id).await?.is_some() {
                    Ok(false)
                } else {
                    Err(error.into())
                }
            }
        }
    }

    /// Replace the client's name, redirect domains and service scopes.
    pub async fn update_settings(
        &self,
        client_id: &str,
        domains: &[String],
        name: &str,
        service_scopes: &oath_types::ScopeSet,
    ) -> Result<()> {
        let mut db = self.database.handle();
        OAuthClientRow::update_by_client_id(client_id)
            .domain(domains.join(" "))
            .name(name)
            .service_scopes(service_scopes.to_string())
            .exec(&mut db)
            .await
            .map_err(|e| e.into())
    }

    /// Replace the ceiling on what the client's managers may configure for its publishers, or
    /// remove it with `None`.
    ///
    /// `by_registrar` records who set it, which decides who may change it later.
    pub async fn update_publisher_ceiling(
        &self,
        client_id: &str,
        ceiling: Option<&bastion_api::PublisherCeiling>,
        by_registrar: bool,
    ) -> Result<()> {
        let mut db = self.database.handle();
        OAuthClientRow::update_by_client_id(client_id)
            .publisher_ceiling(ceiling_to_db(ceiling, by_registrar)?)
            .exec(&mut db)
            .await
            .map_err(|e| e.into())
    }

    /// Replace the resources the client may ask for tokens for.
    pub async fn update_resources(&self, client_id: &str, resources: &[String]) -> Result<()> {
        let mut db = self.database.handle();
        OAuthClientRow::update_by_client_id(client_id)
            .resources(resources.join(" "))
            .exec(&mut db)
            .await
            .map_err(|e| e.into())
    }

    /// Replace the client's exact redirect URIs. Empty means any URI on its domains.
    pub async fn update_redirect_uris(&self, client_id: &str, uris: &[String]) -> Result<()> {
        let mut db = self.database.handle();
        OAuthClientRow::update_by_client_id(client_id)
            .redirect_uris(uris.join(" "))
            .exec(&mut db)
            .await
            .map_err(|e| e.into())
    }

    /// Replace what the client may do besides the authorization code flow.
    pub async fn update_capabilities(
        &self,
        client_id: &str,
        capabilities: &oath_types::ScopeSet,
    ) -> Result<()> {
        let mut db = self.database.handle();
        OAuthClientRow::update_by_client_id(client_id)
            .capabilities(capabilities.to_string())
            .exec(&mut db)
            .await
            .map_err(|e| e.into())
    }

    /// Replace the client's secret, or remove it with `None`, and record when it was set.
    pub async fn update_secret(&self, client_id: &str, secret: Option<PasswordHash>) -> Result<()> {
        let mut db = self.database.handle();
        let set_at = secret
            .as_ref()
            .map(|_| time::to_db(self.database.clock().now()));
        OAuthClientRow::update_by_client_id(client_id)
            .client_secret(secret.as_ref().map(|hash| hash.as_phc().to_string()))
            .secret_set_at(set_at)
            .exec(&mut db)
            .await
            .map_err(|e| e.into())
    }

    /// Replace the client's service secret, or remove it with `None`.
    pub async fn update_service_secret(
        &self,
        client_id: &str,
        secret: Option<PasswordHash>,
    ) -> Result<()> {
        let mut db = self.database.handle();
        let set_at = secret
            .as_ref()
            .map(|_| time::to_db(self.database.clock().now()));
        OAuthClientRow::update_by_client_id(client_id)
            .service_secret(secret.as_ref().map(|hash| hash.as_phc().to_string()))
            .service_secret_set_at(set_at)
            .exec(&mut db)
            .await
            .map_err(|e| e.into())
    }

    /// Store the client, replacing any existing client with the same id. For
    /// setting up tests: see [`Clients::create`] for registering.
    #[cfg(any(test, feature = "testing"))]
    pub async fn save(&self, client: &OAuthClient) -> Result<()> {
        let mut db = self.database.handle();
        OAuthClientRow::upsert_by_client_id(&client.client_id)
            .domain(client.domains.join(" "))
            .name(&client.name)
            .client_secret(
                client
                    .client_secret
                    .as_ref()
                    .map(|hash| hash.as_phc().to_string()),
            )
            .created_at(time::to_db(client.created_at))
            .service_scopes(client.service_scopes.to_string())
            .resources(client.resources.join(" "))
            .capabilities(client.capabilities.to_string())
            .redirect_uris(client.redirect_uris.join(" "))
            .registered_via(client.registered_via.as_str())
            .namespace(&client.namespace)
            .registrar_id(client.registrar.map(|id| id.uuid()))
            .secret_set_at(client.secret_set_at.map(time::to_db))
            .service_secret(
                client
                    .service_secret
                    .as_ref()
                    .map(|hash| hash.as_phc().to_string()),
            )
            .service_secret_set_at(client.service_secret_set_at.map(time::to_db))
            .publisher_ceiling(ceiling_to_db(
                client.publisher_ceiling.as_ref(),
                client.publisher_ceiling_by_registrar,
            )?)
            .disabled_at(client.disabled_at.map(time::to_db))
            .disabled_reason(client.disabled_reason.clone())
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// Unregister the client, revoking every user's authorization of it and every
    /// token issued for it.
    /// Returns whether the client existed.
    ///
    /// Authorizations and trusted publishers go with the client: otherwise
    /// registering a new client under the same id later would silently inherit the
    /// old one's consent, and its publishers' right to mint tokens for it.
    pub async fn delete(&self, client_id: &str) -> Result<bool> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let Some(row) = OAuthClientRow::filter_by_client_id(client_id)
            .first()
            .exec(&mut tx)
            .await?
        else {
            return Ok(false);
        };

        AuthorizationRow::filter_by_client_id(client_id)
            .delete()
            .exec(&mut tx)
            .await?;
        tokens::revoke_client(&mut tx, client_id).await?;

        // Publishers mint tokens for the client, so they go with it, along with
        // the record of the tokens they handled.
        for publisher in TrustedPublisherRow::filter_by_client_id(client_id)
            .exec(&mut tx)
            .await?
        {
            TrustedTokenRow::filter_by_publisher_id(publisher.id)
                .delete()
                .exec(&mut tx)
                .await?;
            publisher.delete().exec(&mut tx).await?;
        }
        super::trust::delete_for_client(&mut tx, client_id).await?;
        super::client_tokens::delete_for_client(&mut tx, client_id).await?;
        ClientGrantSchemaRow::filter_by_client_id(client_id)
            .delete()
            .exec(&mut tx)
            .await?;
        row.delete().exec(&mut tx).await?;

        tx.commit().await?;
        Ok(true)
    }
}

fn client_from_row(row: OAuthClientRow) -> Result<OAuthClient> {
    let client_secret = row
        .client_secret
        .map(PasswordHash::from_phc)
        .transpose()
        .map_err(|error| {
            Error::internal(format!(
                "Stored secret for client {} is invalid: {error:?}",
                row.client_id
            ))
        })?;

    let service_secret = row
        .service_secret
        .map(PasswordHash::from_phc)
        .transpose()
        .map_err(|error| {
            Error::internal(format!(
                "Stored service secret for client {} is invalid: {error:?}",
                row.client_id
            ))
        })?;

    let service_scopes = row.service_scopes.parse().map_err(|error| {
        Error::internal(format!(
            "Stored service scopes for client {} are invalid: {error:?}",
            row.client_id
        ))
    })?;

    let capabilities = row.capabilities.parse().map_err(|error| {
        Error::internal(format!(
            "Stored capabilities for client {} are invalid: {error:?}",
            row.client_id
        ))
    })?;

    let registered_via = row.registered_via.parse().map_err(|error| {
        Error::internal(format!(
            "Stored registration kind for client {} is invalid: {error}",
            row.client_id
        ))
    })?;

    let stored = row
        .publisher_ceiling
        .as_deref()
        .map(serde_json::from_str::<StoredCeiling>)
        .transpose()
        .map_err(|error| {
            Error::internal(format!(
                "Stored publisher ceiling for client {} is invalid: {error}",
                row.client_id
            ))
        })?;
    let publisher_ceiling_by_registrar = stored.as_ref().is_some_and(|s| s.by_registrar);
    let publisher_ceiling = stored.map(|stored| stored.ceiling);

    Ok(OAuthClient {
        client_id: row.client_id,
        domains: row.domain.split_whitespace().map(str::to_string).collect(),
        name: row.name,
        created_at: time::from_db(row.created_at)?,
        client_secret,
        service_scopes,
        resources: row
            .resources
            .split_whitespace()
            .map(str::to_string)
            .collect(),
        capabilities,
        redirect_uris: row
            .redirect_uris
            .split_whitespace()
            .map(str::to_string)
            .collect(),
        registered_via,
        namespace: row.namespace,
        registrar: row.registrar_id.map(crate::models::RegistrarId::new),
        secret_set_at: row.secret_set_at.map(time::from_db).transpose()?,
        service_secret,
        service_secret_set_at: row.service_secret_set_at.map(time::from_db).transpose()?,
        publisher_ceiling,
        publisher_ceiling_by_registrar,
        disabled_at: row.disabled_at.map(time::from_db).transpose()?,
        disabled_reason: row.disabled_reason,
    })
}

/// A publisher ceiling as it is kept in its column: the ceiling, and who set it.
#[derive(serde::Serialize, serde::Deserialize)]
struct StoredCeiling {
    #[serde(default)]
    by_registrar: bool,
    #[serde(flatten)]
    ceiling: bastion_api::PublisherCeiling,
}

fn ceiling_to_db(
    ceiling: Option<&bastion_api::PublisherCeiling>,
    by_registrar: bool,
) -> Result<Option<String>> {
    ceiling
        .map(|ceiling| {
            serde_json::to_string(&StoredCeiling {
                by_registrar,
                ceiling: ceiling.clone(),
            })
        })
        .transpose()
        .map_err(|error| Error::internal(format!("Could not store a publisher ceiling: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Account;
    use crate::passwords::GenerateSecret as _;
    use crate::passwords::Password;
    use oath_types::ScopeSet;

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    #[tokio::test]
    async fn public_and_confidential_clients_round_trip() {
        let database = database().await;
        let clients = database.clients();

        clients
            .save(&OAuthClient::new(
                "public".into(),
                "app.example.com".into(),
                "Public".into(),
            ))
            .await
            .unwrap();
        let secret = Password::generate();
        clients
            .save(
                &OAuthClient::new_confidential(
                    "confidential".into(),
                    "app.example.com".into(),
                    "Confidential".into(),
                    &secret,
                )
                .await
                .unwrap(),
            )
            .await
            .unwrap();

        let public = clients.get("public").await.unwrap().unwrap();
        assert!(!public.is_confidential());
        assert_eq!(public.domains, ["app.example.com"]);

        let confidential = clients.get("confidential").await.unwrap().unwrap();
        assert!(confidential.is_confidential());
        assert!(confidential.verify_secret(secret.as_ref()).await);
        assert!(!confidential.verify_secret("wrong").await);

        assert!(clients.get("missing").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_publisher_ceiling_is_stored_replaced_and_removed() {
        use bastion_api::{ClaimBound, PublisherCeiling, TrustedIssuer};

        let database = database().await;
        let clients = database.clients();
        clients
            .create(&OAuthClient::new(
                "app".into(),
                "app.example.com".into(),
                "App".into(),
            ))
            .await
            .unwrap();
        assert_eq!(
            clients.get("app").await.unwrap().unwrap().publisher_ceiling,
            None
        );

        let ceiling = PublisherCeiling {
            issuers: vec![TrustedIssuer::GITHUB],
            claims: vec![ClaimBound {
                key: "repository".into(),
                prefix: "acme/".into(),
            }],
            max_lifetime: 600,
            scopes: "publish".parse().unwrap(),
        };
        clients
            .update_publisher_ceiling("app", Some(&ceiling), false)
            .await
            .unwrap();
        let stored = clients.get("app").await.unwrap().unwrap();
        assert_eq!(stored.publisher_ceiling.as_ref(), Some(&ceiling));
        assert!(!stored.publisher_ceiling_by_registrar);

        // Who set it is kept with it.
        clients
            .update_publisher_ceiling("app", Some(&ceiling), true)
            .await
            .unwrap();
        let stored = clients.get("app").await.unwrap().unwrap();
        assert!(stored.publisher_ceiling_by_registrar);

        clients
            .update_publisher_ceiling("app", None, false)
            .await
            .unwrap();
        let stored = clients.get("app").await.unwrap().unwrap();
        assert_eq!(stored.publisher_ceiling, None);
    }

    #[tokio::test]
    async fn saving_replaces_and_listing_is_sorted() {
        let database = database().await;
        let clients = database.clients();

        for id in ["zebra", "apple"] {
            clients
                .save(&OAuthClient::new(
                    id.into(),
                    "a.example.com".into(),
                    id.into(),
                ))
                .await
                .unwrap();
        }
        clients
            .save(&OAuthClient::new(
                "apple".into(),
                "b.example.com".into(),
                "Renamed".into(),
            ))
            .await
            .unwrap();

        let listed = clients.list().await.unwrap();
        let ids: Vec<&str> = listed.iter().map(|c| c.client_id.as_str()).collect();
        assert_eq!(ids, ["apple", "zebra"]);
        assert_eq!(listed[0].name, "Renamed");
        assert_eq!(listed[0].domains, ["b.example.com"]);
    }

    #[tokio::test]
    async fn deleting_a_client_revokes_its_authorizations() {
        let database = database().await;
        let alice = Account::new("alice@example.com".into());
        database.accounts().save(&alice).await.unwrap();
        for id in ["doomed", "kept"] {
            database
                .clients()
                .save(&OAuthClient::new(
                    id.into(),
                    "a.example.com".into(),
                    id.into(),
                ))
                .await
                .unwrap();
            database
                .authorizations()
                .grant(alice.id, id, &ScopeSet::default(), &[])
                .await
                .unwrap();
        }

        assert!(database.clients().delete("doomed").await.unwrap());
        assert!(!database.clients().delete("doomed").await.unwrap());

        assert!(database.clients().get("doomed").await.unwrap().is_none());
        let remaining = database.authorizations().list(alice.id).await.unwrap();
        let ids: Vec<&str> = remaining.iter().map(|a| a.client_id.as_str()).collect();
        assert_eq!(ids, ["kept"]);

        // A new client reusing the id starts with no consent.
        database
            .clients()
            .save(&OAuthClient::new(
                "doomed".into(),
                "evil.example.com".into(),
                "x".into(),
            ))
            .await
            .unwrap();
        assert!(
            !database
                .authorizations()
                .exists(alice.id, "doomed")
                .await
                .unwrap()
        );
    }
}
