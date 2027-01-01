//! Repositories: the only code that talks to Toasty.
//!
//! Each repository is a cheap, borrowed view onto a [`Database`] (obtained from
//! a method on it, such as [`Database::accounts`]). Repositories take and return
//! domain types and own the conversion to and from `entities`.
//! They do persistence only: business rules (expiry checks, password
//! verification, who may do what) stay in the managers that call them. Where an
//! operation must be atomic (consuming a one-time code, changing an account
//! under a concurrent update) the repository does it in one transaction.

mod accounts;
mod api_tokens;
mod audit;
mod authorizations;
mod client_tokens;
mod clients;
mod device_grants;
mod grants;
mod keys;
mod outbox;
mod registrars;
mod registration_links;
mod resources;
mod sessions;
mod tailscale;
mod tokens;
mod trust;

pub use accounts::{Accounts, Administered};
pub use api_tokens::ApiTokens;
pub use audit::Audit;
pub use authorizations::Authorizations;
pub use client_tokens::{ClientTokens, Creation};
pub use clients::Clients;
pub use device_grants::{Decided, Decision, DeviceGrants, Polled};
pub use grants::Grants;
pub use keys::{Keys, SigningKeyEntry, WebKeys};
pub use outbox::Outbox;
pub use registrars::Registrars;
pub use registration_links::{Completion, RegistrationLinks};
pub use sessions::Sessions;
pub use tailscale::{ApproveResult, Device, TailscaleIdentities};
pub use tokens::{Rotation, Tokens};
pub use trust::{
    AccountGrants, ClientGrantRecords, GrantSchemas, TrustedPublishers, TrustedTokens,
};

use super::Database;

impl Database {
    /// Delete everything that has expired: ceremony sessions, authorization codes,
    /// registration links and token records, and API and client tokens which expired long
    /// ago. Safe
    /// to run at any time.
    pub async fn purge_expired(&self) -> crate::error::Result<()> {
        self.sessions().delete_expired().await?;
        self.grants().delete_expired().await?;
        self.device_grants().delete_expired().await?;
        self.registration_links().delete_expired().await?;
        self.trusted_tokens().delete_expired().await?;
        self.tokens().delete_expired().await?;
        self.api_tokens().delete_expired().await?;
        self.client_tokens().delete_expired().await?;
        self.audit().delete_expired().await?;
        Ok(())
    }

    /// Accounts and their passkeys.
    pub fn accounts(&self) -> Accounts<'_> {
        Accounts::new(self)
    }

    /// Registrars and their credentials.
    pub fn registrars(&self) -> Registrars<'_> {
        Registrars::new(self)
    }

    /// Administrators' API tokens.
    pub fn api_tokens(&self) -> ApiTokens<'_> {
        ApiTokens::new(self)
    }

    /// Tokens for one client each, with scopes and grants of their own.
    pub fn client_tokens(&self) -> ClientTokens<'_> {
        ClientTokens::new(self)
    }

    /// The Tailscale identities that sign in to accounts.
    pub fn tailscale(&self) -> TailscaleIdentities<'_> {
        TailscaleIdentities::new(self)
    }

    /// The log of administrative actions.
    pub fn audit(&self) -> Audit<'_> {
        Audit::new(self)
    }

    /// The applications each account has authorized.
    pub fn authorizations(&self) -> Authorizations<'_> {
        Authorizations::new(self)
    }

    /// Registered OAuth clients.
    pub fn clients(&self) -> Clients<'_> {
        Clients::new(self)
    }

    /// OAuth authorization codes.
    pub fn grants(&self) -> Grants<'_> {
        Grants::new(self)
    }

    /// OAuth device authorization requests.
    pub fn device_grants(&self) -> DeviceGrants<'_> {
        DeviceGrants::new(self)
    }

    /// Signing and cookie keys.
    pub fn keys(&self) -> Keys<'_> {
        Keys::new(self)
    }

    /// Mail recorded by the database mailer.
    pub fn outbox(&self) -> Outbox<'_> {
        Outbox::new(self)
    }

    /// One-time account registration and recovery links.
    pub fn registration_links(&self) -> RegistrationLinks<'_> {
        RegistrationLinks::new(self)
    }

    /// In-flight WebAuthn ceremonies.
    pub fn sessions(&self) -> Sessions<'_> {
        Sessions::new(self)
    }

    /// Issued access and refresh tokens.
    pub fn tokens(&self) -> Tokens<'_> {
        Tokens::new(self)
    }

    /// Trusted publishers.
    pub fn trusted_publishers(&self) -> TrustedPublishers<'_> {
        TrustedPublishers::new(self)
    }

    /// The schemas of the grants a client's publishers may hold.
    pub fn grant_schemas(&self) -> GrantSchemas<'_> {
        GrantSchemas::new(self)
    }

    /// What accounts may do in each client.
    pub fn account_grants(&self) -> AccountGrants<'_> {
        AccountGrants::new(self)
    }

    /// What clients, acting as themselves, may do in each other.
    pub fn client_grants(&self) -> ClientGrantRecords<'_> {
        ClientGrantRecords::new(self)
    }

    /// Trusted Tokens
    pub fn trusted_tokens(&self) -> TrustedTokens<'_> {
        TrustedTokens::new(self)
    }

    /// Web Key sets
    pub fn web_keys(&self) -> WebKeys<'_> {
        WebKeys::new(self)
    }
}
