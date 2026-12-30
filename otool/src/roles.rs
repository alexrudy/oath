//! Asks Bastion which roles people have, for apps which let in only some of the people who
//! can sign in.

use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::response::{IntoResponse, Response};
use bastion_api::{
    AccountAccess, AccountId,
    client::{self, PeopleClient},
};
use http::StatusCode;
use oath::{provider::ProviderEndpoints, server::ProviderId};
use thiserror::Error;

use crate::{
    config::{OAuthProviderConfig, ProvidersConfig},
    user::AppUser,
};

/// Asks Bastion which roles people have.
#[derive(Debug, Clone)]
pub struct Roles {
    /// By the provider a person signed in with, since an account id only means something to
    /// the Bastion which issued it.
    bastions: Arc<HashMap<ProviderId, PeopleClient<hyperdriver::Client>>>,
    /// Whether Bastion's answers are kept, so that one may be out of date.
    caching: bool,
}

/// Some providers can't be asked about roles.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "roles can't be checked for these providers, which need an issuer and a client secret: {}",
    .0.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
)]
pub struct UncheckableProviders(pub Vec<ProviderId>);

impl Roles {
    /// Ask each provider about the people who signed in with it, as the client they signed in
    /// to. Providers without an `issuer` or a client secret can't be asked, so nobody who
    /// signs in with them has any role.
    pub fn new(config: &ProvidersConfig) -> Self {
        Self::split(config).0
    }

    /// Like [`new`](Self::new), but an error if any provider can't be asked. For apps which
    /// require a role of everyone, where such a provider would let nobody in.
    ///
    /// This only looks at the configuration. A provider which isn't Bastion may pass, and
    /// then the people who sign in with it are refused.
    pub fn for_every_provider(config: &ProvidersConfig) -> Result<Self, UncheckableProviders> {
        match Self::split(config) {
            (roles, uncheckable) if uncheckable.is_empty() => Ok(roles),
            (_, uncheckable) => Err(UncheckableProviders(uncheckable)),
        }
    }

    /// The providers which can be asked, and the ids of those which can't.
    fn split(config: &ProvidersConfig) -> (Self, Vec<ProviderId>) {
        let service = hyperdriver::Client::new_tcp_http();
        let root = ProviderId::default();
        let mut bastions = HashMap::new();
        let mut uncheckable = Vec::new();
        for (id, provider) in config
            .provider
            .iter()
            .map(|provider| (&root, provider))
            .chain(&config.providers)
        {
            match people_client(&service, provider) {
                Some(people) => {
                    bastions.insert(id.clone(), people);
                }
                None => uncheckable.push(id.clone()),
            }
        }
        let roles = Self {
            bastions: Arc::new(bastions),
            caching: false,
        };
        (roles, uncheckable)
    }

    /// Keep Bastion's answer about each person for `max_age`, so that a burst of requests asks
    /// once.
    ///
    /// Removing a role or disabling an account can then take up to `max_age` to have effect.
    /// Giving someone a role still has effect on their next request.
    pub fn caching(self, max_age: Duration) -> Self {
        let bastions = self
            .bastions
            .iter()
            .map(|(id, people)| (id.clone(), people.clone().caching(max_age)))
            .collect();
        Self {
            bastions: Arc::new(bastions),
            caching: true,
        }
    }

    /// Whether `user` has `role`.
    ///
    /// Bastion is asked each time, so removing a role or disabling an account takes effect on
    /// the next request. If answers are [kept](Self::caching), only a kept answer which has the
    /// role is used without asking: nobody is refused because of an old one.
    pub async fn check(&self, user: &AppUser, role: &str) -> Result<(), Denied> {
        let Some(people) = self.bastions.get(&user.provider) else {
            tracing::error!(
                provider = %user.provider,
                role,
                "can't check roles: the provider needs an issuer and a client secret"
            );
            return Err(Denied::Unknown);
        };
        // Bastion's subjects are account ids, so anything else is nobody it knows.
        let Ok(account) = user.username.parse::<AccountId>() else {
            tracing::warn!(%user, role, "refused: not a Bastion account");
            return Err(Denied::Refused);
        };
        match self.access(people, account, role).await {
            Ok(access) if access.has_role(role) => Ok(()),
            Ok(access) => {
                tracing::info!(%user, role, active = access.active, "refused: missing the role");
                Err(Denied::Refused)
            }
            Err(error) => {
                let error = &error as &dyn std::error::Error;
                tracing::error!(error, %user, role, "can't check roles: Bastion did not answer");
                Err(Denied::Unknown)
            }
        }
    }

    /// What `account` may do, asked again if a kept answer may be why it lacks `role`.
    async fn access(
        &self,
        people: &PeopleClient<hyperdriver::Client>,
        account: AccountId,
        role: &str,
    ) -> Result<AccountAccess, client::Error> {
        let access = people.account_access(account).await?;
        if self.caching && !access.has_role(role) {
            return people.refresh_account_access(account).await;
        }
        Ok(access)
    }
}

fn people_client(
    service: &hyperdriver::Client,
    provider: &OAuthProviderConfig,
) -> Option<PeopleClient<hyperdriver::Client>> {
    let ProviderEndpoints::Discover { issuer } = &provider.endpoints else {
        return None;
    };
    // An empty secret is one nobody filled in.
    let secret = provider
        .client_secret
        .clone()
        .filter(|secret| !secret.revealed().is_empty())?;
    Some(PeopleClient::new(
        service.clone(),
        issuer.clone(),
        provider.client_id.clone(),
        secret,
    ))
}

/// Why someone who is signed in may not go on. As a response, it tells them so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// Their account doesn't have the role: `403 Forbidden`.
    Refused,
    /// Bastion could not say: `503 Service Unavailable`.
    Unknown,
}

impl IntoResponse for Denied {
    fn into_response(self) -> Response {
        match self {
            Self::Refused => (
                StatusCode::FORBIDDEN,
                "You are signed in, but your account does not have access to this site.\n",
            ),
            Self::Unknown => (
                StatusCode::SERVICE_UNAVAILABLE,
                "Your access to this site could not be checked. Try again shortly.\n",
            ),
        }
        .into_response()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use oath_testing::bastion::{CLIENT_ID, CLIENT_SECRET, bastion, bastion_with_role};

    use super::*;

    fn provider(secret: Option<&str>, endpoints: serde_json::Value) -> OAuthProviderConfig {
        serde_json::from_value(serde_json::json!({
            "provider_name": "Bastion",
            "client_id": CLIENT_ID,
            "client_secret": secret,
            "endpoints": endpoints,
        }))
        .unwrap()
    }

    fn at(issuer: &str, secret: Option<&str>) -> ProvidersConfig {
        ProvidersConfig {
            provider: Some(provider(secret, serde_json::json!({ "issuer": issuer }))),
            ..Default::default()
        }
    }

    fn user(username: impl ToString) -> AppUser {
        AppUser::new(ProviderId::default(), username.to_string())
    }

    #[tokio::test]
    async fn bastion_decides_who_has_a_role() {
        oath_tls::install_default_provider();
        let account = AccountId::generate();
        let issuer = bastion(account, "reader").await;
        let roles = Roles::new(&at(&issuer, Some(CLIENT_SECRET)));

        assert_eq!(roles.check(&user(account), "reader").await, Ok(()));
        for (user, role) in [
            (user(account), "admin"),
            (user(AccountId::generate()), "reader"),
            (user("not-an-account"), "reader"),
        ] {
            assert_eq!(
                roles.check(&user, role).await,
                Err(Denied::Refused),
                "{user} {role}"
            );
        }
    }

    #[tokio::test]
    async fn a_kept_answer_lets_people_in_but_never_refuses_them() {
        oath_tls::install_default_provider();
        let account = AccountId::generate();
        let role = Arc::new(Mutex::new("reader".to_owned()));
        let issuer = bastion_with_role(account, role.clone()).await;
        let direct = Roles::new(&at(&issuer, Some(CLIENT_SECRET)));
        let caching = direct.clone().caching(Duration::from_secs(3600));
        let user = user(account);

        assert_eq!(caching.check(&user, "reader").await, Ok(()));
        "admin".clone_into(&mut role.lock().unwrap());
        assert_eq!(caching.check(&user, "reader").await, Ok(()), "kept");
        assert_eq!(direct.check(&user, "reader").await, Err(Denied::Refused));

        // The kept answer lacks the new role, so Bastion is asked again.
        assert_eq!(caching.check(&user, "admin").await, Ok(()));
        assert_eq!(caching.check(&user, "reader").await, Err(Denied::Refused));
    }

    #[tokio::test]
    async fn no_answer_is_not_a_role() {
        oath_tls::install_default_provider();
        let account = AccountId::generate();
        let issuer = bastion(account, "reader").await;
        for config in [
            at("http://127.0.0.1:1", Some(CLIENT_SECRET)),
            at(&issuer, Some("wrong")),
            at(&issuer, None),
        ] {
            assert_eq!(
                Roles::new(&config).check(&user(account), "reader").await,
                Err(Denied::Unknown)
            );
        }
    }

    #[test]
    fn every_provider_must_be_checkable() {
        oath_tls::install_default_provider();
        let mut config = at("https://bastion.example.com", Some(CLIENT_SECRET));
        assert!(Roles::for_every_provider(&config).is_ok());

        let discover = serde_json::json!({ "issuer": "https://bastion.example.com" });
        let explicit = serde_json::json!({
            "auth_uri": "https://idp.example.com/authorize",
            "token_uri": "https://idp.example.com/token",
        });
        for (id, provider) in [
            ("empty-secret", provider(Some(""), discover.clone())),
            ("no-issuer", provider(Some(CLIENT_SECRET), explicit)),
            ("no-secret", provider(None, discover)),
        ] {
            config.providers.insert(id.parse().unwrap(), provider);
        }
        let UncheckableProviders(ids) = Roles::for_every_provider(&config).unwrap_err();
        let ids: Vec<_> = ids.iter().map(ToString::to_string).collect();
        assert_eq!(ids, ["empty-secret", "no-issuer", "no-secret"]);
    }
}
