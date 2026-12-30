//! Answers the proxy's question: may this request go through?
//!
//! `GET <verify_route>` asks only whether someone is signed in. `GET <verify_route>/<role>`
//! also asks whether their account has that role, which Bastion decides.
//!
//! The role is in the path because Caddy's `forward_auth` passes the visitor's own query
//! string along, so a `role` parameter could be theirs and not the proxy's.

use std::{collections::HashMap, sync::Arc};

use axum::{
    Router,
    extract::Path,
    response::{IntoResponse, Response},
    routing::get,
};
use bastion_api::{AccountId, client::PeopleClient};
use http::StatusCode;
use oath::{provider::ProviderEndpoints, server::ProviderId};
use otool::{auth::OptionalCurrentUser, config::ProvidersConfig, state::AppState, user::AppUser};

/// Asks Bastion which roles people have.
#[derive(Debug, Clone)]
pub struct Roles {
    /// By the provider a person signed in with, since an account id only means something to
    /// the Bastion which issued it.
    bastions: Arc<HashMap<ProviderId, PeopleClient<hyperdriver::Client>>>,
}

impl Roles {
    /// Ask each provider about the people who signed in with it, as the client they signed in
    /// to. Providers without an `issuer` or a client secret can't be asked.
    pub fn new(config: &ProvidersConfig) -> Self {
        let service = hyperdriver::Client::new_tcp_http();
        let root = ProviderId::default();
        let bastions = config
            .provider
            .iter()
            .map(|provider| (&root, provider))
            .chain(&config.providers)
            .filter_map(|(id, provider)| {
                let ProviderEndpoints::Discover { issuer } = &provider.endpoints else {
                    return None;
                };
                let people = PeopleClient::new(
                    service.clone(),
                    issuer.clone(),
                    provider.client_id.clone(),
                    provider.client_secret.clone()?,
                );
                Some((id.clone(), people))
            })
            .collect();
        Self {
            bastions: Arc::new(bastions),
        }
    }

    /// Whether `user` has `role` now. Nothing is remembered between questions, so removing a
    /// role or disabling an account takes effect on the next request.
    async fn check(&self, user: &AppUser, role: &str) -> Verdict {
        let Some(people) = self.bastions.get(&user.provider) else {
            tracing::error!(
                provider = %user.provider,
                role,
                "can't check roles: the provider needs an issuer and a client secret"
            );
            return Verdict::Unknown;
        };
        // Bastion's subjects are account ids, so anything else is nobody it knows.
        let Ok(account) = user.username.parse::<AccountId>() else {
            tracing::warn!(%user, role, "refused: not a Bastion account");
            return Verdict::Refused;
        };
        match people.account_access(account).await {
            Ok(access) if access.has_role(role) => Verdict::Allowed,
            Ok(access) => {
                tracing::info!(%user, role, active = access.active, "refused: missing the role");
                Verdict::Refused
            }
            Err(error) => {
                let error = &error as &dyn std::error::Error;
                tracing::error!(error, %user, role, "can't check roles: Bastion did not answer");
                Verdict::Unknown
            }
        }
    }
}

/// The answer to the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Allowed,
    SignedOut,
    Refused,
    /// Bastion could not say, so the request may not go through.
    Unknown,
}

impl IntoResponse for Verdict {
    fn into_response(self) -> Response {
        // The proxy shows visitors the last two as they are.
        match self {
            Self::Allowed => StatusCode::NO_CONTENT.into_response(),
            Self::SignedOut => StatusCode::UNAUTHORIZED.into_response(),
            Self::Refused => (
                StatusCode::FORBIDDEN,
                "You are signed in, but your account does not have access to this site.\n",
            )
                .into_response(),
            Self::Unknown => (
                StatusCode::SERVICE_UNAVAILABLE,
                "Your access to this site could not be checked. Try again shortly.\n",
            )
                .into_response(),
        }
    }
}

/// The verification routes, at `route` and below it.
pub fn routes(route: &str, roles: Roles) -> Router<AppState> {
    let with_role = format!("{}/{{role}}", route.trim_end_matches('/'));
    Router::new().route(route, get(signed_in)).route(
        &with_role,
        get(
            async move |Path(role): Path<String>, OptionalCurrentUser(user)| match user {
                Some(user) => roles.check(&user, &role).await,
                None => Verdict::SignedOut,
            },
        ),
    )
}

async fn signed_in(OptionalCurrentUser(user): OptionalCurrentUser) -> Verdict {
    match user {
        Some(user) => {
            tracing::debug!(provider = %user.provider, "verify");
            Verdict::Allowed
        }
        None => Verdict::SignedOut,
    }
}

#[cfg(test)]
mod tests {
    use axum::{Json, body::Body};
    use bastion_api::AccountAccess;
    use cookie::{Cookie, CookieJar};
    use http::{HeaderMap, Request, header};
    use oath::server::{SessionData, SessionStore as _};
    use tower::ServiceExt as _;

    use super::*;

    /// A Bastion where `account` has the role `reader` in the client `gateway`, and everyone
    /// else is inactive. Returns its issuer.
    async fn bastion(account: AccountId) -> String {
        let answer =
            async move |headers: HeaderMap, Path((client, asked)): Path<(String, AccountId)>| {
                // `gateway:hunter2`
                let expected = "Basic Z2F0ZXdheTpodW50ZXIy";
                if client != "gateway" || headers[header::AUTHORIZATION] != expected {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                let access = if asked == account {
                    AccountAccess {
                        active: true,
                        grants: Vec::new(),
                        roles: vec!["reader".into()],
                    }
                } else {
                    AccountAccess::inactive()
                };
                Json(access).into_response()
            };
        let router = Router::new().route(
            "/api/clients/{client}/accounts/{account}/grants",
            get(answer),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        issuer
    }

    fn providers(issuer: &str, secret: Option<&str>) -> ProvidersConfig {
        let provider = serde_json::json!({
            "provider_name": "Bastion",
            "client_id": "gateway",
            "client_secret": secret,
            "endpoints": { "issuer": issuer },
        });
        serde_json::from_value(serde_json::json!({ "providers": { "bastion": provider } })).unwrap()
    }

    /// The status `path` answers with for `username`, signed in through `bastion`.
    async fn verify(config: &ProvidersConfig, username: Option<&str>, path: &str) -> StatusCode {
        oath_tls::install_default_provider();
        let state = AppState::new(Default::default(), config.clone(), Default::default())
            .await
            .unwrap();
        let mut request = Request::get(path);
        if let Some(username) = username {
            let session = SessionData::Authenticated {
                provider: ProviderId::new("bastion").unwrap(),
                username: username.into(),
            };
            let id = state.sessions_store.create(session).await.unwrap();
            let name = state.oauth_router.cookies.session.clone();
            let mut jar = CookieJar::new();
            jar.signed_mut(&state.cookie_key)
                .add(Cookie::new(name.clone(), id.as_str().to_owned()));
            let value = jar.get(&name).unwrap().value();
            request = request.header(header::COOKIE, format!("{name}={value}"));
        }
        routes("/verify", Roles::new(config))
            .with_state(state)
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn signed_out_is_unauthorized() {
        let config = providers("http://127.0.0.1:1", Some("hunter2"));
        for path in ["/verify", "/verify/reader"] {
            assert_eq!(
                verify(&config, None, path).await,
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn without_a_role_anyone_signed_in_is_allowed() {
        // Bastion isn't asked, and the visitor's own query string is not a role.
        let config = providers("http://127.0.0.1:1", Some("hunter2"));
        assert_eq!(
            verify(&config, Some("someone"), "/verify?role=admin").await,
            StatusCode::NO_CONTENT
        );
    }

    #[tokio::test]
    async fn a_role_is_checked_with_bastion() {
        let account = AccountId::generate();
        let config = providers(&bastion(account).await, Some("hunter2"));
        let (account, other) = (account.to_string(), AccountId::generate().to_string());

        for (username, path, expected) in [
            (&*account, "/verify/reader", StatusCode::NO_CONTENT),
            (&*account, "/verify/admin", StatusCode::FORBIDDEN),
            (
                &*account,
                "/verify/admin?role=reader",
                StatusCode::FORBIDDEN,
            ),
            (&*other, "/verify/reader", StatusCode::FORBIDDEN),
            ("not-an-account", "/verify/reader", StatusCode::FORBIDDEN),
            // What a proxy sends if its configuration leaves the role empty.
            (&*account, "/verify/", StatusCode::NOT_FOUND),
        ] {
            assert_eq!(
                verify(&config, Some(username), path).await,
                expected,
                "{username} {path}"
            );
        }
    }

    #[tokio::test]
    async fn no_answer_is_not_allowed() {
        let account = AccountId::generate();
        let issuer = bastion(account).await;
        for config in [
            providers("http://127.0.0.1:1", Some("hunter2")),
            providers(&issuer, Some("wrong")),
            providers(&issuer, None),
        ] {
            assert_eq!(
                verify(&config, Some(&account.to_string()), "/verify/reader").await,
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
    }
}
