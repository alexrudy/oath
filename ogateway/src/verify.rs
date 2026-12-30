//! Answers the proxy's question: may this request go through?
//!
//! `GET <verify_route>` asks only whether someone is signed in. `GET <verify_route>/<role>`
//! also asks whether their account has that role, which Bastion decides.
//!
//! The role is in the path because Caddy's `forward_auth` passes the visitor's own query
//! string along, so a `role` parameter could be theirs and not the proxy's.

use axum::{
    Router,
    extract::Path,
    response::{IntoResponse, Response},
    routing::get,
};
use http::StatusCode;
use otool::{
    auth::OptionalCurrentUser,
    roles::{Denied, Roles},
    state::AppState,
};

/// The answer to the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Allowed,
    SignedOut,
    /// The proxy shows visitors this one as it is.
    Denied(Denied),
}

impl IntoResponse for Verdict {
    fn into_response(self) -> Response {
        match self {
            Self::Allowed => StatusCode::NO_CONTENT.into_response(),
            Self::SignedOut => StatusCode::UNAUTHORIZED.into_response(),
            Self::Denied(denied) => denied.into_response(),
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
                Some(user) => roles
                    .check(&user, &role)
                    .await
                    .map_or_else(Verdict::Denied, |()| Verdict::Allowed),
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
    use axum::body::Body;
    use bastion_api::AccountId;
    use cookie::{Cookie, CookieJar};
    use http::{Request, header};
    use oath::server::{ProviderId, SessionData, SessionStore as _};
    use oath_testing::bastion::bastion;
    use otool::config::ProvidersConfig;
    use tower::ServiceExt as _;

    use super::*;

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
        let config = providers(&bastion(account, "reader").await, Some("hunter2"));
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
        let issuer = bastion(account, "reader").await;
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
