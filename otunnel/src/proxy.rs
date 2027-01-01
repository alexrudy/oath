use std::{fmt, pin::Pin, task::Context};

use axum::body::Body;
use axum::extract::FromRequestParts;
use axum::response::{IntoResponse, Redirect};
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use otool::auth::OptionalCurrentUser;
use otool::identity::IdentityHeaders;
use otool::roles::{Denied, Roles, UncheckableProviders};
use otool::user::AppUser;
use tower_http::request_id::{MakeRequestId, RequestId};
use uuid::Uuid;

use crate::config::Config;
use crate::identity;
use crate::state::AppState;

/// The role which an account needs to reach the upstream.
#[derive(Debug, Clone)]
pub struct RequiredRole {
    name: String,
    roles: Roles,
}

/// `proxy.required_role` can't be enforced.
#[derive(Debug, thiserror::Error)]
pub enum RequiredRoleError {
    #[error("proxy.required_role is empty: name a role, or remove it to let in anyone signed in")]
    Empty,
    #[error("proxy.required_role is set, but {0}")]
    Providers(#[from] UncheckableProviders),
}

impl RequiredRole {
    /// The role `config` asks for, if any.
    pub fn from_config(config: &Config) -> Result<Option<Self>, RequiredRoleError> {
        let Some(name) = config.proxy.required_role.clone() else {
            return Ok(None);
        };
        if name.trim().is_empty() {
            return Err(RequiredRoleError::Empty);
        }
        let mut roles = Roles::for_every_provider(&config.providers_config())?;
        if let Some(max_age) = config.proxy.role_cache {
            roles = roles.caching(max_age);
        }
        Ok(Some(Self { name, roles }))
    }

    /// The name of the role.
    pub fn name(&self) -> &str {
        &self.name
    }

    async fn check(&self, user: &AppUser) -> Result<(), Denied> {
        self.roles.check(user, &self.name).await
    }
}

#[derive(Debug, Clone)]
pub struct AuthenticateProxyLayer {
    state: AppState,
    role: Option<RequiredRole>,
    identity: IdentityHeaders,
}

impl AuthenticateProxyLayer {
    /// Let in who is signed in and, if `role` is given, has it. The upstream is told who they
    /// are in the `identity` headers.
    pub fn new(state: AppState, role: Option<RequiredRole>, identity: IdentityHeaders) -> Self {
        Self {
            state,
            role,
            identity,
        }
    }
}

impl<S> tower::Layer<S> for AuthenticateProxyLayer {
    type Service = AuthenticateProxyService<S>;

    fn layer(&self, service: S) -> Self::Service {
        AuthenticateProxyService {
            state: self.state.clone(),
            role: self.role.clone(),
            identity: self.identity.clone(),
            service,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthenticateProxyService<S> {
    state: AppState,
    role: Option<RequiredRole>,
    identity: IdentityHeaders,
    service: S,
}

impl<S> tower::Service<Request<Body>> for AuthenticateProxyService<S>
where
    S: tower::Service<Request<Body>, Response = Response<Incoming>> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;

    type Error = S::Error;

    type Future = AuthenticateProxyFuture<S::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
        self.service.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let state = self.state.clone();
        let role = self.role.clone();
        let identity = self.identity.clone();
        let connections = self.service.clone();
        let mut connections = std::mem::replace(&mut self.service, connections);

        AuthenticateProxyFuture::new(async move {
            let (mut parts, body) = req.into_parts();
            let OptionalCurrentUser(user) =
                OptionalCurrentUser::from_request_parts(&mut parts, &state.inner)
                    .await
                    .unwrap();

            if let Some(user) = user {
                if let Some(role) = &role
                    && let Err(denied) = role.check(&user).await
                {
                    return Ok(denied.into_response());
                }

                if let Err(error) = identity::apply(&identity, &mut parts.headers, &user) {
                    tracing::error!(provider = %user.provider, %error, "request not forwarded");
                    return Ok(StatusCode::INTERNAL_SERVER_ERROR.into_response());
                }

                //TODO: Do we need to do host translation here?
                tracing::trace!(provider = %user.provider, "Processing request");

                let req = Request::from_parts(parts, body);
                return connections
                    .call(req)
                    .await
                    .map(|response| response.map(Body::new));
            }

            let router_config = &state.inner.oauth_router;
            let return_to = parts.uri.path_and_query().map(|p| p.as_str());
            let location = router_config.with_return_to(&router_config.login_path(), return_to);
            tracing::trace!("Redirecting to login path");

            Ok(Redirect::to(&location).into_response())
        })
    }
}

pub struct AuthenticateProxyFuture<E> {
    future: Pin<Box<dyn Future<Output = Result<Response<Body>, E>> + Send + 'static>>,
}

impl<E> fmt::Debug for AuthenticateProxyFuture<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProxyFuture")
    }
}

impl<E> AuthenticateProxyFuture<E> {
    pub fn new<F>(future: F) -> Self
    where
        F: Future<Output = Result<Response<Body>, E>> + Send + 'static,
    {
        Self {
            future: Box::pin(future),
        }
    }
}

impl<E> Future for AuthenticateProxyFuture<E> {
    type Output = Result<Response<Body>, E>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> std::task::Poll<Self::Output> {
        self.future.as_mut().poll(cx)
    }
}

/// Set a request ID as a UUID
#[derive(Debug, Clone)]
pub(crate) struct ProxyRequestId;

impl MakeRequestId for ProxyRequestId {
    fn make_request_id<B>(&mut self, _: &http::Request<B>) -> Option<RequestId> {
        Some(RequestId::new(
            Uuid::new_v4().as_hyphenated().to_string().parse().unwrap(),
        ))
    }
}
