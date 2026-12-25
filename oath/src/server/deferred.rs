//! Sign-in routes for an app which must start whether or not its provider can be reached.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::response::{IntoResponse as _, Response};
use http::StatusCode;
use tower::ServiceExt as _;

/// How long one attempt to build the routes is given.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

/// The longest wait between attempts.
const MAX_RETRY: Duration = Duration::from_secs(60);

/// Routes which are built in the background, retrying until that works.
///
/// Typically the routes are an [`OAuth2Router`](super::OAuth2Router) whose provider is found
/// by discovery. Until they are built, every request is answered `503 Service Unavailable`.
/// Building stops when the last clone is dropped.
#[derive(Debug, Clone)]
pub struct DeferredRouter {
    shared: Arc<Shared>,
}

#[derive(Debug)]
struct Shared {
    router: Arc<OnceLock<Router>>,
    unavailable: String,
    task: tokio::task::AbortHandle,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl DeferredRouter {
    /// Call `build` until it returns a router, waiting twice as long after each failure.
    /// `unavailable` is the body of the answer given until then.
    ///
    /// Must be called within a Tokio runtime.
    pub fn spawn<F, Fut, E>(unavailable: impl Into<String>, mut build: F) -> Self
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Router, E>> + Send,
        E: std::fmt::Display + Send,
    {
        let router = Arc::new(OnceLock::new());
        let found = router.clone();
        let task = tokio::spawn(async move {
            let mut wait = Duration::from_secs(1);
            loop {
                let error = match tokio::time::timeout(ATTEMPT_TIMEOUT, build()).await {
                    Ok(Ok(router)) => {
                        tracing::info!("sign-in enabled");
                        let _ = found.set(router);
                        return;
                    }
                    Ok(Err(error)) => error.to_string(),
                    Err(_) => "timed out".to_owned(),
                };
                tracing::error!(%error, retry_in = ?wait, "sign-in unavailable");
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(MAX_RETRY);
            }
        });
        Self {
            shared: Arc::new(Shared {
                router,
                unavailable: unavailable.into(),
                task: task.abort_handle(),
            }),
        }
    }

    /// Answer `request` from the routes, or with `503` if they aren't built yet.
    pub async fn handle(&self, request: Request) -> Response {
        let Some(router) = self.shared.router.get() else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                self.shared.unavailable.clone(),
            )
                .into_response();
        };
        match router.clone().oneshot(request).await {
            Ok(response) => response,
            Err(never) => match never {},
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::routing::get;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn answers_unavailable_until_a_build_succeeds() {
        let mut attempts = 0;
        let deferred = DeferredRouter::spawn("not yet", move || {
            attempts += 1;
            let succeed = attempts > 2;
            async move {
                succeed
                    .then(|| Router::new().route("/", get(|| async { "here" })))
                    .ok_or("no provider")
            }
        });
        let status = async || {
            let request = Request::get("/").body(Body::empty()).unwrap();
            deferred.handle(request).await.status()
        };

        assert_eq!(status().await, StatusCode::SERVICE_UNAVAILABLE);
        // The waits are one second, then two.
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(status().await, StatusCode::OK);
    }
}
