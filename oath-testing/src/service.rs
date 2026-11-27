//! Service adaptor for axum to hyperdriver.

use http::{Request, Response};

/// Adapter service to make an axum-native service request and respond
/// with hyperdriver native types.
#[derive(Debug, Clone)]
pub struct AxumService<R> {
    inner: R,
}

impl<R> AxumService<R> {
    /// Creates a new `AxumService` with the given inner service.
    pub fn new(inner: R) -> Self {
        Self { inner }
    }

    /// Returns the inner service.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Returns a mutable reference to the inner service.
    pub fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Returns a reference to the inner service.
    pub fn inner_ref(&self) -> &R {
        &self.inner
    }
}

impl<R> tower::Service<Request<hyperdriver::Body>> for AxumService<R>
where
    R: tower::Service<Request<axum::body::Body>, Response = Response<axum::body::Body>>,
    R::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Response = Response<hyperdriver::Body>;

    type Error = hyperdriver::client::Error;

    type Future = self::future::AxumServiceFuture<R::Future>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner
            .poll_ready(cx)
            .map_err(|e| hyperdriver::client::Error::Service(e.into()))
    }

    fn call(&mut self, req: Request<hyperdriver::Body>) -> Self::Future {
        let future = self.inner.call(req.map(axum::body::Body::new));
        self::future::AxumServiceFuture::new(future)
    }
}

mod future {
    use std::future::Future;

    use http::Response;
    use pin_project::pin_project;

    #[derive(Debug)]
    #[pin_project]
    pub struct AxumServiceFuture<F> {
        #[pin]
        inner: F,
    }

    impl<F> AxumServiceFuture<F> {
        pub(super) fn new(inner: F) -> Self {
            Self { inner }
        }
    }

    impl<F, E> Future for AxumServiceFuture<F>
    where
        F: Future<Output = Result<Response<axum::body::Body>, E>>,
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        type Output = Result<Response<hyperdriver::Body>, hyperdriver::client::Error>;

        fn poll(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            self.project().inner.poll(cx).map(|r| {
                r.map(|res| res.map(hyperdriver::body::Body::from))
                    .map_err(|e| hyperdriver::client::Error::Service(e.into()))
            })
        }
    }
}
