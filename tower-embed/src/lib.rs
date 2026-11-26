//! Embed a static file server

use std::future::{Ready, ready};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::{convert::Infallible, future::Future, marker::PhantomData};

use camino::Utf8PathBuf;
use rust_embed::Embed;

const HTTP_DATETIME_PRINTER: jiff::fmt::rfc2822::DateTimePrinter =
    jiff::fmt::rfc2822::DateTimePrinter::new();

/// A server that serves embedded files from a [`rust_embed::Embed`] type.
#[derive(Debug)]
pub struct EmbedServer<E> {
    embed: PhantomData<E>,
    prefix: Option<Utf8PathBuf>,
}

impl<E> Clone for EmbedServer<E> {
    fn clone(&self) -> Self {
        Self {
            embed: PhantomData,
            prefix: self.prefix.clone(),
        }
    }
}

impl<E> Default for EmbedServer<E>
where
    E: Embed,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<E> EmbedServer<E>
where
    E: Embed,
{
    /// Creates a new [`EmbedServer`] with no prefix.
    pub fn new() -> Self {
        Self {
            embed: PhantomData,
            prefix: None,
        }
    }

    /// Returns a new [`EmbedServer`] with the given prefix.
    pub fn with_prefix<P: Into<Utf8PathBuf>>(prefix: P) -> Self {
        Self {
            embed: PhantomData,
            prefix: Some(prefix.into()),
        }
    }

    /// Serves an [`http::Request`] by looking up the corresponding file in the embed.
    pub fn serve<B>(&self, req: http::Request<B>) -> http::Response<axum::body::Body> {
        let mut response = http::Response::builder();

        match req.method() {
            &http::Method::GET | &http::Method::HEAD => {}
            &http::Method::OPTIONS => {
                return response
                    .header(http::header::ALLOW, "GET, HEAD, OPTIONS")
                    .status(http::StatusCode::NO_CONTENT)
                    .body(axum::body::Body::empty())
                    .unwrap();
            }
            _ => {
                return response
                    .header(http::header::ALLOW, "GET, HEAD, OPTIONS")
                    .status(http::StatusCode::METHOD_NOT_ALLOWED)
                    .body(axum::body::Body::empty())
                    .unwrap();
            }
        }

        let path = req.uri().path().trim_start_matches('/');

        let mut request_file_path: Utf8PathBuf = path.into();

        // If there is no extension, add html
        // If the path is empty, default to index.html
        if request_file_path.file_name().is_some() && request_file_path.extension().is_none() {
            request_file_path.set_extension(".html");
        } else if request_file_path.file_name().is_none() {
            request_file_path = request_file_path.join("index.html");
        }

        if let Some(prefix) = &self.prefix {
            match request_file_path.strip_prefix(prefix) {
                Ok(stripped) => {
                    request_file_path = stripped.into();
                }
                Err(_) => {
                    tracing::debug!(path=%request_file_path, "Request path is missing the prefix");
                    return http::Response::builder()
                        .status(http::StatusCode::NOT_FOUND)
                        .body(axum::body::Body::empty())
                        .unwrap();
                }
            }
        }

        let content_type = mime_guess::from_path(&request_file_path).first_or_octet_stream();

        match E::get(request_file_path.as_str()) {
            Some(file) => {
                response = response.header(http::header::CONTENT_TYPE, content_type.to_string());
                response = response.header(http::header::CONTENT_LENGTH, file.data.len());

                let etag = data_encoding::BASE64URL_NOPAD.encode(&file.metadata.sha256_hash());
                response = response
                    .status(http::StatusCode::OK)
                    .header(http::header::ETAG, &etag);
                response =
                    response.header(http::header::CACHE_CONTROL, "max-age=0, must-revalidate");

                if let Some(last_modified) = file
                    .metadata
                    .last_modified()
                    .and_then(|ts| i64::try_from(ts).ok())
                    .and_then(|ts| jiff::Timestamp::from_second(ts).ok())
                {
                    response = response.header(
                        http::header::LAST_MODIFIED,
                        HTTP_DATETIME_PRINTER
                            .timestamp_to_rfc9110_string(&last_modified)
                            .expect("last modified year must be represented in RFC 9110 format"),
                    );
                }

                match req
                    .headers()
                    .get(http::header::IF_NONE_MATCH)
                    .and_then(|h| h.to_str().ok())
                {
                    Some(header_etag) if etag.eq(header_etag) => response
                        .status(http::StatusCode::NOT_MODIFIED)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                    _ if req.method() == http::Method::HEAD => {
                        response.body(axum::body::Body::empty()).unwrap()
                    }
                    _ => response.body(axum::body::Body::from(file.data)).unwrap(),
                }
            }
            None => http::Response::builder()
                .status(http::StatusCode::NOT_FOUND)
                .body(axum::body::Body::empty())
                .unwrap(),
        }
    }
}

/// A future that resolves to an [`http::Response`] when the embed is ready.
#[derive(Debug)]
pub struct EmbedFuture(Ready<Result<http::Response<axum::body::Body>, Infallible>>);

impl Future for EmbedFuture {
    type Output = Result<http::Response<axum::body::Body>, Infallible>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

impl<B, E> tower::Service<http::Request<B>> for EmbedServer<E>
where
    E: Embed,
{
    type Response = http::Response<axum::body::Body>;

    type Error = Infallible;

    type Future = EmbedFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        EmbedFuture(ready(Ok(self.serve(req))))
    }
}
