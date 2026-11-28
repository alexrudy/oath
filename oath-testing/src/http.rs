//! HTTP Helpers

use std::fmt;
use std::ops::Deref;

use axum::body::Body;
use bytes::Bytes;
use http::response::Parts;
use http::{HeaderMap, Request, StatusCode, Uri};
use http::{Response, header};
use serde::Serialize;
use tower::ServiceExt as _;

/// A recorded request, including the path, `Authorization` header, and body.
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    /// The requested path.
    pub path: String,

    /// The `Authorization` header, if present.
    pub authorization: Option<String>,

    /// The request body.
    pub body: Bytes,
}

impl RecordedRequest {
    /// Creates a `RecordedRequest` from an incoming request.
    pub async fn from_request(req: Request<Body>) -> Self {
        let path = req.uri().path().to_string();
        let authorization = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok().map(|s| s.to_owned()));
        let body = axum::body::to_bytes(req.into_body(), usize::MAX)
            .await
            .unwrap();
        Self {
            path,
            authorization,
            body,
        }
    }

    /// Parses the request body as a URL-encoded form.
    pub fn form(&self) -> Form {
        Form::from_body_bytes(&self.body)
    }
}

/// A recorded response from a request.
#[derive(Debug, Clone)]
pub struct RecordedResponse {
    /// The response status code.
    pub status: StatusCode,

    /// The response headers.
    pub headers: HeaderMap,

    /// The response body.
    pub body: Bytes,
}

impl RecordedResponse {
    /// Creates a `RecordedResponse` from a `Response<Body>`.
    pub async fn from_response(resp: Response<Body>) -> Self {
        let (
            Parts {
                status, headers, ..
            },
            body,
        ) = resp.into_parts();

        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        Self {
            status,
            headers,
            body,
        }
    }

    /// Returns the location header of the response.
    pub fn location(&self) -> Option<&str> {
        self.headers
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap())
    }

    /// Returns the body as a UTF-8 string.
    pub fn body_as_str(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap()
    }
}

/// Represents a fixture for making HTTP requests.
#[derive(Debug, Clone)]
pub struct Fixture<S>(pub S);

impl<S> Fixture<S>
where
    S: tower::Service<Request<Body>, Response = Response<Body>> + Clone + Send + Sync + 'static,
{
    /// Makes a GET request to the given URI and returns the status code, location header, and body.
    pub async fn get(&self, uri: &str) -> Result<RecordedResponse, S::Error> {
        self.send(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
    }

    /// Sends an HTTP request and returns the response.
    pub async fn send(&self, request: Request<Body>) -> Result<RecordedResponse, S::Error> {
        let resp = self.0.clone().oneshot(request).await?;
        Ok(RecordedResponse::from_response(resp).await)
    }
}

/// Represents a parsed URL-encoded form.
#[derive(Debug, Clone)]
pub struct Form(pub Vec<(String, String)>);

impl fmt::Display for Form {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = String::new();
        form_urlencoded::Serializer::new(&mut buf)
            .extend_pairs(self.0.iter())
            .finish();

        write!(f, "{}", buf)
    }
}

impl Form {
    /// Parses a URL-encoded form string into a `Form`.
    pub fn parse(data: &str) -> Form {
        Form(
            form_urlencoded::parse(data.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect(),
        )
    }

    /// Serializes the given data as a URL-encoded form and parses it into a `Form`.
    pub fn from_payload<T: Serialize>(data: T) -> Form {
        let data = serde_urlencoded::to_string(data).expect("invalid data");
        Form::parse(&data)
    }

    /// Parses a URL-encoded form from a `Body` into a `Form`.
    pub fn from_body_bytes(body: &[u8]) -> Form {
        Form::parse(std::str::from_utf8(body).expect("invalid utf-8"))
    }

    /// Parses a URL-encoded form from a URI's query string into a `Form`.
    pub fn parse_uri(uri: &str) -> Self {
        let uri: Uri = uri.parse().expect("invalid uri");
        Self::parse(uri.query().unwrap_or(""))
    }

    /// Returns the value of the given parameter from the form.
    pub fn get(&self, param: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == param)
            .map(|(_, v)| v.as_ref())
    }

    /// Returns an iterator over the form's key-value pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

impl From<Uri> for Form {
    fn from(uri: Uri) -> Self {
        Self::parse(uri.query().unwrap_or(""))
    }
}

impl Deref for Form {
    type Target = [(String, String)];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl IntoIterator for Form {
    type Item = (String, String);
    type IntoIter = std::vec::IntoIter<Self::Item>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// Returns the value of the given query parameter from a URL.
pub fn query_param(url: &str, key: &str) -> Option<String> {
    let form = Form::parse_uri(url);
    form.get(key).map(|v| v.to_string())
}
