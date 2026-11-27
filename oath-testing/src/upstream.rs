//! Upstream servers

use std::sync::{Arc, Mutex};

use axum::{Router, body::Body};
use http::{HeaderMap, Request, Uri};
use tokio::net::TcpListener;

/// What the fake upstream received.
#[derive(Debug, Clone)]
pub struct Seen {
    /// The URI of the request.
    pub uri: String,

    /// The headers of the request.
    pub headers: HeaderMap,
}

/// A recorder that tracks requests made to an upstream.
#[derive(Debug, Clone, Default)]
pub struct Recorder {
    requests: Arc<Mutex<Vec<Seen>>>,
    handle: Option<Arc<tokio::task::JoinHandle<()>>>,
}

impl Recorder {
    /// Returns the list of requests seen by this recorder.
    pub fn requests(&self) -> Vec<Seen> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take().and_then(|h| Arc::into_inner(h)) {
            handle.abort();
        }
    }
}

/// An HTTP upstream that records each request and answers `upstream ok`.
pub async fn upstream() -> (Uri, Recorder) {
    let mut recorder = Recorder::default();
    let seen = recorder.clone();
    let app = Router::new().fallback(move |request: Request<Body>| {
        let seen = seen.clone();
        async move {
            seen.requests.lock().unwrap().push(Seen {
                uri: request.uri().to_string(),
                headers: request.headers().clone(),
            });
            "upstream ok"
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    recorder.handle = Some(Arc::new(task));
    (authority, recorder)
}
