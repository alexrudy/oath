//! Delivering audit entries from a service's outbox to Bastion.
//!
//! See `bastion/reference/AUDIT.md`.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use http::Request;
use http::header::{CONTENT_TYPE, HeaderValue};
use hyperdriver::Body;
use serde::Serialize;
use tokio::sync::Notify;
use uuid::Uuid;

use super::{BoxError, Error, PeopleClient};
use crate::{AuditActor, AuditEntry, AuditResult, MAX_AUDIT_ENTRIES, RecordAuditResponse};

/// How long to wait for a signal before looking in the outbox anyway, for entries which other
/// processes put there.
const IDLE: Duration = Duration::from_secs(30);

/// How long to wait after a failure. It doubles with each one after it, up to
/// [`LONGEST_RETRY`].
const FIRST_RETRY: Duration = Duration::from_secs(1);

/// The longest to wait after a failure.
const LONGEST_RETRY: Duration = Duration::from_secs(5 * 60);

/// A service's own record of the audit entries which it has still to send.
///
/// The service adds an entry itself, in the transaction which makes the change that the entry
/// records. [`deliver`] does the rest through this trait.
pub trait Outbox {
    /// Why the outbox could not be read or changed.
    type Error: fmt::Display;

    /// Up to `limit` of the entries which are waiting, oldest first. Those which were
    /// [refused](Self::refused) are not waiting.
    fn waiting(
        &self,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<AuditEntry>, Self::Error>> + Send;

    /// Remove these entries: Bastion has them.
    fn recorded(&self, entries: &[Uuid]) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Keep this entry with the reason, and don't offer it again: Bastion will never take it.
    fn refused(
        &self,
        entry: Uuid,
        reason: &str,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

impl<S, B> PeopleClient<S>
where
    S: tower::Service<Request<Body>, Response = http::Response<B>> + Clone,
    S::Error: Into<BoxError>,
    B: http_body::Body,
    B::Error: Into<BoxError>,
{
    /// Add entries to Bastion's audit log, at most [`MAX_AUDIT_ENTRIES`] of them, and say what
    /// became of each, in the same order.
    ///
    /// On an error, nothing says whether they were recorded. Send them again: one which was is
    /// not recorded twice.
    ///
    /// A service with a database should add entries to an [`Outbox`] and run [`deliver`]. One
    /// without calls this before it acts, and doesn't act unless the entry was recorded.
    ///
    /// This client needs the capability `bastion:admin:audit:append`. Each entry which is
    /// recorded is also logged, without its `detail`, `before` and `after`.
    pub async fn record_audit(&self, entries: &[AuditEntry]) -> Result<Vec<AuditResult>, Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            entries: &'a [AuditEntry],
        }
        let body = serde_json::to_vec(&Body { entries }).map_err(Error::request)?;
        let request = Request::post(self.uri("audit"))
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let RecordAuditResponse { results } = self.send(request, body.into()).await?;
        if results.len() != entries.len() {
            return Err(Error::transport(format!(
                "sent {} audit entries, and was answered about {}",
                entries.len(),
                results.len()
            )));
        }
        for (entry, result) in entries.iter().zip(&results) {
            if *result == AuditResult::Recorded {
                log(entry);
            }
        }
        Ok(results)
    }
}

/// A second copy of an entry, in the service's own log.
fn log(entry: &AuditEntry) {
    let actor = match &entry.actor {
        AuditActor::Subject(actor) | AuditActor::Name(actor) => actor,
    };
    tracing::info!(
        id = %entry.id,
        at = %entry.at,
        actor,
        via = entry.via.as_str(),
        action = entry.action,
        target = entry.target,
        "Audit entry recorded"
    );
}

/// Send what is in `outbox` to Bastion, oldest first, for as long as the service runs. Never
/// returns.
///
/// Signal `added` after adding an entry, and it is sent at once. Otherwise it is found within
/// half a minute. While Bastion can't be reached, or won't take more for now, entries wait in
/// the outbox and are tried again after a while.
pub async fn deliver<S, B, O>(client: PeopleClient<S>, outbox: O, added: &Notify)
where
    S: tower::Service<Request<Body>, Response = http::Response<B>> + Clone,
    S::Error: Into<BoxError>,
    B: http_body::Body,
    B::Error: Into<BoxError>,
    O: Outbox,
{
    let mut retry = FIRST_RETRY;
    loop {
        match deliver_waiting(&client, &outbox).await {
            Ok(()) => {
                retry = FIRST_RETRY;
                // Either way it is time to look again.
                let _ = tokio::time::timeout(IDLE, added.notified()).await;
            }
            Err(error) => {
                tracing::warn!(error, ?retry, "Audit entries are waiting to be sent");
                tokio::time::sleep(retry).await;
                retry = (retry * 2).min(LONGEST_RETRY);
            }
        }
    }
}

/// Send what is waiting in `outbox` now. An error says why some of it still is.
async fn deliver_waiting<S, B, O>(client: &PeopleClient<S>, outbox: &O) -> Result<(), String>
where
    S: tower::Service<Request<Body>, Response = http::Response<B>> + Clone,
    S::Error: Into<BoxError>,
    B: http_body::Body,
    B::Error: Into<BoxError>,
    O: Outbox,
{
    let failed = |error: O::Error| format!("the outbox failed: {error}");
    loop {
        let waiting = outbox.waiting(MAX_AUDIT_ENTRIES).await.map_err(failed)?;
        if waiting.is_empty() {
            return Ok(());
        }

        // Checked here too, so that one which is far too large can't keep the whole request
        // from being read.
        let mut entries = Vec::with_capacity(waiting.len());
        let mut refused = Vec::new();
        for entry in waiting {
            match entry.check() {
                Ok(()) => entries.push(entry),
                Err(error) => refused.push((entry.id, error.to_string())),
            }
        }

        let mut recorded = Vec::with_capacity(entries.len());
        if !entries.is_empty() {
            let results = client
                .record_audit(&entries)
                .await
                .map_err(|error| describe(&error))?;
            for (entry, result) in entries.iter().zip(results) {
                match result {
                    AuditResult::Recorded => recorded.push(entry.id),
                    AuditResult::Refused { reason } => refused.push((entry.id, reason)),
                }
            }
        }

        if !recorded.is_empty() {
            outbox.recorded(&recorded).await.map_err(failed)?;
        }
        for (id, reason) in refused {
            tracing::error!(%id, reason, "An audit entry was refused, and stays in the outbox");
            outbox.refused(id, &reason).await.map_err(failed)?;
        }
    }
}

/// An error with its causes.
fn describe(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text
}
