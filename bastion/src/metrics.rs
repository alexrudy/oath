//! Serving the metrics, and sampling those which are a state rather than an event. See
//! [`bastion_web::measure`] and `reference/METRICS.md`.

use std::net::SocketAddr;
use std::time::Duration;

use metrics_exporter_prometheus::{BuildError, Matcher, PrometheusBuilder};
use metrics_util::MetricKindMask;

use crate::auth::expirations::{self, Source};
use crate::error::Result;
use crate::server::AppState;
use bastion_web::measure;

/// How often the gauges are set.
const SAMPLE_INTERVAL: Duration = Duration::from_secs(60);

/// How long a gauge is reported after it was last set. This is how what has been revoked, or
/// has expired, leaves the metrics.
const GAUGE_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// From under a millisecond to a slow request's few seconds.
const SECONDS_BUCKETS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// An exporter with buckets which suit what is measured.
fn exporter() -> std::result::Result<PrometheusBuilder, BuildError> {
    Ok(PrometheusBuilder::new()
        .set_buckets_for_metric(Matcher::Suffix("_seconds".into()), SECONDS_BUCKETS)?
        .idle_timeout(MetricKindMask::GAUGE, Some(GAUGE_LIFETIME)))
}

/// Serve the metrics at `http://{address}/metrics`. Call it before what is to be measured
/// starts. Returns whether they are served.
///
/// Bastion runs without its metrics if it has to: nobody should be unable to sign in because
/// the address is taken.
pub fn serve(address: SocketAddr) -> bool {
    match exporter().and_then(|exporter| exporter.with_http_listener(address).install()) {
        Ok(()) => {
            measure::describe();
            tracing::info!(%address, "Serving metrics");
            true
        }
        Err(error) => {
            tracing::error!(%address, %error, "Cannot serve metrics");
            false
        }
    }
}

/// Set every gauge.
async fn sample(state: &AppState) -> Result<()> {
    measure::build_info(env!("CARGO_PKG_VERSION"), env!("VERGEN_GIT_SHA"));
    measure::ceiling_file_errors(state.access.ceiling_files.problems().len());

    for item in expirations::upcoming(state, state.db.clock().now()).await? {
        let none = String::new;
        let (kind, client, registrar) = match item.source {
            Source::ApiToken { .. } => ("api_token", none(), none()),
            Source::ClientToken { client, .. } => ("client_token", client, none()),
            Source::Credential { registrar_name, .. } => {
                ("registrar_credential", none(), registrar_name)
            }
            Source::Registrar => ("registrar", none(), none()),
        };
        measure::expiration(
            kind,
            item.id.to_string(),
            item.name,
            client,
            registrar,
            item.at.as_second(),
        );
    }

    let interval = state.config.keys.rotation_interval;
    if !interval.is_zero()
        && let Some(newest) = state.db.keys().signing_keys().await?.last()
    {
        measure::key_rotation(newest.created_at, interval);
    }
    Ok(())
}

/// Samples the gauges until dropped.
#[derive(Debug)]
pub struct SampleTask(tokio::task::JoinHandle<()>);

impl Drop for SampleTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Set the gauges now, and then every minute.
pub fn spawn_sampling(state: AppState) -> SampleTask {
    SampleTask(tokio::spawn(async move {
        loop {
            if let Err(error) = sample(&state).await {
                tracing::warn!(%error, "Failed to sample the metrics");
            }
            tokio::time::sleep(SAMPLE_INTERVAL).await;
        }
    }))
}

#[cfg(test)]
mod tests;
