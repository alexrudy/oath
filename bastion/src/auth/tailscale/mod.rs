//! Signing in with Tailscale: see `reference/TAILSCALE.md`.
//!
//! [`Tailscale`] says who is at the other end of a request, as Tailscale sees it. The routes
//! in [`handlers`] turn that into a session for an account the person has linked, or into a
//! link.

pub mod handlers;
mod localapi;
mod macos;
mod whois;

use std::collections::BTreeSet;

use http::{Extensions, HeaderMap};

use super::client_addr::{Client, ClientAddrSource};
use crate::config::TailscaleConfig;
use crate::error::{Error, Result};

pub use localapi::{LocalApi, LocalApiError};
pub use whois::Identity;

/// Who is at the other end of a request, according to the local Tailscale.
#[derive(Debug, Clone)]
pub struct Tailscale {
    api: LocalApi,
    client: ClientAddrSource,
    allowed_tailnets: BTreeSet<String>,
    loopback_is_this_node: bool,
}

impl Tailscale {
    /// The configured Tailscale, or `None` if signing in with it is off.
    pub fn new(config: &TailscaleConfig) -> Result<Option<Self>> {
        config.validate()?;
        if !config.enabled {
            return Ok(None);
        }
        if config.loopback_is_this_node {
            tracing::warn!(
                "tailscale.loopback_is_this_node is on: a request from this machine's loopback \
                 address signs in as the person who owns this node. This is for trying Tailscale \
                 on one machine, and must not be used behind a reverse proxy"
            );
        }
        Ok(Some(Self {
            loopback_is_this_node: config.loopback_is_this_node,
            api: LocalApi::new(config),
            client: ClientAddrSource::new(&config.client_addr, "tailscale.client_addr")?,
            allowed_tailnets: config
                .allowed_tailnets
                .iter()
                .map(|tailnet| normalize_tailnet(tailnet))
                .collect(),
        }))
    }

    /// The person on the request's device, if there is exactly one that we accept.
    ///
    /// Everything that is not that is the same `401`, with the reason in the logs: the caller
    /// is not told whether they are on a tailnet, or whose. Only a Tailscale we cannot
    /// reach is another answer, since that is the operator's to fix and says nothing of the
    /// caller.
    pub async fn identify(&self, headers: &HeaderMap, extensions: &Extensions) -> Result<Identity> {
        let address = match self.client.resolve(headers, extensions) {
            Ok(Client::Ip(address)) => address,
            // Something on this machine is not on the tailnet.
            Ok(Client::Unix) => {
                tracing::info!("Tailscale sign-in refused: the request is from this machine");
                return Err(Error::unauthorized());
            }
            Err(reason) => {
                tracing::info!(%reason, "Tailscale sign-in refused: no client address");
                return Err(Error::unauthorized());
            }
        };

        // Something on this machine is on the tailnet, as this machine's node: ask about that.
        let address = if self.loopback_is_this_node && address.is_loopback() {
            match self.api.self_address().await {
                Ok(this_node) => {
                    tracing::debug!(%this_node, "Treating a loopback request as this node's");
                    this_node
                }
                Err(reason) => {
                    tracing::error!(%reason, "Tailscale could not say which node this is");
                    return Err(Error::internal("Tailscale is not available"));
                }
            }
        } else {
            address
        };

        let identity = match self.api.who_is(address).await {
            Ok(identity) => identity,
            Err(reason @ (LocalApiError::Unknown(_) | LocalApiError::Refused(_))) => {
                tracing::info!(%address, %reason, "Tailscale sign-in refused");
                return Err(Error::unauthorized());
            }
            Err(reason) => {
                tracing::error!(%address, %reason, "Tailscale could not be asked");
                return Err(Error::internal("Tailscale is not available"));
            }
        };

        if !self.allowed_tailnets.contains(&identity.tailnet) {
            tracing::info!(tailnet = %identity.tailnet, "Tailscale sign-in refused: not an allowed tailnet");
            return Err(Error::unauthorized());
        }
        Ok(identity)
    }
}

/// The tailnet as `whois` names it: lower-case, with no trailing dot.
fn normalize_tailnet(tailnet: &str) -> String {
    tailnet.trim().trim_end_matches('.').to_ascii_lowercase()
}
