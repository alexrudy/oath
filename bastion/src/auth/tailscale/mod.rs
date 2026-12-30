//! Signing in with Tailscale: see `reference/TAILSCALE.md`.
//!
//! [`Tailscale`] says who is at the other end of a request, as Tailscale sees it. The routes
//! in [`handlers`] turn that into a session for the person's account, if they approved the
//! machine, or into an approval.

pub mod handlers;

use http::{Extensions, HeaderMap};
use tailscale_whois::{IdentifyError, Lookup};

use super::client_addr::{Client, ClientAddrSource};
use crate::config::TailscaleConfig;
use crate::error::{Error, Result};

pub use tailscale_whois::Identity;

/// Who is at the other end of a request, according to the local Tailscale.
#[derive(Debug, Clone)]
pub struct Tailscale {
    lookup: Lookup,
    client: ClientAddrSource,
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
            lookup: Lookup::new(
                config.transport,
                &config.socket,
                &config.allowed_tailnets,
                config.loopback_is_this_node,
            ),
            client: ClientAddrSource::new(&config.client_addr, "tailscale.client_addr")?,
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
                tracing::info!("Tailscale lookup refused: the request is from this machine");
                return Err(Error::unauthorized());
            }
            Err(reason) => {
                tracing::info!(%reason, "Tailscale lookup refused: no client address");
                return Err(Error::unauthorized());
            }
        };

        self.lookup
            .identify(address)
            .await
            .map_err(|error| match error {
                IdentifyError::Refused => Error::unauthorized(),
                IdentifyError::Unavailable => Error::internal("Tailscale is not available"),
            })
    }
}
