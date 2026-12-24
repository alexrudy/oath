//! Who is at a tailnet address, according to the local Tailscale.
//!
//! [`Lookup`] takes an address and answers with a person. Where a request's address is read
//! from, and what a person who is found may do, are the caller's to decide.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

mod localapi;
mod macos;
mod whois;

use localapi::{LocalApi, LocalApiError};
pub use whois::Identity;

/// How to reach the local Tailscale.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    /// A unix socket: `tailscaled` on Linux, or the open-source one on macOS.
    #[default]
    Socket,

    /// A macOS app, which serves the LocalAPI on a port of `127.0.0.1` with a token. Both the
    /// App Store app and the standalone app are tried, in that order.
    Macos,
}

/// Why an address was not given a person. The reason is in the logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdentifyError {
    /// There is no one at the address whom we accept.
    #[error("not a person we accept")]
    Refused,

    /// Tailscale could not be asked. That is the operator's to fix, and says nothing of the
    /// address.
    #[error("Tailscale is not available")]
    Unavailable,
}

/// The local Tailscale, and whose word about people it is asked for.
#[derive(Debug, Clone)]
pub struct Lookup {
    api: LocalApi,
    allowed_tailnets: BTreeSet<String>,
    loopback_is_this_node: bool,
}

impl Lookup {
    /// Ask over `transport`, with `socket` naming the socket for [`Transport::Socket`].
    ///
    /// Only people of `allowed_tailnets` are accepted, so no one is if it is empty.
    /// `loopback_is_this_node` answers for a loopback address as for this machine's node.
    pub fn new(
        transport: Transport,
        socket: &Path,
        allowed_tailnets: &[String],
        loopback_is_this_node: bool,
    ) -> Self {
        Self {
            api: LocalApi::new(transport, socket),
            allowed_tailnets: allowed_tailnets
                .iter()
                .map(|tailnet| normalize_tailnet(tailnet))
                .collect(),
            loopback_is_this_node,
        }
    }

    /// The person at `address`, if there is exactly one that we accept.
    pub async fn identify(&self, address: IpAddr) -> Result<Identity, IdentifyError> {
        // Something on this machine is on the tailnet, as this machine's node: ask about that.
        let address = if self.loopback_is_this_node && address.is_loopback() {
            match self.api.self_address().await {
                Ok(this_node) => {
                    tracing::debug!(%this_node, "Treating a loopback request as this node's");
                    this_node
                }
                Err(reason) => {
                    tracing::error!(%reason, "Tailscale could not say which node this is");
                    return Err(IdentifyError::Unavailable);
                }
            }
        } else {
            address
        };

        let identity = match self.api.who_is(address).await {
            Ok(identity) => identity,
            Err(reason @ (LocalApiError::Unknown(_) | LocalApiError::Refused(_))) => {
                tracing::info!(%address, %reason, "Tailscale lookup refused");
                return Err(IdentifyError::Refused);
            }
            Err(reason) => {
                tracing::error!(%address, %reason, "Tailscale could not be asked");
                return Err(IdentifyError::Unavailable);
            }
        };

        if !self.allowed_tailnets.contains(&identity.tailnet) {
            tracing::info!(tailnet = %identity.tailnet, "Tailscale lookup refused: not an allowed tailnet");
            return Err(IdentifyError::Refused);
        }
        Ok(identity)
    }
}

/// The tailnet as `whois` names it: lower-case, with no trailing dot.
fn normalize_tailnet(tailnet: &str) -> String {
    tailnet.trim().trim_end_matches('.').to_ascii_lowercase()
}
