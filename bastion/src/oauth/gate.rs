//! Who may register a client by themselves (RFC 7591): see `reference/DYNAMIC_REGISTRATION.md`.
//!
//! [`RegistrationPolicy`] is the configured gate, and [`RegistrationGate`] is the extractor
//! which applies it. A handler that takes a [`RegistrationGate`] has a caller that passed.
//!
//! For a request with no bearer token, with `network` on, the request's address decides, and it comes from
//! [`ClientAddrSource`], so forwarding headers are refused unless the configuration trusts
//! them. Everything fails closed: if the address cannot be found, the request is refused.

use axum::extract::FromRef;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use axum::extract::FromRequestParts;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use http::request::Parts;

use crate::auth::access::{Caller, ClientsAdmin, mark_checked};
use crate::auth::client_addr::{Client, ClientAddrSource};
use crate::auth::middleware::bearer_token;
use crate::auth::state::AccessState;
use crate::auth::tailscale::Tailscale;
use crate::config::{ClientAddrConfig, ClientRegistrationConfig};
use crate::error::{Error, Result};
use crate::handlers::api::error_response;

/// A range of addresses, such as `100.64.0.0/10`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Whether `address` is in the range. An address of the other family never is.
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.network, address.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                mask(u128::from(u32::from(network)), self.prefix, 32)
                    == mask(u128::from(u32::from(address)), self.prefix, 32)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                mask(u128::from(network), self.prefix, 128)
                    == mask(u128::from(address), self.prefix, 128)
            }
            _ => false,
        }
    }

    /// Whether the range holds a loopback address.
    fn covers_loopback(&self) -> bool {
        self.contains(IpAddr::from([127, 0, 0, 1]))
            || self.contains(IpAddr::from(std::net::Ipv6Addr::LOCALHOST))
    }
}

/// The top `prefix` of `bits` bits of `value`.
fn mask(value: u128, prefix: u8, bits: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        value >> (bits - prefix)
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let (address, prefix) = match s.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (s, None),
        };
        let network: IpAddr = address
            .trim()
            .parse()
            .map_err(|_| format!("{s:?} is not an address range"))?;
        let bits = if network.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= bits)
                .ok_or_else(|| format!("{s:?} has a bad prefix length"))?,
            None => bits,
        };
        Ok(Self {
            network: network.to_canonical(),
            prefix,
        })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// The configured gate on registering a client.
#[derive(Debug, Clone)]
pub struct RegistrationPolicy {
    token: bool,
    network: bool,
    cidrs: Vec<Cidr>,
    tailscale: bool,
    source: ClientAddrSource,
}

impl RegistrationPolicy {
    /// The gate the configuration asks for, or an error if it would be open by mistake.
    pub fn new(config: &ClientRegistrationConfig, tailscale_enabled: bool) -> Result<Self> {
        let cidrs = config
            .allowed_cidrs
            .iter()
            .map(|cidr| {
                cidr.parse::<Cidr>()
                    .map_err(|e| Error::config(format!("oauth.registration.allowed_cidrs: {e}")))
            })
            .collect::<Result<Vec<_>>>()?;

        if config.network {
            if cidrs.is_empty() {
                return Err(Error::config(
                    "oauth.registration.allowed_cidrs must name a range when oauth.registration.network is on",
                ));
            }
            if config.tailscale && !tailscale_enabled {
                return Err(Error::config(
                    "oauth.registration.tailscale needs tailscale.enabled",
                ));
            }
            // Behind a proxy on this machine the connection's peer is the proxy, which is
            // on loopback. Allowing loopback there would let in everyone the proxy does.
            if config.client_addr == ClientAddrConfig::Connection
                && cidrs.iter().any(Cidr::covers_loopback)
            {
                return Err(Error::config(
                    "oauth.registration.allowed_cidrs holds a loopback address with \
                     client_addr.kind = \"connection\": behind a reverse proxy that would let \
                     in everyone the proxy does. Trust a header the proxy replaces, or leave \
                     loopback out",
                ));
            }
        }

        let source = ClientAddrSource::new(&config.client_addr, "oauth.registration.client_addr")?;
        if config.token || config.network {
            tracing::info!(
                token = config.token,
                network = config.network,
                cidrs = %cidrs.iter().map(Cidr::to_string).collect::<Vec<_>>().join(", "),
                tailscale = config.tailscale,
                client_addr = ?config.client_addr,
                "Clients may register themselves"
            );
        }
        Ok(Self {
            token: config.token,
            network: config.network,
            cidrs,
            tailscale: config.tailscale,
            source,
        })
    }

    /// Whether discovery should name the registration endpoint.
    pub fn is_enabled(&self) -> bool {
        self.token || self.network
    }

    /// Check a request from `address`, which is where it came from, against the ranges.
    fn allows(&self, address: IpAddr) -> bool {
        self.cidrs.iter().any(|cidr| cidr.contains(address))
    }
}

/// A caller who may register a client.
#[derive(Debug)]
pub enum RegistrationGate {
    /// An administrator's token (`token`).
    Token(Caller),
    /// A request from inside the allowed network (`network`).
    Network(IpAddr),
}

impl RegistrationGate {
    /// Who registered, in words for the audit log.
    pub fn actor(&self) -> String {
        match self {
            Self::Token(caller) => format!("initial access token ({caller})"),
            Self::Network(address) => format!("network client {address}"),
        }
    }

    /// How the client came to register, for the audit log.
    pub fn via(&self) -> &'static str {
        match self {
            Self::Token(_) => "token",
            Self::Network(_) => "network",
        }
    }
}

fn refused() -> Response {
    error_response(
        StatusCode::FORBIDDEN,
        "access_denied",
        "clients may not register themselves from where this request came from",
    )
}

impl<St> FromRequestParts<St> for RegistrationGate
where
    AccessState: FromRef<St>,
    RegistrationPolicy: FromRef<St>,
    Option<Tailscale>: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &St,
    ) -> std::result::Result<Self, Self::Rejection> {
        mark_checked(parts);
        let policy = RegistrationPolicy::from_ref(state);

        // A bearer token is the only credential considered: with one, the network says nothing.
        let bearer = bearer_token(&parts.headers)
            .map_err(IntoResponse::into_response)?
            .is_some();

        if bearer || (policy.token && !policy.network) {
            if !policy.token {
                tracing::info!("Client registration refused: a bearer token, and tokens are off");
                return Err(refused());
            }
            let admin = ClientsAdmin::from_request_parts(parts, state)
                .await
                .map_err(IntoResponse::into_response)?;
            return Ok(Self::Token(admin.caller().clone()));
        }
        if !policy.network {
            return Err(StatusCode::NOT_FOUND.into_response());
        }

        let address = match policy.source.resolve(&parts.headers, &parts.extensions) {
            Ok(Client::Ip(address)) => address,
            Ok(Client::Unix) => {
                tracing::info!("Client registration refused: the request is from a unix socket");
                return Err(refused());
            }
            Err(reason) => {
                tracing::info!(%reason, "Client registration refused: no client address");
                return Err(refused());
            }
        };
        if !policy.allows(address) {
            tracing::info!(%address, "Client registration refused: outside allowed_cidrs");
            return Err(refused());
        }
        if policy.tailscale {
            let Some(tailscale) = Option::<Tailscale>::from_ref(state) else {
                return Err(Error::internal("Tailscale is not available").into_response());
            };
            if let Err(error) = tailscale.identify(&parts.headers, &parts.extensions).await {
                return Err(match error {
                    Error::Common(crate::error::CommonError::Unauthorized) => refused(),
                    other => other.into_response(),
                });
            }
        }
        Ok(Self::Network(address))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Cidr {
        s.parse().unwrap()
    }

    #[test]
    fn a_range_holds_its_addresses() {
        let tailnet = cidr("100.64.0.0/10");
        for inside in ["100.64.0.1", "100.127.255.254"] {
            assert!(tailnet.contains(inside.parse().unwrap()), "{inside}");
        }
        for outside in ["100.128.0.1", "10.0.0.1", "::1"] {
            assert!(!tailnet.contains(outside.parse().unwrap()), "{outside}");
        }
        assert!(cidr("fd7a:115c:a1e0::/48").contains("fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(cidr("203.0.113.5").contains("203.0.113.5".parse().unwrap()));
        assert!(!cidr("203.0.113.5").contains("203.0.113.6".parse().unwrap()));
        assert!(cidr("0.0.0.0/0").contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn an_ipv4_mapped_address_is_the_ipv4_address() {
        assert!(cidr("100.64.0.0/10").contains("::ffff:100.64.0.1".parse().unwrap()));
    }

    #[test]
    fn bad_ranges_are_refused() {
        for bad in ["", "nope", "10.0.0.0/33", "10.0.0.0/x", "::/129"] {
            assert!(bad.parse::<Cidr>().is_err(), "{bad:?}");
        }
    }

    fn config(network: bool, cidrs: &[&str]) -> ClientRegistrationConfig {
        ClientRegistrationConfig {
            network,
            allowed_cidrs: cidrs.iter().map(ToString::to_string).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn network_mode_needs_a_range() {
        assert!(RegistrationPolicy::new(&config(true, &[]), false).is_err());
        assert!(RegistrationPolicy::new(&config(true, &["100.64.0.0/10"]), false).is_ok());
    }

    #[test]
    fn a_direct_connection_may_not_allow_loopback() {
        for range in ["127.0.0.1/32", "127.0.0.0/8", "::1", "0.0.0.0/0"] {
            let result = RegistrationPolicy::new(&config(true, &[range]), false);
            assert!(result.is_err(), "{range}");
        }
        let mut proxied = config(true, &["0.0.0.0/0"]);
        proxied.client_addr = ClientAddrConfig::XForwardedFor;
        assert!(RegistrationPolicy::new(&proxied, false).is_ok());
    }

    #[test]
    fn tailscale_needs_tailscale() {
        let mut config = config(true, &["100.64.0.0/10"]);
        config.tailscale = true;
        assert!(RegistrationPolicy::new(&config, false).is_err());
        assert!(RegistrationPolicy::new(&config, true).is_ok());
    }
}
