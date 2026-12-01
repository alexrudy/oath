//! Where a request's client is, for checks that depend on it.
//!
//! A request arrives over a unix domain socket or from a TCP peer. Behind a reverse proxy
//! on the same machine every request arrives that way, so the peer says nothing about the
//! client. [`ClientAddrConfig`] says where to look instead:
//!
//! * A request over a unix socket with no forwarding headers is [`Client::Unix`].
//! * With `kind = "connection"` (the default), a request with forwarding headers has no
//!   known client, however it arrived.
//! * With another kind, the proxy's header says where the client is.
//!
//! Everything fails closed: if the address cannot be found, there is no client.

use std::net::IpAddr;
use std::str::FromStr as _;

use axum::extract::ConnectInfo;
use http::{Extensions, HeaderMap, HeaderName, header};
use oath_redirect::extract::{
    ClientAddrError, ExtractClientAddr, ForwardedHeader, TrustedHeader, XForwardedHeaders,
};

use crate::config::ClientAddrConfig;
use crate::error::{Error, Result};
use crate::listen::Peer;

/// Who a request came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
    /// Something on this machine, talking to the unix socket itself.
    Unix,

    /// A network address, as canonical as it can be made: an IPv4-mapped IPv6 address is
    /// the IPv4 address.
    Ip(IpAddr),
}

/// Why a request's client could not be found. For logs: the caller is only told it is
/// unauthorized.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    /// The server was not told who is connected.
    #[error("the connection's address is unknown")]
    UnknownPeer,

    /// Forwarding headers, where the connection's own address is what counts.
    #[error("the request came through a proxy")]
    Proxied,

    /// The proxy's header did not say where the client is.
    #[error(transparent)]
    ClientAddr(#[from] ClientAddrError),
}

/// Where the client's address is read from.
#[derive(Debug, Clone)]
enum Source {
    Connection,
    Forwarded(ForwardedHeader),
    XForwardedFor(XForwardedHeaders),
    Trusted(HeaderName, TrustedHeader),
}

/// The configured way to find a request's client.
#[derive(Debug, Clone)]
pub struct ClientAddrSource {
    source: Source,
}

impl ClientAddrSource {
    /// The source the configuration asks for. `setting` names the configuration, such as
    /// `bootstrap.client_addr`, in the error for a bad header name.
    pub fn new(config: &ClientAddrConfig, setting: &str) -> Result<Self> {
        let source = match config {
            ClientAddrConfig::Connection => Source::Connection,
            ClientAddrConfig::Forwarded => Source::Forwarded(ForwardedHeader::new()),
            ClientAddrConfig::XForwardedFor => Source::XForwardedFor(XForwardedHeaders::new()),
            ClientAddrConfig::TrustedHeader { header } => {
                let name = HeaderName::from_str(header).map_err(|_| {
                    Error::config(format!("{setting}.header {header:?} is not a header name"))
                })?;
                Source::Trusted(name.clone(), TrustedHeader::from(name))
            }
        };
        Ok(Self { source })
    }

    /// Where a request's client is, given its headers and extensions.
    pub fn resolve(
        &self,
        headers: &HeaderMap,
        extensions: &Extensions,
    ) -> std::result::Result<Client, ResolveError> {
        let ConnectInfo(peer) = extensions
            .get::<ConnectInfo<Peer>>()
            .ok_or(ResolveError::UnknownPeer)?;

        let proxied = has_forwarding_headers(headers)
            || matches!(&self.source, Source::Trusted(name, _) if headers.contains_key(name));
        if *peer == Peer::Unix && !proxied {
            return Ok(Client::Unix);
        }

        let client = match &self.source {
            Source::Connection => match peer {
                Peer::Tcp(address) if !proxied => address.ip(),
                _ => return Err(ResolveError::Proxied),
            },
            Source::Forwarded(extractor) => extractor.client_addr(headers)?,
            Source::XForwardedFor(extractor) => extractor.client_addr(headers)?,
            Source::Trusted(_, extractor) => extractor.client_addr(headers)?,
        };

        // `::ffff:127.0.0.1` is `127.0.0.1`.
        Ok(Client::Ip(client.to_canonical()))
    }
}

/// Whether anything says the request was passed on by a proxy.
fn has_forwarding_headers(headers: &HeaderMap) -> bool {
    headers.keys().any(|name| {
        *name == header::FORWARDED
            || name.as_str().starts_with("x-forwarded-")
            || name.as_str() == "x-real-ip"
    })
}
