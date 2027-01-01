//! TUIC version 5 client sessions over protected QUIC sockets: one
//! connection carries every TCP stream and UDP association.

mod client;
mod tcp;
mod udp;
mod window;

pub use client::{TuicClient, TuicConfig, TuicError, TuicUdpRelayMode};
pub use tcp::TuicTcpStream;
pub use udp::{TuicDatagram, TuicUdpSession};

use std::net::SocketAddr;

use xray_proxy::tuic::{Address, OwnedAddress};
use xray_routing::{Network, Target, TargetAddr};

/// The address a command names for `target`; a domain is put in `ascii`.
fn address<'a>(
    target: &Target,
    network: Network,
    ascii: &'a mut String,
) -> Result<Address<'a>, TuicError> {
    if target.network != network || target.port == 0 {
        return Err(TuicError::Target);
    }
    Ok(match &target.addr {
        TargetAddr::Ip(ip) => Address::Ip(SocketAddr::new(*ip, target.port)),
        TargetAddr::Domain(domain) => {
            *ascii = crate::hysteria::ascii_domain(domain).ok_or(TuicError::Target)?;
            Address::Domain(ascii, target.port)
        }
    })
}

/// Where a server's packet says it is from.
fn source(address: OwnedAddress) -> Option<Target> {
    let (addr, port) = match address {
        OwnedAddress::Ip(socket) => (TargetAddr::Ip(socket.ip()), socket.port()),
        OwnedAddress::Domain(domain, port) => {
            crate::hysteria::ascii_domain(&domain)?;
            (TargetAddr::Domain(domain), port)
        }
    };
    (port != 0).then(|| Target::new(addr, port, Network::Udp))
}
