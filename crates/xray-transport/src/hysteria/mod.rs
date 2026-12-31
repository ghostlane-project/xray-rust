//! Authenticated Hysteria 2 client sessions over protected QUIC sockets.
//! The core parser/SDK do not advertise this outbound until runtime integration.

pub(crate) mod carrier;
pub(crate) mod client;
mod gecko;
mod tcp;
pub(crate) mod udp;

pub use carrier::{HeaderCustomCarrier, HysteriaCarrierConfig, SalamanderCarrier, SudokuCarrier};
pub use client::{
    HysteriaClient, HysteriaConfig, HysteriaError, HysteriaLimits, HysteriaWindows,
    HYSTERIA_MAX_TCP_STREAMS, HYSTERIA_MAX_UDP_SESSIONS,
};
pub use gecko::GeckoPacketSize;
pub use tcp::HysteriaTcpStream;
pub use udp::{HysteriaDatagram, HysteriaUdpSession};

use xray_routing::{Network, Target, TargetAddr};

fn address(target: &Target, network: Network) -> Result<String, HysteriaError> {
    if target.network != network || target.port == 0 {
        return Err(HysteriaError::Target);
    }
    let host = match &target.addr {
        TargetAddr::Ip(std::net::IpAddr::V6(ip)) => format!("[{ip}]"),
        TargetAddr::Ip(ip) => ip.to_string(),
        TargetAddr::Domain(domain) => ascii_domain(domain).ok_or(HysteriaError::Target)?,
    };
    Ok(format!("{host}:{}", target.port))
}

/// `domain` as a request names it: ASCII, within DNS's lengths.
pub(crate) fn ascii_domain(domain: &str) -> Option<String> {
    let ascii = idna::domain_to_ascii_strict(domain).ok()?;
    let normalized = ascii.strip_suffix('.').unwrap_or(&ascii);
    let valid = !normalized.is_empty()
        && normalized.len() <= 253
        && normalized
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63);
    valid.then_some(ascii)
}

fn parse_udp_source(input: &str) -> Result<Target, HysteriaError> {
    if let Ok(socket) = input.parse::<std::net::SocketAddr>() {
        if socket.port() == 0 {
            return Err(HysteriaError::Target);
        }
        return Ok(Target::new(
            TargetAddr::Ip(socket.ip()),
            socket.port(),
            Network::Udp,
        ));
    }
    let (host, port) = input.rsplit_once(':').ok_or(HysteriaError::Target)?;
    let target = Target::new(
        TargetAddr::Domain(host.to_owned()),
        port.parse().map_err(|_| HysteriaError::Target)?,
        Network::Udp,
    );
    address(&target, Network::Udp)?;
    Ok(target)
}
