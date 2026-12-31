use crate::Error;
use std::net::{IpAddr, SocketAddr};
use xray_proxy::wireguard::{AllowedIp, Amnezia, KeyMaterial};

/// One device with 1..8 peers and at most one local address per IP family.
/// PSK is optional.
#[derive(Clone, Debug)]
pub struct Config {
    pub secret_key: KeyMaterial,
    pub peers: Vec<PeerConfig>,
    pub addresses: Vec<IpAddr>,
    pub mtu: u16,
    /// Xray-core's `reserved`, one value for every peer: written over bytes
    /// 1..3 of each datagram sent, inside any UDP mask. Bytes 1..3 of each
    /// datagram received are cleared whether this is set or not, as Xray-core
    /// clears them. `None` and `Some([0; 3])` send the same bytes.
    pub reserved: Option<[u8; 3]>,
    /// AmneziaWG's parameters, one set for every peer; `None` is WireGuard.
    /// Padding and types of their own cannot be used with a nonzero
    /// `reserved`: both are written where a message has its type.
    pub amnezia: Option<Amnezia>,
}
#[derive(Clone, Debug)]
pub struct PeerConfig {
    pub public_key: KeyMaterial,
    pub preshared_key: Option<KeyMaterial>,
    pub endpoint: SocketAddr,
    pub allowed_ips: Vec<AllowedIp>,
    pub keepalive: u16,
    /// Above `keepalive`, the interval is drawn anew from `keepalive` up to
    /// this for each one, as AmneziaWG 3 does; 0 keeps it fixed.
    pub keepalive_max: u16,
}
impl Config {
    pub fn validate(&self) -> Result<(), Error> {
        if !(1280..=1420).contains(&self.mtu)
            || self.addresses.is_empty()
            || self.addresses.len() > 2
            || self.addresses.iter().any(|ip| !usable_ip(*ip))
            || self.addresses.iter().filter(|ip| ip.is_ipv4()).count() > 1
            || self.addresses.iter().filter(|ip| ip.is_ipv6()).count() > 1
            || self.peers.is_empty()
            || self.peers.len() > 8
            || self
                .peers
                .iter()
                .map(|p| p.allowed_ips.len())
                .sum::<usize>()
                > 256
            || (self.reserved.is_some_and(|reserved| reserved != [0; 3])
                && self.amnezia.as_ref().is_some_and(Amnezia::changes_messages))
        {
            return Err(Error::Configuration);
        }
        let secret = x25519_dalek::StaticSecret::from(*self.secret_key.expose_bytes());
        for (index, peer) in self.peers.iter().enumerate() {
            let public = x25519_dalek::PublicKey::from(*peer.public_key.expose_bytes());
            if peer.endpoint.port() == 0
                || !usable_ip(peer.endpoint.ip())
                || scoped(peer.endpoint)
                || peer.allowed_ips.is_empty()
                || (peer.keepalive_max != 0
                    && (peer.keepalive == 0 || peer.keepalive_max < peer.keepalive))
                || self.peers[..index]
                    .iter()
                    .any(|p| p.public_key == peer.public_key)
                || !secret.diffie_hellman(&public).was_contributory()
                || public == x25519_dalek::PublicKey::from(&secret)
            {
                return Err(Error::Configuration);
            }
        }
        Ok(())
    }
}

/// What the flows of one stack may hold together, and how many there may be.
///
/// What bounds them is [`Self::memory`]: the bytes that came for all flows
/// and nobody has read, those that came before something that was lost
/// among them, and those that were written and have not arrived. A flow holds
/// what it uses and no more, so an open one that is idle costs little more
/// than a kilobyte, and there may be many: [`Self::tcp`] and [`Self::udp`]. A
/// TCP flow's window, what the other side may send ahead of the application, and
/// what it has on the way itself, grows with what goes through it, up to
/// [`Self::window`]. No flow holds more than an equal part of what is free, so
/// those whose applications have stopped reading leave something for the
/// others; beyond that each has a segment at most. What comes when there is
/// no room for it is dropped, and the other side sends it again.
///
/// A TCP flow past [`Self::tcp`] waits, in arrival order, for an earlier one
/// to close, for at most three seconds; giving up its wait leaves the queue at
/// once. One that would make more than [`Self::tcp_waiting`] waiters is
/// refused at once with [`Error::Busy`], and so is one whose wait runs out,
/// and a UDP flow past [`Self::udp`]. Nothing closes an idle flow to make
/// room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowLimits {
    tcp: usize,
    tcp_waiting: usize,
    udp: usize,
    window: usize,
    memory: usize,
}
impl FlowLimits {
    /// The most flows of either kind a stack takes at once: to one
    /// destination there are no more ports to leave from.
    pub const MAX_FLOWS: usize = 32 * 1024;
    /// The most TCP flows that may wait for a place.
    pub const MAX_TCP_WAITING: usize = 4096;
    /// The smallest window a flow may grow to: every one has 64 KiB when it
    /// opens.
    pub const MIN_WINDOW: usize = 128 * 1024;
    /// The largest: more does not fit a TCP window as they are told here.
    pub const MAX_WINDOW: usize = 16 * 1024 * 1024 - 256;
    /// How much more memory than two windows there has to be. A flow fills
    /// half of it at most, in blocks of up to 64 KiB.
    const BEYOND_WINDOWS: usize = 256 * 1024;

    /// A phone's VPN extension has 50 MB for everything.
    pub const LOW_MEMORY: Self = Self {
        tcp: 1024,
        tcp_waiting: 16,
        udp: 1024,
        window: 4 * 1024 * 1024,
        memory: 9 * 1024 * 1024,
    };
    /// 4 MiB in a round trip of 100 ms are 330 Mbit/s for one connection.
    pub const MOBILE: Self = Self {
        tcp: 2048,
        tcp_waiting: 32,
        udp: 2048,
        window: 4 * 1024 * 1024,
        memory: 9 * 1024 * 1024,
    };
    pub const DESKTOP: Self = Self {
        tcp: 16 * 1024,
        tcp_waiting: 256,
        udp: 16 * 1024,
        window: 8 * 1024 * 1024,
        memory: 64 * 1024 * 1024,
    };

    /// These limits for `tcp` TCP flows at once and `tcp_waiting` that wait.
    pub fn with_tcp(self, tcp: usize, tcp_waiting: usize) -> Result<Self, Error> {
        Self {
            tcp,
            tcp_waiting,
            ..self
        }
        .validated()
    }
    /// These limits for `udp` UDP flows at once.
    pub fn with_udp(self, udp: usize) -> Result<Self, Error> {
        Self { udp, ..self }.validated()
    }
    /// These limits with `memory` bytes for all flows, and windows of `window`
    /// bytes at most. One flow alone gets half of the memory.
    pub fn with_memory(self, window: usize, memory: usize) -> Result<Self, Error> {
        Self {
            window,
            memory,
            ..self
        }
        .validated()
    }
    fn validated(self) -> Result<Self, Error> {
        if !(1..=Self::MAX_FLOWS).contains(&self.tcp)
            || !(1..=Self::MAX_FLOWS).contains(&self.udp)
            || self.tcp_waiting > Self::MAX_TCP_WAITING
            || !(Self::MIN_WINDOW..=Self::MAX_WINDOW).contains(&self.window)
            || self.memory < 2 * self.window + Self::BEYOND_WINDOWS
        {
            return Err(Error::Configuration);
        }
        Ok(self)
    }
    pub fn tcp(self) -> usize {
        self.tcp
    }
    pub fn tcp_waiting(self) -> usize {
        self.tcp_waiting
    }
    pub fn udp(self) -> usize {
        self.udp
    }
    pub fn window(self) -> usize {
        self.window
    }
    pub fn memory(self) -> usize {
        self.memory
    }
    /// How many datagrams, or batches of them, are read at once: while they
    /// come, each has 64 KiB to come to.
    pub(crate) fn reads(self) -> usize {
        if self.memory < Self::DESKTOP.memory {
            8
        } else {
            32
        }
    }
}
/// [`FlowLimits::MOBILE`] on Android and Apple's mobile systems,
/// [`FlowLimits::DESKTOP`] elsewhere.
impl Default for FlowLimits {
    fn default() -> Self {
        if cfg!(any(
            target_os = "android",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos"
        )) {
            Self::MOBILE
        } else {
            Self::DESKTOP
        }
    }
}

pub(crate) fn scoped(addr: SocketAddr) -> bool {
    matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0)
}
pub(crate) fn usable_ip(ip: IpAddr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(v4) => v4 != std::net::Ipv4Addr::BROADCAST,
            IpAddr::V6(v6) => !v6.is_unicast_link_local() && v6.to_ipv4_mapped().is_none(),
        }
}
