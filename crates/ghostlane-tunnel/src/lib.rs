//! The packets of a system's tunnel turned into connections and datagrams, and
//! back.
//!
//! A VPN's interface hands over what the programs of the machine send as IP
//! packets. Here they become TCP connections and UDP datagrams that an engine
//! can carry, without the detour over a loopback port: a connection's bytes
//! are read out of the packets they came in, and written into packets as large
//! as the system takes them.
//!
//! The TCP is a small one: what the two sides of a tunnel need to talk, and
//! what the links behind a router need besides. It is written after the one of
//! Xray-core (`proxy/tun`, MPL-2.0).

#![deny(clippy::undocumented_unsafe_blocks)]

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use bytes::Bytes;
use ghostlane_atomic64::AtomicU64;
use tokio::sync::mpsc;

pub mod device;
/// Lab: a number told by the environment.
#[macro_export]
macro_rules! lab_knob {
    ($name:literal, $default:expr) => {{
        static KNOB: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *KNOB.get_or_init(|| {
            std::env::var($name)
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or($default)
        })
    }};
}
mod fragments;
mod packet;
mod stack;
mod stream;
mod tcp;
#[cfg(test)]
mod tests;

pub use stream::{ReadHalf, Stream, WriteHalf};

/// Datagrams that wait to be taken. One that finds no room is dropped, as on
/// any link.
const DATAGRAMS: usize = 512;

/// The smallest MTU an interface can have here: that of a packet of IPv4 that
/// everyone takes.
pub const SMALLEST_MTU: usize = 576;

/// What a tunnel is held to.
#[derive(Debug, Clone)]
pub struct Options {
    /// The largest packet of the interface.
    pub mtu: usize,
    /// The largest packet that is written to an interface that takes no
    /// larger segments, when that is less than the MTU: the kernel puts such
    /// a packet into memory without a gap, and of that there is not always
    /// as much as a large MTU asks for.
    pub packet: usize,
    /// How many connections there can be at once. A new one more ends the one
    /// that was not heard from for the longest time: a program that keeps one
    /// for later opens it again, and one that is refused shows an error.
    pub connections: usize,
    /// What a connection takes before it is read, once it is read as fast as
    /// it is sent to. Up to 2 MiB.
    pub window: u32,
    /// The most a connection has on its way to the program. It is held here
    /// until it is acknowledged. Up to 2 MiB.
    pub flight: u32,
    /// About how much all connections together take before it is read: the
    /// more of it there is, the less each is given. When there is twice as
    /// much, nothing more is taken but a packet of each that waits for none.
    pub unread: usize,
    /// How much the datagrams take at most that came and are not carried yet.
    /// What there is no room for is lost, as on any link.
    pub datagrams: usize,
}

impl Options {
    /// For an interface of this MTU on a machine with memory to spare.
    #[must_use]
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu,
            packet: mtu,
            connections: 16 * 1024,
            // So that a program sends on while a large part of a fast upload
            // is being taken.
            window: lab_knob!("GL_WINDOW", 2048) as u32 * 1024,
            flight: lab_knob!("GL_FLIGHT", 512) as u32 * 1024,
            unread: 16 << 20,
            datagrams: 16 << 20,
        }
    }

    /// For an interface of this MTU on a phone, which ends a program that
    /// holds much memory.
    #[must_use]
    pub fn phone(mtu: usize) -> Self {
        Self {
            packet: mtu.min(32_000),
            connections: 768,
            window: 256 * 1024,
            flight: 256 * 1024,
            unread: 4 << 20,
            datagrams: 4 << 20,
            ..Self::new(mtu)
        }
    }
}

/// What a tunnel has carried: whole packets, with their headers.
#[derive(Debug, Default)]
pub struct Traffic {
    packets: AtomicU64,
    sent: AtomicU64,
    received: AtomicU64,
}

impl Traffic {
    /// How many packets the programs have sent.
    #[must_use]
    pub fn packets(&self) -> u64 {
        self.packets.load(Ordering::Relaxed)
    }

    /// How many bytes these were.
    #[must_use]
    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }

    /// How many bytes the programs were sent.
    #[must_use]
    pub fn received(&self) -> u64 {
        self.received.load(Ordering::Relaxed)
    }
}

/// A datagram that a program sent through the tunnel.
#[derive(Debug, Clone)]
pub struct Datagram {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload: Bytes,
}

/// What comes through a tunnel.
pub struct Arrivals {
    /// The connections the programs open, each when its first segment is
    /// answered.
    pub streams: mpsc::UnboundedReceiver<Stream>,
    pub datagrams: mpsc::Receiver<Datagram>,
}

/// The tunnel of a system.
#[derive(Clone)]
pub struct Tunnel(Arc<stack::Stack>);

impl Tunnel {
    /// Nothing is read before [`Tunnel::run`].
    ///
    /// # Panics
    /// When the MTU is smaller than [`SMALLEST_MTU`].
    #[must_use]
    pub fn new(device: Box<dyn device::Device>, options: &Options) -> (Self, Arrivals) {
        assert!(
            options.mtu >= SMALLEST_MTU,
            "a tunnel's MTU of {}",
            options.mtu
        );
        let (streams, came) = mpsc::unbounded_channel();
        let (datagrams, sent) = mpsc::channel(DATAGRAMS);
        let stack = stack::Stack::new(device, options, streams, datagrams);
        let arrivals = Arrivals {
            streams: came,
            datagrams: sent,
        };
        (Self(Arc::new(stack)), arrivals)
    }

    /// Reads the packets of the interface until it or the tunnel is closed.
    /// Dropped, it ends every connection.
    ///
    /// # Errors
    /// Why no more can be read.
    pub async fn run(&self) -> io::Result<()> {
        struct Cut<'a>(&'a stack::Stack);
        impl Drop for Cut<'_> {
            fn drop(&mut self) {
                self.0.cut();
            }
        }
        let _cut = Cut(&self.0);
        tokio::select! {
            biased;
            read = self.0.read() => read,
            () = self.0.tick() => Ok(()),
            () = self.0.closed() => Ok(()),
        }
    }

    /// Ends every connection, and [`Tunnel::run`], whoever runs it.
    pub fn close(&self) {
        self.0.cut();
    }

    /// Waits until the tunnel is closed or [`Tunnel::run`] has ended.
    pub async fn closed(&self) {
        self.0.closed().await;
    }

    /// What it has carried so far. It counts on for whoever keeps this, and
    /// does not keep the interface.
    #[must_use]
    pub fn traffic(&self) -> Arc<Traffic> {
        self.0.traffic()
    }

    /// Sends a datagram to a program behind the tunnel.
    ///
    /// # Errors
    /// When the addresses are of two families, it is too large for one, or the
    /// interface does not take it.
    pub fn send_datagram(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        self.0.send_datagram(source, destination, payload)
    }

    /// Opens a connection to an address behind the tunnel.
    ///
    /// # Errors
    /// When it is refused, or not answered.
    pub async fn connect(&self, from: IpAddr, to: SocketAddr) -> io::Result<Stream> {
        self.0.connect(from, to).await
    }
}
