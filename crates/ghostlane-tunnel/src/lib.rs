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
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::mpsc;

pub mod device;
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
    /// How many connections there can be at once.
    pub connections: usize,
    /// What a connection takes before it is read, and the most it has on its
    /// way to the program, up to 2 MiB.
    pub window: u32,
}

impl Options {
    /// For an interface of this MTU on a machine with memory to spare.
    #[must_use]
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu,
            packet: mtu,
            connections: 16 * 1024,
            // Twice as much is no faster, and slower for a few connections at
            // once: it is more than the processor keeps near.
            window: 512 * 1024,
        }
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
    /// When the MTU is smaller than IPv4 allows.
    #[must_use]
    pub fn new(device: Box<dyn device::Device>, options: &Options) -> (Self, Arrivals) {
        assert!(options.mtu >= 576, "a tunnel's MTU of {}", options.mtu);
        let (streams, came) = mpsc::unbounded_channel();
        let (datagrams, sent) = mpsc::channel(DATAGRAMS);
        let stack = stack::Stack::new(device, options, streams, datagrams);
        let arrivals = Arrivals {
            streams: came,
            datagrams: sent,
        };
        (Self(Arc::new(stack)), arrivals)
    }

    /// Reads the packets of the interface until it is closed. Dropped, it
    /// ends every connection.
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
            read = self.0.read() => read,
            () = self.0.tick() => Ok(()),
        }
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
