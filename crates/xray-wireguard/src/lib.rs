//! WireGuard client transport and an independently bounded userspace IP interface.
mod amnezia;
mod client;
mod config;
mod io;
mod netstack;
mod pages;
mod stack;
#[cfg(test)]
mod test_wire;

pub use client::{Client, Error, TcpSlot, TcpStream, UdpSendOutcome, UdpSession};
pub use config::{Config, FlowLimits, PeerConfig};
pub use netstack::{Netstack, NetstackPackets};
