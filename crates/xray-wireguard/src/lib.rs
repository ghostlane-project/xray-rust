//! WireGuard client transport and an independently bounded userspace IP interface.
#![allow(dead_code)]
mod amnezia;
mod carrier;
mod client;
mod config;
mod line;
mod netstack;
mod pages;
mod socket;
mod stack;
#[cfg(test)]
mod test_wire;

pub use client::{Client, Error, TcpSlot, TcpStream, UdpSendOutcome, UdpSession};
pub use config::{Config, FlowLimits, PeerConfig};
pub use netstack::{Netstack, NetstackPackets};
