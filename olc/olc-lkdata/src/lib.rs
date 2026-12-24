// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The data half of an engine on a LiveKit room (`internal/engine/lkdata`
//! of the Go engine): the two data-packet lanes, the room's roster, the peer
//! binding and the relay window. An engine negotiates the peer connections
//! its own way, hands each attempt's channels to a [`Plane`] and keeps one
//! [`Lanes`] for the session, which carries the data methods over whichever
//! plane is current.
//!
//! Both lanes carry LiveKit data packets: a payload is wrapped in a
//! UserPacket, written to a publisher channel, and the SFU relays it to the
//! room stamped with this participant's identity. A lane sends on the
//! publisher's channels and receives on the subscriber's.
//!
//! Peers are known by a member's key: its identity, or with
//! [`Config::by_sid`] its sid, for a service that gives a rejoining member
//! its old identity back.
//!
//! # Memory
//!
//! Per [`Plane`]: the departed set ([`LEFT_KEPT`]), one relay window and one
//! [`RelayPeer`](plane) of at most 96 bytes (with at most 64 marks) per
//! participant that has spoken, and the roster, one entry a participant of
//! the room. Each publisher lane holds at most [`HIGH_WATER`] plus one
//! message. Nothing is kept per packet.
//!
//! No log line names an identity, a sid or a peer id: a peer is named by the
//! order this attempt met it in.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod lanes;
pub mod lk;
mod plane;
mod window;

use std::sync::Arc;

pub use lanes::Lanes;
pub use plane::{Participant, Plane, STATE_DISCONNECTED};
pub use window::{
    parse_window_frame, relay_timing, window_frame, RELAY_DEAD_AFTER, RELAY_HORIZON,
    RELAY_MARK_EVERY, RELAY_PROBE_AFTER, RELAY_RETRY, RELAY_WINDOW, WINDOW_ECHO, WINDOW_FRAME_LEN,
    WINDOW_MARK,
};

/// The relay window toward every destination (`internal/relaywin`).
pub use olc_relaywin::Timing;

/// `LabelReliable`.
pub const LABEL_RELIABLE: &str = "_reliable";
/// `LabelLossy`.
pub const LABEL_LOSSY: &str = "_lossy";
/// `peerPollInterval`.
pub const PEER_POLL: std::time::Duration = std::time::Duration::from_millis(50);
/// `BufferHighWaterMark`: what a publisher lane may hold unacknowledged
/// before a reliable send waits and a lossy one is dropped, 512 KiB.
pub const HIGH_WATER: usize = 512 * 1024;
/// The publisher's SCTP send buffer, both lanes together (str0m counts one
/// budget for all channels): each lane at [`HIGH_WATER`] plus one message
/// over it (a record of at most 12 KiB with its DataPacket, under 16 KiB),
/// so a send the high-water check let through always fits.
pub const PUB_SCTP_BUFFERED: usize = 2 * (HIGH_WATER + (16 << 10));
/// The subscriber's: it sends nothing but SCTP's own control, so str0m's
/// default (128 KiB, allocated only as used).
pub const SUB_SCTP_BUFFERED: usize = 128 << 10;
/// `DatagramSlack`: how far over its relay window a destination may be
/// before datagrams to it are dropped.
pub const DATAGRAM_SLACK: u64 = 64 << 10;
/// The longest sid or identity a capped roster takes.
pub const CAPPED_NAME_LEN: usize = 256;
/// Departed keys remembered per attempt (Go keeps every one): a room's
/// churn in one attempt's life; the oldest goes first.
pub const LEFT_KEPT: usize = 256;

/// What an engine is told of a member's key.
pub type KeyFn = Arc<dyn Fn(&str) + Send + Sync>;
/// The peer id the upper layer sees for a member's key.
pub type NameFn = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// What one engine's lanes differ by (`Config`).
#[derive(Clone)]
pub struct Config {
    /// Starts every log line.
    pub prefix: &'static str,
    /// Keys a member by its sid instead of its identity (`BySID`).
    pub by_sid: bool,
    /// The peer id the upper layer sees for a key; `None` means the key
    /// itself (`PeerName`).
    pub peer_name: Option<NameFn>,
    /// Called once with each key that departs (`OnDepart`), with no lock
    /// held.
    pub on_depart: Option<KeyFn>,
    /// Called with each key that enters the roster (`OnArrive`), with no lock
    /// held.
    pub on_arrive: Option<KeyFn>,
    /// The relay window's pace.
    pub timing: Timing,
    /// How many others the roster keeps; a full one takes nobody new from
    /// the room's lists, and one that speaks takes the place of another
    /// that is not the confirmed one. `usize::MAX`, the default, is no cap.
    pub peers_kept: usize,
}

impl Config {
    /// Members keyed by identity, no names, no callbacks, the default pace.
    #[must_use]
    pub fn new(prefix: &'static str) -> Config {
        Config {
            prefix,
            by_sid: false,
            peer_name: None,
            on_depart: None,
            on_arrive: None,
            timing: relay_timing(),
            peers_kept: usize::MAX,
        }
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("prefix", &self.prefix)
            .field("by_sid", &self.by_sid)
            .finish_non_exhaustive()
    }
}

/// Why the lanes refused; the engine words it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The session or the attempt has ended (`ErrClosed`).
    Closed,
    /// No channel can carry the payload (`ErrNoChannel`).
    NoChannel,
    /// The destination's session has ended (`ErrEnded`).
    Ended,
    /// `engine.ErrInvalidPeerID`.
    EmptyPeerId,
    /// [`Lanes::wait_for_peer`] ran out of time.
    WaitTimeout,
    /// The data channel refused the write.
    Send(String),
}
