// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from the olcRTC engine (internal/auth/telemost, internal/engine/goolom).

//! The Telemost carrier, the guest's half of `internal/auth/telemost` and
//! `internal/engine/goolom` of the Go engine: one HTTPS question for a room's
//! connection data ([`auth`]), the SFU's signalling over a WebSocket
//! ([`wire`]) and the session that is the video transport's engine
//! ([`session`]), with a publishing and a subscribing peer connection.
//!
//! The relay goes by what a VP8 frame says it is and takes few keyframes, so
//! the session asks the transport for [`Carrier::Vp8Sparing`].
//!
//! Nothing here names a room in an error, a `Debug` text or a log line: a
//! room's link and id, the peer id and the credentials are secrets of the
//! call.
//!
//! Memory, per session: one WebSocket message at a time ([`WS_READ_LIMIT`]),
//! the ICE candidates that wait for a description ([`MAX_PENDING_ICE`]), the
//! resend cache of the published line ([`session::RESEND_HELD`]) and a
//! reader per video slot ([`readers::READERS_HELD`]).
//!
//! [`Carrier::Vp8Sparing`]: olc_vp8channel::Carrier::Vp8Sparing

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::time::Duration;

pub mod auth;
pub mod readers;
pub mod session;
pub mod telemetry;
pub mod wire;

/// The SFU's messages are read up to this. Go reads up to 8 MiB; an offer
/// of eight video slots is a few tens of kilobytes.
pub const WS_READ_LIMIT: usize = 1 << 20;
/// The longest session description taken from the SFU.
pub const MAX_SDP: usize = 256 * 1024;
/// ICE servers taken from the server's hello.
pub const MAX_ICE_SERVERS: usize = 8;
/// URLs taken from one ICE server, and the longest of its strings.
pub const MAX_ICE_URLS: usize = 8;
/// The longest URL, user name or password of an ICE server, and the longest
/// message id that is answered.
pub const MAX_ICE_TEXT: usize = 2048;
/// Candidates kept while their description is not set yet.
pub const MAX_PENDING_ICE: usize = 32;
/// The longest room id, peer id, credentials or signalling URL.
pub const MAX_FIELD: usize = 16 * 1024;
/// Rejoins before the session ends (`MaxReconnects`).
pub const MAX_RECONNECTS: u32 = 10;
/// Why the session ended when the rejoins ran out.
pub const LIMIT_REASON: &str = "reconnect limit reached";
/// Why the session ended when the service says the call is over.
pub const ENDED_REASON: &str = "conference ended";

/// The waits and cadences of the engine, fields so a test can shorten them;
/// `Default` is Go's values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waits {
    /// The WebSocket handshake.
    pub handshake: Duration,
    /// The signalling socket read idles at most this long.
    pub read_idle: Duration,
    /// One write on the socket.
    pub write: Duration,
    /// The subscriber's media is up within this of the hello.
    pub media: Duration,
    /// The publisher's offer follows the first answer by this.
    pub publisher_after: Duration,
    /// The WebSocket ping.
    pub ws_ping: Duration,
    /// The signalling's own ping.
    pub app_ping: Duration,
    /// The leave is waited for this long.
    pub leave: Duration,
    /// A rejoin: the pause after the leave, and after the teardown.
    pub after_leave: Duration,
    /// The pause between teardown and the next join.
    pub before_rejoin: Duration,
}

impl Default for Waits {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(15),
            read_idle: Duration::from_secs(60),
            write: Duration::from_secs(15),
            media: Duration::from_secs(20),
            publisher_after: Duration::from_millis(300),
            ws_ping: Duration::from_secs(30),
            app_ping: Duration::from_secs(5),
            leave: Duration::from_secs(2),
            after_leave: Duration::from_millis(500),
            before_rejoin: Duration::from_secs(3),
        }
    }
}

/// Why the session did not start or go on. The texts name nothing of the
/// room.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The room's connection data could not be had.
    #[error("get telemost connection info: {0}")]
    Auth(#[from] auth::AuthError),
    /// `ErrURLRequired`.
    #[error("goolom media server URL required")]
    UrlRequired,
    /// `ErrRoomIDRequired`.
    #[error("goolom room ID required")]
    RoomIdRequired,
    /// `ErrPeerIDRequired`.
    #[error("goolom peer ID required")]
    PeerIdRequired,
    /// The signalling socket.
    #[error("dial ws: {0}")]
    Dial(String),
    /// A peer connection could not be made or described.
    #[error("goolom {step}: {cause}")]
    Peer {
        /// What was being done.
        step: &'static str,
        /// str0m's or the runtime's reason.
        cause: String,
    },
    /// `ErrSubscriberMediaTimeout`.
    #[error("subscriber media timeout")]
    MediaTimeout,
    /// The session was closed, or its socket went.
    #[error("session closed")]
    Closed,
    /// The run's joins are spent.
    #[error("telemost: join budget of {0} spent")]
    JoinBudget(u32),
}
