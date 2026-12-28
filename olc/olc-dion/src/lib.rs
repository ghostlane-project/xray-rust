// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

//! The DION carrier (`internal/auth/dion` and `internal/engine/dion` of the
//! Go engine at its DION pin, `OLC_PIN` in `olc/interop/lib.sh`): the phone's
//! half of a DION video call (dion.vc) used as a transport.
//!
//! This crate is built in steps. What is here: the waits and limits the Go
//! engine fixes ([`Waits`], [`MAX_RECONNECTS`], and the byte bounds), the
//! carrier's errors ([`Error`]), the Chrome identity every request claims
//! and the guest's registration. A guest's TURN pass without a call is
//! [`relay`].
//!
//! The phone claims Chrome on every HTTP request and WebSocket handshake
//! (the same identity as the web client's, on every OS). Nothing here names
//! a room in an error, a `Debug` text or a log line: a room's slug, its
//! event id and the guest's token are secrets of the call.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::time::Duration;

pub mod auth;
pub mod identity;
pub mod offer;
pub mod relay;
pub mod session;
pub mod signal;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod vectors;
pub mod watch;

/// The waits and cadences of the engine (`dion.go:67-79`, `signal.go:72-82`),
/// fields so a test can shorten them; `Default` is Go's values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waits {
    /// Waiting for `you_joined` after the join (`joinWait`).
    pub join: Duration,
    /// Waiting for the call's `sdp_answer` (`answerWait`).
    pub answer: Duration,
    /// Waiting for ICE to connect (`iceWait`).
    pub ice: Duration,
    /// The pause after ICE before the speakers state is asked
    /// (`speakersAfterICE`).
    pub speakers_after_ice: Duration,
    /// The first `client_stat` report (`statFirst`).
    pub stat_first: Duration,
    /// The `client_stat` cadence after it (`statEvery`).
    pub stat_every: Duration,
    /// The pause between two screen-share requests (`screenRetry`).
    pub screen_retry: Duration,
    /// A sharer that sent nothing for this long is stale (`stallAfter`).
    pub stall_after: Duration,
    /// A stale mark lasts this long (`staleExpiry`).
    pub stale_expiry: Duration,
    /// Waiting for the signalling's connected notice (`connectedWait`).
    pub connected: Duration,
    /// The signalling socket read idles at most this long (`readIdle`).
    pub read_idle: Duration,
    /// The WebSocket handshake (`handshakeWait`).
    pub handshake: Duration,
    /// One write on the signalling socket (`writeWait`).
    pub write: Duration,
    /// Waiting after the close frame (`closeFrameWait`).
    pub close_frame: Duration,
    /// A rejoin waits this long for the call to hear the share go off
    /// (`leaveWait`).
    pub leave: Duration,
}

impl Default for Waits {
    fn default() -> Self {
        Self {
            join: Duration::from_secs(15),
            answer: Duration::from_secs(20),
            ice: Duration::from_secs(30),
            speakers_after_ice: Duration::from_millis(500),
            stat_first: Duration::from_millis(1500),
            stat_every: Duration::from_secs(10),
            screen_retry: Duration::from_secs(2),
            stall_after: Duration::from_secs(4),
            stale_expiry: Duration::from_secs(60),
            connected: Duration::from_secs(15),
            read_idle: Duration::from_secs(60),
            handshake: Duration::from_secs(10),
            write: Duration::from_secs(10),
            close_frame: Duration::from_millis(300),
            leave: Duration::from_secs(1),
        }
    }
}

/// The rejoins one session makes before it gives up (`maxReconnects`).
pub const MAX_RECONNECTS: u32 = 10;

/// What a session says when it has used up [`MAX_RECONNECTS`].
pub const LIMIT_REASON: &str = "reconnect limit reached";

/// Why a session ended whose supervisor's task died (the Rust client's own:
/// a Go panic ends the process).
pub const SUPERVISOR_LOST: &str = "reconnect supervisor stopped";

/// Why a session ended when the task that reads its peer connection's
/// events died (the Rust client's own).
pub const WATCH_LOST: &str = "peer connection watch stopped";

/// The payload type of the video the offer names (`videoPayloadType`).
pub const VIDEO_PAYLOAD_TYPE: u8 = 96;

/// The payload type of the audio the offer names (`audioPayloadType`).
pub const AUDIO_PAYLOAD_TYPE: u8 = 111;

/// The most of an API reply read (`bodyLimit`): 1 MiB.
pub const BODY_LIMIT: usize = 1 << 20;

/// The most of an API error's body kept in its text (`errorLimit`): 512
/// bytes.
pub const ERROR_LIMIT: usize = 512;

/// The most a gzip body inflates to: 256 KiB, the size of the largest
/// frame read ([`signal::READ_LIMIT`]). Ruling: Go allows 8 MiB
/// (`maxZipBody`); a phone holds up to [`EVENTS_BUFFER`] events, and the
/// largest body seen live was 5.5 KB, so an event is held to a frame's size
/// ([`signal::EVENT_MAX`]).
pub const ZIP_LIMIT: usize = signal::READ_LIMIT;

/// The signalling events waiting for the session's reader: 64
/// (`eventsBuffer`).
pub const EVENTS_BUFFER: usize = 64;

/// The product version the subscribe frame names (`productVersion`).
pub const PRODUCT_VERSION: &str = "6.14.0";

/// The subscription version the subscribe frame names
/// (`subscriptionVersion`).
pub const SUBSCRIPTION_VERSION: &str = "2.0";

/// The carrier's errors. The texts are Go's (`dion.go:38-50`); tests and
/// reports read them. No variant carries a room, an event id, a token or a
/// URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// `ErrSessionClosed`.
    #[error("dion: session closed")]
    SessionClosed,
    /// `ErrNoVideoTrack`.
    #[error("dion: nothing to publish: the engine carries a video transport only")]
    NoVideoTrack,
    /// `ErrConnectFailed`.
    #[error("dion: peer connection failed")]
    ConnectFailed,
    /// `ErrConnectTimeout`.
    #[error("dion: peer connection did not connect")]
    ConnectTimeout,
    /// `ErrNoYouJoined`.
    #[error("dion: no you_joined from the call")]
    NoYouJoined,
    /// `ErrNoAnswer`.
    #[error("dion: no sdp_answer from the call")]
    NoAnswer,
    /// `ErrWSSRefused` with what the call said, bounded and redacted; the
    /// text is the whole error.
    #[error("{0}")]
    WssRefused(String),
    /// `ErrNoSignalURL`.
    #[error("dion: connect/wss gave no url")]
    NoSignalUrl,
    /// `ErrLayoutDrift`.
    #[error("dion: offer layout drifted")]
    LayoutDrift,
    /// `ErrNoSender`.
    #[error("dion: no sender on the send line")]
    NoSender,
    /// `ErrNoEventID`.
    #[error("dion: no event_id in the credentials")]
    NoEventId,
    /// The guest was not issued ([`auth::AuthError`]).
    #[error(transparent)]
    Auth(#[from] auth::AuthError),
    /// The provider was asked again before a rejoin and refused
    /// (`refresh credentials`).
    #[error("refresh credentials: {0}")]
    Refresh(auth::AuthError),
    /// A signalling failure, in words that name no room.
    #[error("{0}")]
    Signal(String),
    /// A step of the peer connection that failed.
    #[error("dion: {step}: {cause}")]
    Peer {
        /// The step that failed.
        step: &'static str,
        /// Why, in words that name no room.
        cause: String,
    },
    /// The join budget of a session is spent (Go has none): nothing is asked
    /// of the service. Rust's own, as `olc-mtslink`'s.
    #[error("dion: join budget spent: {0} joins")]
    JoinBudget(u32),
}
