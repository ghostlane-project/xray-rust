// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

//! The offer DION's SFU takes (`internal/engine/dion/offer.go`): the
//! descriptors that name its lines and the data channels. The lines
//! themselves come with the offer's layout.

use serde::Serialize;

/// One line of the offer as DION is told of it (`transceiverDesc`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Transceiver {
    /// The line's mid, as text.
    pub transceiver_id: String,
    /// The session the line belongs to; the engine posts none.
    pub session_id: String,
    /// `"SendOnly"` or `"RecvOnly"`.
    pub direction: &'static str,
    /// The line's kind in DION's words.
    pub ctype: &'static str,
}

/// One negotiated data channel as DION is told of it (`dataChannelDesc`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Channel {
    /// The channel's id.
    pub id: u16,
    /// The channel's label.
    pub label: &'static str,
}
