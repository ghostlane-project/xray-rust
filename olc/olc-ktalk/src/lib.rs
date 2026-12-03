// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The Kontur Talk carrier's guest session (`internal/auth/ktalk` of the Go
//! engine at the pin `OLC_PIN` in `olc/interop/lib.sh` names): the phone's
//! way into a Talk room, a stock Jitsi stack behind the service's own
//! guest-session API.
//!
//! A room link is `https://<space>.ktalk.ru/<room>` ([`link::parse_link`]).
//! A guest needs no account: one context call, one session call and one room
//! lookup ([`auth::issue`]) give the Jitsi conference id and the session
//! token the signalling WebSocket asks for. The token is short-lived, so
//! every join runs the path again ([`auth::Refresh`]).
//!
//! Every request claims one Firefox ([`identity`]), the same the WebSocket
//! handshake of the Jitsi carrier sends. Nothing here names the space, the
//! room, the conference or the token in an error, a `Debug` text or a log
//! line; no answer body ever reaches an error.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod api;
pub mod auth;
pub mod identity;
pub mod link;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod vectors;
