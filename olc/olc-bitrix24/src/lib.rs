// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The Bitrix24 conference carrier (`internal/auth/bitrix24` and
//! `internal/engine/bitrix24` of the Go engine): the phone's way into a
//! conference, and the session over its media server ([`Link`]).
//!
//! A room is `<portal>/<alias>` ([`room::parse_room`]). A guest reads the
//! conference page, registers, asks to join the running call and trades the
//! two tokens at the service's load balancer for the media server's address
//! and the join data ([`auth::Refresh::issue`]). A phone is never the host,
//! so the host's half is not here.
//!
//! Every request claims one Chrome ([`identity`]). No log line, error or
//! `Debug` text names the portal, the conference, a token, the join data, the
//! signalling URL, the guest hash, an address or a member's id: causes are
//! masked ([`withhold::mask_text`]) and no answer body reaches one.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
mod codec;
#[cfg(test)]
mod fakesfu;
pub mod guest;
mod ice;
pub mod identity;
mod pace;
mod page;
mod peername;
pub mod room;
mod session;
#[cfg(test)]
mod session_tests;
mod signal;
mod slb;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
pub mod withhold;

pub use auth::{AuthError, Credentials, Refresh};
pub use olc_lkdata::CAPPED_NAME_LEN;
pub use olc_net::net::{KNOWN_ADDRS, KNOWN_HOSTS, KNOWN_NAME_LEN};
pub use session::{
    refresher, Config, Error, Issue, IssueFuture, Link, HELLO_RUN, JOIN_TIMEOUT, MAX_CANDIDATE_LEN,
    MAX_QUEUED_CANDIDATES, MAX_RECONNECTS, PEERS_KEPT, PUB_SCTP_BUFFERED, SUB_SCTP_BUFFERED,
};
