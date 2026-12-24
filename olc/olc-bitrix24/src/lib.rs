// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The Bitrix24 conference carrier's guest (`internal/auth/bitrix24` of the
//! Go engine): the phone's way into a conference.
//!
//! A room is `<portal>/<alias>` ([`room::parse_room`]). A guest reads the
//! conference page, registers, asks to join the running call and trades the
//! two tokens at the service's load balancer for the media server's address
//! and the join data ([`auth::Refresh::issue`]). A phone is never the host,
//! so the host's half is not here.
//!
//! Every request claims one Chrome ([`identity`]). Nothing here logs, and no
//! error or `Debug` text names the portal, the conference, a token, the join
//! data, the signalling URL or the guest hash: causes are masked
//! ([`withhold::mask_text`]) and no answer body reaches one.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod auth;
pub mod guest;
pub mod identity;
mod page;
pub mod room;
mod slb;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
pub mod withhold;

pub use auth::{AuthError, Credentials, Refresh};
