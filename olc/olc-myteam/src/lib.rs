// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The VK Teams (Myteam) carrier: VK Teams calls ride the same okcalls
//! backend as VK Calls (`calls.okcdn.ru`'s fb.do API and
//! `videowebrtc.okcdn.ru`'s signalling WS), so this crate is the VK Calls
//! carrier's session machinery under the Myteam wire profile and the Myteam
//! guest auth frontend.
//!
//! [`auth`] walks a guest from a join link to the signalling endpoint in
//! six steps the Myteam frontend asks: the guest identity (`rapi/auth/guest`),
//! the ICQ/BOS session (`wim/aim/startSession`), the okcalls token
//! (`rapi/okcalls/getAuthToken`), the link's info (`rapi/okcalls/callLinkInfo`,
//! whose 40003 a self-created link draws from a non-creator guest and is not
//! fatal), the SDK's anonymous login and the join by link; [`signaling`] is
//! that endpoint's WebSocket, with the Myteam query profile (`clientType`
//! `VK_TEAMS`, `version` 6, capabilities `253F`, the identity
//! `externalUserId`, and a `change-media-settings` blob with no animoji
//! flag, an enabled one being refused with `chgMs.prohibited`); [`recruit`]
//! the wait for SERVER topology with the guests
//! that end it; [`negotiate`] and [`answer`] are the offer as our stack is
//! given it and the answer the SFU accepts; [`session`] is one attempt's peer
//! connection, answered through both; [`control`] is the producer command
//! channel; [`engine`] is the session over all of them, the video transport's
//! engine.
//!
//! The crate is self-contained on purpose and leaves `olc-vkcalls` untouched:
//! the one door into that crate's session, `Signaling::dial`, sets the VK
//! profile's query constants (`clientType=VK`, `version=5`,
//! `capabilities=2F7F`) and reads the identity from `userId` inside the
//! crate, with no seam to give it the Myteam profile from outside; threading
//! one through would touch `signaling`, `session`, `engine` and `recruit`
//! there. Copying the machinery and editing the profile and the frontend is
//! the smaller change, and it keeps the two carriers independent.
//!
//! The generated wire vectors leg is deferred: the Go engine has no Myteam
//! provider yet, so this crate carries no `vectors` module (the other video
//! carriers have one) and the go-overlay gate legs wait for that provider.
//! Until then the tests stand on synthetic values alone.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod answer;
pub mod auth;
pub mod control;
pub mod engine;
mod gourl;
pub mod negotiate;
pub mod recruit;
pub mod session;
pub mod signaling;

#[cfg(test)]
mod testing;
