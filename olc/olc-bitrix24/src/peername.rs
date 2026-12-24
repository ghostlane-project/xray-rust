// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The alias the upper layer and the logs know a member by (`peername.go`).
//! The service's ids are account ids, so none of them is shown; both ends
//! compute the same alias, so the id the server welcomes a client with is the
//! one the client sees.

use std::fmt::Write;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

const PREFIX: &str = "bx";
/// Bytes of the MAC shown.
const BYTES: usize = 8;

/// The alias of the member `sid` of `room`.
pub(crate) fn peer_name(room: &str, sid: &str) -> String {
    let mut out = String::from(PREFIX);
    // HMAC takes a key of any length.
    if let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(room.as_bytes()) {
        mac.update(sid.as_bytes());
        for b in mac.finalize().into_bytes().iter().take(BYTES) {
            let _ = write!(out, "{b:02x}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Go engine's alias, computed apart (HMAC-SHA256 of the sid keyed by
    /// the room id).
    #[test]
    fn the_alias_is_the_engines() {
        let room = "acme.bitrix24.ru/abcd1234";
        assert_eq!(peer_name(room, "PA_7700770"), "bx66a1d33900bcc6b2");
        assert_eq!(peer_name(room, "PA_7700771"), "bx6fa3bb43046c9ef0");
    }
}
