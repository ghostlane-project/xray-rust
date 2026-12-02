// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

//! The web client's identity (`internal/auth/dion/identity.go`), as measured
//! live: every DION call and the WebSocket dial carry it. The phone claims
//! Chrome on Windows, on every OS.

/// The web origin (`webOrigin`).
pub const WEB_ORIGIN: &str = "https://dion.vc";

/// The API's base (`apiBase`).
pub const API_BASE: &str = "https://api.dion.vc";

/// The `User-Agent` (`userAgent`).
pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36";

/// The identity headers, in Go's order (`identity`).
pub const IDENTITY: [(&str, &str); 18] = [
    ("User-Agent", USER_AGENT),
    ("Accept", "*/*"),
    ("Accept-Language", "en"),
    ("Origin", WEB_ORIGIN),
    ("Referer", "https://dion.vc/"),
    ("Sec-Fetch-Dest", "empty"),
    ("Sec-Fetch-Mode", "cors"),
    ("Sec-Fetch-Site", "same-site"),
    ("d-platform", "web"),
    ("d-browser-type", "Chrome"),
    ("d-browser-version", "147.0.0.0"),
    ("d-device-type", "pc"),
    ("d-device-brand", "Dell"),
    ("d-device-model", "PC"),
    ("d-os", "Windows"),
    ("d-os-version", "10"),
    ("d-screen-width", "1920"),
    ("d-screen-height", "1080"),
];

/// The identity and a fresh `X-Request-ID` (`Headers`).
#[must_use]
pub fn headers() -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = IDENTITY
        .iter()
        .map(|&(name, value)| (name, value.to_owned()))
        .collect();
    out.push(("X-Request-ID", request_id()));
    out
}

/// A fresh version-4 uuid, lower case, for `X-Request-ID` (`RequestID`).
#[must_use]
pub fn request_id() -> String {
    uuid::Uuid::new_v4().hyphenated().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::is_uuid4;

    #[test]
    fn the_headers_are_the_identity_and_a_request_id() {
        let list = headers();
        assert_eq!(list.len(), IDENTITY.len() + 1);
        for (got, want) in list.iter().zip(IDENTITY) {
            assert_eq!((got.0, got.1.as_str()), want);
        }
        let (name, id) = list.last().unwrap();
        assert_eq!(*name, "X-Request-ID");
        assert!(is_uuid4(id), "{id}");
        assert_ne!(request_id(), request_id());
    }

    #[test]
    fn the_identity_claims_chrome_on_windows() {
        let find = |n: &str| IDENTITY.iter().find(|(k, _)| *k == n).unwrap().1;
        assert_eq!(find("d-browser-type"), "Chrome");
        assert_eq!(find("d-os"), "Windows");
        assert_eq!(find("Origin"), WEB_ORIGIN);
        assert_eq!(find("Referer"), format!("{WEB_ORIGIN}/"));
        assert!(USER_AGENT.contains("Chrome/147.0.0.0"));
    }
}
