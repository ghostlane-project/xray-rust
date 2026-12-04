// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The browser identity of the three guest calls (`internal/auth/ktalk/identity.go`,
//! `browserHeaders`): the string the Jitsi library sends on its own
//! WebSocket, so one browser is seen on every connection of a join.

/// The `User-Agent` (`UserAgent`).
pub const USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0";

/// The `Accept` of every call (`acceptAny`).
pub const ACCEPT: &str = "application/json, text/plain, */*";

/// The `Accept-Language` (`AcceptLanguage`).
pub const ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";

/// The identity headers in Go's order (`browserHeaders`): `origin` is
/// `https://<host>` of the link; `json_body` adds `Content-Type` for the
/// call that sends a JSON body. At most nine entries.
#[must_use]
pub fn headers(origin: &str, json_body: bool) -> Vec<(&'static str, String)> {
    let mut out = vec![
        ("User-Agent", USER_AGENT.to_owned()),
        ("Accept", ACCEPT.to_owned()),
        ("Accept-Language", ACCEPT_LANGUAGE.to_owned()),
        ("Origin", origin.to_owned()),
        ("Referer", format!("{origin}/")),
        ("Sec-Fetch-Dest", "empty".to_owned()),
        ("Sec-Fetch-Mode", "cors".to_owned()),
        ("Sec-Fetch-Site", "same-origin".to_owned()),
    ];
    if json_body {
        out.push(("Content-Type", "application/json".to_owned()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_headers_are_gos_in_gos_order() {
        let names: Vec<&str> = headers("https://acme.ktalk.ru", false)
            .iter()
            .map(|h| h.0)
            .collect();
        assert_eq!(
            names,
            [
                "User-Agent",
                "Accept",
                "Accept-Language",
                "Origin",
                "Referer",
                "Sec-Fetch-Dest",
                "Sec-Fetch-Mode",
                "Sec-Fetch-Site"
            ]
        );
        let with = headers("https://acme.ktalk.ru", true);
        assert_eq!(with.len(), 9);
        assert_eq!(with[8], ("Content-Type", "application/json".to_owned()));
        assert_eq!(with[4].1, "https://acme.ktalk.ru/");
    }
}
