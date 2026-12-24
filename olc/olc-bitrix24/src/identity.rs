// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The one browser identity of every request (`identity.go`).

/// The browser every call says it is (`UserAgent`).
pub const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// The `Accept-Language` that goes with it.
pub const ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";

/// `BrowserHeaders`: `origin` is the page's origin; `form` is true for a form
/// post.
#[must_use]
pub fn headers(origin: &str, form: bool) -> Vec<(&'static str, String)> {
    let mut out = vec![
        ("User-Agent", USER_AGENT.to_owned()),
        ("Accept", "application/json, text/plain, */*".to_owned()),
        ("Accept-Language", ACCEPT_LANGUAGE.to_owned()),
        ("Origin", origin.to_owned()),
        ("Referer", format!("{origin}/")),
        ("Sec-Fetch-Dest", "empty".to_owned()),
        ("Sec-Fetch-Mode", "cors".to_owned()),
        ("Sec-Fetch-Site", "same-origin".to_owned()),
    ];
    if form {
        out.push((
            "Content-Type",
            "application/x-www-form-urlencoded".to_owned(),
        ));
    }
    out
}
