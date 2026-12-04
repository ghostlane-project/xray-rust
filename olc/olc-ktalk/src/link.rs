// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The room link (`internal/auth/ktalk/ktalk.go`, `parseLink`): the space's
//! host and the room of `[https://]<label>.ktalk.ru/<room>`.

use crate::auth::AuthError;

/// The only domain a space lives under (`domainSuffix`).
pub const DOMAIN_SUFFIX: &str = ".ktalk.ru";

/// `roomRE`, `^[A-Za-z0-9_-]{3,64}$`.
fn room_ok(room: &str) -> bool {
    (3..=64).contains(&room.len())
        && room
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// `labelRE`, `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`.
fn label_ok(label: &str) -> bool {
    let b = label.as_bytes();
    let edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=63).contains(&b.len())
        && edge(b[0])
        && edge(b[b.len() - 1])
        && b.iter().all(|&c| edge(c) || c == b'-')
}

/// Every `%` is followed by two hex digits (Go's `unescape` fails on
/// anything else).
fn escapes_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.iter().enumerate().all(|(i, &c)| {
        c != b'%'
            || (b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
    })
}

/// The bytes of `s` with its escapes undone; `s` passed [`escapes_ok`].
fn unescape(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let digit = |c: u8| char::from(c).to_digit(16).map_or(0, |d| d as u8);
            out.push(digit(b[i + 1]) << 4 | digit(b[i + 2]));
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// Splits `[https://]<label>.ktalk.ru/<room>` into the host (lower case)
/// and the room, as Go's `parseLink` does.
///
/// A scheme is what precedes `://` with no `/`, `?` or `#` before it, so a
/// URL in the query or the fragment is part of the dropped tail. The rest is
/// read as `url.Parse` reads `https://` + the rest: a control byte, a bad
/// escape in the path or the fragment, a userinfo, a port or an escape in the
/// host make the link invalid; one trailing `/` of the path is dropped.
///
/// # Errors
/// [`AuthError::RoomRequired`] for an empty link, [`AuthError::InvalidRoomUrl`]
/// for anything that is not the form above.
pub fn parse_link(raw: &str) -> Result<(String, String), AuthError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(AuthError::RoomRequired);
    }
    let mut rest = raw;
    if let Some(i) = raw.find("://") {
        if !raw[..i].contains(['/', '?', '#']) {
            if !raw[..i].eq_ignore_ascii_case("https") {
                return Err(AuthError::InvalidRoomUrl);
            }
            rest = &raw[i + 3..];
        }
    }
    if rest.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AuthError::InvalidRoomUrl);
    }
    let (before_fragment, fragment) = match rest.split_once('#') {
        Some((a, f)) => (a, Some(f)),
        None => (rest, None),
    };
    // The query is cut and never read.
    let no_query = before_fragment.split('?').next().unwrap_or("");
    let (authority, path) = no_query
        .find('/')
        .map_or((no_query, ""), |i| (&no_query[..i], &no_query[i..]));
    if authority.contains(['@', ':', '%', '[', ']'])
        || !escapes_ok(path)
        || fragment.is_some_and(|f| !escapes_ok(f))
    {
        return Err(AuthError::InvalidRoomUrl);
    }
    let host = authority.to_lowercase();
    let decoded = unescape(path);
    let decoded = String::from_utf8_lossy(&decoded);
    let room = decoded.strip_suffix('/').unwrap_or(&decoded);
    let room = room.strip_prefix('/').unwrap_or(room);
    match host.strip_suffix(DOMAIN_SUFFIX) {
        Some(label) if label_ok(label) && room_ok(room) => Ok((host.clone(), room.to_owned())),
        _ => Err(AuthError::InvalidRoomUrl),
    }
}
