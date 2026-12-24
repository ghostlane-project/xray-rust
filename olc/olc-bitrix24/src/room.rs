// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The room link (`room.go`): `[https://]<portal>/[video/]<alias>`; the query
//! and the fragment are dropped.

use std::fmt;
use std::sync::LazyLock;

use regex::Regex;
use zeroize::Zeroizing;

use crate::auth::AuthError;

static PORTAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.bitrix24\.(?:ru|by|kz|com|de|eu|es|fr|it|pl|uk|in|com\.br|com\.tr)$",
    )
    .expect("a literal pattern")
});
static ALIAS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9]{4,32}$").expect("a literal pattern"));

/// One conference: the portal's host and the conference alias. Zeroed when
/// dropped; `Debug` shows neither.
#[derive(Clone, PartialEq, Eq)]
pub struct Room {
    /// The portal's host, lower case.
    pub portal: Zeroizing<String>,
    /// The conference alias.
    pub alias: Zeroizing<String>,
}

impl fmt::Debug for Room {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Room").finish_non_exhaustive()
    }
}

impl Room {
    /// The room id, `<portal>/<alias>`.
    #[must_use]
    pub fn id(&self) -> String {
        format!("{}/{}", *self.portal, *self.alias)
    }

    /// The portal's origin.
    #[must_use]
    pub fn origin(&self) -> String {
        format!("https://{}", *self.portal)
    }
}

/// `ParseRoom`. The refusal never quotes the input.
///
/// # Errors
/// [`AuthError::RoomRequired`] for an empty link, [`AuthError::InvalidRoom`]
/// for one that is not a conference's.
pub fn parse_room(raw: &str) -> Result<Room, AuthError> {
    let mut raw = raw.trim();
    if raw.is_empty() {
        return Err(AuthError::RoomRequired);
    }
    // A scheme is what precedes "://" with no '/', '?' or '#' before it: a
    // URL in the query or the fragment is part of the dropped tail.
    if let Some((scheme, rest)) = raw.split_once("://") {
        if !scheme.contains(['/', '?', '#']) {
            if !scheme.eq_ignore_ascii_case("https") {
                return Err(AuthError::InvalidRoom);
            }
            raw = rest;
        }
    }
    // What Go's url.Parse refuses of the parts that are dropped.
    if raw.bytes().any(|b| b.is_ascii_control()) || raw.split_once('#').is_some_and(bad_escape) {
        return Err(AuthError::InvalidRoom);
    }
    let raw = raw.split(['?', '#']).next().unwrap_or("");
    let (host, path) = raw.split_once('/').ok_or(AuthError::InvalidRoom)?;
    let portal = host.to_lowercase();
    let path = path.strip_suffix('/').unwrap_or(path);
    let alias = path.strip_prefix("video/").unwrap_or(path);
    // A user or a port in the host does not pass the portal's shape.
    if !PORTAL.is_match(&portal) || !ALIAS.is_match(alias) {
        return Err(AuthError::InvalidRoom);
    }
    Ok(Room {
        portal: Zeroizing::new(portal),
        alias: Zeroizing::new(alias.to_owned()),
    })
}

/// Whether a fragment holds a `%` that is not an escape.
fn bad_escape((_, fragment): (&str, &str)) -> bool {
    fragment.split('%').skip(1).any(|after| {
        let b = after.as_bytes();
        b.len() < 2 || !b[0].is_ascii_hexdigit() || !b[1].is_ascii_hexdigit()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_room_names_its_id_and_origin_and_debug_hides_it() {
        let r = parse_room("acme.bitrix24.ru/abcd1234").unwrap();
        assert_eq!(r.id(), "acme.bitrix24.ru/abcd1234");
        assert_eq!(r.origin(), "https://acme.bitrix24.ru");
        let text = format!("{r:?}");
        assert!(!text.contains("acme") && !text.contains("abcd"), "{text}");
    }

    #[test]
    fn a_dropped_tail_is_still_checked() {
        for bad in [
            "acme.bitrix24.ru/abcd1234#%zz",
            "acme.bitrix24.ru/abcd1234?\u{1}",
            "acme.bitrix24.ru:/abcd1234",
            "acme.bitrix24.ru/abcd%31234",
        ] {
            assert_eq!(parse_room(bad), Err(AuthError::InvalidRoom), "{bad:?}");
        }
        assert!(parse_room("acme.bitrix24.ru/abcd1234#%41?x=https://y").is_ok());
    }
}
