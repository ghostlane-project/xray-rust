// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

//! The guest's way into a call (`internal/auth/dion`): the room link in
//! every form a user or a list can hold ([`parse_room`]), then two calls to
//! the API, the lookup of the event behind the slug and the registration of
//! an anonymous guest ([`issue`]). Every [`issue`] makes a new guest.
//!
//! Every request claims Chrome ([`crate::identity`]) and goes through
//! `olc_net::fetch`, whose TLS the app shapes as Chrome's hello. No error
//! of this module holds the slug, the event id, the token or a URL: a
//! transport error drops the URL as Go's `redactURL` does, a refusal's body
//! is bounded and has its token-like values removed, and a decode error
//! names the kind of the fault, never the reply.
//!
//! | request     | needs of the one before   |
//! |-------------|---------------------------|
//! | lookup      | nothing                   |
//! | register    | the lookup's event id     |
//! | connect/wss | the guest's token (signal)|
//!
//! All go to one host, over one connection ([`olc_net::session`]), which
//! the credentials carry on to the signalling's call.
//!
//! Memory: one request at a time on that connection. A reply is
//! read up to [`BODY_LIMIT`] and dropped (zeroed) once decoded; what is
//! kept is the four strings of [`Credentials`], at most
//! [`CREDENTIALS_HELD`] bytes in all.

use std::fmt;
use std::time::Duration;

use olc_net::http::HttpRequest;
use olc_net::session::{Options, Session};
use olc_net::stream;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use crate::identity::{self, API_BASE, WEB_ORIGIN};
use crate::{BODY_LIMIT, ERROR_LIMIT};

/// The name of a guest that has none (`defaultName`).
pub const DEFAULT_NAME: &str = "Guest";

/// The lookup's path before the slug (`lookupPath`).
pub(crate) const LOOKUP_PATH: &str = "/conference/v1/events/slug/";

/// The guest registration's path (`registerURL`).
pub(crate) const REGISTER_PATH: &str = "/platform/v1/users/register/guest";

/// The time one call may take, dial and reply together (Go's client
/// timeout, `internal/protect/protect.go:28`).
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest slug [`issue`] sends: 256 bytes. Go has no bound; a room's
/// slug is a dozen characters, so a longer one names no room and the answer
/// is the one the API would give, [`AuthError::RoomGone`], without a
/// request.
pub const MAX_SLUG: usize = 256;

/// The longest event id or token read from a reply: 16 KiB (a JWT is about
/// one). Go has no bound beyond the reply's; a longer one fails the decode.
pub const MAX_FIELD: usize = 16 * 1024;

/// The most bytes a [`Credentials`] holds: the link (origin, `/event/` and
/// the slug), the slug, the event id and the token. The API base is the
/// caller's own string.
pub const CREDENTIALS_HELD: usize =
    WEB_ORIGIN.len() + "/event/".len() + 2 * MAX_SLUG + 2 * MAX_FIELD;

/// What [`issue`] hands out: the join link, the guest's token and the call
/// it joins (`auth.Credentials` and its `Extra`). Zeroed when dropped; the
/// `Debug` text names only the API.
pub struct Credentials {
    /// The call's link, `https://dion.vc/event/<slug>`.
    pub url: Zeroizing<String>,
    /// The guest's access token.
    pub token: Zeroizing<String>,
    /// The event's id.
    pub event_id: Zeroizing<String>,
    /// The room's slug.
    pub slug: Zeroizing<String>,
    /// The API base the guest was made at.
    pub api: String,
    /// The connections of this sign-in, for the signalling's call.
    pub(crate) http: Session,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("api", &self.api)
            .finish_non_exhaustive()
    }
}

/// Why a guest was not issued. The texts are Go's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// `auth.ErrRoomIDRequired`: the room reads as none of the forms.
    #[error("room ID required")]
    RoomRequired,
    /// `ErrRoomGone` at the lookup (404).
    #[error("status 404: dion: room gone")]
    RoomGone,
    /// An answer that is neither a success nor a gone room: `ErrAPI` with
    /// the status and a bounded, redacted body.
    #[error("{0}")]
    Api(String),
    /// The request did not go through; the cause names no URL.
    #[error("do request: {0}")]
    Transport(String),
    /// The reply is not what the call needs.
    #[error("decode response: {0}")]
    Decode(String),
}

/// A bare slug, a `https://dion.vc/event/<slug>` link (a query allowed) or
/// a `dion://<slug>` link: the slug, none for anything else (`ParseRoom`).
/// The link is read as Go's `url.Parse` reads it: its scheme in any case,
/// a userinfo, percent escapes in the path, a fragment, a control byte or
/// a bad escape that makes the whole link none.
#[must_use]
pub fn parse_room(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if !s.contains("://") {
        return slug_of(s.as_bytes());
    }
    let (u, fragment) = match s.split_once('#') {
        Some((u, f)) => (u, Some(f)),
        None => (s, None),
    };
    if u.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let (scheme, rest) = split_scheme(u)?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "dion" && scheme != "https" {
        return None;
    }
    // The query is cut and never read; an opaque form has no host.
    let rest = rest.split('?').next().unwrap_or("");
    if !rest.starts_with('/') {
        return None;
    }
    let (authority, path) = match rest.strip_prefix("//") {
        Some(r) => r.find('/').map_or((r, ""), |i| (&r[..i], &r[i..])),
        None => ("", rest),
    };
    let host = match authority.rfind('@') {
        Some(i) => {
            let userinfo = &authority[..i];
            if !userinfo.bytes().all(userinfo_byte) || !escapes_ok(userinfo) {
                return None;
            }
            &authority[i + 1..]
        }
        None => authority,
    };
    if !escapes_ok(path) || fragment.is_some_and(|f| !escapes_ok(f)) {
        return None;
    }
    if scheme == "dion" {
        return slug_of(host.as_bytes());
    }
    if host != "dion.vc" {
        return None;
    }
    let decoded = unescape(path);
    let rest = decoded.strip_prefix(b"/event/")?;
    slug_of(rest.strip_suffix(b"/").unwrap_or(rest))
}

/// `validSlug`: non-empty, only ASCII letters, digits, `-` and `_`.
fn slug_of(s: &[u8]) -> Option<String> {
    let ok = !s.is_empty()
        && s.iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    // ASCII only, so the bytes are text.
    ok.then(|| String::from_utf8_lossy(s).into_owned())
}

/// `getScheme`: the scheme before the first `:` and what follows it; none
/// when there is no scheme (a character that cannot be in one comes first)
/// or it is empty.
fn split_scheme(u: &str) -> Option<(&str, &str)> {
    for (i, c) in u.bytes().enumerate() {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if i > 0 => {}
            b':' if i > 0 => return Some((&u[..i], &u[i + 1..])),
            _ => return None,
        }
    }
    None
}

/// `validUserinfo`'s alphabet.
fn userinfo_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&b)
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

/// The event behind a slug.
#[derive(Deserialize, Default)]
struct Event {
    #[serde(default, deserialize_with = "bounded")]
    id: Option<Zeroizing<String>>,
}

/// A guest's answer.
#[derive(Deserialize, Default)]
struct Guest {
    #[serde(default, deserialize_with = "bounded")]
    access_token: Option<Zeroizing<String>>,
}

/// A JSON string of at most [`MAX_FIELD`] bytes, or null (a field Go leaves
/// at its zero value). A longer one fails the decode before it is copied.
fn bounded<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Zeroizing<String>>, D::Error> {
    struct Bounded;
    impl Visitor<'_> for Bounded {
        type Value = Option<Zeroizing<String>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a string of at most {MAX_FIELD} bytes or null")
        }

        fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
            if text.len() > MAX_FIELD {
                // The length alone: the text is the secret.
                return Err(E::invalid_length(text.len(), &self));
            }
            Ok(Some(Zeroizing::new(text.to_owned())))
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
    }
    d.deserialize_any(Bounded)
}

/// `json.Decoder.Decode` into a struct: the first value only, `null` the
/// zero value; the error names the kind of the fault, not the reply.
fn decode<T: for<'de> Deserialize<'de> + Default>(body: &[u8]) -> Result<T, AuthError> {
    use serde_json::error::Category;
    let mut de = serde_json::Deserializer::from_slice(body);
    match Option::<T>::deserialize(&mut de) {
        Ok(v) => Ok(v.unwrap_or_default()),
        Err(e) => Err(AuthError::Decode(
            match e.classify() {
                Category::Eof if body.iter().all(u8::is_ascii_whitespace) => "EOF",
                Category::Eof => "unexpected EOF",
                Category::Syntax => "invalid JSON",
                Category::Data => "unexpected JSON value",
                Category::Io => "read error",
            }
            .to_owned(),
        )),
    }
}

/// The request body of the registration, as Go's `json.Marshal` of the map
/// writes it: keys in order, `<`, `>`, `&` and U+2028/2029 as `\u` escapes.
fn register_body(event_id: &str, name: &str) -> String {
    #[derive(Serialize)]
    struct Body<'a> {
        event_id: &'a str,
        name: &'a str,
    }
    let json = serde_json::to_string(&Body { event_id, name }).unwrap_or_default();
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// `protect.StatusError` over `ErrAPI`, and `call`'s `status: ` before it:
/// the body up to [`ERROR_LIMIT`] bytes, trimmed, its token-like values
/// removed.
fn status_error(status: u16, body: &[u8]) -> String {
    let body = &body[..body.len().min(ERROR_LIMIT)];
    let text = redact(String::from_utf8_lossy(body).trim());
    if text.is_empty() {
        format!("status: dion: api error: status {status}")
    } else {
        format!("status: dion: api error: status {status}: {text}")
    }
}

/// RE2's `\s`.
fn is_space(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}

/// `redactSensitive` (`internal/protect/protect.go`): the value after
/// `bearer`, then the value of a `token`-like field, becomes `<redacted>`.
/// Names are matched in ASCII case: Go's `(?i)` also folds U+017F and U+212A
/// into `s` and `k`, which no API reply has.
pub(crate) fn redact(text: &str) -> String {
    redact_fields(&redact_bearer(text))
}

/// `(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+`.
fn redact_bearer(text: &str) -> String {
    let b = text.as_bytes();
    let (mut out, mut last, mut i) = (String::with_capacity(text.len()), 0, 0);
    while i < b.len() {
        if b[i..].len() >= 6 && b[i..i + 6].eq_ignore_ascii_case(b"bearer") {
            let mut j = i + 6;
            let spaces = j;
            while j < b.len() && is_space(b[j]) {
                j += 1;
            }
            let start = j;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b"._~+/=-".contains(&b[j])) {
                j += 1;
            }
            if j > spaces && j > start {
                out.push_str(&text[last..start]);
                out.push_str("<redacted>");
                (last, i) = (j, j);
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&text[last..]);
    out
}

/// The end of a field name at `i`: `access[_-]?token`, `room[_-]?token`,
/// `token` or `credentials`.
fn field_name(b: &[u8], i: usize) -> Option<usize> {
    let at = |word: &[u8], from: usize| {
        b.get(from..from + word.len())
            .is_some_and(|w| w.eq_ignore_ascii_case(word))
    };
    for lead in [&b"access"[..], b"room"] {
        if at(lead, i) {
            let mut j = i + lead.len();
            if matches!(b.get(j), Some(b'_' | b'-')) {
                j += 1;
            }
            if at(b"token", j) {
                return Some(j + 5);
            }
        }
    }
    if at(b"token", i) {
        return Some(i + 5);
    }
    at(b"credentials", i).then_some(i + 11)
}

/// `(?i)((?:access[_-]?token|room[_-]?token|token|credentials)"?\s*[:=]\s*"?)[^",\s}]+`.
fn redact_fields(text: &str) -> String {
    let b = text.as_bytes();
    let (mut out, mut last, mut i) = (String::with_capacity(text.len()), 0, 0);
    while i < b.len() {
        if let Some(mut j) = field_name(b, i) {
            if b.get(j) == Some(&b'"') {
                j += 1;
            }
            while j < b.len() && is_space(b[j]) {
                j += 1;
            }
            if matches!(b.get(j), Some(b':' | b'=')) {
                j += 1;
                while j < b.len() && is_space(b[j]) {
                    j += 1;
                }
                if b.get(j) == Some(&b'"') {
                    j += 1;
                }
                let start = j;
                while j < b.len() && !matches!(b[j], b'"' | b',' | b'}') && !is_space(b[j]) {
                    j += 1;
                }
                if j > start {
                    out.push_str(&text[last..start]);
                    out.push_str("<redacted>");
                    (last, i) = (j, j);
                    continue;
                }
            }
        }
        i += 1;
    }
    out.push_str(&text[last..]);
    out
}

/// One request with the Chrome identity: the reply's body when its status
/// is 200 or 201, [`AuthError::RoomGone`] for a 404 when `gone_on_404`,
/// [`AuthError::Api`] for any other.
async fn call(
    http: &Session,
    api: &str,
    method: &'static str,
    path: &str,
    body: Option<&str>,
    gone_on_404: bool,
) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    // Go's `url.Error.Op`, the method as net/http spells it.
    let op = if method == "GET" { "Get" } else { "Post" };
    let transport = |cause: String| AuthError::Transport(format!("{op}: {cause}"));
    let target = stream::parse_url(&format!("{api}{path}"))
        .map_err(|_| transport("the API's URL does not parse".to_owned()))?;
    let mut headers = identity::headers();
    if body.is_some() {
        headers.push(("Content-Type", "application/json".to_owned()));
    }
    let pairs: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let req = HttpRequest {
        method,
        host: &target.authority,
        path: &target.path,
        headers: &pairs,
        body: body.unwrap_or("").as_bytes(),
        max_body: BODY_LIMIT,
        timeout: HTTP_TIMEOUT,
    };
    // The registration makes a guest: never sent twice.
    let how = if method == "GET" {
        Options::new("dion lookup")
    } else {
        Options::new("dion register").once()
    };
    let resp = http
        .fetch(&target, &req, how)
        .await
        .map_err(|e| transport(e.to_string()))?;
    match resp.status {
        404 if gone_on_404 => Err(AuthError::RoomGone),
        200 | 201 => Ok(Zeroizing::new(resp.body)),
        status => Err(AuthError::Api(status_error(status, &resp.body))),
    }
}

/// Registers a new guest in the room `room` names, at `api` (production's
/// when none) as `name` ([`DEFAULT_NAME`] when empty), and returns its
/// join link and token. Every call makes a new guest.
///
/// # Errors
/// [`AuthError::RoomRequired`] for a room that is none of the forms
/// ([`parse_room`]); the calls' own otherwise.
pub async fn issue(room: &str, name: &str, api: Option<&str>) -> Result<Credentials, AuthError> {
    let slug = parse_room(room).ok_or(AuthError::RoomRequired)?;
    issue_slug(&slug, name, api).await
}

async fn issue_slug(slug: &str, name: &str, api: Option<&str>) -> Result<Credentials, AuthError> {
    if slug.len() > MAX_SLUG {
        return Err(AuthError::RoomGone);
    }
    let api = api.unwrap_or(API_BASE);
    let http = Session::new();
    let path = format!("{LOOKUP_PATH}{slug}");
    let event: Event = decode(&call(&http, api, "GET", &path, None, true).await?)?;
    let event_id = event
        .id
        .filter(|id| !id.is_empty())
        .ok_or_else(|| AuthError::Api("lookup: no event id: dion: api error".to_owned()))?;
    let name = if name.is_empty() { DEFAULT_NAME } else { name };
    let reply = call(
        &http,
        api,
        "POST",
        REGISTER_PATH,
        Some(&register_body(&event_id, name)),
        false,
    )
    .await?;
    let guest: Guest = decode(&reply)?;
    let token = guest
        .access_token
        .filter(|t| !t.is_empty())
        .ok_or_else(|| AuthError::Api("register: no access token: dion: api error".to_owned()))?;
    Ok(Credentials {
        url: Zeroizing::new(format!("{WEB_ORIGIN}/event/{slug}")),
        token,
        event_id,
        slug: Zeroizing::new(slug.to_owned()),
        api: api.to_owned(),
        http,
    })
}

/// Makes a guest again and again for one room: what the rejoin supervisor
/// calls when a call ended. It holds the slug, which is zeroed with it, and
/// shows nothing in `Debug`.
pub struct Refresh {
    slug: Zeroizing<String>,
    name: String,
    api: Option<String>,
}

impl fmt::Debug for Refresh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Refresh").finish_non_exhaustive()
    }
}

impl Refresh {
    /// A refresh for `room`, which must read as one ([`parse_room`]).
    ///
    /// # Errors
    /// [`AuthError::RoomRequired`] when it does not.
    pub fn new(room: &str, name: &str, api: Option<&str>) -> Result<Self, AuthError> {
        Ok(Self {
            slug: Zeroizing::new(parse_room(room).ok_or(AuthError::RoomRequired)?),
            name: name.to_owned(),
            api: api.map(str::to_owned),
        })
    }

    /// A new guest in the room ([`issue`]).
    ///
    /// # Errors
    /// The calls' own.
    pub async fn issue(&self) -> Result<Credentials, AuthError> {
        issue_slug(&self.slug, &self.name, self.api.as_deref()).await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::identity::IDENTITY;
    use crate::testing::{bounded, closed_port, Reply, Stub};

    pub(crate) const SLUG: &str = "abc-def-ghi";
    pub(crate) const LOOKUP_OK: &str = r#"{"id":"ev-0001","slug":"abc-def-ghi"}"#;
    pub(crate) const REGISTER_OK: &str = r#"{"access_token":"tok-1"}"#;

    /// The API's fake: the lookup's and the register's answers, which a
    /// test may change, and every request kept by the stub.
    pub(crate) struct Api {
        pub(crate) stub: Stub,
        replies: Arc<Mutex<[(u16, String); 2]>>,
    }

    impl Api {
        pub(crate) async fn start() -> Self {
            let replies = Arc::new(Mutex::new([
                (200, LOOKUP_OK.to_owned()),
                (201, REGISTER_OK.to_owned()),
            ]));
            let ours = replies.clone();
            let stub = Stub::start(move |seen| {
                let replies = ours.lock().unwrap();
                let [lookup, register] = &*replies;
                let (status, body) = if seen.target.starts_with(LOOKUP_PATH) {
                    lookup
                } else if seen.target == REGISTER_PATH {
                    register
                } else {
                    return Reply::new(418, "");
                };
                Reply::new(*status, body)
            })
            .await;
            Self { stub, replies }
        }

        pub(crate) fn lookup(&self, status: u16, body: &str) {
            self.replies.lock().unwrap()[0] = (status, body.to_owned());
        }

        pub(crate) fn register(&self, status: u16, body: &str) {
            self.replies.lock().unwrap()[1] = (status, body.to_owned());
        }

        pub(crate) async fn issue(&self, room: &str, name: &str) -> Result<Credentials, AuthError> {
            bounded(issue(room, name, Some(&self.stub.base))).await
        }
    }

    #[test]
    fn parse_room_reads_every_link_form() {
        for room in [
            "abc-def-ghi",
            "  abc-def-ghi  ",
            "https://dion.vc/event/abc-def-ghi",
            "https://dion.vc/event/abc-def-ghi?showWeb=true",
            "https://dion.vc/event/abc-def-ghi/",
            "dion://abc-def-ghi",
        ] {
            assert_eq!(parse_room(room).as_deref(), Some(SLUG), "{room:?}");
        }
        for room in [
            "",
            "https://example.com/x",
            "https://example.com/event/abc-def-ghi",
            "http://dion.vc/event/abc-def-ghi",
            "https://DION.vc/event/abc-def-ghi",
            "https://dion.vc/event/",
            "dion://",
            "abc def",
            "abc/def",
        ] {
            assert_eq!(parse_room(room), None, "{room:?}");
        }
    }

    /// One sign-in, the signalling's call included, against a service 50 ms
    /// a round trip away: one connection.
    #[tokio::test]
    async fn a_sign_in_keeps_its_connections() {
        let rtt = std::time::Duration::from_millis(50);
        let trips = olc_net::testfront::fewest_trips(5, || async {
            let api = Api::start().await;
            let front = olc_net::testfront::Front::start(&api.stub.base, rtt).await;
            let began = std::time::Instant::now();
            let guest = bounded(issue(SLUG, "n", Some(&front.base))).await.unwrap();
            // The fake has no signalling: the call is made and refused.
            let _ = bounded(crate::signal::connect_wss(
                &guest.http,
                &guest.api,
                &guest.token,
                "s-0001",
            ))
            .await;
            let trips = began.elapsed().as_millis() / rtt.as_millis();
            eprintln!("dion sign-in: {trips} round trips");
            assert_eq!((front.connections(), front.requests()), (1, 3));
            trips
        })
        .await;
        assert!((4..=5).contains(&trips), "{trips}");
    }

    #[tokio::test]
    async fn issue_registers_a_guest() {
        let api = Api::start().await;
        let creds = api.issue(SLUG, "n").await.unwrap();
        let seen = api.stub.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].method, "GET");
        assert_eq!(seen[0].target, format!("{LOOKUP_PATH}{SLUG}"));
        assert_eq!(seen[1].method, "POST");
        assert_eq!(seen[1].target, REGISTER_PATH);
        assert_eq!(
            String::from_utf8_lossy(&seen[1].body),
            r#"{"event_id":"ev-0001","name":"n"}"#
        );
        assert_eq!(seen[0].header("Content-Type"), None);
        assert_eq!(seen[1].header("Content-Type"), Some("application/json"));
        assert_eq!(*creds.url, "https://dion.vc/event/abc-def-ghi");
        assert_eq!(*creds.token, "tok-1");
        assert_eq!(*creds.event_id, "ev-0001");
        assert_eq!(*creds.slug, SLUG);
        assert_eq!(creds.api, api.stub.base);
    }

    #[tokio::test]
    async fn issue_names_a_nameless_guest_guest() {
        let api = Api::start().await;
        api.issue(SLUG, "").await.unwrap();
        let body = api.stub.seen()[1].body.clone();
        assert_eq!(
            String::from_utf8_lossy(&body),
            r#"{"event_id":"ev-0001","name":"Guest"}"#
        );
    }

    #[test]
    fn a_register_body_is_escaped_as_gos_json_is() {
        let body = register_body("ev", "a<b>&c\u{2028}\u{2029}\"\\");
        let want = [
            r#"{"event_id":"ev","name":"a"#,
            r#"\u003cb\u003e\u0026c\u2028\u2029"#,
            r#"\"\\"}"#,
        ]
        .concat();
        assert_eq!(body, want);
    }

    #[tokio::test]
    async fn issue_room_gone() {
        let api = Api::start().await;
        api.lookup(404, r#"{"code":404}"#);
        let err = api.issue(SLUG, "n").await.unwrap_err();
        assert_eq!(err, AuthError::RoomGone);
        assert_eq!(err.to_string(), "status 404: dion: room gone");
        assert_eq!(api.stub.seen().len(), 1, "no guest is made for a gone room");
    }

    #[tokio::test]
    async fn issue_refused_guest() {
        let api = Api::start().await;
        api.register(401, r#"{"message":"browser not supported"}"#);
        let err = api.issue(SLUG, "n").await.unwrap_err();
        assert!(matches!(err, AuthError::Api(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            r#"status: dion: api error: status 401: {"message":"browser not supported"}"#
        );
        assert!(!err.to_string().contains(SLUG));
    }

    #[tokio::test]
    async fn issue_no_room() {
        let api = Api::start().await;
        let err = api.issue("", "n").await.unwrap_err();
        assert_eq!(err, AuthError::RoomRequired);
        assert_eq!(err.to_string(), "room ID required");
        assert!(api.stub.seen().is_empty());
    }

    #[tokio::test]
    async fn a_slug_no_room_can_have_is_gone_without_a_request() {
        let api = Api::start().await;
        let slug = "a".repeat(MAX_SLUG + 1);
        assert_eq!(
            api.issue(&slug, "n").await.unwrap_err(),
            AuthError::RoomGone
        );
        assert!(api.stub.seen().is_empty());
        api.lookup(404, "{}");
        let edge = api.issue(&"a".repeat(MAX_SLUG), "n").await.unwrap_err();
        assert_eq!(edge, AuthError::RoomGone);
        assert_eq!(api.stub.seen().len(), 1, "the longest slug is asked about");
    }

    #[tokio::test]
    async fn a_transport_error_holds_no_slug() {
        let base = format!("http://127.0.0.1:{}", closed_port().await);
        let err = bounded(issue(SLUG, "n", Some(&base))).await.unwrap_err();
        assert!(matches!(err, AuthError::Transport(_)), "{err:?}");
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(!text.contains(SLUG), "{text}");
            assert!(!text.contains("/events/slug/"), "{text}");
        }
        assert!(err.to_string().starts_with("do request: Get: "), "{err}");
    }

    #[tokio::test]
    async fn every_request_claims_chrome() {
        let api = Api::start().await;
        api.issue(SLUG, "n").await.unwrap();
        api.issue(SLUG, "n").await.unwrap();
        let seen = api.stub.seen();
        assert_eq!(seen.len(), 4);
        let mut ids = Vec::new();
        for request in &seen {
            for (name, value) in IDENTITY {
                assert_eq!(request.header(name), Some(value), "{name}");
            }
            let id = request.header("X-Request-ID").expect("X-Request-ID");
            assert!(is_uuid4(id), "{id}");
            ids.push(id.to_owned());
        }
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 4, "a new id on every request");
    }

    /// `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`.
    pub(crate) fn is_uuid4(id: &str) -> bool {
        let parts: Vec<&str> = id.split('-').collect();
        let lens = [8, 4, 4, 4, 12];
        parts.len() == 5
            && parts.iter().zip(lens).all(|(p, n)| {
                p.len() == n && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
            && parts[2].starts_with('4')
            && matches!(parts[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b')
    }

    #[tokio::test]
    async fn credentials_debug_names_no_secret() {
        let api = Api::start().await;
        let creds = api.issue(SLUG, "n").await.unwrap();
        let text = format!("{creds:?}");
        for secret in [SLUG, "tok-1", "ev-0001"] {
            assert!(!text.contains(secret), "{text}");
        }
        assert!(text.contains(&api.stub.base), "{text}");
    }

    #[tokio::test]
    async fn a_decode_error_holds_no_reply() {
        let api = Api::start().await;
        api.register(201, r#"{"access_token":12345678}"#);
        let err = api.issue(SLUG, "n").await.unwrap_err();
        assert!(matches!(err, AuthError::Decode(_)), "{err:?}");
        assert!(!err.to_string().contains("12345678"), "{err}");
        api.register(201, "");
        let err = api.issue(SLUG, "n").await.unwrap_err();
        assert_eq!(err.to_string(), "decode response: EOF");
    }

    #[tokio::test]
    async fn a_token_over_the_bound_is_no_credential() {
        let api = Api::start().await;
        let long = "t".repeat(MAX_FIELD + 1);
        api.register(201, &format!(r#"{{"access_token":"{long}"}}"#));
        let err = api.issue(SLUG, "n").await.unwrap_err();
        assert!(matches!(err, AuthError::Decode(_)), "{err:?}");
        let edge = "t".repeat(MAX_FIELD);
        api.register(201, &format!(r#"{{"access_token":"{edge}"}}"#));
        assert_eq!(api.issue(SLUG, "n").await.unwrap().token.len(), MAX_FIELD);
    }

    #[test]
    fn redaction_keeps_the_other_words() {
        assert_eq!(redact("nothing to hide"), "nothing to hide");
        assert_eq!(redact("bearer  abc.d~e+f/g=h-i x"), "bearer  <redacted> x");
        assert_eq!(redact("tokens: n"), "tokens: n");
        assert_eq!(redact("token:"), "token:");
        assert_eq!(redact(r#"token":"#), r#"token":"#);
        assert_eq!(redact("TOKEN = \"x\""), "TOKEN = \"<redacted>\"");
    }

    #[tokio::test]
    async fn a_refresh_makes_a_new_guest_each_time() {
        assert_eq!(
            Refresh::new("https://example.com/x", "n", None).unwrap_err(),
            AuthError::RoomRequired
        );
        let api = Api::start().await;
        let refresh = Refresh::new(SLUG, "n", Some(&api.stub.base)).unwrap();
        assert!(!format!("{refresh:?}").contains(SLUG));
        bounded(refresh.issue()).await.unwrap();
        bounded(refresh.issue()).await.unwrap();
        assert_eq!(api.stub.seen().len(), 4);
    }
}
