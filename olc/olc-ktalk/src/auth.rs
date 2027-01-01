// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The guest's way into a Talk room (`internal/auth/ktalk/ktalk.go`,
//! `Provider.Issue`): `GET /api/context`, `POST /api/authorize/session`
//! and `GET /api/rooms/<room>` on one cookie jar, a new one for every
//! [`issue`]. The credentials feed the Jitsi engine: the space's host, the
//! session token, the conference id (the MUC room) and the whole signalling
//! URL.
//!
//! Every request goes through `olc_net::fetch`, whose TLS the app shapes as
//! the browser's hello. A redirect is answered, never followed. No error of
//! this module holds the space, the room, the conference, the token or a
//! URL: a transport error drops the URL, the host, its label and the room
//! are withheld from every cause as Go's `withhold` does, and an answer's
//! body never reaches an error.
//!
//! | request           | needs of the one before  |
//! |-------------------|--------------------------|
//! | context           | nothing                  |
//! | authorize/session | the context's cookies    |
//! | `rooms/<room>`    | the session's token      |
//!
//! All go to one host, over one connection ([`olc_net::session`]).
//!
//! Memory: one request at a time on that connection; an answer is
//! read up to [`BODY_LIMIT`] (1 MiB) and zeroed once decoded; the jar holds
//! the cookies of three answers, bounded by their heads (16 KiB over
//! HTTP/1.1, 256 KiB over h2); what is kept is the four strings of
//! [`Credentials`], each cut by the shapes below (token 512 bytes) or by the
//! answer's size.

use std::fmt;
use std::time::Duration;

use olc_net::cookies;
use olc_net::http::{HttpError, HttpRequest};
use olc_net::session::{Options, Session};
use olc_net::stream;
use rand::Rng;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::api::{classify, Call, Class, BODY_LIMIT};
use crate::identity;
use crate::link::{parse_link, DOMAIN_SUFFIX};

/// The signalling WebSocket's path (`signalPath`).
pub const SIGNAL_PATH: &str = "/jitsi/xmpp-websocket";

/// The frame format of a Talk session (`FrameSequenced`).
pub const FRAME: &str = "seq1";

/// The display name of a guest that has none (`defaultNick`).
pub const DEFAULT_NAME: &str = "Guest";

/// The longest display name, in characters (`maxNameRunes`).
pub const MAX_NAME_CHARS: usize = 64;

/// The length of the anonymous secret (`secretLen`).
pub const SECRET_LEN: usize = 15;

/// One issue, its three calls and their dials, at most this long. Go bounds
/// a refresh so (Ruling 6).
pub const ISSUE_TIMEOUT: Duration = Duration::from_secs(15);

const SECRET_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const SPACE_MASK: &str = "<space>";
const ROOM_MASK: &str = "<room>";
const PATH_CONTEXT: &str = "/api/context";
const PATH_SESSION: &str = "/api/authorize/session";
const PATH_ROOMS: &str = "/api/rooms/";

/// What [`issue`] hands out (`auth.Credentials`). Zeroed when dropped; the
/// `Debug` text names the fields and shows no value.
pub struct Credentials {
    /// The space's host, `<space>.ktalk.ru`.
    pub host: Zeroizing<String>,
    /// The guest's session token.
    pub token: Zeroizing<String>,
    /// The Jitsi conference id, the MUC room.
    pub conference: Zeroizing<String>,
    /// The whole signalling URL, token included.
    pub signal: Zeroizing<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("host", &"<hidden>")
            .field("token", &"<hidden>")
            .field("conference", &"<hidden>")
            .field("signal", &"<hidden>")
            .finish()
    }
}

/// Why a guest was not issued. The texts are Go's; a cause holds none of the
/// space, the room or an answer's body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// `auth.ErrRoomIDRequired`: the link is empty.
    #[error("room ID required")]
    RoomRequired,
    /// `ErrInvalidRoomURL`.
    #[error("ktalk: invalid room link (expected https://<space>.ktalk.ru/<room>)")]
    InvalidRoomUrl,
    /// `ErrGuestsRefused`: a 4xx on the session call or the room lookup, or
    /// a room with `allowAnonymous` false.
    #[error("ktalk: guests refused: {0}")]
    GuestsRefused(String),
    /// `ErrSpaceUnknown`: a 3xx or 4xx on the context call.
    #[error("ktalk: space unknown: {0}")]
    SpaceUnknown(String),
    /// `ErrUnreachable`: a transport error, a 5xx, or a 200 that is not the
    /// JSON the call expects.
    #[error("ktalk: service unreachable: {0}")]
    Unreachable(String),
}

impl AuthError {
    fn of(class: Class, cause: String) -> Self {
        match class {
            Class::GuestsRefused => Self::GuestsRefused(cause),
            Class::SpaceUnknown => Self::SpaceUnknown(cause),
            Class::Unreachable => Self::Unreachable(cause),
        }
    }

    /// The error with its cause run through `f`.
    fn map_cause(self, f: impl Fn(&str) -> String) -> Self {
        match self {
            Self::GuestsRefused(c) => Self::GuestsRefused(f(&c)),
            Self::SpaceUnknown(c) => Self::SpaceUnknown(f(&c)),
            Self::Unreachable(c) => Self::Unreachable(f(&c)),
            other => other,
        }
    }
}

/// `withhold`'s `strings.NewReplacer(host, "<space>", ToUpper(host), "<space>",
/// label, "<space>", room, "<room>")`: at each position the first pair that
/// matches wins. `extra` (the test base's authority) is masked last.
fn withhold_text(text: &str, host: &str, room: &str, extra: Option<&str>) -> String {
    let label = host.strip_suffix(DOMAIN_SUFFIX).unwrap_or(host);
    let upper = host.to_uppercase();
    let mut pairs: Vec<(&str, &str)> = vec![
        (host, SPACE_MASK),
        (&upper, SPACE_MASK),
        (label, SPACE_MASK),
        (room, ROOM_MASK),
    ];
    if let Some(e) = extra {
        pairs.push((e, SPACE_MASK));
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    'scan: while i < text.len() {
        for (old, new) in &pairs {
            if !old.is_empty() && text[i..].starts_with(old) {
                out.push_str(new);
                i += old.len();
                continue 'scan;
            }
        }
        let c = text[i..].chars().next().unwrap_or('\0');
        out.push(c);
        i += c.len_utf8().max(1);
    }
    out
}

/// The display name: [`DEFAULT_NAME`] when empty, cut to [`MAX_NAME_CHARS`]
/// characters (`guestName`).
#[must_use]
pub fn guest_name(name: &str) -> String {
    if name.is_empty() {
        DEFAULT_NAME.to_owned()
    } else {
        name.chars().take(MAX_NAME_CHARS).collect()
    }
}

/// A fresh anonymous secret, [`SECRET_LEN`] characters of `[A-Za-z0-9]`
/// from the system's randomness (`newSecret`).
#[must_use]
pub fn secret() -> String {
    let mut rng = rand::rngs::OsRng;
    (0..SECRET_LEN)
        .map(|_| char::from(SECRET_ALPHABET[rng.gen_range(0..SECRET_ALPHABET.len())]))
        .collect()
}

/// `tokenRE`, `^[A-Za-z0-9._~+/=-]{8,512}$`.
#[must_use]
pub fn token_shape_ok(t: &str) -> bool {
    (8..=512).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~+/=-".contains(&b))
}

/// Go's `url.QueryEscape`: unreserved bytes as they are, a space as `+`,
/// the rest as upper-case `%XX`.
fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(b));
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Go's `json.Marshal` of the session call's map: keys sorted, `<`, `>`, `&`
/// and U+2028/2029 as `\u` escapes.
fn session_body(name: &str, secret: &str) -> String {
    #[derive(serde::Serialize)]
    struct Body<'a> {
        #[serde(rename = "anonymousSecret")]
        anonymous_secret: &'a str,
        #[serde(rename = "consentOnCreate")]
        consent_on_create: bool,
        name: &'a str,
    }
    let json = serde_json::to_string(&Body {
        anonymous_secret: secret,
        consent_on_create: true,
        name,
    })
    .unwrap_or_default();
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

/// `json.Decoder.Decode` into a struct: the first value only, `null` the
/// zero value; the cause names the kind of the fault, never the reply.
fn decode<T: for<'de> Deserialize<'de> + Default>(body: &[u8]) -> Result<T, AuthError> {
    use serde_json::error::Category;
    let mut de = serde_json::Deserializer::from_slice(body);
    match Option::<T>::deserialize(&mut de) {
        Ok(v) => Ok(v.unwrap_or_default()),
        Err(e) => Err(AuthError::Unreachable(format!(
            "decode answer: {}",
            match e.classify() {
                Category::Eof if body.iter().all(u8::is_ascii_whitespace) => "EOF",
                Category::Eof => "unexpected EOF",
                Category::Syntax => "invalid JSON",
                Category::Data => "unexpected JSON value",
                Category::Io => "read error",
            }
        ))),
    }
}

#[derive(Deserialize, Default)]
struct SessionAnswer {
    token: Option<String>,
}

#[derive(Deserialize, Default)]
struct RoomAnswer {
    #[serde(rename = "allowAnonymous")]
    allow_anonymous: Option<bool>,
    #[serde(rename = "conferenceId")]
    conference_id: Option<String>,
}

/// The three calls' shared state: where they go, the origin they claim and
/// the cookie jar of this issue (`caller`).
struct Caller {
    /// Scheme and host the requests go to.
    base: String,
    /// `https://<host>` of the link, what the browser would say.
    origin: String,
    /// `name=value` pairs, newest answer last, a name once.
    jar: Vec<String>,
    http: Session,
}

impl Caller {
    fn remember(&mut self, headers: &[(String, String)]) {
        for pair in cookies::from_set_cookie(headers) {
            let name = pair.split('=').next().unwrap_or("").to_owned();
            match self
                .jar
                .iter()
                .position(|p| p.split('=').next() == Some(name.as_str()))
            {
                Some(i) => self.jar[i] = pair,
                None => self.jar.push(pair),
            }
        }
    }

    /// One request; the answer's body on a 200 (`do`). A redirect is an
    /// answer, never followed; no answer body reaches an error.
    async fn send(
        &mut self,
        which: Call,
        method: &'static str,
        path: &str,
        authz: Option<&str>,
        body: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>, AuthError> {
        let unreachable = |cause: String| AuthError::Unreachable(format!("{method}: {cause}"));
        let target = stream::parse_url(&format!("{}{path}", self.base))
            .map_err(|_| unreachable("the API's URL does not parse".to_owned()))?;
        let mut headers = identity::headers(&self.origin, body.is_some());
        if !self.jar.is_empty() {
            headers.push(("Cookie", cookies::header(&self.jar)));
        }
        if let Some(a) = authz {
            headers.push(("Authorization", a.to_owned()));
        }
        let pairs: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let req = HttpRequest {
            method,
            host: &target.authority,
            path: &target.path,
            headers: &pairs,
            body: body.unwrap_or("").as_bytes(),
            max_body: BODY_LIMIT,
            timeout: ISSUE_TIMEOUT,
        };
        // The session call makes a guest: never sent twice.
        let how = match which {
            Call::Context => Options::new("ktalk context"),
            Call::Session => Options::new("ktalk session").once(),
            Call::Room => Options::new("ktalk room"),
        };
        let resp = self
            .http
            .fetch(&target, &req, how)
            .await
            .map_err(|e| match e {
                HttpError::Timeout => unreachable("context deadline exceeded".to_owned()),
                e => unreachable(e.to_string()),
            })?;
        self.remember(&resp.headers);
        let body = Zeroizing::new(resp.body);
        if resp.status != 200 {
            return Err(AuthError::of(
                classify(which, resp.status),
                format!("unexpected status {}", resp.status),
            ));
        }
        Ok(body)
    }
}

/// The scheme and host of `base`, up to its path.
fn authority_of(base: &str) -> &str {
    let rest = base.split_once("://").map_or(base, |(_, r)| r);
    rest.split('/').next().unwrap_or(rest)
}

/// The three calls for a parsed link, as `Provider.guest` runs them.
async fn guest(
    host: &str,
    room: &str,
    name: &str,
    api_base: Option<&str>,
) -> Result<Credentials, AuthError> {
    let mut c = Caller {
        base: api_base.map_or_else(
            || format!("https://{host}"),
            |b| b.trim_end_matches('/').to_owned(),
        ),
        origin: format!("https://{host}"),
        jar: Vec::new(),
        http: Session::new(),
    };
    c.send(Call::Context, "GET", PATH_CONTEXT, None, None)
        .await?;
    let body = session_body(&guest_name(name), &secret());
    let answer = c
        .send(Call::Session, "POST", PATH_SESSION, None, Some(&body))
        .await?;
    let sess: SessionAnswer = decode(&answer)?;
    let token = Zeroizing::new(sess.token.unwrap_or_default());
    if token.is_empty() {
        return Err(AuthError::Unreachable(
            "session: answer lacks what the call needs".to_owned(),
        ));
    }
    if !token_shape_ok(&token) {
        return Err(AuthError::Unreachable(
            "session: session token has an unexpected shape".to_owned(),
        ));
    }
    // The room's alphabet (`link`) is unreserved in a path: nothing to escape.
    let answer = c
        .send(
            Call::Room,
            "GET",
            &format!("{PATH_ROOMS}{room}"),
            Some(&format!("Session {}", &*token)),
            None,
        )
        .await?;
    let info: RoomAnswer = decode(&answer)?;
    if info.allow_anonymous == Some(false) {
        return Err(AuthError::GuestsRefused(
            "room does not allow anonymous guests".to_owned(),
        ));
    }
    let conference = Zeroizing::new(info.conference_id.unwrap_or_default());
    if conference.is_empty() {
        return Err(AuthError::Unreachable(
            "room: answer lacks what the call needs".to_owned(),
        ));
    }
    let signal = format!(
        "wss://{host}{SIGNAL_PATH}?sessionToken={}",
        query_escape(&token)
    );
    Ok(Credentials {
        host: Zeroizing::new(host.to_owned()),
        token,
        conference,
        signal: Zeroizing::new(signal),
    })
}

/// A guest for the room `link` names, named `name` ([`DEFAULT_NAME`] when
/// empty): the context call, the session call and the room lookup. Every
/// call makes a new guest on a new cookie jar. `api_base` (tests only)
/// replaces the scheme and host of the three calls, never the signalling
/// URL. The whole issue, dials included, ends within [`ISSUE_TIMEOUT`].
///
/// # Errors
/// [`AuthError::RoomRequired`] or [`AuthError::InvalidRoomUrl`] for a link
/// that is not a room's; the calls' own, withheld, otherwise.
pub async fn issue(
    link: &str,
    name: &str,
    api_base: Option<&str>,
) -> Result<Credentials, AuthError> {
    let (host, room) = parse_link(link)?;
    issue_parsed(&host, &room, name, api_base).await
}

async fn issue_parsed(
    host: &str,
    room: &str,
    name: &str,
    api_base: Option<&str>,
) -> Result<Credentials, AuthError> {
    let extra = api_base.map(authority_of);
    let bounded = tokio::time::timeout(ISSUE_TIMEOUT, guest(host, room, name, api_base)).await;
    bounded
        .unwrap_or_else(|_| {
            Err(AuthError::Unreachable(
                "context deadline exceeded".to_owned(),
            ))
        })
        .map_err(|e| e.map_cause(|c| withhold_text(c, host, room, extra)))
}

/// Makes a guest again and again for one room: what the rejoin supervisor
/// calls when a call ended. It holds the link's host and room, zeroed with
/// it, and shows nothing in `Debug`.
pub struct Refresh {
    host: Zeroizing<String>,
    room: Zeroizing<String>,
    name: String,
    api_base: Option<String>,
}

impl fmt::Debug for Refresh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Refresh").finish_non_exhaustive()
    }
}

impl Refresh {
    /// A refresh for `link`, which must read as a room's ([`parse_link`]).
    ///
    /// # Errors
    /// What [`parse_link`] refuses, up front.
    pub fn new(link: &str, name: &str, api_base: Option<&str>) -> Result<Self, AuthError> {
        let (host, room) = parse_link(link)?;
        Ok(Self {
            host: Zeroizing::new(host),
            room: Zeroizing::new(room),
            name: name.to_owned(),
            api_base: api_base.map(str::to_owned),
        })
    }

    /// A new guest in the room ([`issue`]).
    ///
    /// # Errors
    /// The calls' own.
    pub async fn issue(&self) -> Result<Credentials, AuthError> {
        issue_parsed(&self.host, &self.room, &self.name, self.api_base.as_deref()).await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testing::{bounded, closed_port, Fake, Reply, Stub};
    use crate::vectors::{CONFERENCE, LINK, ROOM, TOKEN};

    fn text_of(e: &AuthError) -> [String; 2] {
        [e.to_string(), format!("{e:?}")]
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed() {
        let other = Stub::start(|_| Reply::new(200, "{}")).await;
        let location = format!("{}/", other.base);
        let fake = Stub::start(move |_| Reply::new(302, "").header("Location", &location)).await;
        let err = bounded(issue(LINK, "n", Some(&fake.base)))
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::SpaceUnknown(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "ktalk: space unknown: unexpected status 302"
        );
        assert_eq!(fake.seen().len(), 1);
        assert!(other.seen().is_empty(), "the other stub saw a request");
    }

    #[tokio::test]
    async fn nothing_of_the_link_is_in_any_error() {
        let echo = format!("acme {ROOM} {TOKEN} acme.ktalk.ru");
        let json = format!(r#"{{"errorMessage":"{echo}"}}"#);
        let mut errors = Vec::new();
        // Every class, on every call that can give it.
        for (call, status) in [(0, 404), (0, 500), (1, 403), (1, 500), (2, 404), (2, 429)] {
            let fake = Fake::start().await;
            fake.set(call, status, &json);
            errors.push(
                bounded(issue(LINK, "n", Some(&fake.base())))
                    .await
                    .unwrap_err(),
            );
        }
        // A 200 with a body that echoes the link: a decode fault, a bad
        // token, a refused room, a room without a conference.
        for (call, body) in [
            (1, format!(r#"{{"token":"{echo}"}}"#)),
            (1, format!("<{echo}>")),
            (
                2,
                format!(r#"{{"allowAnonymous":false,"conferenceId":"{echo}"}}"#),
            ),
            (2, format!(r#"{{"allowAnonymous":true,"x":"{echo}"}}"#)),
            (2, format!("<{echo}>")),
        ] {
            let fake = Fake::start().await;
            fake.set(call, 200, &body);
            errors.push(
                bounded(issue(LINK, "n", Some(&fake.base())))
                    .await
                    .unwrap_err(),
            );
        }
        // A transport error.
        let base = format!("http://127.0.0.1:{}", closed_port().await);
        errors.push(bounded(issue(LINK, "n", Some(&base))).await.unwrap_err());
        assert!(errors
            .iter()
            .any(|e| matches!(e, AuthError::GuestsRefused(_))));
        assert!(errors
            .iter()
            .any(|e| matches!(e, AuthError::SpaceUnknown(_))));
        assert!(errors
            .iter()
            .any(|e| matches!(e, AuthError::Unreachable(_))));
        for e in &errors {
            for text in text_of(e) {
                for secret in ["acme", ROOM, TOKEN, "127.0.0.1"] {
                    assert!(!text.contains(secret), "{text}");
                }
            }
        }
    }

    #[tokio::test]
    async fn withhold_masks_the_host_its_label_and_the_room() {
        let t = withhold_text(
            "dial acme.ktalk.ru ACME.KTALK.RU acme /abcdefghijkl x",
            "acme.ktalk.ru",
            "abcdefghijkl",
            None,
        );
        assert_eq!(t, "dial <space> <space> <space> /<room> x");
        // The first pair that matches wins at a position, as Go's replacer.
        assert_eq!(
            withhold_text("acme.ktalk.ru:443", "acme.ktalk.ru", "r", None),
            "<space>:443"
        );
    }

    #[tokio::test]
    async fn debug_shows_no_value() {
        let fake = Fake::start().await;
        let creds = bounded(issue(LINK, "n", Some(&fake.base()))).await.unwrap();
        let text = format!("{creds:?}");
        for secret in ["acme", ROOM, TOKEN, CONFERENCE, "sessionToken"] {
            assert!(!text.contains(secret), "{text}");
        }
        for field in ["host", "token", "conference", "signal"] {
            assert!(text.contains(field), "{text}");
        }
        let refresh = Refresh::new(LINK, "n", Some(&fake.base())).unwrap();
        let text = format!("{refresh:?}");
        for secret in ["acme", ROOM, "127.0.0.1"] {
            assert!(!text.contains(secret), "{text}");
        }
    }

    #[tokio::test]
    async fn each_issue_is_three_calls_on_a_new_jar() {
        let fake = Fake::start().await;
        let refresh = Refresh::new(LINK, "n", Some(&fake.base())).unwrap();
        bounded(refresh.issue()).await.unwrap();
        bounded(refresh.issue()).await.unwrap();
        let seen = fake.stub.seen();
        assert_eq!(seen.len(), 6);
        let paths: Vec<&str> = seen.iter().map(|s| s.target.as_str()).collect();
        let room = format!("/api/rooms/{ROOM}");
        assert_eq!(
            paths,
            [
                "/api/context",
                "/api/authorize/session",
                room.as_str(),
                "/api/context",
                "/api/authorize/session",
                room.as_str()
            ]
        );
        let secrets: Vec<String> = [&seen[1], &seen[4]]
            .iter()
            .map(|s| {
                let v: serde_json::Value = serde_json::from_slice(&s.body).unwrap();
                v["anonymousSecret"].as_str().unwrap().to_owned()
            })
            .collect();
        assert_ne!(secrets[0], secrets[1]);
        assert_eq!(seen[0].header("Cookie"), None);
        assert_eq!(seen[1].header("Cookie"), Some("sid=1"));
        assert_eq!(seen[2].header("Cookie"), Some("sid=1"));
        assert_eq!(
            seen[3].header("Cookie"),
            None,
            "the second issue's jar is new"
        );
        assert_eq!(seen[4].header("Cookie"), Some("sid=2"));
        assert_eq!(
            seen[2].header("Authorization"),
            Some(&*format!("Session {TOKEN}"))
        );
        assert_eq!(seen[1].header("Authorization"), None);
    }

    /// One sign-in against a service 50 ms a round trip away: one
    /// connection for the three calls.
    #[tokio::test]
    async fn a_sign_in_keeps_its_connections() {
        let rtt = std::time::Duration::from_millis(50);
        let trips = olc_net::testfront::fewest_trips(5, || async {
            let fake = Fake::start().await;
            let front = olc_net::testfront::Front::start(&fake.base(), rtt).await;
            let began = std::time::Instant::now();
            bounded(issue(LINK, "n", Some(&front.base))).await.unwrap();
            let trips = began.elapsed().as_millis() / rtt.as_millis();
            eprintln!("ktalk sign-in: {trips} round trips");
            assert_eq!((front.connections(), front.requests()), (1, 3));
            trips
        })
        .await;
        assert!((4..=5).contains(&trips), "{trips}");
    }

    #[tokio::test]
    async fn a_body_past_the_limit_is_unreachable() {
        for call in [0, 1, 2] {
            let fake = Fake::start().await;
            fake.set(call, 200, &" ".repeat(BODY_LIMIT + 1));
            let err = bounded(issue(LINK, "n", Some(&fake.base())))
                .await
                .unwrap_err();
            assert!(matches!(err, AuthError::Unreachable(_)), "{call}: {err:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_whole_issue_is_cut_at_fifteen_seconds() {
        let stub = Stub::start(|seen| {
            if seen.target == "/api/authorize/session" {
                Reply::hang()
            } else {
                Reply::new(200, "{}")
            }
        })
        .await;
        let begun = tokio::time::Instant::now();
        let err = issue(LINK, "n", Some(&stub.base)).await.unwrap_err();
        let took = begun.elapsed();
        assert!(matches!(err, AuthError::Unreachable(_)), "{err:?}");
        assert!(
            err.to_string().ends_with("context deadline exceeded"),
            "{err}"
        );
        assert!(
            took >= ISSUE_TIMEOUT && took < ISSUE_TIMEOUT + Duration::from_secs(1),
            "{took:?}"
        );
    }

    #[test]
    fn the_name_secret_and_token_shapes() {
        assert_eq!(guest_name(""), "Guest");
        assert_eq!(guest_name("n"), "n");
        assert_eq!(guest_name(&"é".repeat(70)).chars().count(), MAX_NAME_CHARS);
        let s = secret();
        assert_eq!(s.len(), SECRET_LEN);
        assert!(s.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert_ne!(secret(), secret());
        assert!(token_shape_ok("aaaaaaaa") && !token_shape_ok("aaaaaaa"));
        assert!(token_shape_ok(&"a".repeat(512)) && !token_shape_ok(&"a".repeat(513)));
        assert!(!token_shape_ok("a b a b a b"));
        assert_eq!(query_escape("tok+/=0 ~"), "tok%2B%2F%3D0+~");
    }

    #[test]
    fn the_session_body_is_gos_marshal() {
        assert_eq!(
            session_body("a<b>&\u{2028}", "S"),
            "{\"anonymousSecret\":\"S\",\"consentOnCreate\":true,\"name\":\"a\\u003cb\\u003e\\u0026\\u2028\"}"
        );
    }
}
