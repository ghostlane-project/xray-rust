// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! Nothing a Kontur Talk session writes to a log or returns as an error names
//! its space, room, conference or token (`internal/engine/jitsi/withhold.go`).
//!
//! A signal session's host names the space, its room is the conference, and
//! its signalling URL carries the guest's token: all three are secrets, in a
//! public client. [`Withhold`] takes them out of a text, and gives the words
//! a line uses in their place ([`THE_ROOM`], [`THE_SPACE`]). A plain session
//! is the identity: its lines and errors read as they always did.
//!
//! The match is ASCII case-insensitive: a server answers with a room's name
//! lower-cased (Prosody lower-cases a room's JID), so a transport error may
//! quote the room in another case than the session holds it.
//!
//! Memory: the secrets are the target's own values (zeroed on drop), five
//! strings of the credentials' own bounds; a text is copied once per value.

use std::time::Duration;

use zeroize::Zeroizing;

use crate::signal::{Target, SIGNAL_TOKEN_PARAM};

/// Stands for the signalling URL.
pub const WITHHELD_SIGNAL: &str = "<signal>";
/// Stands for the token, raw or query-escaped.
pub const WITHHELD_TOKEN: &str = "<token>";
/// Stands for the conference.
pub const WITHHELD_CONFERENCE: &str = "<conference>";
/// Stands for the host and its first label.
pub const WITHHELD_SPACE: &str = "<space>";
/// Stands for the host and the room of a signal session in a line.
pub const THE_ROOM: &str = "the room";
/// Stands for the host in a line that names a domain.
pub const THE_SPACE: &str = "the space";

/// How long a quiet close waits for the room's leave to be confirmed
/// (`quietLeaveWait`).
pub const QUIET_LEAVE_WAIT: Duration = Duration::from_secs(5);
/// How long a quiet close lets an unconfirmed leave go out before the
/// connection is closed (`quietLeaveGrace`).
pub const QUIET_LEAVE_GRACE: Duration = Duration::from_millis(200);

/// What takes a session's secrets out of a text. Built from the session's
/// [`Target`]; a plain session's is the identity. `Debug` shows only which
/// kind it is.
#[derive(Clone)]
pub struct Withhold {
    signal: bool,
    host: Zeroizing<String>,
    room: Zeroizing<String>,
    url: Zeroizing<String>,
    /// The token as the URL writes it, as it decodes and query-escaped.
    tokens: Vec<Zeroizing<String>>,
}

impl std::fmt::Debug for Withhold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Withhold")
            .field("signal", &self.signal)
            .finish_non_exhaustive()
    }
}

/// `url.QueryEscape`: unreserved bytes stay, a space is `+`, every other
/// byte is `%XX`.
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

/// `url.QueryUnescape`, lenient: a malformed escape is kept as it stands.
fn query_unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len()
                && b[i + 1].is_ascii_hexdigit()
                && b[i + 2].is_ascii_hexdigit() =>
            {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("00");
                out.push(u8::from_str_radix(hex, 16).unwrap_or(b'%'));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `s` with every ASCII-case-insensitive occurrence of `old` replaced; an
/// empty `old` replaces nothing. ASCII lower-casing keeps every byte
/// position, so the match's offsets are `s`'s own.
fn replace_ci(s: &str, old: &str, with: &str) -> String {
    if old.is_empty() {
        return s.to_owned();
    }
    let hay = s.to_ascii_lowercase();
    let needle = old.to_ascii_lowercase();
    let mut out = String::with_capacity(s.len());
    let mut from = 0;
    while let Some(at) = hay[from..].find(&needle) {
        out.push_str(&s[from..from + at]);
        out.push_str(with);
        from += at + needle.len();
    }
    out.push_str(&s[from..]);
    out
}

impl Withhold {
    /// What withholds the secrets of `target`.
    #[must_use]
    pub fn of(target: &Target) -> Self {
        let url = target.signal.as_ref().map(|s| s.as_str()).unwrap_or("");
        let prefix = format!("{SIGNAL_TOKEN_PARAM}=");
        let written = url
            .split_once('?')
            .map(|(_, q)| q.split('#').next().unwrap_or(q))
            .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix(prefix.as_str())))
            .filter(|t| !t.is_empty());
        let mut tokens: Vec<Zeroizing<String>> = Vec::new();
        if let Some(w) = written {
            let decoded = query_unescape(w);
            // The escaped form first: it holds the raw one's characters.
            for t in [query_escape(&decoded), decoded, w.to_owned()] {
                if !t.is_empty() && !tokens.iter().any(|k| **k == t) {
                    tokens.push(Zeroizing::new(t));
                }
            }
        }
        Self {
            signal: target.signal.is_some(),
            host: target.host.clone(),
            room: target.room.clone(),
            url: Zeroizing::new(url.to_owned()),
            tokens,
        }
    }

    /// Whether the session joins through a signalling URL.
    #[must_use]
    pub fn is_signal(&self) -> bool {
        self.signal
    }

    /// `s` with the signalling URL, the token (as it stands and
    /// query-escaped), the conference, the host and the host's first label
    /// taken out; the identity for a plain session. Withholding twice reads
    /// the same.
    #[must_use]
    pub fn text(&self, s: &str) -> String {
        if !self.signal {
            return s.to_owned();
        }
        // The whole URL first: it holds the token, the host and the room.
        let mut out = replace_ci(s, &self.url, WITHHELD_SIGNAL);
        for t in &self.tokens {
            out = replace_ci(&out, t, WITHHELD_TOKEN);
        }
        out = replace_ci(&out, &self.room, WITHHELD_CONFERENCE);
        out = replace_ci(&out, &self.host, WITHHELD_SPACE);
        let label = self.host.split('.').next().unwrap_or("");
        replace_ci(&out, label, WITHHELD_SPACE)
    }

    /// The target of a join as a line shows it: `host/room` as ever for a
    /// plain session, [`THE_ROOM`] for a signal session.
    #[must_use]
    pub fn where_(&self) -> String {
        if self.signal {
            THE_ROOM.to_owned()
        } else {
            format!("{}/{}", *self.host, *self.room)
        }
    }

    /// A host as a line names a domain: itself for a plain session,
    /// [`THE_SPACE`] for a signal session.
    #[must_use]
    pub fn space(&self, host: &str) -> String {
        if self.signal {
            THE_SPACE.to_owned()
        } else {
            host.to_owned()
        }
    }

    /// A bridge URL as a line may show it: the URL for a plain session; only
    /// whether there is one for a signal session, since the URL holds the
    /// space's host.
    #[must_use]
    pub fn colibri(&self, url: &str) -> String {
        if !self.signal {
            url.to_owned()
        } else if url.is_empty() {
            "none".to_owned()
        } else {
            "set".to_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGNAL: &str =
        "wss://acme.ktalk.ru/jitsi/xmpp-websocket?sessionToken=tok-0123456789abcdef";
    const ROOM: &str =
        "abcdefghijkl_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn target(signal: Option<&str>) -> Target {
        Target {
            host: Zeroizing::new("acme.ktalk.ru".into()),
            room: Zeroizing::new(ROOM.into()),
            signal: signal.map(|s| Zeroizing::new(s.into())),
        }
    }

    fn talk() -> Withhold {
        Withhold::of(&target(Some(SIGNAL)))
    }

    /// The signalling URL goes whole, ahead of the token, the host and the
    /// label it holds.
    #[test]
    fn the_signalling_url_is_taken_out_whole() {
        let w = talk();
        assert_eq!(
            w.text(&format!("dial {SIGNAL}&room=x: refused")),
            "dial <signal>&room=x: refused"
        );
    }

    #[test]
    fn the_token_is_taken_out_raw_and_escaped() {
        let t = target(Some("wss://acme.ktalk.ru/x?sessionToken=a%2Fb+c%3D&b=1"));
        let w = Withhold::of(&t);
        // As written, as decoded, as escaped again.
        for shown in ["a%2Fb+c%3D", "a/b c=", "a%2Fb+c%3D"] {
            let out = w.text(&format!("bad {shown} here"));
            assert_eq!(out, "bad <token> here", "{shown}");
        }
        let w = talk();
        assert_eq!(w.text("tok-0123456789abcdef"), "<token>");
        assert_eq!(w.text("TOK-0123456789ABCDEF"), "<token>");
    }

    #[test]
    fn the_conference_goes_in_either_case() {
        let w = talk();
        assert_eq!(w.text(&format!("in {ROOM}!")), "in <conference>!");
        assert_eq!(
            w.text(&format!("in {}!", ROOM.to_ascii_uppercase())),
            "in <conference>!"
        );
    }

    #[test]
    fn the_host_and_its_first_label_go() {
        let w = talk();
        assert_eq!(w.text("dial tcp acme.ktalk.ru:443"), "dial tcp <space>:443");
        assert_eq!(w.text("ACME.KTALK.RU"), "<space>");
        // The label alone, wherever it stands.
        assert_eq!(w.text("the acme space"), "the <space> space");
        assert_eq!(
            w.text("ktalk.ru is not a secret"),
            "ktalk.ru is not a secret"
        );
    }

    #[test]
    fn a_plain_session_is_untouched() {
        let w = Withhold::of(&target(None));
        let s = format!("{SIGNAL} acme.ktalk.ru {ROOM}");
        assert_eq!(w.text(&s), s);
        assert_eq!(w.colibri("wss://jvb.example/x"), "wss://jvb.example/x");
        assert_eq!(w.space("acme.ktalk.ru"), "acme.ktalk.ru");
        assert!(!w.is_signal());
    }

    #[test]
    fn withholding_twice_reads_the_same() {
        let w = talk();
        let once = w.text(&format!(
            "{SIGNAL} {ROOM} acme.ktalk.ru tok-0123456789abcdef"
        ));
        assert_eq!(w.text(&once), once);
        assert!(
            !once.contains("acme") && !once.contains("tok-0123"),
            "{once}"
        );
    }

    #[test]
    fn where_names_the_room_for_a_signal_session() {
        assert_eq!(talk().where_(), "the room");
        assert_eq!(
            Withhold::of(&target(None)).where_(),
            format!("acme.ktalk.ru/{ROOM}")
        );
        assert_eq!(talk().space("acme.ktalk.ru"), "the space");
    }

    #[test]
    fn the_bridge_url_is_said_as_set_or_none() {
        let w = talk();
        assert_eq!(w.colibri("wss://jvb.acme.example/colibri-ws/x"), "set");
        assert_eq!(w.colibri(""), "none");
    }

    #[test]
    fn debug_shows_no_value() {
        let shown = format!("{:?}", talk());
        assert!(shown.contains("signal: true"), "{shown}");
        for secret in ["acme", "abcdefghijkl", "tok-0123"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }

    #[test]
    fn the_numbers_and_words_are_the_engines() {
        let c = olc_interop::load_engine("jitsi/talk_constants.json");
        let ms = |k: &str| u128::from(c[k].as_u64().unwrap());
        assert_eq!(QUIET_LEAVE_WAIT.as_millis(), ms("quiet_leave_wait_ms"));
        assert_eq!(QUIET_LEAVE_GRACE.as_millis(), ms("quiet_leave_grace_ms"));
        assert_eq!(WITHHELD_SIGNAL, c["withheld_signal"]);
        assert_eq!(WITHHELD_TOKEN, c["withheld_token"]);
        assert_eq!(WITHHELD_CONFERENCE, c["withheld_conference"]);
        assert_eq!(WITHHELD_SPACE, c["withheld_space"]);
        assert_eq!(THE_ROOM, c["the_room"]);
        assert_eq!(THE_SPACE, c["the_space"]);
        assert_eq!(SIGNAL_TOKEN_PARAM, c["signal_token_param"]);
    }
}
