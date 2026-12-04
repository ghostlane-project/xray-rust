// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The signalling URL a service that has no config.js hands out with its
//! credentials (Kontur Talk): the engine's `checkSignalURL`, `target()` and
//! the credentials `New` reads (`internal/engine/jitsi/jitsi.go`,
//! `reissue.go`).
//!
//! The URL carries the guest's session token in its query
//! ([`SIGNAL_TOKEN_PARAM`]), so it is a secret as much as the room: it is
//! held in [`Zeroizing`] strings and no error, `Debug` text or log line of
//! this crate holds its value.
//!
//! Memory: each value is one string the caller made (the credentials' own
//! bound, 512 bytes of token in a URL of a few hundred); nothing here grows.

use zeroize::Zeroizing;

/// The signalling URL's query parameter that holds the guest's token. A
/// token is never shown: the name is here for what must find it (a
/// redaction, a test).
pub const SIGNAL_TOKEN_PARAM: &str = "sessionToken";

/// What a refused signalling URL says (`ErrSignalURL`). It never holds the
/// value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("jitsi signalling URL refused")]
pub struct SignalError;

/// What the engine's `New` reads from credentials: the web host, the MUC
/// room, the signalling URL (empty for a plain session) and the frame kind
/// (`seq1` or empty). Zeroed when dropped.
pub struct Credentials {
    /// The web host (`URL`).
    pub host: Zeroizing<String>,
    /// The room (`Extra["room"]`).
    pub room: Zeroizing<String>,
    /// The signalling URL (`Extra["signal"]`), empty for a plain session.
    pub signal: Zeroizing<String>,
    /// The frame kind (`Extra["frame"]`).
    pub frame: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field(
                "signal",
                &if self.signal.is_empty() {
                    "none"
                } else {
                    "set"
                },
            )
            .field("frame", &self.frame)
            .finish_non_exhaustive()
    }
}

/// The host, room and signalling URL a join uses (`target()`): the one
/// reader of the three while a refresh may replace them. Zeroed when
/// dropped; `Debug` shows only whether a signalling URL is set.
#[derive(Clone)]
pub struct Target {
    /// The web host.
    pub host: Zeroizing<String>,
    /// The room.
    pub room: Zeroizing<String>,
    /// The signalling URL; `None` for a plain session.
    pub signal: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field(
                "signal",
                &if self.signal.is_some() { "set" } else { "none" },
            )
            .finish_non_exhaustive()
    }
}

impl Target {
    /// The target a join configuration names.
    #[must_use]
    pub fn of(join: &crate::join::JoinConfig) -> Self {
        Self {
            host: Zeroizing::new(join.host.clone()),
            room: Zeroizing::new(join.room.clone()),
            signal: join.signal.clone().map(Zeroizing::new),
        }
    }

    /// Puts the target into `join`, which keeps its nick, budget and seams.
    pub fn apply(&self, join: &mut crate::join::JoinConfig) {
        join.host = (*self.host).clone();
        join.room = (*self.room).clone();
        join.signal = self.signal.as_ref().map(|s| (**s).clone());
        join.quiet = join.signal.is_some();
    }
}

/// Accepts `""` (a plain session) or a `wss://` URL with a host that holds
/// nothing the library's config.js reading could mistake for the end of the
/// string (`checkSignalURL`): the library cuts a line's value at the first
/// `;` or `,`, reads quoted literals and drops a `//` comment outside them,
/// and reads line by line. Quotes, backslash, angle brackets, blanks,
/// semicolons, commas and control bytes are refused, so the URL can never
/// leave the quotes it is written in.
///
/// # Errors
/// [`SignalError`], whose text holds no part of the URL.
pub fn check_signal_url(url: &str) -> Result<(), SignalError> {
    if url.is_empty() {
        return Ok(());
    }
    if url
        .chars()
        .any(|c| c < '\u{20}' || c == '\u{7f}' || "'\"\\<>;, ".contains(c))
    {
        return Err(SignalError);
    }
    let Some(rest) = url.strip_prefix("wss://") else {
        return Err(SignalError);
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    if host.is_empty() {
        return Err(SignalError);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go's table: what could take a URL out of its quotes in the
    /// synthesised config.js, and what is no `wss` URL with a host.
    #[test]
    fn a_signal_url_that_could_leave_its_quotes_is_refused() {
        for bad in [
            "wss://acme.ktalk.ru/x?a=1';config.hosts.domain='evil",
            "wss://acme.ktalk.ru/x?a=\"1",
            "wss://acme.ktalk.ru/x\\y",
            "wss://acme.ktalk.ru/x\n?a=1",
            "wss://acme.ktalk.ru/x ?a=1",
            "wss://acme.ktalk.ru/<x>",
            "wss://acme.ktalk.ru/x?a=1;b",
            "wss://acme.ktalk.ru/x?a=1,b",
            "wss://acme.ktalk.ru/x\u{7f}",
            "ws://acme.ktalk.ru/x",
            "https://acme.ktalk.ru/x",
            "wss://",
            "wss:///x?a=1",
            "acme.ktalk.ru",
        ] {
            let e = check_signal_url(bad).expect_err(bad);
            assert_eq!(e.to_string(), "jitsi signalling URL refused");
        }
        assert_eq!(check_signal_url(""), Ok(()), "a plain session has none");
    }

    #[test]
    fn the_credentials_signal_url_is_accepted() {
        let cases = olc_interop::load_engine("ktalk/credentials.json");
        let cases = cases.as_array().unwrap();
        assert_eq!(cases.len(), 2, "both tokens");
        for case in cases {
            let signal = case["extra"]["signal"].as_str().unwrap();
            assert!(signal.contains(SIGNAL_TOKEN_PARAM));
            assert_eq!(check_signal_url(signal), Ok(()));
        }
    }

    #[test]
    fn debug_shows_no_value() {
        let c = Credentials {
            host: Zeroizing::new("acme.ktalk.ru".into()),
            room: Zeroizing::new("abcdefghijkl_0123".into()),
            signal: Zeroizing::new(
                "wss://acme.ktalk.ru/x?sessionToken=tok-0123456789abcdef".into(),
            ),
            frame: "seq1".into(),
        };
        let shown = format!("{c:?}");
        assert!(
            shown.contains("signal: \"set\"") && shown.contains("seq1"),
            "{shown}"
        );
        for secret in ["acme", "abcdefghijkl", "tok-0123"] {
            assert!(!shown.contains(secret), "{shown}");
        }
        let t = Target {
            host: c.host.clone(),
            room: c.room.clone(),
            signal: None,
        };
        let shown = format!("{t:?}");
        assert!(shown.contains("none") && !shown.contains("acme"), "{shown}");
    }
}
