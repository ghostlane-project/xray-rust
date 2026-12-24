// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), its LiveKit JSON client.

//! The signalling socket (`signal.go`): the address, the upgrade and its
//! refusals. The web client's upgrade carries no credential; the address
//! holds the join data.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use olc_net::form::query_escape;
use olc_net::net::{Known, Route};
use olc_net::stream::{self, BoxStream, Offer};
use olc_net::ws::{self, WsError};

use crate::auth::HANDSHAKE_WAIT;
use crate::identity;

/// `dialTimeout`.
pub(crate) const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
/// `writeTimeout`.
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
/// `closeFrameWait`.
pub(crate) const CLOSE_FRAME_WAIT: Duration = Duration::from_millis(300);
/// The largest signalling frame read (`readLimit`), 8 MiB; the buffer grows
/// to what a message needs.
pub(crate) const READ_LIMIT: usize = 8 << 20;
/// `defaultPingEvery`.
const DEFAULT_PING_EVERY: Duration = Duration::from_secs(5);

pub(crate) type Reader = ws::Reader<BoxStream>;
pub(crate) type Writer = ws::Writer<BoxStream>;

/// Why the socket did not open. A cause is not masked: the caller takes the
/// conference out of it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DialError {
    /// Not a plain `wss` address.
    MediaUrl,
    /// The upgrade was answered 404: the room in the join data is gone.
    RoomNotFound,
    Failed(String),
}

/// The signalling address, its query in the order the web client sends it.
pub(crate) fn signal_url(media_url: &str, room_data: &str) -> Result<String, DialError> {
    let plain = media_url
        .strip_prefix("wss://")
        .is_some_and(|rest| !rest.starts_with(['/', ':']) && !rest.is_empty())
        && !media_url.contains('?');
    if !plain {
        return Err(DialError::MediaUrl);
    }
    Ok(with_query(media_url, room_data))
}

/// `base` with the web client's query, whatever the address.
pub(crate) fn with_query(base: &str, room_data: &str) -> String {
    format!(
        "{base}?auto_subscribe=1&sdk=js&version=1.6.7&protocol=8&roomData={}\
         &clientVersion=1.0.0&clientPlatform=web",
        query_escape(room_data)
    )
}

/// The longest silence taken from a join before the link is held dead.
pub(crate) const MAX_SILENCE: Duration = Duration::from_secs(4 * 3600);

/// The longest interval between pings taken from a join.
const MAX_PING_EVERY: Duration = Duration::from_secs(3600);

/// The interval between pings, the join's (seconds) or the default.
pub(crate) fn ping_every(join_secs: u64) -> Duration {
    if join_secs > 0 {
        Duration::from_secs(join_secs).min(MAX_PING_EVERY)
    } else {
        DEFAULT_PING_EVERY
    }
}

/// Dials the signalling socket from a protected socket. `origin` is the
/// portal's; `Accept-Language`, `Cache-Control` and `Pragma` are the
/// handshake's own.
pub(crate) async fn dial(
    url: &str,
    origin: &str,
    known: &Known,
) -> Result<(Reader, Writer), DialError> {
    // The parse error quotes the URL, which holds the join data.
    let target = stream::parse_url(url).map_err(|_| DialError::MediaUrl)?;
    let failed = |why: String| DialError::Failed(why);
    let dialling = Mutex::new(None);
    let route = Route {
        known: Some(known),
        dialling: Some(&dialling),
        handshake: Some(HANDSHAKE_WAIT),
        answer: None,
    };
    let connect = async {
        let stream = stream::dial_route(&target, Offer::WebSocket, &route)
            .await
            .map_err(|e| failed(e.to_string()))?
            .stream;
        let request = ws::Request {
            host: &target.authority,
            path: &target.path,
            headers: &[("User-Agent", identity::USER_AGENT), ("Origin", origin)],
            read_limit: READ_LIMIT,
            timeout: DIAL_TIMEOUT,
        };
        ws::handshake(stream, &request).await.map_err(|e| match e {
            // The status line's code alone: the reason is the server's text.
            WsError::Handshake(why) => match why.strip_prefix("unexpected status: ") {
                Some(line) => match line.split_whitespace().nth(1) {
                    Some("404") => DialError::RoomNotFound,
                    code => failed(format!(
                        "status {}",
                        code.and_then(|c| c.parse::<u16>().ok()).unwrap_or(0)
                    )),
                },
                None => failed(format!("handshake failed: {why}")),
            },
            e => failed(e.to_string()),
        })
    };
    let got = tokio::time::timeout(DIAL_TIMEOUT, connect).await;
    if let Some(ip) = *dialling.lock().unwrap_or_else(PoisonError::into_inner) {
        match &got {
            Ok(Ok(_)) => known.good(&stream::host_port(&target), ip),
            Err(_) => known.stalled(&stream::host_port(&target), ip),
            Ok(Err(_)) => {}
        }
    }
    got.map_err(|_| failed("i/o timeout".into()))?
}

#[cfg(test)]
mod tests {
    //! `signal_test.go` and `codec_test.go`'s address.

    use super::*;
    use crate::fakesfu::{self, FakeSfu};

    const ROOM_DATA: &str = "cm9vbS1kYXRhLWV4YW1wbGU";

    #[test]
    fn the_signal_url_is_built_in_the_reference_order() {
        let url = "wss://media.example.test/rtc";
        assert_eq!(
            signal_url(url, ROOM_DATA).unwrap(),
            "wss://media.example.test/rtc?auto_subscribe=1&sdk=js&version=1.6.7&protocol=8\
             &roomData=cm9vbS1kYXRhLWV4YW1wbGU&clientVersion=1.0.0&clientPlatform=web"
        );
        for bad in [
            "https://media.example.test/rtc",
            "wss://media.example.test/rtc?x=1",
            "wss://",
            "wss:///rtc",
        ] {
            assert_eq!(
                signal_url(bad, ROOM_DATA),
                Err(DialError::MediaUrl),
                "{bad}"
            );
        }
    }

    #[test]
    fn pings_go_at_the_joins_interval() {
        assert_eq!(ping_every(0), Duration::from_secs(5));
        assert_eq!(ping_every(1), Duration::from_secs(1));
    }

    #[tokio::test]
    async fn the_upgrade_carries_the_browser_and_nothing_else() {
        let fake = FakeSfu::start().await;
        let url = signal_url(&fake.url(), &fakesfu::room_data("7700771", "a")).unwrap();
        let _socket = dial(&url, "https://acme.bitrix24.ru", &Known::default())
            .await
            .unwrap();
        let (target, headers) = fake.upgrade_seen().await;
        let header = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(header("User-Agent"), Some(identity::USER_AGENT));
        assert_eq!(header("Origin"), Some("https://acme.bitrix24.ru"));
        assert_eq!(header("Accept-Language"), Some(identity::ACCEPT_LANGUAGE));
        assert_eq!(header("Cache-Control"), Some("no-cache"));
        assert_eq!(header("Pragma"), Some("no-cache"));
        assert_eq!(header("Authorization"), None);
        assert_eq!(header("Cookie"), None);
        assert_eq!(
            target.split_once('?'),
            url.split_once('?').map(|(_, q)| ("/rtc", q))
        );
    }

    #[tokio::test]
    async fn room_not_found_at_the_upgrade_is_its_own_error() {
        for (status, gone) in [(404, true), (403, false)] {
            let fake = FakeSfu::start().await;
            fake.refuse_upgrades(1, status);
            let url = signal_url(&fake.url(), ROOM_DATA).unwrap();
            let got = dial(&url, "https://acme.bitrix24.ru", &Known::default())
                .await
                .map(|_| ());
            let want = if gone {
                DialError::RoomNotFound
            } else {
                DialError::Failed("status 403".into())
            };
            assert_eq!(got, Err(want), "{status}");
        }
    }
}

#[cfg(test)]
mod ping_tests {
    use super::*;

    /// The join names the interval: a huge one must not overflow the clock.
    #[test]
    fn a_huge_ping_interval_is_clamped() {
        for secs in [u64::MAX, i64::MAX as u64 + 1, 1 << 40] {
            assert_eq!(ping_every(secs), MAX_PING_EVERY);
        }
        assert!(MAX_SILENCE >= MAX_PING_EVERY);
        assert_eq!(ping_every(10), Duration::from_secs(10));
        assert_eq!(ping_every(0), DEFAULT_PING_EVERY);
    }
}
