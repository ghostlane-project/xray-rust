// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from the olcRTC engine (internal/auth/telemost, internal/auth/http.go).

//! The room's connection data (`internal/auth/telemost`): one `GET` that
//! says where the SFU is and who the guest is there. The request is the Go
//! engine's, head and query.
//!
//! No error holds the room link, the URL or anything of the reply.
//!
//! | request    | needs of the one before |
//! |------------|-------------------------|
//! | connection | nothing: it is the one  |
//!
//! Memory: one request on a connection of its own; the reply is
//! read up to [`BODY_LIMIT`] and zeroed once decoded.

use std::fmt;
use std::time::Duration;

use olc_net::http::HttpRequest;
use olc_net::session::{Options, Session};
use olc_net::stream;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::MAX_FIELD;

/// The service's API (`defaultAPIURL`).
pub const API_BASE: &str = "https://cloud-api.yandex.ru/telemost_front/v2/telemost";
/// What a bare room id is made a link with.
pub const ROOM_PREFIX: &str = "https://telemost.yandex.ru/j/";
/// The web client's origin.
pub const ORIGIN: &str = "https://telemost.yandex.ru";
/// The `User-Agent` of every request and of the hello.
pub const USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64; rv:149.0) Gecko/20100101 Firefox/149.0";
/// `X-Telemost-Client-Version`.
pub const CLIENT_VERSION: &str = "187.1.0";
/// The longest room link sent; a longer one names no room.
pub const MAX_ROOM: usize = 2048;
/// The longest reply read. Go reads up to 8 MiB.
pub const BODY_LIMIT: usize = 256 * 1024;
/// The whole call, dial and reply.
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// The most a [`Credentials`] holds: four fields of the reply and the link.
pub const CREDENTIALS_HELD: usize = 4 * MAX_FIELD + ROOM_PREFIX.len() + MAX_ROOM;

/// Where the guest joins: the SFU's socket and the three words of the hello.
/// Zeroed when dropped; the `Debug` text shows none of it.
#[derive(Clone, Default)]
pub struct Credentials {
    /// `client_configuration.media_server_url`.
    pub url: Zeroizing<String>,
    /// `peer_id`.
    pub peer_id: Zeroizing<String>,
    /// `room_id`.
    pub room_id: Zeroizing<String>,
    /// `credentials`.
    pub credentials: Zeroizing<String>,
    /// The room's link: the telemetry's `Referer`.
    pub room_url: Zeroizing<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials { .. }")
    }
}

/// Why there are no connection data.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// No room was named.
    #[error("room ID required")]
    RoomRequired,
    /// The service refused: its status. The body is left out.
    #[error("status: api error: status {0}")]
    Api(u16),
    /// The request did not go through.
    #[error("do request: {0}")]
    Transport(String),
    /// The reply is not what the call needs.
    #[error("decode response: {0}")]
    Decode(&'static str),
}

/// The room as a link: a bare id is put after [`ROOM_PREFIX`].
///
/// # Errors
/// An empty room, or one longer than [`MAX_ROOM`].
pub fn room_link(room: &str) -> Result<Zeroizing<String>, AuthError> {
    if room.is_empty() || room.len() > MAX_ROOM {
        return Err(AuthError::RoomRequired);
    }
    Ok(Zeroizing::new(if room.starts_with("https://") {
        room.to_owned()
    } else {
        format!("{ROOM_PREFIX}{room}")
    }))
}

/// Go's `url.QueryEscape`.
fn query_escape(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len() * 3);
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(b));
            }
            b' ' => out.push('+'),
            _ => {
                out.push('%');
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 15)]));
            }
        }
    }
    out
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Reply {
    room_id: String,
    peer_id: String,
    credentials: String,
    client_configuration: ClientConfiguration,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ClientConfiguration {
    media_server_url: String,
}

/// Asks the service at `base` ([`API_BASE`]) for the connection data of
/// `room`, under the name `name`.
///
/// # Errors
/// [`AuthError`].
pub async fn issue(base: &str, room: &str, name: &str) -> Result<Credentials, AuthError> {
    let link = room_link(room)?;
    let url = Zeroizing::new(format!(
        "{base}/conferences/{}/connection?display_name={}&next_gen_media_platform_allowed=true&waiting_room_supported=true",
        query_escape(&link),
        query_escape(name),
    ));
    // The URL holds the room link: its errors are not passed on.
    let target = stream::parse_url(&url)
        .map_err(|_| AuthError::Transport("the API's URL does not parse".into()))?;
    let instance = uuid::Uuid::new_v4().to_string();
    let idempotency = uuid::Uuid::new_v4().to_string();
    let referer = format!("{ORIGIN}/");
    let headers = [
        ("User-Agent", USER_AGENT),
        ("Accept", "*/*"),
        ("Client-Instance-Id", instance.as_str()),
        ("Content-Type", "application/json"),
        ("Idempotency-Key", idempotency.as_str()),
        ("Origin", ORIGIN),
        ("Referer", referer.as_str()),
        ("X-Telemost-Client-Version", CLIENT_VERSION),
    ];
    let request = HttpRequest {
        method: "GET",
        host: &target.authority,
        path: &target.path,
        headers: &headers,
        body: &[],
        max_body: BODY_LIMIT,
        timeout: HTTP_TIMEOUT,
    };
    // The call makes a guest: never sent twice.
    let how = Options::new("telemost connection").retried().once();
    let response = Session::new()
        .fetch(&target, &request, how)
        .await
        .map_err(|e| AuthError::Transport(e.to_string()))?;
    let body = Zeroizing::new(response.body);
    if response.status != 200 {
        return Err(AuthError::Api(response.status));
    }
    decode(&body, link)
}

fn decode(body: &[u8], room_url: Zeroizing<String>) -> Result<Credentials, AuthError> {
    let reply: Reply = serde_json::from_slice(body).map_err(|_| AuthError::Decode("not JSON"))?;
    let credentials = Credentials {
        url: Zeroizing::new(reply.client_configuration.media_server_url),
        peer_id: Zeroizing::new(reply.peer_id),
        room_id: Zeroizing::new(reply.room_id),
        credentials: Zeroizing::new(reply.credentials),
        room_url,
    };
    let fields = [
        &credentials.url,
        &credentials.peer_id,
        &credentials.room_id,
        &credentials.credentials,
    ];
    if fields.iter().any(|f| f.len() > MAX_FIELD) {
        return Err(AuthError::Decode("a field is too long"));
    }
    Ok(credentials)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// One request answered with `status` and `body`: the request's head.
    async fn serve(status: u16, body: &str) -> (String, tokio::task::JoinHandle<String>) {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/v2", ln.local_addr().unwrap());
        let reply = format!(
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let head = tokio::spawn(async move {
            let (mut s, _) = ln.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            s.write_all(reply.as_bytes()).await.unwrap();
            String::from_utf8(head).unwrap()
        });
        (base, head)
    }

    const REPLY: &str = r#"{"room_id":"made-up-room","peer_id":"made-up-peer",
        "credentials":"made-up-words","client_configuration":
        {"media_server_url":"wss://sfu.example.com/join","other":1},"more":true}"#;

    #[tokio::test]
    async fn the_request_is_the_engines() {
        let (base, head) = serve(200, REPLY).await;
        let got = issue(&base, "12 34", "A Name").await.unwrap();
        assert_eq!(got.url.as_str(), "wss://sfu.example.com/join");
        assert_eq!(got.peer_id.as_str(), "made-up-peer");
        assert_eq!(got.room_id.as_str(), "made-up-room");
        assert_eq!(got.credentials.as_str(), "made-up-words");
        assert_eq!(got.room_url.as_str(), "https://telemost.yandex.ru/j/12 34");
        let head = head.await.unwrap();
        let mut lines = head.split("\r\n");
        assert_eq!(
            lines.next().unwrap(),
            "GET /v2/conferences/https%3A%2F%2Ftelemost.yandex.ru%2Fj%2F12+34/connection\
             ?display_name=A+Name&next_gen_media_platform_allowed=true&waiting_room_supported=true HTTP/1.1"
        );
        for want in [
            "User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:149.0) Gecko/20100101 Firefox/149.0",
            "Accept: */*",
            "Content-Type: application/json",
            "Origin: https://telemost.yandex.ru",
            "Referer: https://telemost.yandex.ru/",
            "X-Telemost-Client-Version: 187.1.0",
        ] {
            assert!(head.contains(&format!("\r\n{want}\r\n")), "{want}: {head}");
        }
        for name in ["Client-Instance-Id", "Idempotency-Key"] {
            let value = head
                .split("\r\n")
                .find_map(|l| l.strip_prefix(&format!("{name}: ")))
                .unwrap();
            assert!(uuid::Uuid::parse_str(value).is_ok(), "{name}");
        }
    }

    #[test]
    fn a_link_is_kept_and_a_bare_id_made_one() {
        assert_eq!(
            room_link("https://telemost.yandex.ru/j/1")
                .unwrap()
                .as_str(),
            "https://telemost.yandex.ru/j/1"
        );
        assert_eq!(
            room_link("1").unwrap().as_str(),
            "https://telemost.yandex.ru/j/1"
        );
        assert_eq!(room_link(""), Err(AuthError::RoomRequired));
        assert_eq!(
            room_link(&"1".repeat(MAX_ROOM + 1)),
            Err(AuthError::RoomRequired)
        );
    }

    /// One sign-in against a service 50 ms a round trip away: one request,
    /// as before.
    #[tokio::test]
    async fn a_sign_in_keeps_its_connections() {
        let rtt = Duration::from_millis(50);
        let trips = olc_net::testfront::fewest_trips(3, || async {
            let (base, _head) = serve(200, REPLY).await;
            let (upstream, path) = base.rsplit_once('/').unwrap();
            let front = olc_net::testfront::Front::start(upstream, rtt).await;
            let base = format!("{}/{path}", front.base);
            let began = std::time::Instant::now();
            issue(&base, "12 34", "A Name").await.unwrap();
            let trips = began.elapsed().as_millis() / rtt.as_millis();
            eprintln!("telemost sign-in: {trips} round trips");
            assert_eq!((front.connections(), front.requests()), (1, 1));
            trips
        })
        .await;
        assert!((2..=3).contains(&trips), "{trips}");
    }

    #[tokio::test]
    async fn a_refusal_names_its_status_and_nothing_of_the_room() {
        let (base, _head) = serve(404, r#"{"error":"no such room made-up-secret"}"#).await;
        let err = issue(&base, "made-up-secret", "n").await.unwrap_err();
        assert_eq!(err.to_string(), "status: api error: status 404");
    }

    #[test]
    fn a_reply_is_bounded_and_its_fault_named_without_it() {
        let link = || Zeroizing::new(String::new());
        assert_eq!(
            decode(b"made-up-secret", link()).unwrap_err().to_string(),
            "decode response: not JSON"
        );
        let long = format!(r#"{{"peer_id":"{}"}}"#, "p".repeat(MAX_FIELD + 1));
        assert_eq!(
            decode(long.as_bytes(), link()).unwrap_err(),
            AuthError::Decode("a field is too long")
        );
        assert_eq!(
            format!("{:?}", decode(REPLY.as_bytes(), link()).unwrap()),
            "Credentials { .. }"
        );
    }
}
