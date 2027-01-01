// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

//! DION's signalling (`internal/engine/dion/signal.go`, `dion.go`'s
//! `connectWSS`): the call's socket address from the API, then one
//! WebSocket carrying JSON-RPC frames, some of them zipped
//! ([`zip`], [`frames`]).
//!
//! The socket's address holds the call's token: it is in no error, no
//! `Debug` text and no log line. The handshake claims Chrome as every
//! other call does.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use olc_net::http::HttpRequest;
use olc_net::session::{Options, Session};
use olc_net::stream::{self, BoxStream};
use olc_net::ws::{self, Message, Reader, Writer};
use serde::Deserialize;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use self::frames::Event;
use crate::auth::{redact, HTTP_TIMEOUT};
use crate::{identity, Error, Waits, BODY_LIMIT, ERROR_LIMIT, EVENTS_BUFFER};

pub mod frames;
pub mod zip;

/// The path of the call that hands out the socket's address
/// (`wssPath`).
const WSS_PATH: &str = "/conference/v1/connect/wss";

/// The largest signalling frame read: 256 KiB. Ruling: the largest the
/// live service sent in the Task 1 spike was 5484 bytes, a bigger room's
/// speaker list grows with its guests; more than that is not read.
pub const READ_LIMIT: usize = 256 << 10;

/// The most one decoded event holds, in bytes: a frame's size
/// ([`READ_LIMIT`]). A zipped body inflates to at most
/// [`crate::ZIP_LIMIT`], which is the same size; the ICE servers and the
/// speakers list are cut at bounds ([`frames::ICE_SERVERS_MAX`],
/// [`frames::SPEAKERS_MAX`] and the like) that put them far under it. A
/// text event is the frame's own strings.
pub const EVENT_MAX: usize = READ_LIMIT;

const _: () = assert!(crate::ZIP_LIMIT <= EVENT_MAX);

/// What a [`Signal`] holds at most, in bytes: the frame being read and the
/// events waiting for the consumer, each at most [`EVENT_MAX`].
pub const SIGNAL_HELD: usize = (EVENTS_BUFFER + 1) * EVENT_MAX;

/// What a socket that does not know of its own address sends: the
/// version of the socket protocol (`socket_version`).
const SOCKET_VERSION: &str = "socket_version=2.0";

/// `connectWSS`: the address of the call's signalling socket, asked on the
/// sign-in's connections `http`.
///
/// # Errors
/// [`Error::WssRefused`] with Go's text for any status but 200,
/// [`Error::NoSignalUrl`] for an answer without an address,
/// [`Error::Signal`] for a call that did not go through or an answer that
/// is no JSON. No text names the API's URL, the token or the session.
pub async fn connect_wss(
    http: &Session,
    api: &str,
    token: &str,
    session_id: &str,
) -> Result<String, Error> {
    #[derive(serde::Serialize)]
    struct Body<'a> {
        session_id: &'a str,
    }
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Answer {
        url: Option<String>,
    }
    let transport = |cause: String| Error::Signal(format!("dion: connect/wss: Post: {cause}"));
    let target = stream::parse_url(&format!("{api}{WSS_PATH}"))
        .map_err(|_| transport("the API's URL does not parse".to_owned()))?;
    let body = frames::go_json(&Body { session_id });
    let bearer = format!("Bearer {token}");
    let mut headers = identity::headers();
    headers.push(("Content-Type", "application/json".to_owned()));
    headers.push(("Authorization", bearer));
    let pairs: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let req = HttpRequest {
        method: "POST",
        host: &target.authority,
        path: &target.path,
        headers: &pairs,
        body: body.as_bytes(),
        max_body: BODY_LIMIT,
        timeout: HTTP_TIMEOUT,
    };
    let resp = http
        .fetch(&target, &req, Options::new("dion connect"))
        .await
        .map_err(|e| transport(e.to_string()))?;
    if resp.status != 200 {
        let text = &resp.body[..resp.body.len().min(ERROR_LIMIT)];
        let text = redact(String::from_utf8_lossy(text).trim());
        return Err(Error::WssRefused(if text.is_empty() {
            format!(
                "dion: connect/wss: dion: connect/wss refused: status {}",
                resp.status
            )
        } else {
            format!(
                "dion: connect/wss: dion: connect/wss refused: status {}: {text}",
                resp.status
            )
        }));
    }
    let mut de = serde_json::Deserializer::from_slice(&resp.body);
    let answer = Option::<Answer>::deserialize(&mut de).map_err(|e| {
        use serde_json::error::Category;
        Error::Signal(format!(
            "dion: decode connect/wss: {}",
            match e.classify() {
                Category::Eof if resp.body.iter().all(u8::is_ascii_whitespace) => "EOF",
                Category::Eof => "unexpected EOF",
                Category::Syntax => "invalid JSON",
                Category::Data => "unexpected JSON value",
                Category::Io => "read error",
            }
        ))
    })?;
    answer
        .and_then(|a| a.url)
        .filter(|url| !url.is_empty())
        .ok_or(Error::NoSignalUrl)
}

/// The URL with the socket protocol's version added when it names none
/// (`dialSignal`).
fn with_version(url: &str) -> String {
    if url.contains("socket_version=") {
        return url.to_owned();
    }
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}{SOCKET_VERSION}")
}

/// One DION signalling socket.
pub struct Signal {
    /// The write half; none once the socket is closed or a write failed.
    writer: Mutex<Option<Writer<BoxStream>>>,
    /// True once [`Signal::close`] ran.
    shut: AtomicBool,
    /// Wakes what waits on the socket when it is closed locally.
    closed: watch::Sender<bool>,
    waits: Waits,
    reader: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for Signal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signal")
            .field("shut", &self.shut.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

fn dial_error(cause: impl std::fmt::Display) -> Error {
    Error::Signal(format!("dion: signalling dial: {cause}"))
}

impl Signal {
    /// `dialSignal`: opens the socket with the web client's identity and
    /// waits for the connected notice. The events are the frames the call
    /// sends after it; the last is [`Event::Closed`].
    ///
    /// # Errors
    /// [`Error::Signal`] for a dial or handshake that failed, a first
    /// frame that did not come in `waits.connected`, or one that was not
    /// the notice.
    pub async fn dial(url: &str, waits: &Waits) -> Result<(Self, mpsc::Receiver<Event>), Error> {
        let url = zeroize::Zeroizing::new(with_version(url));
        // `parse_url`'s error quotes the URL.
        let target = stream::parse_url(&url)
            .map_err(|_| dial_error("the address names no ws or wss host"))?;
        // The handshake writes its own Accept-Language, Chrome's own on a
        // WebSocket, so the identity's is left out rather than doubled.
        let claimed = identity::headers();
        let pairs: Vec<(&str, &str)> = claimed
            .iter()
            .filter(|(n, _)| !n.eq_ignore_ascii_case("accept-language"))
            .map(|(n, v)| (*n, v.as_str()))
            .collect();
        let handshake = async {
            let socket = stream::dial(&target).await.map_err(dial_error)?;
            let request = ws::Request {
                host: &target.authority,
                path: &target.path,
                headers: &pairs,
                read_limit: READ_LIMIT,
                timeout: waits.handshake,
            };
            ws::handshake(socket, &request).await.map_err(dial_error)
        };
        let (mut reader, writer) = tokio::time::timeout(waits.handshake, handshake)
            .await
            .map_err(|_| dial_error("i/o timeout"))??;
        let notice = |why: String| Error::Signal(format!("dion: no connected notice: {why}"));
        match tokio::time::timeout(waits.connected, reader.next()).await {
            Err(_) => return Err(notice("i/o timeout".to_owned())),
            Ok(Err(e)) => return Err(notice(e.to_string())),
            Ok(Ok(Message::Text(text))) => {
                if !matches!(frames::decode(&text), Ok(Event::Connected)) {
                    return Err(Error::Signal(format!(
                        "dion: first frame was not the connected notice: {}",
                        frames::method(&text)
                    )));
                }
            }
            Ok(Ok(Message::Binary(_))) => {
                return Err(Error::Signal(
                    "dion: first frame was not the connected notice: ".to_owned(),
                ))
            }
        }
        let (events, receiver) = mpsc::channel(EVENTS_BUFFER);
        let (closed, closing) = watch::channel(false);
        let task = tokio::spawn(read_loop(reader, events, closing, waits.read_idle));
        Ok((
            Self {
                writer: Mutex::new(Some(writer)),
                shut: AtomicBool::new(false),
                closed,
                waits: *waits,
                reader: Mutex::new(Some(task)),
            },
            receiver,
        ))
    }

    fn writer(&self) -> Option<Writer<BoxStream>> {
        self.writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Sends one frame as one text message, within `waits.write`. A send
    /// stuck behind a peer that does not read ends when the socket is
    /// closed.
    ///
    /// # Errors
    /// [`Error::Signal`]: the socket is closed, or the write failed or
    /// timed out (the socket takes no more frames after that).
    pub async fn send(&self, frame: &str) -> Result<(), Error> {
        let closed = || Error::Signal("dion: signalling socket closed".to_owned());
        if self.shut.load(Ordering::SeqCst) {
            return Err(closed());
        }
        let writer = self.writer().ok_or_else(closed)?;
        let mut closing = self.closed.subscribe();
        let sent = tokio::select! {
            r = tokio::time::timeout(self.waits.write, writer.send_text(frame)) => r,
            _ = closing.wait_for(|c| *c) => return Err(closed()),
        };
        let cause = match sent {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "i/o timeout".to_owned(),
        };
        // A frame cut short leaves the stream unusable: no more are sent.
        self.writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        Err(Error::Signal(format!(
            "dion: write {}: {cause}",
            frames::method(frame)
        )))
    }

    /// Closes the socket: a close frame first, so the call drops the
    /// session at once, within `waits.close_frame`; a send stuck under it
    /// is released. A second call does nothing.
    pub async fn close(&self) {
        if self.shut.swap(true, Ordering::SeqCst) {
            return;
        }
        self.closed.send_replace(true);
        let writer = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(writer) = writer {
            let _ = tokio::time::timeout(self.waits.close_frame, writer.close()).await;
        }
    }
}

impl Drop for Signal {
    fn drop(&mut self) {
        self.closed.send_replace(true);
        if let Some(task) = self
            .reader
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

/// `readLoop`: the frames as events, until the socket ends, idles for
/// `idle` or is closed here; the last event is [`Event::Closed`]. A frame
/// that is no JSON object or whose params do not decode is skipped, as
/// are the ones the client has no use for.
async fn read_loop(
    mut reader: Reader<BoxStream>,
    events: mpsc::Sender<Event>,
    mut closing: watch::Receiver<bool>,
    idle: Duration,
) {
    async fn emit(
        events: &mpsc::Sender<Event>,
        closing: &mut watch::Receiver<bool>,
        event: Event,
    ) -> bool {
        tokio::select! {
            r = events.send(event) => r.is_ok(),
            _ = closing.wait_for(|c| *c) => false,
        }
    }
    let end = loop {
        let next = tokio::select! {
            biased;
            _ = closing.wait_for(|c| *c) => break String::new(),
            next = tokio::time::timeout(idle, reader.next()) => next,
        };
        match next {
            Err(_) => break "i/o timeout".to_owned(),
            Ok(Err(e)) => break e.to_string(),
            Ok(Ok(Message::Binary(_))) => {}
            Ok(Ok(Message::Text(text))) => match frames::decode(&text) {
                Ok(Event::Other | Event::Connected) | Err(_) => {}
                Ok(event) => {
                    if !emit(&events, &mut closing, event).await {
                        return;
                    }
                }
            },
        }
    };
    // The one closed event: at once when there is room, else as the
    // consumer frees one, unless the socket was closed here meanwhile.
    if let Err(mpsc::error::TrySendError::Full(event)) = events.try_send(Event::Closed(end)) {
        emit(&events, &mut closing, event).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;

    use super::*;
    use crate::identity::IDENTITY;
    use crate::testing::{bounded, closed_port, Reply, Stub, WsFake};

    const UPGRADE: &str = "101 Switching Protocols";
    const CONNECTED_FRAME: &str = r#"{"jsonrpc":"2.0","method":"server:notify:main:connected"}"#;

    fn waits() -> Waits {
        Waits {
            connected: Duration::from_millis(200),
            handshake: Duration::from_secs(3),
            ..Waits::default()
        }
    }

    /// A signal dialled to a fake that sent the notice at once.
    async fn connected(suffix: &str) -> (Signal, mpsc::Receiver<Event>, WsFake) {
        let (ln, base) = WsFake::listen().await;
        let url = format!("{base}{suffix}");
        let serve = tokio::spawn(async move {
            let ws = WsFake::accept(&ln, UPGRADE).await;
            ws.send(CONNECTED_FRAME).await;
            ws
        });
        let (signal, events) = bounded(Signal::dial(&url, &waits())).await.unwrap();
        (signal, events, serve.await.unwrap())
    }

    #[tokio::test]
    async fn dial_waits_for_connected() {
        let (ln, base) = WsFake::listen().await;
        let serve = tokio::spawn(async move {
            let ws = WsFake::accept(&ln, UPGRADE).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            ws.send(CONNECTED_FRAME).await;
            ws
        });
        let (signal, _events) = bounded(Signal::dial(&format!("{base}/ws"), &waits()))
            .await
            .unwrap();
        let _ws = serve.await.unwrap();
        signal.close().await;

        // No notice: the dial ends after the wait, in the notice's words.
        let (ln, base) = WsFake::listen().await;
        let silent = tokio::spawn(async move {
            let ws = WsFake::accept(&ln, UPGRADE).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
            ws
        });
        let started = Instant::now();
        let err = bounded(Signal::dial(&format!("{base}/ws"), &waits()))
            .await
            .unwrap_err();
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            err,
            Error::Signal("dion: no connected notice: i/o timeout".to_owned())
        );
        silent.abort();
    }

    #[tokio::test]
    async fn dial_refuses_a_first_frame_that_is_not_the_notice() {
        let (ln, base) = WsFake::listen().await;
        let serve = tokio::spawn(async move {
            let ws = WsFake::accept(&ln, UPGRADE).await;
            ws.send(r#"{"jsonrpc":"2.0","method":"server:you_kicked"}"#)
                .await;
            ws
        });
        let err = bounded(Signal::dial(&format!("{base}/ws"), &waits()))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            Error::Signal(
                "dion: first frame was not the connected notice: server:you_kicked".to_owned()
            )
        );
        let _ws = serve.await.unwrap();
    }

    #[tokio::test]
    async fn dial_sends_chrome_identity() {
        for (suffix, path) in [
            ("/ws?token=t", "/ws?token=t&socket_version=2.0"),
            ("/ws", "/ws?socket_version=2.0"),
            (
                "/ws?token=t&socket_version=2.0",
                "/ws?token=t&socket_version=2.0",
            ),
        ] {
            let (signal, _events, ws) = connected(suffix).await;
            assert_eq!(ws.request_line(), format!("GET {path} HTTP/1.1"));
            let headers = ws.headers();
            let named = |name: &str| -> Vec<&str> {
                headers
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.as_str())
                    .collect()
            };
            for (name, value) in IDENTITY {
                if name.eq_ignore_ascii_case("accept-language") {
                    // The handshake's own, Chrome's on a WebSocket, once.
                    assert_eq!(named(name), ["en-US,en;q=0.9"]);
                } else {
                    assert_eq!(named(name), [value], "{name}");
                }
            }
            assert!(crate::auth::tests::is_uuid4(named("X-Request-ID")[0]));
            assert_eq!(named("Sec-WebSocket-Extensions"), Vec::<&str>::new());
            signal.close().await;
        }
    }

    #[tokio::test]
    async fn dial_errors_name_no_address() {
        // A refused handshake.
        let (ln, base) = WsFake::listen().await;
        let serve = tokio::spawn(async move { WsFake::accept(&ln, "403 Forbidden").await });
        let err = bounded(Signal::dial(&format!("{base}/ws?token=SECRET-1"), &waits()))
            .await
            .unwrap_err();
        let text = err.to_string();
        assert!(text.starts_with("dion: signalling dial: "), "{text}");
        assert!(
            !text.contains("SECRET-1") && !text.contains(&base[5..]),
            "{text}"
        );
        let _ws = serve.await.unwrap();
        // No listener.
        let port = closed_port().await;
        let err = bounded(Signal::dial(
            &format!("ws://127.0.0.1:{port}/ws?token=SECRET-2"),
            &waits(),
        ))
        .await
        .unwrap_err();
        let text = err.to_string();
        assert!(text.starts_with("dion: signalling dial: "), "{text}");
        assert!(
            !text.contains("SECRET-2") && !text.contains(&port.to_string()),
            "{text}"
        );
        // An address that is no URL.
        let err = bounded(Signal::dial("not a url SECRET-3", &waits()))
            .await
            .unwrap_err();
        assert!(!err.to_string().contains("SECRET-3"), "{err}");
        assert!(!format!("{err:?}").contains("SECRET-3"), "{err:?}");
    }

    #[tokio::test]
    async fn events_arrive_in_order_and_what_is_no_use_is_skipped() {
        let (signal, mut events, ws) = connected("/ws").await;
        ws.send(r#"{"method":"server:notify:main:heartbeat"}"#)
            .await;
        ws.send("not json").await;
        ws.send(r#"{"method":"server:you_joined","params":{"ice_servers":[]}}"#)
            .await;
        ws.send(r#"{"method":"server:notify:main:connected"}"#)
            .await;
        ws.send(r#"{"method":"server:speaker_joined","params":7}"#)
            .await;
        ws.send(r#"{"method":"server:you_kicked"}"#).await;
        let mut seen = Vec::new();
        for _ in 0..2 {
            seen.push(bounded(events.recv()).await.unwrap());
        }
        assert_eq!(
            seen,
            [
                Event::YouJoined {
                    ice_servers: vec![]
                },
                Event::YouKicked
            ]
        );
        signal.close().await;
    }

    #[tokio::test]
    async fn socket_close_is_an_event() {
        let (signal, mut events, ws) = connected("/ws").await;
        ws.hang_up().await;
        match bounded(events.recv()).await {
            Some(Event::Closed(why)) => assert!(!why.is_empty()),
            other => panic!("{other:?}"),
        }
        // It is the last.
        assert_eq!(bounded(events.recv()).await, None);
        signal.close().await;
    }

    #[tokio::test]
    async fn a_close_frame_from_the_call_ends_the_events() {
        let (signal, mut events, ws) = connected("/ws").await;
        ws.send_close(1000).await;
        match bounded(events.recv()).await {
            Some(Event::Closed(why)) => assert!(why.contains("1000"), "{why}"),
            other => panic!("{other:?}"),
        }
        signal.close().await;
    }

    #[tokio::test]
    async fn the_socket_that_says_nothing_is_dropped_after_the_read_idle() {
        let (ln, base) = WsFake::listen().await;
        let serve = tokio::spawn(async move {
            let ws = WsFake::accept(&ln, UPGRADE).await;
            ws.send(CONNECTED_FRAME).await;
            ws
        });
        let quick = Waits {
            read_idle: Duration::from_millis(150),
            ..waits()
        };
        let (signal, mut events) = bounded(Signal::dial(&format!("{base}/ws"), &quick))
            .await
            .unwrap();
        let _ws = serve.await.unwrap();
        assert_eq!(
            bounded(events.recv()).await,
            Some(Event::Closed("i/o timeout".to_owned()))
        );
        signal.close().await;
    }

    #[tokio::test]
    async fn a_local_close_ends_the_events_with_an_empty_reason() {
        let (signal, mut events, mut ws) = connected("/ws").await;
        signal.send(r#"{"method":"client:a"}"#).await.unwrap();
        assert_eq!(
            bounded(ws.text()).await.as_deref(),
            Some(r#"{"method":"client:a"}"#)
        );
        signal.close().await;
        // The call sees the close frame, then nothing.
        let frame = bounded(ws.frame()).await.unwrap();
        assert_eq!(
            (frame.opcode, &frame.payload[..]),
            (8, &1000u16.to_be_bytes()[..])
        );
        assert_eq!(
            bounded(events.recv()).await,
            Some(Event::Closed(String::new()))
        );
        // Closed twice is closed; a send is refused.
        signal.close().await;
        assert_eq!(
            signal.send("x").await,
            Err(Error::Signal("dion: signalling socket closed".to_owned()))
        );
    }

    #[tokio::test]
    async fn frames_go_out_whole_and_in_order() {
        let (signal, _events, mut ws) = connected("/ws").await;
        let big = format!(
            r#"{{"method":"client:b","params":"{}"}}"#,
            "x".repeat(70_000)
        );
        signal.send(r#"{"method":"client:a"}"#).await.unwrap();
        signal.send(&big).await.unwrap();
        signal.send(r#"{"method":"client:c"}"#).await.unwrap();
        for want in [r#"{"method":"client:a"}"#, &big, r#"{"method":"client:c"}"#] {
            let frame = bounded(ws.frame()).await.unwrap();
            assert!(frame.fin && frame.opcode == 1);
            assert_eq!(frame.text(), want);
        }
        signal.close().await;
    }

    #[tokio::test]
    async fn a_local_close_does_not_block_on_a_stuck_send() {
        let (signal, _events, ws) = connected("/ws").await;
        let signal = Arc::new(signal);
        // The call reads nothing: the sends fill the socket's buffers and
        // one of them sticks.
        let big = "x".repeat(1 << 20);
        let sender = tokio::spawn({
            let signal = Arc::clone(&signal);
            async move {
                loop {
                    if let Err(e) = signal.send(&big).await {
                        return e;
                    }
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(!sender.is_finished(), "the sends did not stick");
        let started = Instant::now();
        signal.close().await;
        let took = started.elapsed();
        assert!(
            took <= waits().close_frame + Duration::from_millis(100),
            "close took {took:?}"
        );
        let err = bounded(sender).await.unwrap();
        assert_eq!(
            err,
            Error::Signal("dion: signalling socket closed".to_owned())
        );
        drop(ws);
    }

    #[tokio::test]
    async fn a_send_that_times_out_ends_the_sending() {
        let (ln, base) = WsFake::listen().await;
        let serve = tokio::spawn(async move {
            let ws = WsFake::accept(&ln, UPGRADE).await;
            ws.send(CONNECTED_FRAME).await;
            ws
        });
        let quick = Waits {
            write: Duration::from_millis(300),
            ..waits()
        };
        let (signal, _events) = bounded(Signal::dial(&format!("{base}/ws"), &quick))
            .await
            .unwrap();
        let _ws = serve.await.unwrap();
        let big = "x".repeat(1 << 20);
        let err = loop {
            if let Err(e) = bounded(signal.send(&big)).await {
                break e;
            }
        };
        assert_eq!(err, Error::Signal("dion: write : i/o timeout".to_owned()));
        // Half a frame is on the wire: nothing more goes out.
        assert!(signal.send("{}").await.is_err());
        signal.close().await;
    }

    async fn wss(status: u16, body: &str) -> Stub {
        let body = body.to_owned();
        Stub::start(move |_| Reply::new(status, &body)).await
    }

    #[tokio::test]
    async fn connect_wss_asks_as_chrome_with_the_bearer() {
        let stub = wss(200, r#"{"url":"wss://signal.example/ws?token=x"}"#).await;
        let url = bounded(connect_wss(
            &Default::default(),
            &stub.base,
            "tok-1",
            "s-0001",
        ))
        .await
        .unwrap();
        assert_eq!(url, "wss://signal.example/ws?token=x");
        let seen = stub.seen();
        assert_eq!(seen.len(), 1);
        let req = &seen[0];
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/conference/v1/connect/wss");
        assert_eq!(
            String::from_utf8_lossy(&req.body),
            r#"{"session_id":"s-0001"}"#
        );
        assert_eq!(req.header("Authorization"), Some("Bearer tok-1"));
        assert_eq!(req.header("Content-Type"), Some("application/json"));
        for (name, value) in IDENTITY {
            assert_eq!(req.header(name), Some(value), "{name}");
        }
    }

    #[tokio::test]
    async fn connect_wss_refusal_is_an_error() {
        let stub = wss(403, "x").await;
        let err = bounded(connect_wss(
            &Default::default(),
            &stub.base,
            "tok-1",
            "s-0001",
        ))
        .await
        .unwrap_err();
        assert_eq!(
            err,
            Error::WssRefused(
                "dion: connect/wss: dion: connect/wss refused: status 403: x".to_owned()
            )
        );
        let stub = wss(200, "{}").await;
        let err = bounded(connect_wss(
            &Default::default(),
            &stub.base,
            "tok-1",
            "s-0001",
        ))
        .await
        .unwrap_err();
        assert_eq!(err, Error::NoSignalUrl);
        assert_eq!(err.to_string(), "dion: connect/wss gave no url");
        // A body that is no JSON names the fault, not the body.
        let stub = wss(200, "SECRET-BODY").await;
        let err = bounded(connect_wss(
            &Default::default(),
            &stub.base,
            "tok-1",
            "s-0001",
        ))
        .await
        .unwrap_err();
        assert_eq!(
            err,
            Error::Signal("dion: decode connect/wss: invalid JSON".to_owned())
        );
    }

    #[tokio::test]
    async fn connect_wss_errors_hold_no_token_and_no_address() {
        let stub = wss(401, "Bearer tok-SECRET and more").await;
        let err = bounded(connect_wss(
            &Default::default(),
            &stub.base,
            "tok-SECRET",
            "s-0001",
        ))
        .await
        .unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("tok-SECRET"), "{text}");
        assert!(text.contains("<redacted>"), "{text}");
        let port = closed_port().await;
        let err = bounded(connect_wss(
            &Default::default(),
            &format!("http://127.0.0.1:{port}"),
            "tok-SECRET",
            "s-0001",
        ))
        .await
        .unwrap_err();
        let text = format!("{err} {err:?}");
        assert!(text.contains("dion: connect/wss: Post: "), "{text}");
        assert!(
            !text.contains("tok-SECRET") && !text.contains(&port.to_string()),
            "{text}"
        );
    }
}
