// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! A loopback HTTP server for the tests: it keeps every request as it
//! was written and answers with what the test's closure returns. One
//! request per connection, as `olc_net` sends them, over plain HTTP/1.1
//! (an `http://` base).

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use olc_rtc::media::{RtpOut, SendLine};
use olc_rtc::peer::{IceMode, Peer, PeerConfig};
use olc_rtc::str0m::change::SdpOffer;
use olc_rtc::str0m::media::{KeyframeRequestKind, Mid};
use olc_rtc::str0m::rtp::RtpPacket;
use olc_rtc::str0m::Candidate;
use olc_rtc::DtlsVersion;
use olc_vp8channel::rtp::{Packetizer, Payloader, Vp8Payloader};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::auth::tests::{LOOKUP_OK, SLUG};
use crate::auth::{Credentials, Refresh, LOOKUP_PATH, REGISTER_PATH};
use crate::signal::{frames, zip};
use crate::{offer, VIDEO_PAYLOAD_TYPE};

/// A request as the server read it.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub(crate) method: String,
    /// The path and the query.
    pub(crate) target: String,
    /// The header lines in wire order.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Seen {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// What the server answers.
#[derive(Debug, Clone)]
pub(crate) struct Reply {
    status: u16,
    body: Vec<u8>,
}

impl Reply {
    pub(crate) fn new(status: u16, body: impl AsRef<[u8]>) -> Self {
        Self {
            status,
            body: body.as_ref().to_vec(),
        }
    }
}

/// The server. It stops when dropped.
pub(crate) struct Stub {
    /// `http://127.0.0.1:<port>`.
    pub(crate) base: String,
    /// The `Host` a request to it carries.
    pub(crate) host: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    task: JoinHandle<()>,
}

async fn read_request(s: &mut TcpStream) -> Option<Seen> {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        let n = s.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        got.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8(got[..head_end].to_vec()).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("Content-Length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = got[head_end + 4..].to_vec();
    while body.len() < len {
        let n = s.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&buf[..n]);
    }
    Some(Seen {
        method,
        target,
        headers,
        body,
    })
}

async fn write_reply(s: &mut TcpStream, reply: &Reply) {
    let mut head = format!("HTTP/1.1 {} Status\r\n", reply.status);
    if reply.status != 204 {
        head.push_str(&format!("Content-Length: {}\r\n", reply.body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    let _ = s.write_all(head.as_bytes()).await;
    if reply.status != 204 {
        let _ = s.write_all(&reply.body).await;
    }
    let _ = s.shutdown().await;
}

impl Stub {
    pub(crate) async fn start<F>(answer: F) -> Self
    where
        F: Fn(&Seen) -> Reply + Send + Sync + 'static,
    {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = ln.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let theirs = seen.clone();
        let answer = Arc::new(answer);
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = ln.accept().await {
                let (seen, answer) = (theirs.clone(), answer.clone());
                tokio::spawn(async move {
                    let Some(req) = read_request(&mut s).await else {
                        return;
                    };
                    let reply = answer(&req);
                    seen.lock().unwrap().push(req);
                    write_reply(&mut s, &reply).await;
                });
            }
        });
        Self {
            base: format!("http://{host}"),
            host,
            seen,
            task,
        }
    }

    /// Every request so far, in order.
    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A loopback port nothing listens on.
pub(crate) async fn closed_port() -> u16 {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    ln.local_addr().unwrap().port()
}

/// `f`, or a failed test when it has not ended in 20 s.
pub(crate) async fn bounded<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), f)
        .await
        .expect("the call did not end in 20 s")
}

/// A client frame as it arrived on the wire.
#[derive(Debug)]
pub(crate) struct WsFrame {
    pub(crate) fin: bool,
    pub(crate) opcode: u8,
    pub(crate) payload: Vec<u8>,
}

impl WsFrame {
    pub(crate) fn text(&self) -> &str {
        std::str::from_utf8(&self.payload).unwrap()
    }
}

/// One WebSocket connection as the server end of it: the handshake
/// answered, the client's frames read raw, text written. After
/// `olc-vkcalls`' fake SFU.
pub(crate) struct WsFake {
    /// The handshake request's head, header lines included.
    pub(crate) head: String,
    read: OwnedReadHalf,
    write: Arc<tokio::sync::Mutex<OwnedWriteHalf>>,
}

/// The write half of a [`WsFake`] connection, which a test may hold and
/// write on while another task reads the connection's frames.
#[derive(Clone)]
pub(crate) struct WsWriter(Arc<tokio::sync::Mutex<OwnedWriteHalf>>);

impl WsWriter {
    async fn write_frame(&self, opcode: u8, payload: &[u8]) {
        let mut frame = vec![0x80 | opcode];
        let len = payload.len();
        if len < 126 {
            frame.push(u8::try_from(len).unwrap());
        } else if len <= 0xffff {
            frame.push(126);
            frame.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        let _ = self.0.lock().await.write_all(&frame).await;
    }

    /// Writes one text frame.
    pub(crate) async fn send(&self, text: &str) {
        self.write_frame(1, text.as_bytes()).await;
    }

    /// Writes a close frame with this status.
    pub(crate) async fn send_close(&self, code: u16) {
        self.write_frame(8, &code.to_be_bytes()).await;
    }

    /// Ends the connection from this side, with no close frame.
    pub(crate) async fn hang_up(&self) {
        let _ = self.0.lock().await.shutdown().await;
    }
}

impl WsFake {
    /// A listener on loopback and the `ws://` URL that reaches it (the
    /// path and query are the test's to add).
    pub(crate) async fn listen() -> (TcpListener, String) {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("ws://{}", ln.local_addr().unwrap());
        (ln, base)
    }

    /// Accepts one connection and answers its handshake with `status`
    /// (`101 Switching Protocols` upgrades).
    pub(crate) async fn accept(ln: &TcpListener, status: &str) -> Self {
        let (stream, _) = ln.accept().await.unwrap();
        let (mut read, mut write) = stream.into_split();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            read.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        let key = head
            .lines()
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap();
        let mut hash = Sha1::new();
        hash.update(key.as_bytes());
        hash.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let accept = STANDARD.encode(hash.finalize());
        let reply = if status.starts_with("101") {
            format!(
                "HTTP/1.1 {status}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
        } else {
            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        };
        write.write_all(reply.as_bytes()).await.unwrap();
        Self {
            head,
            read,
            write: Arc::new(tokio::sync::Mutex::new(write)),
        }
    }

    /// The connection's write half, to write on from elsewhere.
    pub(crate) fn writer(&self) -> WsWriter {
        WsWriter(self.write.clone())
    }

    /// The header lines of the handshake request, as (name, value).
    pub(crate) fn headers(&self) -> Vec<(String, String)> {
        self.head
            .split("\r\n")
            .skip(1)
            .filter_map(|l| l.split_once(": "))
            .map(|(n, v)| (n.to_owned(), v.to_owned()))
            .collect()
    }

    /// The request line.
    pub(crate) fn request_line(&self) -> &str {
        self.head.lines().next().unwrap()
    }

    /// The next raw client frame; none at the end of the stream.
    pub(crate) async fn frame(&mut self) -> Option<WsFrame> {
        let mut head = [0u8; 2];
        self.read.read_exact(&mut head).await.ok()?;
        assert!(head[1] & 0x80 != 0, "a client frame is masked");
        let len = match head[1] & 0x7f {
            126 => {
                let mut ext = [0u8; 2];
                self.read.read_exact(&mut ext).await.ok()?;
                u64::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                self.read.read_exact(&mut ext).await.ok()?;
                u64::from_be_bytes(ext)
            }
            n => u64::from(n),
        };
        let mut mask = [0u8; 4];
        self.read.read_exact(&mut mask).await.ok()?;
        let mut payload = vec![0u8; usize::try_from(len).unwrap()];
        self.read.read_exact(&mut payload).await.ok()?;
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        Some(WsFrame {
            fin: head[0] & 0x80 != 0,
            opcode: head[0] & 0x0f,
            payload,
        })
    }

    /// The next client text frame, skipping nothing: a close frame or the
    /// end of the stream is none.
    pub(crate) async fn text(&mut self) -> Option<String> {
        let f = self.frame().await?;
        (f.opcode == 1).then(|| f.text().to_owned())
    }

    /// Writes one text frame.
    pub(crate) async fn send(&self, text: &str) {
        self.writer().send(text).await;
    }

    /// Writes a close frame with this status.
    pub(crate) async fn send_close(&self, code: u16) {
        self.writer().send_close(code).await;
    }

    /// Ends the connection from this side, with no close frame.
    pub(crate) async fn hang_up(self) {
        self.writer().hang_up().await;
    }
}

// ---------------------------------------------------------------------------
// DION as a whole.

/// What `FakeDion` keeps of one client frame.
#[derive(Debug, Clone)]
pub(crate) struct Rec {
    pub(crate) at: Instant,
    pub(crate) method: String,
    /// The frame's params as JSON: a zipped frame's is the string.
    pub(crate) params: Value,
    /// Which socket (0 is the first) it came on.
    pub(crate) socket: usize,
}

impl Rec {
    /// The params of a zipped frame, unzipped.
    pub(crate) fn unzipped(&self) -> Value {
        let text = self.params.as_str().expect("a zipped frame");
        serde_json::from_slice(&zip::decode(text).unwrap()).unwrap()
    }
}

/// One RTP packet the fake's peer received.
#[derive(Debug, Clone)]
pub(crate) struct Got {
    pub(crate) ssrc: u32,
    pub(crate) pt: u8,
    pub(crate) marker: bool,
    pub(crate) payload: Vec<u8>,
}

/// What the fake answers a speakers state request with (`fakeDion.speakers`).
pub(crate) type Speakers = Arc<dyn Fn(&str) -> Value + Send + Sync>;

/// The fake's knobs and what it saw. A test sets the first through
/// [`FakeDion::set`].
#[derive(Default)]
pub(crate) struct FakeState {
    /// The body of a speakers state answer, by the asking session; none
    /// is no answer.
    pub(crate) speakers: Option<Speakers>,
    /// The code each screen share request is answered with in turn, the
    /// last repeating; empty is 0; a negative one is no answer
    /// (`screenCodes`).
    pub(crate) screen_codes: Vec<i64>,
    /// How many speakers state requests go unanswered (`speakersSkip`).
    pub(crate) speakers_skip: usize,
    /// connect/wss answers this status when set (`wssStatus`).
    pub(crate) wss_status: u16,
    /// The guest registration answers this status when set.
    pub(crate) register_status: u16,
    /// The call's answer waits this long.
    pub(crate) answer_delay: Duration,
    /// The call answers the subscribe with nothing.
    pub(crate) silent_join: bool,
    /// The ICE servers `you_joined` names.
    pub(crate) ice_servers: Vec<Value>,
    /// The status of every close frame a socket got (`closeCodes`).
    pub(crate) close_codes: Vec<u16>,
    /// Every client frame, in order.
    pub(crate) frames: Vec<Rec>,
    /// The (Authorization, session id) of every connect/wss call.
    pub(crate) wss: Vec<(String, String)>,
    pub(crate) lookups: usize,
    pub(crate) registers: usize,
    /// When each answer was sent.
    pub(crate) answered_at: Vec<Instant>,
    pub(crate) offers: Vec<String>,
    pub(crate) peers: Vec<Peer>,
    pub(crate) got: Vec<Got>,
    writers: Vec<WsWriter>,
    sessions: Vec<String>,
    screen_seen: usize,
    speakers_asked: usize,
    lines: HashMap<usize, (SendLine, Packetizer)>,
}

/// DION for the client's tests (`fakeDion`): the lookup and the guest
/// registration, connect/wss, the signalling socket speaking DION's
/// frames, and a real peer connection of `olc_rtc`'s answering the offer
/// on loopback.
pub(crate) struct FakeDion {
    pub(crate) api: Stub,
    st: Arc<Mutex<FakeState>>,
    accept: JoinHandle<()>,
}

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const CONNECTED_FRAME: &str = r#"{"jsonrpc":"2.0","method":"server:notify:main:connected"}"#;

fn fake_config() -> PeerConfig {
    PeerConfig {
        name: "sfu",
        crypto: olc_rtc::crypto(),
        dtls_version: DtlsVersion::Dtls12,
        host_ip: LOOPBACK,
        sctp_max_buffered: 128 * 1024,
        turn: Vec::new(),
        relay_only: false,
        ice_mode: IceMode::Udp,
    }
}

fn server_frame(method: &str, params: &Value) -> String {
    json!({"jsonrpc": "2.0", "method": method, "params": params}).to_string()
}

fn server_error(method: &str, code: i64, params: &Value) -> String {
    json!({
        "jsonrpc": "2.0", "method": method, "params": params,
        "error": {"code": code, "message": "Screen sharing not switched on"},
    })
    .to_string()
}

fn route(st: &Arc<Mutex<FakeState>>, ws_url: &str, seen: &Seen) -> Reply {
    let path = seen.target.split('?').next().unwrap_or("");
    let mut s = st.lock().unwrap();
    if path.starts_with(LOOKUP_PATH) {
        s.lookups += 1;
        Reply::new(200, LOOKUP_OK)
    } else if path == REGISTER_PATH {
        s.registers += 1;
        let status = if s.register_status == 0 {
            201
        } else {
            s.register_status
        };
        // The first guest is the test's own (`tok-1`).
        let token = format!(r#"{{"access_token":"tok-{}"}}"#, s.registers + 1);
        Reply::new(status, token)
    } else if path == "/conference/v1/connect/wss" {
        let body: Value = serde_json::from_slice(&seen.body).unwrap_or(Value::Null);
        let session = body["session_id"].as_str().unwrap_or("").to_owned();
        let auth = seen.header("Authorization").unwrap_or("").to_owned();
        s.wss.push((auth, session));
        if s.wss_status != 0 {
            return Reply::new(s.wss_status, r#"{"error":"no"}"#);
        }
        Reply::new(200, json!({"url": ws_url}).to_string())
    } else {
        Reply::new(404, "")
    }
}

/// The call's answer to an offer: a peer connection that accepts the
/// 17 lines, and its answer's text.
fn answer_offer(sdp: &str) -> Option<(Peer, String)> {
    let (peer, mut rx) = Peer::start_tuned(&fake_config(), offer::tune).ok()?;
    peer.gather().ok()?;
    let parsed = SdpOffer::from_sdp_string(sdp).ok()?;
    let answer = peer
        .with_rtc(|rtc| rtc.sdp_api().accept_offer(parsed))
        .ok()?
        .to_sdp_string();
    // The driver ends when its queue's receiver goes: keep it.
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    Some((peer, answer))
}

async fn serve(st: Arc<Mutex<FakeState>>, mut ws: WsFake) {
    let writer = ws.writer();
    let socket = {
        let mut s = st.lock().unwrap();
        s.writers.push(writer.clone());
        s.writers.len() - 1
    };
    writer.send(CONNECTED_FRAME).await;
    let mut peer: Option<Peer> = None;
    while let Some(f) = ws.frame().await {
        if f.opcode == 8 {
            let code = f
                .payload
                .get(..2)
                .map_or(1005, |b| u16::from_be_bytes([b[0], b[1]]));
            st.lock().unwrap().close_codes.push(code);
            break;
        }
        if f.opcode != 1 {
            continue;
        }
        let Ok(frame) = serde_json::from_str::<Value>(f.text()) else {
            continue;
        };
        let method = frame["method"].as_str().unwrap_or("").to_owned();
        let params = frame["params"].clone();
        st.lock().unwrap().frames.push(Rec {
            at: Instant::now(),
            method: method.clone(),
            params: params.clone(),
            socket,
        });
        match method.as_str() {
            frames::SUBSCRIBE => {
                let (silent, ice) = {
                    let mut s = st.lock().unwrap();
                    let id = params["conf_user_session_id"]
                        .as_str()
                        .unwrap_or("")
                        .to_owned();
                    s.sessions.push(id);
                    (s.silent_join, s.ice_servers.clone())
                };
                if !silent {
                    writer
                        .send(&server_frame(
                            frames::YOU_JOINED,
                            &json!({"ice_servers": ice}),
                        ))
                        .await;
                }
            }
            frames::SDP_OFFER => {
                let text = params["offer"].as_str().unwrap_or("");
                let envelope: Value = serde_json::from_slice(&zip::decode(text).unwrap()).unwrap();
                let sdp = envelope["sdp"].as_str().unwrap_or("").to_owned();
                st.lock().unwrap().offers.push(sdp.clone());
                let Some((fresh, answer)) = answer_offer(&sdp) else {
                    continue;
                };
                let delay = st.lock().unwrap().answer_delay;
                tokio::time::sleep(delay).await;
                {
                    let mut s = st.lock().unwrap();
                    s.answered_at.push(Instant::now());
                    s.peers.push(fresh.clone());
                    let sink = st.clone();
                    fresh.set_rtp_sink(Some(Box::new(move |p: &RtpPacket| {
                        sink.lock().unwrap().got.push(Got {
                            ssrc: *p.header.ssrc,
                            pt: *p.header.payload_type,
                            marker: p.header.marker,
                            payload: p.payload.to_vec(),
                        });
                    })));
                }
                peer = Some(fresh);
                let body = json!({"type": "answer", "sdp": answer}).to_string();
                let params = json!({"answer": zip::encode(body.as_bytes())});
                writer
                    .send(&server_frame(frames::SDP_ANSWER, &params))
                    .await;
            }
            frames::CANDIDATES => {
                let Some(peer) = &peer else { continue };
                let body = zip::decode(params.as_str().unwrap_or("")).unwrap();
                let body: Value = serde_json::from_slice(&body).unwrap();
                for c in body["candidates"].as_array().into_iter().flatten() {
                    let raw = STANDARD.decode(c.as_str().unwrap_or("")).unwrap();
                    let init: Value = serde_json::from_slice(&raw).unwrap();
                    let line = init["candidate"].as_str().unwrap_or("");
                    if let Ok(candidate) = Candidate::from_sdp_string(line) {
                        peer.add_remote_candidate(candidate);
                    }
                }
            }
            frames::SPEAKERS_STATE_REQUEST => {
                let answer = {
                    let mut s = st.lock().unwrap();
                    s.speakers_asked += 1;
                    let skip = s.speakers_asked <= s.speakers_skip;
                    let me = s.sessions.last().cloned().unwrap_or_default();
                    s.speakers.clone().filter(|_| !skip).map(|f| f(&me))
                };
                if let Some(body) = answer {
                    let zipped = Value::String(zip::encode(body.to_string().as_bytes()));
                    writer
                        .send(&server_frame(frames::SPEAKERS_STATE, &zipped))
                        .await;
                }
            }
            frames::GET_SCREEN => {
                let code = {
                    let mut s = st.lock().unwrap();
                    let code = if s.screen_codes.is_empty() {
                        0
                    } else {
                        s.screen_codes[s.screen_seen.min(s.screen_codes.len() - 1)]
                    };
                    s.screen_seen += 1;
                    code
                };
                let reply = json!({
                    "session_id": params["session_id"], "transceiver_id": params["transceiver_id"],
                });
                match code {
                    c if c < 0 => {}
                    0 => {
                        writer
                            .send(&server_frame(frames::SCREEN_ANSWER, &reply))
                            .await;
                    }
                    c => {
                        writer
                            .send(&server_error(frames::SCREEN_ANSWER, c, &reply))
                            .await;
                    }
                }
            }
            _ => {}
        }
    }
}

impl FakeDion {
    pub(crate) async fn start() -> Self {
        olc_rtc::init();
        let (ln, base) = WsFake::listen().await;
        let st = Arc::new(Mutex::new(FakeState::default()));
        let routed = st.clone();
        let ws_url = format!("{base}/ws?token=x");
        let api = Stub::start(move |seen| route(&routed, &ws_url, seen)).await;
        let serving = st.clone();
        let accept = tokio::spawn(async move {
            loop {
                let ws = WsFake::accept(&ln, "101 Switching Protocols").await;
                tokio::spawn(serve(serving.clone(), ws));
            }
        });
        Self { api, st, accept }
    }

    /// Changes a knob.
    pub(crate) fn set(&self, change: impl FnOnce(&mut FakeState)) {
        change(&mut self.st.lock().unwrap());
    }

    pub(crate) fn read<R>(&self, f: impl FnOnce(&FakeState) -> R) -> R {
        f(&self.st.lock().unwrap())
    }

    /// The credentials a first guest would hold.
    pub(crate) fn credentials(&self) -> Credentials {
        Credentials {
            url: zeroize::Zeroizing::new(format!("https://dion.vc/event/{SLUG}")),
            token: zeroize::Zeroizing::new("tok-1".to_owned()),
            event_id: zeroize::Zeroizing::new("ev-0001".to_owned()),
            slug: zeroize::Zeroizing::new(SLUG.to_owned()),
            api: self.api.base.clone(),
            http: Default::default(),
        }
    }

    /// What a rejoin asks for a new guest with.
    pub(crate) fn refresh(&self) -> Refresh {
        Refresh::new(SLUG, "n", Some(self.api.base.as_str())).unwrap()
    }

    /// The frames of one method, in order.
    pub(crate) fn all(&self, method: &str) -> Vec<Rec> {
        self.read(|s| {
            s.frames
                .iter()
                .filter(|r| r.method == method)
                .cloned()
                .collect()
        })
    }

    pub(crate) fn count(&self, method: &str) -> usize {
        self.read(|s| s.frames.iter().filter(|r| r.method == method).count())
    }

    /// The position of the first frame of `method`.
    pub(crate) fn index(&self, method: &str) -> Option<usize> {
        self.read(|s| s.frames.iter().position(|r| r.method == method))
    }

    /// The session id the newest socket subscribed as.
    pub(crate) fn session(&self) -> String {
        self.read(|s| s.sessions.last().cloned().unwrap_or_default())
    }

    /// How many connect/wss calls came.
    pub(crate) fn wss_count(&self) -> usize {
        self.read(|s| s.wss.len())
    }

    fn newest(&self) -> WsWriter {
        self.read(|s| s.writers.last().cloned().expect("a socket"))
    }

    /// The newest peer connection of the call's side.
    pub(crate) fn peer(&self) -> Peer {
        self.read(|s| s.peers.last().cloned().expect("a peer"))
    }

    /// A server frame to the newest socket.
    pub(crate) async fn send(&self, method: &str, params: Value) {
        self.newest().send(&server_frame(method, &params)).await;
    }

    /// `server:you_kicked`.
    pub(crate) async fn kick(&self) {
        self.send(frames::YOU_KICKED, Value::Null).await;
    }

    /// The call ends the socket, with no close frame.
    pub(crate) async fn close_socket(&self) {
        self.newest().hang_up().await;
    }

    /// The call closes the media and leaves the socket up.
    pub(crate) fn close_media(&self) {
        self.peer().close();
    }

    /// A guest joined (`joined`).
    pub(crate) async fn joined(&self, session: &str, cam: bool) {
        self.send(
            frames::SPEAKER_JOINED,
            json!({
                "session_id": session, "user_id": format!("u-{session}"),
                "name": format!("n-{session}"), "cam_state": cam,
            }),
        )
        .await;
    }

    /// Sends `frame` as a VP8 sample on the line `mid` of the newest peer:
    /// whether the write took.
    pub(crate) fn send_on(&self, mid: usize, frame: &[u8]) -> bool {
        let peer = self.peer();
        let mut s = self.st.lock().unwrap();
        let pt = VIDEO_PAYLOAD_TYPE.into();
        let entry = s.lines.entry(mid).or_insert_with(|| {
            let line =
                SendLine::declare(&peer, Mid::from(mid.to_string().as_str()), None, pt, false)
                    .expect("the call has the line");
            (
                line,
                Packetizer::random(Payloader::Vp8(Vp8Payloader::with_picture_id(0))),
            )
        });
        let packets = entry.1.packetize(frame, 16_666_666);
        entry
            .0
            .write(
                &peer,
                Instant::now(),
                packets.into_iter().map(|p| RtpOut {
                    seq: p.seq,
                    timestamp: p.timestamp,
                    marker: p.marker,
                    payload: p.payload,
                }),
            )
            .is_some_and(|n| n > 0)
    }

    /// `send_on` the line the screen share rides.
    pub(crate) fn send_on_screen(&self, frame: &[u8]) -> bool {
        self.send_on(offer::SCREEN_RECV_MID, frame)
    }

    /// `send_on` one of the camera slots.
    pub(crate) fn send_on_slot(&self, mid: usize, frame: &[u8]) -> bool {
        self.send_on(mid, frame)
    }

    /// The call asks the client for a keyframe of its camera.
    pub(crate) fn pli_camera(&self) {
        self.peer().with_rtc(|rtc| {
            rtc.direct_api()
                .stream_rx_by_mid(Mid::from("12"), None)
                .expect("the call holds the camera's stream")
                .request_keyframe(KeyframeRequestKind::Pli);
        });
    }

    /// The SSRC of the camera's stream on the newest peer.
    pub(crate) fn camera_ssrc(&self) -> Option<u32> {
        self.peer().with_rtc(|rtc| {
            rtc.direct_api()
                .stream_rx_by_mid(Mid::from("12"), None)
                .map(|s| *s.ssrc())
        })
    }
}

impl Drop for FakeDion {
    fn drop(&mut self) {
        self.accept.abort();
        for peer in &self.st.lock().unwrap().peers {
            peer.close();
        }
    }
}
