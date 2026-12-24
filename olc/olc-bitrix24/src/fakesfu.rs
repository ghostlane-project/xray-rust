// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The in-process media server (`fakesfu_test.go`): the frames of
//! [`crate::codec`] over a plain WebSocket on loopback (the TLS connector is
//! replaced by one that does nothing), real str0m peer connections, and data
//! packets relayed between participants by destination, stamped as LiveKit
//! 1.5.3 stamps them. Every value is made up.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use olc_net::stream::{self, Dialed};
use olc_rtc::peer::{IceMode, Peer, PeerConfig, PeerEvent};
use olc_rtc::str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use olc_rtc::str0m::channel::{ChannelConfig, ChannelId, Reliability};
use olc_rtc::str0m::Candidate;
use olc_rtc::DtlsVersion;
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::testing::ROOM_DATA;

pub(crate) const HOST_IDENTITY: &str = "7700770";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const SUBSCRIBER: &str = "SUBSCRIBER";

/// The join data the fake reads an identity out of. A tag tells two holders
/// of one identity apart.
pub(crate) fn room_data(identity: &str, tag: &str) -> String {
    format!("{ROOM_DATA}.{identity}.{tag}")
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A channel the publisher offered.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SeenChannel {
    pub(crate) label: String,
    pub(crate) ordered: bool,
    pub(crate) max_retransmits: Option<u16>,
}

enum Out {
    Text(String),
    Goodbye,
}

#[derive(Default)]
struct Ends {
    publisher: Option<Peer>,
    subscriber: Option<Peer>,
    pending: Option<SdpPendingOffer>,
    /// The subscriber's open channels: reliable, lossy.
    lanes: [Option<ChannelId>; 2],
    publisher_waits: Vec<String>,
    subscriber_waits: Vec<String>,
    publisher_described: bool,
}

pub(crate) struct Conn {
    pub(crate) identity: String,
    pub(crate) sid: String,
    data: String,
    out: mpsc::UnboundedSender<Out>,
    ends: Mutex<Ends>,
    gone: AtomicBool,
    silent: AtomicBool,
    kept: AtomicBool,
    /// Ends the socket.
    socket: CancellationToken,
}

impl Conn {
    pub(crate) fn send(&self, v: &Value) {
        if !self.silent.load(Ordering::Acquire) {
            let _ = self.out.send(Out::Text(v.to_string()));
        }
    }

    fn goodbye(&self) {
        let _ = self.out.send(Out::Goodbye);
    }

    /// Drops the signalling; a kept connection only says goodbye.
    pub(crate) fn close_socket(&self) {
        if self.kept.load(Ordering::Acquire) {
            self.goodbye();
        } else {
            self.socket.cancel();
        }
    }

    pub(crate) fn send_leave(&self, reason: &str) {
        self.send(&json!({"leave": {"reason": reason, "canReconnect": false}}));
    }

    /// Stops every frame, pongs included.
    pub(crate) fn go_silent(&self) {
        self.silent.store(true, Ordering::Release);
    }

    /// Closes the peer connections, which the client is told over DTLS, and
    /// leaves the signalling up.
    pub(crate) fn close_peers(&self) {
        let ends = lock(&self.ends);
        for peer in [&ends.publisher, &ends.subscriber].into_iter().flatten() {
            peer.close();
        }
    }

    pub(crate) fn send_left(&self, identity: &str, sid: &str) {
        self.send(&json!({"participantLeft": {"userId": identity, "sid": sid}}));
    }

    fn close(&self) {
        self.gone.store(true, Ordering::Release);
        self.socket.cancel();
        self.close_peers();
    }

    fn is_gone(&self) -> bool {
        self.gone.load(Ordering::Acquire)
    }
}

#[derive(Default)]
struct State {
    conns: Vec<Arc<Conn>>,
    /// Connections made by each identity.
    seq: HashMap<String, usize>,
    refuse: (usize, u16),
    upgrades: usize,
    upgrade: Option<(String, Vec<(String, String)>)>,
    replaced: HashMap<String, usize>,
    offers: Vec<String>,
    channels: Vec<SeenChannel>,
    ping: Option<(u64, u64)>,
    talks: bool,
    ice: Vec<Value>,
    tcp: Option<(SocketAddr, TcpNamed)>,
}

/// Where the media server names its passive TCP candidate.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum TcpNamed {
    InSdp,
    Trickled,
}

fn tcp_line(at: SocketAddr) -> String {
    format!(
        "candidate:2 1 tcp 1671430143 {} {} typ host tcptype passive",
        at.ip(),
        at.port()
    )
}

pub(crate) struct FakeSfu {
    state: Arc<Mutex<State>>,
    port: u16,
    stop: CancellationToken,
}

impl Drop for FakeSfu {
    fn drop(&mut self) {
        self.stop.cancel();
        for c in &lock(&self.state).conns {
            c.close();
        }
    }
}

pub(crate) fn plain_streams() {
    stream::set_tls_connector(Some(Arc::new(|mut tcp: TcpStream, _, offer| {
        Box::pin(async move {
            // At the silent front's address, a handshake: a hello, and the
            // byte that says the connection is one it forwards.
            if tcp.peer_addr()?.ip() == crate::testing::FRONT {
                tcp.write_all(b"h").await?;
                tcp.read_exact(&mut [0]).await?;
            }
            // What the shipped connector says after its handshake.
            stream::log_tls_picked(offer, Some(b"http/1.1"));
            Ok(Dialed {
                stream: Box::new(tcp),
                h2: false,
            })
        })
    })));
}

fn sid_of(identity: &str, n: usize) -> String {
    let mut sid = format!("PA_{identity}");
    if n > 1 {
        sid.push(char::from(b'a' + u8::try_from((n - 1) % 26).unwrap_or(0)));
    }
    sid
}

fn joined_frame(identity: &str, sid: &str) -> Value {
    json!({"participantJoined": {"participant": {"userId": identity, "sid": sid}}})
}

impl FakeSfu {
    pub(crate) async fn start() -> FakeSfu {
        plain_streams();
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state: Arc<Mutex<State>> = Arc::default();
        let stop = CancellationToken::new();
        let (accepted, stopped) = (state.clone(), stop.clone());
        tokio::spawn(async move {
            loop {
                let socket = tokio::select! {
                    s = listener.accept() => s,
                    () = stopped.cancelled() => return,
                };
                let Ok((socket, _)) = socket else { return };
                tokio::spawn(serve(accepted.clone(), socket));
            }
        });
        FakeSfu { state, port, stop }
    }

    pub(crate) fn url(&self) -> String {
        format!("wss://127.0.0.1:{}/rtc", self.port)
    }

    pub(crate) fn refuse_upgrades(&self, n: usize, status: u16) {
        lock(&self.state).refuse = (n, status);
    }

    pub(crate) fn dials(&self) -> usize {
        lock(&self.state).upgrades
    }

    /// The last upgrade: its target and headers.
    pub(crate) async fn upgrade_seen(&self) -> (String, Vec<(String, String)>) {
        loop {
            if let Some(seen) = lock(&self.state).upgrade.clone() {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// How many connections `identity` has made.
    pub(crate) fn joined(&self, identity: &str) -> usize {
        lock(&self.state).seq.get(identity).copied().unwrap_or(0)
    }

    pub(crate) fn live(&self, identity: &str) -> Option<Arc<Conn>> {
        lock(&self.state)
            .conns
            .iter()
            .rev()
            .find(|c| c.identity == identity && !c.is_gone())
            .cloned()
    }

    /// Whether both channels toward `identity` are open.
    pub(crate) fn subscribed(&self, identity: &str) -> bool {
        self.live(identity)
            .is_some_and(|c| lock(&c.ends).lanes.iter().all(Option::is_some))
    }

    pub(crate) fn publisher_seen(&self) -> (Vec<String>, Vec<SeenChannel>) {
        let state = lock(&self.state);
        (state.offers.clone(), state.channels.clone())
    }

    /// Every connection says something five times a second.
    pub(crate) fn chatter(&self) {
        lock(&self.state).talks = true;
    }

    /// The ping interval and timeout of the next joins, in seconds.
    pub(crate) fn timing(&self, interval: u64, timeout: u64) {
        lock(&self.state).ping = Some((interval, timeout));
    }

    pub(crate) fn ice_servers(&self, servers: Vec<Value>) {
        lock(&self.state).ice = servers;
    }

    /// The next joins name a passive TCP candidate at `at`.
    pub(crate) fn tcp_candidate(&self, at: SocketAddr, named: TcpNamed) {
        lock(&self.state).tcp = Some((at, named));
    }

    pub(crate) fn replacements(&self, data: &str) -> usize {
        lock(&self.state).replaced.get(data).copied().unwrap_or(0)
    }

    fn others(&self, identity: &str) -> Vec<Arc<Conn>> {
        lock(&self.state)
            .conns
            .iter()
            .filter(|c| c.identity != identity && !c.is_gone())
            .cloned()
            .collect()
    }

    /// Tells the others that `identity` left.
    pub(crate) fn participant_gone(&self, identity: &str) {
        let sid = self
            .live(identity)
            .map_or_else(|| format!("PA_{identity}"), |c| c.sid.clone());
        for c in self.others(identity) {
            c.send_left(identity, &sid);
        }
    }

    /// Tells the others that `identity` came back under a new sid, and
    /// nothing of the old one.
    pub(crate) fn participant_back(&self, identity: &str) {
        let sid = {
            let mut state = lock(&self.state);
            let n = state.seq.entry(identity.to_owned()).or_default();
            *n += 1;
            // Always lettered (`participantBack`): a sid of its own even
            // for a member the fake never admitted.
            let letter = char::from(b'a' + u8::try_from((*n - 1) % 26).unwrap_or(0));
            format!("PA_{identity}{letter}")
        };
        for c in self.others(identity) {
            c.send(&joined_frame(identity, &sid));
        }
    }
}

async fn read_head(socket: &mut TcpStream) -> Option<(String, Vec<(String, String)>)> {
    let mut got = Vec::new();
    let mut byte = [0u8; 1];
    while !got.ends_with(b"\r\n\r\n") {
        if got.len() > 16 << 10 || socket.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        got.push(byte[0]);
    }
    let head = String::from_utf8(got).ok()?;
    let mut lines = head.split("\r\n");
    let target = lines.next()?.split(' ').nth(1)?.to_owned();
    let headers = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect();
    Some((target, headers))
}

async fn read_frame(socket: &mut OwnedReadHalf) -> Option<(u8, Vec<u8>)> {
    let mut head = [0u8; 2];
    socket.read_exact(&mut head).await.ok()?;
    let len = match head[1] & 0x7f {
        126 => u64::from(socket.read_u16().await.ok()?),
        127 => socket.read_u64().await.ok()?,
        n => u64::from(n),
    };
    let mut mask = [0u8; 4];
    if head[1] & 0x80 != 0 {
        socket.read_exact(&mut mask).await.ok()?;
    }
    let mut payload = vec![0u8; usize::try_from(len).ok().filter(|n| *n <= 1 << 20)?];
    socket.read_exact(&mut payload).await.ok()?;
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    Some((head[0] & 0x0f, payload))
}

async fn write_frame(socket: &mut OwnedWriteHalf, opcode: u8, payload: &[u8]) -> Option<()> {
    let mut frame = vec![0x80 | opcode];
    match payload.len() {
        n if n < 126 => frame.push(n as u8),
        n if n <= 0xffff => {
            frame.push(126);
            frame.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            frame.push(127);
            frame.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(payload);
    socket.write_all(&frame).await.ok()
}

fn query<'a>(target: &'a str, name: &str) -> &'a str {
    target
        .split_once('?')
        .and_then(|(_, q)| {
            q.split('&')
                .filter_map(|p| p.split_once('='))
                .find(|(n, _)| *n == name)
        })
        .map_or("", |(_, v)| v)
}

async fn serve(state: Arc<Mutex<State>>, mut socket: TcpStream) {
    let Some((target, headers)) = read_head(&mut socket).await else {
        return;
    };
    let refuse = {
        let mut state = lock(&state);
        state.upgrades += 1;
        state.upgrade = Some((target.clone(), headers.clone()));
        let refuse = state.refuse.0 > 0;
        if refuse {
            state.refuse.0 -= 1;
        }
        refuse.then_some(state.refuse.1)
    };
    if let Some(status) = refuse {
        let answer = format!("HTTP/1.1 {status} No\r\nContent-Length: 0\r\n\r\n");
        let _ = socket.write_all(answer.as_bytes()).await;
        return;
    }
    let key = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("Sec-WebSocket-Key"))
        .map_or("", |(_, v)| v);
    let mut hash = Sha1::new();
    hash.update(key.as_bytes());
    hash.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64::engine::general_purpose::STANDARD.encode(hash.finalize());
    let answer = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if socket.write_all(answer.as_bytes()).await.is_err() {
        return;
    }
    let data = query(&target, "roomData").to_owned();
    let (mut reader, mut writer) = socket.into_split();
    let (out, mut outgoing) = mpsc::unbounded_channel();
    let (conn, old, others) = admit(&state, data, out);
    let closed = conn.socket.clone();
    tokio::spawn(async move {
        loop {
            let next = tokio::select! {
                n = outgoing.recv() => n,
                () = closed.cancelled() => return,
            };
            let written = match next {
                Some(Out::Text(text)) => write_frame(&mut writer, 1, text.as_bytes()).await,
                Some(Out::Goodbye) => write_frame(&mut writer, 8, &1000u16.to_be_bytes()).await,
                None => return,
            };
            if written.is_none() {
                return;
            }
        }
    });
    if let Some(old) = old {
        old.send_leave("SIGNALING_SESSION_REPLACED");
        old.goodbye();
        // The frames go out before the socket does.
        tokio::time::sleep(Duration::from_millis(50)).await;
        old.close();
    }
    welcome(&state, &conn, &others);
    tokio::spawn(chat(state.clone(), conn.clone()));
    for other in &others {
        other.send(&joined_frame(&conn.identity, &conn.sid));
    }
    offer_subscriber(&state, &conn);
    loop {
        let frame = tokio::select! {
            f = read_frame(&mut reader) => f,
            () = conn.socket.cancelled() => None,
        };
        match frame {
            Some((1, payload)) => {
                if let Ok(v) = serde_json::from_slice(&payload) {
                    handle(&state, &conn, v);
                }
            }
            Some((8, _)) | None => break,
            Some(_) => {}
        }
    }
    if !conn.kept.load(Ordering::Acquire) {
        conn.close();
    }
}

type Admitted = (Arc<Conn>, Option<Arc<Conn>>, Vec<Arc<Conn>>);

fn admit(state: &Mutex<State>, data: String, out: mpsc::UnboundedSender<Out>) -> Admitted {
    let mut state = lock(state);
    let identity = data.split('.').nth(1).unwrap_or("").to_owned();
    let n = state.seq.entry(identity.clone()).or_default();
    *n += 1;
    let sid = sid_of(&identity, *n);
    let conn = Arc::new(Conn {
        identity: identity.clone(),
        sid,
        data,
        out,
        ends: Mutex::default(),
        gone: AtomicBool::new(false),
        silent: AtomicBool::new(false),
        kept: AtomicBool::new(false),
        socket: CancellationToken::new(),
    });
    let mut old = None;
    let mut others = Vec::new();
    let mut replaced = Vec::new();
    for other in state.conns.iter().filter(|c| !c.is_gone()) {
        if other.identity == identity {
            old = Some(other.clone());
            replaced.push(other.data.clone());
        } else {
            others.push(other.clone());
        }
    }
    for data in replaced {
        *state.replaced.entry(data).or_default() += 1;
    }
    state.conns.push(conn.clone());
    (conn, old, others)
}

fn welcome(state: &Mutex<State>, conn: &Conn, others: &[Arc<Conn>]) {
    let (interval, timeout, ice) = {
        let state = lock(state);
        let (interval, timeout) = state.ping.unwrap_or((5, 15));
        (interval, timeout, state.ice.clone())
    };
    let list: Vec<Value> = others
        .iter()
        .map(|o| json!({"sid": o.sid, "identity": o.identity, "state": "ACTIVE"}))
        .collect();
    conn.send(&json!({"joinResponse": {}}));
    conn.send(&json!({"join": {
        "participant": {"identity": conn.identity, "sid": conn.sid},
        "otherParticipants": list, "iceServers": ice,
        "pingInterval": interval, "pingTimeout": timeout,
    }}));
}

/// Keeps the socket talking, so that only going silent makes it silent.
async fn chat(state: Arc<Mutex<State>>, conn: Arc<Conn>) {
    let talks = lock(&state).talks;
    while talks && !conn.is_gone() {
        conn.send(&json!({"speakersChanged": {}}));
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// One server side peer connection on loopback.
fn peer(name: &'static str) -> (Peer, mpsc::Receiver<PeerEvent>) {
    let (peer, events) = Peer::start(&PeerConfig {
        name,
        crypto: olc_rtc::crypto(),
        dtls_version: DtlsVersion::Dtls12,
        host_ip: LOOPBACK,
        sctp_max_buffered: 1 << 20,
        turn: Vec::new(),
        relay_only: false,
        ice_mode: IceMode::Udp,
    })
    .unwrap();
    peer.hide_addresses();
    (peer, events)
}

/// The host candidate, trickled under `target`; the publisher's frames carry
/// none.
fn trickle(conn: &Conn, peer: &Peer, target: &str) {
    let Ok(Some(line)) = peer.gather() else {
        return;
    };
    send_trickle(conn, &line, target);
}

fn send_trickle(conn: &Conn, line: &str, target: &str) {
    let init = json!({"candidate": line, "sdpMid": "0", "sdpMLineIndex": 0}).to_string();
    let mut body = json!({"candidateInit": init});
    if !target.is_empty() {
        body["target"] = json!(target);
    }
    conn.send(&json!({"trickle": body}));
}

/// The description as sent: with the TCP candidate when it is named there.
/// Its one media section ends the text.
fn described(state: &Mutex<State>, sdp: String) -> String {
    match lock(state).tcp {
        Some((at, TcpNamed::InSdp)) => format!("{sdp}a={}\r\n", tcp_line(at)),
        _ => sdp,
    }
}

/// Trickles the TCP candidate under `target` when it is named that way.
fn trickle_tcp(state: &Mutex<State>, conn: &Conn, target: &str) {
    let tcp = lock(state).tcp;
    if let Some((at, TcpNamed::Trickled)) = tcp {
        send_trickle(conn, &tcp_line(at), target);
    }
}

fn offer_subscriber(state: &Mutex<State>, conn: &Arc<Conn>) {
    let (peer, mut events) = peer("fake-subscriber");
    let channel = |label: &str| ChannelConfig {
        label: label.into(),
        ordered: true,
        reliability: Reliability::Reliable,
        negotiated: None,
        protocol: String::new(),
    };
    let offered = peer.with_rtc(|rtc| {
        let mut api = rtc.sdp_api();
        api.add_channel_with_config(channel(olc_lkdata::LABEL_RELIABLE));
        api.add_channel_with_config(channel(olc_lkdata::LABEL_LOSSY));
        api.apply()
    });
    let Some((offer, pending)) = offered else {
        return;
    };
    {
        let mut ends = lock(&conn.ends);
        ends.subscriber = Some(peer.clone());
        ends.pending = Some(pending);
    }
    let opened = conn.clone();
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            if let PeerEvent::ChannelOpen(id, label) = event {
                let lane = usize::from(label == olc_lkdata::LABEL_LOSSY);
                lock(&opened.ends).lanes[lane] = Some(id);
            }
        }
    });
    let sdp = described(state, offer.to_sdp_string());
    conn.send(&json!({"offer": {"type": "offer", "sdp": sdp}}));
    trickle(conn, &peer, SUBSCRIBER);
    trickle_tcp(state, conn, SUBSCRIBER);
}

fn answer_publisher(state: &Arc<Mutex<State>>, conn: &Arc<Conn>, sdp: &str) {
    lock(state).offers.push(sdp.to_owned());
    let (peer, mut events) = peer("fake-publisher");
    let Ok(offer) = SdpOffer::from_sdp_string(sdp) else {
        return;
    };
    let Ok(answer) = peer.with_rtc(|rtc| rtc.sdp_api().accept_offer(offer)) else {
        return;
    };
    let waits = {
        let mut ends = lock(&conn.ends);
        ends.publisher = Some(peer.clone());
        ends.publisher_described = true;
        std::mem::take(&mut ends.publisher_waits)
    };
    for line in &waits {
        add(&peer, line);
    }
    let (from, seen, incoming) = (conn.clone(), state.clone(), peer.clone());
    tokio::spawn(async move {
        let mut lossy = Vec::new();
        while let Some(event) = events.recv().await {
            match event {
                PeerEvent::ChannelOpen(id, label) => {
                    let config =
                        incoming.with_rtc(|rtc| rtc.channel(id).and_then(|c| c.config().cloned()));
                    if label == olc_lkdata::LABEL_LOSSY {
                        lossy.push(id);
                    }
                    lock(&seen).channels.push(SeenChannel {
                        label,
                        ordered: config.as_ref().is_some_and(|c| c.ordered),
                        max_retransmits: config.and_then(|c| match c.reliability {
                            Reliability::MaxRetransmits { retransmits } => Some(retransmits),
                            _ => None,
                        }),
                    });
                }
                PeerEvent::Data(message) => {
                    let is_lossy = lossy.contains(&message.channel);
                    forward(&seen, &from, &message.data, is_lossy).await;
                }
                _ => {}
            }
        }
    });
    let sdp = described(state, answer.to_sdp_string());
    conn.send(&json!({"answer": {"type": "answer", "sdp": sdp}}));
    trickle(conn, &peer, "");
    trickle_tcp(state, conn, "");
}

fn add(peer: &Peer, line: &str) {
    if let Ok(c) = Candidate::from_sdp_string(line) {
        peer.add_remote_candidate(c);
    }
}

fn handle(state: &Arc<Mutex<State>>, conn: &Arc<Conn>, v: Value) {
    let sdp = |k: &str| v[k]["sdp"].as_str().map(str::to_owned);
    if let Some(sdp) = sdp("offer") {
        answer_publisher(state, conn, &sdp);
    } else if let Some(sdp) = sdp("answer") {
        take_answer(conn, &sdp);
    } else if let Some(init) = v["trickle"]["candidateInit"].as_str() {
        let line = serde_json::from_str::<Value>(init)
            .ok()
            .and_then(|i| i["candidate"].as_str().map(str::to_owned));
        let Some(line) = line else { return };
        let mut ends = lock(&conn.ends);
        if v["trickle"]["target"] == SUBSCRIBER {
            match (&ends.subscriber, &ends.pending) {
                (Some(peer), None) => add(peer, &line),
                _ => ends.subscriber_waits.push(line),
            }
        } else {
            match &ends.publisher {
                Some(peer) if ends.publisher_described => add(peer, &line),
                _ => ends.publisher_waits.push(line),
            }
        }
    } else if let Some(at) = v["pingReq"]["timestamp"].as_i64() {
        let at = at.to_string();
        conn.send(&json!({"pongResp": {"timestamp": at, "lastPingTimestamp": at}}));
    }
}

fn take_answer(conn: &Conn, sdp: &str) {
    let Ok(answer) = SdpAnswer::from_sdp_string(sdp) else {
        return;
    };
    let (peer, pending, waits) = {
        let mut ends = lock(&conn.ends);
        (
            ends.subscriber.clone(),
            ends.pending.take(),
            std::mem::take(&mut ends.subscriber_waits),
        )
    };
    let (Some(peer), Some(pending)) = (peer, pending) else {
        return;
    };
    if peer
        .with_rtc(|rtc| rtc.sdp_api().accept_answer(pending, answer))
        .is_ok()
    {
        for line in &waits {
            add(&peer, line);
        }
    }
}

/// The protobuf fields of `b`, length-delimited and varint ones.
fn fields(mut b: &[u8]) -> Vec<(u64, u64, &[u8])> {
    fn varint(b: &mut &[u8]) -> Option<u64> {
        let mut v = 0;
        for i in 0..10 {
            let (first, rest) = b.split_first()?;
            *b = rest;
            v |= u64::from(first & 0x7f) << (7 * i);
            if *first < 0x80 {
                return Some(v);
            }
        }
        None
    }
    let mut out = Vec::new();
    while !b.is_empty() {
        let Some(tag) = varint(&mut b) else { break };
        let Some(v) = varint(&mut b) else { break };
        match tag & 7 {
            0 => out.push((tag >> 3, v, &b[..0])),
            2 => {
                let n = (v as usize).min(b.len());
                out.push((tag >> 3, v, &b[..n]));
                b = &b[n..];
            }
            _ => break,
        }
    }
    out
}

fn field(out: &mut Vec<u8>, number: u64, value: &[u8]) {
    fn varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
    varint(out, number << 3 | 2);
    varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

/// Relays one packet of `from`, stamped with its sid and identity, to those
/// it names, or to everyone else.
async fn forward(state: &Mutex<State>, from: &Arc<Conn>, frame: &[u8], lossy: bool) {
    let outer = fields(frame);
    let Some(user) = outer.iter().find(|f| f.0 == 2) else {
        return;
    };
    let dest: Vec<&[u8]> = outer.iter().filter(|f| f.0 == 5).map(|f| f.2).collect();
    let mut stamped = Vec::new();
    field(&mut stamped, 1, from.sid.as_bytes());
    for f in fields(user.2).iter().filter(|f| f.0 != 1 && f.0 != 5) {
        field(&mut stamped, f.0, f.2);
    }
    field(&mut stamped, 5, from.identity.as_bytes());
    let mut out = Vec::new();
    if lossy {
        out.extend_from_slice(&[0x08, 0x01]);
    }
    field(&mut out, 2, &stamped);
    field(&mut out, 4, from.identity.as_bytes());
    for d in &dest {
        field(&mut out, 5, d);
    }
    let conns = lock(state).conns.clone();
    for c in conns {
        if Arc::ptr_eq(&c, from)
            || c.is_gone()
            || (!dest.is_empty() && !dest.contains(&c.identity.as_bytes()))
        {
            continue;
        }
        let (peer, channel) = {
            let ends = lock(&c.ends);
            (ends.subscriber.clone(), ends.lanes[usize::from(lossy)])
        };
        let (Some(peer), Some(channel)) = (peer, channel) else {
            continue;
        };
        if peer.wait_buffered(channel, 512 << 10).await.is_ok() {
            let _ = peer.write(channel, true, &out);
        }
    }
}
