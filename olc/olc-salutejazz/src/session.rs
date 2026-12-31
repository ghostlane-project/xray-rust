// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The SaluteJazz session (salutejazz.go, signaling.go, media.go, data.go,
//! window.go at 2d4266af): one [`Link`] over a sequence of generations,
//! each a connector WebSocket, a subscriber peer connection the SFU offers
//! and a publisher peer connection this side offers. A reconnect tears the
//! generation down and joins again.
//!
//! # Tasks per generation
//!
//! - the signalling reader (`readLoop`), the keepalive (`pingLoop`) and the
//!   publisher's negotiation (`negotiate`);
//! - one event loop per peer connection: the subscriber's delivers each
//!   message to the client in channel order and answers relay-window marks
//!   behind them, so a mark is echoed only once what came before it has been
//!   taken (Go's blocking `OnMessage`).
//!
//! # Memory
//!
//! Beyond each peer's own ([`olc_rtc::peer`]): the publisher's SCTP send
//! buffer [`PUB_SCTP_BUFFERED`], the WebSocket's message buffer
//! ([`WS_READ_LIMIT`] at most, grown as messages need), the candidates
//! queued before a remote description ([`MAX_PENDING_ICE`] per peer), and the
//! data half's per-attempt state ([`olc_lkdata`]): the roster's departed set
//! ([`LEFT_KEPT`]) and the relay window's per-peer state
//! ([`crate::relaywin`]). The lanes, the roster, the peer binding and the
//! window's wire are [`olc_lkdata`]'s.

use ghostlane_atomic64::AtomicI64;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use olc_lkdata::{Lanes, Participant, Plane};

use olc_net::link::{DataSink, DatagramSink, LinkEvent};
use olc_net::stream::BoxStream;
use olc_net::ws;
use olc_rtc::pcstate::PcWatcher;
use olc_rtc::peer::{Peer, PeerConfig, PeerEvent};
use olc_rtc::str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use olc_rtc::str0m::channel::{ChannelConfig, Reliability};
use olc_rtc::str0m::Candidate;
use olc_rtc::{CryptoProvider, DtlsVersion};
use serde::Serialize;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::auth::Credentials;
use crate::wire::{self, event, method, TARGET_PUBLISHER, TARGET_SUBSCRIBER};

pub use olc_lkdata::{
    relay_timing, DATAGRAM_SLACK, HIGH_WATER, LABEL_LOSSY, LABEL_RELIABLE, LEFT_KEPT, PEER_POLL,
    PUB_SCTP_BUFFERED, RELAY_DEAD_AFTER, RELAY_HORIZON, RELAY_MARK_EVERY, RELAY_PROBE_AFTER,
    RELAY_RETRY, RELAY_WINDOW, SUB_SCTP_BUFFERED,
};

/// `webOrigin`.
pub const WEB_ORIGIN: &str = "https://salutejazz.ru";
/// `webUserAgent`.
pub const WEB_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";

/// `wsHandshakeTimeout`.
pub const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// `wsWriteTimeout`.
pub const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
/// `wsReadTimeout`: the connector pongs every 5 s ping, so 25 s of silence
/// is a dead socket.
pub const WS_READ_TIMEOUT: Duration = Duration::from_secs(25);
/// `wsReadLimit`: the largest connector message (an SDP with every
/// candidate, a roster), 8 MiB; the buffer grows to what a message needs.
pub const WS_READ_LIMIT: usize = 8 << 20;
/// `pingInterval`.
pub const PING_INTERVAL: Duration = Duration::from_secs(5);
/// `pongTimeout`.
pub const PONG_TIMEOUT: Duration = Duration::from_secs(15);
/// `answerTimeout`.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
/// `joinTimeout`.
pub const JOIN_TIMEOUT: Duration = Duration::from_secs(30);
/// `maxReconnects` within [`RECONNECT_WINDOW`].
pub const MAX_RECONNECTS: u32 = 10;
/// `reconnectFailureWindow`: the reconnect count starts again after this
/// long without a request.
pub const RECONNECT_WINDOW: Duration = Duration::from_secs(5 * 60);
/// `reconnectBackoffStep`: the n-th attempt in a window waits n × this.
pub const RECONNECT_STEP: Duration = Duration::from_secs(2);
/// `reconnectBackoffMax`.
pub const RECONNECT_MAX: Duration = Duration::from_secs(30);
/// How long an ICE path may stay disconnected before the peer connection
/// counts as failed, the state change that makes the engine reconnect
/// (`onPeerConnectionState`): the peer-state watcher's, shared by every
/// carrier.
pub use olc_rtc::pcstate::ICE_FAILED_AFTER;

/// Candidates kept per peer connection before its remote description: an
/// SFU trickles one per address family and transport (LiveKit: a handful);
/// beyond this they are dropped (Go keeps every one).
pub const MAX_PENDING_ICE: usize = 32;
/// The engine's errors, with Go's words.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `ErrURLRequired`.
    #[error("salutejazz connector URL required")]
    UrlRequired,
    /// `ErrRoomIDRequired`.
    #[error("salutejazz room code required")]
    RoomIdRequired,
    /// `ErrPasswordRequired`.
    #[error("salutejazz room password required")]
    PasswordRequired,
    /// `ErrWebSocketClosed`.
    #[error("salutejazz signaling websocket closed")]
    WebSocketClosed,
    /// `ErrSessionClosed`.
    #[error("salutejazz session closed")]
    SessionClosed,
    /// `ErrJoinTimeout`.
    #[error("salutejazz join timeout")]
    JoinTimeout,
    /// `ErrPongTimeout`.
    #[error("salutejazz ping was not answered")]
    PongTimeout,
    /// `ErrNoAnswer`.
    #[error("salutejazz publisher offer was not answered")]
    NoAnswer,
    /// `ErrNoDescription`.
    #[error("salutejazz description missing")]
    NoDescription,
    /// `ErrNoDataChannel`.
    #[error("salutejazz data channel not ready")]
    NoDataChannel,
    /// [`Config::max_joins`] joins were started already.
    #[error("salutejazz join budget spent: {0} joins")]
    JoinBudget(u32),
    /// `ErrDestinationEnded`.
    #[error("salutejazz destination's session ended while the send was held")]
    DestinationEnded,
    /// `engine.ErrInvalidPeerID`.
    #[error("invalid peer id: empty identity")]
    InvalidPeerId,
    /// The dial (`salutejazz dial connector: ...`).
    #[error("salutejazz dial connector: {0}")]
    Dial(String),
    /// A malformed room reference (`auth.ErrRoomIDRequired: ...`); it never
    /// carries the reference.
    #[error("room ID required: {0}")]
    RoomRef(String),
    /// The auth provider's preconnect.
    #[error("{0}")]
    Auth(String),
    /// Anything else, worded.
    #[error("{0}")]
    Other(String),
}

/// The data half's refusals in this engine's words.
fn lanes_error(e: olc_lkdata::Error) -> Error {
    match e {
        olc_lkdata::Error::Closed => Error::SessionClosed,
        olc_lkdata::Error::NoChannel => Error::NoDataChannel,
        olc_lkdata::Error::Ended => Error::DestinationEnded,
        olc_lkdata::Error::EmptyPeerId => Error::InvalidPeerId,
        olc_lkdata::Error::WaitTimeout => {
            Error::Other("salutejazz wait for peer: context deadline exceeded".into())
        }
        olc_lkdata::Error::Send(e) => Error::Other(format!("salutejazz data channel send: {e}")),
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        let kind = match e {
            Error::SessionClosed | Error::WebSocketClosed => io::ErrorKind::BrokenPipe,
            Error::NoDataChannel => io::ErrorKind::NotConnected,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, e.to_string())
    }
}

/// What the engine joins with (`engine.Config` after the auth provider):
/// the connector, the room's code and password, the display name. Its
/// `Debug` leaves the password out.
#[derive(Clone)]
pub struct Config {
    /// The connector's WebSocket URL (`cfg.URL`).
    pub url: String,
    /// The room code (`Extra["roomID"]`).
    pub room_id: String,
    /// The room's password (`cfg.Token`).
    pub password: String,
    /// The display name (`cfg.Name`, `names.Generate()` in Go).
    pub name: String,
    /// The host candidates' address; the default route's when `None`.
    pub host_ip: Option<IpAddr>,
    /// Only relayed candidates (`iceTransportPolicy: "relay"`): no host
    /// candidate is trickled, so every path goes through the carrier's TURN
    /// servers. Go's engine has no such setting (pion's default, `all`);
    /// tests use it to prove the relay path.
    pub relay_only: bool,
    /// The most joins this process may start on the connector, all links
    /// and runs together; 0 is no limit (Go has none). A live test against
    /// the real service spends a fixed number and no more: past it a join
    /// fails without dialing.
    pub max_joins: u32,
    /// Asks for the room's credentials again before a rejoin
    /// (`Config.Refresh`): the preconnect the official client makes before
    /// every join, which names the connector. `None` rejoins on what the
    /// link was given.
    pub refresh: Option<Refresh>,
}

/// What a [`Refresh`] returns: the room's credentials, fetched again.
pub type RefreshFuture = Pin<Box<dyn Future<Output = Result<Credentials, Error>> + Send>>;

/// [`Config::refresh`]: asks for the room's credentials again.
pub type Refresh = Arc<dyn Fn() -> RefreshFuture + Send + Sync>;

/// The credentials a join uses: the link's, then each refresh's.
struct Creds {
    url: String,
    password: String,
    room_id: String,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("url", &self.url)
            .field("room_id", &self.room_id)
            .field("name", &self.name)
            .field("host_ip", &self.host_ip)
            .field("relay_only", &self.relay_only)
            .field("max_joins", &self.max_joins)
            .field("refresh", &self.refresh.is_some())
            .finish_non_exhaustive()
    }
}

/// A SaluteJazz link: the engine session the client's lanes run over.
pub struct Link {
    sh: Arc<Shared>,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("room", &lock(&self.sh.creds).room_id.len())
            .finish_non_exhaustive()
    }
}

struct Shared {
    cfg: Config,
    /// The url, password and room the next join uses.
    creds: Mutex<Creds>,
    crypto: Arc<CryptoProvider>,
    events: mpsc::Sender<LinkEvent>,
    cur: Mutex<Option<Arc<Gen>>>,
    closed: Arc<AtomicBool>,
    terminated: AtomicBool,
    ended: AtomicBool,
    reconnecting: AtomicBool,
    requests: mpsc::Sender<()>,
    stop: CancellationToken,
    /// The data half; its `moved` says a generation's lanes opened or went
    /// (for [`Link::wait_ready`]).
    lanes: Lanes,
}

struct Gen {
    /// The address both its peer connections are bound to.
    host_ip: IpAddr,
    /// The plane's own signal: the generation and its data half end as one.
    done: CancellationToken,
    plane: Arc<Plane>,
    ws: Mutex<Option<ws::Writer<BoxStream>>>,
    group: Mutex<String>,
    join_req: Mutex<String>,
    sub: Mutex<Option<Peer>>,
    pending_pub: Mutex<Option<SdpPendingOffer>>,
    answer: Mutex<Option<oneshot::Sender<String>>>,
    ice: Mutex<HashMap<&'static str, Vec<Candidate>>>,
    ice_servers: Mutex<Vec<wire::IceServer>>,
    pongs: Mutex<HashMap<i64, oneshot::Sender<()>>>,
    rtt: AtomicI64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Gen {
    fn new(plane: Plane, host_ip: IpAddr) -> Gen {
        Gen {
            host_ip,
            done: plane.done().clone(),
            plane: Arc::new(plane),
            ws: Mutex::new(None),
            group: Mutex::default(),
            join_req: Mutex::default(),
            sub: Mutex::new(None),
            pending_pub: Mutex::new(None),
            answer: Mutex::new(None),
            ice: Mutex::default(),
            ice_servers: Mutex::default(),
            pongs: Mutex::default(),
            rtt: AtomicI64::new(0),
        }
    }

    fn is_done(&self) -> bool {
        self.done.is_cancelled()
    }

    fn apply_participants(&self, list: &[wire::Participant]) {
        self.plane
            .apply_participants(list.iter().map(|p| Participant {
                sid: &p.sid,
                identity: &p.identity,
                state: &p.state,
            }));
    }

    fn publisher(&self) -> Option<Peer> {
        self.plane.publisher().map(|p| p.0)
    }
}

fn uuid4() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

impl Shared {
    /// The link's shared state, and its reconnect requests' receiver.
    fn new(cfg: Config, events: mpsc::Sender<LinkEvent>) -> (Arc<Shared>, mpsc::Receiver<()>) {
        let (req_tx, req_rx) = mpsc::channel(1);
        let closed = Arc::new(AtomicBool::new(false));
        let stop = CancellationToken::new();
        let lanes = Lanes::new(
            olc_lkdata::Config::new("salutejazz"),
            closed.clone(),
            stop.clone(),
        );
        let sh = Arc::new(Shared {
            creds: Mutex::new(Creds {
                url: cfg.url.clone(),
                password: cfg.password.clone(),
                room_id: cfg.room_id.clone(),
            }),
            cfg,
            crypto: olc_rtc::crypto(),
            events,
            cur: Mutex::new(None),
            closed,
            terminated: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            reconnecting: AtomicBool::new(false),
            requests: req_tx,
            stop,
            lanes,
        });
        (sh, req_rx)
    }
}

impl Link {
    /// `New` and `Connect`: joins the room and returns once the publisher's
    /// reliable lane is open; the reconnect watcher runs from then on and
    /// reports to `events`.
    ///
    /// # Errors
    /// A missing setting, the dial, the join's refusal or its timeout.
    pub async fn connect(cfg: Config, events: mpsc::Sender<LinkEvent>) -> Result<Arc<Link>, Error> {
        if cfg.url.is_empty() {
            return Err(Error::UrlRequired);
        }
        if cfg.password.is_empty() {
            return Err(Error::PasswordRequired);
        }
        if cfg.room_id.is_empty() {
            return Err(Error::RoomIdRequired);
        }
        olc_rtc::init();
        let (sh, req_rx) = Shared::new(cfg, events);
        if let Err(e) = sh.connect_gen().await {
            sh.terminate();
            return Err(e);
        }
        tokio::spawn(watch(sh.clone(), req_rx));
        Ok(Arc::new(Link { sh }))
    }

    /// Where reliable messages go (`OnData`).
    pub fn set_data(&self, sink: Option<Arc<dyn DataSink>>) {
        self.sh.lanes.set_data(sink);
    }

    /// Where datagrams go (`OnDatagram`).
    pub fn set_datagram(&self, sink: Option<DatagramSink>) {
        self.sh.lanes.set_datagram(sink);
    }

    /// This side's identity in the room (`LocalPeerID`).
    #[must_use]
    pub fn local_peer_id(&self) -> String {
        self.sh
            .lanes
            .local_peer_id(self.sh.current_plane().as_deref())
    }

    /// Waits until the first hello can reach somebody (olc-client's
    /// `PipeLink::wait_peer_settled`, without its fixed delay): another
    /// participant in the current generation's roster and this end's data
    /// path up (both reliable lanes); on while either is missing or no
    /// generation is up; the caller bounds it. Go sends the hello once its
    /// own lanes are up and does not look at the roster. The roster says
    /// when the server joined, not when its lanes are up: the fake SFU lists
    /// everyone `ACTIVE` from its join, the real SFU's states have not been
    /// seen, and the server sends nothing before a hello, so there is no
    /// signal for the far end's data path.
    pub async fn wait_peer_settled(&self) {
        self.sh
            .lanes
            .wait_peer_settled(|| self.sh.current_plane())
            .await;
    }

    /// `PeerSeen`: the confirmed server is in the room.
    #[must_use]
    pub fn peer_seen(&self) -> bool {
        self.sh.lanes.peer_seen(self.sh.current_plane().as_deref())
    }

    /// `CanSend`: the reliable lane is open and under its high water.
    #[must_use]
    pub fn can_send(&self) -> bool {
        self.sh.lanes.can_send(self.sh.current_plane().as_deref())
    }

    /// Waits up to `timeout` for [`Link::can_send`].
    pub async fn wait_ready(&self, timeout: Duration) -> bool {
        self.sh
            .lanes
            .wait_ready(|| self.sh.current_plane(), timeout)
            .await
    }

    /// `Send`: one message on the reliable lane to the confirmed server.
    ///
    /// # Errors
    /// No open lane, a closed session, the destination gone while held.
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        self.sh
            .publish(data, None, true)
            .await
            .map_err(io::Error::from)
    }

    /// `SendDatagram`: one message on the lossy lane; dropped, not failed,
    /// over budget.
    ///
    /// # Errors
    /// No open lane, a closed session.
    pub async fn send_datagram(&self, data: &[u8]) -> io::Result<()> {
        self.sh
            .publish(data, Some(olc_lkdata::lk::DATAGRAM_TOPIC), false)
            .await
            .map_err(io::Error::from)
    }

    /// `ConfirmPeer`: sends go to `peer_id` from now on, and it gets a first
    /// window mark.
    ///
    /// # Errors
    /// An empty id or a closed session.
    pub async fn confirm_peer(&self, peer_id: &str) -> Result<(), Error> {
        self.sh
            .lanes
            .confirm_peer(self.sh.current_plane().as_deref(), peer_id)
            .map_err(lanes_error)
    }

    /// `ResetPeer`.
    pub fn reset_peer(&self) {
        self.sh.lanes.reset_peer(self.sh.current_plane().as_deref());
    }

    /// `WaitForPeer`: until a peer is confirmed or anyone else is in the
    /// room, polled every [`PEER_POLL`].
    ///
    /// # Errors
    /// The timeout (`salutejazz wait for peer: ...`) or a closed session.
    pub async fn wait_for_peer(&self, timeout: Duration) -> Result<(), Error> {
        let gone =
            || self.sh.closed.load(Ordering::Acquire) && self.sh.terminated.load(Ordering::Acquire);
        self.sh
            .lanes
            .wait_for_peer(|| self.sh.current_plane(), gone, timeout)
            .await
            .map_err(lanes_error)
    }

    /// `Reconnect`: asks the watcher for a fresh generation.
    pub fn reconnect(&self, reason: &str) {
        if self.sh.closed.load(Ordering::Acquire) {
            return;
        }
        olc_net::info!("salutejazz: reconnect requested: {reason}");
        self.sh.queue_reconnect();
    }

    /// `Close`: leaves the room and stops everything.
    pub async fn close(&self) {
        let gen = self.sh.terminate();
        if let Some(gen) = gen {
            teardown(&gen).await;
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Some(gen) = self.sh.terminate() {
            gen.done.cancel();
        }
    }
}

impl Shared {
    fn current(&self) -> Option<Arc<Gen>> {
        lock(&self.cur).clone()
    }

    fn current_plane(&self) -> Option<Arc<Plane>> {
        self.current().map(|g| g.plane.clone())
    }

    /// `publish`, to the room (the confirmed server while it is there).
    async fn publish(
        &self,
        payload: &[u8],
        topic: Option<&str>,
        reliable: bool,
    ) -> Result<(), Error> {
        let plane = self.current_plane();
        self.lanes
            .publish(plane.as_deref(), payload, topic, Vec::new(), reliable)
            .await
            .map_err(lanes_error)
    }

    fn terminate(&self) -> Option<Arc<Gen>> {
        self.terminated.store(true, Ordering::Release);
        self.closed.store(true, Ordering::Release);
        self.stop.cancel();
        self.lanes.wake();
        lock(&self.cur).take()
    }

    /// `refreshCredentials`: the room's credentials asked for again before
    /// a rejoin; a field the answer leaves empty keeps what was there
    /// (`ApplyRefreshedCredentials`).
    async fn refresh_credentials(&self) -> Result<(), Error> {
        let Some(refresh) = &self.cfg.refresh else {
            return Ok(());
        };
        let fresh = tokio::select! {
            r = refresh() => r.map_err(|e| Error::Other(format!("salutejazz reconnect refresh: {e}")))?,
            () = self.stop.cancelled() => return Err(Error::SessionClosed),
        };
        let mut held = lock(&self.creds);
        let c = &mut *held;
        for (have, got) in [
            (&mut c.url, fresh.url),
            (&mut c.password, fresh.token),
            (&mut c.room_id, fresh.room_id),
        ] {
            if !got.is_empty() {
                *have = got;
            }
        }
        Ok(())
    }

    /// `queueReconnect`: coalesced into one pending request.
    fn queue_reconnect(&self) {
        if self.closed.load(Ordering::Acquire) || self.reconnecting.load(Ordering::Acquire) {
            return;
        }
        let _ = self.requests.try_send(());
    }

    fn reconnect_attempt(&self, gen: &Gen) {
        if self.closed.load(Ordering::Acquire) || gen.is_done() {
            return;
        }
        self.queue_reconnect();
    }

    fn signal_ended(&self, reason: &str) {
        if self.ended.swap(true, Ordering::AcqRel) {
            return;
        }
        self.closed.store(true, Ordering::Release);
        self.stop.cancel();
        olc_net::info!("salutejazz: session ended: {reason}");
        let _ = self.events.try_send(LinkEvent::Ended(reason.to_owned()));
    }

    async fn send_envelope<P: Serialize>(
        &self,
        gen: &Gen,
        ev: &str,
        payload: &P,
        request_id: &str,
    ) -> Result<(), Error> {
        let group = lock(&gen.group).clone();
        let room_id = lock(&self.creds).room_id.clone();
        let env = wire::EnvOut {
            room_id: &room_id,
            payload,
            event: ev,
            group_id: &group,
            request_id,
        };
        let text = serde_json::to_string(&env)
            .map_err(|e| Error::Other(format!("salutejazz marshal {ev} payload: {e}")))?;
        let writer = lock(&gen.ws).clone().ok_or(Error::WebSocketClosed)?;
        match tokio::time::timeout(WS_WRITE_TIMEOUT, writer.send_text(&text)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(Error::Other(format!("salutejazz ws write: {e}"))),
            Err(_) => Err(Error::Other("salutejazz ws write: i/o timeout".into())),
        }
    }

    async fn send_media(&self, gen: &Gen, m: &wire::MediaIn<'_>) -> Result<(), Error> {
        self.send_envelope(gen, event::MEDIA_IN, m, &uuid4()).await
    }

    /// `Connect` for one generation.
    async fn connect_gen(self: &Arc<Self>) -> Result<(), Error> {
        let host_ip = olc_rtc::ice::host_ipv4(self.cfg.host_ip)
            .map_err(|e| Error::Other(format!("salutejazz local address: {e}")))?;
        let gen = Arc::new(Gen::new(self.lanes.new_plane(), host_ip));
        {
            if self.terminated.load(Ordering::Acquire) || self.ended.load(Ordering::Acquire) {
                return Err(Error::SessionClosed);
            }
            self.closed.store(false, Ordering::Release);
            let old = lock(&self.cur).replace(gen.clone());
            if let Some(old) = old {
                teardown(&old).await;
            }
        }
        if let Err(e) = take_join(self.cfg.max_joins) {
            self.abandon(&gen).await;
            return Err(e);
        }
        let url = lock(&self.creds).url.clone();
        let reader = match dial(&url).await {
            Ok((reader, writer)) => {
                *lock(&gen.ws) = Some(writer);
                reader
            }
            Err(e) => {
                self.abandon(&gen).await;
                return Err(e);
            }
        };
        tokio::spawn(read_loop(self.clone(), gen.clone(), reader));
        tokio::spawn(ping_loop(self.clone(), gen.clone()));
        tokio::spawn(negotiate(self.clone(), gen.clone()));
        let join_id = uuid4();
        join_id.clone_into(&mut lock(&gen.join_req));
        let password = lock(&self.creds).password.clone();
        let join = wire::JoinRequest {
            password: &password,
            participant_name: &self.cfg.name,
            supported_features: wire::SupportedFeatures {
                attached_rooms: true,
                session_groups: true,
                transcription: true,
                interpretation: true,
            },
            is_silent: false,
        };
        if let Err(e) = self.send_envelope(&gen, event::JOIN, &join, &join_id).await {
            self.abandon(&gen).await;
            return Err(e);
        }
        let waited = if gen.plane.lane_open(true) {
            Ok(())
        } else {
            tokio::select! {
                () = gen.plane.publisher_ready() => Ok(()),
                () = gen.done.cancelled() => Err(Error::SessionClosed),
                () = tokio::time::sleep(JOIN_TIMEOUT) => Err(Error::JoinTimeout),
                () = self.stop.cancelled() => Err(Error::SessionClosed),
            }
        };
        if let Err(e) = waited {
            self.abandon(&gen).await;
            return Err(e);
        }
        if self.terminated.load(Ordering::Acquire) {
            self.abandon(&gen).await;
            return Err(Error::SessionClosed);
        }
        Ok(())
    }

    async fn abandon(&self, gen: &Arc<Gen>) {
        teardown(gen).await;
        let mut cur = lock(&self.cur);
        if cur.as_ref().is_some_and(|c| Arc::ptr_eq(c, gen)) {
            *cur = None;
        }
    }

    /// A peer connection's settings, with the generation's ICE servers
    /// (`rtc:config`) as pion is handed them: their TURN URLs over UDP and
    /// TCP (`turns:` waits for libwebrtc's TLS hello, M8).
    fn peer_config(&self, gen: &Gen, name: &'static str, buffered: usize) -> PeerConfig {
        let turn = lock(&gen.ice_servers)
            .iter()
            .flat_map(|s| olc_rtc::turn::servers(&s.urls, &s.username, &s.credential))
            .collect();
        PeerConfig {
            name,
            crypto: self.crypto.clone(),
            dtls_version: DtlsVersion::Dtls12,
            host_ip: gen.host_ip,
            sctp_max_buffered: buffered,
            turn,
            relay_only: self.cfg.relay_only,
            // The Go engine's SaluteJazz sets no network types: UDP.
            ice_mode: olc_rtc::peer::IceMode::Udp,
        }
    }
}

/// Joins this process started under a budget ([`Config::max_joins`]):
/// process-wide, so a run the supervisor starts again spends from the same
/// budget. A join counts at its dial, whether or not the dial succeeds.
static BUDGETED_JOINS: AtomicU32 = AtomicU32::new(0);

/// Takes one join from a budget of `max` (0: no budget, nothing counted).
fn take_join(max: u32) -> Result<(), Error> {
    if max == 0 {
        return Ok(());
    }
    if BUDGETED_JOINS.fetch_add(1, Ordering::AcqRel) >= max {
        return Err(Error::JoinBudget(max));
    }
    Ok(())
}

/// The connector's WebSocket, with the web client's Origin and User-Agent.
async fn dial(url: &str) -> Result<(ws::Reader<BoxStream>, ws::Writer<BoxStream>), Error> {
    let target = olc_net::stream::parse_url(url).map_err(|e| Error::Dial(e.to_string()))?;
    let fut = async {
        let stream = olc_net::stream::dial(&target)
            .await
            .map_err(|e| Error::Dial(e.to_string()))?;
        let req = ws::Request {
            host: &target.authority,
            path: &target.path,
            headers: &[("User-Agent", WEB_USER_AGENT), ("Origin", WEB_ORIGIN)],
            read_limit: WS_READ_LIMIT,
            timeout: WS_HANDSHAKE_TIMEOUT,
        };
        ws::handshake(stream, &req)
            .await
            .map_err(|e| Error::Dial(e.to_string()))
    };
    tokio::time::timeout(WS_HANDSHAKE_TIMEOUT, fut)
        .await
        .map_err(|_| Error::Dial("i/o timeout".into()))?
}

/// `teardown`: wakes held senders, says goodbye on the socket, closes the
/// peer connections at once and waits for both for at most
/// `pcCloseTimeout` ([`olc_rtc::peer::CLOSE_DRAIN`], `closePeerConnections`):
/// their relays' close lines are written before a stopping client exits.
async fn teardown(gen: &Gen) {
    if gen.done.is_cancelled() {
        return;
    }
    gen.plane.end();
    let ws = lock(&gen.ws).take();
    if let Some(ws) = ws {
        let _ = tokio::time::timeout(Duration::from_secs(1), ws.close()).await;
    }
    let sub = lock(&gen.sub).take();
    let publ = gen.plane.take_publisher();
    let peers = [sub.as_ref(), publ.as_ref()];
    for p in peers.iter().flatten() {
        p.close();
    }
    // Both close at once; one bound covers the two waits.
    let _ = tokio::time::timeout(olc_rtc::peer::CLOSE_DRAIN, async {
        for p in peers.iter().flatten() {
            p.ended().await;
        }
    })
    .await;
    gen.plane.lanes_down();
}

/// The reconnect watcher (`Reconnector.Watch`, request mode).
async fn watch(sh: Arc<Shared>, mut requests: mpsc::Receiver<()>) {
    let mut count = 0u32;
    let mut last: Option<Instant> = None;
    loop {
        tokio::select! {
            got = requests.recv() => if got.is_none() { return },
            () = sh.stop.cancelled() => return,
        }
        loop {
            let now = Instant::now();
            if last.is_none_or(|l| now.duration_since(l) > RECONNECT_WINDOW) {
                count = 0;
            }
            count += 1;
            last = Some(now);
            if count > MAX_RECONNECTS {
                sh.signal_ended("reconnect limit reached");
                let cur = lock(&sh.cur).take();
                if let Some(g) = cur {
                    teardown(&g).await;
                }
                return;
            }
            sh.reconnecting.store(true, Ordering::Release);
            let cur = lock(&sh.cur).take();
            if let Some(g) = cur {
                teardown(&g).await;
            }
            sh.lanes.wake();
            let result = if sh.terminated.load(Ordering::Acquire) {
                Err(Error::SessionClosed)
            } else {
                match sh.refresh_credentials().await {
                    Ok(()) => sh.connect_gen().await,
                    Err(e) => Err(e),
                }
            };
            sh.reconnecting.store(false, Ordering::Release);
            match result {
                Ok(()) => {
                    // dropRequestsOlderThan: what was asked during the attempt is answered by it.
                    while requests.try_recv().is_ok() {}
                    let _ = sh.events.try_send(LinkEvent::Reconnected);
                    break;
                }
                Err(Error::SessionClosed) if sh.terminated.load(Ordering::Acquire) => return,
                Err(e) => {
                    olc_net::debug!("salutejazz: reconnect failed: {e}");
                    let backoff = (RECONNECT_STEP * count).min(RECONNECT_MAX);
                    tokio::select! {
                        () = tokio::time::sleep(backoff) => {}
                        () = sh.stop.cancelled() => return,
                    }
                }
            }
        }
    }
}

/// `readLoop`.
async fn read_loop(sh: Arc<Shared>, gen: Arc<Gen>, mut reader: ws::Reader<BoxStream>) {
    loop {
        let msg = tokio::select! {
            m = tokio::time::timeout(WS_READ_TIMEOUT, reader.next()) => m,
            () = gen.done.cancelled() => return,
        };
        let text = match msg {
            Ok(Ok(ws::Message::Text(t))) => t,
            Ok(Ok(ws::Message::Binary(_))) => continue,
            Ok(Err(e)) => {
                if !sh.closed.load(Ordering::Acquire) && !gen.is_done() {
                    olc_net::debug!("salutejazz: signaling read: {e}");
                    sh.queue_reconnect();
                }
                return;
            }
            Err(_) => {
                if !sh.closed.load(Ordering::Acquire) && !gen.is_done() {
                    olc_net::debug!("salutejazz: signaling read: i/o timeout");
                    sh.queue_reconnect();
                }
                return;
            }
        };
        match serde_json::from_str::<wire::EnvIn>(&text) {
            Ok(frame) => handle_envelope(&sh, &gen, frame).await,
            Err(e) => {
                if !sh.closed.load(Ordering::Acquire) && !gen.is_done() {
                    olc_net::debug!("salutejazz: signaling read: {e}");
                    sh.queue_reconnect();
                }
                return;
            }
        }
    }
}

async fn handle_envelope(sh: &Arc<Shared>, gen: &Arc<Gen>, frame: wire::EnvIn) {
    if !frame.group_id.is_empty() {
        let mut g = lock(&gen.group);
        if g.is_empty() {
            g.clone_from(&frame.group_id);
        }
    }
    match frame.event.as_str() {
        event::JOIN_RESPONSE => match serde_json::from_value::<wire::JoinResponse>(frame.payload) {
            Ok(r) => {
                if !r.participant.participant_id.is_empty() {
                    gen.plane.set_local(&r.participant.participant_id);
                }
                if !r.participant_group.group_id.is_empty() {
                    r.participant_group
                        .group_id
                        .clone_into(&mut lock(&gen.group));
                }
                olc_net::debug!(
                    "salutejazz: joined, participant id {} chars, meeting id {} chars",
                    r.participant.participant_id.len(),
                    r.meeting_id.len()
                );
            }
            Err(e) => olc_net::debug!("salutejazz: join-response: {e}"),
        },
        event::MEDIA_OUT => match serde_json::from_value::<wire::MediaPayload>(frame.payload) {
            Ok(m) => handle_media_out(sh, gen, m).await,
            Err(e) => olc_net::debug!("salutejazz: media-out: {e}"),
        },
        event::PARTICIPANT_LEFT => {
            let mut id = frame.participant_id;
            if id.is_empty() {
                match serde_json::from_value::<wire::ParticipantLeft>(frame.payload) {
                    Ok(p) if !p.participant_id.is_empty() => id = p.participant_id,
                    Ok(p) => id = p.participant.participant_id,
                    Err(e) => {
                        olc_net::debug!("salutejazz: participant-left: {e}");
                        return;
                    }
                }
            }
            if id.is_empty() {
                olc_net::debug!("salutejazz: participant-left named nobody");
                return;
            }
            gen.plane.depart(&id);
            olc_net::debug!(
                "salutejazz: participant-left, {} others still in the room",
                gen.plane.remote_count()
            );
        }
        event::ERROR => {
            let failure: wire::ServerError = match serde_json::from_value(frame.payload) {
                Ok(f) => f,
                Err(e) => {
                    olc_net::info!("salutejazz: server error frame: {e}");
                    return;
                }
            };
            let code = failure.code.trim().to_ascii_uppercase();
            if !frame.request_id.is_empty() && frame.request_id == *lock(&gen.join_req) {
                olc_net::info!("salutejazz: the connector refused the join: {code}");
                end_attempt(
                    sh,
                    gen,
                    &wire::ended_reason("the connector refused the join", &code),
                )
                .await;
            } else if wire::room_is_gone(&code) {
                olc_net::info!("salutejazz: the connector says the room is gone: {code}");
                end_attempt(sh, gen, &wire::ended_reason("the room is gone", &code)).await;
            } else {
                olc_net::info!("salutejazz: server error {code}");
            }
        }
        other => olc_net::debug!("salutejazz: event {other}"),
    }
}

/// `endAttempt`.
async fn end_attempt(sh: &Arc<Shared>, gen: &Arc<Gen>, reason: &str) {
    let current = sh.current().is_some_and(|c| Arc::ptr_eq(&c, gen));
    if !current {
        teardown(gen).await;
        return;
    }
    sh.signal_ended(reason);
    sh.abandon(gen).await;
}

async fn handle_media_out(sh: &Arc<Shared>, gen: &Arc<Gen>, m: wire::MediaPayload) {
    match m.method.as_str() {
        method::CONFIG => {
            if let Some(c) = m.configuration {
                *lock(&gen.ice_servers) = c.ice_servers;
            }
        }
        method::JOIN => {
            if let Some(j) = m.join {
                gen.apply_participants(&j.other_participants);
            }
        }
        method::OFFER => {
            if let Err(e) = handle_offer(sh, gen, m.description).await {
                olc_net::info!("salutejazz: subscriber offer: {e}");
                sh.reconnect_attempt(gen);
            }
        }
        method::ANSWER => {
            if let Some(d) = m.description {
                match lock(&gen.answer).take() {
                    Some(tx) => {
                        let _ = tx.send(d.sdp);
                    }
                    None => olc_net::debug!("salutejazz: unexpected rtc:answer"),
                }
            }
        }
        method::ICE => {
            for c in m.candidates {
                let target = if c.target.is_empty() {
                    TARGET_SUBSCRIBER
                } else {
                    c.target.as_str()
                };
                if let Err(e) = add_ice(gen, target, &c.candidate) {
                    olc_net::debug!("salutejazz: {target} candidate: {e}");
                }
            }
        }
        method::PARTICIPANTS => {
            if let Some(u) = m.update {
                gen.apply_participants(&u.participants);
            }
        }
        method::PONG => {
            let sent = m
                .pong_resp
                .map_or(0, |p| wire::parse_millis(&p.last_ping_timestamp));
            let mut pongs = lock(&gen.pongs);
            if let Some(tx) = pongs.remove(&sent) {
                let _ = tx.send(());
            } else {
                for (_, tx) in pongs.drain() {
                    let _ = tx.send(());
                }
            }
        }
        other => olc_net::debug!("salutejazz: media-out {other}"),
    }
}

/// `addICE`: to the peer when its remote description is in, else queued.
fn add_ice(gen: &Gen, target: &str, line: &str) -> Result<(), String> {
    let c =
        Candidate::from_sdp_string(line).map_err(|e| format!("salutejazz add candidate: {e}"))?;
    let (key, peer) = if target == TARGET_PUBLISHER {
        let answered = lock(&gen.pending_pub).is_none();
        (TARGET_PUBLISHER, gen.publisher().filter(|_| answered))
    } else {
        (TARGET_SUBSCRIBER, lock(&gen.sub).clone())
    };
    match peer {
        Some(p) => p.add_remote_candidate(c),
        None => {
            let mut ice = lock(&gen.ice);
            let q = ice.entry(key).or_default();
            if q.len() < MAX_PENDING_ICE {
                q.push(c);
            }
        }
    }
    Ok(())
}

/// `drainICE`.
fn drain_ice(gen: &Gen, target: &'static str, peer: &Peer) {
    let queued = lock(&gen.ice).remove(target).unwrap_or_default();
    for c in queued {
        peer.add_remote_candidate(c);
    }
}

/// Gathering starts once the local description went out (pion's
/// `SetLocalDescription`): the host candidate now (none when relay-only),
/// relayed ones as their allocations come up ([`run_peer`]).
async fn send_ice(sh: &Shared, gen: &Gen, target: &str, peer: &Peer) -> Result<(), Error> {
    let line = peer.gather().map_err(|e| Error::Other(e.to_string()))?;
    match line {
        Some(line) => send_candidate(sh, gen, target, &peer.creds().ufrag, &line).await,
        None => Ok(()),
    }
}

/// `sendICE`: one candidate a frame, with the local ufrag.
async fn send_candidate(
    sh: &Shared,
    gen: &Gen,
    target: &str,
    ufrag: &str,
    line: &str,
) -> Result<(), Error> {
    let m = wire::MediaIn {
        method: method::ICE,
        candidates: vec![wire::IceOut {
            candidate: line,
            sdp_mid: "0",
            sdp_mline_index: 0,
            username_fragment: ufrag,
            target,
        }],
        ..wire::MediaIn::default()
    };
    sh.send_media(gen, &m).await
}

/// `handleOffer`: the SFU's offer of the subscriber connection (again on a
/// renegotiation), answered as Chrome answers: as the DTLS client
/// (`a=setup:active`; str0m answers an `actpass` offer as the server, so the
/// offer is read as `passive`).
async fn handle_offer(
    sh: &Arc<Shared>,
    gen: &Arc<Gen>,
    desc: Option<wire::SdpIn>,
) -> Result<(), Error> {
    let desc = desc.ok_or(Error::NoDescription)?;
    let sdp = desc.sdp.replace("a=setup:actpass", "a=setup:passive");
    let offer = SdpOffer::from_sdp_string(&sdp)
        .map_err(|e| Error::Other(format!("salutejazz subscriber remote description: {e}")))?;
    let existing = lock(&gen.sub).clone();
    let (peer, fresh) = match existing {
        Some(p) => (p, false),
        None => {
            let (p, rx) = Peer::start(&sh.peer_config(gen, "subscriber", SUB_SCTP_BUFFERED))
                .map_err(|e| {
                    Error::Other(format!(
                        "salutejazz new {TARGET_SUBSCRIBER} peer connection: {e}"
                    ))
                })?;
            if gen.is_done() {
                p.close();
                return Err(Error::SessionClosed);
            }
            *lock(&gen.sub) = Some(p.clone());
            tokio::spawn(run_peer(
                sh.clone(),
                gen.clone(),
                rx,
                false,
                p.creds().ufrag.clone(),
            ));
            (p, true)
        }
    };
    let answer = peer
        .with_rtc(|rtc| rtc.sdp_api().accept_offer(offer))
        .map_err(|e| Error::Other(format!("salutejazz create answer: {e}")))?;
    drain_ice(gen, TARGET_SUBSCRIBER, &peer);
    let sdp = answer.to_sdp_string();
    let m = wire::MediaIn {
        method: method::ANSWER,
        description: Some(wire::SdpOut {
            sdp: &sdp,
            kind: "answer",
        }),
        ..wire::MediaIn::default()
    };
    sh.send_media(gen, &m).await?;
    if fresh {
        if let Err(e) = send_ice(sh, gen, TARGET_SUBSCRIBER, &peer).await {
            olc_net::debug!("salutejazz: {TARGET_SUBSCRIBER} candidate: {e}");
        }
    }
    Ok(())
}

/// `negotiate`: once the subscriber's `_reliable` is open, the publisher.
async fn negotiate(sh: Arc<Shared>, gen: Arc<Gen>) {
    tokio::select! {
        biased;
        () = gen.plane.subscriber_ready() => {}
        () = gen.done.cancelled() => return,
        () = sh.stop.cancelled() => return,
    }
    if let Err(e) = start_publisher(&sh, &gen).await {
        if !gen.is_done() {
            olc_net::info!("salutejazz: publisher negotiation: {e}");
            sh.reconnect_attempt(&gen);
        }
    }
}

/// `startPublisher` and `awaitPublisherAnswer`.
async fn start_publisher(sh: &Arc<Shared>, gen: &Arc<Gen>) -> Result<(), Error> {
    let (peer, rx) =
        Peer::start(&sh.peer_config(gen, "publisher", PUB_SCTP_BUFFERED)).map_err(|e| {
            Error::Other(format!(
                "salutejazz new {TARGET_PUBLISHER} peer connection: {e}"
            ))
        })?;
    if gen.is_done() {
        peer.close();
        return Err(Error::SessionClosed);
    }
    let (offer, pending, rel, lossy) = peer
        .with_rtc(|rtc| {
            let mut api = rtc.sdp_api();
            let rel = api.add_channel_with_config(ChannelConfig {
                label: LABEL_RELIABLE.into(),
                ordered: true,
                reliability: Reliability::Reliable,
                negotiated: None,
                protocol: String::new(),
            });
            let lossy = api.add_channel_with_config(ChannelConfig {
                label: LABEL_LOSSY.into(),
                ordered: true,
                reliability: Reliability::MaxRetransmits { retransmits: 0 },
                negotiated: None,
                protocol: String::new(),
            });
            api.apply().map(|(o, p)| (o, p, rel, lossy))
        })
        .ok_or_else(|| Error::Other("salutejazz create offer: no offer".into()))?;
    gen.plane.set_publisher(peer.clone(), rel, lossy);
    *lock(&gen.pending_pub) = Some(pending);
    tokio::spawn(run_peer(
        sh.clone(),
        gen.clone(),
        rx,
        true,
        peer.creds().ufrag.clone(),
    ));
    let (tx, answer_rx) = oneshot::channel();
    *lock(&gen.answer) = Some(tx);
    let sdp = offer.to_sdp_string();
    let m = wire::MediaIn {
        method: method::OFFER,
        description: Some(wire::SdpOut {
            sdp: &sdp,
            kind: "offer",
        }),
        ..wire::MediaIn::default()
    };
    sh.send_media(gen, &m).await?;
    if let Err(e) = send_ice(sh, gen, TARGET_PUBLISHER, &peer).await {
        olc_net::debug!("salutejazz: {TARGET_PUBLISHER} candidate: {e}");
    }
    let answer = tokio::select! {
        a = answer_rx => a.map_err(|_| Error::SessionClosed)?,
        () = gen.done.cancelled() => return Err(Error::SessionClosed),
        () = tokio::time::sleep(ANSWER_TIMEOUT) => return Err(Error::NoAnswer),
    };
    let answer = SdpAnswer::from_sdp_string(&answer)
        .map_err(|e| Error::Other(format!("salutejazz publisher remote description: {e}")))?;
    let pending = lock(&gen.pending_pub).take().ok_or(Error::SessionClosed)?;
    peer.with_rtc(|rtc| rtc.sdp_api().accept_answer(pending, answer))
        .map_err(|e| Error::Other(format!("salutejazz publisher remote description: {e}")))?;
    drain_ice(gen, TARGET_PUBLISHER, &peer);
    Ok(())
}

/// One peer connection's events: its state (`onPeerConnectionState`), its
/// channels (`wireChannel`) and, on the subscriber, what the room sends
/// (`receiveOn`).
///
/// The state is the shared watcher's ([`PcWatcher`]): it says pion's two
/// state lines, which the apps restart the tunnel on (critique G1, W45),
/// and turns 25 s of a disconnected ICE path into `failed`.
async fn run_peer(
    sh: Arc<Shared>,
    gen: Arc<Gen>,
    mut rx: mpsc::Receiver<PeerEvent>,
    publisher: bool,
    ufrag: String,
) {
    let target = if publisher {
        TARGET_PUBLISHER
    } else {
        TARGET_SUBSCRIBER
    };
    let mut state = PcWatcher::new();
    loop {
        let ev = tokio::select! {
            ev = rx.recv() => ev,
            _ = state.failed() => {
                failed(&sh, &gen, target);
                continue;
            }
        };
        let Some(ev) = ev else { return };
        if let Some(pc) = state.observe(&ev).pc {
            olc_net::debug!("salutejazz: {target} peer connection {pc}");
        }
        match ev {
            // The watcher's.
            PeerEvent::IceState(_) | PeerEvent::Connected => {}
            PeerEvent::LocalCandidate(line) => {
                if let Err(e) = send_candidate(&sh, &gen, target, &ufrag, &line).await {
                    olc_net::debug!("salutejazz: {target} candidate: {e}");
                }
            }
            PeerEvent::ChannelOpen(_, label) => {
                olc_net::debug!("salutejazz: channel {label:?} open (publisher={publisher})");
                if !sh.lanes.channel_open(&gen.plane, publisher, &label) {
                    olc_net::debug!("salutejazz: unexpected channel {label:?}");
                }
            }
            PeerEvent::Data(mut m) => {
                if !publisher {
                    sh.lanes.handle_packet(&gen.plane, &mut m.data).await;
                }
            }
            // No media line is sent on here, so the second never comes.
            PeerEvent::ChannelClose(_) | PeerEvent::KeyframeRequest(_) | PeerEvent::Failed(_) => {}
            PeerEvent::Closed(reason) => {
                olc_net::debug!("salutejazz: {target} peer connection closed: {reason}");
                if !gen.is_done() {
                    failed(&sh, &gen, target);
                }
                return;
            }
        }
    }
}

fn failed(sh: &Shared, gen: &Gen, target: &str) {
    let current = sh
        .current()
        .is_some_and(|c| std::ptr::eq(Arc::as_ptr(&c), gen));
    if !sh.closed.load(Ordering::Acquire) && current {
        olc_net::info!("salutejazz: {target} peer connection failed");
        sh.queue_reconnect();
    }
}

/// `pingLoop` and `ping`.
async fn ping_loop(sh: Arc<Shared>, gen: Arc<Gen>) {
    let mut tick =
        tokio::time::interval_at(tokio::time::Instant::now() + PING_INTERVAL, PING_INTERVAL);
    // Go's Ticker drops the ticks a slow receiver missed.
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            () = gen.done.cancelled() => return,
            () = sh.stop.cancelled() => return,
        }
        if lock(&gen.group).is_empty() {
            continue;
        }
        if let Err(e) = ping(&sh, &gen).await {
            olc_net::debug!("salutejazz: ping: {e}");
            sh.reconnect_attempt(&gen);
            return;
        }
    }
}

async fn ping(sh: &Shared, gen: &Gen) -> Result<(), Error> {
    let (sent, rx) = {
        let mut pongs = lock(&gen.pongs);
        let mut sent = unix_ms();
        while pongs.contains_key(&sent) {
            sent += 1;
        }
        let (tx, rx) = oneshot::channel();
        pongs.insert(sent, tx);
        (sent, rx)
    };
    let m = wire::MediaIn {
        method: method::PING,
        ping_req: Some(wire::PingReq {
            timestamp: sent,
            rtt: gen.rtt.load(Ordering::Relaxed),
        }),
        ..wire::MediaIn::default()
    };
    let result = match sh.send_media(gen, &m).await {
        Err(e) => Err(e),
        Ok(()) => tokio::select! {
            r = rx => r.map_err(|_| Error::SessionClosed).map(|()| {
                gen.rtt.store(unix_ms() - sent, Ordering::Relaxed);
            }),
            () = tokio::time::sleep(PONG_TIMEOUT) => Err(Error::PongTimeout),
            () = gen.done.cancelled() => Err(Error::SessionClosed),
        },
    };
    lock(&gen.pongs).remove(&sent);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The process-wide budget: joins up to it pass, the next one does
    /// not dial. No other test sets a budget, so only this one counts.
    #[test]
    fn a_join_past_the_budget_is_refused() {
        take_join(0).unwrap();
        let spent = BUDGETED_JOINS.load(Ordering::Acquire);
        let max = spent + 2;
        take_join(max).unwrap();
        take_join(max).unwrap();
        assert!(matches!(take_join(max), Err(Error::JoinBudget(m)) if m == max));
        assert!(matches!(take_join(max), Err(Error::JoinBudget(_))));
        take_join(0).unwrap();
    }

    /// `refreshCredentials`: a rejoin asks for the room's credentials
    /// before it dials, and dials the connector they name; a field the
    /// refresh leaves empty keeps what was there.
    #[tokio::test]
    async fn a_rejoin_asks_for_fresh_credentials_first() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let old = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let new = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let new_url = format!("ws://{}/connector", new.local_addr().unwrap());
            let calls = Arc::new(AtomicU32::new(0));
            let refresh: Refresh = {
                let calls = calls.clone();
                let url = new_url.clone();
                Arc::new(move || -> RefreshFuture {
                    calls.fetch_add(1, Ordering::AcqRel);
                    let url = url.clone();
                    Box::pin(async move {
                        Ok(Credentials {
                            url,
                            token: String::new(),
                            room_id: "r2".into(),
                        })
                    })
                })
            };
            let cfg = Config {
                url: format!("ws://{}/connector", old.local_addr().unwrap()),
                room_id: "r1".into(),
                password: "p1".into(),
                name: "n".into(),
                host_ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                relay_only: false,
                max_joins: 0,
                refresh: Some(refresh),
            };
            let (events, _rx) = mpsc::channel(8);
            let (sh, requests) = Shared::new(cfg, events);
            tokio::spawn(watch(sh.clone(), requests));
            sh.queue_reconnect();
            let (_held, _) = new.accept().await.unwrap();
            assert_eq!(calls.load(Ordering::Acquire), 1);
            {
                let c = lock(&sh.creds);
                assert_eq!(
                    (c.url.as_str(), c.password.as_str(), c.room_id.as_str()),
                    (new_url.as_str(), "p1", "r2")
                );
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(100), old.accept())
                    .await
                    .is_err(),
                "the rejoin dialed the old connector"
            );
            sh.terminate();
        })
        .await
        .expect("the rejoin never dialed the refreshed connector");
    }

    /// The address of a network that is gone cannot be bound to: a rejoin
    /// goes by the one there is.
    #[tokio::test]
    async fn each_join_takes_the_address_there_is() {
        let Ok(now) = olc_rtc::ice::default_ipv4() else {
            return; // A machine without a network.
        };
        let loopback = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        for (named, want) in [(None, now), (Some(loopback), loopback)] {
            let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cfg = Config {
                url: format!("ws://{}/connector", server.local_addr().unwrap()),
                room_id: "r1".into(),
                password: "p1".into(),
                name: "n".into(),
                host_ip: named,
                relay_only: false,
                max_joins: 0,
                refresh: None,
            };
            let (events, _events_rx) = mpsc::channel(8);
            let (sh, _requests) = Shared::new(cfg, events);
            let joining = tokio::spawn({
                let sh = sh.clone();
                async move { sh.connect_gen().await }
            });
            let (_held, _) = server.accept().await.unwrap();
            assert_eq!(sh.current().unwrap().host_ip, want);
            joining.abort();
            sh.terminate();
        }
    }

    /// The engine rejoins on pion's `failed`, which str0m never says
    /// (`onPeerConnectionState`): a peer connection whose ICE path stays
    /// disconnected for 25 s asks for a rejoin, once; one whose path comes
    /// back in time asks for none.
    #[tokio::test(start_paused = true)]
    async fn a_path_lost_for_25_s_asks_for_a_rejoin_once() {
        use olc_rtc::peer::IceConnectionState as Ice;

        let cfg = Config {
            url: "ws://127.0.0.1:9/connector".into(),
            room_id: "r1".into(),
            password: "p1".into(),
            name: "n".into(),
            host_ip: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            relay_only: false,
            max_joins: 0,
            refresh: None,
        };
        let (events, _events_rx) = mpsc::channel(8);
        let (sh, mut requests) = Shared::new(cfg, events);
        let gen = Arc::new(Gen::new(
            sh.lanes.new_plane(),
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        ));
        *lock(&sh.cur) = Some(gen.clone());
        let (tx, rx) = mpsc::channel(8);
        let peer = tokio::spawn(run_peer(sh.clone(), gen, rx, true, "ufrag".into()));
        let mut asked = async |within: Duration| {
            tokio::time::timeout(within, requests.recv())
                .await
                .ok()
                .flatten()
                .is_some()
        };
        let nearly = ICE_FAILED_AFTER - Duration::from_millis(100);

        for ev in [
            PeerEvent::IceState(Ice::Checking),
            PeerEvent::IceState(Ice::Connected),
            PeerEvent::Connected,
            PeerEvent::IceState(Ice::Disconnected),
        ] {
            tx.send(ev).await.unwrap();
        }
        assert!(!asked(nearly).await, "asked before the 25 s were over");
        tx.send(PeerEvent::IceState(Ice::Connected)).await.unwrap();
        assert!(
            !asked(ICE_FAILED_AFTER * 2).await,
            "a path that came back asked for a rejoin"
        );

        tx.send(PeerEvent::IceState(Ice::Disconnected))
            .await
            .unwrap();
        assert!(!asked(nearly).await, "asked before the 25 s were over");
        assert!(
            asked(Duration::from_secs(1)).await,
            "25 s without a path asked for no rejoin"
        );
        assert!(!asked(ICE_FAILED_AFTER * 4).await, "asked twice");

        drop(tx);
        peer.await.unwrap();
    }

    #[test]
    fn the_budget_numbers_hold_their_formulas() {
        assert_eq!(RELAY_MARK_EVERY, 24 << 10);
        assert_eq!(PUB_SCTP_BUFFERED, 1_081_344);
        // One record with its DataPacket fits the per-lane slack.
        assert!(olc_rtc_record_max() + olc_lkdata::lk::OVERHEAD <= 16 << 10);
    }

    fn olc_rtc_record_max() -> usize {
        // The datachannel transport's message cap (12 KiB) with its record
        // header and tag: what the client's lane sends at most.
        12 << 10
    }
}
