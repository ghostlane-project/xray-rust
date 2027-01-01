// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The Bitrix24 session (`bitrix24.go`, `peer.go`, `liveness.go`): one
//! [`Link`] over a sequence of calls, each a signalling socket, a publisher
//! peer connection this side offers (the two data channels and no track) and
//! a subscriber one the media server offers. A rejoin replaces the call
//! wholesale, on fresh credentials; the data half is [`olc_lkdata`]'s.
//!
//! Members are told apart by their sid: a member that rejoins comes back
//! under the same identity, which is its account id. That is also why the
//! peer id the upper layer sees is an alias of the sid, keyed by the room.
//!
//! A phone is always a guest: it rejoins when the host it confirmed leaves,
//! asks for the host again when a newcomer arrives, and gives a conference up
//! when it is gone twice in a row.
//!
//! # Tasks
//!
//! The rejoin watcher; per call the signalling reader, the pings, the
//! silence watch, one event loop per peer connection and what closes them.
//! All are counted, and [`Link::close`] returns once every one has ended.
//!
//! # Memory
//!
//! Beyond each peer's own ([`olc_rtc::peer`]): the publisher's SCTP send
//! buffer [`PUB_SCTP_BUFFERED`], the subscriber's [`SUB_SCTP_BUFFERED`], the
//! WebSocket's message buffer (8 MiB at most, grown as messages need), at
//! most [`MAX_QUEUED_CANDIDATES`] candidates of [`MAX_CANDIDATE_LEN`] bytes
//! each queued for a description, the join's first eight ICE servers, one
//! pending reconnect request, and the data half's per-call state
//! ([`olc_lkdata`]). Nothing is kept per packet.
//!
//! No log line, error or `Debug` text names the portal, the conference, a
//! token, the join data, the signalling URL, an address or a member's id.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use olc_lkdata::{Lanes, Participant, Plane, LABEL_LOSSY, LABEL_RELIABLE};
use olc_net::link::{DataSink, DatagramSink, LinkEvent};
use olc_net::net::Known;
use olc_net::stream::parse_url;
use olc_rtc::pcstate::{PcState, PcWatcher};
use olc_rtc::peer::{IceMode, PathKind, Peer, PeerConfig, PeerEvent};
use olc_rtc::str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use olc_rtc::str0m::channel::{ChannelConfig, Reliability};
use olc_rtc::str0m::Candidate;
use olc_rtc::{CryptoProvider, DtlsVersion};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::auth::{self, AuthError, Credentials};
use crate::codec::{self, Frame, IceServer, Join, Member, Target};
use crate::ice::{site_of, turn_servers, MAX_SERVERS};
use crate::pace::Pace;
use crate::peername::peer_name;
use crate::signal::{self, DialError, Reader, Writer};
use crate::withhold::mask_text;

pub use olc_lkdata::{PUB_SCTP_BUFFERED, SUB_SCTP_BUFFERED};

/// `joinTimeout`.
pub const JOIN_TIMEOUT: Duration = Duration::from_secs(30);
/// Rejoins that may fail, without a join that held, before the session ends
/// (`maxReconnects`).
pub const MAX_RECONNECTS: u32 = 10;
/// `maxQueuedCandidates`: remote candidates held for a description that has
/// not come, both peer connections together.
pub const MAX_QUEUED_CANDIDATES: usize = 64;
/// The longest candidate line queued; a candidate is some 100 bytes.
pub const MAX_CANDIDATE_LEN: usize = 1024;
/// How many others a call's roster keeps: a conference holds tens.
pub const PEERS_KEPT: usize = 512;
/// `defaultSilence`: a join that names no ping timeout.
const DEFAULT_SILENCE: Duration = Duration::from_secs(30);
/// How long after a join a newcomer is left to the hello the client still
/// repeats (`helloRun`). It outlasts one hello
/// (`olc_wire::handshake::DEFAULT_TIMEOUT`), or a member that comes and goes
/// would cut every hello short. A newcomer inside it is held over to its end
/// (`Shared::on_arrive`).
pub const HELLO_RUN: Duration = Duration::from_secs(16);
/// The server's word that somebody else joined with this end's own
/// credentials (`reasonReplaced`).
const REASON_REPLACED: &str = "SIGNALING_SESSION_REPLACED";

// What a call needs before it can carry bytes.
const HAVE_SUBSCRIBER: u8 = 1;
const HAVE_PUBLISHER: u8 = 2;
const HAVE_RELIABLE: u8 = 4;
const HAVE_LOSSY: u8 = 8;
const HAVE_ALL: u8 = HAVE_SUBSCRIBER | HAVE_PUBLISHER | HAVE_RELIABLE | HAVE_LOSSY;

/// The engine's errors, with Go's words.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// `ErrSessionClosed`.
    #[error("bitrix24: session closed")]
    SessionClosed,
    /// `ErrNoDataChannel`.
    #[error("bitrix24: data channel not ready")]
    NoDataChannel,
    /// `ErrDestinationEnded`.
    #[error("bitrix24: destination's session ended")]
    DestinationEnded,
    /// `engine.ErrInvalidPeerID`.
    #[error("invalid peer id: empty identity")]
    InvalidPeerId,
    /// `ErrJoinTimeout`.
    #[error("bitrix24: join timeout")]
    JoinTimeout,
    /// `errRoomNotFound`.
    #[error("bitrix24: media room not found")]
    RoomNotFound,
    /// `errMediaURL`.
    #[error("bitrix24: media server URL is not a plain wss URL")]
    MediaUrl,
    /// `errLeft`.
    #[error("bitrix24: the server ended the call")]
    Left,
    /// `errSignalEnd`.
    #[error("bitrix24: signalling socket closed")]
    SignalClosed,
    /// `errICEFailed`.
    #[error("bitrix24: ICE failed")]
    IceFailed,
    /// `errICEClosed`.
    #[error("bitrix24: peer connection closed by the server")]
    IceClosed,
    /// `errNoSID`.
    #[error("bitrix24: join without a participant id")]
    NoSid,
    /// `errSilent`.
    #[error("bitrix24: the server went silent")]
    Silent,
    /// `errHostLeft`.
    #[error("bitrix24: the host left")]
    HostLeft,
    /// `errAsked`.
    #[error("bitrix24: a rejoin was asked for")]
    Asked,
    /// The guest's way in (`bitrix24: refresh: ...`), masked by
    /// [`crate::auth`].
    #[error("bitrix24: refresh: {0}")]
    Refresh(#[from] AuthError),
    /// The signalling dial, masked.
    #[error("bitrix24: dial signalling: {0}")]
    Dial(String),
    /// Anything else, worded and masked.
    #[error("{0}")]
    Other(String),
}

impl Error {
    /// The kind of a failed rejoin as a log tells them apart
    /// (`failureClasses`).
    fn class(&self) -> String {
        match self {
            Self::Refresh(AuthError::ConferenceGone(_)) => "conference gone".into(),
            Self::Refresh(AuthError::NoHost(_)) => "no host".into(),
            Self::Refresh(AuthError::Unreachable(_)) => "unreachable".into(),
            e => e.to_string(),
        }
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        let kind = match e {
            Error::SessionClosed => io::ErrorKind::BrokenPipe,
            Error::NoDataChannel => io::ErrorKind::NotConnected,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, e.to_string())
    }
}

/// The data half's refusals in this engine's words.
fn lanes_error(e: olc_lkdata::Error) -> Error {
    match e {
        olc_lkdata::Error::Closed => Error::SessionClosed,
        olc_lkdata::Error::NoChannel => Error::NoDataChannel,
        olc_lkdata::Error::Ended => Error::DestinationEnded,
        olc_lkdata::Error::EmptyPeerId => Error::InvalidPeerId,
        olc_lkdata::Error::WaitTimeout => {
            Error::Other("bitrix24 wait for peer: context deadline exceeded".into())
        }
        olc_lkdata::Error::Send(e) => {
            Error::Other(format!("bitrix24 data channel send: {}", masked(&e)))
        }
    }
}

/// `text` with every address and token shape taken out.
fn masked(text: &str) -> String {
    mask_text::<&str>(text, &[])
}

/// What an [`Issue`] returns: fresh credentials.
pub type IssueFuture = Pin<Box<dyn Future<Output = Result<Credentials, AuthError>> + Send>>;

/// Asks the guest's way in for the credentials of one join (`Refresh`).
pub type Issue = Arc<dyn Fn() -> IssueFuture + Send + Sync>;

/// The [`Issue`] of a tunnel's guest: [`auth::Refresh::issue`], which keeps
/// the guest hash and the conference page between joins.
#[must_use]
pub fn refresher(guest: auth::Refresh) -> Issue {
    let guest = Arc::new(guest);
    Arc::new(move || -> IssueFuture {
        let guest = guest.clone();
        Box::pin(async move { guest.issue().await })
    })
}

/// What the engine joins with. A media room that is not entered within
/// seconds is gone, so it takes the way to get credentials, not credentials:
/// each join asks and dials at once.
#[derive(Clone)]
pub struct Config {
    /// [`refresher`], or a test's.
    pub issue: Issue,
    /// The host candidates' address; the default route's when `None`.
    pub host_ip: Option<IpAddr>,
    /// Only relayed candidates.
    pub relay_only: bool,
    /// For a test against a fake service only: the socket is dialled at this
    /// address instead of the media server a join names, with the same query.
    /// Whoever sets it holds it to loopback.
    pub ws_url: Option<String>,
    /// What dials have learnt of addresses, the guest's
    /// ([`Refresh::known`](crate::Refresh::known)): cleared when a join fails
    /// and when a reconnect is asked for.
    pub known: Arc<Known>,
}

impl Config {
    /// The default route's address, every candidate.
    #[must_use]
    pub fn new(issue: Issue) -> Config {
        Config {
            issue,
            host_ip: None,
            relay_only: false,
            ws_url: None,
            known: Arc::default(),
        }
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("relay_only", &self.relay_only)
            .finish_non_exhaustive()
    }
}

/// A Bitrix24 link: the engine session the client's lanes run over.
pub struct Link {
    pub(crate) sh: Arc<Shared>,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link").finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The tasks a session has started and not yet seen end.
#[derive(Default)]
struct Tasks(watch::Sender<usize>);

struct Running(watch::Sender<usize>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

impl Tasks {
    /// Spawns `task` counted; outside a runtime (a drop at exit) it is
    /// dropped.
    fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        self.0.send_modify(|n| *n += 1);
        let running = Running(self.0.clone());
        runtime.spawn(async move {
            let _running = running;
            task.await;
        });
    }

    async fn wait(&self) {
        // The sender is held here, so the wait cannot fail.
        let _ = self.0.subscribe().wait_for(|n| *n == 0).await;
    }
}

/// Test seams: a clock that can be moved, waits that take no time, slow
/// closes.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Seams {
    pub(crate) skew: Mutex<Duration>,
    pub(crate) fake_sleep: AtomicBool,
    pub(crate) waits: Mutex<Vec<Duration>>,
    pub(crate) close_delay: Mutex<Duration>,
    pub(crate) closed_peers: Arc<std::sync::atomic::AtomicUsize>,
}

pub(crate) struct Shared {
    known: Arc<Known>,
    issue: Issue,
    relay_only: bool,
    /// [`Config::ws_url`].
    ws_url: Option<String>,
    /// [`Config::host_ip`].
    host_ip: Option<IpAddr>,
    crypto: Arc<CryptoProvider>,
    events: mpsc::Sender<LinkEvent>,
    cur: Mutex<Option<Arc<Call>>>,
    closed: Arc<AtomicBool>,
    terminated: AtomicBool,
    ended: AtomicBool,
    requests: mpsc::Sender<()>,
    stop: CancellationToken,
    pub(crate) lanes: Lanes,
    pace: Mutex<Pace>,
    /// The server replaced this end's live call.
    replaced: AtomicBool,
    /// When the client was last told to say hello: at a join, or at a
    /// newcomer long after one.
    asked: Mutex<Instant>,
    /// The one ask held over to the end of [`HELLO_RUN`], while it waits;
    /// cancelling it is dropping the ask.
    later: Mutex<Option<CancellationToken>>,
    /// Set once a host has answered a hello of this session.
    met: AtomicBool,
    /// The media site said last.
    site: Mutex<String>,
    tasks: Tasks,
    #[cfg(test)]
    pub(crate) seams: Seams,
}

#[derive(Default)]
struct CallState {
    have: u8,
    /// Why the call is over, the first reason only.
    err: Option<Error>,
    /// The join is over and an end of the call asks for a rejoin.
    live: bool,
    torn: bool,
    ws: Option<Writer>,
    /// The publisher is the plane's.
    sub: Option<Peer>,
}

/// One attempt at the media room. A rejoin replaces it wholesale.
pub(crate) struct Call {
    /// The address both its peer connections are bound to.
    pub(crate) host_ip: IpAddr,
    pub(crate) plane: Arc<Plane>,
    /// Both peer connections up and the publisher's channels open.
    ready: CancellationToken,
    failed: CancellationToken,
    state: Mutex<CallState>,
    /// When the last frame was read.
    heard: Mutex<Instant>,
    pair_logged: AtomicBool,
    media_url: Zeroizing<String>,
    /// What no error or line of this call may say.
    secrets: Vec<Zeroizing<String>>,
}

impl Call {
    fn new(plane: Plane, creds: &Credentials, host_ip: IpAddr) -> Call {
        let portal = creds.room.split('/').next().unwrap_or("");
        let alias = creds.room.split_once('/').map_or("", |r| r.1);
        let label = portal.split('.').next().unwrap_or("");
        let mut secrets: Vec<Zeroizing<String>> =
            [&creds.room_data, creds.room.as_str(), portal, label, alias]
                .iter()
                .map(|s| Zeroizing::new((*s).to_owned()))
                .collect();
        if let Ok(target) = parse_url(&creds.media_url) {
            secrets.push(Zeroizing::new(target.host));
        }
        Call {
            host_ip,
            plane: Arc::new(plane),
            ready: CancellationToken::new(),
            failed: CancellationToken::new(),
            state: Mutex::default(),
            heard: Mutex::new(Instant::now()),
            pair_logged: AtomicBool::new(false),
            media_url: creds.media_url.clone(),
            secrets,
        }
    }

    fn mask(&self, text: &str) -> String {
        mask_text(text, &self.secrets)
    }

    fn other(&self, what: &str, e: impl std::fmt::Display) -> Error {
        Error::Other(format!("bitrix24: {what}: {}", self.mask(&e.to_string())))
    }

    fn dial_error(&self, e: DialError) -> Error {
        match e {
            DialError::MediaUrl => Error::MediaUrl,
            DialError::RoomNotFound => Error::RoomNotFound,
            DialError::Failed(why) => Error::Dial(self.mask(&why)),
        }
    }

    /// Records one step towards a usable call.
    fn mark(&self, step: u8) {
        let mut state = lock(&self.state);
        state.have |= step;
        if state.have == HAVE_ALL {
            self.ready.cancel();
        }
    }

    /// Records why the call is over, which ends a join still waited on.
    /// Whether this was the first reason, and whether the call had joined.
    pub(crate) fn fail(&self, err: Error) -> (bool, bool) {
        let mut state = lock(&self.state);
        if state.err.is_some() {
            return (false, state.live);
        }
        state.err = Some(err);
        self.failed.cancel();
        (true, state.live)
    }

    pub(crate) fn failure(&self) -> Option<Error> {
        lock(&self.state).err.clone()
    }

    /// Ends the join: the call is the session's until it fails.
    fn go_live(&self) -> Result<(), Error> {
        let mut state = lock(&self.state);
        match &state.err {
            Some(e) => Err(e.clone()),
            None => {
                state.live = true;
                Ok(())
            }
        }
    }

    fn joined(&self) -> bool {
        lock(&self.state).live
    }

    pub(crate) fn healthy(&self) -> bool {
        let state = lock(&self.state);
        state.live && state.err.is_none()
    }

    /// Hands the call its socket; whether it is still wanted.
    fn keep_socket(&self, ws: Writer) -> bool {
        let mut state = lock(&self.state);
        if state.torn {
            return false;
        }
        state.ws = Some(ws);
        true
    }

    async fn send(&self, frame: &str) -> Result<(), Error> {
        let writer = lock(&self.state).ws.clone().ok_or(Error::SessionClosed)?;
        match tokio::time::timeout(signal::WRITE_TIMEOUT, writer.send_text(frame)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(self.other("signalling write", e)),
            Err(_) => Err(self.other("signalling write", "i/o timeout")),
        }
    }
}

/// What the signalling reader alone holds of a call's negotiation.
#[derive(Default)]
pub(crate) struct Negotiation {
    has_join: bool,
    servers: Vec<IceServer>,
    publisher: Option<Peer>,
    /// The publisher's offer while it has no answer.
    pending: Option<SdpPendingOffer>,
    subscriber: Option<Peer>,
    /// The subscriber has answered an offer, so it has a remote description.
    sub_answered: bool,
    /// Remote candidates that arrived before their description.
    queued: VecDeque<(Target, String)>,
}

fn add_candidate(peer: &Peer, line: &str) {
    match Candidate::from_sdp_string(line) {
        Ok(c) => peer.add_remote_candidate(c),
        // The parser's error would quote it.
        Err(_) => olc_net::debug!("bitrix24: a remote candidate was not added"),
    }
}

impl Negotiation {
    /// The peer connection of `target`, once it has a remote description.
    fn described(&self, target: Target) -> Option<&Peer> {
        match target {
            Target::Publisher if self.pending.is_none() => self.publisher.as_ref(),
            Target::Publisher => None,
            Target::Subscriber if self.sub_answered => self.subscriber.as_ref(),
            Target::Subscriber => None,
        }
    }

    /// Applies one remote candidate, or queues it.
    pub(crate) fn add_remote(&mut self, target: Target, line: String) {
        if let Some(peer) = self.described(target) {
            add_candidate(peer, &line);
        } else if self.queued.len() < MAX_QUEUED_CANDIDATES && line.len() <= MAX_CANDIDATE_LEN {
            self.queued.push_back((target, line));
        }
    }

    fn drain(&mut self, target: Target) {
        let Some(peer) = self.described(target).cloned() else {
            return;
        };
        self.queued.retain(|(t, line)| {
            if *t == target {
                add_candidate(&peer, line);
            }
            *t != target
        });
    }

    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.queued.len()
    }
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The rejoin watcher's own memory.
#[derive(Default)]
pub(crate) struct Rejoins {
    /// How many answers in a row said the conference is gone.
    gone: u32,
    /// The class of the last failure.
    last_class: Option<String>,
}

impl Rejoins {
    /// Says a failed rejoin where an operator sees it when its kind is new,
    /// and at debug while it repeats.
    pub(crate) fn say_failed(&mut self, e: &Error) {
        let class = e.class();
        if self.last_class.as_ref() == Some(&class) {
            olc_net::debug!("bitrix24: rejoin failed: {e}");
            return;
        }
        self.last_class = Some(class);
        olc_net::info!("bitrix24: rejoin failed: {e}");
    }
}

/// Ends a session whose `connect` was dropped or failed.
struct Unfinished(Option<Arc<Shared>>);

impl Drop for Unfinished {
    fn drop(&mut self) {
        if let Some(sh) = self.0.take() {
            sh.terminate();
        }
    }
}

impl Link {
    /// Joins the conference and returns once both peer connections are up
    /// and the publisher's channels are open; the rejoin watcher runs from
    /// then on and reports to `events`. A guest whose host has not opened
    /// the call waits in [`Config::issue`].
    ///
    /// # Errors
    /// The guest's way in, the dial, the join's refusal or its timeout.
    pub async fn connect(cfg: Config, events: mpsc::Sender<LinkEvent>) -> Result<Arc<Link>, Error> {
        olc_rtc::init();
        let first = (cfg.issue)().await?;
        let (sh, requests) = Shared::new(cfg, &first.room, events);
        Link::start(sh, requests, first).await
    }

    pub(crate) async fn start(
        sh: Arc<Shared>,
        requests: mpsc::Receiver<()>,
        first: Credentials,
    ) -> Result<Arc<Link>, Error> {
        let mut unfinished = Unfinished(Some(sh.clone()));
        if let Err(e) = sh.join(Some(first)).await {
            sh.terminate();
            sh.tasks.wait().await;
            return Err(e);
        }
        sh.tasks.spawn(watcher(sh.clone(), requests));
        unfinished.0 = None;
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

    /// This side's alias in the conference (`LocalPeerID`).
    #[must_use]
    pub fn local_peer_id(&self) -> String {
        self.sh
            .lanes
            .local_peer_id(self.sh.current_plane().as_deref())
    }

    /// Waits until another participant is in the current call's roster and
    /// this end's data path is up; the caller bounds it.
    pub async fn wait_peer_settled(&self) {
        self.sh
            .lanes
            .wait_peer_settled(|| self.sh.current_plane())
            .await;
    }

    /// `PeerSeen`: the confirmed server is in the conference.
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

    /// `Send`: one message on the reliable lane, to the confirmed server
    /// while it is there, else to the conference.
    ///
    /// # Errors
    /// No open lane, a closed session, the destination gone while held.
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        self.sh
            .publish_data(data, None, true)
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
            .publish_data(data, Some(olc_lkdata::lk::DATAGRAM_TOPIC), false)
            .await
            .map_err(io::Error::from)
    }

    /// `ConfirmPeer`: sends go to `peer_id` from now on.
    ///
    /// # Errors
    /// An empty id, a closed session or a peer id that names nobody.
    pub async fn confirm_peer(&self, peer_id: &str) -> Result<(), Error> {
        self.sh
            .lanes
            .confirm_peer(self.sh.current_plane().as_deref(), peer_id)
            .map_err(lanes_error)?;
        self.sh.met.store(true, Ordering::Release);
        self.sh.forget_ask();
        Ok(())
    }

    /// `ResetPeer`.
    pub fn reset_peer(&self) {
        self.sh.lanes.reset_peer(self.sh.current_plane().as_deref());
    }

    /// `WaitForPeer`: until a peer is confirmed or anyone else is in the
    /// conference.
    ///
    /// # Errors
    /// The timeout or a closed session.
    pub async fn wait_for_peer(&self, timeout: Duration) -> Result<(), Error> {
        let gone = || self.sh.terminated.load(Ordering::Acquire);
        self.sh
            .lanes
            .wait_for_peer(|| self.sh.current_plane(), gone, timeout)
            .await
            .map_err(lanes_error)
    }

    /// `Reconnect`: asks for a rejoin.
    pub fn reconnect(&self, reason: &str) {
        if self.sh.closed.load(Ordering::Acquire) {
            return;
        }
        olc_net::info!("bitrix24: reconnect requested: {}", masked(reason));
        // A change of network is asked for this way.
        self.sh.known.clear();
        // The call is marked first, or the rejoin would find it healthy.
        if let Some(call) = self.sh.current().filter(|c| c.joined()) {
            call.fail(Error::Asked);
        }
        self.sh.request();
    }

    /// `Close`: leaves the conference and returns once every task and call
    /// the session started has ended.
    pub async fn close(&self) {
        self.sh.terminate();
        self.sh.tasks.wait().await;
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.sh.terminate();
    }
}

impl Shared {
    pub(crate) fn new(
        cfg: Config,
        room: &str,
        events: mpsc::Sender<LinkEvent>,
    ) -> (Arc<Shared>, mpsc::Receiver<()>) {
        let (requests, receiver) = mpsc::channel(1);
        let room = Zeroizing::new(room.to_owned());
        let closed = Arc::new(AtomicBool::new(false));
        let stop = CancellationToken::new();
        let sh = Arc::new_cyclic(|me: &Weak<Shared>| {
            let mut data = olc_lkdata::Config::new("bitrix24");
            data.by_sid = true;
            data.peers_kept = PEERS_KEPT;
            let key = room.clone();
            data.peer_name = Some(Arc::new(move |sid: &str| peer_name(&key, sid)));
            let session = me.clone();
            data.on_depart = Some(Arc::new(move |sid: &str| {
                if let Some(sh) = session.upgrade() {
                    sh.on_depart(sid);
                }
            }));
            let session = me.clone();
            data.on_arrive = Some(Arc::new(move |_: &str| {
                if let Some(sh) = session.upgrade() {
                    sh.on_arrive();
                }
            }));
            Shared {
                known: cfg.known.clone(),
                issue: cfg.issue,
                relay_only: cfg.relay_only,
                ws_url: cfg.ws_url,
                host_ip: cfg.host_ip,
                crypto: olc_rtc::crypto(),
                events,
                cur: Mutex::new(None),
                closed: closed.clone(),
                terminated: AtomicBool::new(false),
                ended: AtomicBool::new(false),
                requests,
                stop: stop.clone(),
                lanes: Lanes::new(data, closed, stop),
                pace: Mutex::default(),
                replaced: AtomicBool::new(false),
                asked: Mutex::new(Instant::now()),
                later: Mutex::default(),
                met: AtomicBool::new(false),
                site: Mutex::default(),
                tasks: Tasks::default(),
                #[cfg(test)]
                seams: Seams::default(),
            }
        });
        (sh, receiver)
    }

    pub(crate) fn current(&self) -> Option<Arc<Call>> {
        lock(&self.cur).clone()
    }

    fn current_plane(&self) -> Option<Arc<Plane>> {
        self.current().map(|c| c.plane.clone())
    }

    fn is_current(&self, call: &Arc<Call>) -> bool {
        lock(&self.cur)
            .as_ref()
            .is_some_and(|c| Arc::ptr_eq(c, call))
    }

    fn now(&self) -> Instant {
        #[cfg(test)]
        {
            Instant::now() + *lock(&self.seams.skew)
        }
        #[cfg(not(test))]
        {
            Instant::now()
        }
    }

    /// Waits for `d` unless the session ends first (`pause`).
    async fn pause(&self, d: Duration) -> Result<(), Error> {
        #[cfg(test)]
        if self.seams.fake_sleep.load(Ordering::Acquire) {
            *lock(&self.seams.skew) += d;
            lock(&self.seams.waits).push(d);
            return Ok(());
        }
        tokio::select! {
            () = tokio::time::sleep(d) => Ok(()),
            () = self.stop.cancelled() => Err(Error::SessionClosed),
        }
    }

    async fn publish_data(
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

    /// One pending rejoin request; more while it waits are the same one.
    fn request(&self) {
        if !self.closed.load(Ordering::Acquire) {
            let _ = self.requests.try_send(());
        }
    }

    /// Makes `call` the live one unless the session is over; one it replaces
    /// is ended.
    fn install(&self, call: &Arc<Call>) -> bool {
        let old = {
            let mut cur = lock(&self.cur);
            if self.terminated.load(Ordering::Acquire) {
                return false;
            }
            cur.replace(call.clone())
        };
        if let Some(old) = old {
            self.retire(&old);
        }
        true
    }

    /// Ends a call: the data half and the socket, with a normal close frame,
    /// at once, and both peer connections in the background, waited for at
    /// most [`olc_rtc::peer::CLOSE_DRAIN`].
    fn retire(&self, call: &Arc<Call>) {
        let (ws, peers) = {
            let mut state = lock(&call.state);
            if state.torn {
                return;
            }
            state.torn = true;
            let peers: Vec<Peer> = [state.sub.take(), call.plane.take_publisher()]
                .into_iter()
                .flatten()
                .collect();
            (state.ws.take(), peers)
        };
        call.plane.end();
        if let Some(ws) = ws {
            self.tasks.spawn(async move {
                let _ = tokio::time::timeout(signal::CLOSE_FRAME_WAIT, ws.close()).await;
            });
        }
        for peer in &peers {
            peer.close();
        }
        let plane = call.plane.clone();
        #[cfg(test)]
        let delay = *lock(&self.seams.close_delay);
        #[cfg(test)]
        let counted = self.seams.closed_peers.clone();
        self.tasks.spawn(async move {
            let ended = tokio::time::timeout(olc_rtc::peer::CLOSE_DRAIN, async {
                for peer in &peers {
                    peer.ended().await;
                }
            })
            .await;
            if ended.is_err() {
                olc_net::info!(
                    "bitrix24: peer connection close timed out after {}s",
                    olc_rtc::peer::CLOSE_DRAIN.as_secs()
                );
            }
            plane.lanes_down();
            #[cfg(test)]
            {
                tokio::time::sleep(delay).await;
                counted.fetch_add(peers.len(), Ordering::AcqRel);
            }
        });
    }

    fn abandon(&self, call: &Arc<Call>) {
        self.retire(call);
        let mut cur = lock(&self.cur);
        if cur.as_ref().is_some_and(|c| Arc::ptr_eq(c, call)) {
            *cur = None;
        }
    }

    /// Ends the session: no more sends, joins or tasks.
    pub(crate) fn terminate(&self) {
        let call = {
            let mut cur = lock(&self.cur);
            self.terminated.store(true, Ordering::Release);
            self.closed.store(true, Ordering::Release);
            cur.take()
        };
        self.stop.cancel();
        self.lanes.wake();
        if let Some(call) = call {
            self.retire(&call);
        }
    }

    /// Ends the session for good and says so (`signalEnded`).
    fn signal_ended(&self, reason: &str) {
        if self.ended.swap(true, Ordering::AcqRel) {
            return;
        }
        olc_net::info!("bitrix24: session ended: {reason}");
        self.terminate();
        let _ = self.events.try_send(LinkEvent::Ended(reason.to_owned()));
    }

    /// The one way the end of a call is heard. A join still waited on fails
    /// with `err`; a joined call that is the current one asks for a rejoin.
    fn lost(&self, call: &Arc<Call>, reason: &str, err: Error) {
        if call.plane.is_done() {
            return;
        }
        let (first, live) = call.fail(err);
        if !first || !live || self.closed.load(Ordering::Acquire) || !self.is_current(call) {
            return;
        }
        olc_net::info!("bitrix24: rejoining: {reason}");
        self.request();
    }

    /// The server ending this end's call. Two ends that hold one pair would
    /// replace each other for ever, each rejoin a success, so being replaced
    /// counts against the pace.
    pub(crate) fn on_leave(&self, call: &Arc<Call>, reason: &str) {
        if reason == REASON_REPLACED && call.joined() {
            self.replaced.store(true, Ordering::Release);
        }
        self.lost(call, "leave", Error::Left);
    }

    /// The roster's word that a member is gone. A guest has nobody to talk to
    /// once the host it confirmed is.
    fn on_depart(&self, sid: &str) {
        let Some(call) = self.current().filter(|c| c.plane.confirmed() == sid) else {
            return;
        };
        self.lost(&call, "host left", Error::HostLeft);
    }

    /// The roster's word of a newcomer. A guest that found no host in the
    /// conference says hello for 15 s; after that its client would next try
    /// in half a minute or more. The newcomer may be the host, so the hello
    /// starts again: at once when the last one has had [`HELLO_RUN`], else
    /// when it has, for a hello still running is not to be cut. The first
    /// hello of a session is its opener's, who restarts nothing under it.
    ///
    /// Go drops a newcomer inside the window, trusting the hello to reach it.
    /// A host takes about a second to get its channel up, so one that joins
    /// in the hello's last seconds is missed by it; this client holds the ask
    /// over. The window is not cut shorter: the session does not see the
    /// client's hello end, and only 1 s of it is past the hello's 15 s.
    fn on_arrive(self: &Arc<Self>) {
        if !self.met.load(Ordering::Acquire) {
            return;
        }
        let Some(call) = self.waiting() else {
            return;
        };
        let left = {
            let now = self.now();
            let mut asked = lock(&self.asked);
            let left = HELLO_RUN.saturating_sub(now.saturating_duration_since(*asked));
            if left.is_zero() {
                *asked = now;
            }
            left
        };
        if left.is_zero() {
            self.ask();
        } else {
            self.ask_after(call, left);
        }
    }

    /// The current call, while it is healthy and no host is confirmed on it.
    fn waiting(&self) -> Option<Arc<Call>> {
        self.current()
            .filter(|c| c.healthy() && c.plane.confirmed().is_empty())
    }

    /// Tells the client to say hello again.
    fn ask(&self) {
        self.forget_ask();
        olc_net::info!("bitrix24: somebody came: asking for the host again");
        let _ = self.events.try_send(LinkEvent::Reconnected);
    }

    /// Holds one ask for `left`; a second newcomer adds none. It is made if
    /// `call` is then still the one waiting; a confirm, a new call and the
    /// session's end drop it.
    fn ask_after(self: &Arc<Self>, call: Arc<Call>, left: Duration) {
        let dropped = {
            let mut later = lock(&self.later);
            if later.is_some() {
                return;
            }
            let dropped = self.stop.child_token();
            *later = Some(dropped.clone());
            dropped
        };
        let sh = self.clone();
        self.tasks.spawn(async move {
            tokio::select! {
                biased;
                () = dropped.cancelled() => return,
                () = tokio::time::sleep(left) => {}
            }
            {
                let mut later = lock(&sh.later);
                if dropped.is_cancelled() {
                    return;
                }
                *later = None;
            }
            if sh.waiting().is_some_and(|c| Arc::ptr_eq(&c, &call)) {
                *lock(&sh.asked) = sh.now();
                sh.ask();
            }
        });
    }

    fn forget_ask(&self) {
        if let Some(held) = lock(&self.later).take() {
            held.cancel();
        }
    }

    /// Gets the session into the conference.
    pub(crate) async fn join(self: &Arc<Self>, creds: Option<Credentials>) -> Result<(), Error> {
        if let Err(e) = self.try_join(creds).await {
            // The network may not be the one the addresses were learnt on.
            self.known.clear();
            return Err(e);
        }
        let now = self.now();
        lock(&self.pace).joined(now);
        Ok(())
    }

    /// One attempt, on the credentials given or fresh ones. A media room
    /// that is gone at the upgrade is asked for again at once, once.
    async fn try_join(self: &Arc<Self>, creds: Option<Credentials>) -> Result<(), Error> {
        let creds = match creds {
            Some(creds) => creds,
            None => self.credentials().await?,
        };
        match self.attempt(&creds).await {
            Err(Error::RoomNotFound) => {
                let creds = self.credentials().await?;
                self.attempt(&creds).await
            }
            other => other,
        }
    }

    /// Fresh credentials; `Close` ends the provider's wait for a host.
    async fn credentials(&self) -> Result<Credentials, Error> {
        tokio::select! {
            got = (self.issue)() => Ok(got?),
            () = self.stop.cancelled() => Err(Error::SessionClosed),
        }
    }

    async fn attempt(self: &Arc<Self>, creds: &Credentials) -> Result<(), Error> {
        let host_ip = olc_rtc::ice::host_ipv4(self.host_ip)
            .map_err(|e| Error::Other(format!("bitrix24: local address: {e}")))?;
        let call = Arc::new(Call::new(self.lanes.new_plane(), creds, host_ip));
        if !self.install(&call) {
            return Err(Error::SessionClosed);
        }
        let mut result = self.open(&call, creds).await;
        if result.is_ok() && self.terminated.load(Ordering::Acquire) {
            result = Err(Error::SessionClosed);
        }
        if result.is_err() {
            self.abandon(&call);
        }
        result
    }

    /// Dials the call's socket and waits for both peer connections.
    ///
    /// Its waits on a connection that is open and silent: the socket's TLS
    /// handshake has [`auth::HANDSHAKE_WAIT`] and the dial [`signal`]'s own
    /// limit, both under [`JOIN_TIMEOUT`]. What follows the upgrade, the
    /// join's answer, the peer connections and their channels, has the
    /// join's limit and none of its own: the address has by then completed
    /// TLS and answered, and the silence seen in packets is before the
    /// server's first byte. After the join, [`watch_silence`].
    async fn open(self: &Arc<Self>, call: &Arc<Call>, creds: &Credentials) -> Result<(), Error> {
        let url = match &self.ws_url {
            Some(fake) => signal::with_query(fake, &creds.room_data),
            None => signal::signal_url(&creds.media_url, &creds.room_data)
                .map_err(|e| call.dial_error(e))?,
        };
        let url = Zeroizing::new(url);
        let dialled = tokio::select! {
            d = signal::dial(&url, &creds.origin, &self.known) => d,
            () = self.stop.cancelled() => return Err(Error::SessionClosed),
        };
        let (reader, writer) = dialled.map_err(|e| call.dial_error(e))?;
        if !call.keep_socket(writer) {
            return Err(Error::SessionClosed);
        }
        self.tasks
            .spawn(read_loop(self.clone(), call.clone(), reader));
        tokio::select! {
            () = call.ready.cancelled() => {}
            () = call.failed.cancelled() => return Err(call.failure().unwrap_or(Error::SignalClosed)),
            () = call.plane.done().cancelled() => return Err(Error::SessionClosed),
            () = tokio::time::sleep(JOIN_TIMEOUT) => return Err(Error::JoinTimeout),
            () = self.stop.cancelled() => return Err(Error::SessionClosed),
        }
        let now = self.now();
        *lock(&self.asked) = now;
        // The join's own hello follows: what was held is the old call's.
        self.forget_ask();
        call.go_live()
    }

    /// Tears the call down and joins again on fresh credentials
    /// (`reconnect`). A request raised by a call that has since been replaced
    /// finds the current one healthy and does nothing.
    async fn rejoin(self: &Arc<Self>, rejoins: &mut Rejoins) -> Result<(), Error> {
        let call = self.current();
        if call.as_ref().is_some_and(|c| c.healthy()) {
            return Ok(());
        }
        let now = self.now();
        let mut short = lock(&self.pace).begin(now);
        if let Some(call) = &call {
            // A guest that lost its host waits for the host's return, not
            // for a pace.
            if call.failure() == Some(Error::HostLeft) {
                short = false;
            }
            self.abandon(call);
        }
        if self.replaced.swap(false, Ordering::AcqRel) || short {
            self.back_off().await?;
        }
        if let Err(e) = self.join(None).await {
            self.failed(rejoins, &e).await;
            return Err(e);
        }
        rejoins.gone = 0;
        rejoins.last_class = None;
        self.lanes.wake();
        let _ = self.events.try_send(LinkEvent::Reconnected);
        Ok(())
    }

    /// What follows a rejoin that did not work: the end of the session for a
    /// conference that is gone twice in a row, else a wait.
    async fn failed(&self, rejoins: &mut Rejoins, e: &Error) {
        if matches!(e, Error::Refresh(AuthError::ConferenceGone(_))) {
            rejoins.gone += 1;
        } else {
            rejoins.gone = 0;
        }
        if rejoins.gone > 1 {
            self.signal_ended("conference gone");
            return;
        }
        if let Err(stopped) = self.back_off().await {
            olc_net::debug!("bitrix24: rejoin wait ended: {stopped}");
        }
    }

    /// Counts one failure against the pace and waits it out, or ends the
    /// session when more than [`MAX_RECONNECTS`] have come without a join
    /// that held.
    async fn back_off(&self) -> Result<(), Error> {
        let (wait, count) = {
            let mut pace = lock(&self.pace);
            (pace.wait(), pace.count())
        };
        if count > MAX_RECONNECTS {
            self.signal_ended("reconnect limit reached");
            return Err(Error::SessionClosed);
        }
        self.pause(wait).await
    }

    /// Says the media server's site where it differs from the last one said.
    /// Some exits' networks cut one site, and a conference can be moved.
    pub(crate) fn note_site(&self, media_url: &str) {
        let site = site_of(media_url);
        let mut said = lock(&self.site);
        if *said != site {
            olc_net::info!("bitrix24: media site {site}");
            *said = site;
        }
    }

    fn new_peer(
        &self,
        call: &Call,
        servers: &[IceServer],
        name: &'static str,
        buffered: usize,
    ) -> Result<(Peer, mpsc::Receiver<PeerEvent>), olc_rtc::peer::PeerError> {
        let (peer, events) = Peer::start(&PeerConfig {
            name,
            crypto: self.crypto.clone(),
            dtls_version: DtlsVersion::Dtls12,
            host_ip: call.host_ip,
            sctp_max_buffered: buffered,
            turn: turn_servers(servers),
            relay_only: self.relay_only,
            // A network without UDP reaches the media server over TCP: its
            // passive candidates are dialled from protected sockets and rank
            // under the UDP ones. A relay-only peer makes no direct dial.
            ice_mode: if self.relay_only {
                IceMode::Udp
            } else {
                IceMode::Both
            },
        })?;
        peer.hide_addresses();
        Ok((peer, events))
    }

    /// One server frame.
    async fn on_frame(self: &Arc<Self>, call: &Arc<Call>, neg: &mut Negotiation, frame: Frame) {
        if call.plane.is_done() {
            return;
        }
        let result = match frame {
            // A second join would leave a peer connection behind.
            Frame::Join(join) if !neg.has_join => self.on_join(call, neg, join).await,
            Frame::Offer(sdp) => self.on_offer(call, neg, &sdp).await,
            Frame::Answer(sdp) => on_answer(call, neg, &sdp),
            Frame::Trickle {
                target,
                candidate: Some(line),
                ..
            } => {
                neg.add_remote(target, line);
                Ok(())
            }
            Frame::Update(members) => {
                apply(&call.plane, &members);
                Ok(())
            }
            Frame::Leave(reason) => {
                self.on_leave(call, &reason);
                Ok(())
            }
            Frame::Join(_) | Frame::Trickle { .. } | Frame::Pong | Frame::Unknown(_) => Ok(()),
        };
        if let Err(e) = result {
            olc_net::debug!("bitrix24: bad signal: {}", call.mask(&e.to_string()));
            self.lost(call, "bad signal", e);
        }
    }

    /// The media server's join: the roster, then the publisher's offer.
    async fn on_join(
        self: &Arc<Self>,
        call: &Arc<Call>,
        neg: &mut Negotiation,
        mut join: Join,
    ) -> Result<(), Error> {
        if join.sid.is_empty() {
            return Err(Error::NoSid);
        }
        neg.has_join = true;
        join.ice_servers.truncate(MAX_SERVERS);
        neg.servers = join.ice_servers;
        call.plane.set_local(&join.sid);
        apply(&call.plane, &join.others);
        self.note_site(&call.media_url);
        self.tasks.spawn(ping_loop(
            call.clone(),
            signal::ping_every(join.ping_interval),
        ));
        let silence = match join.ping_timeout {
            0 => DEFAULT_SILENCE,
            secs => Duration::from_secs(secs).min(signal::MAX_SILENCE),
        };
        self.tasks
            .spawn(watch_silence(self.clone(), call.clone(), silence));
        self.offer_publisher(call, neg).await
    }

    /// Offers the peer connection this session sends on: the two data
    /// channels and no track.
    async fn offer_publisher(
        self: &Arc<Self>,
        call: &Arc<Call>,
        neg: &mut Negotiation,
    ) -> Result<(), Error> {
        let (peer, events) = self
            .new_peer(call, &neg.servers, "publisher", PUB_SCTP_BUFFERED)
            .map_err(|e| call.other("new PUBLISHER peer connection", e))?;
        let channel = |label: &str, reliability| ChannelConfig {
            label: label.into(),
            ordered: true,
            reliability,
            negotiated: None,
            protocol: String::new(),
        };
        let offered = peer.with_rtc(|rtc| {
            let mut api = rtc.sdp_api();
            let reliable =
                api.add_channel_with_config(channel(LABEL_RELIABLE, Reliability::Reliable));
            let lossy = api.add_channel_with_config(channel(
                LABEL_LOSSY,
                Reliability::MaxRetransmits { retransmits: 0 },
            ));
            api.apply()
                .map(|(offer, pending)| (offer, pending, reliable, lossy))
        });
        let Some((offer, pending, reliable, lossy)) = offered else {
            peer.close();
            return Err(call.other("create offer", "no offer"));
        };
        {
            let state = lock(&call.state);
            if state.torn {
                peer.close();
                return Err(Error::SessionClosed);
            }
            call.plane.set_publisher(peer.clone(), reliable, lossy);
        }
        neg.publisher = Some(peer.clone());
        neg.pending = Some(pending);
        self.tasks.spawn(run_peer(
            self.clone(),
            call.clone(),
            peer.clone(),
            events,
            Target::Publisher,
        ));
        call.send(&codec::offer(&offer.to_sdp_string())).await?;
        send_host_candidate(call, &peer, Target::Publisher).await
    }

    /// Answers the server's offer on the subscriber peer connection, as
    /// Chrome answers: as the DTLS client (str0m answers an `actpass` offer
    /// as the server, so the offer is read as `passive`).
    async fn on_offer(
        self: &Arc<Self>,
        call: &Arc<Call>,
        neg: &mut Negotiation,
        sdp: &str,
    ) -> Result<(), Error> {
        let sdp = sdp.replace("a=setup:actpass", "a=setup:passive");
        let offer = SdpOffer::from_sdp_string(&sdp)
            .map_err(|e| call.other("subscriber remote description", e))?;
        let peer = match &neg.subscriber {
            Some(peer) => peer.clone(),
            None => {
                let (peer, events) = self
                    .new_peer(call, &neg.servers, "subscriber", SUB_SCTP_BUFFERED)
                    .map_err(|e| call.other("new SUBSCRIBER peer connection", e))?;
                {
                    let mut state = lock(&call.state);
                    if state.torn {
                        peer.close();
                        return Err(Error::SessionClosed);
                    }
                    state.sub = Some(peer.clone());
                }
                self.tasks.spawn(run_peer(
                    self.clone(),
                    call.clone(),
                    peer.clone(),
                    events,
                    Target::Subscriber,
                ));
                // Kept at once, so that an offer it refuses does not leave
                // it for a second one to replace.
                neg.subscriber = Some(peer.clone());
                peer
            }
        };
        let answer = peer
            .with_rtc(|rtc| rtc.sdp_api().accept_offer(offer))
            .map_err(|e| call.other("create answer", e))?;
        peer.remote_described(&sdp);
        let first = !std::mem::replace(&mut neg.sub_answered, true);
        neg.drain(Target::Subscriber);
        call.send(&codec::answer(&answer.to_sdp_string())).await?;
        if first {
            send_host_candidate(call, &peer, Target::Subscriber).await?;
        }
        Ok(())
    }
}

/// The publisher's answer. One that answers nothing is passed over.
fn on_answer(call: &Call, neg: &mut Negotiation, sdp: &str) -> Result<(), Error> {
    let answer = SdpAnswer::from_sdp_string(sdp)
        .map_err(|e| call.other("publisher remote description", e))?;
    let (Some(peer), Some(pending)) = (neg.publisher.clone(), neg.pending.take()) else {
        return Ok(());
    };
    peer.with_rtc(|rtc| rtc.sdp_api().accept_answer(pending, answer))
        .map_err(|e| call.other("publisher remote description", e))?;
    peer.remote_described(sdp);
    neg.drain(Target::Publisher);
    Ok(())
}

/// Gathering starts once the local description went out: the host candidate
/// now (none when relay-only), relayed ones as their allocations come up
/// ([`run_peer`]).
async fn send_host_candidate(call: &Call, peer: &Peer, target: Target) -> Result<(), Error> {
    let line = peer
        .gather()
        .map_err(|e| call.other("gather candidates", e))?;
    if let Some(line) = line {
        send_candidate(call, &line, target).await;
    }
    Ok(())
}

async fn send_candidate(call: &Call, line: &str, target: Target) {
    if call.send(&codec::trickle(line, target)).await.is_err() {
        olc_net::debug!("bitrix24: a candidate was not sent");
    }
}

fn apply(plane: &Plane, members: &[Member]) {
    plane.apply_participants(members.iter().map(|m| Participant {
        sid: &m.sid,
        identity: &m.identity,
        state: &m.state,
    }));
}

/// The rejoin watcher (`Reconnector.Watch`).
async fn watcher(sh: Arc<Shared>, mut requests: mpsc::Receiver<()>) {
    let mut rejoins = Rejoins::default();
    loop {
        tokio::select! {
            got = requests.recv() => if got.is_none() { return },
            () = sh.stop.cancelled() => return,
        }
        while !sh.closed.load(Ordering::Acquire) {
            match sh.rejoin(&mut rejoins).await {
                Ok(()) => break,
                Err(_) if sh.closed.load(Ordering::Acquire) => return,
                Err(e) => rejoins.say_failed(&e),
            }
        }
    }
}

/// Reads the signalling until the socket ends or the call does.
async fn read_loop(sh: Arc<Shared>, call: Arc<Call>, mut reader: Reader) {
    let mut neg = Negotiation::default();
    loop {
        let message = tokio::select! {
            m = reader.next() => m,
            () = call.plane.done().cancelled() => return,
        };
        let bytes = match message {
            Ok(olc_net::ws::Message::Text(text)) => text.into_bytes(),
            Ok(olc_net::ws::Message::Binary(bytes)) => bytes,
            Err(_) => break,
        };
        *lock(&call.heard) = Instant::now();
        let Ok(frame) = codec::decode(&bytes) else {
            olc_net::debug!("bitrix24: a frame could not be read");
            continue;
        };
        match &frame {
            Frame::Unknown(key) => olc_net::debug!("bitrix24: passing over a {key:?} frame"),
            Frame::Pong => {}
            known => olc_net::debug!("bitrix24: a {} frame", known.kind()),
        }
        tokio::select! {
            () = sh.on_frame(&call, &mut neg, frame) => {}
            () = call.plane.done().cancelled() => return,
        }
    }
    sh.lost(&call, "socket closed", Error::SignalClosed);
}

/// A ping every `interval` until the call ends or the socket refuses one.
async fn ping_loop(call: Arc<Call>, interval: Duration) {
    let mut tick = tokio::time::interval_at(Instant::now() + interval, interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            () = call.plane.done().cancelled() => return,
        }
        if call.send(&codec::ping(unix_ms())).await.is_err() {
            return;
        }
    }
}

/// Ends a call whose server has stopped talking: it answers every ping, so
/// silence is a dead link.
async fn watch_silence(sh: Arc<Shared>, call: Arc<Call>, timeout: Duration) {
    let mut tick = tokio::time::interval(timeout / 4);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            () = call.plane.done().cancelled() => return,
        }
        let quiet = lock(&call.heard).elapsed();
        if quiet > timeout {
            sh.lost(&call, "signal silent", Error::Silent);
            return;
        }
    }
}

/// One peer connection's events: its state, its channels, its candidates
/// and, on the subscriber, what the room sends.
pub(crate) async fn run_peer(
    sh: Arc<Shared>,
    call: Arc<Call>,
    peer: Peer,
    mut events: mpsc::Receiver<PeerEvent>,
    target: Target,
) {
    let publisher = target == Target::Publisher;
    let name = target.as_str();
    let mut state = PcWatcher::new();
    loop {
        let event = tokio::select! {
            event = events.recv() => event,
            _ = state.failed() => {
                sh.lost(&call, "ice failed", Error::IceFailed);
                continue;
            }
        };
        let Some(event) = event else { return };
        if let Some(pc) = state.observe(&event).pc {
            olc_net::debug!("bitrix24: {name} peer connection {pc}");
            match pc {
                PcState::Connected => {
                    log_pair(&call, &peer);
                    call.mark(if publisher {
                        HAVE_PUBLISHER
                    } else {
                        HAVE_SUBSCRIBER
                    });
                }
                PcState::Failed => sh.lost(&call, "ice failed", Error::IceFailed),
                _ => {}
            }
        }
        match event {
            PeerEvent::LocalCandidate(line) => send_candidate(&call, &line, target).await,
            PeerEvent::ChannelOpen(_, label) => {
                if !sh.lanes.channel_open(&call.plane, publisher, &label) {
                    olc_net::debug!("bitrix24: unexpected channel");
                } else if publisher {
                    call.mark(if label == LABEL_RELIABLE {
                        HAVE_RELIABLE
                    } else {
                        HAVE_LOSSY
                    });
                }
            }
            PeerEvent::Data(mut message) => {
                if !publisher {
                    // It returns at once on a call that has ended.
                    tokio::select! {
                        () = sh.lanes.handle_packet(&call.plane, &mut message.data) => {}
                        () = call.plane.done().cancelled() => {}
                    }
                }
            }
            // The server closing a peer connection under a live signalling
            // socket leaves no ICE to fail.
            PeerEvent::Closed(_) => {
                sh.lost(&call, "peer closed", Error::IceClosed);
                return;
            }
            // The watcher's; no media line is sent on here.
            PeerEvent::IceState(_)
            | PeerEvent::Connected
            | PeerEvent::ChannelClose(_)
            | PeerEvent::KeyframeRequest(_)
            | PeerEvent::Failed(_) => {}
        }
    }
}

/// Says once per call what kind of pair ICE connected over, never an
/// address.
fn log_pair(call: &Call, peer: &Peer) {
    let Some(kind) = peer.path_kind() else {
        return;
    };
    if !call.pair_logged.swap(true, Ordering::AcqRel) {
        match kind {
            PathKind::Relay => olc_net::info!("bitrix24: ICE connected over a relay pair"),
            PathKind::DirectUdp | PathKind::Tcp => {
                olc_net::info!("bitrix24: ICE connected over a direct pair");
            }
        }
    }
}

#[cfg(test)]
mod offer_tests {
    use super::*;

    /// An offer the peer connection refuses, then another: the call holds
    /// one subscriber, so ending the session ends every task.
    #[tokio::test]
    async fn a_refused_offer_leaves_no_peer_connection_nothing_closes() {
        let (events, _events) = mpsc::channel(16);
        let creds = Credentials {
            media_url: Zeroizing::new("wss://127.0.0.1:1/rtc".to_owned()),
            room_data: Zeroizing::new("cm9vbS1kYXRh".to_owned()),
            origin: Zeroizing::new("https://acme.bitrix24.ru".to_owned()),
            room: Zeroizing::new("acme.bitrix24.ru/abcd1234".to_owned()),
        };
        let cfg = Config {
            issue: Arc::new(|| Box::pin(std::future::pending())),
            host_ip: Some(std::net::Ipv4Addr::LOCALHOST.into()),
            relay_only: false,
            ws_url: None,
            known: Arc::default(),
        };
        let (sh, _requests) = Shared::new(cfg, &creds.room, events);
        let call = Arc::new(Call::new(
            sh.lanes.new_plane(),
            &creds,
            std::net::Ipv4Addr::LOCALHOST.into(),
        ));
        assert!(sh.install(&call));
        let (maker, _events) = sh.new_peer(&call, &[], "maker", 1 << 20).unwrap();
        let (offer, _pending) = maker
            .with_rtc(|rtc| {
                let mut api = rtc.sdp_api();
                api.add_channel("x".to_owned());
                api.apply()
            })
            .unwrap();
        // The parser takes it; the peer connection does not.
        let refused: String = offer
            .to_sdp_string()
            .lines()
            .filter(|l| !l.starts_with("a=fingerprint"))
            .map(|l| format!("{l}\r\n"))
            .collect();
        let mut neg = Negotiation::default();
        for _ in 0..2 {
            let e = sh.on_offer(&call, &mut neg, &refused).await.unwrap_err();
            assert!(e.to_string().starts_with("bitrix24: create answer"), "{e}");
        }
        maker.close();
        sh.terminate();
        tokio::time::timeout(Duration::from_secs(5), sh.tasks.wait())
            .await
            .expect("a peer connection's task never ended");
    }
}
