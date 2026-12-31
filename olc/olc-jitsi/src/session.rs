// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The session (`internal/engine/jitsi/jitsi.go`, `negotiate.go`,
//! `keepalive.go`): joins the room, waits for the focus's offer, answers it
//! with a peer connection that has an audio line it only receives, a video
//! line that carries one frame a second so the bridge keeps the endpoint
//! alive, and the data channel the bridge relays between endpoints; opens the
//! bridge on the hello exchange and hands the peer's data up.
//!
//! The answer is str0m's, completed with what pion writes and str0m does not
//! (plan D5): the keepalive source's `mslabel` and `label`, the track ids Go
//! gives it, the audio line's direction, and the candidates.

use ghostlane_atomic64::AtomicU64;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use olc_net::reconnect::{Reconnector, Rejoin, Request};
use olc_rtc::media::{RtpOut, SendLine};
use olc_rtc::peer::{IceConnectionState, IceMode, PathKind, Peer, PeerConfig, PeerEvent};
use olc_rtc::str0m::change::SdpOffer;
use olc_rtc::str0m::channel::{ChannelConfig, ChannelId, Reliability};
use olc_rtc::str0m::format::Codec;
use olc_rtc::str0m::media::Mid;
use olc_rtc::str0m::Candidate;
use olc_rtc::DtlsVersion;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::bridge::{Bridge, BridgeConfig, BridgeError, OnData, Wire, WireError};
use crate::epoch::PeerIdError;
use crate::frame::{Message, CLIENT_HELLO, SERVER_HELLO_CLASS};
use crate::ice::turn_servers;
use crate::jingle::build::{accept_body, media_name_for_mid, transport_info_content};
use crate::jingle::parse::{candidate_line, parse_transport_info, Parsed};
use crate::jingle::sdp::stack_view;
use crate::join::{join_muc_until, leave_and_close, JoinConfig, JoinError, Joined, STOPPED};
use crate::nick::xmpp_domain;
use crate::presence::{Presence, PresenceWatch, PEER_LEFT, PRESENCE_POLL};
use crate::reissue::{refresh_target, Refresh};
use crate::relaywin::Timing;
use crate::seq::FrameMode;
use crate::signal::Target;
use crate::stanza;
use crate::turnhosts::{
    blame, ice_relay_turns443, next_host_text, stalled_text, turns_on_443_only, watch_relay_pair,
    watches, Attempt, RelayProbe, TurnRotation, WatchEnd, DIRECT_PAIR_LOG, PATH_POLL, PATH_WAIT,
    RELAY_PAIR_LOG, RELAY_SCTP_DEADLINE,
};
use crate::withhold::{Withhold, QUIET_LEAVE_GRACE, QUIET_LEAVE_WAIT};
use crate::xmpp::conn::{BoxFut, Conn, Incoming};

/// The data channel's label and protocol (`J/j.go`).
pub const CHANNEL_LABEL: &str = "JVB data channel";
/// The data channel's protocol.
pub const CHANNEL_PROTOCOL: &str = "http://jitsi.org/protocols/colibri";
/// How long the bridge has to open once the answer is sent
/// (`bridgeOpenTimeout`).
pub const BRIDGE_OPEN: Duration = Duration::from_secs(30);
/// How long the answer waits for the peer's gathering (`peer.go`).
pub const GATHER_WAIT: Duration = Duration::from_secs(3);
/// The XMPP ping's period and its wait (`xmppKeepaliveInterval/Timeout`).
pub const XMPP_PING: Duration = Duration::from_secs(25);
/// How long a ping's answer is waited for.
pub const XMPP_PING_WAIT: Duration = Duration::from_secs(15);
/// The keepalive video's period.
pub const RTP_KEEPALIVE: Duration = Duration::from_secs(1);
/// What the bridge may be told before its hello is answered, at most.
pub const HELLO_BUFFER: usize = 64;
/// What the data channel may hold unacknowledged: the backlog gate's mark and
/// one message above it.
pub const SCTP_BUFFERED: usize = crate::bridge::BACKLOG_HIGH_WATER + 16 * 1024;

/// A minimal valid VP8 keyframe: it refreshes the bridge's
/// `lastRtpReceived` for the endpoint (`vp8Keepalive`).
pub const VP8_KEEPALIVE: [u8; 20] = [
    0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0x10, 0x00, 0x10, 0x00, 0x00, 0x47, 0x08, 0x85, 0x85, 0x88,
    0x99, 0x84, 0x88, 0xfc,
];

/// The waits of a rejoin (`reconnect.go`).
#[derive(Debug, Clone, Copy)]
pub struct RejoinTimes {
    /// The join (`reconnectJoinTimeout`).
    pub join: Duration,
    /// The offer after a rejoin (`reinitiateTimeout`).
    pub reinitiate: Duration,
    /// The offer after a full reconnect (`fullReconnectTimeout`).
    pub full: Duration,
}

impl Default for RejoinTimes {
    fn default() -> Self {
        Self {
            join: Duration::from_secs(30),
            reinitiate: Duration::from_secs(30),
            full: Duration::from_secs(60),
        }
    }
}

/// How long `close` waits for a rejoin in flight to end its own cleanup
/// before its task is aborted: a leave's echo (5 s) and a transport's
/// goodbye (5 s) at most.
pub const REJOIN_END_WAIT: Duration = Duration::from_secs(12);

/// Failed attempts in a row that end the session (`maxReconnects`).
pub const MAX_RECONNECTS: u32 = 5;

/// What a session needs.
pub struct SessionConfig {
    /// The room and how it is joined.
    pub join: JoinConfig,
    /// The address the peer's host candidate names; none takes the default
    /// route's at each join.
    pub host_ip: Option<IpAddr>,
    /// Only relayed candidates.
    pub relay_only: bool,
    /// Only frames addressed to this session, from the confirmed peer.
    pub require_targeted_peer: bool,
    /// Data from the peer.
    pub on_data: OnData,
    /// Data from the peer, for a receiver that waits.
    pub on_data_async: Option<crate::bridge::OnDataAsync>,
    /// The session ended for good, with why (the supervisor's limit, or a
    /// request its policy refused).
    pub on_ended: Arc<dyn Fn(&str) + Send + Sync>,
    /// A rejoin finished: the layers above start their handshake again
    /// (`NotifyReconnect`).
    pub on_reconnected: Arc<dyn Fn() + Send + Sync>,
    /// How long a rejoin's steps may take.
    pub times: RejoinTimes,
    /// The relay window's timers.
    pub timing: Timing,
    /// The frame mode the credentials name: plain `OLR1` frames, or Talk's
    /// numbered `OLR2` ones.
    pub frame: FrameMode,
    /// Asks the layer above for fresh credentials before every rejoin and
    /// full reconnect; `None` keeps the target the session joined with.
    pub refresh: Option<Refresh>,
}

/// The ids of the keepalive track: stream `olcrtc-ka-<8>`, track
/// `jitsi-ka-<8>` (`newKeepaliveTrack`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepaliveIds {
    /// The stream.
    pub stream: String,
    /// The track.
    pub track: String,
}

impl KeepaliveIds {
    /// Fresh ids: six random bytes each, URL-safe base64.
    #[must_use]
    pub fn random() -> Self {
        use base64::Engine as _;
        let suffix = || {
            let b: [u8; 6] = rand::random();
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
        };
        Self {
            stream: format!("olcrtc-ka-{}", suffix()),
            track: format!("jitsi-ka-{}", suffix()),
        }
    }
}

/// str0m's answer as the focus is given it (plan D5): the audio line is
/// receive-only and names no source; the video line's source is named by our
/// ids, with the `mslabel` and `label` pion writes; `candidates` (SDP lines
/// without `a=`) are in the first section.
#[must_use]
pub fn complete_answer(answer: &str, ids: &KeepaliveIds, candidates: &[String]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut kind = "";
    let mut first_section = true;
    let mut first_end: Option<usize> = None;
    for line in answer.split("\r\n") {
        if let Some(m) = line.strip_prefix("m=") {
            if !first_section && first_end.is_none() {
                first_end = Some(out.len());
            }
            first_section = false;
            kind = m.split(' ').next().unwrap_or("");
            out.push(line.to_owned());
            continue;
        }
        match kind {
            "audio" => {
                if line.starts_with("a=ssrc") || line.starts_with("a=msid:") {
                    continue;
                }
                if line == "a=sendrecv" {
                    out.push("a=recvonly".to_owned());
                    continue;
                }
            }
            "video" => {
                if line.starts_with("a=msid:") {
                    out.push(format!("a=msid:{} {}", ids.stream, ids.track));
                    continue;
                }
                if let Some(rest) = line.strip_prefix("a=ssrc:") {
                    if let Some((ssrc, attr)) = rest.split_once(' ') {
                        if attr.starts_with("msid:") {
                            out.push(format!("a=ssrc:{ssrc} msid:{} {}", ids.stream, ids.track));
                            out.push(format!("a=ssrc:{ssrc} mslabel:{}", ids.stream));
                            out.push(format!("a=ssrc:{ssrc} label:{}", ids.track));
                            continue;
                        }
                        if attr.starts_with("mslabel:") || attr.starts_with("label:") {
                            continue;
                        }
                    }
                }
            }
            _ => {}
        }
        out.push(line.to_owned());
    }
    // The candidates close the first media section.
    if !candidates.is_empty() {
        let at = first_end.unwrap_or(out.len());
        // Before a section's trailing empty line, when it is the last.
        let at = if first_end.is_none() && out.last().is_some_and(String::is_empty) {
            at - 1
        } else {
            at
        };
        for (i, c) in candidates.iter().enumerate() {
            out.insert(at + i, format!("a={c}"));
        }
    }
    out.join("\r\n")
}

/// The `mid` of the first media section of `kind` in `sdp`.
fn mid_of(sdp: &str, kind: &str) -> Option<String> {
    let mut in_kind = false;
    for line in sdp.split("\r\n") {
        if let Some(m) = line.strip_prefix("m=") {
            in_kind = m.split(' ').next() == Some(kind);
        } else if in_kind {
            if let Some(mid) = line.strip_prefix("a=mid:") {
                return Some(mid.trim().to_owned());
            }
        }
    }
    None
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The data channel as the bridge's wire.
struct PeerWire {
    peer: Peer,
    channel: ChannelId,
}

impl Wire for PeerWire {
    fn send<'a>(&'a self, text: &'a str) -> BoxFut<'a, Result<(), WireError>> {
        Box::pin(async move {
            loop {
                match self.peer.write(self.channel, false, text.as_bytes()) {
                    Ok(true) => return Ok(()),
                    Ok(false) => self
                        .peer
                        .wait_buffered(self.channel, SCTP_BUFFERED / 2)
                        .await
                        .map_err(|e| WireError(e.to_string()))?,
                    Err(e) => return Err(WireError(e.to_string())),
                }
            }
        })
    }

    fn try_send(&self, text: &str) -> Result<(), WireError> {
        match self.peer.write(self.channel, false, text.as_bytes()) {
            Ok(true) => Ok(()),
            Ok(false) => Err(WireError("the channel's buffer is full".into())),
            Err(e) => Err(WireError(e.to_string())),
        }
    }

    fn backlog(&self) -> usize {
        self.peer.buffered_amount(self.channel).unwrap_or(0)
    }
}

struct Live {
    conn: Option<Conn>,
    peer: Option<Peer>,
    /// What belongs to the connection: the ping, the trickle, the wait.
    conn_tasks: Vec<JoinHandle<()>>,
    /// What belongs to the peer connection.
    peer_tasks: Vec<JoinHandle<()>>,
    /// What lives as long as the session: the supervisor.
    fixed_tasks: Vec<JoinHandle<()>>,
}

/// What reads the room's occupants.
#[cfg(test)]
type OccupantList = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

pub(crate) struct Sh {
    pub(crate) cfg: SessionConfig,
    bridge: Bridge,
    live: Mutex<Live>,
    closed: watch::Sender<bool>,
    closing: AtomicBool,
    /// How many connections the session has taken down itself
    /// ([`teardown`]). A task that waited on a connection and finds it closed
    /// asks for a rejoin only when this has not moved since it started: its
    /// own session closed that connection, and aborting the task does not
    /// stop a poll that is already running on another thread.
    retired: AtomicU64,
    /// Set first thing in `close`, for what waits on a rejoin's steps.
    closing_tx: watch::Sender<bool>,
    reconnecting: Arc<AtomicBool>,
    reconnector: Arc<Reconnector>,
    /// The host, room and signalling URL the next join uses.
    target: Mutex<Target>,
    /// Which TURN host each attempt of a signal session offers; it outlives
    /// a rejoin.
    turns: Mutex<TurnRotation>,
    /// The servers each setup offered, as URLs, in order.
    #[cfg(test)]
    offered: Mutex<Vec<Vec<String>>>,
    /// The attempts, in order.
    #[cfg(test)]
    attempts: Mutex<Vec<Arc<Attempt>>>,
    /// The last peer connection `complete_setup` made, set or not.
    #[cfg(test)]
    last_peer: Mutex<Option<Peer>>,
    /// Stands in for the room's occupant list when a test sets it.
    #[cfg(test)]
    occupants: Mutex<Option<OccupantList>>,
}

impl Sh {
    /// The target the next join uses.
    pub(crate) fn target(&self) -> Target {
        lock(&self.target).clone()
    }

    /// What takes the session's secrets out of a line or an error: of the
    /// target as it stands.
    pub(crate) fn withhold(&self) -> Withhold {
        Withhold::of(&self.target())
    }

    /// ` the room` for a signal session, nothing for a plain one: where a
    /// line of the session says it is.
    fn at(&self) -> String {
        let w = self.withhold();
        if w.is_signal() {
            format!(" {}", w.where_())
        } else {
            String::new()
        }
    }

    /// Replaces the target: every value of a refresh passed.
    pub(crate) fn set_target(&self, t: Target) {
        *lock(&self.target) = t;
    }
}

/// A Jitsi session: the client end of a tunnel's link.
#[derive(Clone)]
pub struct Session {
    sh: Arc<Sh>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

async fn wait_closed(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

impl Session {
    /// Joins the room and waits, in the background, for the focus's offer:
    /// it comes once another participant is there (`Connect`).
    ///
    /// # Errors
    /// The join's.
    pub async fn connect(cfg: SessionConfig) -> Result<Self, JoinError> {
        olc_rtc::init();
        let (closing_tx, _) = watch::channel(false);
        let joined = join_muc_until(&cfg.join, None).await?;
        let reconnector = Arc::new(
            Reconnector::new(MAX_RECONNECTS, "jitsi reconnect limit reached")
                .with_count_failures(true),
        );
        let reconnecting = Arc::new(AtomicBool::new(false));
        // `requestReconnect`: not while one runs; a refusal ends the session.
        let on_reconnect: crate::bridge::OnReconnect = {
            let (rc, busy, ended) = (
                reconnector.clone(),
                reconnecting.clone(),
                cfg.on_ended.clone(),
            );
            Arc::new(move |why: &str| {
                if busy.load(Ordering::Acquire) {
                    return false;
                }
                match rc.request(false, false) {
                    Request::Rejected => {
                        ended(why);
                        false
                    }
                    Request::Queued => {
                        olc_net::info!("jitsi reconnect requested: {why}");
                        true
                    }
                    Request::Coalesced => false,
                }
            })
        };
        let bridge = Bridge::new(BridgeConfig {
            on_data: cfg.on_data.clone(),
            on_data_async: cfg.on_data_async.clone(),
            on_reconnect,
            require_targeted_peer: cfg.require_targeted_peer,
            timing: cfg.timing,
            frame: cfg.frame,
        });
        let (closed, _) = watch::channel(false);
        let target = Mutex::new(Target::of(&cfg.join));
        let sh = Arc::new(Sh {
            cfg,
            bridge,
            live: Mutex::new(Live {
                conn: None,
                peer: None,
                conn_tasks: Vec::new(),
                peer_tasks: Vec::new(),
                fixed_tasks: Vec::new(),
            }),
            closed,
            closing: AtomicBool::new(false),
            retired: AtomicU64::new(0),
            closing_tx,
            reconnecting,
            reconnector,
            target,
            turns: Mutex::new(TurnRotation::new()),
            #[cfg(test)]
            offered: Mutex::default(),
            #[cfg(test)]
            attempts: Mutex::default(),
            #[cfg(test)]
            last_peer: Mutex::new(None),
            #[cfg(test)]
            occupants: Mutex::new(None),
        });
        let (conn, ice) = install_conn(&sh, joined)
            .await
            .map_err(|_| JoinError(STOPPED.into()))?;
        let wait = tokio::spawn(wait_for_offer(
            sh.clone(),
            conn,
            ice,
            sh.retired.load(Ordering::Acquire),
        ));
        let watch = tokio::spawn(watch_reconnects(sh.clone()));
        // A client (one that takes only the confirmed peer's frames) looks
        // for its server in the room; a server has no single peer to watch.
        let every = presence_every();
        let presence = sh
            .cfg
            .require_targeted_peer
            .then(|| tokio::spawn(watch_presence(sh.clone(), every)));
        {
            let mut live = lock(&sh.live);
            live.conn_tasks.push(wait);
            live.fixed_tasks.push(watch);
            live.fixed_tasks.extend(presence);
        }
        Ok(Self { sh })
    }

    /// The connection the session holds now.
    #[cfg(test)]
    pub(crate) fn live_conn_for_test(&self) -> Option<Conn> {
        lock(&self.sh.live).conn.clone()
    }

    /// How many connections the session took down so far.
    #[cfg(test)]
    pub(crate) fn retired_for_test(&self) -> u64 {
        self.sh.retired.load(Ordering::Acquire)
    }

    /// The shared state, for the tests that drive a rejoin themselves.
    #[cfg(test)]
    pub(crate) fn sh_for_test(&self) -> &Arc<Sh> {
        &self.sh
    }

    /// The servers each setup offered, as URLs.
    #[cfg(test)]
    pub(crate) fn offered_for_test(&self) -> Vec<Vec<String>> {
        lock(&self.sh.offered).clone()
    }

    /// What an ICE that failed without ever connecting does to attempt
    /// `index`, as the peer's events do it.
    #[cfg(test)]
    pub(crate) fn ice_failed_for_test(&self, index: usize) {
        let att = lock(&self.sh.attempts)[index].clone();
        note_failed_ice(&self.sh, &att);
    }

    /// Stands in for the room's occupant list.
    #[cfg(test)]
    pub(crate) fn set_occupants_for_test(
        &self,
        f: impl Fn() -> Vec<String> + Send + Sync + 'static,
    ) {
        *lock(&self.sh.occupants) = Some(Arc::new(f));
    }

    /// What a relay pair that carried no SCTP does to attempt `index`.
    #[cfg(test)]
    pub(crate) fn relay_stalled_for_test(&self, index: usize) {
        let att = lock(&self.sh.attempts)[index].clone();
        relay_stalled(&self.sh, &att);
    }

    /// The TURN hosts the rotation leaves out.
    #[cfg(test)]
    pub(crate) fn skipped_for_test(&self) -> Vec<String> {
        lock(&self.sh.turns).skipped_hosts()
    }

    /// The attempts, in order.
    #[cfg(test)]
    pub(crate) fn attempts_for_test(&self) -> Vec<Arc<Attempt>> {
        lock(&self.sh.attempts).clone()
    }

    /// The last peer connection a setup made, set or not.
    #[cfg(test)]
    pub(crate) fn last_peer_for_test(&self) -> Option<olc_rtc::peer::Peer> {
        lock(&self.sh.last_peer).clone()
    }

    /// Asks for a rejoin, as the layers above do when their path is dead
    /// (`Reconnect`).
    pub fn reconnect(&self, reason: &str) {
        self.sh.bridge.ask_reconnect(reason);
    }

    /// The bridge, for the layers above and the tests.
    #[must_use]
    pub fn bridge(&self) -> &Bridge {
        &self.sh.bridge
    }

    /// Sends `data` to the peer (`Send`).
    ///
    /// # Errors
    /// [`BridgeError`].
    pub async fn send(&self, data: &[u8]) -> Result<(), BridgeError> {
        self.sh.bridge.send(Some(data)).await
    }

    /// The local epoch as eight hex digits (`LocalPeerID`).
    #[must_use]
    pub fn local_peer_id(&self) -> String {
        self.sh.bridge.local_peer_id()
    }

    /// Binds the session to an authenticated peer (`ConfirmPeer`).
    ///
    /// # Errors
    /// [`PeerIdError`].
    pub fn confirm_peer(&self, id: &str) -> Result<(), PeerIdError> {
        self.sh.bridge.confirm_peer(id)
    }

    /// Forgets the peer (`ResetPeer`).
    pub fn reset_peer(&self) {
        self.sh.bridge.reset_peer();
    }

    /// A peer's epoch is latched, or others are in the room (`PeerSeen`).
    #[must_use]
    pub fn peer_seen(&self) -> bool {
        let n = lock(&self.sh.live)
            .conn
            .as_ref()
            .map_or(0, |c| c.occupants().len());
        self.sh.bridge.peer_seen(n)
    }

    /// The bridge is open: a send is queued (`CanSend`).
    #[must_use]
    pub fn can_send(&self) -> bool {
        self.sh.bridge.is_ready()
    }

    /// Waits until a peer epoch is confirmed (`WaitForPeer`).
    pub async fn wait_for_peer(&self) -> bool {
        self.sh.bridge.wait_for_peer().await
    }

    /// Closes the session in Jitsi's order: the peer connection, the room
    /// (its leave confirmed for up to 5 s), the connection, then the tasks.
    pub async fn close(&self) {
        if self.sh.closing.swap(true, Ordering::AcqRel) {
            return;
        }
        // First of all: a rejoin that is waiting on anything stops there.
        self.sh.closing_tx.send_replace(true);
        let (conn, peer) = {
            let mut live = lock(&self.sh.live);
            (live.conn.take(), live.peer.take())
        };
        if let Some(p) = &peer {
            p.close();
        }
        self.sh.bridge.close();
        if let Some(c) = &conn {
            // The room left (confirmed within 5 s, else sent once); a signal
            // session lets the unconfirmed leave go out, and writes no line.
            if c.leave_muc_wait(QUIET_LEAVE_WAIT).await.is_err() {
                let _ = c.send(&stanza::leave(&c.room_jid())).await;
                if self.sh.withhold().is_signal() {
                    tokio::time::sleep(QUIET_LEAVE_GRACE).await;
                }
            }
            c.close().await;
        }
        self.sh.closed.send_replace(true);
        // A rejoin in flight ends its own cleanup (a room left, a
        // connection closed) before its task is aborted: every wait it has
        // is cut by the closing flag, so this is brief.
        let until = tokio::time::Instant::now() + REJOIN_END_WAIT;
        while self.sh.reconnecting.load(Ordering::Acquire) && tokio::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let tasks = {
            let mut live = lock(&self.sh.live);
            let mut all = std::mem::take(&mut live.conn_tasks);
            all.append(&mut live.peer_tasks);
            all.append(&mut live.fixed_tasks);
            all
        };
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            for t in tasks {
                t.abort();
                let _ = t.await;
            }
        })
        .await;
    }
}

/// Takes a joined room: the ping and the trickle start; the offer is the
/// caller's to wait for. A session that is closing takes nothing: the
/// connection is left and closed, and the answer is [`RejoinError::Closed`].
async fn install_conn(
    sh: &Arc<Sh>,
    joined: Joined,
) -> Result<(Conn, Vec<crate::ice::IceServer>), RejoinError> {
    let Joined {
        conn,
        incoming,
        ice,
        ..
    } = joined;
    if sh.closing.load(Ordering::Acquire) {
        leave_and_close(conn, Some(sh.closing_tx.subscribe())).await;
        return Err(RejoinError::Closed);
    }
    let tasks = [
        tokio::spawn(ping_loop(sh.clone(), conn.clone())),
        tokio::spawn(trickle_in(sh.clone(), incoming)),
    ];
    {
        let mut live = lock(&sh.live);
        live.conn = Some(conn.clone());
        live.conn_tasks.extend(tasks);
    }
    if sh.closing.load(Ordering::Acquire) {
        // A close that ran between the check and the store did not see this
        // connection: it is taken back and closed here, or nothing would.
        let (taken, tasks) = {
            let mut live = lock(&sh.live);
            (live.conn.take(), std::mem::take(&mut live.conn_tasks))
        };
        for t in tasks {
            t.abort();
        }
        if let Some(c) = taken {
            leave_and_close(c, Some(sh.closing_tx.subscribe())).await;
        }
        return Err(RejoinError::Closed);
    }
    Ok((conn, ice))
}

/// Why a rejoin attempt did not end in a session.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RejoinError {
    /// The session was closed meanwhile (`ErrSessionClosed`).
    #[error("jitsi: session closed")]
    Closed,
    /// The room was joined and nobody else is in it: not a failure
    /// (`errNoPeer`); the session waits for the offer.
    #[error("no peer in room")]
    NoPeer,
    /// The attempt failed.
    #[error("{0}")]
    Failed(String),
}

/// What a rejoin tears down before it joins again: the peer connection, the
/// connection and what runs for them.
pub(crate) async fn teardown(sh: &Arc<Sh>) {
    let (conn, peer, tasks) = {
        let mut live = lock(&sh.live);
        sh.retired.fetch_add(1, Ordering::AcqRel);
        let mut tasks = std::mem::take(&mut live.peer_tasks);
        tasks.append(&mut live.conn_tasks);
        (live.conn.take(), live.peer.take(), tasks)
    };
    if let Some(p) = peer {
        p.close();
    }
    for t in tasks {
        t.abort();
    }
    if let Some(c) = conn {
        // A close that comes during the leave cuts its wait, not the leave.
        leave_and_close(c, Some(sh.closing_tx.subscribe())).await;
    }
}

/// Runs `f` unless the session is closing, and stops it the moment it is
/// (`Err(Closed)`); what `f` made and had not handed over is dropped with it,
/// so a step that made something keeps it where the teardown finds it.
async fn or_closing<T>(sh: &Sh, f: impl std::future::Future<Output = T>) -> Result<T, RejoinError> {
    let mut rx = sh.closing_tx.subscribe();
    tokio::select! {
        biased;
        () = wait_closed(&mut rx) => Err(RejoinError::Closed),
        v = f => Ok(v),
    }
}

/// The settings of a join: fresh credentials first (`refreshCredentials`,
/// asked in `reconnect` and again in `reconnectFull`), then the join from the
/// target. Nothing is asked of a closed session.
async fn join_settings(sh: &Arc<Sh>) -> Result<JoinConfig, RejoinError> {
    or_closing(sh, refresh_target(sh)).await??;
    if sh.closing.load(Ordering::Acquire) {
        return Err(RejoinError::Closed);
    }
    let mut j = sh.cfg.join.clone();
    sh.target().apply(&mut j);
    j.budget = sh.cfg.times.join;
    Ok(j)
}

/// The join, which the session's closing ends where it stands.
async fn join_or_stop(sh: &Arc<Sh>, settings: &JoinConfig) -> Result<Joined, RejoinError> {
    match join_muc_until(settings, Some(sh.closing_tx.subscribe())).await {
        Ok(j) => Ok(j),
        Err(e) if e.0 == STOPPED || sh.closing.load(Ordering::Acquire) => Err(RejoinError::Closed),
        Err(e) => Err(RejoinError::Failed(e.to_string())),
    }
}

/// One attempt (`reconnect`): a new epoch, fresh credentials, the room
/// joined again and the offer waited for; when the join or what follows it
/// fails, the full reconnect. A refresh that fails ends the attempt.
pub(crate) async fn rejoin(sh: &Arc<Sh>) -> Result<(), RejoinError> {
    if sh.closing.load(Ordering::Acquire) {
        return Err(RejoinError::Closed);
    }
    if sh.reconnecting.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let r = rejoin_steps(sh).await;
    sh.reconnecting.store(false, Ordering::Release);
    r
}

async fn rejoin_steps(sh: &Arc<Sh>) -> Result<(), RejoinError> {
    sh.bridge.reset_for_reconnect();
    teardown(sh).await;
    let settings = join_settings(sh).await?;
    olc_net::info!("jitsi: rejoin{} (non-blocking) ...", sh.at());
    let joined = match join_or_stop(sh, &settings).await {
        Ok(j) => j,
        Err(RejoinError::Closed) => return Err(RejoinError::Closed),
        Err(e) => {
            olc_net::info!(
                "jitsi: rejoin failed: {} - full reconnect",
                sh.withhold().text(&e.to_string())
            );
            return full_reconnect(sh).await;
        }
    };
    let (conn, ice) = install_conn(sh, joined).await?;
    let parsed = match or_closing(sh, conn.wait_session_initiate(sh.cfg.times.reinitiate)).await {
        Err(closed) => {
            teardown(sh).await;
            return Err(closed);
        }
        Ok(Ok(p)) => p,
        Ok(Err(e)) => {
            olc_net::info!(
                "jitsi: wait reinitiate failed: {} - full reconnect",
                sh.withhold().text(&e.to_string())
            );
            return full_reconnect(sh).await;
        }
    };
    match or_closing(sh, complete_setup(sh, &conn, &parsed, &ice)).await {
        Err(closed) => {
            teardown(sh).await;
            return Err(closed);
        }
        Ok(Err(e)) => {
            olc_net::info!(
                "jitsi: negotiate after reinitiate failed: {} - full reconnect",
                sh.withhold().text(&e)
            );
            return full_reconnect(sh).await;
        }
        Ok(Ok(())) => {}
    }
    finish_reconnect(sh, "reinitiate");
    Ok(())
}

/// `reconnectFull`: the session is dropped and made again with fresh
/// credentials; alone in the room it parks and says so with
/// [`RejoinError::NoPeer`]. A closed session asks for nothing and joins
/// nothing. The peer connection it replaces is closed with the rest.
pub(crate) async fn full_reconnect(sh: &Arc<Sh>) -> Result<(), RejoinError> {
    if sh.closing.load(Ordering::Acquire) {
        return Err(RejoinError::Closed);
    }
    teardown(sh).await;
    sh.bridge.reset_for_reconnect();
    let settings = join_settings(sh).await?;
    olc_net::info!("jitsi: full reconnect{} ...", sh.at());
    let joined = join_or_stop(sh, &settings).await?;
    let (conn, ice) = install_conn(sh, joined).await?;
    match or_closing(sh, conn.wait_session_initiate(sh.cfg.times.full)).await {
        Err(closed) => {
            teardown(sh).await;
            Err(closed)
        }
        Ok(Err(_)) => {
            // Parked: the offer, when it comes, is set up in the background.
            let t = tokio::spawn(wait_for_offer(
                sh.clone(),
                conn,
                ice,
                sh.retired.load(Ordering::Acquire),
            ));
            lock(&sh.live).conn_tasks.push(t);
            Err(RejoinError::NoPeer)
        }
        Ok(Ok(parsed)) => match or_closing(sh, complete_setup(sh, &conn, &parsed, &ice)).await {
            Err(closed) => {
                teardown(sh).await;
                Err(closed)
            }
            Ok(Err(e)) => {
                teardown(sh).await;
                Err(RejoinError::Failed(
                    sh.withhold()
                        .text(&format!("jitsi setup after full reconnect: {e}")),
                ))
            }
            Ok(Ok(())) => {
                finish_reconnect(sh, "full");
                Ok(())
            }
        },
    }
}

/// `finishReconnect`: the layers above are told, the epoch is announced.
fn finish_reconnect(sh: &Arc<Sh>, mode: &str) {
    sh.bridge.note_reconnect();
    let b = sh.bridge.clone();
    tokio::spawn(async move {
        let _ = b.send(None).await;
    });
    (sh.cfg.on_reconnected)();
    olc_net::info!("jitsi: reconnected{} ({mode})", sh.at());
}

/// The supervisor's session: its attempts, and what ends it.
struct Rejoiner(Arc<Sh>);

impl Rejoin for Rejoiner {
    type Error = RejoinError;

    async fn rejoin(&self) -> Result<(), RejoinError> {
        rejoin(&self.0).await
    }

    fn failed(&self, err: &RejoinError) {
        olc_net::info!(
            "jitsi reconnect failed: {}",
            self.0.withhold().text(&err.to_string())
        );
    }

    fn limit_reached(&self, reason: &str) {
        self.0.bridge.set_not_ready();
        (self.0.cfg.on_ended)(reason);
    }

    fn is_non_failure(&self, err: &RejoinError) -> bool {
        *err == RejoinError::NoPeer
    }
}

async fn watch_reconnects(sh: Arc<Sh>) {
    let mut closed = sh.closed.subscribe();
    let rejoiner = Rejoiner(sh.clone());
    let rc = sh.reconnector.clone();
    rc.watch(&rejoiner, wait_closed(&mut closed)).await;
}

/// The room's occupants as the watch reads them: the test's stand-in when
/// one is set, else the live connection's; `None` with no live connection.
fn occupant_list(sh: &Sh) -> Option<Vec<String>> {
    #[cfg(test)]
    {
        let stub = lock(&sh.occupants).clone();
        if let Some(f) = stub {
            return Some(f());
        }
    }
    lock(&sh.live).conn.as_ref().map(Conn::occupants)
}

/// One poll of the presence watch; when the server, once seen, is gone the
/// latch is cleared (so one leave asks once) and a reconnect is asked. A
/// request while a reconnect is under way is dropped by the session's
/// policy and not logged as made.
fn presence_step(sh: &Sh, watch: &mut PresenceWatch) -> Presence {
    let latch = sh.bridge.latched();
    let occupants = occupant_list(sh);
    let verdict = watch.poll(
        sh.bridge.is_ready(),
        latch.as_ref().map(|(g, e)| (*g, e.as_str())),
        occupants.as_deref(),
    );
    if verdict == Presence::Gone {
        sh.bridge.clear_latch();
        sh.bridge.ask_reconnect(PEER_LEFT);
    }
    verdict
}

/// `watchPeerPresence`: a poll every [`PRESENCE_POLL`] until the session
/// closes.
async fn watch_presence(sh: Arc<Sh>, every: Duration) {
    let mut closed = sh.closed.subscribe();
    let mut watch = PresenceWatch::new();
    loop {
        tokio::select! {
            () = wait_closed(&mut closed) => return,
            () = tokio::time::sleep(every) => {}
        }
        presence_step(&sh, &mut watch);
    }
}

#[cfg(test)]
thread_local! {
    /// The presence poll period the next `connect` of this thread uses.
    pub(crate) static PRESENCE_EVERY: std::cell::Cell<Option<Duration>> =
        const { std::cell::Cell::new(None) };
}

/// The poll period; a test may shorten it for the session it connects.
fn presence_every() -> Duration {
    #[cfg(test)]
    {
        if let Some(d) = PRESENCE_EVERY.with(std::cell::Cell::get) {
            return d;
        }
    }
    PRESENCE_POLL
}

/// `waitForJingle`, then `completeJingleSetup`.
pub(crate) async fn wait_for_offer(
    sh: Arc<Sh>,
    conn: Conn,
    ice: Vec<crate::ice::IceServer>,
    retired_at_start: u64,
) {
    // The session takes its own connection down before it joins again. A
    // wait that fails on that closed connection is not a lost room, and a
    // rejoin for it would ask for fresh credentials a second time.
    let retired = || sh.retired.load(Ordering::Acquire) != retired_at_start;
    let mut closed = sh.closed.subscribe();
    let parsed = tokio::select! {
        () = wait_closed(&mut closed) => return,
        p = conn.wait_session_initiate(Duration::from_secs(365 * 24 * 3600)) => match p {
            Ok(p) => p,
            Err(e) => {
                if !sh.closing.load(Ordering::Acquire) && !retired() {
                    olc_net::info!(
                        "jitsi: wait jingle failed: {}",
                        sh.withhold().text(&e.to_string())
                    );
                    sh.bridge.ask_reconnect("wait jingle failed");
                }
                return;
            }
        },
    };
    match or_closing(&sh, complete_setup(&sh, &conn, &parsed, &ice)).await {
        // The setup was cut by the close: the peer it made is closed here
        // (the close itself closes what the session already holds).
        Err(_) => end_peer(&sh),
        Ok(Err(e)) => {
            if !sh.closing.load(Ordering::Acquire) && !retired() {
                olc_net::info!("jitsi: jingle setup failed: {}", sh.withhold().text(&e));
                sh.bridge.ask_reconnect("jingle setup failed");
            }
        }
        Ok(Ok(())) => {}
    }
}

/// Closes the peer connection the session holds, if any.
fn end_peer(sh: &Sh) {
    let peer = lock(&sh.live).peer.take();
    if let Some(p) = peer {
        p.close();
    }
}

/// Closes the peer connection a setup made unless the session took it: a
/// setup that is dropped half way (a close) leaves none running.
struct EndOnDrop(Option<Peer>);

impl EndOnDrop {
    fn keep(&mut self) {
        self.0 = None;
    }
}

impl Drop for EndOnDrop {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            p.close();
        }
    }
}

async fn complete_setup(
    sh: &Arc<Sh>,
    conn: &Conn,
    parsed: &Parsed,
    ice: &[crate::ice::IceServer],
) -> Result<(), String> {
    let w = sh.withhold();
    if w.is_signal() {
        olc_net::info!(
            "jitsi: session-initiate received; colibri-ws={}",
            w.colibri(&parsed.colibri_ws)
        );
    } else {
        olc_net::info!("jitsi: session-initiate received");
    }
    // The ICE policy: the test hook's relay-only turns:443 servers (any
    // session), then, for a signal session only, the rotation's one TURN
    // host; a plain session's servers are otherwise untouched.
    let signal_session = sh.target().signal.is_some();
    let mut servers = ice.to_vec();
    let mut relay_only = sh.cfg.relay_only;
    if ice_relay_turns443() {
        servers = turns_on_443_only(&servers);
        relay_only = true;
    }
    let mut host = None;
    if signal_session {
        let (kept, chosen) = lock(&sh.turns).offer(&servers);
        servers = kept;
        host = chosen;
    }
    let att = Arc::new(Attempt::new(host));
    #[cfg(test)]
    {
        lock(&sh.offered).push(servers.iter().flat_map(|s| s.urls.clone()).collect());
        lock(&sh.attempts).push(att.clone());
    }
    let host_ip =
        olc_rtc::ice::host_ipv4(sh.cfg.host_ip).map_err(|e| format!("jitsi local address: {e}"))?;
    let pcfg = PeerConfig {
        name: "jitsi",
        crypto: olc_rtc::crypto(),
        dtls_version: DtlsVersion::Dtls12,
        host_ip,
        sctp_max_buffered: SCTP_BUFFERED,
        turn: turn_servers(&servers),
        relay_only,
        ice_mode: IceMode::Udp,
    };
    let expected_relays = pcfg.turn.len().min(olc_rtc::turn::MAX_ALLOCATIONS);
    let (peer, mut events) = Peer::start(&pcfg).map_err(|e| format!("new pc: {e}"))?;
    #[cfg(test)]
    {
        *lock(&sh.last_peer) = Some(peer.clone());
    }
    let mut guard = EndOnDrop(Some(peer.clone()));
    let offer = SdpOffer::from_sdp_string(&stack_view(&parsed.sdp))
        .map_err(|e| format!("set remote desc: {e}"))?;
    let answer = peer
        .with_rtc(|rtc| rtc.sdp_api().accept_offer(offer))
        .map_err(|e| format!("set remote desc: {e}"))?
        .to_sdp_string();
    peer.remote_described(&parsed.sdp);
    for c in &parsed.candidates {
        if let Some(line) = candidate_line(c) {
            if let Ok(c) = Candidate::from_sdp_string(&line) {
                peer.add_remote_candidate(c);
            }
        }
    }
    let channel = peer.with_rtc(|rtc| {
        let mut api = rtc.sdp_api();
        let id = api.add_channel_with_config(ChannelConfig {
            label: CHANNEL_LABEL.into(),
            ordered: true,
            reliability: Reliability::Reliable,
            negotiated: None,
            protocol: CHANNEL_PROTOCOL.into(),
        });
        let _ = api.apply();
        id
    });
    // Gathering: the host candidate now, the relayed ones as their
    // allocations come up, for at most three seconds.
    let mut candidates: Vec<String> = Vec::new();
    if let Some(host) = peer.gather().map_err(|e| format!("gather: {e}"))? {
        candidates.push(host);
    }
    let mut early: Vec<PeerEvent> = Vec::new();
    if expected_relays > 0 {
        let deadline = tokio::time::Instant::now() + GATHER_WAIT;
        let mut relays = 0;
        while relays < expected_relays {
            match tokio::time::timeout_at(deadline, events.recv()).await {
                Ok(Some(PeerEvent::LocalCandidate(c))) => {
                    candidates.push(c);
                    relays += 1;
                }
                Ok(Some(other)) => early.push(other),
                Ok(None) | Err(_) => break,
            }
        }
    }
    let ids = KeepaliveIds::random();
    let completed = complete_answer(&answer, &ids, &candidates);
    let body = accept_body(&completed);
    let to = format!("{}/focus", conn.room_bare_jid());
    conn.send(&stanza::session_accept(
        &to,
        &parsed.sid,
        &parsed.initiator,
        conn.jid(),
        &body,
    ))
    .await
    .map_err(|e| format!("session-accept: {e}"))?;
    let video = mid_of(&completed, "video");
    let pt = peer.with_rtc(|rtc| {
        rtc.codec_config()
            .find(|p| p.spec().codec == Codec::Vp8)
            .map(|p| p.pt())
    });
    {
        let mut live = lock(&sh.live);
        if let Some(old) = live.peer.replace(peer.clone()) {
            old.close();
        }
    }
    // The session holds it now: its teardown and its close end it.
    guard.keep();
    let (opened_tx, opened_rx) = oneshot::channel();
    let task = tokio::spawn(peer_task(
        sh.clone(),
        conn.clone(),
        peer.clone(),
        channel,
        events,
        early,
        parsed.clone(),
        opened_tx,
        Ice {
            att,
            signal: signal_session,
        },
    ));
    let keepalive = match (video, pt) {
        (Some(mid), Some(pt)) => Some(tokio::spawn(rtp_keepalive(
            sh.clone(),
            peer.clone(),
            SendLine::new(Mid::from(mid.as_str()), None, pt),
        ))),
        _ => None,
    };
    {
        let mut live = lock(&sh.live);
        live.peer_tasks.push(task);
        live.peer_tasks.extend(keepalive);
    }
    match tokio::time::timeout(BRIDGE_OPEN, opened_rx).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => return Err(format!("open bridge sctp: {e}")),
        Ok(Err(_)) => return Err("open bridge sctp: the peer ended".into()),
        Err(_) => return Err("open bridge sctp: context deadline exceeded".into()),
    }
    olc_net::info!("jitsi: bridge open sctp");
    sh.bridge.start_announce();
    Ok(())
}

/// What an attempt's peer connection knows of its ICE.
#[derive(Clone)]
struct Ice {
    /// The attempt: its TURN host, whether ICE connected, its blame.
    att: Arc<Attempt>,
    /// Whether the session joined through a signalling URL.
    signal: bool,
}

/// Leaves the attempt's TURN host out when its ICE failed without ever
/// connecting: with one host per attempt a dead host would otherwise be
/// retried for ever. An attempt that connected, over any pair, blames
/// nothing.
pub(crate) fn note_failed_ice(sh: &Sh, att: &Attempt) {
    if att.connected() {
        return;
    }
    if let Some((skipped, of)) = blame(&sh.turns, att) {
        olc_net::info!(
            "jitsi: ICE never connected - {}",
            next_host_text(skipped, of)
        );
    }
}

/// What the relay watch asks of this attempt's peer connection.
struct PeerProbe {
    peer: Peer,
    att: Arc<Attempt>,
}

impl RelayProbe for PeerProbe {
    fn path(&self) -> Option<PathKind> {
        self.peer.path_kind()
    }

    fn bridge_open(&self) -> bool {
        self.att.bridge_open()
    }

    fn bridge_answered(&self) -> bool {
        self.att.bridge_answered()
    }
}

/// ICE connected: the kind of pair is written once per attempt (candidate
/// types only, never an address), once media went out on it; a signal
/// session still waiting for its bridge over a relay pair watches it, and
/// ends the attempt when it carries nothing by the deadline: the peer is
/// closed, the bridge wait fails and the paths that handle a failed setup
/// move on.
async fn pair_task(sh: Arc<Sh>, peer: Peer, ice: Ice) {
    let until = tokio::time::Instant::now() + PATH_WAIT;
    let kind = loop {
        if let Some(k) = peer.path_kind() {
            break k;
        }
        if peer.is_ended() || tokio::time::Instant::now() >= until {
            return;
        }
        tokio::time::sleep(PATH_POLL).await;
    };
    if !ice.att.take_pair_line() {
        return;
    }
    olc_net::info!(
        "jitsi: {}",
        if kind == PathKind::Relay {
            RELAY_PAIR_LOG
        } else {
            DIRECT_PAIR_LOG
        }
    );
    let probe = PeerProbe {
        peer: peer.clone(),
        att: ice.att.clone(),
    };
    if !watches(Some(kind), ice.signal, probe.bridge_answered()) {
        return;
    }
    let ended = async {
        while !peer.is_ended() && !sh.closing.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    if watch_relay_pair(&probe, RELAY_SCTP_DEADLINE, ended).await == WatchEnd::Stalled
        && !sh.closing.load(Ordering::Acquire)
    {
        relay_stalled(&sh, &ice.att);
        peer.close();
    }
}

/// A relay pair the bridge did not answer over by the deadline leaves its TURN
/// host out of the next attempts, and says so once for the attempt.
pub(crate) fn relay_stalled(sh: &Sh, att: &Attempt) {
    if let Some((skipped, of)) = blame(&sh.turns, att) {
        olc_net::info!(
            "jitsi: {} - {}",
            stalled_text(att.bridge_open()),
            next_host_text(skipped, of)
        );
    }
}

/// The peer's events: the channel's open and the hello, then the bridge's
/// messages; the end of the connection.
#[allow(clippy::too_many_arguments)]
async fn peer_task(
    sh: Arc<Sh>,
    conn: Conn,
    peer: Peer,
    channel: ChannelId,
    mut events: mpsc::Receiver<PeerEvent>,
    early: Vec<PeerEvent>,
    parsed: Parsed,
    opened: oneshot::Sender<Result<(), String>>,
    ice: Ice,
) {
    let mut opened = Some(opened);
    let mut gen: Option<u64> = None;
    let mut waiting: Vec<Message> = Vec::new();
    let mut backlog = early.into_iter();
    let trickle_to = format!("{}/focus", conn.room_bare_jid());
    loop {
        let ev = match backlog.next() {
            Some(e) => e,
            None => match events.recv().await {
                Some(e) => e,
                None => break,
            },
        };
        match ev {
            PeerEvent::ChannelOpen(id, label) if id == channel && label == CHANNEL_LABEL => {
                ice.att.mark_bridge_open();
                if let Err(e) = peer.write(channel, false, CLIENT_HELLO.as_bytes()) {
                    if let Some(o) = opened.take() {
                        let _ = o.send(Err(format!("client hello: {e}")));
                    }
                }
            }
            PeerEvent::Data(inb) if inb.channel == channel => {
                let Ok(text) = std::str::from_utf8(&inb.data) else {
                    continue;
                };
                let Some(msg) = Message::parse(text) else {
                    continue;
                };
                match gen {
                    Some(g) => {
                        sh.bridge.deliver_async(g, Some(&msg)).await;
                    }
                    None if msg.class == SERVER_HELLO_CLASS => {
                        ice.att.mark_bridge_answered();
                        let wire = Arc::new(PeerWire {
                            peer: peer.clone(),
                            channel,
                        });
                        sh.bridge.set_wire(Some(wire));
                        let g = sh.bridge.mark_ready();
                        gen = Some(g);
                        if let Some(o) = opened.take() {
                            let _ = o.send(Ok(()));
                        }
                        for m in waiting.drain(..) {
                            sh.bridge.deliver_async(g, Some(&m)).await;
                        }
                    }
                    None => {
                        if waiting.len() < HELLO_BUFFER {
                            waiting.push(msg);
                        }
                    }
                }
            }
            PeerEvent::ChannelClose(id) if id == channel => {
                if let Some(g) = gen {
                    sh.bridge.deliver_async(g, None).await;
                }
            }
            PeerEvent::LocalCandidate(line) => {
                let inner = transport_info_content(media_name_for_mid("0"), &line);
                let iq = stanza::jingle(
                    &trickle_to,
                    &conn.next_id(),
                    "transport-info",
                    &parsed.sid,
                    &parsed.initiator,
                    conn.jid(),
                    &inner,
                );
                let _ = conn.send(&iq).await;
            }
            PeerEvent::IceState(s) => match s {
                IceConnectionState::Connected | IceConnectionState::Completed => {
                    ice.att.mark_connected();
                    if !ice.att.pair_logged() {
                        let t = tokio::spawn(pair_task(sh.clone(), peer.clone(), ice.clone()));
                        lock(&sh.live).peer_tasks.push(t);
                    }
                }
                IceConnectionState::Disconnected => note_failed_ice(&sh, &ice.att),
                _ => {}
            },
            PeerEvent::Failed(why) => {
                note_failed_ice(&sh, &ice.att);
                olc_net::debug!("jitsi pc state: failed ({why})");
                if !sh.closing.load(Ordering::Acquire) {
                    sh.bridge.ask_reconnect("jitsi peer connection failed");
                }
            }
            PeerEvent::Closed(why) => {
                if let Some(o) = opened.take() {
                    let _ = o.send(Err(why));
                }
                if let Some(g) = gen {
                    sh.bridge.deliver_async(g, None).await;
                }
                return;
            }
            _ => {}
        }
    }
    if let Some(o) = opened.take() {
        let _ = o.send(Err("the peer's events ended".into()));
    }
}

/// One VP8 frame a second on the offered video line (`rtpKeepalive`).
async fn rtp_keepalive(sh: Arc<Sh>, peer: Peer, mut line: SendLine) {
    let mut closed = sh.closed.subscribe();
    let mut seq: u16 = rand::random();
    let mut ts: u32 = rand::random();
    let mut payload = vec![0x10u8];
    payload.extend_from_slice(&VP8_KEEPALIVE);
    loop {
        tokio::select! {
            () = wait_closed(&mut closed) => return,
            () = tokio::time::sleep(RTP_KEEPALIVE) => {}
        }
        if peer.is_ended() {
            return;
        }
        let n = line.write(
            &peer,
            std::time::Instant::now(),
            vec![RtpOut {
                seq,
                timestamp: ts,
                marker: true,
                payload: payload.clone(),
            }],
        );
        if n == Some(1) {
            seq = seq.wrapping_add(1);
            ts = ts.wrapping_add(90_000);
        }
    }
}

/// `xmppKeepalive`: an XMPP ping every 25 s; each distinct failure asks for a
/// rejoin once.
async fn ping_loop(sh: Arc<Sh>, conn: Conn) {
    let mut closed = sh.closed.subscribe();
    let mut last = String::new();
    loop {
        tokio::select! {
            () = wait_closed(&mut closed) => return,
            () = tokio::time::sleep(XMPP_PING) => {}
        }
        let id = conn.next_id();
        let to = xmpp_domain(conn.jid(), &conn.config().host).to_owned();
        match conn
            .send_iq_wait(&stanza::ping(&to, &id), &id, XMPP_PING_WAIT)
            .await
        {
            Ok(_) => last.clear(),
            Err(e) => {
                if sh.closing.load(Ordering::Acquire) {
                    return;
                }
                let reason = sh.withhold().text(&e.to_string());
                olc_net::debug!("jitsi: xmpp keepalive: {reason}");
                if reason != last {
                    sh.bridge
                        .ask_reconnect(&format!("xmpp keepalive: {reason}"));
                    last = reason;
                }
            }
        }
    }
}

/// `trickleDrainLoop`: the focus's candidates go to the peer, when there is
/// one (decision D4: none are kept).
async fn trickle_in(sh: Arc<Sh>, mut incoming: mpsc::Receiver<Incoming>) {
    let mut closed = sh.closed.subscribe();
    loop {
        let item = tokio::select! {
            () = wait_closed(&mut closed) => return,
            i = incoming.recv() => match i {
                Some(i) => i,
                None => return,
            },
        };
        let Incoming::TransportInfo(raw) = item;
        let peer = lock(&sh.live).peer.clone();
        let Some(peer) = peer else { continue };
        match parse_transport_info(&raw) {
            Ok(ti) => {
                for c in ti.contents.iter().flat_map(|c| c.candidates.iter()) {
                    if let Some(line) = candidate_line(c) {
                        match Candidate::from_sdp_string(&line) {
                            Ok(c) => peer.add_remote_candidate(c),
                            Err(e) => olc_net::debug!("jitsi add ICE candidate: {e}"),
                        }
                    }
                }
            }
            Err(e) => olc_net::debug!("jitsi trickle ICE: parse transport-info: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANSWER: &str = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE audio video data\r\n\
m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:uf\r\na=ice-pwd:pw\r\na=setup:active\r\na=mid:audio\r\na=sendrecv\r\na=msid:A1 A2\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\na=ssrc:11 cname:c1\r\na=ssrc:11 msid:A1 A2\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 100 96\r\nc=IN IP4 0.0.0.0\r\na=mid:video\r\na=sendrecv\r\na=msid:V1 V2\r\na=rtcp-mux\r\na=rtpmap:100 VP8/90000\r\na=ssrc-group:FID 22 33\r\na=ssrc:22 cname:c2\r\na=ssrc:22 msid:V1 V2\r\na=ssrc:33 cname:c2\r\na=ssrc:33 msid:V1 V2\r\n\
m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=mid:data\r\na=sctp-port:5000\r\n";

    fn ids() -> KeepaliveIds {
        KeepaliveIds {
            stream: "olcrtc-ka-WMutBdYz".into(),
            track: "jitsi-ka-4x861OUH".into(),
        }
    }

    #[test]
    fn the_answer_is_completed_as_pion_writes_it() {
        let out = complete_answer(
            ANSWER,
            &ids(),
            &["candidate:1 1 udp 2130706431 10.0.0.1 5000 typ host".into()],
        );
        // The audio line receives only and names no source.
        assert!(out.contains("a=mid:audio\r\na=recvonly\r\n"), "{out}");
        assert!(!out.contains("a=ssrc:11"), "{out}");
        assert!(!out.contains("A1"), "{out}");
        // The video source is named by our ids, with mslabel and label.
        for l in [
            "a=msid:olcrtc-ka-WMutBdYz jitsi-ka-4x861OUH",
            "a=ssrc:22 cname:c2",
            "a=ssrc:22 msid:olcrtc-ka-WMutBdYz jitsi-ka-4x861OUH",
            "a=ssrc:22 mslabel:olcrtc-ka-WMutBdYz",
            "a=ssrc:22 label:jitsi-ka-4x861OUH",
            "a=ssrc:33 label:jitsi-ka-4x861OUH",
            "a=ssrc-group:FID 22 33",
        ] {
            assert!(out.contains(&format!("{l}\r\n")), "{l} missing in {out}");
        }
        assert!(!out.contains("V1"), "{out}");
        // The candidate stands in the first section.
        let audio_end = out.find("m=video").unwrap();
        assert!(
            out[..audio_end].contains("a=candidate:1 1 udp 2130706431 10.0.0.1 5000 typ host\r\n"),
            "{out}"
        );
        // The accept body that comes of it has the four parameters of a source.
        let body = accept_body(&out);
        assert!(
            body.contains(r#"<parameter name="mslabel" value="olcrtc-ka-WMutBdYz"/>"#),
            "{body}"
        );
        assert!(
            body.contains(r#"<parameter name="label" value="jitsi-ka-4x861OUH"/>"#),
            "{body}"
        );
        assert!(
            body.contains(r#"name="audio" senders="initiator""#),
            "{body}"
        );
        assert!(
            body.contains(r#"<source xmlns="urn:xmpp:jingle:apps:rtp:ssma:0" ssrc="33">"#),
            "{body}"
        );
    }

    #[test]
    fn without_candidates_the_answer_is_unchanged_but_for_its_lines() {
        let out = complete_answer(ANSWER, &ids(), &[]);
        assert!(!out.contains("a=candidate"));
        assert!(out.ends_with("a=sctp-port:5000\r\n"));
    }

    #[test]
    fn keepalive_ids_are_go_s_shape() {
        let k = KeepaliveIds::random();
        assert!(k.stream.starts_with("olcrtc-ka-") && k.track.starts_with("jitsi-ka-"));
        assert_eq!(k.stream.len(), "olcrtc-ka-".len() + 8);
        assert_eq!(k.track.len(), "jitsi-ka-".len() + 8);
        assert_ne!(KeepaliveIds::random(), k);
    }

    #[test]
    fn the_keepalive_frame_and_the_constants() {
        assert_eq!(VP8_KEEPALIVE.len(), 20);
        assert_eq!(VP8_KEEPALIVE[0], 0x30);
        assert_eq!(BRIDGE_OPEN, Duration::from_secs(30));
        assert_eq!(XMPP_PING, Duration::from_secs(25));
        assert_eq!(XMPP_PING_WAIT, Duration::from_secs(15));
        assert_eq!(mid_of(ANSWER, "video").as_deref(), Some("video"));
        assert_eq!(mid_of(ANSWER, "text"), None);
    }

    use crate::join::tests::Opts;
    use crate::session_e2e::until as until_e2e;
    use crate::talk_e2e::{
        connect as talk_connect, fake as talk_fake, occupant, offering, quick_times, said,
        upgrades, Issuer,
    };
    use tokio::sync::Notify;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closed_before_the_rejoin_starts_asks_nothing() {
        let f = talk_fake(Opts::default()).await;
        let issuer = Issuer::new();
        let (session, _r) = talk_connect(&f, Some(issuer.refresh()), quick_times()).await;
        session.close().await;
        assert_eq!(
            rejoin(session.sh_for_test()).await,
            Err(RejoinError::Closed)
        );
        assert_eq!(issuer.calls(), 0, "a closed session asked for credentials");
        assert_eq!(upgrades(&f), 1, "a closed session joined");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_reconnect_of_a_closed_session_asks_for_nothing() {
        let f = talk_fake(Opts::default()).await;
        let issuer = Issuer::new();
        let (session, _r) = talk_connect(&f, Some(issuer.refresh()), quick_times()).await;
        session.close().await;
        assert_eq!(
            full_reconnect(session.sh_for_test()).await,
            Err(RejoinError::Closed)
        );
        assert_eq!(issuer.calls(), 0);
        assert_eq!(upgrades(&f), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rejoin_closed_during_the_refresh_does_not_join() {
        let f = talk_fake(Opts::default()).await;
        let issuer = Issuer::new();
        let (session, _r) = talk_connect(&f, Some(issuer.refresh()), quick_times()).await;
        let gate = issuer.hold();
        let sh = session.sh_for_test().clone();
        let t = tokio::spawn(async move { rejoin(&sh).await });
        until_e2e("the refresh to be asked", || issuer.calls() == 1).await;
        session.close().await;
        gate.notify_one();
        assert_eq!(t.await.unwrap(), Err(RejoinError::Closed));
        assert_eq!(upgrades(&f), 1, "joined after the close");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_reconnect_closed_during_the_refresh_does_not_join() {
        let f = talk_fake(Opts::default()).await;
        let issuer = Issuer::new();
        let (session, _r) = talk_connect(&f, Some(issuer.refresh()), quick_times()).await;
        let gate = issuer.hold();
        let sh = session.sh_for_test().clone();
        let t = tokio::spawn(async move { full_reconnect(&sh).await });
        until_e2e("the refresh to be asked", || issuer.calls() == 1).await;
        session.close().await;
        gate.notify_one();
        assert_eq!(t.await.unwrap(), Err(RejoinError::Closed));
        assert_eq!(upgrades(&f), 1, "joined after the close");
    }

    /// The room's join answer is slow; the close comes while it is awaited.
    /// The presence is out, so the client is an occupant until it leaves:
    /// the close leaves, whatever the answer does later.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closed_during_the_join_leaves_no_occupant() {
        let gate = Arc::new(Notify::new());
        let f = talk_fake(Opts {
            hold_join: Some((1, gate.clone())),
            ..Opts::default()
        })
        .await;
        let (session, _r) = talk_connect(&f, None, RejoinTimes::default()).await;
        session.reconnect("test");
        until_e2e("the rejoin's presence", || occupant(&f, 1)).await;
        session.close().await;
        // The answer comes after the close.
        gate.notify_one();
        until_e2e("the leave to be read", || !occupant(&f, 1)).await;
        assert!(!occupant(&f, 0), "the first connection left at the rejoin");
        assert_eq!(upgrades(&f), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closed_while_waiting_for_the_offer_leaves_the_room() {
        let f = talk_fake(Opts::default()).await;
        let (session, _r) = talk_connect(&f, None, RejoinTimes::default()).await;
        assert!(occupant(&f, 0));
        session.close().await;
        until_e2e("the leave", || said(&f, 0, "type=\"unavailable\"")).await;
        assert!(!occupant(&f, 0));
        assert!(crate::join::tests::gone(&f, 0, Duration::from_secs(3)).await);
    }

    /// A close while the answer to an offer is being made and the bridge
    /// waited for leaves no peer connection running (a rejoin).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closed_during_setup_leaves_no_peer_connection_after_a_rejoin() {
        let (f, _pool) = offering().await;
        let (session, _r) = talk_connect(&f, None, RejoinTimes::default()).await;
        until_e2e("the first answer", || said(&f, 0, "session-accept")).await;
        session.reconnect("test");
        until_e2e("the second answer", || said(&f, 1, "session-accept")).await;
        let peer = session.last_peer_for_test().expect("a peer connection");
        assert!(!peer.is_ended());
        session.close().await;
        until_e2e("the peer connection to end", || peer.is_ended()).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closed_during_setup_leaves_no_peer_connection_after_a_full_reconnect() {
        let (f, _pool) = offering().await;
        let (session, _r) = talk_connect(&f, None, RejoinTimes::default()).await;
        until_e2e("the first answer", || said(&f, 0, "session-accept")).await;
        let sh = session.sh_for_test().clone();
        let t = tokio::spawn(async move { full_reconnect(&sh).await });
        until_e2e("the second answer", || said(&f, 1, "session-accept")).await;
        let peer = session.last_peer_for_test().expect("a peer connection");
        session.close().await;
        assert_eq!(t.await.unwrap(), Err(RejoinError::Closed));
        until_e2e("the peer connection to end", || peer.is_ended()).await;
    }

    /// A full reconnect closes the peer connection it replaces, though what
    /// it joins with is refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_reconnect_closes_the_peer_connection_it_replaces() {
        let (f, _pool) = offering().await;
        let refusing: crate::reissue::Refresh =
            Arc::new(|| Box::pin(async { Err("no credentials".to_owned()) }));
        let (session, _r) = talk_connect(&f, Some(refusing), RejoinTimes::default()).await;
        until_e2e("the answer", || said(&f, 0, "session-accept")).await;
        let old = session.last_peer_for_test().expect("a peer connection");
        assert!(!old.is_ended());
        let r = full_reconnect(session.sh_for_test()).await;
        assert!(matches!(r, Err(RejoinError::Failed(_))), "{r:?}");
        until_e2e("the replaced peer connection to end", || old.is_ended()).await;
        assert_eq!(upgrades(&f), 1, "nothing was joined");
        session.close().await;
    }

    use crate::talk_e2e::connect_with;
    use crate::testlog::Capture;

    fn set_every(d: Option<Duration>) {
        PRESENCE_EVERY.with(|c| c.set(d));
    }

    /// Makes the session's occupant list `room` and the bridge ready, with
    /// `latched` as the server's latch.
    fn stand_in(session: &Session, room: &Arc<Mutex<Vec<String>>>, latched: &str) {
        let r = room.clone();
        *lock(&session.sh_for_test().occupants) = Some(Arc::new(move || lock(&r).clone()));
        session.bridge().mark_ready();
        session.bridge().latch_for_test(latched);
    }

    fn room_of(names: &[&str]) -> Arc<Mutex<Vec<String>>> {
        Arc::new(Mutex::new(names.iter().map(|s| (*s).to_owned()).collect()))
    }

    const LEFT_LINE: &str = "jitsi reconnect requested: the peer left the room";

    /// A client that connects watches the room: its server in it, nothing is
    /// asked; the server gone, a reconnect is, once.
    #[tokio::test(flavor = "current_thread")]
    async fn connect_starts_the_presence_watch() {
        let log = Capture::start(false);
        let f = talk_fake(Opts::default()).await;
        set_every(Some(Duration::from_millis(10)));
        let (session, _r) = connect_with(&f, None, quick_times(), true).await;
        set_every(None);
        let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let room = room_of(&["srv00001", "cli00002"]);
        {
            let (r, p) = (room.clone(), polls.clone());
            *lock(&session.sh_for_test().occupants) = Some(Arc::new(move || {
                p.fetch_add(1, Ordering::SeqCst);
                lock(&r).clone()
            }));
        }
        session.bridge().mark_ready();
        session.bridge().latch_for_test("srv00001");
        until_e2e("five polls", || polls.load(Ordering::SeqCst) >= 5).await;
        assert!(
            said_in(&log, LEFT_LINE).is_empty(),
            "a reconnect was asked while the server was in the room"
        );
        lock(&room).retain(|n| n != "srv00001");
        until_e2e("the leave", || !said_in(&log, LEFT_LINE).is_empty()).await;
        assert_eq!(said_in(&log, LEFT_LINE).len(), 1);
        assert!(session.bridge().latched().is_none(), "the latch is cleared");
        session.close().await;
    }

    fn said_in(log: &Capture, words: &str) -> Vec<String> {
        log.lines()
            .into_iter()
            .filter(|l| l.contains(words))
            .collect()
    }

    /// A leave seen while a reconnect is under way: the request is dropped,
    /// the latch is already cleared, nothing else asks, and the bridge is not
    /// marked down by a request that was not made.
    #[tokio::test(flavor = "current_thread")]
    async fn a_leave_during_a_reconnect_is_dropped_and_leaves_the_client_waiting() {
        let log = Capture::start(false);
        let f = talk_fake(Opts::default()).await;
        // The background watch sleeps through the test: the steps are ours.
        set_every(Some(Duration::from_secs(3600)));
        let (session, _r) = connect_with(&f, None, quick_times(), true).await;
        set_every(None);
        let sh = session.sh_for_test().clone();
        sh.reconnecting.store(true, Ordering::Release);
        let room = room_of(&["srv00001", "cli00002"]);
        stand_in(&session, &room, "srv00001");
        let mut w = PresenceWatch::new();
        assert_eq!(presence_step(&sh, &mut w), Presence::Here);
        lock(&room).retain(|n| n != "srv00001");
        assert_eq!(presence_step(&sh, &mut w), Presence::Unknown);
        assert_eq!(presence_step(&sh, &mut w), Presence::Gone);
        assert!(session.bridge().latched().is_none(), "the latch is cleared");
        assert!(
            said_in(&log, LEFT_LINE).is_empty(),
            "the dropped request was logged as made"
        );
        assert!(
            session.bridge().is_ready(),
            "a request that was not made marked the bridge down"
        );
        // Nothing more asks: the latch is gone, the watch has nothing to say.
        assert_eq!(presence_step(&sh, &mut w), Presence::Unknown);
        assert!(said_in(&log, LEFT_LINE).is_empty());
        sh.reconnecting.store(false, Ordering::Release);
        session.close().await;
    }
}
