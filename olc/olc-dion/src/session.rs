// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

//! The DION engine's session (`internal/engine/dion/dion.go`, `roles.go`):
//! one call joined as a guest, the transport's VP8 track published as the
//! guest's camera, the sharer's screen share read back, and the session as
//! the video transport's engine ([`olc_vp8channel::engine::VideoEngine`]).
//!
//! # A join
//!
//! [`Session::connect`], in Go's order: the call's socket address
//! (connect/wss), the signalling socket, `subscribe`, the wait for
//! `you_joined` ([`Waits::join`]), a peer connection whose TURN servers are
//! the call's, the 17-line offer ([`crate::offer`]), the wait for the
//! answer ([`Waits::answer`]), the answer applied, the held candidates
//! trickled, the wait for ICE and DTLS ([`Waits::ice`]), `cam_state_change`.
//! One generation (`Generation`) owns everything of one join, so
//! tearing it down takes the whole attempt and nothing crosses attempts.
//!
//! # The client's part
//!
//! After ICE the client asks the call who is in it, and asks for the screen
//! share of the sharer the call names, every [`Waits::screen_retry`] until
//! the call confirms; whatever the call answers (a 105 while the exit's
//! share is not on yet, any other code, nothing) the asking goes on
//! (`Generation::keep_asking`). The decisions are in
//! `client::SharerChoice`. The client reports its stats like the web
//! client (`client::report`).
//!
//! # Memory
//!
//! A generation holds: the peer connection (`olc_rtc`'s own bounds), the
//! published stream's resend cache ([`RESEND_HELD`] at most), one track
//! reader ([`reader::READER_HELD`]), and the candidates held before the
//! answer ([`CANDIDATES_HELD`] at most). The signalling socket holds
//! [`crate::signal::SIGNAL_HELD`] at most. A session holds one generation
//! (the old one goes first), the credentials, and the session ids it has
//! used ([`PAST_KEPT`] of them).

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use olc_net::reconnect::{Reconnector, Request};
use olc_rtc::media::{ResendCache, RtpOut, SendLine};
use olc_rtc::pcstate::{PcState, PcWatcher};
use olc_rtc::peer::{IceMode, Peer, PeerConfig, PeerEvent, CLOSE_DRAIN};
use olc_rtc::str0m::change::SdpAnswer;
use olc_rtc::str0m::format::Codec;
use olc_rtc::str0m::media::Mid;
use olc_rtc::str0m::rtp::RtpPacket;
use olc_rtc::turn::TurnServer;
use olc_rtc::DtlsVersion;
use olc_vp8channel::channel::Carrier;
use olc_vp8channel::engine::{
    EngineEvent, EngineFuture, FrameHandler, Joined, KeyframeHandler, VideoEngine, EVENT_QUEUE,
};
use olc_vp8channel::rtp::{Packetizer, Payloader, Vp8Payloader, RTP_OUTBOUND_MTU};
use olc_vp8channel::rtp_reader::{HeldGauge, REORDER_HOLD, REORDER_WINDOW};
use olc_vp8channel::transport::Stream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use self::client::{SharerChoice, Verdict};
use self::reader::{Resolve, ScreenFeed};
use crate::auth::{Credentials, Refresh, HTTP_TIMEOUT};
use crate::identity::API_BASE;
use crate::offer::{self, SCREEN_RECV_MID};
use crate::signal::frames::{self, Candidate, Event, IceServer, Sharer};
use crate::signal::{self, Signal};
use crate::watch::{Rejoiner, RxClock};
use crate::{Error, Waits, LIMIT_REASON, MAX_RECONNECTS, SUPERVISOR_LOST, WATCH_LOST};

pub mod client;
pub mod reader;

/// How long the published stream keeps a sent packet for a resend: as long
/// as the far reader can still take it back (its `reorderHold`).
pub const RESEND_AGE: Duration = REORDER_HOLD;
/// The newest packets the published stream keeps for a resend, at most: the
/// far reader's places behind a gap, and one. On a full lane that is the last
/// 100 ms.
pub const RESEND_PACKETS: usize = REORDER_WINDOW + 1;
/// The share of resends in what is sent past which str0m drops the queued
/// ones: its default.
const RESEND_RATIO_CAP: Option<f32> = Some(0.15);
/// The most the resend cache holds, in bytes.
pub const RESEND_HELD: usize = RESEND_PACKETS * RTP_OUTBOUND_MTU;
/// The most candidates held before the answer is applied. A peer on one
/// socket gathers its host candidate and one relayed one per TURN server
/// ([`olc_rtc::turn::MAX_ALLOCATIONS`] at most); more are dropped.
pub const MAX_HELD_CANDIDATES: usize = 16;
/// The longest candidate line kept, in bytes.
pub const MAX_CANDIDATE: usize = 512;
/// The most the held candidates take, in bytes.
pub const CANDIDATES_HELD: usize = MAX_HELD_CANDIDATES * MAX_CANDIDATE;
/// The most a generation holds beyond the peer connection's own and the
/// socket's: the resend cache, the track reader and the held candidates.
pub const GENERATION_HELD: usize = RESEND_HELD + reader::READER_HELD + CANDIDATES_HELD;
/// The session ids a session remembers having used, at most: the call
/// keeps an old one listed for a while after a rejoin.
pub const PAST_KEPT: usize = 64;
/// What the peer's channels may hold unacknowledged: it has none (media
/// only), so str0m's floor.
const SCTP_BUFFERED: usize = 64 << 10;
/// The longest line of what the peer connection said that an error keeps.
const MAX_CAUSE: usize = 200;

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The first line of what the peer connection said, bounded: its words can
/// quote the text they are about.
fn first_line(e: &dyn std::fmt::Display) -> String {
    let text = e.to_string();
    let line = text.lines().next().unwrap_or("");
    let mut end = line.len().min(MAX_CAUSE);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    line[..end].to_owned()
}

fn peer_error(step: &'static str, e: &dyn std::fmt::Display) -> Error {
    Error::Peer {
        step,
        cause: first_line(e),
    }
}

/// How long a whole join may take: every wait of it is bounded on its own
/// (Go's), and this is what they and the two calls before them come to.
fn join_bound(w: &Waits) -> Duration {
    w.join + w.answer + w.ice + HTTP_TIMEOUT + w.handshake + w.connected
}

/// The TURN servers of the call's ICE servers (`you_joined`): every
/// `turn:` URL over UDP or TCP, in the list's order, each once; `stun:`
/// entries are left out, and `turns:` ones too unless the build has
/// Chrome's TLS ([`olc_rtc::turn::servers`]).
#[must_use]
pub fn turn_servers(servers: &[IceServer]) -> Vec<TurnServer> {
    let mut out: Vec<TurnServer> = Vec::new();
    for server in servers {
        for turn in olc_rtc::turn::servers(&server.urls, &server.username, &server.credential) {
            if !out.contains(&turn) {
                out.push(turn);
            }
        }
    }
    out
}

/// The local candidates held until the answer is applied, then sent as they
/// come (`candidates`): the first batch carries every held one, each later
/// batch one.
#[derive(Debug, Default)]
struct Candidates {
    pending: Vec<Candidate>,
    opened: bool,
}

impl Candidates {
    /// A candidate gathered: held, or the batch to send now.
    fn add(&mut self, c: Candidate) -> Option<Vec<Candidate>> {
        if self.opened {
            return Some(vec![c]);
        }
        if self.pending.len() < MAX_HELD_CANDIDATES && c.candidate.len() <= MAX_CANDIDATE {
            self.pending.push(c);
        }
        None
    }

    /// The answer is applied: every candidate held, in order.
    fn open(&mut self) -> Vec<Candidate> {
        self.opened = true;
        std::mem::take(&mut self.pending)
    }
}

/// How a wait that did not bring its value ended.
enum Waited {
    TimedOut,
    Lost,
    Closed,
}

impl Waited {
    /// The join's error: `timeout` when the wait ran out.
    fn error(self, timeout: Error) -> Error {
        match self {
            Self::TimedOut => timeout,
            Self::Lost => Error::Signal(format!("{timeout}: the call ended the join")),
            Self::Closed => Error::SessionClosed,
        }
    }
}

/// What a join owns of the media.
struct Media {
    /// The camera's send stream, once the answer is applied.
    line: Option<SendLine>,
    /// DTLS is up: packets can go.
    up: bool,
    packetizer: Packetizer,
}

/// Where a join is: what a loss of it means ([`Generation::lose`]). One
/// value, because the loss and the media's coming up are told by two tasks,
/// the socket's and the peer's: whichever is first, both see one order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The media is not up yet: a loss is the join's to report.
    Joining,
    /// The media came up: a loss asks for a rejoin.
    Up,
    /// Lost. It stays so: a loss is told once.
    Lost,
}

/// The client's state in one generation.
struct State {
    choice: SharerChoice,
    /// ICE connected and the first moves ran.
    ready: bool,
}

/// The receiving ends of the events a join waits for.
struct Waiters {
    joined: mpsc::Receiver<Vec<IceServer>>,
    answer: mpsc::Receiver<String>,
}

/// Everything one join owns (`generation`).
pub(crate) struct Generation {
    session: Weak<Session>,
    id: String,
    signal: Signal,
    waits: Waits,
    peer: Mutex<Option<Peer>>,
    media: Mutex<Media>,
    state: Mutex<State>,
    /// The last packet of mid 14's stream.
    rx: Arc<RxClock>,
    candidates: Mutex<Candidates>,
    pc: watch::Sender<PcState>,
    phase: Mutex<Phase>,
    done: watch::Sender<bool>,
    failed: watch::Sender<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    watching: Mutex<Option<JoinHandle<()>>>,
    joined_tx: mpsc::Sender<Vec<IceServer>>,
    answer_tx: mpsc::Sender<String>,
}

impl Generation {
    fn new(
        session: Weak<Session>,
        signal: Signal,
        id: String,
        waits: Waits,
    ) -> (Arc<Self>, Waiters) {
        let (joined_tx, joined) = mpsc::channel(1);
        let (answer_tx, answer) = mpsc::channel(1);
        let gen = Arc::new(Self {
            session,
            id,
            signal,
            waits,
            peer: Mutex::new(None),
            media: Mutex::new(Media {
                line: None,
                up: false,
                packetizer: Packetizer::random(Payloader::Vp8(Vp8Payloader::with_picture_id(0))),
            }),
            state: Mutex::new(State {
                choice: SharerChoice::new(waits.stale_expiry),
                ready: false,
            }),
            rx: Arc::new(RxClock::default()),
            candidates: Mutex::new(Candidates::default()),
            pc: watch::channel(PcState::New).0,
            phase: Mutex::new(Phase::Joining),
            done: watch::channel(false).0,
            failed: watch::channel(false).0,
            tasks: Mutex::new(Vec::new()),
            watching: Mutex::new(None),
            joined_tx,
            answer_tx,
        });
        (gen, Waiters { joined, answer })
    }

    fn spawn(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        locked(&self.tasks).push(tokio::spawn(task));
    }

    /// Reads the signalling socket's events on a task of its own.
    fn start(self: &Arc<Self>, mut events: mpsc::Receiver<Event>) {
        let gen = self.clone();
        self.spawn(async move {
            while let Some(event) = events.recv().await {
                gen.on_event(event).await;
            }
        });
    }

    pub(crate) fn is_done(&self) -> bool {
        *self.done.borrow()
    }

    fn connected_now(&self) -> bool {
        !self.is_done() && *self.pc.borrow() == PcState::Connected
    }

    fn peer(&self) -> Option<Peer> {
        locked(&self.peer).clone()
    }

    /// Whether `id` is this client's own session, now or before a rejoin.
    fn is_me(&self, id: &str) -> bool {
        id.is_empty() || id == self.id || self.session.upgrade().is_some_and(|s| s.was_mine(id))
    }

    fn is_ready(&self) -> bool {
        locked(&self.state).ready
    }

    /// Sends one frame; a failure is a debug line, never an error of the
    /// join (`try`).
    async fn send(&self, what: &str, frame: String) {
        if let Err(e) = self.signal.send(&frame).await {
            olc_net::debug!("dion: {what}: {e}");
        }
    }

    /// `lose`: this join is over. A join that never connected hears it
    /// through `failed`; one that did asks the supervisor for a rejoin.
    fn lose(&self, reason: &str) {
        let was = std::mem::replace(&mut *locked(&self.phase), Phase::Lost);
        if was == Phase::Lost || self.is_done() {
            return;
        }
        olc_net::info!("dion: join lost: {reason}");
        if was == Phase::Joining {
            self.failed.send_replace(true);
            return;
        }
        if let Some(session) = self.session.upgrade() {
            session.reconnect_attempt(self);
        }
    }

    /// Stops the join's tasks and closes its peer connection, without
    /// waiting for anything.
    fn stop_sync(&self) {
        self.done.send_replace(true);
        for task in locked(&self.tasks).drain(..) {
            task.abort();
        }
        if let Some(peer) = self.peer() {
            peer.set_rtp_sink(None);
            peer.close();
        }
    }

    /// `teardown`: done first, then the socket with its close frame, then
    /// the peer connection. Returns the peer and the task that reads its
    /// events, for a caller that waits for their end.
    pub(crate) async fn teardown(&self) -> Option<(Peer, Option<JoinHandle<()>>)> {
        self.done.send_replace(true);
        for task in locked(&self.tasks).drain(..) {
            task.abort();
        }
        self.signal.close().await;
        let peer = self.peer()?;
        peer.set_rtp_sink(None);
        peer.close();
        Some((peer, locked(&self.watching).take()))
    }

    /// One value of a wait, or why none came.
    async fn wait<T>(&self, d: Duration, rx: &mut mpsc::Receiver<T>) -> Result<T, Waited> {
        let (mut failed, mut done) = (self.failed.subscribe(), self.done.subscribe());
        tokio::select! {
            v = rx.recv() => v.ok_or(Waited::Closed),
            _ = failed.wait_for(|f| *f) => Err(Waited::Lost),
            _ = done.wait_for(|d| *d) => Err(Waited::Closed),
            () = tokio::time::sleep(d) => Err(Waited::TimedOut),
        }
    }

    /// `join`: the sequence after the socket is up.
    async fn join(
        self: &Arc<Self>,
        session: &Session,
        event_id: &str,
        mut waiters: Waiters,
    ) -> Result<(), Error> {
        self.signal
            .send(&frames::subscribe_conference(event_id, &self.id))
            .await?;
        let ice = self
            .wait(self.waits.join, &mut waiters.joined)
            .await
            .map_err(|w| w.error(Error::NoYouJoined))?;
        olc_net::debug!("dion: you_joined, {} ice servers", ice.len());

        let cfg = PeerConfig {
            name: "dion",
            crypto: olc_rtc::crypto(),
            dtls_version: DtlsVersion::Dtls12,
            host_ip: session.host_ip,
            sctp_max_buffered: SCTP_BUFFERED,
            turn: turn_servers(&ice),
            relay_only: false,
            ice_mode: IceMode::Udp,
        };
        let (peer, events) = Peer::start_tuned(&cfg, offer::tune)
            .map_err(|e| peer_error("new peer connection", &e))?;
        if self.is_done() {
            peer.close();
            return Err(Error::SessionClosed);
        }
        *locked(&self.peer) = Some(peer.clone());
        *locked(&self.watching) = Some(tokio::spawn(watch_peer(self.clone(), events)));

        let made = peer.with_rtc(offer::lay_out)?;
        // `SetLocalDescription` starts the gathering, after the offer was
        // taken: the candidates are held until the answer is applied.
        if let Some(host) = peer
            .gather()
            .map_err(|e| peer_error("local description", &e))?
        {
            self.local_candidate(&peer, &host);
        }
        self.signal
            .send(&frames::sdp_offer(
                &made.sdp,
                &offer::descriptors(""),
                &offer::channels(),
            ))
            .await?;
        let answer = self
            .wait(self.waits.answer, &mut waiters.answer)
            .await
            .map_err(|w| w.error(Error::NoAnswer))?;
        offer::check_answer(&answer)?;
        let parsed = SdpAnswer::from_sdp_string(&answer)
            .map_err(|e| peer_error("remote description", &e))?;
        let camera = made.camera;
        let pending = made.into_pending();
        peer.with_rtc(|rtc| rtc.sdp_api().accept_answer(pending, parsed))
            .map_err(|e| peer_error("remote description", &e))?;
        self.media_ready(session, &peer, camera)?;
        if let Some(batch) = self.open_candidates() {
            self.send("candidates", frames::ice_candidates(&batch))
                .await;
        }

        self.await_connected().await?;
        self.become_ready().await;
        Ok(())
    }

    /// The answer is applied: the camera's send stream with its resend
    /// cache sized before anything is written, the camera's packets
    /// stamped with their mid, and mid 14's video into its reader.
    fn media_ready(&self, session: &Session, peer: &Peer, camera: Mid) -> Result<(), Error> {
        let pt = peer
            .with_rtc(|rtc| {
                rtc.codec_config()
                    .find(|p| p.spec().codec == Codec::Vp8)
                    .map(|p| p.pt())
            })
            .ok_or_else(|| Error::Peer {
                step: "answer",
                cause: "the answer left no VP8 on the camera's line".to_owned(),
            })?;
        let line = SendLine::new(camera, None, pt);
        // pion sends the mid on every packet; the Task 1 spike's accepted
        // offer had both this and no FID group.
        if !line.keep_mid_rid(peer) {
            olc_net::debug!("dion: no send stream on the camera's line");
        }
        let sized = line.size_resends(
            peer,
            ResendCache {
                packets: RESEND_PACKETS,
                age: RESEND_AGE,
                ratio_cap: RESEND_RATIO_CAP,
            },
        );
        if !sized {
            olc_net::debug!("dion: no resend cache on the camera's line");
        }
        locked(&self.media).line = Some(line);

        // The sink owns the reader: it goes with the generation.
        let resolve: Resolve = {
            let peer = peer.clone();
            Box::new(move || {
                peer.with_rtc(|rtc| {
                    rtc.direct_api()
                        .stream_rx_by_mid(Mid::from(SCREEN_RECV_MID.to_string().as_str()), None)
                        .map(|s| *s.ssrc())
                })
            })
        };
        let mut feed = ScreenFeed::new(*pt, resolve);
        let rx = self.rx.clone();
        let held = session.rtp_held.guard();
        let on_frame = session.on_frame.clone();
        let mut arrived = false;
        peer.set_rtp_sink(Some(Box::new(move |p: &RtpPacket| {
            let handler = locked(&on_frame).clone();
            let routed = feed.push(
                *p.header.ssrc,
                p.header.sequence_number,
                p.header.marker,
                *p.header.payload_type,
                &p.payload,
                Instant::now(),
                &mut |frame| {
                    if let Some(handler) = &handler {
                        handler(frame);
                    }
                },
            );
            if routed == reader::Routed::Screen {
                rx.stamp();
                if !arrived {
                    arrived = true;
                    // The cross-language tests read this line; no id in it.
                    olc_net::debug!("dion: screen video arriving");
                }
            }
            held.set(feed.held_bytes());
        })));
        Ok(())
    }

    /// A candidate of this peer, held or to be sent.
    fn local_candidate(&self, peer: &Peer, line: &str) -> Option<Vec<Candidate>> {
        let candidate = Candidate {
            candidate: line.strip_prefix("a=").unwrap_or(line).to_owned(),
            sdp_mid: "0".to_owned(),
            sdp_mline_index: 0,
            username_fragment: Some(peer.creds().ufrag.clone()),
        };
        locked(&self.candidates).add(candidate)
    }

    fn open_candidates(&self) -> Option<Vec<Candidate>> {
        let batch = locked(&self.candidates).open();
        (!batch.is_empty()).then_some(batch)
    }

    /// `awaitConnected`.
    async fn await_connected(&self) -> Result<(), Error> {
        let (mut pc, mut failed, mut done) = (
            self.pc.subscribe(),
            self.failed.subscribe(),
            self.done.subscribe(),
        );
        tokio::select! {
            state = pc.wait_for(|s| matches!(s, PcState::Connected | PcState::Failed | PcState::Closed)) => {
                match state.map(|s| *s) {
                    Ok(PcState::Connected) => Ok(()),
                    _ => Err(Error::ConnectFailed),
                }
            }
            _ = failed.wait_for(|f| *f) => Err(Error::ConnectFailed),
            _ = done.wait_for(|d| *d) => Err(Error::SessionClosed),
            () = tokio::time::sleep(self.waits.ice) => Err(Error::ConnectTimeout),
        }
    }

    /// `becomeReady` (client): the camera is on, and the first speakers
    /// query and the stats follow.
    async fn become_ready(self: &Arc<Self>) {
        self.send("cam_state_change", frames::cam_state_change(true))
            .await;
        locked(&self.state).ready = true;
        let gen = self.clone();
        self.spawn(async move { gen.watch_stall().await });
        let gen = self.clone();
        self.spawn(async move { gen.after_ice().await });
        let gen = self.clone();
        self.spawn(async move { gen.report_stats().await });
    }

    /// `watchStall`: a sharer whose video stopped arriving is dropped:
    /// after a server's rejoin DION keeps the old session listed, and
    /// nothing else says it is gone.
    async fn watch_stall(&self) {
        let every = (self.waits.stall_after / 4).max(Duration::from_millis(1));
        let mut tick = tokio::time::interval(every);
        tick.tick().await;
        loop {
            tick.tick().await;
            let found = locked(&self.state).choice.stall(
                Instant::now(),
                self.rx.last(),
                self.waits.stall_after,
            );
            for id in &found.restored {
                olc_net::info!("dion: video from {id} is back");
            }
            if let Some(id) = &found.dropped {
                olc_net::info!(
                    "dion: no video from {id} for {:?}, looking for another sharer",
                    self.waits.stall_after
                );
            }
        }
    }

    /// Asks who is in the call once the media has had a moment to come up:
    /// DION answers a speakers query sent earlier with nothing.
    async fn after_ice(&self) {
        tokio::time::sleep(self.waits.speakers_after_ice).await;
        self.keep_asking().await;
    }

    /// Asks the call who is in it, and goes on every retry period until the
    /// screen share is confirmed, with the request for it repeated while a
    /// sharer is known. A refusal or no answer never ends it, and neither
    /// does a confirmation: the sharer may be dropped later.
    async fn keep_asking(&self) {
        loop {
            let (sharer, confirmed) = {
                let st = locked(&self.state);
                (st.choice.sharer().cloned(), st.choice.screen_ok())
            };
            if !confirmed {
                self.send("speakers state", frames::speakers_state()).await;
                if let Some(sharer) = sharer {
                    self.ask_screen(&sharer).await;
                }
            }
            self.sleep_retry().await;
        }
    }

    /// Waits one retry period, longer while the last screen share request
    /// is younger than that, so two requests are never closer than a
    /// period (`sleepRetry`).
    async fn sleep_retry(&self) {
        let retry = self.waits.screen_retry;
        let mut wait = retry;
        loop {
            tokio::time::sleep(wait).await;
            let left = locked(&self.state).choice.wait_left(Instant::now(), retry);
            if left.is_zero() {
                return;
            }
            wait = left;
        }
    }

    async fn ask_screen(&self, sharer: &Sharer) {
        locked(&self.state).choice.asked(Instant::now());
        self.send(
            "get screen share",
            frames::get_screensharing(&sharer.session_id, &sharer.user_id),
        )
        .await;
    }

    /// `reportStats`: a `pc_ice_stat` shortly after ICE, a `client_stat`
    /// every few seconds until the join ends.
    async fn report_stats(&self) {
        tokio::time::sleep(self.waits.stat_first).await;
        self.send("pc_ice_stat", frames::pc_ice_stat()).await;
        self.send_report().await;
        let mut tick = tokio::time::interval(self.waits.stat_every);
        tick.tick().await;
        loop {
            tick.tick().await;
            self.send_report().await;
        }
    }

    async fn send_report(&self) {
        if let Some(session) = self.session.upgrade() {
            session.stats_sent.fetch_add(1, Ordering::AcqRel);
        }
        let screen = {
            let st = locked(&self.state);
            st.choice
                .screen_ok()
                .then(|| st.choice.sharer().map(|s| s.session_id.clone()))
                .flatten()
        };
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        let report = client::report(now_ms, screen.as_deref());
        self.send("client_stat", frames::client_stat(&report)).await;
    }

    /// One event of the call.
    async fn on_event(&self, event: Event) {
        match event {
            Event::YouJoined { ice_servers } => {
                let _ = self.joined_tx.try_send(ice_servers);
            }
            Event::SdpAnswer { sdp } => {
                let _ = self.answer_tx.try_send(sdp);
            }
            Event::SpeakerJoined { session_id, .. } => {
                if !self.is_me(&session_id) && self.is_ready() {
                    self.send("speakers state", frames::speakers_state()).await;
                }
            }
            Event::SpeakerDisconnected { session_id } => {
                let ready = {
                    let mut st = locked(&self.state);
                    st.choice.left(&session_id);
                    st.ready
                };
                if ready {
                    self.send("speakers state", frames::speakers_state()).await;
                }
            }
            Event::Speakers { sharer, listed } => self.on_speakers(sharer, &listed).await,
            Event::ScreenShare { session_id, error } => {
                self.on_screen_result(&session_id, error.map_or(0, |(code, _)| code))
                    .await;
            }
            Event::YouKicked => self.lose("the call was ended (you_kicked)"),
            Event::Closed(why) => self.lose(&format!("signalling socket closed: {why}")),
            Event::Connected | Event::Other => {}
        }
    }

    async fn on_speakers(&self, named: Option<Sharer>, listed: &[String]) {
        let ask = {
            let mut st = locked(&self.state);
            let ready = st.ready;
            st.choice
                .speakers(named.as_ref(), listed, ready, Instant::now(), |id| {
                    self.is_me(id)
                })
        };
        if let Some(sharer) = ask {
            self.ask_screen(&sharer).await;
        }
    }

    async fn on_screen_result(&self, session_id: &str, code: i64) {
        let verdict = locked(&self.state)
            .choice
            .result(session_id, code, Instant::now());
        match verdict {
            // DION says the exit's share is not on yet: ask who is in the
            // call again; the request itself repeats on its period.
            Verdict::NotOn => self.send("speakers state", frames::speakers_state()).await,
            Verdict::Refused(code) => olc_net::debug!("dion: screen share refused ({code})"),
            Verdict::Confirmed | Verdict::Ignored => {}
        }
    }

    fn dtls_up(&self) {
        locked(&self.media).up = true;
    }

    fn keyframe_asked(&self) {
        let Some(session) = self.session.upgrade() else {
            return;
        };
        let handler = locked(&session.on_keyframe).clone();
        if let Some(handler) = handler {
            handler();
        }
    }

    /// The media is up. False when the join was lost first: it has heard so
    /// through `failed`, and must not take itself for one that connected.
    fn came_up(&self) -> bool {
        let mut phase = locked(&self.phase);
        if *phase == Phase::Joining {
            *phase = Phase::Up;
        }
        *phase == Phase::Up
    }

    /// The peer connection moved to `pc` (`OnConnectionStateChange`): a
    /// failure or a close before it ever connected is the join's to
    /// report, after it a rejoin is asked for ([`Generation::lose`]).
    fn moved(&self, pc: PcState) {
        // Before anybody can know of it, a reader of the log included: from
        // then on a loss is a rejoin's.
        let told = pc != PcState::Connected || self.came_up();
        olc_net::info!("dion: peer connection {pc}");
        if told {
            self.pc.send_replace(pc);
        }
        if matches!(pc, PcState::Failed | PcState::Closed) {
            self.lose(&format!("peer connection {pc}"));
        }
    }

    /// The sample as RTP on the camera's line; dropped while no line is up,
    /// as pion's unbound track does.
    fn write(&self, sample: &[u8], frame_ns: i64) {
        let Some(peer) = self.peer() else { return };
        let mut m = locked(&self.media);
        let m = &mut *m;
        let Some(line) = m.line.as_mut() else { return };
        if !m.up || self.is_done() {
            return;
        }
        let packets = m.packetizer.packetize(sample, frame_ns);
        let _ = line.write(
            &peer,
            Instant::now(),
            packets.into_iter().map(|p| RtpOut {
                seq: p.seq,
                timestamp: p.timestamp,
                marker: p.marker,
                payload: p.payload,
            }),
        );
    }
}

/// One generation's peer events ([`watch_events`]). A task that ends any
/// other way than by returning (a panic in a handler of the transport's)
/// ends the session ([`WATCH_LOST`]): nothing else would see that peer
/// connection fail.
async fn watch_peer(gen: Arc<Generation>, events: mpsc::Receiver<PeerEvent>) {
    let mut lost = EndOnDrop::new(gen.session.clone(), WATCH_LOST);
    watch_events(gen, events).await;
    lost.returned();
}

/// One generation's peer events: the candidates a TURN allocation gathers,
/// the keyframe requests, DTLS, and pion's states, until the driver ends.
async fn watch_events(gen: Arc<Generation>, mut events: mpsc::Receiver<PeerEvent>) {
    let mut state = PcWatcher::new();
    loop {
        let ev = tokio::select! {
            ev = events.recv() => ev,
            change = state.failed() => {
                if let Some(pc) = change.pc {
                    gen.moved(pc);
                }
                continue;
            }
        };
        let Some(ev) = ev else { return };
        match &ev {
            PeerEvent::Connected => gen.dtls_up(),
            PeerEvent::KeyframeRequest(_) => gen.keyframe_asked(),
            PeerEvent::LocalCandidate(line) => {
                if let Some(peer) = gen.peer() {
                    if let Some(batch) = gen.local_candidate(&peer, line) {
                        gen.send("candidates", frames::ice_candidates(&batch)).await;
                    }
                }
            }
            _ => {}
        }
        if let Some(pc) = state.observe(&ev).pc {
            gen.moved(pc);
        }
        if matches!(ev, PeerEvent::Closed(_)) {
            return;
        }
    }
}

/// What the provider issued, as the session holds it.
struct Held {
    token: Zeroizing<String>,
    event_id: Zeroizing<String>,
    api: String,
}

impl Held {
    fn of(c: &Credentials) -> Self {
        Self {
            token: Zeroizing::new(c.token.to_string()),
            event_id: Zeroizing::new(c.event_id.to_string()),
            api: if c.api.is_empty() {
                API_BASE.to_owned()
            } else {
                c.api.clone()
            },
        }
    }
}

/// Joins this process started under a budget ([`Settings::max_joins`]):
/// process-wide, so a run the room supervisor starts again spends from the
/// same budget. A join counts when it is started, whether or not it works.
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

/// What a session is made of.
#[derive(Debug)]
pub struct Settings {
    /// What the provider issued: the guest's token and the call it joins.
    pub credentials: Credentials,
    /// The address the peer's socket binds and its host candidate names.
    pub host_ip: IpAddr,
    /// The duration each sample the transport writes stands for.
    pub frame_interval: Duration,
    /// What the provider is asked again with before each rejoin; `None`
    /// for a session on direct credentials, which rejoins with the ones it
    /// has (Go: `cfg.Refresh == nil`).
    pub refresh: Option<Refresh>,
    /// The most joins the run may start on the service, rejoins included
    /// (the live step's budget, the Rust client's own: Go has none); 0 is
    /// no limit.
    pub max_joins: u32,
    /// The waits and cadences; [`Waits::default`] is Go's.
    pub waits: Waits,
}

/// A DION session: `engine.Session` over one call.
pub struct Session {
    creds: Mutex<Held>,
    host_ip: IpAddr,
    frame_ns: i64,
    waits: Waits,
    refresh: Option<Refresh>,
    max_joins: u32,
    /// `AddVideoTrack` was called.
    published: AtomicBool,
    closed: AtomicBool,
    /// True once the session is closed or ended: the supervisor stops.
    stopped: watch::Sender<bool>,
    gen: Mutex<Option<Arc<Generation>>>,
    /// Every session id this session joined as, the newest last: the call
    /// keeps an old one listed for a while after a rejoin.
    past: Mutex<VecDeque<String>>,
    on_frame: Arc<Mutex<Option<FrameHandler>>>,
    on_keyframe: Mutex<Option<KeyframeHandler>>,
    /// What the generation's reader holds (the memory line).
    rtp_held: HeldGauge,
    news: mpsc::Sender<EngineEvent>,
    /// Serialises and coalesces the rejoin requests.
    supervisor: Arc<Reconnector>,
    /// A rejoin is running (`reconnecting`): [`Stream::reconnect`] is
    /// refused.
    pub(crate) reconnecting: AtomicBool,
    /// Rejoins asked for so far.
    rejoins: AtomicUsize,
    /// The `client_stat` reports sent (`stats`).
    stats_sent: AtomicUsize,
    /// The session's end was said (`endOnce`).
    ended: AtomicBool,
    /// [`Session::supervise`] was called.
    supervised: AtomicBool,
    /// A test's switch: the next rejoin panics, as a fault of the stack
    /// under it would.
    #[cfg(test)]
    pub(crate) trip: AtomicBool,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The credentials name the call and the guest.
        f.debug_struct("Session")
            .field("closed", &self.closed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl Session {
    /// `New`: a session from the provider's credentials, and its news.
    /// Nothing is asked of the service yet.
    ///
    /// # Errors
    /// [`Error::NoEventId`] for credentials without the call's event id.
    pub fn new(settings: Settings) -> Result<(Arc<Self>, mpsc::Receiver<EngineEvent>), Error> {
        if settings.credentials.event_id.is_empty() {
            return Err(Error::NoEventId);
        }
        let (news, events) = mpsc::channel(EVENT_QUEUE);
        let session = Arc::new(Self {
            creds: Mutex::new(Held::of(&settings.credentials)),
            host_ip: settings.host_ip,
            frame_ns: i64::try_from(settings.frame_interval.as_nanos()).unwrap_or(i64::MAX),
            waits: settings.waits,
            refresh: settings.refresh,
            max_joins: settings.max_joins,
            published: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            stopped: watch::channel(false).0,
            gen: Mutex::new(None),
            past: Mutex::new(VecDeque::new()),
            on_frame: Arc::new(Mutex::new(None)),
            on_keyframe: Mutex::new(None),
            rtp_held: HeldGauge::default(),
            news,
            // Only failed attempts count: a call DION ends every 90
            // minutes is rejoined for as long as the engine runs.
            supervisor: Arc::new(
                Reconnector::new(MAX_RECONNECTS, LIMIT_REASON).with_count_failures(true),
            ),
            reconnecting: AtomicBool::new(false),
            rejoins: AtomicUsize::new(0),
            stats_sent: AtomicUsize::new(0),
            ended: AtomicBool::new(false),
            supervised: AtomicBool::new(false),
            #[cfg(test)]
            trip: AtomicBool::new(false),
        });
        Ok((session, events))
    }

    /// `AddVideoTrack`: the next join publishes the transport's track.
    pub fn add_video_track(&self) {
        self.published.store(true, Ordering::Release);
    }

    /// The session id of the join now, empty when there is none.
    #[must_use]
    pub fn session_id(&self) -> String {
        locked(&self.gen)
            .as_ref()
            .map(|g| g.id.clone())
            .unwrap_or_default()
    }

    /// Rejoins asked for so far.
    #[must_use]
    pub fn rejoins_asked(&self) -> usize {
        self.rejoins.load(Ordering::Acquire)
    }

    /// The `client_stat` reports sent so far.
    #[must_use]
    pub fn stats_sent(&self) -> usize {
        self.stats_sent.load(Ordering::Acquire)
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn generation(&self) -> Option<Arc<Generation>> {
        locked(&self.gen).clone()
    }

    /// Remembers `id` as one of this session's (`past`): the newest
    /// [`PAST_KEPT`].
    pub(crate) fn remember(&self, id: &str) {
        let mut past = locked(&self.past);
        if past.iter().any(|p| p == id) {
            return;
        }
        past.push_back(id.to_owned());
        while past.len() > PAST_KEPT {
            past.pop_front();
        }
    }

    /// `wasMine`.
    pub(crate) fn was_mine(&self, id: &str) -> bool {
        locked(&self.past).iter().any(|p| p == id)
    }

    /// The sharer this client asks for and whether DION confirmed it.
    #[cfg(test)]
    pub(crate) fn sharer(&self) -> (Option<String>, bool) {
        self.generation().map_or((None, false), |g| {
            let st = locked(&g.state);
            (
                st.choice.sharer().map(|s| s.session_id.clone()),
                st.choice.screen_ok(),
            )
        })
    }

    /// `Connect`: joins the call.
    ///
    /// # Errors
    /// [`Error::SessionClosed`] and [`Error::NoVideoTrack`] before anything
    /// is asked; the join's otherwise, after its generation is torn down;
    /// [`Error::JoinBudget`] when the run's joins are spent.
    pub async fn connect(self: &Arc<Self>) -> Result<(), Error> {
        if self.is_closed() {
            return Err(Error::SessionClosed);
        }
        if !self.published.load(Ordering::Acquire) {
            return Err(Error::NoVideoTrack);
        }
        take_join(self.max_joins)?;
        self.join_room().await
    }

    /// `Connect` past the join budget: the steps of one join, bounded.
    async fn join_room(self: &Arc<Self>) -> Result<(), Error> {
        if self.is_closed() {
            return Err(Error::SessionClosed);
        }
        if !self.published.load(Ordering::Acquire) {
            return Err(Error::NoVideoTrack);
        }
        let (token, event_id, api) = {
            let held = locked(&self.creds);
            (held.token.clone(), held.event_id.clone(), held.api.clone())
        };
        let id = uuid::Uuid::new_v4().hyphenated().to_string();
        self.remember(&id);
        let url = Zeroizing::new(signal::connect_wss(&api, &token, &id).await?);
        let (socket, events) = Signal::dial(&url, &self.waits).await?;
        let (gen, waiters) = Generation::new(Arc::downgrade(self), socket, id, self.waits);
        {
            let mut slot = locked(&self.gen);
            if self.is_closed() {
                drop(slot);
                gen.teardown().await;
                return Err(Error::SessionClosed);
            }
            *slot = Some(gen.clone());
        }
        // A join whose future is dropped (a caller's own timeout) goes
        // with it.
        let mut joining = Joining {
            session: self,
            gen: gen.clone(),
            armed: true,
        };
        gen.start(events);
        let joined =
            tokio::time::timeout(join_bound(&self.waits), gen.join(self, &event_id, waiters))
                .await
                .unwrap_or(Err(Error::ConnectTimeout));
        match joined {
            Ok(()) => {
                joining.armed = false;
                Ok(())
            }
            Err(e) => {
                gen.teardown().await;
                self.forget(&gen);
                joining.armed = false;
                Err(e)
            }
        }
    }

    /// The generation is no longer the session's.
    fn forget(&self, gen: &Arc<Generation>) {
        let mut slot = locked(&self.gen);
        if slot.as_ref().is_some_and(|g| Arc::ptr_eq(g, gen)) {
            *slot = None;
        }
    }

    /// `reconnectAttempt` / `Reconnector.Request`: asks the supervisor for a
    /// rejoin on behalf of one join. A failure raised by a join already
    /// torn down says nothing about the session. The request is never
    /// "reconnecting": a rejoin's own `Reconnected` notice is made while the
    /// flag is still set, and a join lost in that window would be dropped
    /// for good.
    pub(crate) fn reconnect_attempt(&self, gen: &Generation) -> Request {
        if self.is_closed() || gen.is_done() {
            return Request::Rejected;
        }
        self.rejoins.fetch_add(1, Ordering::AcqRel);
        self.supervisor.request(self.is_closed(), false)
    }

    /// Waits for a torn-down generation's peer connection to be gone and
    /// its last state to be said, [`CLOSE_DRAIN`] and a second at most.
    async fn gone(peer: Peer, watching: Option<JoinHandle<()>>) {
        let gone = async {
            peer.ended().await;
            if let Some(watching) = watching {
                let _ = watching.await;
            }
        };
        let _ = tokio::time::timeout(CLOSE_DRAIN + Duration::from_secs(1), gone).await;
    }

    /// `WatchConnection`: serves the session's rejoin requests on a task of
    /// its own until the session is closed, ends or is dropped. The task
    /// keeps the session alive only while a rejoin runs. A second call does
    /// nothing.
    ///
    /// A task that ends any other way (a panic under a rejoin) ends the
    /// session ([`SUPERVISOR_LOST`]): no later request would be served.
    pub fn supervise(self: &Arc<Self>) {
        if self.supervised.swap(true, Ordering::AcqRel) {
            return;
        }
        let supervisor = self.supervisor.clone();
        let rejoiner = Rejoiner(Arc::downgrade(self));
        let mut stopped = self.stopped.subscribe();
        let mut lost = EndOnDrop::new(Arc::downgrade(self), SUPERVISOR_LOST);
        tokio::spawn(async move {
            // An error is the sender gone: the session was dropped.
            let stop = async move {
                let _ = stopped.wait_for(|stopped| *stopped).await;
            };
            supervisor.watch(&rejoiner, stop).await;
            lost.returned();
        });
    }

    /// `reconnect`: tears the old join down, the call never holds two of
    /// ours, then joins again as a fresh guest from the provider (none on
    /// direct credentials), and tells the transport.
    ///
    /// # Errors
    /// [`Error::SessionClosed`]; [`Error::Refresh`] when the provider
    /// refuses; the join's.
    pub async fn rejoin(self: &Arc<Self>) -> Result<(), Error> {
        if self.is_closed() {
            return Err(Error::SessionClosed);
        }
        self.reconnecting.store(true, Ordering::Release);
        let _running = Running(&self.reconnecting);
        #[cfg(test)]
        assert!(
            !self.trip.load(Ordering::Acquire),
            "the test's panic under a rejoin"
        );
        let old = locked(&self.gen).take();
        if let Some(gen) = old {
            // A client has no screen share to leave: the close frame is
            // all the call hears.
            if let Some((peer, watching)) = gen.teardown().await {
                Self::gone(peer, watching).await;
            }
        }
        take_join(self.max_joins)?;
        if let Some(refresh) = &self.refresh {
            let fresh = refresh.issue().await.map_err(Error::Refresh)?;
            *locked(&self.creds) = Held::of(&fresh);
        }
        self.join_room().await?;
        // `NotifyReconnect`: the transport shakes hands again over the
        // rebuilt carrier. A full queue has a `Reconnected` in it already.
        let _ = self.news.try_send(EngineEvent::Reconnected);
        Ok(())
    }

    /// `signalEnded`: the session is over for good; said once.
    pub(crate) fn end(&self, reason: &str) {
        // Closed first: whoever reads `Ended` finds the session closed.
        let first = !self.ended.swap(true, Ordering::AcqRel);
        self.closed.store(true, Ordering::Release);
        self.stopped.send_replace(true);
        if let Some(gen) = locked(&self.gen).take() {
            gen.stop_sync();
        }
        if first {
            let _ = self.news.try_send(EngineEvent::Ended(reason.to_owned()));
        }
    }

    /// `Close`: leaves the call and frees the peer connection. A client has
    /// no screen share to leave: the close frame is all the call hears.
    /// It returns once the peer's last state has been said.
    pub async fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.stopped.send_replace(true);
        let gen = locked(&self.gen).take();
        if let Some(gen) = gen {
            if let Some((peer, watching)) = gen.teardown().await {
                Self::gone(peer, watching).await;
            }
        }
    }
}

/// Ends the session when the task that holds it ends any other way than by
/// returning: a panic under it, which tokio would swallow with the task,
/// leaving a session that takes requests and serves none.
struct EndOnDrop {
    session: Weak<Session>,
    reason: &'static str,
    armed: bool,
}

impl EndOnDrop {
    const fn new(session: Weak<Session>, reason: &'static str) -> Self {
        Self {
            session,
            reason,
            armed: true,
        }
    }

    /// The task is returning: nothing to say.
    const fn returned(&mut self) {
        self.armed = false;
    }
}

impl Drop for EndOnDrop {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // A session its owner closed has nothing left to end.
        if let Some(session) = self.session.upgrade().filter(|s| !s.is_closed()) {
            olc_net::info!("dion: {}", self.reason);
            session.end(self.reason);
        }
    }
}

/// Resets the `reconnecting` flag when a rejoin ends, however it ends.
struct Running<'a>(&'a AtomicBool);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // A session dropped without `shutdown` leaves no task behind.
        self.closed.store(true, Ordering::Release);
        self.stopped.send_replace(true);
        if let Some(gen) = locked(&self.gen).take() {
            gen.stop_sync();
        }
    }
}

/// A join from its generation's making: taken down with its future when it
/// is dropped before it ended.
struct Joining<'a> {
    session: &'a Session,
    gen: Arc<Generation>,
    armed: bool,
}

impl Drop for Joining<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.gen.stop_sync();
            self.session.forget(&self.gen);
        }
    }
}

impl Stream for Session {
    /// `track.WriteSample`: packetized as VP8 and written; taken and
    /// dropped while no line is up, as pion's unbound track does.
    fn write_sample(&self, sample: &[u8]) -> bool {
        if let Some(gen) = self.generation() {
            gen.write(sample, self.frame_ns);
        }
        true
    }

    /// `CanSend`: the peer connection is connected.
    fn can_send(&self) -> bool {
        !self.is_closed() && self.generation().is_some_and(|g| g.connected_now())
    }

    /// `SubscriberCanSend`: one peer connection carries both ways.
    fn subscriber_can_send(&self) -> bool {
        self.can_send()
    }

    /// `Reconnect`: rejoin the call; the transport asks when a liveness
    /// probe declares the path dead.
    fn reconnect(&self, reason: &str) {
        if self.is_closed() {
            return;
        }
        olc_net::debug!("dion: reconnect requested: {reason}");
        self.rejoins.fetch_add(1, Ordering::AcqRel);
        let _ = self
            .supervisor
            .request(self.is_closed(), self.reconnecting.load(Ordering::Acquire));
    }
}

impl VideoEngine for Session {
    /// `VideoCodec`: VP8.
    fn carrier(&self) -> Carrier {
        Carrier::Vp8
    }

    fn set_frame_handler(&self, handler: Option<FrameHandler>) {
        *locked(&self.on_frame) = handler;
    }

    fn set_keyframe_handler(&self, handler: Option<KeyframeHandler>) {
        *locked(&self.on_keyframe) = handler;
    }

    fn rtp_held_bytes(&self) -> Option<usize> {
        Some(self.rtp_held.get())
    }

    fn close(&self) -> EngineFuture<'_> {
        Box::pin(self.shutdown())
    }
}

/// What the link asks a join with.
#[derive(Clone, Copy)]
pub struct Join<'a> {
    /// The room goes through the provider ([`crate::auth::issue`]): `room`
    /// is the link or the slug. Otherwise the engine joins with `room`,
    /// `token` and `extra` as its credentials.
    pub via_provider: bool,
    /// The room link, or the call's link without the provider.
    pub room: &'a str,
    /// The guest's token without the provider.
    pub token: &'a str,
    /// The credentials' extra without the provider: `event_id`, `slug`
    /// and `api`.
    pub extra: &'a BTreeMap<String, String>,
    /// The API base instead of the service's own, for the tests' fakes.
    pub provider_base: Option<&'a str>,
    /// The guest's name.
    pub name: &'a str,
    /// The address ICE host candidates name; none takes the default
    /// route's.
    pub host_ip: Option<IpAddr>,
    /// The duration each sample the transport writes stands for.
    pub frame_interval: Duration,
    /// The most joins the run may start, rejoins included; 0 is no limit.
    pub max_joins: u32,
}

impl std::fmt::Debug for Join<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The room, the token and the extra name the call and the guest.
        f.debug_struct("Join")
            .field("via_provider", &self.via_provider)
            .field("name", &self.name)
            .field("host_ip", &self.host_ip)
            .field("frame_interval", &self.frame_interval)
            .field("max_joins", &self.max_joins)
            .finish_non_exhaustive()
    }
}

/// The credentials of an engine joined without its provider
/// (`engine.Credentials` as given).
fn direct(j: &Join<'_>) -> Credentials {
    let extra = |key: &str| j.extra.get(key).cloned().unwrap_or_default();
    Credentials {
        url: Zeroizing::new(j.room.to_owned()),
        token: Zeroizing::new(j.token.to_owned()),
        event_id: Zeroizing::new(extra("event_id")),
        slug: Zeroizing::new(extra("slug")),
        api: extra("api"),
    }
}

/// Joins the call and hands the session back as the transport's engine:
/// the provider's guest when asked ([`crate::auth::issue`], and again
/// before each rejoin), a session, the transport's track on it, and the
/// join.
///
/// # Errors
/// The provider's under [`Error::Auth`], or [`Session::connect`]'s;
/// [`Error::JoinBudget`] when the run's joins are spent, before anything is
/// asked.
pub async fn join(j: Join<'_>) -> Result<Joined, Error> {
    let refresh = if j.via_provider {
        Some(Refresh::new(j.room, j.name, j.provider_base)?)
    } else {
        None
    };
    take_join(j.max_joins)?;
    let credentials = match &refresh {
        Some(refresh) => refresh.issue().await?,
        None => direct(&j),
    };
    let host_ip = match j.host_ip {
        Some(ip) => ip,
        None => olc_rtc::ice::default_ipv4().map_err(|e| peer_error("new peer connection", &e))?,
    };
    olc_rtc::init();
    let (session, events) = Session::new(Settings {
        credentials,
        host_ip,
        frame_interval: j.frame_interval,
        refresh,
        max_joins: j.max_joins,
        waits: Waits::default(),
    })?;
    session.add_video_track();
    session.join_room().await?;
    session.supervise();
    Ok(Joined {
        engine: session,
        events,
    })
}

#[cfg(test)]
pub(crate) mod tests;
