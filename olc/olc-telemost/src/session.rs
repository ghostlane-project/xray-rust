// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from the olcRTC engine (internal/engine/goolom).

//! The session in a room (`internal/engine/goolom`, the guest's half): the
//! signalling socket, a subscriber peer connection the SFU offers and a
//! publisher peer connection this end offers, both made again by a rejoin.
//!
//! One join is one `Generation`. The hello goes out, the server's hello
//! names the ICE servers, the SFU offers the subscriber; the answer is
//! followed by the slots asked for and, after a pause, by the publisher's
//! offer. The join stands once the subscriber's media is up. A lost
//! connection or socket asks [`Reconnector`] for a rejoin, in its
//! request-count mode, with fresh credentials.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use olc_net::reconnect::{Reconnector, Rejoin};
use olc_net::stream::{self, BoxStream};
use olc_net::ws;
use olc_rtc::media::{with_codecs, CodecLine, ResendCache, RtpOut, SendLine};
use olc_rtc::pcstate::{PcState, PcWatcher};
use olc_rtc::peer::{IceMode, Peer, PeerConfig, PeerEvent, CLOSE_DRAIN};
use olc_rtc::str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use olc_rtc::str0m::format::{Codec, FormatParams};
use olc_rtc::str0m::media::{Direction, MediaKind, Mid};
use olc_rtc::str0m::rtp::RtpPacket;
use olc_rtc::str0m::{Candidate, RtcConfig};
use olc_rtc::DtlsVersion;
use olc_vp8channel::channel::Carrier;
use olc_vp8channel::engine::{
    EngineEvent, EngineFuture, FrameHandler, Joined, KeyframeHandler, VideoEngine, EVENT_QUEUE,
};
use olc_vp8channel::rtp::{Packetizer, Payloader, Vp8Payloader, RTP_OUTBOUND_MTU};
use olc_vp8channel::rtp_reader::{HeldGauge, REORDER_HOLD, REORDER_WINDOW};
use olc_vp8channel::transport::Stream;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::auth::{self, Credentials};
use crate::readers::Readers;
use crate::wire::{self, IceServer, PUBLISHER, SUBSCRIBER};
use crate::{
    telemetry, Error, Waits, ENDED_REASON, LIMIT_REASON, MAX_PENDING_ICE, MAX_RECONNECTS, MAX_SDP,
    WS_READ_LIMIT,
};

/// VP8's payload type and its resend stream's in our own offer.
const VIDEO_PT: u8 = 96;
const RTX_PT: u8 = 97;
/// Opus's.
const AUDIO_PT: u8 = 111;
/// The peer connections have no data channel: str0m's floor.
const SCTP_BUFFERED: usize = 64 << 10;
/// The newest packets the published line keeps for a resend, and for how
/// long: as far as the far reader can take one back.
const RESEND_PACKETS: usize = REORDER_WINDOW + 1;
const RESEND_AGE: Duration = REORDER_HOLD;
/// The most the resend cache holds, in bytes.
pub const RESEND_HELD: usize = RESEND_PACKETS * RTP_OUTBOUND_MTU;
/// The most a join holds beside its peer connections: the resend cache and
/// the room's readers.
pub const GENERATION_HELD: usize = RESEND_HELD + crate::readers::READERS_HELD;
/// The candidates that wait for a description, on both sides.
pub const PENDING_ICE_HELD: usize = 2 * MAX_PENDING_ICE * crate::MAX_ICE_TEXT;
/// The share of resends past which str0m drops the queued ones.
const RESEND_RATIO_CAP: Option<f32> = Some(0.15);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The codecs of both peer connections: VP8 with its resend stream, and
/// opus so that an offered audio line is answered.
///
/// Reports go as pion's interceptors send them (`set_pion_rtcp`): a receiver
/// report of its own for every stream. To a guest whose reports come as
/// str0m sends them the relay holds back what it forwards by some 340 ms
/// while the guest uploads, and with it the acknowledgements: 5 MB at 9.5
/// Mbit/s, not 12.6.
fn tune(config: RtcConfig) -> RtcConfig {
    let config = config.set_pion_rtcp(true);
    with_codecs(
        config,
        &[
            CodecLine::video(VIDEO_PT, Some(RTX_PT), Codec::Vp8, FormatParams::default()),
            CodecLine::opus(AUDIO_PT, FormatParams::default()),
        ],
    )
}

/// The room's connection data can be asked for again before a rejoin.
#[derive(Clone)]
pub struct Refresh {
    base: String,
    room: Zeroizing<String>,
    name: String,
}

impl Refresh {
    async fn issue(&self) -> Result<Credentials, Error> {
        Ok(auth::issue(&self.base, &self.room, &self.name).await?)
    }
}

/// What a session is made of.
pub struct Settings {
    /// Where the first join goes.
    pub credentials: Credentials,
    /// The guest's name.
    pub name: String,
    /// The address ICE host candidates name; none takes the default route's
    /// at each join, so that a rejoin goes by the network there is.
    pub host_ip: Option<IpAddr>,
    /// How a rejoin gets new credentials; `None` uses the same again.
    pub refresh: Option<Refresh>,
    /// The waits.
    pub waits: Waits,
    /// The most joins the run may start; 0 is no limit.
    pub max_joins: u32,
}

/// The published half of a generation.
struct Publisher {
    peer: Peer,
    pending: Option<SdpPendingOffer>,
    mid: Mid,
}

/// One join.
struct Generation {
    done: CancellationToken,
    /// The address its peer connections are bound to.
    host_ip: IpAddr,
    ws: ws::Writer<BoxStream>,
    ice_servers: Mutex<Vec<IceServer>>,
    sub: Mutex<Option<Peer>>,
    /// The payload types of the subscriber's VP8, a bit each.
    vp8: [AtomicU32; 4],
    publisher: Mutex<Option<Publisher>>,
    /// Candidates that wait for their description, the subscriber's and
    /// the publisher's.
    pending_ice: Mutex<[Vec<Candidate>; 2]>,
    sub_up: watch::Sender<bool>,
    leave: Mutex<Option<(String, oneshot::Sender<()>)>>,
    telemetry: AtomicBool,
}

impl Generation {
    async fn send(&self, waits: &Waits, message: String) -> Result<(), Error> {
        match tokio::time::timeout(waits.write, self.ws.send_text(&message)).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(Error::Closed),
        }
    }

    /// The WebSocket's own ping.
    async fn ping(&self, waits: &Waits) -> Result<(), Error> {
        match tokio::time::timeout(waits.write, self.ws.ping()).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(Error::Closed),
        }
    }

    fn peers(&self) -> [Option<Peer>; 2] {
        [
            lock(&self.sub).clone(),
            lock(&self.publisher).as_ref().map(|p| p.peer.clone()),
        ]
    }
}

/// The published line as the transport writes to it.
struct Sender {
    peer: Option<Peer>,
    line: Option<SendLine>,
    up: bool,
    packetizer: Packetizer,
}

impl Sender {
    fn down(&mut self) {
        self.peer = None;
        self.line = None;
        self.up = false;
    }
}

/// The session: the video transport's engine.
pub struct Session {
    name: String,
    host_ip: Option<IpAddr>,
    waits: Waits,
    max_joins: u32,
    refresh: Option<Refresh>,
    credentials: Mutex<Credentials>,
    stop: CancellationToken,
    reconnecting: AtomicBool,
    ended: AtomicBool,
    supervisor: Arc<Reconnector>,
    news: mpsc::Sender<EngineEvent>,
    current: Mutex<Option<Arc<Generation>>>,
    on_frame: Arc<Mutex<Option<FrameHandler>>>,
    on_keyframe: Mutex<Option<KeyframeHandler>>,
    sender: Mutex<Sender>,
    rtp_held: HeldGauge,
    stream: String,
    track: String,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

/// Joins this process started under a budget.
static BUDGETED_JOINS: AtomicU32 = AtomicU32::new(0);

fn take_join(max: u32) -> Result<(), Error> {
    if max != 0 && BUDGETED_JOINS.fetch_add(1, Ordering::AcqRel) >= max {
        return Err(Error::JoinBudget(max));
    }
    Ok(())
}

fn random_id() -> String {
    format!("{:08x}", rand::random::<u32>())
}

impl Session {
    /// A session that has not joined yet, and its events.
    #[must_use]
    pub fn new(settings: Settings) -> (Arc<Self>, mpsc::Receiver<EngineEvent>) {
        let (news, events) = mpsc::channel(EVENT_QUEUE);
        let session = Arc::new(Self {
            name: settings.name,
            host_ip: settings.host_ip,
            waits: settings.waits,
            max_joins: settings.max_joins,
            refresh: settings.refresh,
            credentials: Mutex::new(settings.credentials),
            stop: CancellationToken::new(),
            reconnecting: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            supervisor: Arc::new(Reconnector::new(MAX_RECONNECTS, LIMIT_REASON)),
            news,
            current: Mutex::new(None),
            on_frame: Arc::default(),
            on_keyframe: Mutex::new(None),
            sender: Mutex::new(Sender {
                peer: None,
                line: None,
                up: false,
                packetizer: Packetizer::random(Payloader::Vp8(Vp8Payloader::with_picture_id(0))),
            }),
            rtp_held: HeldGauge::default(),
            stream: format!("olcrtc-{}", random_id()),
            track: format!("vp8channel-{}", random_id()),
        });
        (session, events)
    }

    /// Serves the rejoins until the session is closed or dropped, or they run
    /// out. The task keeps the session only while a rejoin runs.
    pub fn supervise(self: &Arc<Self>) {
        let supervisor = self.supervisor.clone();
        let rejoiner = Rejoiner(Arc::downgrade(self));
        let stop = self.stop.clone();
        tokio::spawn(async move { supervisor.watch(&rejoiner, stop.cancelled_owned()).await });
    }

    fn current(&self) -> Option<Arc<Generation>> {
        lock(&self.current).clone()
    }

    fn is_current(&self, generation: &Arc<Generation>) -> bool {
        !generation.done.is_cancelled()
            && self.current().is_some_and(|c| Arc::ptr_eq(&c, generation))
    }

    /// The join `generation` is lost: asks for a rejoin, unless it is not the
    /// session's any more. Asked while a rejoin runs as well: that is about the
    /// join it is making, and nobody would say it again.
    fn lost(&self, generation: &Arc<Generation>) {
        if self.is_current(generation) {
            let _ = self.supervisor.request(self.stop.is_cancelled(), false);
        }
    }

    /// Takes the join from the session: what becomes of it is nobody's loss.
    fn take_current(&self) -> Option<Arc<Generation>> {
        let mut current = lock(&self.current);
        let taken = current.take();
        if taken.is_some() {
            lock(&self.sender).down();
        }
        taken
    }

    /// Lets go of `generation` if it is still the session's.
    fn forget(&self, generation: &Arc<Generation>) {
        let mut current = lock(&self.current);
        if current.as_ref().is_some_and(|c| Arc::ptr_eq(c, generation)) {
            *current = None;
            lock(&self.sender).down();
        }
    }

    /// The session is over, and why; said once.
    fn end(&self, reason: &str) {
        if !self.ended.swap(true, Ordering::AcqRel) && !self.stop.is_cancelled() {
            olc_net::info!("telemost: session ended: {reason}");
            let _ = self.news.try_send(EngineEvent::Ended(reason.to_owned()));
        }
        self.stop.cancel();
    }

    /// `Connect`: one join, up once the subscriber's media is. A join whose
    /// future is dropped goes with it.
    ///
    /// # Errors
    /// [`Error`].
    pub async fn connect(self: &Arc<Self>) -> Result<(), Error> {
        if self.stop.is_cancelled() {
            return Err(Error::Closed);
        }
        let (url, hello) = {
            let c = lock(&self.credentials);
            if c.url.is_empty() {
                return Err(Error::UrlRequired);
            }
            if c.room_id.is_empty() {
                return Err(Error::RoomIdRequired);
            }
            if c.peer_id.is_empty() {
                return Err(Error::PeerIdRequired);
            }
            let hello = Zeroizing::new(wire::hello(wire::Hello {
                name: &self.name,
                peer_id: &c.peer_id,
                room_id: &c.room_id,
                credentials: &c.credentials,
            }));
            (c.url.clone(), hello)
        };
        let host_ip = match self.host_ip {
            Some(ip) => ip,
            None => olc_rtc::ice::default_ipv4().map_err(|e| Error::Peer {
                step: "new peer connection",
                cause: e.to_string(),
            })?,
        };
        let (reader, writer) = tokio::select! {
            dialed = dial(&url, self.waits.handshake) => dialed?,
            () = self.stop.cancelled() => return Err(Error::Closed),
        };
        let generation = Arc::new(Generation {
            done: self.stop.child_token(),
            host_ip,
            ws: writer,
            ice_servers: Mutex::default(),
            sub: Mutex::new(None),
            vp8: Default::default(),
            publisher: Mutex::new(None),
            pending_ice: Mutex::default(),
            sub_up: watch::Sender::new(false),
            leave: Mutex::new(None),
            telemetry: AtomicBool::new(false),
        });
        *lock(&self.current) = Some(generation.clone());
        let mut joining = Joining {
            session: self,
            generation: &generation,
            armed: true,
        };
        tokio::spawn(read(self.clone(), generation.clone(), reader));
        tokio::spawn(keep(self.clone(), generation.clone()));
        let mut up = generation.sub_up.subscribe();
        let joined = match generation.send(&self.waits, hello.to_string()).await {
            Err(e) => Err(e),
            Ok(()) => tokio::select! {
                got = up.wait_for(|up| *up) => got.map(drop).map_err(|_| Error::Closed),
                () = generation.done.cancelled() => Err(Error::Closed),
                () = tokio::time::sleep(self.waits.media) => Err(Error::MediaTimeout),
            },
        };
        if joined.is_err() {
            self.teardown(&generation).await;
        }
        joining.armed = false;
        joined
    }

    /// Ends one join: its tasks, its socket and its peer connections.
    async fn teardown(&self, generation: &Arc<Generation>) {
        generation.done.cancel();
        self.forget(generation);
        let _ = tokio::time::timeout(Duration::from_secs(1), generation.ws.close()).await;
        let peers = generation.peers();
        for p in peers.iter().flatten() {
            p.close();
        }
        let _ = tokio::time::timeout(CLOSE_DRAIN, async {
            for p in peers.iter().flatten() {
                p.ended().await;
            }
        })
        .await;
    }

    /// Says goodbye and waits for the SFU to take it: without that a rejoin
    /// meets its own ghost in the room.
    async fn leave(&self, generation: &Arc<Generation>) {
        let uid = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        *lock(&generation.leave) = Some((uid.clone(), tx));
        if generation
            .send(&self.waits, wire::leave(&uid))
            .await
            .is_ok()
        {
            let _ = tokio::time::timeout(self.waits.leave, rx).await;
        }
    }

    /// `Close`.
    pub async fn shutdown(&self) {
        let generation = self.take_current();
        if let Some(g) = &generation {
            if !self.stop.is_cancelled() {
                self.leave(g).await;
            }
        }
        self.stop.cancel();
        if let Some(g) = generation {
            self.teardown(&g).await;
        }
    }

    /// One rejoin: leave, teardown, fresh credentials, join.
    async fn rejoin_once(self: &Arc<Self>) -> Result<(), Error> {
        olc_net::info!("telemost: full reconnect");
        if let Some(g) = self.take_current() {
            let _ = g
                .send(&self.waits, wire::leave(&uuid::Uuid::new_v4().to_string()))
                .await;
            let paused = self.pause(self.waits.after_leave).await;
            self.teardown(&g).await;
            paused?;
        }
        self.pause(self.waits.before_rejoin).await?;
        take_join(self.max_joins)?;
        if let Some(refresh) = &self.refresh {
            let fresh = tokio::select! {
                got = refresh.issue() => got?,
                () = self.stop.cancelled() => return Err(Error::Closed),
            };
            apply(&mut lock(&self.credentials), fresh);
        }
        self.connect().await
    }

    async fn pause(&self, wait: Duration) -> Result<(), Error> {
        tokio::select! {
            () = tokio::time::sleep(wait) => Ok(()),
            () = self.stop.cancelled() => Err(Error::Closed),
        }
    }

    fn peer_config(&self, generation: &Generation, name: &'static str) -> PeerConfig {
        // TURN servers alone: a STUN one is of no use to an end that the
        // SFU learns from its own checks.
        let turn = lock(&generation.ice_servers)
            .iter()
            .flat_map(|s| olc_rtc::turn::servers(&s.urls, &s.username, &s.credential))
            .collect();
        PeerConfig {
            name,
            crypto: olc_rtc::crypto(),
            dtls_version: DtlsVersion::Dtls12,
            host_ip: generation.host_ip,
            sctp_max_buffered: SCTP_BUFFERED,
            turn,
            relay_only: false,
            // The Go engine gathers IPv4 alone and names no network type.
            ice_mode: IceMode::Udp,
        }
    }

    fn start_peer(
        self: &Arc<Self>,
        generation: &Arc<Generation>,
        name: &'static str,
        publisher: bool,
    ) -> Result<Peer, Error> {
        let (peer, events) =
            Peer::start_tuned(&self.peer_config(generation, name), tune).map_err(|e| {
                Error::Peer {
                    step: "new peer connection",
                    cause: e.to_string(),
                }
            })?;
        // The log would name the SFU's and the phone's addresses.
        peer.hide_addresses();
        tokio::spawn(watch_peer(
            self.clone(),
            generation.clone(),
            events,
            publisher,
        ));
        Ok(peer)
    }

    /// The host candidate, once the local description went out.
    async fn gather(&self, generation: &Generation, peer: &Peer, target: &str) {
        match peer.gather() {
            Ok(Some(line)) => {
                let _ = generation
                    .send(&self.waits, wire::candidate(&line, target))
                    .await;
            }
            Ok(None) => {}
            Err(e) => olc_net::debug!("telemost: {target} candidate: {e}"),
        }
    }

    /// The SFU's offer of the subscriber connection, answered as the DTLS
    /// client (str0m answers `actpass` as the server, so it is read as
    /// `passive`), then the slots asked for.
    async fn answer_offer(
        self: &Arc<Self>,
        generation: &Arc<Generation>,
        seq: i64,
        sdp: &str,
        uid: &str,
    ) -> Result<(), Error> {
        let bad = |cause: String| Error::Peer {
            step: "subscriber description",
            cause,
        };
        let offer = SdpOffer::from_sdp_string(&sdp.replace("a=setup:actpass", "a=setup:passive"))
            .map_err(|e| bad(e.to_string()))?;
        let existing = lock(&generation.sub).clone();
        let fresh = existing.is_none();
        let peer = match existing {
            Some(peer) => peer,
            None => {
                let peer = self.start_peer(generation, "subscriber", false)?;
                *lock(&generation.sub) = Some(peer.clone());
                self.read_room(generation, &peer);
                peer
            }
        };
        let answer = peer
            .with_rtc(|rtc| {
                let answer = rtc.sdp_api().accept_offer(offer)?;
                let codecs = rtc.codec_config().params().iter();
                for p in codecs.filter(|p| p.spec().codec == Codec::Vp8) {
                    let pt = usize::from(*p.pt());
                    generation.vp8[(pt / 32) % 4].fetch_or(1 << (pt % 32), Ordering::Relaxed);
                }
                Ok::<_, olc_rtc::str0m::RtcError>(answer)
            })
            .map_err(|e| bad(e.to_string()))?;
        self.drain_ice(generation, 0, &peer);
        let answer = answer.to_sdp_string();
        generation
            .send(&self.waits, wire::subscriber_answer(seq, &answer))
            .await?;
        if !uid.is_empty() {
            generation.send(&self.waits, wire::ack(uid)).await?;
        }
        generation.send(&self.waits, wire::set_slots()).await?;
        if fresh {
            self.gather(generation, &peer, SUBSCRIBER).await;
        }
        Ok(())
    }

    /// The room's video into the readers, which go with the peer.
    fn read_room(&self, generation: &Arc<Generation>, peer: &Peer) {
        let mut readers = Readers::default();
        let held = self.rtp_held.guard();
        let on_frame = self.on_frame.clone();
        let generation = Arc::downgrade(generation);
        peer.set_rtp_sink(Some(Box::new(move |p: &RtpPacket| {
            let pt = usize::from(*p.header.payload_type);
            let video = generation.upgrade().is_some_and(|g| {
                g.vp8[(pt / 32) % 4].load(Ordering::Relaxed) & (1 << (pt % 32)) != 0
            });
            let Some(handler) = lock(&on_frame).clone().filter(|_| video) else {
                return;
            };
            readers.push(
                *p.header.ssrc,
                p.header.sequence_number,
                p.header.marker,
                *p.header.payload_type,
                &p.payload,
                Instant::now(),
                &mut |frame| handler(frame),
            );
            held.set(readers.held_bytes());
        })));
    }

    /// The publisher's offer: one video line, both ways as pion's.
    async fn publish(self: &Arc<Self>, generation: &Arc<Generation>) -> Result<(), Error> {
        self.pause(self.waits.publisher_after).await?;
        let peer = self.start_peer(generation, "publisher", true)?;
        let made = peer.with_rtc(|rtc| {
            let mut api = rtc.sdp_api();
            let mid = api.add_media(
                MediaKind::Video,
                Direction::SendRecv,
                Some(self.stream.clone()),
                Some(self.track.clone()),
                None,
            );
            api.apply().map(|(offer, pending)| (offer, pending, mid))
        });
        let (offer, pending, mid) = made.ok_or(Error::Peer {
            step: "publisher offer",
            cause: "no offer".into(),
        })?;
        *lock(&generation.publisher) = Some(Publisher {
            peer: peer.clone(),
            pending: Some(pending),
            mid,
        });
        let sdp = offer.to_sdp_string();
        generation
            .send(&self.waits, wire::publisher_offer(&sdp, &mid, &self.track))
            .await?;
        self.gather(generation, &peer, PUBLISHER).await;
        Ok(())
    }

    /// The SFU's answer to the publisher: the line the transport writes on.
    fn take_answer(&self, generation: &Arc<Generation>, sdp: &str) -> Result<(), Error> {
        let bad = |cause: String| Error::Peer {
            step: "publisher description",
            cause,
        };
        let answer = SdpAnswer::from_sdp_string(sdp).map_err(|e| bad(e.to_string()))?;
        let (peer, pending, mid) = {
            let mut publisher = lock(&generation.publisher);
            let p = publisher.as_mut().ok_or_else(|| bad("no offer".into()))?;
            let pending = p.pending.take().ok_or_else(|| bad("answered".into()))?;
            (p.peer.clone(), pending, p.mid)
        };
        let pt = peer
            .with_rtc(|rtc| {
                rtc.sdp_api().accept_answer(pending, answer)?;
                Ok::<_, olc_rtc::str0m::RtcError>(
                    rtc.codec_config()
                        .find(|p| p.spec().codec == Codec::Vp8)
                        .map(|p| p.pt()),
                )
            })
            .map_err(|e| bad(e.to_string()))?
            .ok_or_else(|| bad("the answer left no VP8".into()))?;
        let line = SendLine::new(mid, None, pt);
        if !line.size_resends(
            &peer,
            ResendCache {
                packets: RESEND_PACKETS,
                age: RESEND_AGE,
                ratio_cap: RESEND_RATIO_CAP,
            },
        ) {
            olc_net::debug!("telemost: no send stream on the published line");
        }
        self.drain_ice(generation, 1, &peer);
        if self.is_current(generation) {
            let mut sender = lock(&self.sender);
            sender.peer = Some(peer);
            sender.line = Some(line);
        }
        Ok(())
    }

    fn drain_ice(&self, generation: &Generation, side: usize, peer: &Peer) {
        let queued = std::mem::take(&mut lock(&generation.pending_ice)[side]);
        for c in queued {
            peer.add_remote_candidate(c);
        }
    }

    fn add_ice(&self, generation: &Generation, line: &str, publisher: bool) {
        let Ok(candidate) = Candidate::from_sdp_string(line) else {
            olc_net::debug!("telemost: a candidate that does not read");
            return;
        };
        let peer = if publisher {
            lock(&generation.publisher)
                .as_ref()
                .filter(|p| p.pending.is_none())
                .map(|p| p.peer.clone())
        } else {
            lock(&generation.sub).clone()
        };
        match peer {
            Some(peer) => peer.add_remote_candidate(candidate),
            None => {
                let mut pending = lock(&generation.pending_ice);
                let queue = &mut pending[usize::from(publisher)];
                if queue.len() < MAX_PENDING_ICE {
                    queue.push(candidate);
                }
            }
        }
    }

    /// `handleMessageEvents` and what follows it, in Go's order. False when
    /// the call is over.
    async fn handle(
        self: &Arc<Self>,
        generation: &Arc<Generation>,
        message: &Value,
        published: &mut bool,
    ) -> bool {
        let m = wire::read(message);
        let uid = m.uid;
        if m.ack {
            let mut leave = lock(&generation.leave);
            if leave.as_ref().is_some_and(|(want, _)| want == uid) {
                if let Some((_, tx)) = leave.take() {
                    let _ = tx.send(());
                }
            }
        }
        if let Some(hello) = m.server_hello {
            *lock(&generation.ice_servers) = wire::ice_servers(hello);
            self.report(generation, hello);
        }
        if !uid.is_empty() {
            let mut replies = Vec::new();
            if m.server_hello.is_some() {
                replies.push(wire::ack(uid));
            }
            if m.acked {
                replies.push(wire::ack(uid));
            }
            if m.ping {
                replies.push(wire::pong(uid));
            }
            for reply in replies {
                let _ = generation.send(&self.waits, reply).await;
            }
        }
        if m.ended {
            self.end(ENDED_REASON);
            return false;
        }
        if let Some((seq, sdp)) = m.offer {
            let negotiated = async {
                self.answer_offer(generation, seq, sdp, uid).await?;
                if !*published {
                    self.publish(generation).await?;
                    *published = true;
                }
                Ok::<_, Error>(())
            };
            if let Err(e) = negotiated.await {
                olc_net::debug!("telemost: subscriber offer: {e}");
                return true;
            }
        }
        if let Some(sdp) = m.answer {
            if let Err(e) = self.take_answer(generation, sdp) {
                olc_net::info!("telemost: {e}");
                self.lost(generation);
            }
            if !uid.is_empty() {
                let _ = generation.send(&self.waits, wire::ack(uid)).await;
            }
        }
        if let Some((line, publisher)) = m.candidate {
            self.add_ice(generation, line, publisher);
        }
        true
    }

    /// The web client's reports, from the hello's place for them.
    fn report(self: &Arc<Self>, generation: &Arc<Generation>, hello: &Value) {
        let Some(to) = telemetry::config(hello) else {
            return;
        };
        if generation.telemetry.swap(true, Ordering::AcqRel) {
            return;
        }
        let (session, generation) = (self.clone(), generation.clone());
        tokio::spawn(async move {
            let credentials = lock(&session.credentials).clone();
            let name = &session.name;
            telemetry::send(&to, "join", &credentials, name).await;
            let start = tokio::time::Instant::now() + to.interval;
            let mut every = tokio::time::interval_at(start, to.interval);
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = every.tick() => telemetry::send(&to, "stats", &credentials, name).await,
                    () = generation.done.cancelled() => break,
                }
            }
            telemetry::send(&to, "leave", &credentials, name).await;
        });
    }
}

/// The rejoins end with the session.
impl Drop for Session {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// Ends a join whose future is dropped before it is over.
struct Joining<'a> {
    session: &'a Session,
    generation: &'a Arc<Generation>,
    armed: bool,
}

impl Drop for Joining<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.generation.done.cancel();
            self.session.forget(self.generation);
            for peer in self.generation.peers().iter().flatten() {
                peer.close();
            }
        }
    }
}

/// `ApplyRefreshedCredentials`: what came back empty stays as it was.
fn apply(have: &mut Credentials, fresh: Credentials) {
    for (have, fresh) in [
        (&mut have.url, fresh.url),
        (&mut have.peer_id, fresh.peer_id),
        (&mut have.room_id, fresh.room_id),
        (&mut have.credentials, fresh.credentials),
        (&mut have.room_url, fresh.room_url),
    ] {
        if !fresh.is_empty() {
            *have = fresh;
        }
    }
}

async fn dial(
    url: &str,
    wait: Duration,
) -> Result<(ws::Reader<BoxStream>, ws::Writer<BoxStream>), Error> {
    // The URL is the server's and may name the call: its errors are not
    // passed on.
    let target = stream::parse_url(url)
        .map_err(|_| Error::Dial("the media server URL does not parse".into()))?;
    let dialed = async {
        let stream = stream::dial(&target)
            .await
            .map_err(|e| Error::Dial(e.kind().to_string()))?;
        let request = ws::Request {
            host: &target.authority,
            path: &target.path,
            headers: &[],
            read_limit: WS_READ_LIMIT,
            timeout: wait,
        };
        ws::handshake(stream, &request)
            .await
            .map_err(|_| Error::Dial("websocket handshake".into()))
    };
    tokio::time::timeout(wait, dialed)
        .await
        .map_err(|_| Error::Dial("i/o timeout".into()))?
}

/// The signalling's read loop (`handleSignaling`).
async fn read(
    session: Arc<Session>,
    generation: Arc<Generation>,
    mut reader: ws::Reader<BoxStream>,
) {
    let mut published = false;
    loop {
        let next = tokio::select! {
            next = tokio::time::timeout(session.waits.read_idle, reader.next()) => next,
            () = generation.done.cancelled() => return,
        };
        let message = match next {
            Ok(Ok(ws::Message::Text(text))) if text.len() <= MAX_SDP * 2 => wire::parse(&text),
            _ => None,
        };
        // A socket that ended, idled or said what is not JSON.
        let Some(message) = message else {
            olc_net::debug!("telemost: the signalling socket is gone");
            session.lost(&generation);
            generation.done.cancel();
            return;
        };
        let go_on = tokio::select! {
            go_on = session.handle(&generation, &message, &mut published) => go_on,
            () = generation.done.cancelled() => return,
        };
        if !go_on {
            return;
        }
    }
}

/// `keepAlive`: the socket's ping and the signalling's own.
async fn keep(session: Arc<Session>, generation: Arc<Generation>) {
    let every = |period: Duration| {
        let mut i = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        i.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        i
    };
    let mut ws_ping = every(session.waits.ws_ping);
    let mut app_ping = every(session.waits.app_ping);
    loop {
        let sent = tokio::select! {
            _ = ws_ping.tick() => generation.ping(&session.waits).await,
            _ = app_ping.tick() => generation.send(&session.waits, wire::ping()).await,
            () = generation.done.cancelled() => return,
        };
        if sent.is_err() {
            session.lost(&generation);
            return;
        }
    }
}

/// One peer connection's events.
async fn watch_peer(
    session: Arc<Session>,
    generation: Arc<Generation>,
    mut events: mpsc::Receiver<PeerEvent>,
    publisher: bool,
) {
    let target = if publisher { PUBLISHER } else { SUBSCRIBER };
    let mut state = PcWatcher::new();
    loop {
        let (event, change) = tokio::select! {
            event = events.recv() => {
                let Some(event) = event else { return };
                let change = state.observe(&event);
                (Some(event), change)
            }
            change = state.failed() => (None, change),
            () = generation.done.cancelled() => return,
        };
        match event {
            Some(PeerEvent::LocalCandidate(line)) => {
                let _ = generation
                    .send(&session.waits, wire::candidate(&line, target))
                    .await;
            }
            Some(PeerEvent::KeyframeRequest(_)) if publisher => {
                let handler = lock(&session.on_keyframe).clone();
                if let Some(handler) = handler {
                    handler();
                }
            }
            _ => {}
        }
        let Some(pc) = change.pc else { continue };
        olc_net::debug!("telemost: {target} peer connection {pc}");
        let up = pc == PcState::Connected;
        if !publisher {
            generation.sub_up.send_replace(up);
        } else if session.is_current(&generation) {
            lock(&session.sender).up = up;
        }
        let lost = matches!(pc, PcState::Failed | PcState::Closed)
            || (publisher && pc == PcState::Disconnected);
        if lost && session.is_current(&generation) {
            olc_net::info!("telemost: {target} peer connection {pc}");
            session.lost(&generation);
        }
        if pc == PcState::Closed {
            return;
        }
    }
}

struct Rejoiner(Weak<Session>);

impl Rejoin for Rejoiner {
    type Error = Error;

    async fn rejoin(&self) -> Result<(), Error> {
        let Some(session) = self.0.upgrade() else {
            return Err(Error::Closed);
        };
        session.reconnecting.store(true, Ordering::Release);
        let result = session.rejoin_once().await;
        session.reconnecting.store(false, Ordering::Release);
        if result.is_ok() {
            let _ = session.news.try_send(EngineEvent::Reconnected);
        }
        result
    }

    fn failed(&self, err: &Error) {
        olc_net::info!("telemost: reconnect failed: {err}");
    }

    fn limit_reached(&self, reason: &str) {
        if let Some(session) = self.0.upgrade() {
            session.end(reason);
            if let Some(g) = session.current() {
                tokio::spawn(async move { session.teardown(&g).await });
            }
        }
    }
}

impl Stream for Session {
    /// One sample on the published line; taken and dropped while it is not
    /// up, as pion's unbound track does.
    fn write_sample(&self, sample: &[u8]) -> bool {
        let mut sender = lock(&self.sender);
        let sender = &mut *sender;
        let (Some(peer), Some(line)) = (sender.peer.as_ref(), sender.line.as_mut()) else {
            return true;
        };
        if !sender.up {
            return true;
        }
        let packets = sender.packetizer.frame(sample);
        let _ = line.write(
            peer,
            Instant::now(),
            packets.into_iter().map(|p| RtpOut {
                seq: p.seq,
                timestamp: p.timestamp,
                marker: p.marker,
                payload: p.payload,
            }),
        );
        true
    }

    /// `CanSend`: the subscriber is up. The publisher does not gate it: KCP
    /// sends again what it lost while that connects.
    fn can_send(&self) -> bool {
        !self.stop.is_cancelled() && self.current().is_some_and(|g| *g.sub_up.borrow())
    }

    fn subscriber_can_send(&self) -> bool {
        self.can_send()
    }

    fn reconnect(&self, reason: &str) {
        olc_net::info!("telemost: reconnect requested: {reason}");
        let _ = self.supervisor.request(
            self.stop.is_cancelled(),
            self.reconnecting.load(Ordering::Acquire),
        );
    }
}

impl VideoEngine for Session {
    fn carrier(&self) -> Carrier {
        Carrier::Vp8Sparing
    }

    fn set_frame_handler(&self, handler: Option<FrameHandler>) {
        *lock(&self.on_frame) = handler;
    }

    fn set_keyframe_handler(&self, handler: Option<KeyframeHandler>) {
        *lock(&self.on_keyframe) = handler;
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
    /// The room goes through the provider ([`auth::issue`]): `room` is its
    /// link or bare id. Otherwise `room`, `token` and `extra` are the
    /// engine's credentials.
    pub via_provider: bool,
    /// The room, or the signalling URL.
    pub room: &'a str,
    /// The peer id, without the provider.
    pub token: &'a str,
    /// `roomID`, `credentials` and `roomURL`, without the provider.
    pub extra: &'a BTreeMap<String, String>,
    /// The API instead of the service's own, for the tests' fakes.
    pub provider_base: Option<&'a str>,
    /// The guest's name.
    pub name: &'a str,
    /// The address ICE host candidates name; none takes the default
    /// route's.
    pub host_ip: Option<IpAddr>,
    /// The most joins the run may start, rejoins included; 0 is no limit.
    pub max_joins: u32,
}

impl std::fmt::Debug for Join<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The room, the token and the extra name the room and the guest.
        f.debug_struct("Join")
            .field("via_provider", &self.via_provider)
            .field("max_joins", &self.max_joins)
            .finish_non_exhaustive()
    }
}

/// Joins the room and hands the session back as the transport's engine.
///
/// # Errors
/// The provider's, or [`Session::connect`]'s; [`Error::JoinBudget`] before
/// anything is asked.
pub async fn join(j: Join<'_>) -> Result<Joined, Error> {
    let refresh = j.via_provider.then(|| Refresh {
        base: j.provider_base.unwrap_or(auth::API_BASE).to_owned(),
        room: Zeroizing::new(j.room.to_owned()),
        name: j.name.to_owned(),
    });
    take_join(j.max_joins)?;
    let credentials = match &refresh {
        Some(refresh) => refresh.issue().await?,
        None => {
            let extra = |key: &str| Zeroizing::new(j.extra.get(key).cloned().unwrap_or_default());
            Credentials {
                url: Zeroizing::new(j.room.to_owned()),
                peer_id: Zeroizing::new(j.token.to_owned()),
                room_id: extra("roomID"),
                credentials: extra("credentials"),
                room_url: extra("roomURL"),
            }
        }
    };
    olc_rtc::init();
    let (session, events) = Session::new(Settings {
        credentials,
        name: j.name.to_owned(),
        host_ip: j.host_ip,
        refresh,
        waits: Waits::default(),
        max_joins: j.max_joins,
    });
    // A publisher lost while the join was still waiting is served now.
    if let Err(e) = session.connect().await {
        session.shutdown().await;
        return Err(e);
    }
    session.supervise();
    Ok(Joined {
        engine: session,
        events,
    })
}

#[cfg(test)]
mod tests;
