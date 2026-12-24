// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The data half of a session's methods, over whichever plane is current
//! (internal/engine/lkdata/lanes.go, window.go). An engine holds one
//! [`Lanes`] and passes its current [`Plane`] to each call.

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use olc_net::link::{DataSink, DatagramSink};
use tokio::sync::futures::Notified;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::lk;
use crate::plane::Plane;
use crate::window::{parse_window_frame, window_frame, WINDOW_ECHO, WINDOW_MARK};
use crate::{Config, Error, DATAGRAM_SLACK, HIGH_WATER, PEER_POLL};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a session keeps across its attempts: where payloads go, the server
/// confirmed last and the signals that release a waiter.
pub struct Lanes {
    cfg: Config,
    /// Set by the engine: the session takes no more sends.
    closed: Arc<AtomicBool>,
    /// Cancelled by the engine when the session is over (`Closing`).
    stop: CancellationToken,
    /// A plane's lanes opened or went.
    moved: Notify,
    data: RwLock<Option<Arc<dyn DataSink>>>,
    datagram: RwLock<Option<DatagramSink>>,
    /// `s.server`: the key confirmed last, across attempts.
    server: Mutex<String>,
}

impl std::fmt::Debug for Lanes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lanes")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl Lanes {
    /// The lanes of one session; `closed` and `stop` are the engine's own.
    #[must_use]
    pub fn new(cfg: Config, closed: Arc<AtomicBool>, stop: CancellationToken) -> Lanes {
        Lanes {
            cfg,
            closed,
            stop,
            moved: Notify::new(),
            data: RwLock::new(None),
            datagram: RwLock::new(None),
            server: Mutex::default(),
        }
    }

    /// A plane that follows these lanes' [`Config`].
    #[must_use]
    pub fn new_plane(&self) -> Plane {
        Plane::new(self.cfg.clone())
    }

    /// Where reliable messages go (`OnData`).
    pub fn set_data(&self, sink: Option<Arc<dyn DataSink>>) {
        *self.data.write().unwrap_or_else(PoisonError::into_inner) = sink;
    }

    /// Where datagrams go (`OnDatagram`).
    pub fn set_datagram(&self, sink: Option<DatagramSink>) {
        *self
            .datagram
            .write()
            .unwrap_or_else(PoisonError::into_inner) = sink;
    }

    /// Resolves at the next [`Lanes::wake`] or lane opening.
    pub fn moved(&self) -> Notified<'_> {
        self.moved.notified()
    }

    /// The current plane changed or went: waiters look again.
    pub fn wake(&self) {
        self.moved.notify_waiters();
    }

    /// Records a data channel's opening on `plane`; `false` for a label that
    /// is no lane's.
    pub fn channel_open(&self, plane: &Plane, publisher: bool, label: &str) -> bool {
        let known = plane.channel_open(publisher, label);
        if publisher && label == crate::LABEL_RELIABLE {
            self.wake();
        }
        known
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// The peer id the upper layer sees for `key`.
    fn name(&self, key: String) -> String {
        match &self.cfg.peer_name {
            Some(f) if !key.is_empty() => f(&key),
            _ => key,
        }
    }

    /// The roster key the peer id stands for.
    fn key(&self, plane: &Plane, peer_id: &str) -> Option<String> {
        match &self.cfg.peer_name {
            Some(f) => plane.key_of(peer_id, f.as_ref()),
            None => Some(peer_id.to_owned()),
        }
    }

    /// `addresses`: turns the keys in `dest` into the identities the packet
    /// goes to, in place. Without `by_sid` a key is one; with it, a key the
    /// roster does not hold has none.
    fn address(&self, plane: &Plane, dest: &mut [String]) -> Result<(), Error> {
        if !self.cfg.by_sid {
            return Ok(());
        }
        for key in dest {
            if !plane.readdress(key) {
                return Err(Error::Ended);
            }
        }
        Ok(())
    }

    /// `publish`: one data packet on the publisher channel of a lane. A
    /// payload to the room (`dest` empty) goes to the confirmed server while
    /// it is in the room. A reliable send waits for the lane's high-water
    /// mark and then for its destination's relay window; a datagram over
    /// either is dropped, not failed.
    ///
    /// # Errors
    /// [`Error::Closed`], [`Error::NoChannel`], [`Error::Ended`] or the
    /// write's.
    pub async fn publish(
        &self,
        current: Option<&Plane>,
        payload: &[u8],
        topic: Option<&str>,
        mut dest: Vec<String>,
        reliable: bool,
    ) -> Result<(), Error> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        let plane = current.filter(|p| !p.is_done()).ok_or(Error::NoChannel)?;
        let (peer, rel, lossy) = plane.publisher().ok_or(Error::NoChannel)?;
        if !plane.lane_open(reliable) {
            return Err(Error::NoChannel);
        }
        let chan = if reliable { rel } else { lossy };
        if self.cfg.peer_name.is_some() {
            if let Some(first) = dest.first() {
                dest = vec![self.key(plane, first).ok_or(Error::Ended)?];
            }
        }
        let mut dest = plane.room_dest(dest);
        let key = plane.window_key(&dest);
        self.address(plane, &mut dest)?;
        if reliable {
            let epoch = if key.is_empty() {
                0
            } else {
                lock(&plane.win).epoch(&key)
            };
            // awaitSendWindow
            loop {
                match peer.buffered_amount(chan) {
                    Some(n) if n <= HIGH_WATER => break,
                    Some(_) => {}
                    None => return Err(Error::NoChannel),
                }
                tokio::select! {
                    r = peer.wait_buffered(chan, HIGH_WATER) => if r.is_err() { return Err(Error::Closed) },
                    () = plane.done().cancelled() => return Err(Error::Closed),
                    () = self.stop.cancelled() => return Err(Error::Closed),
                }
            }
            self.await_relay_window(plane, &key, epoch).await?;
        } else {
            let over = peer.buffered_amount(chan).is_none_or(|n| n > HIGH_WATER)
                || (!key.is_empty() && lock(&plane.win).over(&key, DATAGRAM_SLACK, Instant::now()));
            if over {
                plane.drop_lossy();
                return Ok(());
            }
        }
        let frame = lk::encode(payload, topic, &dest, reliable);
        loop {
            match peer.write(chan, true, &frame) {
                Ok(true) => break,
                Ok(false) if !reliable => {
                    plane.drop_lossy();
                    return Ok(());
                }
                Ok(false) => tokio::select! {
                    () = peer.progressed() => {}
                    () = plane.done().cancelled() => return Err(Error::Closed),
                },
                Err(e) => return Err(Error::Send(e.to_string())),
            }
        }
        if !key.is_empty() {
            let (due, counter) = lock(&plane.win).sent(&key, frame.len(), Instant::now());
            if due {
                self.mark_relay(plane, &key, counter);
            }
        }
        Ok(())
    }

    /// `AwaitRelayWindow`.
    async fn await_relay_window(&self, plane: &Plane, key: &str, epoch: u64) -> Result<(), Error> {
        if key.is_empty() {
            return Ok(());
        }
        loop {
            if plane.is_done() || self.is_closed() {
                return Err(Error::Closed);
            }
            if plane.has_left(key) {
                return Err(self.closed_or(plane, Error::Ended));
            }
            let (wake, answer) = {
                let mut win = lock(&plane.win);
                let wake = win.wake(key);
                if win.epoch(key) != epoch {
                    drop(win);
                    return Err(self.closed_or(plane, Error::Ended));
                }
                (wake, win.room(key, Instant::now()))
            };
            if let Some(g) = answer.let_go {
                olc_net::info!(
                    "relaywin: no echo for {}s with {} bytes in flight - window off",
                    g.held.as_secs_f64().round(),
                    g.in_flight
                );
            }
            if answer.probe {
                self.mark_relay(plane, key, answer.counter);
            }
            if answer.ok {
                return if plane.is_done() || self.is_closed() {
                    Err(Error::Closed)
                } else {
                    Ok(())
                };
            }
            let retry = self.cfg.timing.retry;
            tokio::select! {
                () = wake.closed() => {}
                () = tokio::time::sleep(retry) => {}
                () = plane.done().cancelled() => {}
                () = self.stop.cancelled() => {}
            }
        }
    }

    fn closed_or(&self, plane: &Plane, e: Error) -> Error {
        if plane.is_done() || self.is_closed() {
            Error::Closed
        } else {
            e
        }
    }

    /// `markRelay`.
    fn mark_relay(&self, plane: &Plane, key: &str, counter: u64) {
        if !plane.marks(key) {
            return;
        }
        plane.note_mark(key, counter, Instant::now());
        self.send_window_frame(plane, key, WINDOW_MARK, counter);
    }

    /// `sendWindowFrame`: on the publisher's reliable lane, best effort.
    fn send_window_frame(&self, plane: &Plane, key: &str, kind: u8, counter: u64) {
        if !plane.lane_open(true) {
            return;
        }
        let Some((peer, rel, _)) = plane.publisher() else {
            return;
        };
        let mut to = [key.to_owned()];
        if self.address(plane, &mut to).is_err() {
            return;
        }
        let frame = lk::encode(
            &window_frame(kind, counter),
            Some(lk::WINDOW_TOPIC),
            &to,
            true,
        );
        if !matches!(peer.write(rel, true, &frame), Ok(true)) {
            olc_net::debug!(
                "{}: a relay window frame did not fit the lane",
                self.cfg.prefix
            );
        }
    }

    /// `HandlePacket`: routes one relayed packet by topic. A window frame is
    /// the relay window's and goes no further, the datagram topic feeds the
    /// lossy lane, everything else the byte stream. A packet on a plane that
    /// has ended is dropped, and so is one that is this session's own.
    pub async fn handle_packet(&self, plane: &Plane, frame: &mut [u8]) {
        if self.is_closed() || plane.is_done() {
            return;
        }
        let Some(p) = lk::decode(frame) else {
            olc_net::debug!("{}: data packet: malformed", self.cfg.prefix);
            return;
        };
        let mut held = [0; SID_INLINE];
        let (sender, windowed) = if self.cfg.by_sid {
            let sid = self.sender_sid(plane, frame, &p, &mut held);
            if sid.is_empty() {
                // Nobody the roster can place.
                return;
            }
            (sid, true)
        } else {
            (Cow::Owned(p.sender), p.by_identity)
        };
        if !sender.is_empty() && *sender == *plane.local() {
            return;
        }
        if !self.cfg.by_sid && windowed {
            plane.note_peer(&sender);
        }
        let payload = &mut frame[p.payload];
        match p.topic.as_deref() {
            Some(lk::WINDOW_TOPIC) => self.handle_window_frame(plane, &sender, windowed, payload),
            Some(lk::DATAGRAM_TOPIC) => {
                let sink = self
                    .datagram
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                if let Some(sink) = sink {
                    sink(payload);
                }
            }
            _ => {
                let sink = self
                    .data
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                if let Some(sink) = sink {
                    sink.push(payload).await;
                }
            }
        }
    }

    /// `senderSID`: the sid the packet is stamped with, else the one the
    /// roster holds for its identity, else none; a sid with an identity is
    /// noted in the roster. The sid is copied into `held`, out of the frame
    /// the payload is then borrowed from, so a packet allocates none.
    fn sender_sid<'b>(
        &self,
        plane: &Plane,
        frame: &[u8],
        p: &lk::UserPacket,
        held: &'b mut [u8; SID_INLINE],
    ) -> Cow<'b, str> {
        let identity = String::from_utf8_lossy(&frame[p.identity.clone()]);
        let stamped = &frame[p.sid.clone()];
        let sid = if !stamped.is_empty() {
            copied(held, stamped)
        } else if identity.is_empty() {
            Cow::Borrowed("")
        } else {
            plane
                .with_sid_of(&identity, move |sid| copied(held, sid.as_bytes()))
                .unwrap_or_default()
        };
        if !sid.is_empty() && !identity.is_empty() {
            plane.note(&sid, &identity);
        }
        sid
    }

    /// `handleWindowFrame`.
    fn handle_window_frame(&self, plane: &Plane, from: &str, windowed: bool, payload: &[u8]) {
        if !windowed || plane.has_left(from) {
            return;
        }
        let Some((kind, counter)) = parse_window_frame(payload) else {
            return;
        };
        if plane.note_speaker(from) {
            lock(&plane.win).arm(from);
        }
        match kind {
            WINDOW_MARK => self.send_window_frame(plane, from, WINDOW_ECHO, counter),
            _ => {
                let now = Instant::now();
                let (moved, turned_on) = lock(&plane.win).apply_echo_at(from, counter, Some(now));
                if moved {
                    plane.note_echo(from, counter, turned_on, now);
                }
            }
        }
    }

    fn lane_ready(&self, current: Option<&Plane>, reliable: bool) -> bool {
        let Some(plane) = current.filter(|p| !p.is_done()) else {
            return false;
        };
        if !plane.lane_open(reliable) {
            return false;
        }
        let Some((peer, rel, lossy)) = plane.publisher() else {
            return false;
        };
        peer.buffered_amount(if reliable { rel } else { lossy })
            .is_some_and(|n| n <= HIGH_WATER)
    }

    /// `CanSend`: the reliable lane is open and under its high water.
    #[must_use]
    pub fn can_send(&self, current: Option<&Plane>) -> bool {
        !self.is_closed() && self.lane_ready(current, true)
    }

    /// Waits up to `timeout` for [`Lanes::can_send`].
    pub async fn wait_ready<C>(&self, current: C, timeout: Duration) -> bool
    where
        C: Fn() -> Option<Arc<Plane>>,
    {
        let until = tokio::time::Instant::now() + timeout;
        loop {
            let moved = self.moved();
            if self.can_send(current().as_deref()) {
                return true;
            }
            if self.is_closed() {
                return false;
            }
            // The send buffer is waited on only while the lane is open: a
            // closed lane's has room, or is gone, and the wait would return at
            // once for ever. What opens or takes a lane moves `moved`.
            let publisher = current()
                .filter(|p| !p.is_done() && p.lane_open(true))
                .and_then(|p| p.publisher());
            tokio::select! {
                () = moved => {}
                () = async {
                    let drained = match publisher {
                        Some((peer, rel, _)) => peer.wait_buffered(rel, HIGH_WATER).await.is_ok(),
                        None => false,
                    };
                    // A channel or a peer that went has nothing to drain.
                    if !drained {
                        std::future::pending::<()>().await;
                    }
                } => {}
                () = tokio::time::sleep_until(until) => return self.can_send(current().as_deref()),
                () = self.stop.cancelled() => return false,
            }
        }
    }

    /// Waits until another participant is in the current plane's roster and
    /// its data path is up ([`Plane::wait_peer_settled`]), on while either
    /// is missing or there is no plane; the caller bounds it.
    pub async fn wait_peer_settled<C>(&self, current: C)
    where
        C: Fn() -> Option<Arc<Plane>>,
    {
        loop {
            let moved = self.moved();
            tokio::pin!(moved);
            moved.as_mut().enable();
            match current() {
                Some(p) if !p.is_done() => tokio::select! {
                    () = p.wait_peer_settled() => return,
                    () = p.done().cancelled() => {}
                    () = self.stop.cancelled() => return,
                },
                _ => tokio::select! {
                    () = moved => {}
                    () = self.stop.cancelled() => return,
                },
            }
        }
    }

    /// `WaitForPeer`: until a peer is confirmed or anyone else is in the
    /// room, polled every [`PEER_POLL`]. `gone` says the session was closed
    /// for good.
    ///
    /// # Errors
    /// [`Error::WaitTimeout`] or [`Error::Closed`].
    pub async fn wait_for_peer<C, G>(
        &self,
        current: C,
        gone: G,
        timeout: Duration,
    ) -> Result<(), Error>
    where
        C: Fn() -> Option<Arc<Plane>>,
        G: Fn() -> bool,
    {
        let until = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(p) = current() {
                if !p.confirmed().is_empty() || p.has_remote() {
                    return Ok(());
                }
            }
            if gone() {
                return Err(Error::Closed);
            }
            if tokio::time::Instant::now() >= until {
                return Err(Error::WaitTimeout);
            }
            tokio::select! {
                () = tokio::time::sleep(PEER_POLL) => {}
                () = self.stop.cancelled() => return Err(Error::Closed),
            }
        }
    }

    /// `LocalPeerID`: empty until the engine has set the plane's own key.
    #[must_use]
    pub fn local_peer_id(&self, current: Option<&Plane>) -> String {
        current.map(|p| self.name(p.local())).unwrap_or_default()
    }

    /// `PeerSeen`: the server the last handshake confirmed is in the room.
    #[must_use]
    pub fn peer_seen(&self, current: Option<&Plane>) -> bool {
        let server = lock(&self.server).clone();
        match current {
            Some(p) if !server.is_empty() && !p.is_done() => p.in_room(&server),
            _ => false,
        }
    }

    /// `ConfirmPeer`: sends go to `peer_id` from now on, and it gets a first
    /// window mark, ahead of any data.
    ///
    /// # Errors
    /// An empty id, a plane that is gone, or a peer id that names nobody.
    pub fn confirm_peer(&self, current: Option<&Plane>, peer_id: &str) -> Result<(), Error> {
        if peer_id.is_empty() {
            return Err(Error::EmptyPeerId);
        }
        let plane = current.filter(|p| !p.is_done()).ok_or(Error::Closed)?;
        let key = self.key(plane, peer_id).ok_or(Error::Ended)?;
        let old = std::mem::replace(&mut *lock(&plane.confirmed), key.clone());
        if !old.is_empty() && old != key {
            plane.forget_relay_peer(&old);
        }
        key.clone_into(&mut lock(&self.server));
        self.send_window_frame(plane, &key, WINDOW_MARK, 0);
        Ok(())
    }

    /// `ResetPeer`: drops the binding and the window toward that server.
    pub fn reset_peer(&self, current: Option<&Plane>) {
        if let Some(plane) = current {
            let old = std::mem::take(&mut *lock(&plane.confirmed));
            if !old.is_empty() {
                plane.forget_relay_peer(&old);
            }
        }
    }
}

/// The longest sid copied without an allocation; the server's are some 15
/// bytes.
const SID_INLINE: usize = 64;

/// `bytes` as text, held in `held` when they fit.
fn copied<'b>(held: &'b mut [u8; SID_INLINE], bytes: &[u8]) -> Cow<'b, str> {
    match held.get_mut(..bytes.len()) {
        Some(to) => {
            to.copy_from_slice(bytes);
            String::from_utf8_lossy(to)
        }
        None => Cow::Owned(String::from_utf8_lossy(bytes).into_owned()),
    }
}

#[cfg(test)]
mod tests {
    //! The lanes over a loopback pair (Go's `lkdata_test.go` rig): what goes
    //! out on the publisher, and what comes in.

    use std::net::{IpAddr, Ipv4Addr};

    use olc_net::link::{OpenedFuture, SinkFuture};
    use olc_rtc::peer::{IceMode, Peer, PeerConfig, PeerEvent};
    use olc_rtc::str0m::change::SdpOffer;
    use olc_rtc::str0m::channel::{ChannelConfig, Reliability};
    use olc_rtc::str0m::Candidate;
    use olc_rtc::DtlsVersion;
    use tokio::sync::mpsc;

    use super::*;
    use crate::{Participant, LABEL_LOSSY, LABEL_RELIABLE};

    fn config(name: &'static str) -> PeerConfig {
        PeerConfig {
            name,
            crypto: olc_rtc::crypto(),
            dtls_version: DtlsVersion::Dtls12,
            host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            sctp_max_buffered: crate::PUB_SCTP_BUFFERED,
            turn: Vec::new(),
            relay_only: false,
            ice_mode: IceMode::Udp,
        }
    }

    #[derive(Default)]
    struct Taken(Mutex<Vec<Vec<u8>>>);

    impl DataSink for Taken {
        fn push<'a>(&'a self, record: &'a mut [u8]) -> SinkFuture<'a> {
            lock(&self.0).push(record.to_vec());
            Box::pin(async {})
        }
        fn push_opened<'a>(&'a self, _: &'a mut [u8]) -> OpenedFuture<'a> {
            Box::pin(async { true })
        }
        fn verify_opened<'a>(&'a self, _: &'a mut [u8]) -> OpenedFuture<'a> {
            Box::pin(async { true })
        }
    }

    /// Lanes with one plane whose publisher runs to a far end over loopback.
    struct Rig {
        lanes: Lanes,
        plane: Arc<Plane>,
        near: Peer,
        far: Peer,
        far_rx: mpsc::Receiver<PeerEvent>,
        data: Arc<Taken>,
        datagrams: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            self.near.close();
            self.far.close();
        }
    }

    impl Rig {
        async fn new(cfg: Config) -> Rig {
            olc_rtc::init();
            let lanes = Lanes::new(cfg, Arc::default(), CancellationToken::new());
            let data = Arc::new(Taken::default());
            let datagrams = Arc::new(Mutex::new(Vec::new()));
            lanes.set_data(Some(data.clone()));
            let into = datagrams.clone();
            lanes.set_datagram(Some(Arc::new(move |b: &mut [u8]| {
                lock(&into).push(b.to_vec());
            })));
            let plane = Arc::new(lanes.new_plane());
            let (near, mut near_rx) = Peer::start(&config("near")).unwrap();
            let (far, far_rx) = Peer::start(&config("far")).unwrap();
            let (offer, pending, rel, lossy) = near
                .with_rtc(|rtc| {
                    let mut api = rtc.sdp_api();
                    let mut add = |label: &str| {
                        api.add_channel_with_config(ChannelConfig {
                            label: label.into(),
                            ordered: true,
                            reliability: Reliability::Reliable,
                            negotiated: None,
                            protocol: String::new(),
                        })
                    };
                    let (rel, lossy) = (add(LABEL_RELIABLE), add(LABEL_LOSSY));
                    api.apply().map(|(o, p)| (o, p, rel, lossy))
                })
                .unwrap();
            let offer = SdpOffer::from_sdp_string(&offer.to_sdp_string()).unwrap();
            let answer = far
                .with_rtc(|rtc| rtc.sdp_api().accept_offer(offer))
                .unwrap();
            near.with_rtc(|rtc| rtc.sdp_api().accept_answer(pending, answer))
                .unwrap();
            let a = Candidate::from_sdp_string(&near.add_host_candidate().unwrap()).unwrap();
            let b = Candidate::from_sdp_string(&far.add_host_candidate().unwrap()).unwrap();
            near.add_remote_candidate(b);
            far.add_remote_candidate(a);
            plane.set_publisher(near.clone(), rel, lossy);
            while !(plane.lane_open(true) && plane.lane_open(false)) {
                match near_rx.recv().await.expect("the near end") {
                    PeerEvent::ChannelOpen(_, label) => {
                        assert!(lanes.channel_open(&plane, true, &label));
                    }
                    PeerEvent::Closed(r) => panic!("near closed: {r}"),
                    _ => {}
                }
            }
            Rig {
                lanes,
                plane,
                near,
                far,
                far_rx,
                data,
                datagrams,
            }
        }

        /// The next frame the far end got.
        async fn next(&mut self) -> Vec<u8> {
            loop {
                match self.far_rx.recv().await.expect("the far end") {
                    PeerEvent::Data(m) => return m.data.to_vec(),
                    PeerEvent::Closed(r) => panic!("far closed: {r}"),
                    _ => {}
                }
            }
        }

        async fn send(&self, peer: Option<&str>, data: &[u8]) -> Result<(), Error> {
            let dest = peer.map(str::to_owned).into_iter().collect();
            self.lanes
                .publish(Some(&self.plane), data, None, dest, true)
                .await
        }

        async fn receive(&self, sid: &str, identity: &str, topic: Option<&str>, payload: &[u8]) {
            let mut user = Vec::new();
            let mut field = |tag: u8, v: &[u8]| {
                if !v.is_empty() {
                    user.push(tag);
                    user.push(u8::try_from(v.len()).unwrap());
                    user.extend_from_slice(v);
                }
            };
            field(0x0a, sid.as_bytes());
            field(0x12, payload);
            field(0x22, topic.unwrap_or("").as_bytes());
            field(0x2a, identity.as_bytes());
            let mut frame = vec![0x12, u8::try_from(user.len()).unwrap()];
            frame.extend(user);
            self.lanes.handle_packet(&self.plane, &mut frame).await;
        }

        fn active(&self, sid: &str, identity: &str) {
            self.plane.apply_participants([Participant {
                sid,
                identity,
                state: "ACTIVE",
            }]);
        }
    }

    fn by_sid() -> Config {
        let mut cfg = Config::new("bitrix24");
        cfg.by_sid = true;
        cfg
    }

    fn to(identity: &str, payload: &[u8], topic: Option<&str>) -> Vec<u8> {
        lk::encode(payload, topic, &[identity.to_owned()], true)
    }

    async fn bounded<F: std::future::Future>(f: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(20), f)
            .await
            .expect("the test did not end")
    }

    /// A publisher whose channels are not open (a new call's, or a call torn
    /// down) is waited for asleep: its send buffer has room, so waiting on the
    /// buffer would return at once and loop without yielding, and the runtime
    /// would starve, the join that opens the channels with it.
    #[tokio::test]
    async fn a_closed_lane_is_waited_for_without_spinning() {
        let r = Rig::new(by_sid()).await;
        r.plane.lanes_down();
        let asked = std::sync::atomic::AtomicUsize::new(0);
        // Past a thousand asks there is no plane, so a loop that never yields
        // ends too and the test fails instead of hanging.
        let current = || (asked.fetch_add(1, Ordering::SeqCst) < 1000).then(|| r.plane.clone());
        assert!(
            !r.lanes
                .wait_ready(current, Duration::from_millis(200))
                .await
        );
        let asked = asked.load(Ordering::SeqCst);
        assert!(asked < 20, "the plane was asked for {asked} times");
    }

    #[tokio::test]
    async fn by_sid_a_packet_is_addressed_to_the_members_identity() {
        bounded(async {
            let mut r = Rig::new(by_sid()).await;
            r.plane.set_local("PA_7700770");
            r.active("PA_7700771", "7700771");
            r.send(Some("PA_7700771"), b"hi").await.unwrap();
            assert_eq!(r.next().await, to("7700771", b"hi", None));
            r.active("PA_7700771b", "7700771");
            assert_eq!(r.send(Some("PA_7700771"), b"x").await, Err(Error::Ended));
            r.send(Some("PA_7700771b"), b"hi").await.unwrap();
            assert_eq!(r.next().await, to("7700771", b"hi", None));
        })
        .await;
    }

    /// `TestPeerNameIsWhatTheUpperLayerSees`.
    #[tokio::test]
    async fn the_peer_name_is_what_the_upper_layer_sees() {
        bounded(async {
            let mut cfg = by_sid();
            cfg.peer_name = Some(Arc::new(|k: &str| format!("p-{k}")));
            let mut r = Rig::new(cfg).await;
            r.plane.set_local("PA_7700770");
            assert_eq!(r.lanes.local_peer_id(Some(&r.plane)), "p-PA_7700770");
            r.active("PA_7700771", "7700771");
            r.send(Some("p-PA_7700771"), b"hi").await.unwrap();
            assert_eq!(r.next().await, to("7700771", b"hi", None));
            assert_eq!(r.send(Some("p-unknown"), b"x").await, Err(Error::Ended));
            r.lanes
                .confirm_peer(Some(&r.plane), "p-PA_7700771")
                .unwrap();
            assert_eq!(r.plane.confirmed(), "PA_7700771");
            assert!(r.lanes.peer_seen(Some(&r.plane)));
            let mark = window_frame(WINDOW_MARK, 0);
            assert_eq!(r.next().await, to("7700771", &mark, Some(lk::WINDOW_TOPIC)));
            // A payload to the room goes to the confirmed server.
            r.send(None, b"room").await.unwrap();
            assert_eq!(r.next().await, to("7700771", b"room", None));
            r.lanes.reset_peer(Some(&r.plane));
            r.send(None, b"room").await.unwrap();
            assert_eq!(r.next().await, lk::encode(b"room", None, &[], true));
        })
        .await;
    }

    #[tokio::test]
    async fn what_comes_in_goes_to_its_lane_and_a_mark_is_echoed() {
        bounded(async {
            let mut r = Rig::new(Config::new("salutejazz")).await;
            r.plane.set_local("me");
            r.receive("PA_1", "srv", None, b"stream").await;
            r.receive("PA_1", "srv", Some(lk::DATAGRAM_TOPIC), b"datagram")
                .await;
            r.receive("PA_0", "me", None, b"own").await;
            assert_eq!(*lock(&r.data.0), [b"stream".to_vec()]);
            assert_eq!(*lock(&r.datagrams), [b"datagram".to_vec()]);
            assert!(r.plane.in_room("srv"), "a sender enters the roster");
            r.receive(
                "PA_1",
                "srv",
                Some(lk::WINDOW_TOPIC),
                &window_frame(WINDOW_MARK, 7),
            )
            .await;
            let echo = window_frame(WINDOW_ECHO, 7);
            assert_eq!(r.next().await, to("srv", &echo, Some(lk::WINDOW_TOPIC)));
        })
        .await;
    }

    #[tokio::test]
    async fn by_sid_a_sender_nobody_can_place_is_dropped() {
        bounded(async {
            let r = Rig::new(by_sid()).await;
            r.active("PA_7700771", "7700771");
            r.receive("PA_7700771", "7700771", None, b"in").await;
            r.receive("", "7700771", None, b"no sid").await;
            r.receive("", "7700779", None, b"nobody's").await;
            assert_eq!(*lock(&r.data.0), [b"in".to_vec(), b"no sid".to_vec()]);
        })
        .await;
    }
}
