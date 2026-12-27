// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The bridge as the session uses it (`internal/engine/jitsi/bridge.go`,
//! `epoch.go`, `keepalive.go`'s `bridgeKeepalive`): the queue of frames to
//! send, the sender that waits for the bridge's backlog and the relay window
//! before it puts a frame on the wire, the receiver that tells a mark from
//! data, the announce and the keepalive.
//!
//! The wire itself (the data channel to the JVB, the hello, the messages
//! before the hello) is the caller's: [`Wire`]. The reconnect is the
//! caller's too: [`BridgeConfig::on_reconnect`] says a rejoin is wanted.

use ghostlane_atomic64::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, watch, Notify};
use tokio::time::Instant;

use crate::epoch::{random_epoch, Epochs, PeerIdError};
use crate::frame::{
    decode_raw, encode_frame, encode_seq_frame, endpoint_message, legacy_endpoint_message,
    stamp_seq, takes_number, FrameError, Message, SeqFrame, SeqKind, WindowFrame, WindowKind,
    MAGIC,
};
use crate::relaywin::{window_frame_bytes, Action, RelayWindow, Room, Timing};
use crate::seq::{
    receive as seq_receive, ClientRx, FrameMode, Lanes, Pending, Rx, Streams, CLIENT_GAP_LINE,
    REASON_GAP,
};
use crate::xmpp::conn::BoxFut;

/// What the sender holds in its queue: frames, not bytes
/// (`defaultSendQueueSize`). The queue is one line: a new stream's first bytes
/// and a ping stand behind every frame in it, while what waits above it waits
/// in smux, where the streams take turns. Four frames keep the send loop fed;
/// what the relay holds is the relay window's to bound.
pub const SEND_QUEUE: usize = 4;
/// The backlog below the sender above which it waits
/// (`bridgeBacklogHighWater`): 256 KiB, a congestion window's worth and then
/// some, under the relay window it sits on top of.
pub const BACKLOG_HIGH_WATER: usize = 256 * 1024;
/// How often the backlog is looked at while the sender waits.
pub const BACKLOG_POLL: Duration = Duration::from_millis(5);
/// The sender does not wait through a reconnect for a session: old-epoch
/// frames are stale anyway (`jSessionWaitTimeout`).
pub const WIRE_WAIT: Duration = Duration::from_secs(2);
/// The keepalive frame's period (`bridgeKeepalive`).
pub const KEEPALIVE: Duration = Duration::from_secs(10);
/// The epoch announce: every 200 ms, 25 times, or until a peer is heard.
pub const ANNOUNCE_EVERY: Duration = Duration::from_millis(200);
/// How many announces.
pub const ANNOUNCES: u32 = 25;
/// How often a waiter for a peer looks (`WaitForPeer`).
pub const PEER_POLL: Duration = Duration::from_millis(50);

/// Why a frame was not queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BridgeError {
    /// The session is closed (`ErrSessionClosed`).
    #[error("jitsi: session closed")]
    Closed,
    /// The bridge is not open (`ErrBridgeNotReady`).
    #[error("jitsi: bridge not ready")]
    NotReady,
    /// The frame would pass the bridge's message size.
    #[error("jitsi: send too large")]
    TooLarge,
}

/// Why the wire refused a message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct WireError(pub String);

/// What puts a message on the bridge.
pub trait Wire: Send + Sync + 'static {
    /// One JSON text message; waits for the transport's room.
    fn send<'a>(&'a self, text: &'a str) -> BoxFut<'a, Result<(), WireError>>;
    /// The same, never waiting: a message that does not fit is dropped (the
    /// relay window's marks and echoes).
    fn try_send(&self, text: &str) -> Result<(), WireError>;
    /// Bytes queued below the sender.
    fn backlog(&self) -> usize;
}

/// What receives the peer's data.
pub type OnData = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// What receives the peer's data and may wait.
/// It answers whether the record opened: only then did a genuine peer send it.
/// The flag says whether to queue the record (true) or only to check that it
/// opens, handing nothing up (false).
pub type OnDataAsync = Arc<dyn Fn(Vec<u8>, bool) -> BoxFut<'static, bool> + Send + Sync>;

/// Asks for a rejoin with a reason; true when it was queued.
pub type OnReconnect = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Callbacks and settings of one bridge.
pub struct BridgeConfig {
    /// Data from the peer.
    pub on_data: OnData,
    /// Data from the peer, for a receiver that waits ([`Bridge::deliver_async`]).
    pub on_data_async: Option<OnDataAsync>,
    /// A rejoin is wanted, with the reason; true when it was queued, which
    /// closes the bridge to senders until the next one is open
    /// (`requestReconnect`).
    pub on_reconnect: OnReconnect,
    /// Only frames addressed to this session, from the confirmed peer
    /// (`RequireTargetedPeer`).
    pub require_targeted_peer: bool,
    /// The relay window's timers.
    pub timing: Timing,
    /// The frames the session speaks: plain `OLR1`, or Talk's numbered
    /// `OLR2`, in which a data frame is numbered as it goes on the bridge
    /// and a gap or a reset in what comes in starts the session over.
    pub frame: FrameMode,
}

/// A frame the epoch rules accepted, waiting for its record to open.
struct Delivery {
    from: String,
    data: Vec<u8>,
    commit: Commit,
    /// A rejoin to ask for once the frame is committed.
    reconnect: Option<&'static str>,
}

enum Commit {
    Plain(crate::epoch::Admitted),
    Seq(Pending),
}

struct Core {
    epochs: Epochs,
    win: RelayWindow,
    wire: Option<Arc<dyn Wire>>,
    /// The numbering of what this side sends (Talk only), one lane: a
    /// client talks to one server.
    lanes: Lanes,
    /// What this side has received, per sending endpoint (Talk only).
    streams: Streams,
}

struct Sh {
    cfg: BridgeConfig,
    core: Mutex<Core>,
    wire_set: Notify,
    ready: AtomicBool,
    generation: AtomicU64,
    closed: watch::Sender<bool>,
    queue: mpsc::Sender<Vec<u8>>,
    relay_wake: Notify,
}

/// One session's bridge. Clones share it.
#[derive(Clone)]
pub struct Bridge {
    sh: Arc<Sh>,
}

fn lock(m: &Mutex<Core>) -> MutexGuard<'_, Core> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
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

impl Bridge {
    /// A bridge with a fresh local epoch; its loops run until [`Bridge::close`].
    #[must_use]
    pub fn new(cfg: BridgeConfig) -> Self {
        let (queue, queue_rx) = mpsc::channel(SEND_QUEUE);
        let (closed, _) = watch::channel(false);
        let core = Core {
            epochs: Epochs::new(random_epoch(), cfg.require_targeted_peer),
            win: RelayWindow::new(cfg.timing),
            wire: None,
            lanes: Lanes::default(),
            streams: Streams::default(),
        };
        let sh = Arc::new(Sh {
            cfg,
            core: Mutex::new(core),
            wire_set: Notify::new(),
            ready: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            closed,
            queue,
            relay_wake: Notify::new(),
        });
        tokio::spawn(send_loop(sh.clone(), queue_rx));
        tokio::spawn(keepalive_loop(sh.clone()));
        Self { sh }
    }

    /// Installs the wire a new bridge opened, or removes it with `None`.
    pub fn set_wire(&self, wire: Option<Arc<dyn Wire>>) {
        lock(&self.sh.core).wire = wire;
        self.sh.wire_set.notify_waiters();
    }

    /// The bridge is open: senders may queue, receive loops of an older
    /// generation are stale (`markBridgeReady`). The new generation.
    pub fn mark_ready(&self) -> u64 {
        let g = self.sh.generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.sh.ready.store(true, Ordering::Release);
        g
    }

    /// Whether senders may queue.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.sh.ready.load(Ordering::Acquire)
    }

    /// Closes the bridge to senders (a rejoin is under way).
    pub fn set_not_ready(&self) {
        self.sh.ready.store(false, Ordering::Release);
    }

    /// The generation receive loops are bound to.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.sh.generation.load(Ordering::Acquire)
    }

    /// Whether the bridge is closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        *self.sh.closed.borrow()
    }

    /// Closes the bridge: every wait ends.
    pub fn close(&self) {
        self.sh.closed.send_replace(true);
        self.sh.ready.store(false, Ordering::Release);
        self.sh.relay_wake.notify_waiters();
        self.sh.wire_set.notify_waiters();
    }

    /// Queues `data` as a frame to the peer (`Send`); `None` is the epoch
    /// announce. Waits while the queue is full: back-pressure for the layer
    /// above, not a failure.
    ///
    /// # Errors
    /// [`BridgeError`].
    pub async fn send(&self, data: Option<&[u8]>) -> Result<(), BridgeError> {
        if self.is_closed() {
            return Err(BridgeError::Closed);
        }
        if !self.is_ready() {
            return Err(BridgeError::NotReady);
        }
        let frame = {
            let c = lock(&self.sh.core);
            self.sh
                .encode(data.unwrap_or(&[]), c.epochs.local(), c.epochs.peer_epoch())
                .map_err(|FrameError::SendTooLarge| BridgeError::TooLarge)?
        };
        let mut closed = self.sh.closed.subscribe();
        tokio::select! {
            r = self.sh.queue.send(frame) => r.map_err(|_| BridgeError::Closed),
            () = wait_closed(&mut closed) => Err(BridgeError::Closed),
        }
    }

    /// What a receive loop of generation `gen` makes of the bridge's next
    /// message; false when it should stop. `None` is the bridge closing: a
    /// rejoin is asked for unless the loop is of an older bridge
    /// (`deliverBridgeMessageGen`). The data goes to [`BridgeConfig::on_data`].
    pub fn deliver(&self, gen: u64, msg: Option<&Message>) -> bool {
        let (go_on, delivery) = self.process(gen, msg);
        if let Some(d) = delivery {
            // A gap delivers no body here, as the engine's receive: nothing is
            // handed up before a rejoin.
            if !d.data.is_empty() && d.reconnect.is_none() {
                (self.sh.cfg.on_data)(&d.data);
            }
            // This callback cannot tell whether the record is genuine: the
            // frame counts as delivered.
            self.commit(gen, d);
        }
        go_on
    }

    /// [`Bridge::deliver`] for a receiver that may wait: the data goes to
    /// [`BridgeConfig::on_data_async`] when there is one, and the receive
    /// loop reads no further message until it returns (the inbound
    /// back-pressure of Go's blocking `OnData`). The latch, the peer and the
    /// stream take the frame only once that callback says the record opened;
    /// a frame with no data, or that does not open, changes none of them.
    pub async fn deliver_async(&self, gen: u64, msg: Option<&Message>) -> bool {
        let (go_on, delivery) = self.process(gen, msg);
        if let Some(d) = delivery {
            match &self.sh.cfg.on_data_async {
                Some(f) => {
                    // A record that belongs to a gap is only checked: it is
                    // not handed up before the rejoin it asks for.
                    let queue = d.reconnect.is_none();
                    if !d.data.is_empty() && f(d.data.clone(), queue).await {
                        self.commit(gen, d);
                    }
                }
                None => {
                    if !d.data.is_empty() && d.reconnect.is_none() {
                        (self.sh.cfg.on_data)(&d.data);
                    }
                    self.commit(gen, d);
                }
            }
        }
        go_on
    }

    /// The decision of [`Bridge::deliver`] and the delivery it has to make.
    fn process(&self, gen: u64, msg: Option<&Message>) -> (bool, Option<Delivery>) {
        let Some(m) = msg else {
            if !self.is_closed() {
                self.request_reconnect(gen, "jitsi bridge closed");
            }
            return (false, None);
        };
        let raw = decode_raw(m);
        if let Some(raw) = raw.as_deref() {
            if let Some(f) = WindowFrame::parse(raw) {
                self.window_frame(&m.from, &f);
                return (true, None);
            }
        }
        let Some(raw) = raw else { return (true, None) };
        if self.sh.cfg.frame == FrameMode::Sequenced {
            return self.process_seq(gen, &m.from, &raw);
        }
        let judged = {
            let c = lock(&self.sh.core);
            c.epochs
                .receive_judged(&raw)
                .map(|(adm, body)| (adm, body.to_vec()))
        };
        let delivery = judged.map(|(adm, data)| Delivery {
            from: m.from.clone(),
            data,
            commit: Commit::Plain(adm),
            reconnect: None,
        });
        (true, delivery)
    }

    /// Takes a frame whose record opened (or that carries none to open, for
    /// the callback that cannot tell): the peer, the latch and the stream
    /// move, a changed peer restarts the relay windows, and a suspect gap
    /// asks for a rejoin. A rejoin since the frame came voids it.
    fn commit(&self, gen: u64, d: Delivery) {
        if self.sh.generation.load(Ordering::Acquire) != gen {
            return;
        }
        let now = Instant::now().into_std();
        let reset = {
            let mut c = lock(&self.sh.core);
            let Core {
                epochs,
                streams,
                win,
                ..
            } = &mut *c;
            match d.commit {
                Commit::Plain(adm) => epochs.commit(&adm, &d.from, now),
                // A gap breaks its stream and latches nobody.
                Commit::Seq(p) if d.reconnect.is_some() => {
                    p.commit_stream(&mut ClientRx { epochs, streams }, &d.from);
                }
                Commit::Seq(p) => p.commit(&mut ClientRx { epochs, streams }, &d.from, now),
            }
            let reset = epochs.take_windows_reset();
            if reset {
                win.reset();
            }
            reset
        };
        if reset {
            self.sh.relay_wake.notify_waiters();
        }
        if let Some(reason) = d.reconnect {
            if reason == REASON_GAP {
                olc_net::info!("{CLIENT_GAP_LINE}");
            }
            self.request_reconnect(gen, reason);
        }
    }

    /// A Talk session's data message: the receive rules of the numbered
    /// frames ([`seq_receive`]); a gap or a reset from the latched endpoint
    /// asks for a rejoin at once, a gap from another endpoint only once its
    /// record has opened.
    fn process_seq(&self, gen: u64, from: &str, raw: &[u8]) -> (bool, Option<Delivery>) {
        let rx = {
            let mut c = lock(&self.sh.core);
            let Core {
                epochs, streams, ..
            } = &mut *c;
            seq_receive(
                &mut ClientRx { epochs, streams },
                from,
                raw,
                Instant::now().into_std(),
            )
        };
        let (body, pending, reconnect) = match rx {
            Rx::Drop => return (true, None),
            Rx::Deliver { body, pending } => (body, pending, None),
            Rx::Suspect {
                body,
                pending,
                reason,
            } => (body, pending, Some(reason)),
            Rx::Reconnect(reason) => {
                if reason == REASON_GAP {
                    olc_net::info!("{CLIENT_GAP_LINE}");
                }
                self.request_reconnect(gen, reason);
                return (true, None);
            }
        };
        let delivery = Delivery {
            from: from.to_owned(),
            data: raw[body].to_vec(),
            commit: Commit::Seq(pending),
            reconnect,
        };
        (true, Some(delivery))
    }

    /// Asks for a rejoin whatever generation is live (`requestReconnect`): a
    /// queued one closes the bridge to senders.
    pub fn ask_reconnect(&self, reason: &str) {
        if !self.is_closed() && (self.sh.cfg.on_reconnect)(reason) {
            self.set_not_ready();
        }
    }

    fn request_reconnect(&self, gen: u64, reason: &str) {
        if self.sh.generation.load(Ordering::Acquire) != gen || self.is_closed() {
            return;
        }
        if (self.sh.cfg.on_reconnect)(reason) {
            self.set_not_ready();
        }
    }

    fn window_frame(&self, from: &str, f: &WindowFrame) {
        let (action, wire, local) = {
            let mut c = lock(&self.sh.core);
            let Core {
                epochs, win, wire, ..
            } = &mut *c;
            let action = win.on_frame(from, f, epochs, Instant::now().into_std());
            (action, wire.clone(), epochs.local())
        };
        match action {
            Action::SendEcho {
                receiver_epoch,
                counter,
            } => {
                if let (Some(w), Some(b)) = (
                    wire,
                    window_frame_bytes(WindowKind::Echo, local, receiver_epoch, counter),
                ) {
                    let _ = w.try_send(&endpoint_message(from, &b));
                }
            }
            Action::Echoed { moved: true, .. } => self.sh.relay_wake.notify_waiters(),
            _ => {}
        }
    }

    /// The local epoch as the peer id the layers above exchange.
    #[must_use]
    pub fn local_peer_id(&self) -> String {
        lock(&self.sh.core).epochs.local_peer_id()
    }

    /// Binds the session to an authenticated peer (`ConfirmPeer`).
    ///
    /// # Errors
    /// [`PeerIdError`].
    pub fn confirm_peer(&self, id: &str) -> Result<(), PeerIdError> {
        let mut c = lock(&self.sh.core);
        let changed = c.epochs.confirm_peer(id)?;
        c.epochs.latch_opened(Instant::now().into_std());
        if changed {
            c.win.reset();
            drop(c);
            self.sh.relay_wake.notify_waiters();
        }
        Ok(())
    }

    /// Forgets the peer and the latch (`ResetPeer`).
    pub fn reset_peer(&self) {
        let mut c = lock(&self.sh.core);
        c.epochs.reset_peer();
        c.win.reset();
        drop(c);
        self.sh.relay_wake.notify_waiters();
    }

    /// The latched endpoint and the generation of the latch's last write
    /// ([`Epochs::latched`](crate::epoch::Epochs::latched)).
    #[must_use]
    pub fn latched(&self) -> Option<(u64, String)> {
        lock(&self.sh.core)
            .epochs
            .latched()
            .map(|(g, e)| (g, e.to_owned()))
    }

    /// Forgets the latched endpoint alone: the peer stays confirmed (the
    /// presence watch took its leave).
    pub fn clear_latch(&self) {
        lock(&self.sh.core).epochs.clear_latch();
    }

    /// Latches `endpoint` as a delivered frame from it would.
    #[cfg(test)]
    pub(crate) fn latch_for_test(&self, endpoint: &str) {
        lock(&self.sh.core)
            .epochs
            .latch_endpoint(endpoint, Instant::now().into_std());
    }

    /// A peer epoch is latched, or `occupants` others are in the room.
    #[must_use]
    pub fn peer_seen(&self, occupants: usize) -> bool {
        lock(&self.sh.core).epochs.peer_seen(occupants)
    }

    /// The peer's epoch, 0 before there is one.
    #[must_use]
    pub fn peer_epoch(&self) -> u32 {
        lock(&self.sh.core).epochs.peer_epoch()
    }

    /// The local epoch.
    #[must_use]
    pub fn local_epoch(&self) -> u32 {
        lock(&self.sh.core).epochs.local()
    }

    /// Waits until a peer epoch is confirmed or latched (`WaitForPeer`).
    pub async fn wait_for_peer(&self) -> bool {
        let mut closed = self.sh.closed.subscribe();
        loop {
            if self.peer_epoch() != 0 {
                return true;
            }
            tokio::select! {
                () = wait_closed(&mut closed) => return false,
                () = tokio::time::sleep(PEER_POLL) => {}
            }
        }
    }

    /// What a reconnect does to the session before it rejoins: a new local
    /// epoch, no peer, no windows. Frames made before are of the old epoch
    /// and the sender drops them as it reaches them (`reconnect`).
    pub fn reset_for_reconnect(&self) {
        self.set_not_ready();
        {
            let mut c = lock(&self.sh.core);
            c.epochs.set_local(random_epoch());
            c.epochs.reset_peer();
            c.win.reset();
            c.wire = None;
            // A new local epoch is the one place the numbering starts over:
            // the old numbers mean nothing to the frames after
            // (`startLocalEpoch`); `reset_peer` changes none.
            c.lanes.clear();
            c.streams.clear();
        }
        self.sh.relay_wake.notify_waiters();
    }

    /// Notes that a reconnect finished now (the grace period).
    pub fn note_reconnect(&self) {
        lock(&self.sh.core)
            .epochs
            .note_reconnect(Instant::now().into_std());
    }

    /// Announces the local epoch: every [`ANNOUNCE_EVERY`], [`ANNOUNCES`]
    /// times, until a peer is heard (`announceEpoch`).
    pub fn start_announce(&self) {
        let b = self.clone();
        tokio::spawn(async move {
            let mut closed = b.sh.closed.subscribe();
            for _ in 0..ANNOUNCES {
                if b.is_closed() || b.peer_epoch() != 0 {
                    return;
                }
                if let Err(e) = b.send(None).await {
                    olc_net::debug!("jitsi: epoch announce failed: {e}");
                }
                tokio::select! {
                    () = wait_closed(&mut closed) => return,
                    () = tokio::time::sleep(ANNOUNCE_EVERY) => {}
                }
            }
        });
    }
}

impl Sh {
    /// `data` as a frame of the session's kind from `local` to `peer`; a
    /// numbered frame goes out with sequence 0 and takes its number when it
    /// goes on the bridge ([`Sh::number`]).
    fn encode(&self, data: &[u8], local: u32, peer: u32) -> Result<Vec<u8>, FrameError> {
        match self.cfg.frame {
            FrameMode::Plain => encode_frame(data, local, peer),
            FrameMode::Sequenced => encode_seq_frame(&SeqFrame {
                kind: SeqKind::Data,
                sender_epoch: local,
                receiver_epoch: peer,
                seq: 0,
                body: data,
            }),
        }
    }

    /// Numbers a data frame in place as it goes on the bridge, under the
    /// pair of epochs it carries. Called after the waits and the last
    /// staleness check: a frame dropped as stale takes no number, and a send
    /// that then fails has spent one. An empty frame (the epoch announce) and
    /// the keepalive stay unnumbered.
    fn number(&self, frame: &mut [u8]) {
        if self.cfg.frame != FrameMode::Sequenced || !takes_number(frame) {
            return;
        }
        let u32_at = |at: usize| {
            u32::from_be_bytes([frame[at], frame[at + 1], frame[at + 2], frame[at + 3]])
        };
        let (sender, receiver) = (u32_at(4), u32_at(8));
        let n = lock(&self.core).lanes.stamp("", sender, receiver);
        stamp_seq(frame, n);
    }

    fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    fn wire(&self) -> Option<Arc<dyn Wire>> {
        lock(&self.core).wire.clone()
    }

    async fn wait_wire(&self) -> Option<Arc<dyn Wire>> {
        let deadline = Instant::now() + WIRE_WAIT;
        let mut closed = self.closed.subscribe();
        loop {
            let set = self.wire_set.notified();
            if let Some(w) = self.wire() {
                return Some(w);
            }
            tokio::select! {
                () = set => {}
                () = wait_closed(&mut closed) => return None,
                () = tokio::time::sleep_until(deadline) => return None,
            }
        }
    }

    /// The frame is still of the session's current epoch (`outboundFrameCurrent`).
    fn current(&self, frame: &[u8]) -> bool {
        let off = MAGIC.len();
        if frame.len() < off + 8 {
            return false;
        }
        let epoch =
            u32::from_be_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]]);
        epoch == lock(&self.core).epochs.local()
    }

    async fn wait_bridge_room(&self, wire: &Arc<dyn Wire>) -> bool {
        let mut closed = self.closed.subscribe();
        loop {
            if wire.backlog() <= BACKLOG_HIGH_WATER {
                return true;
            }
            tokio::select! {
                () = wait_closed(&mut closed) => return false,
                () = tokio::time::sleep(BACKLOG_POLL) => {}
            }
        }
    }

    /// Whether a frame may go on now; a probe the window asks for is sent.
    fn relay_ready(&self, wire: &Arc<dyn Wire>) -> bool {
        let (room, local, peer) = {
            let mut c = lock(&self.core);
            let room = c.win.room(Instant::now().into_std());
            (room, c.epochs.local(), c.epochs.peer_epoch())
        };
        match room {
            Room::Open => true,
            Room::Held => false,
            Room::Probe(counter) => {
                if let Some(b) = window_frame_bytes(WindowKind::Mark, local, peer, counter) {
                    let to = lock(&self.core)
                        .epochs
                        .send_target(Instant::now().into_std())
                        .to_owned();
                    let _ = wire.try_send(&endpoint_message(&to, &b));
                }
                false
            }
        }
    }

    async fn wait_relay_room(&self, wire: &Arc<dyn Wire>, frame: &[u8]) -> bool {
        let retry = lock(&self.core).win.timing().retry;
        let mut closed = self.closed.subscribe();
        loop {
            // Before the look: an echo between the two is not missed.
            let woken = self.relay_wake.notified();
            if self.relay_ready(wire) {
                return true;
            }
            tokio::select! {
                () = wait_closed(&mut closed) => return false,
                () = woken => {}
                () = tokio::time::sleep(retry) => {}
            }
            if !self.current(frame) {
                return false;
            }
        }
    }

    async fn send_frame(&self, mut frame: Vec<u8>) {
        let to = lock(&self.core)
            .epochs
            .send_target(Instant::now().into_std())
            .to_owned();
        if !self.current(&frame) {
            return;
        }
        let Some(wire) = self.wait_wire().await else {
            return;
        };
        if !self.wait_bridge_room(&wire).await
            || !self.wait_relay_room(&wire, &frame).await
            || !self.current(&frame)
        {
            return;
        }
        self.number(&mut frame);
        if let Err(e) = wire.send(&endpoint_message(&to, &frame)).await {
            if !self.is_closed() {
                olc_net::debug!("jitsi bridge send: {e}");
            }
            return;
        }
        let (mark, local, peer) = {
            let mut c = lock(&self.core);
            let mark = c.win.sent(frame.len(), Instant::now().into_std());
            (mark, c.epochs.local(), c.epochs.peer_epoch())
        };
        if let Some(counter) = mark {
            if let Some(b) = window_frame_bytes(WindowKind::Mark, local, peer, counter) {
                let _ = wire.try_send(&endpoint_message(&to, &b));
            }
        }
    }
}

async fn send_loop(sh: Arc<Sh>, mut rx: mpsc::Receiver<Vec<u8>>) {
    let mut closed = sh.closed.subscribe();
    loop {
        let frame = tokio::select! {
            () = wait_closed(&mut closed) => return,
            f = rx.recv() => match f {
                Some(f) => f,
                None => return,
            },
        };
        sh.send_frame(frame).await;
    }
}

/// `bridgeKeepalive`: an empty frame every 10 s in the library's own shape.
async fn keepalive_loop(sh: Arc<Sh>) {
    let mut closed = sh.closed.subscribe();
    loop {
        tokio::select! {
            () = wait_closed(&mut closed) => return,
            () = tokio::time::sleep(KEEPALIVE) => {}
        }
        if !sh.ready.load(Ordering::Acquire) {
            continue;
        }
        let Some(wire) = sh.wire() else { continue };
        let frame = {
            let c = lock(&sh.core);
            sh.encode(&[], c.epochs.local(), c.epochs.peer_epoch())
        };
        let Ok(frame) = frame else { continue };
        if let Err(e) = wire.send(&legacy_endpoint_message("", &frame)).await {
            olc_net::debug!("jitsi: bridge keepalive send: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    const S: fn(u64) -> Duration = Duration::from_secs;

    #[derive(Default)]
    struct FakeWire {
        sent: Mutex<Vec<String>>,
        try_sent: Mutex<Vec<String>>,
        backlog: AtomicUsize,
    }

    impl FakeWire {
        fn texts(&self) -> Vec<String> {
            self.sent.lock().unwrap().clone()
        }
        fn marks(&self) -> Vec<WindowFrame> {
            let m = |t: &String| {
                let msg = Message::parse(t)?;
                WindowFrame::parse(&decode_raw(&msg)?)
            };
            self.try_sent.lock().unwrap().iter().filter_map(m).collect()
        }
    }

    impl Wire for FakeWire {
        fn send<'a>(&'a self, text: &'a str) -> BoxFut<'a, Result<(), WireError>> {
            Box::pin(async move {
                self.sent.lock().unwrap().push(text.to_owned());
                Ok(())
            })
        }
        fn try_send(&self, text: &str) -> Result<(), WireError> {
            self.try_sent.lock().unwrap().push(text.to_owned());
            Ok(())
        }
        fn backlog(&self) -> usize {
            self.backlog.load(Ordering::Relaxed)
        }
    }

    struct Rig {
        bridge: Bridge,
        wire: Arc<FakeWire>,
        data: Arc<Mutex<Vec<Vec<u8>>>>,
        reconnects: Arc<Mutex<Vec<String>>>,
    }

    fn rig(targeted: bool) -> Rig {
        rig_with(FrameMode::Plain, targeted)
    }

    fn rig_with(frame: FrameMode, targeted: bool) -> Rig {
        let data = Arc::new(Mutex::new(Vec::new()));
        let reconnects = Arc::new(Mutex::new(Vec::new()));
        let (d, r) = (data.clone(), reconnects.clone());
        let bridge = Bridge::new(BridgeConfig {
            on_data: Arc::new(move |b| d.lock().unwrap().push(b.to_vec())),
            on_data_async: None,
            on_reconnect: Arc::new(move |why| {
                r.lock().unwrap().push(why.to_owned());
                true
            }),
            require_targeted_peer: targeted,
            timing: crate::relaywin::default_timing(),
            frame,
        });
        let wire = Arc::new(FakeWire::default());
        bridge.set_wire(Some(wire.clone()));
        Rig {
            bridge,
            wire,
            data,
            reconnects,
        }
    }

    /// A bridge whose receiver opens a record only while `opens` is true: the
    /// stand-in for the AEAD under the lane.
    fn rig_gated(frame: FrameMode, targeted: bool, opens: &Arc<AtomicBool>) -> Rig {
        let gate = opens.clone();
        let data = Arc::new(Mutex::new(Vec::new()));
        let reconnects = Arc::new(Mutex::new(Vec::new()));
        let (d, r) = (data.clone(), reconnects.clone());
        let bridge = Bridge::new(BridgeConfig {
            on_data: Arc::new(|_| {}),
            on_data_async: Some(Arc::new(move |b: Vec<u8>, queue: bool| {
                let (open, d) = (gate.load(Ordering::SeqCst), d.clone());
                Box::pin(async move {
                    if open && queue {
                        d.lock().unwrap().push(b);
                    }
                    open
                })
            })),
            on_reconnect: Arc::new(move |why| {
                r.lock().unwrap().push(why.to_owned());
                true
            }),
            require_targeted_peer: targeted,
            timing: crate::relaywin::default_timing(),
            frame,
        });
        let wire = Arc::new(FakeWire::default());
        bridge.set_wire(Some(wire.clone()));
        Rig {
            bridge,
            wire,
            data,
            reconnects,
        }
    }

    fn latched_endpoint(r: &Rig) -> Option<String> {
        lock(&r.bridge.sh.core).epochs.endpoint().map(str::to_owned)
    }

    /// The latch moves only for a frame whose record opened: a frame with the
    /// right epochs from another endpoint leaves it, the peer, and the relay
    /// window's echoer where they were; a peer that comes back under another
    /// endpoint id is followed by its first genuine frame.
    #[tokio::test(start_paused = true)]
    async fn a_frame_that_does_not_open_moves_nothing() {
        let opens = Arc::new(AtomicBool::new(true));
        let r = rig_gated(FrameMode::Plain, true, &opens);
        r.bridge.mark_ready();
        r.bridge.confirm_peer("0000b0b0").unwrap();
        let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
        assert!(
            r.bridge
                .deliver_async(gen, Some(&from_peer(0xb0b0, local, b"real", "srv00001")))
                .await
        );
        assert_eq!(latched_endpoint(&r).as_deref(), Some("srv00001"));
        let (latch_gen, target) = {
            let c = lock(&r.bridge.sh.core);
            (
                c.epochs.latch_generation(),
                c.epochs.send_target(Instant::now().into_std()).to_owned(),
            )
        };
        assert_eq!(target, "srv00001");
        // The epochs are in every frame, the key is not: a frame with the
        // right epochs from another endpoint whose record does not open.
        opens.store(false, Ordering::SeqCst);
        for _ in 0..3 {
            r.bridge
                .deliver_async(
                    gen,
                    Some(&from_peer(0xb0b0, local, b"unopened", "other001")),
                )
                .await;
        }
        {
            let c = lock(&r.bridge.sh.core);
            assert_eq!(c.epochs.endpoint(), Some("srv00001"));
            assert_eq!(c.epochs.latch_generation(), latch_gen, "no latch write");
            assert_eq!(c.epochs.echoer_epoch("other001"), 0, "no echo from it");
            assert_eq!(c.epochs.echoer_epoch("srv00001"), 0xb0b0);
        }
        assert_eq!(r.data.lock().unwrap().as_slice(), [b"real".to_vec()]);
        // The server came back under a new endpoint id: its first genuine
        // frame moves the latch.
        opens.store(true, Ordering::SeqCst);
        r.bridge
            .deliver_async(gen, Some(&from_peer(0xb0b0, local, b"again", "srv00002")))
            .await;
        assert_eq!(latched_endpoint(&r).as_deref(), Some("srv00002"));
    }

    /// An announce has no record to open: it latches nobody.
    #[tokio::test(start_paused = true)]
    async fn an_empty_frame_does_not_latch() {
        let opens = Arc::new(AtomicBool::new(true));
        let r = rig_gated(FrameMode::Plain, true, &opens);
        r.bridge.mark_ready();
        r.bridge.confirm_peer("0000b0b0").unwrap();
        let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
        r.bridge
            .deliver_async(gen, Some(&from_peer(0xb0b0, local, b"", "other001")))
            .await;
        assert_eq!(latched_endpoint(&r), None);
    }

    /// A session that learns its peer from the frames learns it from a
    /// genuine one only.
    #[tokio::test(start_paused = true)]
    async fn a_frame_that_does_not_open_teaches_no_peer() {
        let opens = Arc::new(AtomicBool::new(false));
        let r = rig_gated(FrameMode::Plain, false, &opens);
        r.bridge.mark_ready();
        let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
        r.bridge
            .deliver_async(gen, Some(&from_peer(0x7777, local, b"x", "other001")))
            .await;
        assert_eq!((r.bridge.peer_epoch(), latched_endpoint(&r)), (0, None));
        opens.store(true, Ordering::SeqCst);
        r.bridge
            .deliver_async(gen, Some(&from_peer(0x7777, local, b"x", "srv00001")))
            .await;
        assert_eq!(r.bridge.peer_epoch(), 0x7777);
    }

    async fn settle() {
        for _ in 0..30 {
            tokio::task::yield_now().await;
        }
    }

    fn from_peer(epoch: u32, to: u32, data: &[u8], from: &str) -> Message {
        let f = encode_frame(data, epoch, to).unwrap();
        let json = endpoint_message("", &f)
            .replace("\"to\":\"\"", &format!("\"to\":\"\",\"from\":\"{from}\""));
        Message::parse(&json).unwrap()
    }

    fn window_from(f: &WindowFrame, from: &str) -> Message {
        let json = endpoint_message("", &f.encode())
            .replace("\"to\":\"\"", &format!("\"to\":\"\",\"from\":\"{from}\""));
        Message::parse(&json).unwrap()
    }

    /// `TestSendBeforeConnect`, `TestSendAfterClose` (`jitsi_test.go:214,229`).
    #[tokio::test(start_paused = true)]
    async fn a_send_needs_an_open_bridge() {
        let r = rig(false);
        assert_eq!(r.bridge.send(Some(b"x")).await, Err(BridgeError::NotReady));
        r.bridge.mark_ready();
        assert_eq!(r.bridge.send(Some(b"x")).await, Ok(()));
        r.bridge.close();
        assert_eq!(r.bridge.send(Some(b"x")).await, Err(BridgeError::Closed));
        let big = vec![0u8; 16 * 1024];
        let r = rig(false);
        r.bridge.mark_ready();
        assert_eq!(r.bridge.send(Some(&big)).await, Err(BridgeError::TooLarge));
    }

    #[tokio::test(start_paused = true)]
    async fn a_frame_goes_to_the_room_or_to_the_latched_endpoint() {
        let r = rig(false);
        r.bridge.mark_ready();
        r.bridge.send(Some(b"first")).await.unwrap();
        settle().await;
        let local = r.bridge.local_epoch();
        let want = |to: &str, peer: u32| {
            endpoint_message(to, &encode_frame(b"first", local, peer).unwrap())
        };
        assert_eq!(r.wire.texts(), [want("", 0)]);
        // The peer speaks; its endpoint is latched and uploads go to it.
        let gen = r.bridge.generation();
        assert!(r
            .bridge
            .deliver(gen, Some(&from_peer(0x1111, 0, b"hello", "ep-b"))));
        assert_eq!(r.data.lock().unwrap().as_slice(), [b"hello".to_vec()]);
        r.bridge.send(Some(b"second")).await.unwrap();
        settle().await;
        let second = endpoint_message("ep-b", &encode_frame(b"second", local, 0x1111).unwrap());
        assert_eq!(r.wire.texts().last(), Some(&second));
    }

    /// `TestSendWaitsForRoomInsteadOfFailingWhenTheQueueIsFull`,
    /// `TestAWaitingSendReturnsWhenTheSessionCloses` (`sendqueue_test.go:32,52`).
    #[tokio::test(start_paused = true)]
    async fn a_full_queue_makes_the_sender_wait_and_a_close_frees_it() {
        let r = rig(false);
        r.bridge.mark_ready();
        // The wire is behind: the loop holds one frame, the queue the rest.
        r.wire
            .backlog
            .store(BACKLOG_HIGH_WATER + 1, Ordering::Relaxed);
        for i in 0..=SEND_QUEUE {
            r.bridge.send(Some(&[i as u8])).await.unwrap();
        }
        settle().await;
        let b2 = r.bridge.clone();
        let waiting = tokio::spawn(async move { b2.send(Some(b"one more")).await });
        settle().await;
        assert!(!waiting.is_finished(), "the send must wait, not fail");
        assert!(r.wire.texts().is_empty());
        // The wire drains: the loop goes on and the waiting send completes.
        r.wire.backlog.store(0, Ordering::Relaxed);
        tokio::time::advance(S(1)).await;
        settle().await;
        assert_eq!(waiting.await.unwrap(), Ok(()));
        assert_eq!(r.wire.texts().len(), SEND_QUEUE + 2);
        // And a send waiting when the bridge closes returns.
        let r = rig(false);
        r.bridge.mark_ready();
        r.wire
            .backlog
            .store(BACKLOG_HIGH_WATER + 1, Ordering::Relaxed);
        for i in 0..=SEND_QUEUE {
            r.bridge.send(Some(&[i as u8])).await.unwrap();
        }
        settle().await;
        let b2 = r.bridge.clone();
        let waiting = tokio::spawn(async move { b2.send(Some(b"x")).await });
        settle().await;
        r.bridge.close();
        assert_eq!(waiting.await.unwrap(), Err(BridgeError::Closed));
    }

    /// What the bridge has taken and not sent stands in front of a new
    /// stream's first bytes, so it is a part of what the relay is given at
    /// once ([`crate::relaywin::WINDOW`]) and not a multiple of it.
    #[tokio::test(start_paused = true)]
    async fn what_waits_for_the_wire_is_a_part_of_the_relays_window() {
        // The transport's own (datachannel's `defaultMaxPayload`).
        const FRAME: usize = 12 << 10;
        let r = rig(false);
        r.bridge.mark_ready();
        r.wire
            .backlog
            .store(BACKLOG_HIGH_WATER + 1, Ordering::Relaxed);
        let taken = Arc::new(AtomicUsize::new(0));
        let (bridge, count) = (r.bridge.clone(), taken.clone());
        let sender = tokio::spawn(async move {
            while bridge.send(Some(&[7; FRAME])).await.is_ok() {
                count.fetch_add(FRAME, Ordering::Relaxed);
            }
        });
        for _ in 0..4 {
            settle().await;
        }
        let taken = taken.load(Ordering::Relaxed);
        assert!(taken > FRAME, "{taken} bytes do not keep the send loop fed");
        assert!(
            taken as u64 <= crate::relaywin::WINDOW / 2,
            "{taken} bytes stand in front of what is sent next"
        );
        r.bridge.close();
        sender.await.unwrap();
    }

    /// The backlog gate (`backlog_test.go`): nothing goes above the mark.
    #[tokio::test(start_paused = true)]
    async fn the_sender_waits_behind_the_backlog() {
        let r = rig(false);
        r.bridge.mark_ready();
        r.wire
            .backlog
            .store(BACKLOG_HIGH_WATER + 1, Ordering::Relaxed);
        r.bridge.send(Some(b"x")).await.unwrap();
        tokio::time::advance(S(5)).await;
        settle().await;
        assert!(
            r.wire.texts().is_empty(),
            "sent behind a backlog over the mark"
        );
        r.wire.backlog.store(BACKLOG_HIGH_WATER, Ordering::Relaxed);
        tokio::time::advance(BACKLOG_POLL * 2).await;
        settle().await;
        assert_eq!(r.wire.texts().len(), 1, "at the mark it goes");
    }

    #[tokio::test(start_paused = true)]
    async fn a_frame_of_an_old_epoch_is_dropped() {
        let r = rig(false);
        r.bridge.mark_ready();
        r.wire
            .backlog
            .store(BACKLOG_HIGH_WATER + 1, Ordering::Relaxed);
        r.bridge.send(Some(b"old")).await.unwrap();
        settle().await;
        // A reconnect: a new epoch, nothing queued, and the held frame stale.
        r.bridge.reset_for_reconnect();
        r.bridge.set_wire(Some(r.wire.clone()));
        r.bridge.mark_ready();
        r.wire.backlog.store(0, Ordering::Relaxed);
        tokio::time::advance(S(1)).await;
        settle().await;
        assert!(r.wire.texts().is_empty(), "{:?}", r.wire.texts());
        r.bridge.send(Some(b"new")).await.unwrap();
        settle().await;
        assert_eq!(r.wire.texts().len(), 1);
    }

    /// `TestStaleRecvLoopDoesNotClearFreshBridge`,
    /// `TestLiveRecvLoopStillRequestsReconnect` (`regression_test.go:22,51`).
    #[tokio::test(start_paused = true)]
    async fn only_the_live_receive_loop_asks_for_a_rejoin() {
        let r = rig(false);
        let old = r.bridge.mark_ready();
        let fresh = r.bridge.mark_ready();
        assert!(!r.bridge.deliver(old, None));
        assert!(r.reconnects.lock().unwrap().is_empty());
        assert!(
            r.bridge.is_ready(),
            "a stale loop leaves the fresh bridge open"
        );
        assert!(!r.bridge.deliver(fresh, None));
        assert_eq!(
            r.reconnects.lock().unwrap().as_slice(),
            ["jitsi bridge closed"]
        );
        assert!(
            !r.bridge.is_ready(),
            "a queued rejoin closes the bridge to senders"
        );
        // Closed for good: no request.
        r.bridge.close();
        let g = r.bridge.generation();
        r.bridge.deliver(g, None);
        assert_eq!(r.reconnects.lock().unwrap().len(), 1);
    }

    /// Window frames never reach the data callback; a mark is echoed to its
    /// sender, an echo turns the window on.
    #[tokio::test(start_paused = true)]
    async fn marks_are_echoed_and_never_delivered_as_data() {
        let r = rig(true);
        r.bridge.mark_ready();
        r.bridge.confirm_peer("0000b0b0").unwrap();
        let local = r.bridge.local_epoch();
        let gen = r.bridge.generation();
        // A data frame latches the endpoint.
        r.bridge
            .deliver(gen, Some(&from_peer(0xb0b0, local, b"hi", "ep-b")));
        let mark = WindowFrame {
            kind: WindowKind::Mark,
            sender_epoch: 0xb0b0,
            receiver_epoch: local,
            counter: 4242,
        };
        assert!(r.bridge.deliver(gen, Some(&window_from(&mark, "ep-b"))));
        assert_eq!(
            r.data.lock().unwrap().len(),
            1,
            "only the data frame was delivered"
        );
        let echoes = r.wire.marks();
        assert_eq!(echoes.len(), 1);
        assert_eq!(
            (
                echoes[0].kind,
                echoes[0].sender_epoch,
                echoes[0].receiver_epoch,
                echoes[0].counter
            ),
            (WindowKind::Echo, local, 0xb0b0, 4242)
        );
        // The echo goes to the endpoint the mark came from.
        let sent = r.wire.try_sent.lock().unwrap()[0].clone();
        assert!(sent.contains("\"to\":\"ep-b\""), "{sent}");
    }

    /// The window holds a sender once the peer has echoed; a probe goes after
    /// a second; an echo lets it go on (`TestAnEchoWakesAHeldSender`).
    #[tokio::test(start_paused = true)]
    async fn the_relay_window_holds_the_sender_and_an_echo_wakes_it() {
        let r = rig(true);
        r.bridge.mark_ready();
        r.bridge.confirm_peer("0000b0b0").unwrap();
        let local = r.bridge.local_epoch();
        let gen = r.bridge.generation();
        r.bridge
            .deliver(gen, Some(&from_peer(0xb0b0, local, b"hi", "ep-b")));
        // Small frames, so that the messages bind before the 64 KiB a window
        // not yet sized for its leg lets out, and no mark goes for the bytes.
        let chunk = vec![7u8; 100];
        // The first frame is marked; its echo turns the window on.
        r.bridge.send(Some(&chunk)).await.unwrap();
        settle().await;
        let first = r
            .wire
            .marks()
            .iter()
            .find(|m| m.kind == WindowKind::Mark)
            .copied()
            .expect("a mark");
        let echo = |counter| WindowFrame {
            kind: WindowKind::Echo,
            sender_epoch: 0xb0b0,
            receiver_epoch: local,
            counter,
        };
        r.bridge
            .deliver(gen, Some(&window_from(&echo(first.counter), "ep-b")));
        // Now send past the window (frames of this size fill its messages
        // first, and its marks are messages too): it holds, one frame in the
        // loop's hand and the rest queued. No send may wait: the paused clock
        // would run to the probe and past it.
        let n = crate::relaywin::MESSAGES;
        for _ in 0..n {
            r.bridge.send(Some(&chunk)).await.unwrap();
        }
        settle().await;
        let held_at = r.wire.texts().len();
        assert!(held_at < n, "the window did not hold: {held_at} of {n}");
        // A second later a probe goes (a mark with the count so far).
        let before = r.wire.marks().len();
        tokio::time::advance(S(2)).await;
        settle().await;
        assert!(r.wire.marks().len() > before, "no probe");
        let probe = r.wire.marks().last().copied().unwrap();
        assert_eq!(probe.kind, WindowKind::Mark);
        // Its echo frees the sender: the rest goes.
        r.bridge
            .deliver(gen, Some(&window_from(&echo(probe.counter), "ep-b")));
        settle().await;
        assert_eq!(
            r.wire.texts().len(),
            n + 1,
            "the held frames did not go after the echo"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_keepalive_is_an_empty_frame_in_the_legacy_shape_every_ten_seconds() {
        let r = rig(false);
        r.bridge.mark_ready();
        // The loop starts its first wait before time moves.
        settle().await;
        tokio::time::advance(KEEPALIVE).await;
        settle().await;
        let local = r.bridge.local_epoch();
        let want = legacy_endpoint_message("", &encode_frame(&[], local, 0).unwrap());
        assert_eq!(r.wire.texts(), std::slice::from_ref(&want));
        tokio::time::advance(KEEPALIVE).await;
        settle().await;
        assert_eq!(r.wire.texts(), [want.clone(), want]);
        // Not while the bridge is not open.
        r.bridge.set_not_ready();
        tokio::time::advance(KEEPALIVE).await;
        settle().await;
        assert_eq!(r.wire.texts().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn the_epoch_is_announced_until_a_peer_answers() {
        let r = rig(false);
        r.bridge.mark_ready();
        r.bridge.start_announce();
        settle().await;
        for _ in 0..3 {
            tokio::time::advance(ANNOUNCE_EVERY).await;
            settle().await;
        }
        assert_eq!(r.wire.texts().len(), 4);
        let gen = r.bridge.generation();
        r.bridge
            .deliver(gen, Some(&from_peer(0x1111, 0, b"", "ep-b")));
        for _ in 0..5 {
            tokio::time::advance(ANNOUNCE_EVERY).await;
            settle().await;
        }
        assert_eq!(
            r.wire.texts().len(),
            4,
            "announces stop once a peer is known"
        );
        // Without a peer: 25 and no more.
        let r = rig(false);
        r.bridge.mark_ready();
        r.bridge.start_announce();
        for _ in 0..40 {
            tokio::time::advance(ANNOUNCE_EVERY).await;
            settle().await;
        }
        assert_eq!(r.wire.texts().len(), ANNOUNCES as usize);
    }

    #[tokio::test(start_paused = true)]
    async fn wait_for_peer_and_peer_ids() {
        let r = rig(false);
        assert_eq!(r.bridge.local_peer_id().len(), 8);
        assert!(!r.bridge.peer_seen(0) && r.bridge.peer_seen(1));
        let b = r.bridge.clone();
        let t = tokio::spawn(async move { b.wait_for_peer().await });
        tokio::time::advance(S(1)).await;
        settle().await;
        assert!(!t.is_finished());
        r.bridge.confirm_peer("00000009").unwrap();
        tokio::time::advance(PEER_POLL * 2).await;
        assert!(t.await.unwrap());
        assert_eq!(r.bridge.confirm_peer("0"), Err(PeerIdError::Invalid));
        r.bridge.reset_peer();
        assert_eq!(r.bridge.peer_epoch(), 0);
        let b = r.bridge.clone();
        let t = tokio::spawn(async move { b.wait_for_peer().await });
        settle().await;
        r.bridge.close();
        assert!(!t.await.unwrap());
    }

    /// Kontur Talk's numbered frames in the bridge.
    mod talk {
        use super::*;
        use crate::frame::parse_seq_frame;
        use crate::relaywin::MESSAGES;
        use crate::seq::REASON_RESET;

        const SRV1: &str = "srv00001";
        const SRV2: &str = "srv00002";
        const SERVER: u32 = 0xb0b0;
        const OTHER: u32 = 0xc0c0;

        fn seq_rig(targeted: bool) -> Rig {
            rig_with(FrameMode::Sequenced, targeted)
        }

        /// A bridge message from endpoint `from` that carries `frame`.
        fn message(frame: &[u8], from: &str) -> Message {
            let json = endpoint_message("", frame)
                .replace("\"to\":\"\"", &format!("\"to\":\"\",\"from\":\"{from}\""));
            Message::parse(&json).unwrap()
        }

        fn data_from(sender: u32, receiver: u32, seq: u32, body: &[u8], from: &str) -> Message {
            let f = encode_seq_frame(&SeqFrame {
                kind: SeqKind::Data,
                sender_epoch: sender,
                receiver_epoch: receiver,
                seq,
                body,
            })
            .unwrap();
            message(&f, from)
        }

        fn reset_from(sender: u32, receiver: u32, seq: u32, from: &str) -> Message {
            let f = encode_seq_frame(&SeqFrame {
                kind: SeqKind::Reset,
                sender_epoch: sender,
                receiver_epoch: receiver,
                seq,
                body: &[],
            })
            .unwrap();
            message(&f, from)
        }

        /// What a message on the wire is: kind, epochs, number and body of
        /// its numbered frame.
        type Sent = (SeqKind, u32, u32, u32, Vec<u8>);

        fn sent(t: &str) -> Sent {
            let m = Message::parse(t).unwrap();
            let raw = decode_raw(&m).unwrap();
            let f = parse_seq_frame(&raw).unwrap_or_else(|| panic!("not a numbered frame: {t}"));
            (
                f.kind,
                f.sender_epoch,
                f.receiver_epoch,
                f.seq,
                f.body.to_vec(),
            )
        }

        /// The numbered data frames the wire carried, in order, as (number,
        /// body); the window's own frames are not among them.
        fn numbers(w: &FakeWire) -> Vec<(u32, Vec<u8>)> {
            w.texts()
                .iter()
                .filter_map(|t| {
                    let m = Message::parse(t)?;
                    parse_seq_frame(&decode_raw(&m)?).map(|f| (f.seq, f.body.to_vec()))
                })
                .collect()
        }

        fn frame_of(local: u32, peer: u32, seq: u32, body: &[u8]) -> Vec<u8> {
            encode_seq_frame(&SeqFrame {
                kind: SeqKind::Data,
                sender_epoch: local,
                receiver_epoch: peer,
                seq,
                body,
            })
            .unwrap()
        }

        /// Runs `f` with the log lines taken; one test at a time, as the sink
        /// is the process's.
        fn captured<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
            crate::testlog::capture(f)
        }

        fn gap_lines(lines: &[String]) -> usize {
            lines
                .iter()
                .filter(|l| l.ends_with(CLIENT_GAP_LINE))
                .count()
        }

        fn endpoint(r: &Rig) -> Option<String> {
            lock(&r.bridge.sh.core).epochs.endpoint().map(str::to_owned)
        }

        #[tokio::test(start_paused = true)]
        async fn a_talk_session_numbers_data_and_not_announces_or_keepalives() {
            let r = seq_rig(false);
            r.bridge.mark_ready();
            r.bridge.start_announce();
            settle().await;
            let local = r.bridge.local_epoch();
            // The announce: numbered 0, no body, to the room, under no peer.
            assert_eq!(
                r.wire.texts(),
                [endpoint_message("", &frame_of(local, 0, 0, b""))]
            );
            // The first data frames: 1, 2, under receiver 0.
            r.bridge.send(Some(b"one")).await.unwrap();
            r.bridge.send(Some(b"two")).await.unwrap();
            settle().await;
            assert_eq!(
                r.wire.texts()[1..],
                [
                    endpoint_message("", &frame_of(local, 0, 1, b"one")),
                    endpoint_message("", &frame_of(local, 0, 2, b"two")),
                ]
            );
            // The server is confirmed: a new pair, the numbering restarts.
            r.bridge.confirm_peer("0000b0b0").unwrap();
            r.bridge.send(Some(b"three")).await.unwrap();
            r.bridge.send(Some(b"four")).await.unwrap();
            settle().await;
            assert_eq!(
                r.wire.texts()[3..],
                [
                    endpoint_message("", &frame_of(local, SERVER, 1, b"three")),
                    endpoint_message("", &frame_of(local, SERVER, 2, b"four")),
                ]
            );
            // The keepalive: the legacy envelope, number 0, the known peer.
            tokio::time::advance(KEEPALIVE).await;
            settle().await;
            assert_eq!(
                r.wire.texts().last(),
                Some(&legacy_endpoint_message(
                    "",
                    &frame_of(local, SERVER, 0, b"")
                ))
            );
            assert_eq!(r.wire.texts().len(), 6);
        }

        /// A relay window an echo turned on and that is full: the rig, its
        /// local epoch, and how many frames went before one was held.
        async fn full_window(targeted: bool) -> (Rig, u32, usize) {
            let r = seq_rig(targeted);
            r.bridge.mark_ready();
            if targeted {
                r.bridge.confirm_peer("0000b0b0").unwrap();
            }
            let local = r.bridge.local_epoch();
            let gen = r.bridge.generation();
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, local, 1, b"hi", SRV1)));
            let chunk = vec![7u8; 100];
            r.bridge.send(Some(&chunk)).await.unwrap();
            settle().await;
            let first = r
                .wire
                .marks()
                .iter()
                .find(|m| m.kind == WindowKind::Mark)
                .copied()
                .expect("a mark");
            let echo = WindowFrame {
                kind: WindowKind::Echo,
                sender_epoch: SERVER,
                receiver_epoch: local,
                counter: first.counter,
            };
            r.bridge.deliver(gen, Some(&window_from(&echo, SRV1)));
            // The marks are messages too, so fewer frames go: one more is in
            // the loop's hand, the rest are queued.
            let n = MESSAGES;
            for _ in 0..n {
                r.bridge.send(Some(&chunk)).await.unwrap();
            }
            settle().await;
            let held_at = r.wire.texts().len();
            assert!(held_at < n, "the window did not hold: {held_at} of {n}");
            (r, local, held_at)
        }

        #[tokio::test(start_paused = true)]
        async fn a_frame_takes_its_number_when_it_goes_on_the_bridge() {
            // Frames held by the window are numbered as they go, in the order
            // they were sent, after the ones that went before.
            let (r, local, held_at) = full_window(true).await;
            let before: Vec<u32> = numbers(&r.wire).iter().map(|n| n.0).collect();
            assert_eq!(before, (1..=held_at as u32).collect::<Vec<_>>());
            tokio::time::advance(S(2)).await;
            settle().await;
            let probe = r.wire.marks().last().copied().unwrap();
            let gen = r.bridge.generation();
            let echo = WindowFrame {
                kind: WindowKind::Echo,
                sender_epoch: SERVER,
                receiver_epoch: local,
                counter: probe.counter,
            };
            r.bridge.deliver(gen, Some(&window_from(&echo, SRV1)));
            settle().await;
            let all: Vec<u32> = numbers(&r.wire).iter().map(|n| n.0).collect();
            assert_eq!(all.len(), MESSAGES + 1, "the held frames went");
            assert_eq!(all, (1..=all.len() as u32).collect::<Vec<_>>());

            // A frame made stale by a reconnect during the hold takes none.
            let (r, local, held_at) = full_window(true).await;
            let went = numbers(&r.wire).len();
            assert_eq!(went, held_at);
            r.bridge.reset_for_reconnect();
            r.bridge.set_wire(Some(r.wire.clone()));
            r.bridge.mark_ready();
            tokio::time::advance(S(2)).await;
            settle().await;
            assert_eq!(numbers(&r.wire).len(), went, "a stale frame went");
            r.bridge.send(Some(b"fresh")).await.unwrap();
            settle().await;
            let last = sent(r.wire.texts().last().unwrap());
            let new_local = r.bridge.local_epoch();
            assert_ne!(new_local, local);
            assert_eq!(last, (SeqKind::Data, new_local, 0, 1, b"fresh".to_vec()));
        }

        #[tokio::test(start_paused = true)]
        async fn a_talk_session_drops_olr1_and_a_plain_one_drops_olr2() {
            let r = seq_rig(false);
            r.bridge.mark_ready();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            assert!(r
                .bridge
                .deliver(gen, Some(&from_peer(SERVER, local, b"old", SRV1))));
            assert!(r.data.lock().unwrap().is_empty());
            assert!(r.reconnects.lock().unwrap().is_empty());
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, local, 1, b"new", SRV1)));
            assert_eq!(r.data.lock().unwrap().as_slice(), [b"new".to_vec()]);

            let r = rig(false);
            r.bridge.mark_ready();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, local, 1, b"new", SRV1)));
            assert!(r.data.lock().unwrap().is_empty());
            assert!(r.reconnects.lock().unwrap().is_empty());
            r.bridge
                .deliver(gen, Some(&from_peer(SERVER, local, b"old", SRV1)));
            assert_eq!(r.data.lock().unwrap().as_slice(), [b"old".to_vec()]);
        }

        #[tokio::test(start_paused = true)]
        async fn a_gap_delivers_nothing_more_and_asks_once() {
            let r = seq_rig(false);
            r.bridge.mark_ready();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            let (_, lines) = captured(|| {
                for (seq, body) in [(1, b"a"), (3, b"c"), (4, b"d")] {
                    r.bridge
                        .deliver(gen, Some(&data_from(SERVER, local, seq, body, SRV1)));
                }
            });
            assert_eq!(r.data.lock().unwrap().as_slice(), [b"a".to_vec()]);
            assert_eq!(r.reconnects.lock().unwrap().as_slice(), [REASON_GAP]);
            assert_eq!(gap_lines(&lines), 1, "{lines:?}");
            assert!(!r.bridge.is_ready(), "the queued rejoin closes the bridge");
        }

        #[tokio::test(start_paused = true)]
        async fn stale_frames_after_our_reconnect_are_no_gap() {
            let r = seq_rig(false);
            r.bridge.mark_ready();
            let (gen, old) = (r.bridge.generation(), r.bridge.local_epoch());
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, old, 1, b"a", SRV1)));
            r.bridge.reset_for_reconnect();
            assert_ne!(r.bridge.local_epoch(), old);
            for seq in [2, 3, 7] {
                r.bridge
                    .deliver(gen, Some(&data_from(SERVER, old, seq, b"x", SRV1)));
            }
            assert_eq!(r.data.lock().unwrap().as_slice(), [b"a".to_vec()]);
            assert!(
                r.reconnects.lock().unwrap().is_empty(),
                "a stale frame is no gap"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn the_servers_lane_restarting_at_one_is_a_gap() {
            let r = seq_rig(false);
            r.bridge.mark_ready();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            let (_, lines) = captured(|| {
                for seq in [1, 2, 3, 1] {
                    r.bridge
                        .deliver(gen, Some(&data_from(SERVER, local, seq, b"x", SRV1)));
                }
            });
            assert_eq!(r.data.lock().unwrap().len(), 3);
            assert_eq!(r.reconnects.lock().unwrap().as_slice(), [REASON_GAP]);
            assert_eq!(gap_lines(&lines), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn a_reset_from_the_confirmed_peer_asks_for_a_reconnect() {
            for targeted in [false, true] {
                let r = seq_rig(targeted);
                r.bridge.mark_ready();
                r.bridge.confirm_peer("0000b0b0").unwrap();
                let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
                for seq in [7, 0] {
                    r.bridge
                        .deliver(gen, Some(&reset_from(SERVER, local, seq, SRV1)));
                }
                assert_eq!(
                    r.reconnects.lock().unwrap().as_slice(),
                    [REASON_RESET, REASON_RESET]
                );
                // Not from a peer that is not the confirmed one, nor naming
                // another epoch of ours.
                r.reconnects.lock().unwrap().clear();
                r.bridge
                    .deliver(gen, Some(&reset_from(OTHER, local, 7, SRV1)));
                r.bridge
                    .deliver(gen, Some(&reset_from(SERVER, local ^ 1, 7, SRV1)));
                assert!(r.reconnects.lock().unwrap().is_empty());
                assert!(r.data.lock().unwrap().is_empty());
            }
        }

        #[tokio::test(start_paused = true)]
        async fn a_reset_before_the_latch_is_taken_from_any_endpoint() {
            let r = seq_rig(false);
            r.bridge.mark_ready();
            r.bridge.confirm_peer("0000b0b0").unwrap();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            assert_eq!(endpoint(&r), None);
            r.bridge
                .deliver(gen, Some(&reset_from(SERVER, local, 7, "srv00009")));
            assert_eq!(r.reconnects.lock().unwrap().as_slice(), [REASON_RESET]);
        }

        #[tokio::test(start_paused = true)]
        async fn a_reset_from_another_endpoint_is_ignored_once_latched() {
            let r = seq_rig(false);
            r.bridge.mark_ready();
            r.bridge.confirm_peer("0000b0b0").unwrap();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, local, 1, b"a", SRV1)));
            assert_eq!(endpoint(&r).as_deref(), Some(SRV1));
            r.bridge
                .deliver(gen, Some(&reset_from(SERVER, local, 7, SRV2)));
            assert!(r.reconnects.lock().unwrap().is_empty());
            r.bridge
                .deliver(gen, Some(&reset_from(SERVER, local, 7, SRV1)));
            assert_eq!(r.reconnects.lock().unwrap().as_slice(), [REASON_RESET]);
        }

        #[tokio::test(start_paused = true)]
        async fn the_latch_moves_only_with_an_admitted_frame() {
            // A delivered frame from another endpoint re-binds.
            let r = seq_rig(false);
            r.bridge.mark_ready();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, local, 1, b"a", SRV1)));
            assert_eq!(endpoint(&r).as_deref(), Some(SRV1));
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, local, 1, b"b", SRV2)));
            assert_eq!(endpoint(&r).as_deref(), Some(SRV2));
            assert_eq!(r.data.lock().unwrap().len(), 2);

            // A gap frame from another endpoint does not.
            let r = seq_rig(false);
            r.bridge.mark_ready();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, local, 1, b"a", SRV1)));
            let (_, lines) = captured(|| {
                r.bridge
                    .deliver(gen, Some(&data_from(SERVER, local, 5, b"b", SRV2)));
            });
            assert_eq!(endpoint(&r).as_deref(), Some(SRV1));
            assert_eq!(r.data.lock().unwrap().len(), 1);
            assert_eq!(r.reconnects.lock().unwrap().as_slice(), [REASON_GAP]);
            assert_eq!(gap_lines(&lines), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn a_talk_client_takes_any_server_before_it_confirms_one() {
            let r = seq_rig(true);
            r.bridge.mark_ready();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, local, 1, b"a", SRV1)));
            r.bridge
                .deliver(gen, Some(&data_from(OTHER, local, 1, b"b", SRV2)));
            assert_eq!(
                r.data.lock().unwrap().as_slice(),
                [b"a".to_vec(), b"b".to_vec()]
            );
            // Once one is confirmed, the others are not taken.
            r.bridge.confirm_peer("0000b0b0").unwrap();
            r.bridge
                .deliver(gen, Some(&data_from(OTHER, local, 2, b"c", SRV2)));
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, local, 2, b"d", SRV1)));
            assert_eq!(r.data.lock().unwrap().len(), 3);
            assert_eq!(r.data.lock().unwrap().last(), Some(&b"d".to_vec()));
            assert!(r.reconnects.lock().unwrap().is_empty());
        }

        #[tokio::test(start_paused = true)]
        async fn a_new_local_epoch_drops_every_lane_and_stream() {
            let r = seq_rig(false);
            r.bridge.mark_ready();
            let (gen, l1) = (r.bridge.generation(), r.bridge.local_epoch());
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, l1, 1, b"x", SRV1)));
            r.bridge.send(Some(b"a")).await.unwrap();
            r.bridge.send(Some(b"b")).await.unwrap();
            settle().await;
            assert_eq!(
                numbers(&r.wire).iter().map(|n| n.0).collect::<Vec<_>>(),
                [1, 2]
            );
            // A reconnect: the new epoch. The new epoch is put back to the
            // old value, as a collision would, so that only a table that was
            // not cleared can tell: it would number 3 and take 2 as next.
            r.bridge.reset_for_reconnect();
            lock(&r.bridge.sh.core).epochs.set_local(l1);
            r.bridge.set_wire(Some(r.wire.clone()));
            r.bridge.mark_ready();
            r.bridge.send(Some(b"c")).await.unwrap();
            settle().await;
            assert_eq!(numbers(&r.wire).last().map(|n| n.0), Some(1), "the lane");
            // The receive loop of the new bridge (the old one is stale).
            let gen = r.bridge.generation();
            let (_, lines) = captured(|| {
                r.bridge
                    .deliver(gen, Some(&data_from(SERVER, l1, 2, b"y", SRV1)));
            });
            assert_eq!(r.data.lock().unwrap().len(), 1, "the stream");
            assert_eq!(r.reconnects.lock().unwrap().as_slice(), [REASON_GAP]);
            assert_eq!(gap_lines(&lines), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn reset_peer_keeps_lanes_and_streams() {
            let r = seq_rig(false);
            r.bridge.mark_ready();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            // The lane under no peer, the stream of the server.
            r.bridge.send(Some(b"a")).await.unwrap();
            settle().await;
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, local, 1, b"x", SRV1)));
            // Forgetting the peer: the lane and the stream go on where they
            // were (the peer is learned again from the next frame).
            r.bridge.reset_peer();
            r.bridge.send(Some(b"b")).await.unwrap();
            settle().await;
            r.bridge
                .deliver(gen, Some(&data_from(SERVER, local, 2, b"y", SRV1)));
            assert_eq!(
                numbers(&r.wire).iter().map(|n| n.0).collect::<Vec<_>>(),
                [1, 2]
            );
            assert_eq!(
                r.data.lock().unwrap().as_slice(),
                [b"x".to_vec(), b"y".to_vec()]
            );
            assert!(r.reconnects.lock().unwrap().is_empty());
        }

        /// A gap judged from a header alone is no reason to rejoin: a frame of
        /// the right epochs whose record does not open, from any endpoint but
        /// the latched one, leaves the stream, the latch and the session be.
        #[tokio::test(start_paused = true)]
        async fn a_gap_whose_record_does_not_open_does_not_restart_the_session() {
            let opens = Arc::new(AtomicBool::new(true));
            let r = rig_gated(FrameMode::Sequenced, true, &opens);
            r.bridge.mark_ready();
            r.bridge.confirm_peer("0000b0b0").unwrap();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            // Before any genuine frame: nobody is latched.
            opens.store(false, Ordering::SeqCst);
            for seq in [9, 9, 4] {
                r.bridge
                    .deliver_async(gen, Some(&data_from(SERVER, local, seq, b"f", "other001")))
                    .await;
            }
            assert!(r.reconnects.lock().unwrap().is_empty());
            assert_eq!(endpoint(&r), None);
            // The real server's first frame still starts its stream at 1, and
            // it latches.
            opens.store(true, Ordering::SeqCst);
            r.bridge
                .deliver_async(gen, Some(&data_from(SERVER, local, 1, b"a", SRV1)))
                .await;
            assert_eq!(endpoint(&r).as_deref(), Some(SRV1));
            // Latched now: a gap from another endpoint whose record does not open is not acted on.
            opens.store(false, Ordering::SeqCst);
            r.bridge
                .deliver_async(gen, Some(&data_from(SERVER, local, 40, b"f", "other001")))
                .await;
            assert!(r.reconnects.lock().unwrap().is_empty());
            assert_eq!(endpoint(&r).as_deref(), Some(SRV1));
            // A reset from an endpoint other than the latched one is dropped.
            r.bridge
                .deliver_async(gen, Some(&reset_from(SERVER, local, 7, "other001")))
                .await;
            assert!(r.reconnects.lock().unwrap().is_empty());
        }

        /// From the handshake on, a Reset counts only from the endpoint the
        /// Welcome came from: the opened frame that carried it is latched by
        /// `confirm_peer`, and another endpoint's Reset in that window does
        /// nothing.
        #[tokio::test(start_paused = true)]
        async fn a_reset_after_the_handshake_counts_only_from_the_welcomes_endpoint() {
            let opens = Arc::new(AtomicBool::new(true));
            let r = rig_gated(FrameMode::Sequenced, true, &opens);
            r.bridge.mark_ready();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            // The Welcome opens while no peer is bound.
            r.bridge
                .deliver_async(gen, Some(&data_from(SERVER, local, 1, b"welcome", SRV1)))
                .await;
            assert_eq!(endpoint(&r), None, "nobody is bound yet");
            r.bridge.confirm_peer("0000b0b0").unwrap();
            assert_eq!(endpoint(&r).as_deref(), Some(SRV1));
            // Before the server's next frame: a Reset from another endpoint.
            r.bridge
                .deliver_async(gen, Some(&reset_from(SERVER, local, 7, "other001")))
                .await;
            assert!(r.reconnects.lock().unwrap().is_empty());
            // The Welcome's endpoint is still believed.
            r.bridge
                .deliver_async(gen, Some(&reset_from(SERVER, local, 7, SRV1)))
                .await;
            assert_eq!(r.reconnects.lock().unwrap().as_slice(), [REASON_RESET]);
        }

        /// A server that restarts its stream under a new endpoint id, mid
        /// numbering, is a gap that counts once its record opens.
        #[tokio::test(start_paused = true)]
        async fn a_genuine_gap_from_another_endpoint_restarts_the_session() {
            let opens = Arc::new(AtomicBool::new(true));
            let r = rig_gated(FrameMode::Sequenced, true, &opens);
            r.bridge.mark_ready();
            r.bridge.confirm_peer("0000b0b0").unwrap();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            r.bridge
                .deliver_async(gen, Some(&data_from(SERVER, local, 1, b"a", SRV1)))
                .await;
            r.bridge
                .deliver_async(gen, Some(&data_from(SERVER, local, 57, b"b", SRV2)))
                .await;
            assert_eq!(r.reconnects.lock().unwrap().as_slice(), [REASON_GAP]);
            assert_eq!(
                r.data.lock().unwrap().as_slice(),
                [b"a".to_vec()],
                "the record of the gap is checked, not handed up"
            );
            // From the latched endpoint a gap needs no second proof.
            let r = seq_rig(true);
            r.bridge.mark_ready();
            r.bridge.confirm_peer("0000b0b0").unwrap();
            let (gen, local) = (r.bridge.generation(), r.bridge.local_epoch());
            for seq in [1, 3] {
                r.bridge
                    .deliver(gen, Some(&data_from(SERVER, local, seq, b"a", SRV1)));
            }
            assert_eq!(r.reconnects.lock().unwrap().as_slice(), [REASON_GAP]);
        }

        /// The caller of the epoch rules moves the relay windows: a frame of
        /// a new peer, delivered, starts them over, and a sender the old
        /// window held goes.
        #[tokio::test(start_paused = true)]
        async fn a_peer_that_changes_restarts_the_relay_windows() {
            let (r, local, held_at) = full_window(false).await;
            let gen = r.bridge.generation();
            r.bridge
                .deliver(gen, Some(&data_from(OTHER, local, 1, b"new", SRV2)));
            settle().await;
            assert_eq!(r.data.lock().unwrap().last(), Some(&b"new".to_vec()));
            assert!(
                r.wire.texts().len() > held_at,
                "the held frames did not go when the peer changed"
            );
            assert!(r.reconnects.lock().unwrap().is_empty());
        }
    }
}
