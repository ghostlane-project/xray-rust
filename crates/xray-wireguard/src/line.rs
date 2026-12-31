//! WireGuard between a stack and its sockets: a session with each peer, the
//! messages of both ways many at a time, and what the time asks for.
//!
//! A packet the stack sends is written as the datagram it becomes, with room
//! for WireGuard's header and tag around it, behind those that go out with
//! it; there they are sealed, and from there they are sent. What comes is
//! opened where it was read. Handshakes, sessions and their timers are
//! GotaTun's ([`Tunn`]); the loop around them does what that of its `device`
//! does (MPL-2.0, Copyright (c) Mullvad VPN AB and Cloudflare, Inc.).

use crate::amnezia::{timer_params, Opened, Wire};
use crate::carrier::{Carrier, Sockets};
use crate::client::Error;
use crate::pages::Pages;
#[cfg(target_os = "linux")]
use crate::socket::Socket;
use crate::socket::{Inbox, BATCH, CUTS};
use crate::stack::Source;
use crate::Config;
use gotatun::{
    noise::{
        handshake::parse_handshake_anon, index_table::IndexTable, rate_limiter::RateLimiter,
        TransportShape, Tunn, TunnResult,
    },
    packet::{Packet, WgKind},
    tun::MtuWatcher,
    PresharedKey,
};
use rand::RngCore;
use std::{
    collections::VecDeque,
    future::poll_fn,
    net::{IpAddr, SocketAddr},
    ops::Range,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::Poll,
    time::Duration,
};
use tokio::{
    sync::Notify,
    time::{sleep_until, Instant, Sleep},
};
use x25519_dalek::{PublicKey, StaticSecret};
use xray_proxy::wireguard::PeerRoutes;

/// What goes around a packet: its header and its tag.
const HEADER: usize = 16;
const TAG: usize = 16;
/// The type of a message that carries a packet.
const DATA: u8 = 4;

/// How often the sessions' timers are looked at.
const TICK: Duration = Duration::from_millis(250);
/// Memory for what goes through a tunnel is given back after as many ticks
/// without anything, and the timers, none of which is shorter than seconds,
/// are looked at less often.
const QUIET: u32 = 20;
const QUIET_TICK: Duration = Duration::from_secs(1);
/// So many looks that found as much as is read at once, all of it from one
/// peer and between two ticks, are worth a socket for that peer.
#[cfg(target_os = "linux")]
const MUCH: u32 = 16;
/// How long the sockets before a change of network are still read: an answer
/// may be on its way to them.
const DRAIN: Duration = Duration::from_secs(3);
/// How long sockets that failed to receive are left alone, as long as
/// wireguard-go waits.
const RETRY: Duration = Duration::from_millis(333);
/// The handshakes one address may begin in a second without showing that it
/// is there, and the addresses that are counted.
const HANDSHAKES: u64 = 100;
const SOURCES: usize = 128;
/// Packets that wait for a session, those of all peers.
const PENDING: usize = 16;
/// Messages the engine had no room to send: a handshake and what AmneziaWG
/// sends ahead of it are more than a hundred.
const WAITING: usize = 256;

/// How much is opened under one hold of a session. Whoever sends waits for
/// it.
const HOLD: usize = 64 * 1024;
/// The memory datagrams are written to on their way out.
const ROOM: usize = 64 * 1024;
/// How long a packet is made at most, where what it is lengthened by is not
/// bounded by the MTU.
const SHAPED: usize = 2048;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One end of a tunnel.
pub(crate) struct Line {
    peers: Vec<Peer>,
    routes: PeerRoutes,
    secret: StaticSecret,
    public: PublicKey,
    indices: IndexTable,
    /// Which peer knows this end by which index.
    known: Mutex<Vec<(u32, usize)>>,
    limiter: Arc<RateLimiter>,
    pub(crate) carrier: Carrier,
    wire: Option<Wire>,
    reserved: Option<[u8; 3]>,
    mtu: u16,
    /// The bytes before a packet on its way out: AmneziaWG's padding and the
    /// header.
    front: usize,
    /// What the engine had to say when the sockets had no room.
    waiting: Mutex<VecDeque<(Vec<u8>, SocketAddr)>>,
    /// Something waits there, or the sockets are others.
    look: Notify,
}

struct Peer {
    key: [u8; 32],
    shape: Option<Arc<dyn TransportShape>>,
    session: Mutex<Session>,
}

struct Session {
    tunnel: Tunn,
    endpoint: SocketAddr,
    /// When a tunnel begins anew that gave up and is to keep the way open.
    again_at: Option<Instant>,
}

impl Session {
    /// What the time asks to be sent.
    fn tick(&mut self) -> Option<WgKind> {
        if let Ok(message) = self.tunnel.update_timers() {
            self.again_at = None;
            return message;
        }
        // It has given up, and begins anew with the next packet. With a
        // persistent keepalive that is the next packet: the way is to stay
        // open for what comes, also after a server was away for long.
        let every = Duration::from_secs(self.tunnel.persistent_keepalive()?.into());
        let at = *self.again_at.get_or_insert_with(|| Instant::now() + every);
        if Instant::now() < at {
            return None;
        }
        self.again_at = None;
        self.tunnel
            .format_handshake_initiation(false)
            .map(Into::into)
    }
}

impl Line {
    /// The line of a valid `config`. It has no sockets yet.
    pub(crate) fn new(config: &Config, carrier: Carrier) -> Result<Arc<Self>, Error> {
        let secret = StaticSecret::from(*config.secret_key.expose_bytes());
        let public = PublicKey::from(&secret);
        let mut limiter = RateLimiter::new(&public, HANDSHAKES);
        limiter.set_source_limit(SOURCES);
        let limiter = Arc::new(limiter);
        let indices = IndexTable::from_os_rng();
        let keys = config
            .peers
            .iter()
            .map(|peer| *peer.public_key.expose_bytes());
        let wire = config
            .amnezia
            .clone()
            .map(|parameters| Wire::new(parameters, public.as_bytes(), keys));
        let peers: Vec<_> = config
            .peers
            .iter()
            .enumerate()
            .map(|(index, peer)| {
                let key = *peer.public_key.expose_bytes();
                let mut tunnel = Tunn::new(
                    secret.clone(),
                    PublicKey::from(key),
                    peer.preshared_key
                        .as_ref()
                        .map(|key| PresharedKey::new(key.expose_bytes())),
                    (peer.keepalive != 0).then_some(peer.keepalive),
                    indices.clone(),
                    Arc::clone(&limiter),
                );
                // One that does not answer takes nothing from the others.
                tunnel.set_queue_limit(PENDING / config.peers.len());
                let range = peer.keepalive_max > peer.keepalive;
                if let Some(timers) = timer_params(
                    config.amnezia.as_ref(),
                    range.then_some((peer.keepalive, peer.keepalive_max)),
                ) {
                    tunnel.dangerously_set_timer_params(timers);
                }
                let shape = wire.as_ref().and_then(|wire| wire.shape(index));
                if let Some(shape) = &shape {
                    tunnel.set_transport_shape(Arc::clone(shape));
                }
                Peer {
                    key,
                    shape,
                    session: Mutex::new(Session {
                        tunnel,
                        endpoint: peer.endpoint,
                        again_at: None,
                    }),
                }
            })
            .collect();
        let routes: Vec<_> = config
            .peers
            .iter()
            .enumerate()
            .flat_map(|(index, peer)| peer.allowed_ips.iter().map(move |&ip| (ip, index)))
            .collect();
        let padding = wire
            .as_ref()
            .filter(|wire| wire.changes_messages())
            .map_or(0, Wire::transport_padding);
        Ok(Arc::new(Self {
            routes: PeerRoutes::new(peers.len(), &routes).map_err(|_| Error::Configuration)?,
            peers,
            secret,
            public,
            indices,
            known: Mutex::default(),
            limiter,
            carrier,
            wire,
            reserved: config.reserved,
            mtu: config.mtu,
            front: padding + HEADER,
            waiting: Mutex::default(),
            look: Notify::new(),
        }))
    }

    /// Opens the line's sockets, or others in their place. The sessions stay.
    pub(crate) async fn open(&self) -> Result<(), Error> {
        self.carrier.open().await?;
        self.look.notify_one();
        Ok(())
    }

    /// Whether packets to `ip` go to a peer there is a session with that is
    /// younger than `age`.
    pub(crate) fn has_session(&self, ip: IpAddr, age: Duration) -> bool {
        self.routes.lookup(ip).is_some_and(|peer| {
            lock(&self.peers[peer].session)
                .tunnel
                .time_since_last_handshake()
                .is_some_and(|since| since < age)
        })
    }

    // ------------------------------------------------------ what is sent

    /// Seals the datagrams in `run`, of `size` bytes each, the last of which
    /// may be shorter, for `peer`: how many bytes of it, and where they go. If
    /// there is no session the engine keeps the packets for a while, as many
    /// as it has room for, and begins one.
    fn seal(&self, peer: usize, run: &mut [u8], size: usize) -> (usize, SocketAddr) {
        let mut session = lock(&self.peers[peer].session);
        let endpoint = session.endpoint;
        let mut sealed = 0;
        let mut handshake = None;
        for datagram in run.chunks_mut(size) {
            let length = datagram.len();
            let (padding, message) = datagram.split_at_mut(self.front - HEADER);
            if handshake.is_none() && session.tunnel.seal_in_place(message) {
                match &self.wire {
                    Some(wire) if wire.changes_messages() => {
                        let around = wire.seal(message).unwrap_or_default();
                        Wire::pad(padding, around.nonce);
                    }
                    _ => self.mark(message),
                }
                sealed += length;
                continue;
            }
            let packet = &message[HEADER..message.len() - TAG];
            let packet = Packet::copy_from(&packet[..ip_length(packet)]);
            let mut mtu = MtuWatcher::new(self.mtu);
            if let Some(message) = session
                .tunnel
                .handle_outgoing_packet(packet, Some(&mut mtu))
            {
                self.register(&message, peer);
                handshake = Some(message);
            }
        }
        drop(session);
        if let Some(message) = handshake {
            self.send(message, endpoint);
        }
        (sealed, endpoint)
    }

    /// Sends a message of the engine's own: a handshake's, a keepalive, or a
    /// packet that waited for a session.
    fn send(&self, message: WgKind, to: SocketAddr) {
        let begins = matches!(message, WgKind::HandshakeInit(_));
        let message: Packet = message.into();
        let mut message = message.to_vec();
        if let Some(wire) = &self.wire {
            if wire.withholds(&message) {
                return;
            }
            if begins {
                for ahead in wire.ahead_of_initiation() {
                    self.transmit(ahead, to);
                }
            }
            // With the messages left as they are, the engine reads its cookie
            // replies itself and its MACs stand.
            if wire.changes_messages() {
                let Some(around) = wire.seal(&mut message) else {
                    return;
                };
                let end = around.padding + message.len();
                let mut datagram = vec![0; end + around.trailer];
                Wire::pad(&mut datagram[..around.padding], around.nonce);
                datagram[around.padding..end].copy_from_slice(&message);
                rand::thread_rng().fill_bytes(&mut datagram[end..]);
                self.transmit(datagram, to);
                return;
            }
        }
        self.mark(&mut message);
        self.transmit(message, to);
    }

    /// Writes `reserved` where Xray-core's `bind.Send` does: over bytes 1..3
    /// of every datagram, after mac1 was made over the zeros there.
    fn mark(&self, message: &mut [u8]) {
        if let (Some(reserved), Some(bytes)) = (self.reserved, message.get_mut(1..4)) {
            bytes.copy_from_slice(&reserved);
        }
    }

    /// Sends one datagram, or keeps it until there is room.
    fn transmit(&self, datagram: Vec<u8>, to: SocketAddr) {
        let mut waiting = lock(&self.waiting);
        if waiting.is_empty() && self.try_send(&datagram, datagram.len(), to) == datagram.len() {
            return;
        }
        if waiting.len() < WAITING {
            waiting.push_back((datagram, to));
            self.look.notify_one();
        }
    }

    /// Sends what was kept. Where the next of it goes if there is no room.
    fn send_waiting(&self) -> Option<SocketAddr> {
        let mut waiting = lock(&self.waiting);
        while let Some((datagram, to)) = waiting.front() {
            if self.try_send(datagram, datagram.len(), *to) != datagram.len() {
                return Some(*to);
            }
            waiting.pop_front();
        }
        None
    }

    fn try_send(&self, batch: &[u8], size: usize, to: SocketAddr) -> usize {
        self.carrier
            .sockets()
            .map_or(0, |sockets| sockets.try_send(batch, size, to))
    }

    /// Does what the time asks of every session.
    fn tick(&self) {
        for (index, peer) in self.peers.iter().enumerate() {
            let mut session = lock(&peer.session);
            let message = session.tick();
            let endpoint = session.endpoint;
            if let Some(message) = message {
                self.register(&message, index);
                drop(session);
                self.send(message, endpoint);
            }
        }
        lock(&self.known).retain(|&(index, _)| self.indices.in_use(index));
    }

    // ------------------------------------------------------ what comes

    /// Remembers whom the index is told to that a handshake's message has.
    fn register(&self, message: &WgKind, peer: usize) {
        let index = match message {
            WgKind::HandshakeInit(message) => message.sender_idx.get(),
            WgKind::HandshakeResp(message) => message.sender_idx.get(),
            WgKind::CookieReply(_) | WgKind::Data(_) => return,
        };
        let mut known = lock(&self.known);
        known.retain(|&(index, _)| self.indices.in_use(index));
        known.push((index, peer));
    }

    fn who_knows(&self, index: u32) -> Option<usize> {
        let known = lock(&self.known);
        let found = known.iter().rev().find(|&&(known, _)| known == index);
        found.map(|&(_, peer)| peer)
    }

    /// Where in a datagram WireGuard's message is, if there is one: neither
    /// junk nor anything a stranger sent.
    fn message(&self, datagram: &mut [u8]) -> Option<Range<usize>> {
        match &self.wire {
            Some(wire) if wire.changes_messages() => {
                let Opened { padding, length } = wire.open(datagram)?;
                Some(padding..padding + length)
            }
            // Xray-core's bind clears bytes 1..3 of every datagram, `reserved`
            // set or not, before WireGuard reads it: a peer may echo its
            // client id there, and mac1 covers those bytes.
            _ => {
                datagram.get_mut(1..4)?.fill(0);
                Some(0..datagram.len())
            }
        }
    }

    /// Takes a message that carries no packet, and answers it.
    fn handshake(&self, message: &[u8], from: SocketAddr) {
        let message = match self.limiter.verify_packet(from, Packet::copy_from(message)) {
            Ok(message) => message,
            Err(TunnResult::WriteToNetwork(cookie)) => return self.send(cookie, from),
            Err(_) => return,
        };
        let peer = match &message {
            WgKind::HandshakeInit(message) => {
                let begun = parse_handshake_anon(&self.secret, &self.public, message);
                begun.ok().and_then(|begun| {
                    let key = begun.peer_static_public;
                    self.peers.iter().position(|peer| peer.key == key)
                })
            }
            WgKind::HandshakeResp(message) => self.who_knows(message.receiver_idx.get()),
            WgKind::CookieReply(message) => self.who_knows(message.receiver_idx.get()),
            WgKind::Data(_) => None,
        };
        let Some(peer) = peer else {
            return;
        };
        let mut session = lock(&self.peers[peer].session);
        let TunnResult::WriteToNetwork(answer) = session.tunnel.handle_incoming_packet(message)
        else {
            return;
        };
        session.endpoint = from;
        let mut messages = vec![answer];
        let mut mtu = MtuWatcher::new(self.mtu);
        messages.extend(session.tunnel.get_queued_packets(&mut mtu));
        for message in &messages {
            self.register(message, peer);
        }
        drop(session);
        for message in messages {
            self.send(message, from);
        }
    }
}

/// How long an IP packet says it is, at most as long as `packet`: what is
/// behind it is padding.
fn ip_length(packet: &[u8]) -> usize {
    let said = match packet {
        [first, _, high, low, ..] if first >> 4 == 4 => {
            usize::from(u16::from_be_bytes([*high, *low]))
        }
        [_, _, _, _, high, low, ..] => 40 + usize::from(u16::from_be_bytes([*high, *low])),
        _ => 0,
    };
    said.min(packet.len())
}

/// The address an IP packet comes from, or that it goes to.
fn address(packet: &[u8], destination: bool) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => {
            let at = if destination { 16 } else { 12 };
            let address: [u8; 4] = *packet.get(at..)?.first_chunk()?;
            Some(address.into())
        }
        6 => {
            let at = if destination { 24 } else { 8 };
            let address: [u8; 16] = *packet.get(at..)?.first_chunk()?;
            Some(address.into())
        }
        _ => None,
    }
}

// --------------------------------------------------------------- the way out

/// A stack's way out: datagrams that go together.
pub(crate) struct Out {
    line: Arc<Line>,
    /// There while something is sent.
    memory: Option<Pages>,
    /// How much of it is written.
    len: usize,
    /// The bytes the longest datagram takes.
    longest: usize,
    runs: VecDeque<Run>,
    /// The sockets had no room for the first of them.
    stuck: bool,
    /// Where the last packet went, and to which peer.
    last: Option<(IpAddr, usize)>,
    /// Something was sent since somebody asked.
    used: bool,
}

/// Datagrams for one peer, one behind another.
struct Run {
    peer: usize,
    at: usize,
    len: usize,
    /// How long each is; the last may be shorter, and nothing follows it then.
    size: usize,
    /// Where they go, once they are sealed.
    to: Option<SocketAddr>,
}

impl Run {
    /// Whether a datagram of `len` bytes can be sent together with these.
    fn takes(&self, len: usize) -> bool {
        self.to.is_none()
            && len <= self.size
            && self.len.is_multiple_of(self.size)
            && self.len / self.size < CUTS
            && self.len + len <= BATCH
    }
}

impl std::fmt::Debug for Out {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Out")
            .field("len", &self.len)
            .field("stuck", &self.stuck)
            .finish_non_exhaustive()
    }
}

impl Out {
    pub(crate) fn new(line: Arc<Line>) -> Self {
        let packet = if line.peers.iter().any(|peer| peer.shape.is_some()) {
            SHAPED
        } else {
            usize::from(line.mtu)
        };
        Self {
            longest: line.front + packet + TAG,
            line,
            memory: None,
            len: 0,
            runs: VecDeque::new(),
            stuck: false,
            last: None,
            used: false,
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.line.carrier.stop.is_closed()
    }

    /// How many packets there is room for.
    pub(crate) fn room(&self) -> usize {
        if self.stuck {
            0
        } else {
            (ROOM - self.len) / self.longest
        }
    }

    /// Takes a packet of `size` bytes that `write` writes. It goes with the
    /// next [`Self::flush`], or as soon as there is no room for another.
    pub(crate) fn packet(&mut self, size: usize, write: impl FnOnce(&mut [u8])) {
        let line = &*self.line;
        let memory = self.memory.get_or_insert_with(|| Pages::new(ROOM));
        let packet = &mut memory.as_mut_slice()[self.len + line.front..];
        write(&mut packet[..size]);
        let Some(to) = address(&packet[..size], true) else {
            return;
        };
        let peer = match self.last {
            Some((last, peer)) if last == to => peer,
            _ => {
                let Some(peer) = line.routes.lookup(to) else {
                    return;
                };
                self.last = Some((to, peer));
                peer
            }
        };
        // WireGuard's own padding is to 16 bytes, and not beyond the MTU.
        let shape = line.peers[peer].shape.as_ref();
        let padded = match shape.and_then(|shape| shape.extra(size)) {
            Some(extra) => size + extra.min(SHAPED - size),
            None => size.next_multiple_of(16).min(line.mtu.into()).max(size),
        };
        packet[size..padded].fill(0);
        let len = line.front + padded + TAG;
        match self.runs.back_mut() {
            Some(run) if run.peer == peer && run.takes(len) => run.len += len,
            _ => self.runs.push_back(Run {
                peer,
                at: self.len,
                len,
                size: len,
                to: None,
            }),
        }
        self.len += len;
        self.used = true;
        if self.room() == 0 {
            self.flush();
        }
    }

    /// Seals and sends what there is. Whether all of it is gone.
    pub(crate) fn flush(&mut self) -> bool {
        self.stuck = false;
        let Some(memory) = &mut self.memory else {
            return true;
        };
        let memory = memory.as_mut_slice();
        while let Some(run) = self.runs.front_mut() {
            let to = match run.to {
                Some(to) => to,
                None => {
                    let bytes = &mut memory[run.at..run.at + run.len];
                    let (sealed, to) = self.line.seal(run.peer, bytes, run.size);
                    run.len = sealed;
                    *run.to.insert(to)
                }
            };
            if run.len != 0 {
                let bytes = &memory[run.at..run.at + run.len];
                let sent = self.line.try_send(bytes, run.size, to);
                run.at += sent;
                run.len -= sent;
            }
            if run.len != 0 {
                self.stuck = true;
                return false;
            }
            self.runs.pop_front();
        }
        self.len = 0;
        true
    }

    /// Waits until there may be room again.
    pub(crate) fn wait(&self) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        let to = self.runs.front().and_then(|run| run.to);
        let sockets = self.line.carrier.sockets();
        Box::pin(async move {
            if let (Some(sockets), Some(to)) = (sockets, to) {
                sockets.writable(to).await;
            }
        })
    }

    /// Gives the memory back if nothing was sent since this was asked last.
    /// Whether there is any left.
    pub(crate) fn rest(&mut self) -> bool {
        if !std::mem::take(&mut self.used) && self.runs.is_empty() {
            self.memory = None;
            self.runs = VecDeque::new();
        }
        self.memory.is_some()
    }
}

// ---------------------------------------------------------------- the way in

/// What comes for a stack, and the line's timers.
pub(crate) struct In {
    line: Arc<Line>,
    sockets: Option<Arc<Sockets>>,
    /// Those before, and until when they are read.
    previous: Option<(Arc<Sockets>, Instant)>,
    /// The socket that is looked at first.
    first: usize,
    #[cfg(target_os = "linux")]
    beside: Beside,
    inbox: Inbox,
    /// Where in it the packets are.
    packets: Vec<Range<usize>>,
    /// The peer whose message came last, by the index it named, and the
    /// address its packet was from.
    peer: Option<(u32, usize)>,
    source: Option<(IpAddr, usize)>,
    tick: Pin<Box<Sleep>>,
    /// The sockets failed, and are left alone until then.
    pause: Option<Instant>,
    /// Ticks since something came.
    quiet: u32,
}

/// A socket for the one peer that sends much.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Beside {
    socket: Option<Socket>,
    /// The looks since the last tick that found much, and from whom.
    looks: u32,
    from: Option<SocketAddr>,
    /// The system has none for these sockets.
    refused: bool,
}

#[cfg(target_os = "linux")]
impl Beside {
    /// `from` sent as much as is read at once, and nobody else anything. Once
    /// that was often, what it sends comes to a socket of its own. Those there
    /// are have the rest, and what it sends from elsewhere.
    fn much_came(&mut self, line: &Line, sockets: Option<&Arc<Sockets>>, from: SocketAddr) {
        if self.from != Some(from) {
            (self.from, self.looks) = (Some(from), 0);
        }
        self.looks += 1;
        let there = self
            .socket
            .as_ref()
            .is_some_and(|one| one.from() == Some(from));
        if xray_transport::lab_knob!("GL_BESIDE", 1) == 0 || self.looks < MUCH || there || self.refused {
            return;
        }
        let opened = sockets.map(|sockets| line.carrier.beside(sockets, from));
        self.socket = opened.and_then(Result::ok);
        self.refused = self.socket.is_none();
    }

    /// Something came since the last tick or not. If not, the socket is let go
    /// of: there is nothing left in it, and the others have what comes.
    fn on_tick(&mut self, came: bool) {
        self.looks = 0;
        if !came {
            self.socket = None;
        }
    }
}

impl In {
    /// One that reads up to `slots` datagrams, or batches of them, at once.
    pub(crate) fn new(line: Arc<Line>, slots: usize) -> Self {
        Self {
            line,
            sockets: None,
            previous: None,
            first: 0,
            #[cfg(target_os = "linux")]
            beside: Beside::default(),
            inbox: Inbox::new(slots),
            packets: Vec::new(),
            peer: None,
            source: None,
            // The first look is at once: a persistent keepalive begins the
            // first handshake.
            tick: Box::pin(sleep_until(Instant::now())),
            pause: None,
            quiet: 0,
        }
    }

    /// Reads the line's sockets, if they are others than before.
    fn follow(&mut self) {
        let sockets = self.line.carrier.sockets();
        let same = match (&sockets, &self.sockets) {
            (Some(new), Some(old)) => Arc::ptr_eq(new, old),
            (new, old) => new.is_none() == old.is_none(),
        };
        if !same {
            let old = std::mem::replace(&mut self.sockets, sockets);
            self.previous = old.map(|old| (old, Instant::now() + DRAIN));
            self.pause = None;
            #[cfg(target_os = "linux")]
            {
                self.beside = Beside::default();
            }
        }
    }

    /// Whether what was read came from one peer alone, and is as much as is
    /// read at once: from where.
    #[cfg(target_os = "linux")]
    fn much_from(&mut self) -> Option<SocketAddr> {
        if !self.inbox.is_full() {
            return None;
        }
        let (came, _) = self.inbox.came();
        let from = came.first()?.from;
        let alone = came.iter().all(|came| came.from == from);
        // Nobody but a peer sends what can be opened.
        (alone && self.packets.len() >= came.len()).then_some(from)
    }

    /// Leaves the sockets alone for a while after `error`, unless that is
    /// about a single datagram: what is wrong with them may last.
    fn failed(&mut self, error: &std::io::Error) {
        if !xray_transport::concerns_one_datagram(error) {
            self.pause = Some(Instant::now() + RETRY);
        }
    }

    /// Opens what came. The packets among it are where the messages were.
    fn open(&mut self) {
        self.packets.clear();
        self.quiet = 0;
        let line = &*self.line;
        // The messages of one peer are opened under one hold of its session.
        let mut held: Option<(usize, MutexGuard<'_, Session>)> = None;
        let mut opened = 0;
        let (came, memory) = self.inbox.came();
        for batch in came {
            let end = batch.at + batch.len;
            let mut next = batch.at;
            while next < end {
                let at = next;
                next = end.min(at + batch.size);
                let datagram = &mut memory[at..next];
                let Some(place) = line.message(datagram) else {
                    continue;
                };
                let message = &mut datagram[place.clone()];
                if message.first() != Some(&DATA) {
                    // This may need the session, and sends.
                    held = None;
                    line.handshake(message, batch.from);
                    continue;
                }
                if message.len() < HEADER + TAG {
                    continue;
                }
                let index = u32::from_le_bytes([message[4], message[5], message[6], message[7]]);
                let peer = match self.peer {
                    Some((known, peer)) if known == index => peer,
                    _ => {
                        let Some(peer) = line.who_knows(index) else {
                            continue;
                        };
                        self.peer = Some((index, peer));
                        peer
                    }
                };
                if opened >= HOLD || held.as_ref().is_none_or(|(held, _)| *held != peer) {
                    // One at a time: whoever holds two waits for another.
                    held = None;
                    opened = 0;
                }
                opened += message.len();
                let (_, session) =
                    held.get_or_insert_with(|| (peer, lock(&line.peers[peer].session)));
                let Ok(packet) = session.tunnel.open_in_place(message) else {
                    continue;
                };
                // It is the peer's, whatever address it is from.
                session.endpoint = batch.from;
                let Some(source) = address(&message[packet.clone()], false) else {
                    continue;
                };
                // A peer speaks for the addresses that are routed to it alone.
                if self.source != Some((source, peer)) {
                    if !line.routes.accepts_source(peer, source) {
                        continue;
                    }
                    self.source = Some((source, peer));
                }
                let start = at + place.start;
                self.packets.push(start + packet.start..start + packet.end);
            }
        }
    }

    fn on_tick(&mut self) {
        self.line.tick();
        #[cfg(target_os = "linux")]
        self.beside.on_tick(self.quiet == 0);
        let next = if self.quiet < QUIET { TICK } else { QUIET_TICK };
        self.tick.as_mut().reset(Instant::now() + next);
        if self
            .previous
            .as_ref()
            .is_some_and(|(_, until)| *until <= Instant::now())
        {
            self.previous = None;
        }
        self.quiet = self.quiet.saturating_add(1);
        if self.quiet == QUIET {
            self.inbox.rest();
            self.packets = Vec::new();
        }
    }
}

impl Source for In {
    async fn wait(&mut self) -> bool {
        loop {
            // Asked for before the look at what it tells of.
            let line = Arc::clone(&self.line);
            let look = line.look.notified();
            tokio::pin!(look);
            look.as_mut().enable();
            self.follow();
            let full = line.send_waiting();
            #[cfg(target_os = "linux")]
            let beside = &self.beside.socket;
            let Self {
                sockets,
                previous,
                first,
                inbox,
                tick,
                pause,
                ..
            } = self;
            // The new sockets first. What comes to the old ones passes the
            // same checks.
            let old = previous.as_ref().map(|(sockets, _)| sockets);
            let read = poll_fn(|cx| {
                for sockets in sockets.iter().chain(old) {
                    if let Poll::Ready(read) = sockets.poll_receive(cx, first, inbox) {
                        return Poll::Ready(read);
                    }
                }
                // After those that had its peer's datagrams before it.
                #[cfg(target_os = "linux")]
                if let Some(socket) = beside {
                    return socket.poll_receive(cx, inbox);
                }
                Poll::Pending
            });
            let pause = *pause;
            tokio::select! { biased;
                () = &mut look => {}
                () = tick.as_mut() => self.on_tick(),
                () = async {
                    match (&sockets, full) {
                        (Some(sockets), Some(to)) => sockets.writable(to).await,
                        _ => std::future::pending().await,
                    }
                } => {}
                () = async {
                    match pause {
                        Some(until) => sleep_until(until).await,
                        None => std::future::pending().await,
                    }
                } => self.pause = None,
                read = read, if pause.is_none() => match read {
                    Ok(()) => {
                        self.open();
                        #[cfg(target_os = "linux")]
                        if let Some(from) = self.much_from() {
                            self.beside.much_came(&self.line, self.sockets.as_ref(), from);
                        }
                        if !self.packets.is_empty() {
                            return true;
                        }
                    }
                    Err(error) => self.failed(&error),
                }
            }
        }
    }

    fn each(&mut self, mut take: impl FnMut(&[u8])) {
        let bytes = self.inbox.bytes();
        for packet in self.packets.drain(..) {
            take(&bytes[packet]);
        }
    }

    fn is_full(&self) -> bool {
        self.inbox.is_full()
    }
}

#[cfg(test)]
mod tests;
