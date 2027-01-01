//! Turns the packets a system sends into its tunnel into connections and
//! datagrams, and back.
//!
//! After `proxy/tun/stack.go` of Xray-core v26.12.22 (MPL-2.0).

use std::collections::hash_map::{Entry, HashMap, RandomState};
use std::future::{poll_fn, Future};
use std::hash::BuildHasher;
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ghostlane_atomic64::AtomicU64;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::{Instant, Sleep};

use crate::device::{Device, Offload};
use crate::fragments::{self, Reassembly, WAIT};
use crate::packet::{
    checksum, finish, sum, u16_at, u32_at, IpHeader, Packet, ICMPV4, ICMPV6, IPV4_HEADER,
    IPV6_HEADER, TCP, TCP_HEADER, UDP, UDP_HEADER,
};
use crate::stream::Stream;
use crate::tcp::{Connection, Flow, Segment, ACK, FIN, FIRST_WINDOW, RST, SYN, TICK};
use crate::{Datagram, Traffic};

/// How many connections can wait for the answer to their SYN's answer: so
/// many, and no more than this part of all there can be, as an open one makes
/// room for a new one.
const OPENING: usize = 4096;
const OPENING_PART: usize = 4;
/// What a datagram takes besides its bytes, about.
const DATAGRAM: usize = 256;
/// How many packets are taken before the runtime looks at what else there is.
const TURN: usize = 64;
/// How many bytes are taken before the tasks they are for have a turn: what
/// they find is still near the processor, and its buffers are soon free.
pub(crate) const BULK: usize = 256 * 1024;
/// What a connection has on its way to its program when there are many.
const LEAST_FLIGHT: u32 = 128 * 1024;
/// How many buffers whose packets were kept are read into again.
const BUFFERS: usize = 16;
/// How long no packet is kept until these are given up.
const QUIET: Duration = Duration::from_millis(100);
/// The smallest packets a link is believed to take whatever is said about it.
const SMALLEST_MTU_V4: usize = crate::SMALLEST_MTU;
const SMALLEST_MTU_V6: usize = 1280;

pub(crate) struct Stack {
    device: Box<dyn Device>,
    mtu: usize,
    packet: usize,
    segments: bool,
    window: u32,
    flight: u32,
    flights: usize,
    /// What the connections together take before it is read, about, and how
    /// much of it there is.
    unread: usize,
    held: AtomicUsize,
    /// Of how many connections something waits to be read.
    unfinished: AtomicUsize,
    /// How many connections there can be at once.
    most: usize,
    connections: Mutex<HashMap<Flow, Arc<Connection>>>,
    /// How many there are.
    many: AtomicUsize,
    opening: AtomicUsize,
    /// How many segments have come: which of the connections was heard from
    /// last is told by it.
    segments_heard: AtomicU64,
    /// The connections that wait for something, looked at every tick.
    armed: Mutex<Vec<Arc<Connection>>>,
    ticking: Notify,
    /// Whether nobody reads the packets any more.
    closed: watch::Sender<bool>,
    streams: mpsc::UnboundedSender<Stream>,
    datagrams: mpsc::Sender<Datagram>,
    /// What the datagrams take that somebody has, and may take at most.
    carried: Arc<AtomicUsize>,
    carries: usize,
    fragments: Mutex<Reassembly>,
    /// Numbers the packets that leave in fragments, and makes the sequence
    /// numbers nobody can guess.
    identification: AtomicU32,
    secret: RandomState,
    clock: Instant,
    traffic: Arc<Traffic>,
    intake: Mutex<Intake>,
}

/// What the packets are read into.
struct Intake {
    buffer: BytesMut,
    used: Used,
}

impl Stack {
    pub(crate) fn new(
        device: Box<dyn Device>,
        options: &crate::Options,
        streams: mpsc::UnboundedSender<Stream>,
        datagrams: mpsc::Sender<Datagram>,
    ) -> Self {
        let secret = RandomState::new();
        let room = device.room();
        Self {
            segments: device.segments(),
            device,
            mtu: options.mtu,
            packet: options.packet.min(options.mtu),
            window: options.window,
            flight: options.flight,
            flights: options.flights,
            unread: options.unread,
            held: AtomicUsize::new(0),
            unfinished: AtomicUsize::new(0),
            most: options.connections,
            connections: Mutex::default(),
            many: AtomicUsize::new(0),
            opening: AtomicUsize::new(0),
            segments_heard: AtomicU64::new(0),
            armed: Mutex::default(),
            ticking: Notify::new(),
            closed: watch::Sender::new(false),
            streams,
            datagrams,
            carried: Arc::default(),
            carries: options.datagrams,
            fragments: Mutex::new(Reassembly::new(options.datagrams / 4)),
            identification: AtomicU32::new(secret.hash_one(0_u8) as u32),
            secret,
            clock: Instant::now(),
            traffic: Arc::default(),
            intake: Mutex::new(Intake {
                buffer: BytesMut::with_capacity(room),
                used: Used::new(room),
            }),
        }
    }

    pub(crate) fn traffic(&self) -> Arc<Traffic> {
        Arc::clone(&self.traffic)
    }

    /// Writes a packet to the device, as [`Device::write`] does.
    pub(crate) fn write(
        &self,
        headers: &[u8],
        payload: &[IoSlice<'_>],
        offload: Option<Offload>,
    ) -> io::Result<()> {
        self.device.write(headers, payload, offload)?;
        let size = payload
            .iter()
            .fold(headers.len(), |size, part| size + part.len());
        self.traffic
            .received
            .fetch_add(size as u64, Ordering::Relaxed);
        Ok(())
    }

    pub(crate) fn mtu(&self) -> usize {
        self.mtu
    }

    pub(crate) fn segments(&self) -> bool {
        self.segments
    }

    /// The largest packet that is written to a link of single packets.
    pub(crate) fn packet(&self) -> usize {
        self.packet
    }

    pub(crate) fn window(&self) -> u32 {
        self.window
    }

    /// What a connection takes before it is read at first, and at least.
    pub(crate) fn least_window(&self) -> u32 {
        self.window.min(FIRST_WINDOW.max(2 * self.mtu as u32))
    }

    /// The most a connection ever has on its way to its program.
    pub(crate) fn whole_flight(&self) -> u32 {
        self.flight
    }

    /// The most a connection has on its way to its program now: less the more
    /// of them there are, as all of it is held here.
    pub(crate) fn flight(&self) -> u32 {
        let part = self.flights / self.many.load(Ordering::Relaxed).max(1);
        u32::try_from(part).map_or(self.flight, |part| part.max(LEAST_FLIGHT).min(self.flight))
    }

    /// What of `window` a connection is given: all of it while there is room,
    /// and less for each the fewer of them are read. What is free is for all
    /// that something waits of, as they are told of it at the same time, and
    /// as long as little was read of a connection, for all there are.
    pub(crate) fn share(&self, window: u32) -> u32 {
        if self.full() {
            return window.min(self.mtu as u32);
        }
        let free = self
            .unread
            .saturating_sub(self.held.load(Ordering::Relaxed));
        let parts = if window > self.least_window() {
            self.unfinished.load(Ordering::Relaxed) + 1
        } else {
            self.many.load(Ordering::Relaxed)
        };
        // Two segments, so that it goes on.
        let share = (free / parts.max(2)).max(2 * self.mtu);
        u32::try_from(share).map_or(window, |share| share.min(window))
    }

    /// Of a connection `now` bytes wait to be read, and `before` did.
    pub(crate) fn waits(&self, before: usize, now: usize) {
        if now > before {
            self.held.fetch_add(now - before, Ordering::Relaxed);
        } else if now < before {
            self.held.fetch_sub(before - now, Ordering::Relaxed);
        }
        if before == 0 && now > 0 {
            self.unfinished.fetch_add(1, Ordering::Relaxed);
        } else if before > 0 && now == 0 {
            self.unfinished.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Whether as much waits to be read as may, but for a packet of each: twice
    /// what is given out, as all that were told of room can use it at once.
    pub(crate) fn full(&self) -> bool {
        self.held.load(Ordering::Relaxed) >= 2 * self.unread
    }

    fn connections(&self) -> MutexGuard<'_, HashMap<Flow, Arc<Connection>>> {
        self.connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.connections().len()
    }

    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.armed().len()
    }

    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.held.load(Ordering::Relaxed)
    }

    /// How many bytes wait for the rest of their fragments.
    #[cfg(test)]
    pub(crate) fn fragmented(&self) -> usize {
        self.fragments().bytes()
    }

    /// Takes the packets of the device until it is closed.
    pub(crate) async fn read(self: &Arc<Self>) -> io::Result<()> {
        let mut left = BULK;
        loop {
            for _ in 0..TURN {
                if left == 0 {
                    left = BULK;
                    give_way().await;
                }
                let size = poll_fn(|cx| {
                    let intake = &mut *self.intake();
                    let at = self.device.poll_read(cx, &mut intake.buffer);
                    if at.is_pending() {
                        intake.used.rest(cx);
                    }
                    at.map_ok(|at| self.take_in(intake, at))
                })
                .await?;
                left = left.saturating_sub(size);
            }
            tokio::task::yield_now().await;
        }
    }

    /// Takes the packets that are there already, for who waits for what one of
    /// them says: on Linux a system answers while it is written to. That is
    /// before whoever reads the packets is told of them and has its turn.
    pub(crate) fn look(self: &Arc<Self>) {
        // Else it is being read.
        let Ok(mut intake) = self.intake.try_lock() else {
            return;
        };
        let mut left = BULK;
        for _ in 0..TURN {
            let Some(at) = self.device.read_now(&mut intake.buffer) else {
                return;
            };
            left = left.saturating_sub(self.take_in(&mut intake, at));
            if left == 0 {
                return;
            }
        }
    }

    fn intake(&self) -> MutexGuard<'_, Intake> {
        self.intake.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the packet that lies at `at` in the buffer, and says how large it
    /// is.
    fn take_in(self: &Arc<Self>, intake: &mut Intake, at: Range<usize>) -> usize {
        let size = at.len();
        // Who has the buffer is the only one that counts these.
        for (count, more) in [(&self.traffic.packets, 1), (&self.traffic.sent, size)] {
            let so_far = count.load(Ordering::Relaxed);
            count.store(so_far + more as u64, Ordering::Relaxed);
        }
        self.input(&mut intake.buffer, at);
        // A packet has a buffer of its own: it may stay in it. What was kept
        // is no longer in this one. The one that came free last is the next to
        // be read into, as its memory is still near the processor.
        intake.buffer.clear();
        if intake.buffer.capacity() < intake.used.room {
            let full = std::mem::take(&mut intake.buffer);
            intake.buffer = intake.used.instead_of(full);
        }
        size
    }

    fn fragments(&self) -> MutexGuard<'_, Reassembly> {
        self.fragments
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Looks at the connections that wait for something, for as long as any
    /// does, and at the fragments whose others do not come.
    pub(crate) async fn tick(&self) {
        loop {
            let waiting = std::mem::take(&mut *self.armed());
            if waiting.is_empty() {
                let more = self.fragments().expire(self.clock.elapsed());
                tokio::select! {
                    () = self.ticking.notified() => {}
                    () = tokio::time::sleep(WAIT), if more => {}
                }
                tokio::time::sleep(TICK).await;
                continue;
            }
            for connection in waiting {
                connection.tick();
            }
            tokio::time::sleep(TICK).await;
        }
    }

    fn armed(&self) -> MutexGuard<'_, Vec<Arc<Connection>>> {
        self.armed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn arm(&self, connection: Arc<Connection>) {
        let mut armed = self.armed();
        if self.is_closed() {
            return;
        }
        armed.push(connection);
        if armed.len() == 1 {
            self.ticking.notify_one();
        }
    }

    /// Ends every connection, and the reading of packets.
    pub(crate) fn cut(&self) {
        self.closed.send_replace(true);
        let all: Vec<_> = self.connections().values().cloned().collect();
        for connection in all {
            connection.cut();
        }
        // Nobody looks at these any more. A connection has its stack, so one
        // that stayed here would keep both, and the interface.
        let waiting = std::mem::take(&mut *self.armed());
        drop(waiting);
    }

    fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    /// Waits until no packet is read any more.
    pub(crate) async fn closed(&self) {
        // The sender is this stack's own and outlives the wait.
        let _ = self.closed.subscribe().wait_for(|closed| *closed).await;
    }

    /// Takes the packet at `at` of `buffer`, out of which a connection may
    /// keep what it carries.
    pub(crate) fn input(self: &Arc<Self>, buffer: &mut BytesMut, at: Range<usize>) {
        let bytes = &buffer[at.clone()];
        let Some(packet) = Packet::parse(bytes) else {
            return;
        };
        if !sensible(packet.source) || !sensible(packet.destination) {
            return;
        }
        let payload = at.start + packet.payload().start..at.start + packet.payload().end;
        let Some(fragment) = packet.fragment else {
            self.whole(&packet, buffer, payload);
            return;
        };
        let whole = {
            let mut fragments = self.fragments();
            let none = fragments.is_empty();
            let whole = fragments.add(&packet, fragment, &buffer[payload], self.clock.elapsed());
            if none && !fragments.is_empty() {
                self.ticking.notify_one();
            }
            whole
        };
        // It may be of two packets with one number, its checksum tells.
        if let Some(mut whole) = whole.filter(|whole| packet.verified(whole)) {
            let all = 0..whole.len();
            self.whole(&packet, &mut whole, all);
        }
    }

    fn whole(self: &Arc<Self>, packet: &Packet, buffer: &mut BytesMut, at: Range<usize>) {
        match packet.protocol {
            TCP => self.segment(packet, buffer, at),
            UDP => self.datagram(packet, &buffer[at]),
            ICMPV4 | ICMPV6 => self.message(packet, &mut buffer[at]),
            _ => {}
        }
    }

    fn segment(self: &Arc<Self>, packet: &Packet, buffer: &mut BytesMut, at: Range<usize>) {
        let Some(segment) = Segment::parse(buffer, at.clone()) else {
            return;
        };
        let flow = Flow {
            theirs: SocketAddr::new(packet.source, u16_at(buffer, at.start)),
            ours: SocketAddr::new(packet.destination, u16_at(buffer, at.start + 2)),
        };
        let known = self.connections().get(&flow).cloned();
        let now = self.segments_heard.fetch_add(1, Ordering::Relaxed);
        if let Some(connection) = known {
            connection.heard.store(now, Ordering::Relaxed);
            if connection.input(&segment, buffer) {
                return;
            }
        }
        if segment.flags & (SYN | ACK | RST) != SYN || self.streams.is_closed() {
            if segment.flags & RST == 0 {
                self.refuse(flow, &segment);
            }
            return;
        }
        if self.opening.load(Ordering::Relaxed) >= OPENING.min(self.most / OPENING_PART).max(1) {
            return;
        }
        let connection = Arc::new(Connection::answering(
            self,
            flow,
            &segment,
            self.start(&flow),
        ));
        connection.heard.store(now, Ordering::Relaxed);
        self.make_room();
        {
            let mut connections = self.connections();
            if self.is_closed() {
                return;
            }
            connections.insert(flow, Arc::clone(&connection));
            self.many.store(connections.len(), Ordering::Relaxed);
        }
        self.opening.fetch_add(1, Ordering::Relaxed);
        connection.begin();
    }

    /// Where there are as many connections as there may be, ends the one that
    /// was not heard from for the longest time.
    fn make_room(&self) {
        let quiet = {
            let connections = self.connections();
            if connections.len() < self.most {
                return;
            }
            let heard = |one: &&Arc<Connection>| one.heard.load(Ordering::Relaxed);
            connections.values().min_by_key(heard).cloned()
        };
        if let Some(connection) = quiet {
            connection.cut();
        }
    }

    /// Where the sequence numbers of a connection start: no two connections
    /// of the same addresses soon after one another start alike, and nobody
    /// can guess it (RFC 6528).
    fn start(&self, flow: &Flow) -> u32 {
        let clock = (self.clock.elapsed().as_micros() / 4) as u32;
        clock.wrapping_add(self.secret.hash_one(flow) as u32)
    }

    /// Opens a connection to `to` from the address `from`.
    pub(crate) async fn connect(
        self: &Arc<Self>,
        from: IpAddr,
        to: SocketAddr,
    ) -> io::Result<Stream> {
        let first = self.secret.hash_one((self.clock.elapsed(), to)) as u16;
        let connection = {
            self.make_room();
            let mut connections = self.connections();
            if self.is_closed() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let mut ports =
                (0..1_u16 << 15).map(|next| (1 << 15) | (first.wrapping_add(next) & 0x7fff));
            let Some(flow) = ports.find_map(|port| {
                let flow = Flow {
                    theirs: to,
                    ours: SocketAddr::new(from, port),
                };
                (!connections.contains_key(&flow)).then_some(flow)
            }) else {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            };
            let connection = Arc::new(Connection::opening(self, flow, self.start(&flow)));
            connections.insert(flow, Arc::clone(&connection));
            self.many.store(connections.len(), Ordering::Relaxed);
            connection
        };
        self.opening.fetch_add(1, Ordering::Relaxed);
        connection.begin();
        // Dropped while it waits, it ends the connection.
        let stream = Stream(connection);
        poll_fn(|cx| stream.0.poll_opened(cx)).await?;
        Ok(stream)
    }

    /// A connection waits no longer for its answer.
    pub(crate) fn opened(&self) {
        self.opening.fetch_sub(1, Ordering::Relaxed);
    }

    /// Hands a connection that they opened to whoever takes them. It is
    /// closed when nobody does.
    pub(crate) fn arrived(&self, connection: &Arc<Connection>) {
        let _ = self.streams.send(Stream(Arc::clone(connection)));
    }

    /// Forgets a connection that is gone.
    pub(crate) fn forget(&self, connection: &Connection, open: bool) {
        if !open {
            self.opened();
        }
        let mut connections = self.connections();
        if let Entry::Occupied(entry) = connections.entry(connection.flow) {
            if std::ptr::eq(Arc::as_ptr(entry.get()), connection) {
                entry.remove();
            }
        }
        self.many.store(connections.len(), Ordering::Relaxed);
    }

    /// Answers a segment of a connection nobody knows with a reset.
    pub(crate) fn refuse(&self, flow: Flow, segment: &Segment) {
        let header = IpHeader::new(TCP, flow.ours.ip(), flow.theirs.ip());
        let mut out = [0; IPV6_HEADER + TCP_HEADER];
        let ip = header.write(&mut out, TCP_HEADER);
        let tcp = &mut out[ip..ip + TCP_HEADER];
        tcp[..2].copy_from_slice(&flow.ours.port().to_be_bytes());
        tcp[2..4].copy_from_slice(&flow.theirs.port().to_be_bytes());
        tcp[12] = ((TCP_HEADER / 4) as u8) << 4;
        if segment.flags & ACK != 0 {
            tcp[4..8].copy_from_slice(&segment.ack.to_be_bytes());
            tcp[13] = RST;
        } else {
            let end = u32::from(segment.flags & (SYN | FIN) != 0);
            let ack = segment.seq.wrapping_add(segment.payload.len() as u32 + end);
            tcp[8..12].copy_from_slice(&ack.to_be_bytes());
            tcp[13] = RST | ACK;
        }
        let check = checksum(sum(tcp, header.pseudo(TCP_HEADER)));
        tcp[16..18].copy_from_slice(&check.to_ne_bytes());
        let _ = self.write(&out[..ip + TCP_HEADER], &[], None);
    }

    fn datagram(&self, packet: &Packet, bytes: &[u8]) {
        if bytes.len() < UDP_HEADER {
            return;
        }
        let size = usize::from(u16_at(bytes, 4));
        if size < UDP_HEADER || size > bytes.len() {
            return;
        }
        let Ok(place) = self.datagrams.try_reserve() else {
            return;
        };
        let Some(payload) = self.carried(&bytes[UDP_HEADER..size]) else {
            return;
        };
        place.send(Datagram {
            source: SocketAddr::new(packet.source, u16_at(bytes, 0)),
            destination: SocketAddr::new(packet.destination, u16_at(bytes, 2)),
            payload,
        });
    }

    /// A copy of what a datagram carries, counted for as long as somebody has
    /// it. `None` when it takes more than a part of what there is room for: a
    /// few large ones leave room for the small ones of others.
    fn carried(&self, bytes: &[u8]) -> Option<Bytes> {
        let size = bytes.len() + DATAGRAM;
        let carried = self.carried.load(Ordering::Relaxed);
        if size > self.carries.saturating_sub(carried) / 8 {
            return None;
        }
        self.carried.fetch_add(size, Ordering::Relaxed);
        Some(Bytes::from_owner(Carried {
            bytes: bytes.into(),
            all: Arc::clone(&self.carried),
        }))
    }

    /// Writes a datagram from one address to another, in fragments when it is
    /// larger than the MTU.
    pub(crate) fn send_datagram(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        let size = UDP_HEADER + payload.len();
        if source.is_ipv4() != destination.is_ipv4() || size > usize::from(u16::MAX) - IPV4_HEADER {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let header = IpHeader::new(UDP, source.ip(), destination.ip());
        let mut out = [0; IPV6_HEADER + UDP_HEADER];
        let ip = header.size();
        let udp = &mut out[ip..ip + UDP_HEADER];
        udp[..2].copy_from_slice(&source.port().to_be_bytes());
        udp[2..4].copy_from_slice(&destination.port().to_be_bytes());
        udp[4..6].copy_from_slice(&(size as u16).to_be_bytes());
        let check = match checksum(sum(payload, sum(udp, header.pseudo(size)))) {
            0 => u16::MAX, // Zero stands for none.
            check => check,
        };
        udp[6..].copy_from_slice(&check.to_ne_bytes());
        self.send(&header, &mut out[..ip + UDP_HEADER], payload)
    }

    /// Writes the packet that is `headers`, whose first is still to be
    /// written, and `payload`.
    fn send(&self, header: &IpHeader, headers: &mut [u8], payload: &[u8]) -> io::Result<()> {
        let size = headers.len() + payload.len();
        let ip = header.write(headers, size - header.size());
        let id = self.identification.fetch_add(1, Ordering::Relaxed);
        if header.is_v4() {
            // A link on the way may split it as well.
            headers[4..6].copy_from_slice(&(id as u16).to_be_bytes());
            finish(&mut headers[..ip], size - ip);
        }
        if size <= self.mtu {
            return self.write(headers, &[IoSlice::new(payload)], None);
        }
        fragments::split(
            &headers[..ip],
            &headers[ip..],
            payload,
            id,
            self.mtu,
            |head, part| self.write(head, &[IoSlice::new(part)], None),
        )
    }

    /// Answers a question whether the destination is there as that would, and
    /// takes the word that a packet of a connection did not get through.
    fn message(&self, packet: &Packet, bytes: &mut [u8]) {
        if bytes.len() < 8 {
            return;
        }
        let v4 = packet.protocol == ICMPV4;
        match (v4, bytes[0], bytes[1]) {
            (true, 3, 4) => {
                let mtu = usize::from(u16_at(bytes, 6)).max(SMALLEST_MTU_V4);
                self.undelivered(&bytes[8..], Some(mtu));
            }
            (false, 2, _) => {
                let mtu = (u32_at(bytes, 4) as usize).max(SMALLEST_MTU_V6);
                self.undelivered(&bytes[8..], Some(mtu));
            }
            (true, 3, _) | (false, 1, _) => self.undelivered(&bytes[8..], None),
            (true, 8, 0) | (false, 128, 0) => {
                let header = IpHeader::new(packet.protocol, packet.destination, packet.source);
                bytes[0] = if v4 { 0 } else { 129 };
                bytes[2..4].fill(0);
                let pseudo = if v4 { 0 } else { header.pseudo(bytes.len()) };
                let check = checksum(sum(bytes, pseudo));
                bytes[2..4].copy_from_slice(&check.to_ne_bytes());
                let mut out = [0; IPV6_HEADER];
                let _ = self.send(&header, &mut out[..header.size()], bytes);
            }
            _ => {}
        }
    }

    /// Takes the start of a packet that was sent from here and did not get to
    /// where it goes: it did not fit a link that takes `mtu` bytes, or there
    /// is no way at all.
    fn undelivered(&self, bytes: &[u8], mtu: Option<usize>) {
        let (protocol, ours, theirs, start): (u8, IpAddr, IpAddr, usize) = match bytes.first() {
            Some(first) if first >> 4 == 4 && bytes.len() >= IPV4_HEADER => {
                let address = |at: usize| <[u8; 4]>::try_from(&bytes[at..at + 4]).map(IpAddr::from);
                let (Ok(ours), Ok(theirs)) = (address(12), address(16)) else {
                    return;
                };
                (bytes[9], ours, theirs, usize::from(first & 0xf) * 4)
            }
            Some(first) if first >> 4 == 6 && bytes.len() >= IPV6_HEADER => {
                let address =
                    |at: usize| <[u8; 16]>::try_from(&bytes[at..at + 16]).map(IpAddr::from);
                let (Ok(ours), Ok(theirs)) = (address(8), address(24)) else {
                    return;
                };
                (bytes[6], ours, theirs, IPV6_HEADER)
            }
            _ => return,
        };
        // Of the segment there are the ports and the sequence number at least.
        let Some(tcp) = bytes.get(start..start + 8).filter(|_| protocol == TCP) else {
            return;
        };
        let flow = Flow {
            theirs: SocketAddr::new(theirs, u16_at(tcp, 2)),
            ours: SocketAddr::new(ours, u16_at(tcp, 0)),
        };
        let Some(connection) = self.connections().get(&flow).cloned() else {
            return;
        };
        match mtu {
            Some(mtu) => connection.shrink(u32_at(tcp, 4), mtu),
            None => connection.unreachable(u32_at(tcp, 4)),
        }
    }
}

/// What a datagram carries, and what all take that somebody has.
struct Carried {
    bytes: Box<[u8]>,
    all: Arc<AtomicUsize>,
}

impl AsRef<[u8]> for Carried {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for Carried {
    fn drop(&mut self) {
        self.all
            .fetch_sub(self.bytes.len() + DATAGRAM, Ordering::Relaxed);
    }
}

/// The buffers that hold packets which were kept. They are read into again once
/// these are gone, and given up when no more are kept.
pub(crate) struct Used {
    room: usize,
    buffers: Vec<BytesMut>,
    /// Whether a packet was kept since the last look.
    lately: bool,
    look: Option<Pin<Box<Sleep>>>,
}

impl Used {
    pub(crate) fn new(room: usize) -> Self {
        Self {
            room,
            buffers: Vec::new(),
            lately: false,
            look: None,
        }
    }

    /// Keeps `full`, and answers with one to read into.
    pub(crate) fn instead_of(&mut self, full: BytesMut) -> BytesMut {
        let free = self
            .buffers
            .iter_mut()
            .rposition(|old| old.try_reclaim(self.room));
        let next = match free {
            Some(free) => self.buffers.remove(free),
            None => BytesMut::with_capacity(self.room),
        };
        if self.buffers.len() == BUFFERS {
            self.buffers.remove(0);
        }
        self.buffers.push(full);
        self.lately = true;
        next
    }

    /// For as long as there is nothing to read: gives all of them up once
    /// nothing was kept from one look to the next.
    pub(crate) fn rest(&mut self, cx: &mut Context<'_>) {
        while !self.buffers.is_empty() {
            let look = self
                .look
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(QUIET)));
            if look.as_mut().poll(cx).is_pending() {
                return;
            }
            look.as_mut().reset(Instant::now() + QUIET);
            if !std::mem::take(&mut self.lately) {
                self.buffers = Vec::new();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.buffers.len()
    }
}

/// Lets the tasks that can run do so before this one goes on.
async fn give_way() {
    let mut gave = false;
    poll_fn(|cx| {
        if std::mem::replace(&mut gave, true) {
            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// Whether a packet can come from or go to an address: not one that stands
/// for many at once or for this machine itself.
fn sensible(address: IpAddr) -> bool {
    let odd = match address {
        IpAddr::V4(address) => address.is_broadcast(),
        // Would be dialed as the IPv4 address it stands for.
        IpAddr::V6(address) => address.to_ipv4_mapped().is_some(),
    };
    !(odd || address.is_loopback() || address.is_multicast() || address.is_unspecified())
}
