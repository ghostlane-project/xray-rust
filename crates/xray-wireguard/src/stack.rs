//! The TCP and UDP of a tunnel that carries IP packets.
//!
//! A packet that comes finds its flow by its addresses, and only flows that
//! have something to do are looked at, however many are open. An application
//! that writes sends what may go at once, on its own thread; the stack's task
//! takes what comes and keeps the time. Whoever finds the way out in use
//! leaves its flow in the queue, and who uses it goes on with that.

mod bbr;
mod later;
mod memory;
mod packet;
mod sent;
mod tcp;

use crate::client::{Error, Stop, UdpSendOutcome, IP_PACKET_QUEUE, PACKET_QUEUE};
use crate::line::Out;
use crate::FlowLimits;
use bytes::{Bytes, BytesMut};
use ghostlane_atomic64::AtomicU64;
use memory::{Holding, Memory};
use packet::{Content, Ends, Header, Segment, Written};
use sent::Time;
use std::{
    collections::{hash_map::Entry, BTreeMap, HashMap, VecDeque},
    future::Future,
    hash::{Hash, Hasher},
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    task::{ready, Context, Poll},
    time::Duration,
};
use tcp::{Common, Connection, End, Nearby, Outlet, NEVER};
use tokio::{
    io::ReadBuf,
    sync::{mpsc, Notify, OwnedSemaphorePermit},
    task::coop,
    time::Instant,
};

/// Packets one flow sends before another has its turn.
const TURN: usize = 64;
/// Segments for nobody that wait to be refused.
const REFUSALS: usize = 64;
/// How often the stack looks whether memory nobody uses can go.
const REVIEW: Duration = Duration::from_secs(5);
/// Datagrams one flow keeps for its application, by what they hold; and what
/// each is counted with besides its bytes.
const DATAGRAMS: usize = 256 * 1024;
const AROUND_DATAGRAM: usize = 64;
/// The time at which the stack begins, so that what lies before is a time
/// too.
const BEGINNING: Time = 1_000_000;

/// The ports flows leave from. A new one is chosen a little after the last,
/// so that it is long before the same is used again.
const FIRST_PORT: u16 = 32_768;
const PORT_STEP: u16 = 8;

/// Where a stack's packets come from.
pub(crate) trait Source: Send + 'static {
    /// Waits until some have come; `false` if no more will. A wait that is
    /// given up loses none.
    fn wait(&mut self) -> impl Future<Output = bool> + Send;

    /// Hands over those that came. The ones of one flow are acknowledged
    /// together.
    fn each(&mut self, take: impl FnMut(&[u8]));

    /// Whether as many came as are read at once: there may be more.
    fn is_full(&self) -> bool;
}

/// Packets that come through a channel.
pub(crate) struct Packets {
    incoming: mpsc::Receiver<Bytes>,
    batch: Vec<Bytes>,
    /// The channel was full.
    full: bool,
}

impl Packets {
    pub(crate) fn new(incoming: mpsc::Receiver<Bytes>) -> Self {
        Self {
            incoming,
            batch: Vec::with_capacity(IP_PACKET_QUEUE),
            full: false,
        }
    }
}

impl Source for Packets {
    async fn wait(&mut self) -> bool {
        let count = self.incoming.recv_many(&mut self.batch, IP_PACKET_QUEUE);
        let count = count.await;
        self.full = count == IP_PACKET_QUEUE;
        count != 0
    }

    fn each(&mut self, mut take: impl FnMut(&[u8])) {
        for packet in self.batch.drain(..) {
            take(&packet);
        }
    }

    fn is_full(&self) -> bool {
        self.full
    }
}

/// Where the stack's packets go.
#[derive(Debug)]
pub(crate) enum Egress {
    /// To WireGuard's peers.
    Line(Box<Out>),
    /// Into a tunnel that takes them as they are.
    Tunnel(mpsc::Sender<Bytes>),
}

impl Egress {
    /// The windows for who is near the other end. Behind WireGuard is a
    /// kernel, which sends large segments with the cost of small ones; the end
    /// of another tunnel handles every packet by itself.
    fn windows(&self) -> Nearby {
        let (least, beside_small) = match self {
            Self::Line(_) => (
                xray_transport::lab_knob!("GL_WGFLOOR", 128) as u64 * 1024,
                xray_transport::lab_knob!("GL_WGGUEST", 16) as u64 * 1024,
            ),
            Self::Tunnel(_) => (
                xray_transport::lab_knob!("GL_MQFLOOR", 24) as u64 * 1024,
                xray_transport::lab_knob!("GL_MQGUEST", 4) as u64 * 1024,
            ),
        };
        Nearby {
            least,
            beside_small,
        }
    }

    fn room(&self) -> usize {
        match self {
            Self::Line(out) => out.room(),
            Self::Tunnel(packets) => packets.capacity(),
        }
    }

    fn is_closed(&self) -> bool {
        match self {
            Self::Line(out) => out.is_closed(),
            Self::Tunnel(packets) => packets.is_closed(),
        }
    }

    fn send(&mut self, size: usize, write: impl FnOnce(&mut [u8])) {
        match self {
            Self::Line(out) => out.packet(size, write),
            Self::Tunnel(packets) => {
                let mut bytes = BytesMut::zeroed(size);
                write(&mut bytes);
                // The room was asked for, and nobody else sends.
                let _ = packets.try_send(bytes.freeze());
            }
        }
    }

    /// Has everything leave that was sent. Whether it has.
    fn flush(&mut self) -> bool {
        match self {
            Self::Line(out) => out.flush(),
            Self::Tunnel(_) => true,
        }
    }

    /// Waits until there is room, or nobody takes the packets any more.
    fn wait(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        match self {
            Self::Line(out) => out.wait(),
            Self::Tunnel(packets) => {
                let packets = packets.clone();
                Box::pin(async move {
                    let _ = packets.reserve().await;
                })
            }
        }
    }

    /// Gives memory back that was not used since this was asked last. Whether
    /// there is any left.
    fn rest(&mut self) -> bool {
        match self {
            Self::Line(out) => out.rest(),
            Self::Tunnel(_) => false,
        }
    }
}

/// One flow's turn at the way out.
struct Turn<'a> {
    egress: &'a mut Egress,
    left: usize,
}

impl Outlet for Turn<'_> {
    fn room(&self) -> usize {
        self.left.min(self.egress.room())
    }

    fn packet(&mut self, size: usize, write: impl FnOnce(&mut [u8])) {
        self.left = self.left.saturating_sub(1);
        self.egress.send(size, write);
    }
}

/// What tells the flows of a stack apart. Their local addresses are of the
/// remote one's family, and there is one of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    remote: SocketAddr,
    port: u16,
}

impl Hash for Key {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut bytes = [0; 20];
        match self.remote.ip() {
            IpAddr::V4(ip) => bytes[..4].copy_from_slice(&ip.octets()),
            IpAddr::V6(ip) => bytes[..16].copy_from_slice(&ip.octets()),
        }
        bytes[16..18].copy_from_slice(&self.remote.port().to_ne_bytes());
        bytes[18..].copy_from_slice(&self.port.to_ne_bytes());
        state.write(&bytes);
    }
}

#[derive(Debug)]
struct TcpFlow {
    key: Key,
    state: Mutex<TcpState>,
}

#[derive(Debug)]
struct TcpState {
    connection: Connection,
    /// Waits for its turn to send.
    queued: bool,
    /// Something came for it in this batch.
    touched: bool,
    /// When the stack looks at it next.
    armed: Time,
    place: Option<OwnedSemaphorePermit>,
}

impl TcpFlow {
    fn lock(&self) -> MutexGuard<'_, TcpState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
struct UdpFlow {
    key: Key,
    ends: Ends,
    state: Mutex<UdpState>,
    came: Notify,
}

#[derive(Debug)]
struct UdpState {
    /// What came, and what that is counted as.
    received: VecDeque<Bytes>,
    holds: Holding,
    /// What there was no room to send.
    waiting: VecDeque<Bytes>,
    queued: bool,
    over: bool,
    place: Option<OwnedSemaphorePermit>,
}

/// What a datagram is counted as.
fn counted(payload: &Bytes) -> usize {
    payload.len() + AROUND_DATAGRAM
}

impl UdpFlow {
    fn lock(&self) -> MutexGuard<'_, UdpState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn end(&self) {
        let mut state = self.lock();
        while let Some(payload) = state.received.pop_front() {
            state.holds.give(counted(&payload));
        }
        state.waiting.clear();
        state.over = true;
        state.place = None;
        drop(state);
        self.came.notify_waiters();
        self.came.notify_one();
    }
}

/// What has something to send.
#[derive(Debug)]
enum Speaker {
    Tcp(Arc<TcpFlow>),
    Udp(Arc<UdpFlow>),
    /// Tells who sent a segment to nobody that there is nobody.
    Refusal(Box<(Ends, Header)>),
}

#[derive(Debug, Default)]
struct Queue {
    speakers: VecDeque<Speaker>,
    refusals: usize,
}

#[derive(Debug, Default)]
struct Table {
    tcp: HashMap<Key, Arc<TcpFlow>>,
    udp: HashMap<Key, Arc<UdpFlow>>,
    port: u16,
}

/// When something is to be done, and for whom: one for each flow that waits
/// for a time at most, by its address, and none for the look at the memory.
type Alarms = BTreeMap<(Time, usize), Option<Arc<TcpFlow>>>;

#[derive(Debug)]
pub(crate) struct Stack {
    began: Instant,
    addresses: Vec<IpAddr>,
    common: Common,
    /// Somebody looks at the spare memory when its time comes.
    reviewed: AtomicBool,
    /// The way out may hold some.
    sent: AtomicBool,
    table: Mutex<Table>,
    queue: Mutex<Queue>,
    egress: Mutex<Option<Egress>>,
    alarms: Mutex<Alarms>,
    /// When the stack's task wakes by itself.
    sleeps_until: AtomicU64,
    /// The way out is full, and the stack's task waits until it is not.
    blocked: AtomicBool,
    /// Something the stack's task has to look at.
    look: Notify,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Stack {
    pub(crate) fn new(
        addresses: &[IpAddr],
        mtu: u16,
        limits: FlowLimits,
        egress: Egress,
    ) -> Arc<Self> {
        Arc::new(Self {
            began: Instant::now(),
            addresses: addresses.to_vec(),
            common: Common {
                mtu: usize::from(mtu),
                window: limits.window() as u64,
                memory: Memory::new(limits.memory()),
                behind: AtomicBool::new(false),
                nearby: AtomicBool::new(false),
                windows: egress.windows(),
                small_until: AtomicU64::new(0),
            },
            reviewed: AtomicBool::new(false),
            sent: AtomicBool::new(false),
            table: Mutex::new(Table {
                port: rand::random::<u16>() | FIRST_PORT,
                ..Table::default()
            }),
            queue: Mutex::default(),
            egress: Mutex::new(Some(egress)),
            alarms: Mutex::default(),
            sleeps_until: AtomicU64::new(NEVER),
            blocked: AtomicBool::new(false),
            look: Notify::new(),
        })
    }

    fn now(&self) -> Time {
        BEGINNING + self.began.elapsed().as_micros() as Time
    }

    fn instant(&self, time: Time) -> Instant {
        self.began + Duration::from_micros(time.saturating_sub(BEGINNING))
    }

    // ------------------------------------------------------------ the flows

    /// Begins a connection to `remote`; it is open once
    /// [`Tcp::poll_open`] says so.
    pub(crate) fn connect(
        self: &Arc<Self>,
        local: IpAddr,
        remote: SocketAddr,
        place: OwnedSemaphorePermit,
    ) -> Result<Tcp, Error> {
        let mut table = lock(&self.table);
        let port = table
            .free_port(|table, port| table.tcp.contains_key(&Key { remote, port }))
            .ok_or(Error::Busy)?;
        Ok(self.connect_from(table, SocketAddr::new(local, port), remote, place))
    }

    fn connect_from(
        self: &Arc<Self>,
        mut table: MutexGuard<'_, Table>,
        local: SocketAddr,
        remote: SocketAddr,
        place: OwnedSemaphorePermit,
    ) -> Tcp {
        let key = Key {
            remote,
            port: local.port(),
        };
        let flow = Arc::new(TcpFlow {
            key,
            state: Mutex::new(TcpState {
                connection: Connection::new(Ends::new(local, remote), &self.common),
                queued: false,
                touched: false,
                armed: NEVER,
                place: Some(place),
            }),
        });
        table.tcp.insert(key, Arc::clone(&flow));
        drop(table);
        let tcp = Tcp {
            flow,
            stack: Arc::clone(self),
        };
        self.after(&tcp.flow, tcp.flow.lock());
        self.pump();
        tcp
    }

    pub(crate) fn open_udp(
        self: &Arc<Self>,
        local: IpAddr,
        remote: SocketAddr,
        place: OwnedSemaphorePermit,
    ) -> Result<Udp, Error> {
        let mut table = lock(&self.table);
        let port = table
            .free_port(|table, port| table.udp.contains_key(&Key { remote, port }))
            .ok_or(Error::Busy)?;
        let key = Key { remote, port };
        let flow = Arc::new(UdpFlow {
            key,
            ends: Ends::new(SocketAddr::new(local, port), remote),
            state: Mutex::new(UdpState {
                received: VecDeque::new(),
                holds: Holding::of(&self.common.memory),
                waiting: VecDeque::new(),
                queued: false,
                over: false,
                place: Some(place),
            }),
            came: Notify::new(),
        });
        table.udp.insert(key, Arc::clone(&flow));
        Ok(Udp {
            flow,
            stack: Arc::clone(self),
        })
    }

    /// Does what follows a change of `flow`: it waits for its turn if it has
    /// something to say, the time it waits for is kept, and who waits for it
    /// is woken.
    fn after(&self, flow: &Arc<TcpFlow>, mut state: MutexGuard<'_, TcpState>) {
        state.touched = false;
        let connection = &mut state.connection;
        let wakers = connection.wakers(&self.common);
        let (speaks, gone, over) = (
            connection.speaks(),
            connection.gone(),
            connection.over().is_some(),
        );
        self.keep_time(flow, &mut state);
        // A connection that is over gives its place to the next.
        let place = state.place.take_if(|_| over);
        let queue = speaks && !state.queued;
        state.queued |= speaks;
        drop(state);
        if queue {
            lock(&self.queue)
                .speakers
                .push_back(Speaker::Tcp(Arc::clone(flow)));
        }
        if gone {
            self.forget(flow);
        }
        drop(place);
        for waker in wakers.into_iter().flatten() {
            waker.wake();
        }
    }

    fn forget(&self, flow: &Arc<TcpFlow>) {
        if let Entry::Occupied(entry) = lock(&self.table).tcp.entry(flow.key) {
            if Arc::ptr_eq(entry.get(), flow) {
                entry.remove();
            }
        }
    }

    /// Has the stack look at the flow when its time comes. When that moves
    /// away the stack finds out when it looks.
    fn keep_time(&self, flow: &Arc<TcpFlow>, state: &mut TcpState) {
        let due = state.connection.due();
        let over = state.connection.over().is_some();
        if due >= state.armed && !(over && state.armed != NEVER) {
            return;
        }
        let id = Arc::as_ptr(flow) as usize;
        let mut alarms = lock(&self.alarms);
        if state.armed != NEVER {
            alarms.remove(&(state.armed, id));
        }
        if due != NEVER {
            alarms.insert((due, id), Some(Arc::clone(flow)));
        }
        drop(alarms);
        state.armed = due;
        self.wake_before(due);
    }

    /// Has the stack's task wake at `time` if it would not.
    fn wake_before(&self, time: Time) {
        if time < self.sleeps_until.load(Ordering::SeqCst) {
            self.look.notify_one();
        }
    }

    /// Lets go of memory kept for the next flow when there is none for a
    /// while.
    fn review_later(&self) {
        let any = self.sent.load(Ordering::Relaxed) || !self.common.memory.spare.is_empty();
        if any && !self.reviewed.swap(true, Ordering::Relaxed) {
            let at = self.now() + REVIEW.as_micros() as Time;
            lock(&self.alarms).insert((at, 0), None);
            self.wake_before(at);
        }
    }

    /// Does what is due. When to do that again.
    fn expire(&self) -> Time {
        loop {
            let now = self.now();
            let mut alarms = lock(&self.alarms);
            let Some(first) = alarms.first_entry() else {
                return NEVER;
            };
            let (at, _) = *first.key();
            if at > now {
                return at;
            }
            let flow = first.remove();
            drop(alarms);
            let Some(flow) = flow else {
                self.reviewed.store(false, Ordering::Relaxed);
                self.common.memory.spare.review();
                // Whoever is sending uses it.
                if let Ok(mut egress) = self.egress.try_lock() {
                    let left = egress.as_mut().is_some_and(Egress::rest);
                    self.sent.store(left, Ordering::Relaxed);
                }
                self.review_later();
                continue;
            };
            let mut state = flow.lock();
            if state.armed != at {
                // It has got another alarm meanwhile.
                continue;
            }
            state.armed = NEVER;
            state.connection.expire(now);
            self.after(&flow, state);
        }
    }

    // ---------------------------------------------------------- the way out

    /// Sends what the flows in the queue have to say, in turn, as long as
    /// there is room.
    fn pump(&self) {
        while !self.blocked.load(Ordering::SeqCst) && !lock(&self.queue).speakers.is_empty() {
            let mut egress = match self.egress.try_lock() {
                Ok(egress) => egress,
                Err(std::sync::TryLockError::Poisoned(egress)) => egress.into_inner(),
                // Whoever has it looks at the queue once more after that.
                Err(std::sync::TryLockError::WouldBlock) => return,
            };
            let Some(egress) = &mut *egress else {
                return;
            };
            self.speak(egress);
        }
    }

    /// Goes on after a wait for room.
    fn go_on(&self) {
        self.blocked.store(false, Ordering::SeqCst);
        if let Some(egress) = &mut *lock(&self.egress) {
            self.speak(egress);
        }
    }

    fn speak(&self, egress: &mut Egress) {
        self.sent.store(true, Ordering::Relaxed);
        loop {
            self.speak_in_turn(egress);
            // What was said goes when nobody has more to say, or when there
            // is no room for it.
            let gone = egress.flush();
            let more = !lock(&self.queue).speakers.is_empty();
            if !gone || (more && egress.room() == 0) {
                self.blocked.store(true, Ordering::SeqCst);
                self.look.notify_one();
                return;
            }
            if !more {
                return;
            }
        }
    }

    fn speak_in_turn(&self, egress: &mut Egress) {
        while egress.room() != 0 {
            let Some(speaker) = ({
                let mut queue = lock(&self.queue);
                let speaker = queue.speakers.pop_front();
                queue.refusals -= usize::from(matches!(speaker, Some(Speaker::Refusal(_))));
                speaker
            }) else {
                return;
            };
            match speaker {
                Speaker::Tcp(flow) => self.speak_tcp(flow, egress),
                Speaker::Udp(flow) => {
                    let mut state = flow.lock();
                    while egress.room() != 0 {
                        let Some(payload) = state.waiting.pop_front() else {
                            break;
                        };
                        egress.send(flow.ends.datagram_size(payload.len()), |bytes| {
                            flow.ends.write_datagram(bytes, &payload);
                        });
                    }
                    state.queued = !state.waiting.is_empty();
                    let queued = state.queued;
                    drop(state);
                    if queued {
                        lock(&self.queue).speakers.push_back(Speaker::Udp(flow));
                    }
                }
                Speaker::Refusal(refusal) => {
                    let (ends, header) = *refusal;
                    let size = ends.network_header() + packet::TCP_HEADER;
                    egress.send(size, |bytes| {
                        ends.write_segment(bytes, header, &Written::NONE, |_| {});
                    });
                }
            }
        }
    }

    fn speak_tcp(&self, flow: Arc<TcpFlow>, egress: &mut Egress) {
        let mut state = flow.lock();
        let now = self.now();
        let mut turn = Turn { egress, left: TURN };
        let more = state.connection.send(now, &self.common, &mut turn);
        state.queued = more;
        self.keep_time(&flow, &mut state);
        let gone = state.connection.gone();
        drop(state);
        if gone {
            self.forget(&flow);
        }
        if more {
            lock(&self.queue).speakers.push_back(Speaker::Tcp(flow));
        }
    }

    // ----------------------------------------------------------- the way in

    /// Takes what came: `touched` is a list to work with.
    fn take(&self, packets: &mut impl Source, touched: &mut Vec<Arc<TcpFlow>>) {
        let now = self.now();
        let mut last = None;
        packets.each(|packet| self.take_one(packet, now, &mut last, touched));
        drop(last);
        for flow in touched.drain(..) {
            self.after(&flow, flow.lock());
        }
    }

    fn take_one(
        &self,
        bytes: &[u8],
        now: Time,
        last: &mut Option<Arc<TcpFlow>>,
        touched: &mut Vec<Arc<TcpFlow>>,
    ) {
        let Some(packet) = packet::read(bytes) else {
            return;
        };
        if !self.addresses.contains(&packet.local.ip()) {
            return;
        }
        let key = Key {
            remote: packet.remote,
            port: packet.local.port(),
        };
        if let Content::Datagram(payload) = packet.content {
            let flow = lock(&self.table).udp.get(&key).cloned();
            if let Some(flow) = flow {
                self.take_datagram(&flow, payload);
            }
            return;
        }
        if last.as_ref().is_none_or(|flow| flow.key != key) {
            *last = lock(&self.table).tcp.get(&key).cloned();
        }
        let Some(flow) = last else {
            if let Content::Segment(segment) = &packet.content {
                self.refuse(Ends::new(packet.local, packet.remote), segment);
            }
            return;
        };
        let mut state = flow.lock();
        match packet.content {
            Content::Segment(segment) => {
                let before = state.connection.brought();
                if !state.connection.receive(&segment, now) {
                    self.refuse(Ends::new(packet.local, packet.remote), &segment);
                }
                if state.connection.brought() != before {
                    state.connection.asks_for_the_way(now, &self.common);
                }
            }
            Content::Undelivered(what) => state.connection.undelivered(what, now),
            Content::Datagram(_) => {}
        }
        if !std::mem::replace(&mut state.touched, true) {
            touched.push(Arc::clone(flow));
        }
    }

    fn take_datagram(&self, flow: &UdpFlow, payload: &[u8]) {
        let mut state = flow.lock();
        // An application that does not read loses datagrams, as it does
        // anywhere, and nobody else's.
        if state.over || state.holds.held() >= DATAGRAMS || !state.holds.has_room() {
            return;
        }
        let payload = Bytes::copy_from_slice(payload);
        state.holds.take(counted(&payload));
        state.received.push_back(payload);
        drop(state);
        flow.came.notify_one();
    }

    fn refuse(&self, ends: Ends, segment: &Segment<'_>) {
        if segment.has(packet::RST) {
            return;
        }
        let header = if segment.has(packet::ACK) {
            Header {
                sequence: segment.acknowledged,
                flags: packet::RST,
                ..Header::default()
            }
        } else {
            let length = segment.data.len() as u32
                + u32::from(segment.has(packet::SYN))
                + u32::from(segment.has(packet::FIN));
            Header {
                acknowledged: segment.sequence.wrapping_add(length),
                flags: packet::RST | packet::ACK,
                ..Header::default()
            }
        };
        let mut queue = lock(&self.queue);
        if queue.refusals < REFUSALS {
            queue.refusals += 1;
            queue
                .speakers
                .push_back(Speaker::Refusal(Box::new((ends, header))));
        }
    }

    // ------------------------------------------------------------- all flows

    /// The packets take another way from now on.
    pub(crate) fn way_changed(&self) {
        let now = self.now();
        self.common.nearby.store(false, Ordering::Relaxed);
        let flows: Vec<_> = lock(&self.table).tcp.values().cloned().collect();
        for flow in flows {
            let mut state = flow.lock();
            state.connection.way_changed(now);
            self.after(&flow, state);
        }
        // Whoever waited for room did so where it is not needed any more.
        self.go_on();
        self.look.notify_one();
    }

    /// Ends every flow. The remote end of a TCP connection that `tell` names
    /// is told so with one last segment, which waits for no answer. How many
    /// are told. The queue is empty.
    fn stop(&self, tell: impl Fn(IpAddr) -> bool) -> usize {
        let (tcp, udp) = {
            let mut table = lock(&self.table);
            let udp: Vec<_> = table.udp.drain().map(|(_, flow)| flow).collect();
            let tcp: Vec<_> = table.tcp.values().cloned().collect();
            (tcp, udp)
        };
        for flow in udp {
            flow.end();
        }
        let mut told = 0;
        for flow in tcp {
            let mut state = flow.lock();
            state.queued = false;
            state.connection.stop(tell(flow.key.remote.ip()));
            told += usize::from(!state.connection.gone());
            self.after(&flow, state);
        }
        told
    }
}

impl Table {
    /// The next port that `taken` does not know.
    fn free_port(&mut self, taken: impl Fn(&Self, u16) -> bool) -> Option<u16> {
        self.port = self
            .port
            .wrapping_add(1 + rand::random::<u16>() % PORT_STEP)
            | FIRST_PORT;
        for _ in FIRST_PORT..=u16::MAX {
            if !taken(self, self.port) {
                return Some(self.port);
            }
            self.port = self.port.wrapping_add(1) | FIRST_PORT;
        }
        None
    }
}

/// A stack that somebody serves. Its flows are over when nobody does.
struct Served(Arc<Stack>);

impl Drop for Served {
    fn drop(&mut self) {
        *lock(&self.0.queue) = Queue::default();
        self.0.stop(|_| false);
        *lock(&self.0.egress) = None;
    }
}

/// How long a queue has to be there before this end counts as too slow for
/// it. One that is gone sooner was a burst, as radios and senders make them.
const STANDS: Time = 20_000;

/// Whether this end keeps up with what comes, looked at for [`STANDS`] at a
/// time.
#[derive(Default)]
struct Pace {
    since: Time,
    /// Everything that had come was read, once at least.
    emptied: bool,
}

impl Pace {
    /// Something came; `emptied` if that was all there was. Whether this end
    /// was behind all the time that is over now, if one is.
    fn look(&mut self, emptied: bool, now: Time) -> Option<bool> {
        self.emptied |= emptied;
        let passed = now - self.since;
        if passed < STANDS {
            return None;
        }
        // After a pause there is nothing to say of the time before.
        let behind = !self.emptied && passed < 2 * STANDS;
        *self = Self {
            since: now,
            emptied: false,
        };
        Some(behind)
    }
}

/// The task of a stack: takes what comes and keeps the time.
pub(crate) struct Runner<S> {
    stack: Served,
    source: S,
}

impl<S: Source> Runner<S> {
    pub(crate) fn new(stack: Arc<Stack>, source: S) -> Self {
        Self {
            stack: Served(stack),
            source,
        }
    }

    /// Serves the flows until `stop`, or until nobody sends or takes packets
    /// any more; `None` then, and every flow is over. After a stop the flows
    /// are still there, for [`Self::reset_flows`].
    pub(crate) async fn run(mut self, stop: Stop) -> Option<Self> {
        self.serve(&stop).await.then_some(self)
    }

    async fn serve(&mut self, stop: &Stop) -> bool {
        let stack = Arc::clone(&self.stack.0);
        let mut touched = Vec::new();
        let mut pace = Pace::default();
        let sleep = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(sleep);
        let mut wakes_at = NEVER;
        let mut room = None;
        loop {
            // What was set before this is seen here, what is set after it
            // sees when the task wakes.
            stack.sleeps_until.store(0, Ordering::SeqCst);
            if lock(&stack.egress).as_ref().is_none_or(Egress::is_closed) {
                return false;
            }
            let next = stack.expire();
            stack.pump();
            if next != wakes_at {
                wakes_at = next;
                if next != NEVER {
                    sleep.as_mut().reset(stack.instant(next));
                }
            }
            stack.sleeps_until.store(next, Ordering::SeqCst);
            let first = lock(&stack.alarms).keys().next().copied();
            if first.is_some_and(|(at, _)| at < next) {
                continue;
            }
            if !stack.blocked.load(Ordering::SeqCst) {
                room = None;
            } else if room.is_none() {
                room = lock(&stack.egress).as_ref().map(Egress::wait);
            }
            tokio::select! { biased;
                () = stop.cancelled() => return true,
                () = async { match &mut room { Some(room) => room.await, None => std::future::pending().await } } => {
                    room = None;
                    stack.go_on();
                }
                more = self.source.wait() => {
                    if !more {
                        return false;
                    }
                    if let Some(behind) = pace.look(!self.source.is_full(), stack.now()) {
                        stack.common.behind.store(behind, Ordering::Relaxed);
                    }
                    stack.take(&mut self.source, &mut touched);
                    stack.review_later();
                    stack.pump();
                    // The applications read before the next batch comes.
                    tokio::task::yield_now().await;
                }
                () = &mut sleep, if wakes_at != NEVER => wakes_at = NEVER,
                // The way out may be another one, with room of its own.
                () = stack.look.notified() => room = None,
            }
        }
    }

    /// Ends every flow of a stack that stops. A TCP flow with a remote end
    /// that `live` accepts tells it so with a reset, as one that is broken
    /// off does; every other goes without a word. Waits for room in the way
    /// out until `deadline` at most. The number of resets handed to it.
    pub(crate) async fn reset_flows(
        &mut self,
        live: impl Fn(IpAddr) -> bool,
        deadline: Instant,
    ) -> usize {
        let stack = &self.stack.0;
        // What the flows had to say is not said any more.
        *lock(&stack.queue) = Queue::default();
        let told = stack.stop(live);
        loop {
            stack.go_on();
            let left = lock(&stack.queue).speakers.len();
            if !stack.blocked.load(Ordering::SeqCst) {
                return told;
            }
            let Some(room) = lock(&stack.egress).as_ref().map(Egress::wait) else {
                return told - left.min(told);
            };
            if tokio::time::timeout_at(deadline, room).await.is_err()
                || lock(&stack.egress).as_ref().is_none_or(Egress::is_closed)
            {
                return told - left.min(told);
            }
        }
    }
}

/// An application's hold of a TCP connection.
#[derive(Debug)]
pub(crate) struct Tcp {
    flow: Arc<TcpFlow>,
    stack: Arc<Stack>,
}

impl Tcp {
    pub(crate) fn poll_open(&self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let mut state = self.flow.lock();
        match state.connection.opened() {
            Ok(true) => Poll::Ready(Ok(())),
            Ok(false) => {
                state.connection.wait_to_write(cx.waker());
                Poll::Pending
            }
            Err(End::Silent) => Poll::Ready(Err(Error::Timeout)),
            Err(End::Stopped) => Poll::Ready(Err(Error::Closed)),
            Err(_) => Poll::Ready(Err(Error::Connect)),
        }
    }

    pub(crate) fn poll_read(
        &self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let progress = ready!(coop::poll_proceed(cx));
        let mut state = self.flow.lock();
        let read = state
            .connection
            .read(out, self.stack.now(), &self.stack.common);
        let Some(read) = read else {
            state.connection.wait_to_read(cx.waker());
            return Poll::Pending;
        };
        progress.made_progress();
        if state.connection.owes() {
            self.stack.after(&self.flow, state);
            self.stack.pump();
        } else {
            drop(state);
        }
        self.stack.review_later();
        Poll::Ready(read.map_err(broken))
    }

    pub(crate) fn poll_write(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let progress = ready!(coop::poll_proceed(cx));
        let mut state = self.flow.lock();
        let written = state
            .connection
            .write(data, self.stack.now(), &self.stack.common);
        match written {
            Ok(0) => {
                state.connection.wait_to_write(cx.waker());
                Poll::Pending
            }
            Ok(written) => {
                progress.made_progress();
                self.stack.after(&self.flow, state);
                self.stack.pump();
                Poll::Ready(Ok(written))
            }
            Err(end) => Poll::Ready(Err(broken(end))),
        }
    }

    /// Nothing more is written.
    pub(crate) fn finish(&self) {
        let mut state = self.flow.lock();
        state.connection.finish();
        self.stack.after(&self.flow, state);
        self.stack.pump();
    }
}

impl Drop for Tcp {
    fn drop(&mut self) {
        let mut state = self.flow.lock();
        state.connection.close();
        self.stack.after(&self.flow, state);
        self.stack.pump();
    }
}

/// What an application is told of a connection that is over.
fn broken(end: End) -> io::Error {
    io::Error::from(match end {
        End::Reset | End::Refused => io::ErrorKind::ConnectionReset,
        End::Silent => io::ErrorKind::TimedOut,
        End::Finished | End::Dropped => io::ErrorKind::BrokenPipe,
        End::Stopped => io::ErrorKind::ConnectionAborted,
    })
}

/// An application's hold of a UDP flow.
#[derive(Debug)]
pub(crate) struct Udp {
    flow: Arc<UdpFlow>,
    stack: Arc<Stack>,
}

impl Udp {
    /// Sends a datagram, at once or when there is room; a few wait for that.
    pub(crate) fn send(&self, payload: &[u8]) -> Result<UdpSendOutcome, Error> {
        let mut state = self.flow.lock();
        if state.over {
            return Err(Error::Closed);
        }
        if state.waiting.len() >= PACKET_QUEUE {
            return Ok(UdpSendOutcome::DroppedFull);
        }
        state.waiting.push_back(Bytes::copy_from_slice(payload));
        let queue = !std::mem::replace(&mut state.queued, true);
        drop(state);
        if queue {
            lock(&self.stack.queue)
                .speakers
                .push_back(Speaker::Udp(Arc::clone(&self.flow)));
        }
        self.stack.pump();
        Ok(UdpSendOutcome::Accepted)
    }

    pub(crate) async fn receive(&self) -> Result<Bytes, Error> {
        loop {
            {
                let mut state = self.flow.lock();
                if state.over {
                    return Err(Error::Closed);
                }
                if let Some(payload) = state.received.pop_front() {
                    state.holds.give(counted(&payload));
                    if !state.received.is_empty() {
                        self.flow.came.notify_one();
                    } else if state.received.capacity() > 32 {
                        state.received = VecDeque::new();
                    }
                    return Ok(payload);
                }
            }
            self.flow.came.notified().await;
        }
    }
}

impl Drop for Udp {
    fn drop(&mut self) {
        let mut table = lock(&self.stack.table);
        if let Entry::Occupied(entry) = table.udp.entry(self.flow.key) {
            if Arc::ptr_eq(entry.get(), &self.flow) {
                entry.remove();
            }
        }
        drop(table);
        self.flow.end();
    }
}

#[cfg(test)]
mod tests;
