//! One end of a TCP connection whose other end is behind the tunnel.
//!
//! Mostly the other end is a program on the same machine, with nothing but the
//! queue of the tunnel between the two, which drops what does not fit. But the
//! system may also pass on what others send, as a router does, and then the
//! link to them is in between. So a connection has windows, keeps what came
//! after a lost segment, says what it has (SACK), sends again what the other
//! side misses, and sends no more at once than what has arrived before.
//!
//! After `proxy/tun/tcp_lightweight.go` of Xray-core v26.12.22 (MPL-2.0).

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{ready, Context, Poll, Waker};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ghostlane_atomic64::AtomicU64;
use tokio::io::ReadBuf;
use tokio::time::Instant;

use crate::device::{Offload, PARTS};
use crate::packet::{checksum, sum, u16_at, u32_at, IpHeader, IPV6_HEADER, TCP, TCP_HEADER};
use crate::stack::Stack;

pub(crate) const FIN: u8 = 1;
pub(crate) const SYN: u8 = 1 << 1;
pub(crate) const RST: u8 = 1 << 2;
const PSH: u8 = 1 << 3;
pub(crate) const ACK: u8 = 1 << 4;

/// Makes windows of up to 2 MiB fit the 16 bits a segment has for them.
const WINDOW_SHIFT: u8 = 5;
/// How many segments wait for one that was lost before them, and of how many
/// parts what the other side says it has is known.
const HELD: usize = 1024;
/// The smallest MSS the other side is believed, Linux's own.
const SMALLEST_MSS: usize = 48;
/// How many segments are sent before any of them is acknowledged.
const START: u32 = 10;
/// The window a connection has at first, and the least: this much and two
/// segments, as a side with less than one of them left to send into waits
/// before it does. It has twice as much every time a whole one was read, as
/// long as its reader waited for some of it or reads that much within
/// [`WINDOW_LASTS`]. It has half when a slower reader took more than twice
/// that time and always found something: what nobody reads is not worth the
/// memory.
pub(crate) const FIRST_WINDOW: u32 = 64 * 1024;
const WINDOW_LASTS: Duration = Duration::from_millis(10);
/// How soon a reader that waits for something takes it.
const AT_ONCE: Duration = Duration::from_millis(2);
/// The largest payload of a segment that the system splits by itself.
const LARGEST_SEGMENT: usize = u16::MAX as usize - IPV6_HEADER - TCP_HEADER;
/// The part of a window, one of so many, that is free before more is sent into
/// it while something is on its way. Room comes back a segment or two at a
/// time, and the program's system works as long on a small packet as on a
/// large one.
const ROOM: usize = 4;
/// How large a payload is at least to stay in the buffer it was read into,
/// half of which it fills at least. A smaller one is copied behind the one
/// before it, so that a connection nobody reads does not hold a large buffer
/// for a few bytes.
const KEPT: usize = 8 * 1024;
/// The largest buffer that small payloads are gathered in.
const GATHERED: usize = 32 * 1024;

/// How often a connection that waits for something looks at what it waits for.
pub(crate) const TICK: Duration = Duration::from_millis(100);
/// Ticks without an acknowledgment before it is sent again, twice as many
/// every next time, a minute at most.
const RETRANSMIT: u32 = 3;
const RETRANSMIT_MOST: u32 = 600;
/// An open connection that waits sends again every two seconds at most, or as
/// often as an answer takes, twice as seldom every next minute: when its way
/// was away for a while it goes on soon after the way is back.
const RETRANSMIT_OPEN: u32 = 20;
const MINUTE: u32 = 600;
/// An open connection is given up four minutes after it was first sent again
/// what is not acknowledged; one that never answered after so many tries.
const GIVE_UP: u32 = 4 * MINUTE;
const SYN_RETRANSMITS: u32 = 5;
/// Ticks between two questions after a window that stays closed.
const PROBE: u32 = 10;
/// Ticks a closed connection waits for the other side to close its own. One
/// that has something left to send waits as long as [`GIVE_UP`] for a window
/// that stays closed.
const LINGER: u32 = 300;

/// What the segments of one connection have in common.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Flow {
    /// The end behind the tunnel.
    pub theirs: SocketAddr,
    /// The end here: what the program behind the tunnel wants to reach.
    pub ours: SocketAddr,
}

/// The header of a segment that came, and where its payload lies.
#[derive(Debug, Clone)]
pub(crate) struct Segment {
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    window: u16,
    options: Options,
    pub payload: Range<usize>,
}

impl Segment {
    /// Reads the segment at `at` of `packet`.
    pub(crate) fn parse(packet: &[u8], at: Range<usize>) -> Option<Self> {
        let bytes = &packet[at.clone()];
        if bytes.len() < TCP_HEADER {
            return None;
        }
        let size = usize::from(bytes[12] >> 4) * 4;
        if size < TCP_HEADER || size > bytes.len() {
            return None;
        }
        Some(Self {
            seq: u32_at(bytes, 4),
            ack: u32_at(bytes, 8),
            flags: bytes[13],
            window: u16_at(bytes, 14),
            options: Options::parse(&bytes[TCP_HEADER..size]),
            payload: at.start + size..at.end,
        })
    }
}

/// The options of a segment that matter here.
#[derive(Debug, Clone, Default)]
struct Options {
    mss: Option<u16>,
    shift: Option<u8>,
    sack: bool,
    /// What the other side has past what it acknowledges.
    has: [(u32, u32); 4],
    parts: usize,
}

impl Options {
    fn parse(mut bytes: &[u8]) -> Self {
        let mut options = Self::default();
        while let [kind, rest @ ..] = bytes {
            if *kind == 1 {
                bytes = rest;
                continue;
            }
            let size = match rest.first() {
                Some(size) if *kind != 0 && (2..=bytes.len()).contains(&usize::from(*size)) => {
                    usize::from(*size)
                }
                _ => break,
            };
            let value = &bytes[2..size];
            match (kind, value) {
                (2, [_, _]) => options.mss = Some(u16_at(value, 0)),
                (3, [shift]) => options.shift = Some((*shift).min(14)),
                (4, _) => options.sack = true,
                (5, _) => {
                    for part in value.chunks_exact(8).take(options.has.len()) {
                        options.has[options.parts] = (u32_at(part, 0), u32_at(part, 4));
                        options.parts += 1;
                    }
                }
                _ => {}
            }
            bytes = &bytes[size..];
        }
        options
    }
}

/// Keeps who waits.
fn keep(place: &mut Option<Waker>, cx: &Context<'_>) {
    match place {
        Some(waker) => waker.clone_from(cx.waker()),
        None => *place = Some(cx.waker().clone()),
    }
}

/// Whether `a` comes before `b`, or is it.
fn upto(a: u32, b: u32) -> bool {
    b.wrapping_sub(a) as i32 >= 0
}

fn before(a: u32, b: u32) -> bool {
    a != b && upto(a, b)
}

/// How far `to` is past `from`.
fn past(from: u32, to: u32) -> u32 {
    to.wrapping_sub(from)
}

pub(crate) struct Connection {
    pub(crate) flow: Flow,
    stack: Arc<Stack>,
    header: IpHeader,
    /// The most it takes before its reader has taken it.
    pub(crate) window: u32,
    /// Which of the tunnel's segments was the last of this connection.
    pub(crate) heard: AtomicU64,
    state: Mutex<State>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Our SYN waits for its answer.
    Opening,
    /// The answer to their SYN waits to be acknowledged.
    Answered,
    Open,
}

struct State {
    phase: Phase,
    /// The stream here is gone; only the end of the connection is left.
    closed: bool,
    /// Why the connection is no more.
    gone: Option<io::ErrorKind>,
    /// The largest payload of a segment sent.
    mss: usize,
    /// The scale of the windows they and we announce.
    their_shift: u8,
    our_shift: u8,
    sack: bool,

    received: Received,
    /// What it takes now before its reader has taken it, how much of that was
    /// read since when, and whether the reader waited for some of it.
    window: u32,
    read: usize,
    read_since: Instant,
    waited: bool,
    /// When something came and there was nothing else to read, until the
    /// reader has seen it.
    came: Option<Instant>,
    rcv_nxt: u32,
    /// The last acknowledgment sent, and the end of what they were told they
    /// may send.
    rcv_acked: u32,
    rcv_edge: u32,
    rcv_fin: bool,
    /// Where what they send ends, when the end came with a segment that waits
    /// in `held`.
    rcv_end: Option<u32>,
    /// What came after something that did not, in order and without overlaps.
    held: Vec<(u32, Bytes)>,
    held_bytes: usize,
    /// The start of the one that was put into `held` last.
    held_last: u32,
    /// How much of what waits here the stack knows of.
    counted: usize,

    /// What was written and is not acknowledged. `snd_base` is where it
    /// starts, `snd_end` where it ends.
    queue: VecDeque<Bytes>,
    snd_base: u32,
    snd_end: u32,
    snd_una: u32,
    snd_nxt: u32,
    snd_window: u32,
    /// Nothing more is written: the end follows what was.
    ending: bool,
    snd_fin: bool,
    /// A segment is being written without the lock. Who does it sends what
    /// is to be sent after it as well.
    sending: bool,
    /// How many acknowledgments are to be sent. More than one only to a side
    /// that counts them, as nothing else tells it of a loss.
    acks: u32,
    /// The writer waits for the window.
    blocked: bool,

    duplicates: u32,
    /// How much the way takes at once, as far as that is known: it grows
    /// while what is sent arrives, by as much as arrives below `threshold`,
    /// and is cut when something is lost.
    cwnd: u32,
    threshold: u32,
    /// What they say they have past `snd_una`, in order and apart.
    sacked: Vec<(u32, u32)>,
    /// From a sign of loss until what was sent by then is acknowledged.
    recovering: Option<u32>,
    /// The end of what is lost past the last of `sacked`, and of what was
    /// sent again since then.
    lost: u32,
    resent: u32,
    /// When the segment at `snd_una` was sent again, or took that place while
    /// something was lost. `None` when it is not sent once more for them still
    /// asking for it: it was already.
    head_at: Option<Instant>,
    /// The end of a segment sent once, and when: how long an acknowledgment
    /// takes. The first is the SYN's answer.
    timed: Option<(u32, Instant)>,
    srtt: Duration,
    rttvar: Duration,

    armed: bool,
    /// Ticks without an acknowledgment of what waits for one.
    stalled: u32,
    retransmit: u32,
    retransmits: u32,
    /// Ticks since the timer first sent again, without an acknowledgment.
    lost_ticks: u32,
    lingered: u32,

    reader: Option<Waker>,
    writer: Option<Waker>,
    /// Who waits for the connection to be gone.
    watcher: Option<Waker>,
}

/// What came in order and was not read yet.
#[derive(Default)]
struct Received {
    whole: VecDeque<Bytes>,
    /// Small payloads, one behind the other, after all of `whole`.
    gathered: BytesMut,
    /// How much of them there was the last time they were taken.
    expected: usize,
    len: usize,
}

impl Received {
    fn keep(&mut self, bytes: Bytes) {
        self.len += bytes.len();
        if !self.gathered.is_empty() {
            let gathered = self.gathered.split().freeze();
            self.whole.push_back(gathered);
        }
        self.whole.push_back(bytes);
    }

    fn copy(&mut self, bytes: &[u8]) {
        self.len += bytes.len();
        if self.gathered.capacity() - self.gathered.len() < bytes.len() {
            let grown = (self.gathered.len() * 2)
                .max(self.expected)
                .clamp(2048, GATHERED);
            if !self.gathered.is_empty() {
                let gathered = std::mem::take(&mut self.gathered).freeze();
                self.whole.push_back(gathered);
            }
            self.gathered = BytesMut::with_capacity(grown.max(bytes.len()));
        }
        self.gathered.extend_from_slice(bytes);
    }

    fn read(&mut self, out: &mut ReadBuf<'_>) -> usize {
        let before = self.len;
        while out.remaining() > 0 && self.len > 0 {
            if let Some(first) = self.whole.front_mut() {
                let taken = first.split_to(first.len().min(out.remaining()));
                out.put_slice(&taken);
                self.len -= taken.len();
                if first.is_empty() {
                    self.whole.pop_front();
                }
            } else {
                let size = self.gathered.len().min(out.remaining());
                out.put_slice(&self.gathered[..size]);
                self.len -= size;
                if size == self.gathered.len() {
                    // Its room is written again.
                    self.gathered.clear();
                } else {
                    let _ = self.gathered.split_to(size);
                }
            }
        }
        if self.len == 0 && self.gathered.capacity() > 0 {
            // An idle connection holds nothing.
            self.gathered = BytesMut::new();
        }
        before - self.len
    }

    /// Moves the pieces to `out`, until these are `most` bytes or more.
    fn take(&mut self, most: usize, out: &mut VecDeque<Bytes>) {
        let mut taken = 0;
        while taken < most {
            let piece = match self.whole.pop_front() {
                Some(piece) => piece,
                None if self.gathered.is_empty() => break,
                // As much may come before the next time.
                None => {
                    self.expected = self.gathered.len();
                    std::mem::take(&mut self.gathered).freeze()
                }
            };
            taken += piece.len();
            self.len -= piece.len();
            out.push_back(piece);
        }
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// What is to be done once the lock is released.
#[derive(Default)]
struct Wakes {
    reader: Option<Waker>,
    writer: Option<Waker>,
    watcher: Option<Waker>,
    /// The connection is open, whoever takes such has it from now on.
    arrived: bool,
}

impl Wakes {
    fn reader(&mut self, state: &mut State) {
        self.reader = state.reader.take().or(self.reader.take());
    }

    fn writer(&mut self, state: &mut State) {
        self.writer = state.writer.take().or(self.writer.take());
    }

    fn wake(self) {
        for waker in [self.reader, self.writer, self.watcher]
            .into_iter()
            .flatten()
        {
            waker.wake();
        }
    }
}

impl State {
    fn new(window: u32, flight: u32, mss: usize, start: u32) -> Self {
        Self {
            phase: Phase::Answered,
            closed: false,
            gone: None,
            mss,
            their_shift: 0,
            our_shift: 0,
            sack: false,
            received: Received::default(),
            window,
            read: 0,
            read_since: Instant::now(),
            waited: false,
            came: None,
            rcv_nxt: 0,
            rcv_acked: 0,
            rcv_edge: 0,
            rcv_fin: false,
            rcv_end: None,
            held: Vec::new(),
            held_bytes: 0,
            held_last: 0,
            counted: 0,
            queue: VecDeque::new(),
            snd_base: start.wrapping_add(1),
            snd_end: start.wrapping_add(1),
            snd_una: start,
            snd_nxt: start.wrapping_add(1),
            snd_window: 0,
            ending: false,
            snd_fin: false,
            sending: false,
            acks: 0,
            blocked: false,
            duplicates: 0,
            cwnd: START * mss as u32,
            threshold: flight,
            sacked: Vec::new(),
            recovering: None,
            lost: 0,
            resent: 0,
            head_at: None,
            timed: None,
            srtt: Duration::ZERO,
            rttvar: Duration::ZERO,
            armed: false,
            stalled: 0,
            retransmit: RETRANSMIT,
            retransmits: 0,
            lost_ticks: 0,
            lingered: 0,
            reader: None,
            writer: None,
            watcher: None,
        }
    }

    /// Takes what their SYN says.
    fn synchronize(&mut self, syn: &Segment) {
        self.rcv_nxt = syn.seq.wrapping_add(1);
        self.rcv_acked = self.rcv_nxt;
        self.rcv_edge = self.rcv_nxt;
        self.snd_window = u32::from(syn.window);
        self.sack = syn.options.sack;
        if let Some(mss) = syn.options.mss {
            self.mss = self.mss.min(usize::from(mss)).max(SMALLEST_MSS);
        }
        (self.their_shift, self.our_shift) = match syn.options.shift {
            Some(shift) => (shift, WINDOW_SHIFT),
            None => (0, 0),
        };
        self.cwnd = START * self.mss as u32;
    }

    /// How much more they can send by what they were told.
    fn told(&self) -> u32 {
        if before(self.rcv_nxt, self.rcv_edge) {
            past(self.rcv_nxt, self.rcv_edge)
        } else {
            0
        }
    }

    /// What is on its way: not what they say they have, and not what is lost
    /// and was not sent again.
    fn flight(&self) -> u32 {
        let mut flight = past(self.snd_una, self.snd_nxt);
        if self.recovering.is_none() {
            return flight;
        }
        let mut seq = self.resent;
        for &(start, end) in &self.sacked {
            flight = flight.wrapping_sub(past(start, end));
            if before(seq, start) {
                flight = flight.wrapping_sub(past(seq, start));
            }
            if before(seq, end) {
                seq = end;
            }
        }
        if before(seq, self.lost) {
            flight = flight.wrapping_sub(past(seq, self.lost));
        }
        flight
    }

    /// How much can be sent now: what they take, and what the way takes.
    fn space(&self, window: u32) -> u32 {
        let window = self.snd_window.min(window);
        let sent = past(self.snd_una, self.snd_nxt);
        let flight = self.flight();
        if sent >= window || flight >= self.cwnd {
            return 0;
        }
        (window - sent).min(self.cwnd - flight)
    }

    /// What was written and not sent.
    fn unsent(&self) -> u32 {
        if self.snd_fin {
            0
        } else {
            past(self.snd_nxt, self.snd_end)
        }
    }

    /// The first part at or after `seq` of what is lost: what they do not
    /// have before something they say they have, or before `lost`. Ends where
    /// it starts when there is none.
    fn hole(&self, mut seq: u32) -> (u32, u32) {
        let mut end = self.lost;
        for &(start, stop) in &self.sacked {
            if before(seq, start) {
                end = start;
                break;
            }
            if before(seq, stop) {
                seq = stop;
            }
        }
        if before(end, seq) {
            end = seq;
        }
        (seq, end)
    }

    /// The way takes half of what it was given, and what is lost is sent
    /// again from `snd_una`.
    fn congested(&mut self) {
        let sent = past(self.snd_una, self.snd_nxt);
        self.threshold = (self.cwnd.min(sent) / 2).max(2 * self.mss as u32);
        self.cwnd = self.threshold;
        self.recovering = Some(self.snd_nxt);
        self.resent = self.snd_una;
        self.timed = None;
        self.head_at = None;
    }

    /// Takes the time since `at` as how long an acknowledgment takes.
    fn clocked(&mut self, at: Instant) {
        let took = at.elapsed();
        self.timed = None;
        if self.srtt.is_zero() {
            self.srtt = took;
            self.rttvar = took / 2;
        } else {
            let off = self.srtt.abs_diff(took);
            self.rttvar = (self.rttvar * 3 + off) / 4;
            self.srtt = (self.srtt * 7 + took) / 8;
        }
        self.retransmit = self.answer_ticks();
    }

    /// How many ticks an acknowledgment is waited for as long as nothing was
    /// sent again.
    fn answer_ticks(&self) -> u32 {
        let ticks = (self.srtt + self.rttvar * 4).as_millis() / TICK.as_millis();
        RETRANSMIT.max(ticks as u32 + 2)
    }

    /// Puts a part they say they have into `sacked`.
    fn has(&mut self, mut start: u32, mut end: u32) {
        let first = self
            .sacked
            .partition_point(|&(_, stop)| before(stop, start));
        let mut last = first;
        while let Some(&(from, to)) = self.sacked.get(last).filter(|(from, _)| upto(*from, end)) {
            if before(from, start) {
                start = from;
            }
            if before(end, to) {
                end = to;
            }
            last += 1;
        }
        if first == last && self.sacked.len() == HELD {
            return;
        }
        self.sacked.splice(first..last, [(start, end)]);
    }

    /// Takes back that what follows `seq` was sent.
    fn unsend(&mut self, seq: u32) {
        self.snd_nxt = seq;
        self.timed = None;
        self.recovering = self
            .recovering
            .map(|recover| if before(seq, recover) { seq } else { recover })
            .filter(|recover| *recover != self.snd_una);
        for place in [&mut self.lost, &mut self.resent] {
            if before(seq, *place) {
                *place = seq;
            }
        }
    }

    /// Lets go of what of the queue is acknowledged.
    fn release(&mut self) {
        while let Some(first) = self.queue.front() {
            let end = self.snd_base.wrapping_add(first.len() as u32);
            if before(self.snd_una, end) {
                break;
            }
            self.queue.pop_front();
            self.snd_base = end;
        }
    }

    /// Up to `size` bytes of the queue from `seq` on, in up to `out.len()`
    /// parts; returns how many parts and bytes these are.
    fn queued(&self, seq: u32, size: usize, out: &mut [Bytes]) -> (usize, usize) {
        let mut skip = past(self.snd_base, seq) as usize;
        let (mut parts, mut taken) = (0, 0);
        for bytes in &self.queue {
            if skip >= bytes.len() {
                skip -= bytes.len();
                continue;
            }
            if taken == size || parts == out.len() {
                break;
            }
            let end = bytes.len().min(skip + size - taken);
            out[parts] = bytes.slice(skip..end);
            taken += end - skip;
            parts += 1;
            skip = 0;
        }
        (parts, taken)
    }

    /// Keeps a payload that is not the next one.
    fn hold(&mut self, mut seq: u32, mut payload: &[u8]) {
        let at = self.held.partition_point(|&(start, _)| before(start, seq));
        // Without what the one before and the one after have.
        if let Some((start, bytes)) = at.checked_sub(1).map(|i| &self.held[i]) {
            let end = start.wrapping_add(bytes.len() as u32);
            if before(seq, end) {
                let over = past(seq, end) as usize;
                if over >= payload.len() {
                    return;
                }
                (seq, payload) = (end, &payload[over..]);
            }
        }
        if let Some(&(start, _)) = self.held.get(at) {
            let room = past(seq, start) as usize;
            payload = &payload[..payload.len().min(room)];
        }
        if payload.is_empty() || self.held.len() == HELD {
            return;
        }
        self.held.insert(at, (seq, Bytes::copy_from_slice(payload)));
        self.held_bytes += payload.len();
        self.held_last = seq;
    }

    /// Lets go of what waits for something before it.
    fn drop_held(&mut self) {
        self.held = Vec::new();
        self.held_bytes = 0;
    }
}

impl Connection {
    /// The connection that their SYN opens; nothing is sent yet.
    pub(crate) fn answering(stack: &Arc<Stack>, flow: Flow, syn: &Segment, start: u32) -> Self {
        let connection = Self::new(stack, flow, start);
        connection.lock().synchronize(syn);
        connection
    }

    /// A connection that is opened from here; nothing is sent yet.
    pub(crate) fn opening(stack: &Arc<Stack>, flow: Flow, start: u32) -> Self {
        let connection = Self::new(stack, flow, start);
        {
            let mut state = connection.lock();
            state.phase = Phase::Opening;
            // What the SYN offers, until the answer says what of it is taken.
            state.sack = true;
            state.our_shift = WINDOW_SHIFT;
        }
        connection
    }

    fn new(stack: &Arc<Stack>, flow: Flow, start: u32) -> Self {
        let header = IpHeader::new(TCP, flow.ours.ip(), flow.theirs.ip());
        let packet = if stack.segments() {
            stack.mtu()
        } else {
            stack.packet()
        };
        let mss = packet - header.size() - TCP_HEADER;
        Self {
            flow,
            header,
            window: stack.window(),
            heard: AtomicU64::new(0),
            state: Mutex::new(State::new(
                stack.least_window(),
                stack.whole_flight(),
                mss,
                start,
            )),
            stack: Arc::clone(stack),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether nobody holds the lock.
    #[cfg(test)]
    pub(crate) fn free(&self) -> bool {
        self.state.try_lock().is_ok()
    }

    /// Sends the SYN, or the answer to theirs, and waits for what follows.
    pub(crate) fn begin(self: &Arc<Self>) {
        let mut state = self.lock();
        if state.gone.is_none() {
            state.timed = Some((state.snd_nxt, Instant::now()));
            self.send_syn(&mut state);
            self.arm(&mut state);
        }
    }

    /// Takes a segment of the connection from `packet`, out of which it may
    /// keep the payload. Answers `false` when the connection is gone and the
    /// segment starts another one.
    pub(crate) fn input(self: &Arc<Self>, segment: &Segment, packet: &mut BytesMut) -> bool {
        let mut state = self.lock();
        let mut wakes = Wakes::default();
        let taken = self.take(&mut state, segment, packet, &mut wakes);
        // The answer, and what the window kept back, or the device.
        let state = self.push(state);
        drop(state);
        if wakes.arrived {
            self.stack.arrived(self);
        }
        wakes.wake();
        taken
    }

    fn take(
        self: &Arc<Self>,
        state: &mut State,
        segment: &Segment,
        packet: &mut BytesMut,
        wakes: &mut Wakes,
    ) -> bool {
        let flags = segment.flags;
        if state.gone.is_some() {
            return flags & (SYN | ACK | RST) != SYN;
        }
        if state.phase == Phase::Opening {
            self.answered(state, segment, wakes);
            return true;
        }
        if flags & RST != 0 {
            // From where they are, or were before their end, and not from
            // someone who knows no more than the addresses.
            if past(state.rcv_nxt, segment.seq) <= self.window
                || state.rcv_fin && segment.seq.wrapping_add(1) == state.rcv_nxt
            {
                self.abort(state, io::ErrorKind::ConnectionReset, wakes);
            }
            return true;
        }
        if flags & SYN != 0 {
            if state.phase == Phase::Answered && segment.seq.wrapping_add(1) == state.rcv_nxt {
                self.send_syn(state);
                state.timed = None;
            } else if state.closed && flags & ACK == 0 {
                // The system opens the same ports again: it has let the old
                // connection go.
                self.abort(state, io::ErrorKind::ConnectionReset, wakes);
                return false;
            } else {
                self.send_ack(state);
            }
            return true;
        }
        if flags & ACK == 0 {
            return true;
        }
        if state.phase == Phase::Answered {
            if segment.ack != state.snd_nxt {
                return true;
            }
            self.open(state, segment);
            state.snd_window = u32::from(segment.window) << state.their_shift;
            wakes.arrived = true;
        } else {
            self.acknowledge(state, segment, wakes);
        }
        self.receive(state, segment, packet, wakes);
        if state.snd_fin && state.rcv_fin && state.snd_una == state.snd_nxt {
            // Both sides have closed it, and nothing waits but the word that
            // their end has come.
            if state.acks > 0 {
                let mut out = Headers::default();
                let headers = self.acknowledgment(state, &mut out);
                let _ = self.write(&mut out.0[..headers], &[], 0, state.mss);
            }
            self.abort(state, io::ErrorKind::BrokenPipe, wakes);
        }
        true
    }

    /// The answer to our SYN, or the word that nobody takes it.
    fn answered(self: &Arc<Self>, state: &mut State, segment: &Segment, wakes: &mut Wakes) {
        let flags = segment.flags;
        if flags & ACK == 0 {
            return;
        }
        if segment.ack != state.snd_nxt {
            // Of a connection they still have from before.
            if flags & RST == 0 {
                self.stack.refuse(self.flow, segment);
            }
        } else if flags & RST != 0 {
            self.abort(state, io::ErrorKind::ConnectionRefused, wakes);
        } else if flags & SYN != 0 {
            state.synchronize(segment);
            self.open(state, segment);
            wakes.writer(state);
            self.send_ack(state);
        }
    }

    fn open(&self, state: &mut State, segment: &Segment) {
        state.phase = Phase::Open;
        state.snd_una = segment.ack;
        state.snd_base = segment.ack;
        state.snd_end = segment.ack;
        (state.stalled, state.retransmits) = (0, 0);
        if let Some((_, at)) = state.timed {
            state.clocked(at);
        }
        self.stack.opened();
    }

    /// Takes what a segment says about what was sent.
    fn acknowledge(self: &Arc<Self>, state: &mut State, segment: &Segment, wakes: &mut Wakes) {
        let acked = past(state.snd_una, segment.ack);
        let sent = past(state.snd_una, state.snd_nxt);
        if acked > sent {
            // Older than the last one, or of what was not sent.
            return;
        }
        let mss = state.mss as u32;
        let window = u32::from(segment.window) << state.their_shift;
        if acked != 0 {
            state.snd_una = segment.ack;
            (state.duplicates, state.stalled, state.retransmits) = (0, 0, 0);
            state.lingered = 0;
            // The way is there. What is lost from now on is not waited for as
            // long as while it was away.
            let often = RETRANSMIT_OPEN.max(state.answer_ticks());
            state.retransmit = state.retransmit.min(often);
            state.release();
            let una = state.snd_una;
            let gone = state.sacked.partition_point(|&(start, _)| upto(start, una));
            state.sacked.drain(..gone);
            if before(state.resent, una) {
                state.resent = una;
            }
            if let Some((end, at)) = state.timed {
                if upto(end, una) {
                    state.clocked(at);
                }
            }
            let was = state.recovering;
            match was {
                Some(recover) if upto(recover, una) => state.recovering = None,
                Some(recover) => {
                    // What was sent again has arrived, and what was sent
                    // before it has not: the next segment is lost as well.
                    let end = una.wrapping_add(mss.min(past(una, recover)));
                    if before(state.lost, end) {
                        state.lost = end;
                    }
                    state.head_at = Some(Instant::now());
                }
                None => {}
            }
            // The way takes more if what it was given has arrived, as long as
            // it was given about as much as it takes.
            if sent >= state.cwnd / 2 {
                if state.cwnd < state.threshold {
                    // After a loss one segment can acknowledge all that came
                    // after it, which says nothing about how much the way
                    // takes at once.
                    let grow = if was.is_some() {
                        acked.min(2 * mss)
                    } else {
                        acked
                    };
                    state.cwnd = (state.cwnd + grow).min(state.threshold);
                } else if state.recovering.is_none() {
                    // A segment more for every window that arrives.
                    let grow = u64::from(mss) * u64::from(acked) / u64::from(state.cwnd);
                    state.cwnd = (state.cwnd + (grow as u32).max(1)).min(self.stack.whole_flight());
                }
            }
        } else if sent != 0
            && window == state.snd_window
            && segment.payload.is_empty()
            && segment.flags & FIN == 0
        {
            state.duplicates += 1;
        }
        if acked == 0 && window < mss {
            // They are there and have no room, for as long as they like.
            state.lost_ticks = 0;
        }
        if state.sack {
            for &(start, end) in &segment.options.has[..segment.options.parts] {
                // Of what was sent and is not acknowledged.
                let (from, to) = (past(state.snd_una, start), past(state.snd_una, end));
                if from != 0 && from < to && to <= past(state.snd_una, state.snd_nxt) {
                    state.has(start, end);
                }
            }
        }
        if state.recovering.is_none()
            && state.snd_una != state.snd_nxt
            && (!state.sacked.is_empty() || !state.sack && state.duplicates >= 3)
        {
            // They have something past `snd_una`, or say the same for the
            // third time when they cannot say what they have.
            state.congested();
            state.lost = state
                .snd_una
                .wrapping_add(mss.min(past(state.snd_una, state.snd_nxt)));
        }
        if state.recovering.is_some() {
            let answer = (state.srtt + (state.srtt / 4).max(state.rttvar * 4)).max(TICK / 4);
            if acked == 0
                && !state.srtt.is_zero()
                && state.head_at.is_some_and(|at| at.elapsed() > answer)
            {
                // The segment they wait for was sent again longer ago than an
                // answer takes, and they still answer what comes after it: it
                // was lost as well. Once more, and only once.
                let (start, end) = state.hole(state.snd_una);
                if start == state.snd_una && start != end {
                    let end = start.wrapping_add(past(start, end).min(mss));
                    self.retransmit(state, start, end);
                    state.head_at = None;
                    state.stalled = 0;
                }
            }
            self.resend(state);
        }
        state.snd_window = window;
        // The writer goes on when it can write a good part of the window, not
        // for every segment that is acknowledged. Unless the way is what holds
        // it back: what is sent as the acknowledgments come does not come to
        // it all at once.
        let most = self.stack.flight();
        let limit = state.snd_window.min(most);
        let enough = if state.cwnd < limit { mss } else { limit / 2 };
        if state.blocked && (state.snd_una == state.snd_nxt || state.space(most) >= enough) {
            state.blocked = false;
            wakes.writer(state);
        }
    }

    /// Sends again what is lost and was not yet: the segment they wait for at
    /// once, the rest as the way takes it.
    fn resend(self: &Arc<Self>, state: &mut State) {
        loop {
            let (start, end) = state.hole(state.resent);
            if start == end {
                return;
            }
            let mut room = state.mss as u32;
            if start != state.snd_una {
                let flight = state.flight();
                if flight + room > state.cwnd {
                    return;
                }
                room = state.cwnd - flight;
            }
            let end = start.wrapping_add(past(start, end).min(room));
            if start == state.snd_una {
                // Its answer is waited for from now on.
                state.head_at = Some(Instant::now());
                state.stalled = 0;
            }
            self.retransmit(state, start, end);
            state.resent = end;
        }
    }

    /// Sends again what was sent from `seq` to `end`.
    fn retransmit(&self, state: &mut State, mut seq: u32, mut end: u32) {
        let mut fin = false;
        if upto(state.snd_nxt, end) {
            end = state.snd_nxt;
            fin = state.snd_fin;
            if fin {
                end = end.wrapping_sub(1);
            }
        }
        while before(seq, end) {
            let size = state.mss.min(past(seq, end) as usize);
            let mut parts = [const { Bytes::new() }; PARTS];
            let (count, size) = state.queued(seq, size, &mut parts);
            if size == 0 {
                break;
            }
            self.send(state, seq, ACK, &[], &parts[..count]);
            seq = seq.wrapping_add(size as u32);
        }
        if fin && seq == end {
            self.send(state, end, FIN | ACK, &[], &[]);
        }
    }

    /// Takes the payload of a segment.
    fn receive(
        self: &Arc<Self>,
        state: &mut State,
        segment: &Segment,
        packet: &mut BytesMut,
        wakes: &mut Wakes,
    ) {
        let mut seq = segment.seq;
        let mut at = segment.payload.clone();
        let mut fin = segment.flags & FIN != 0;
        if at.is_empty() && !fin {
            if before(seq, state.rcv_nxt) {
                // A keepalive, or a question after a window they have as
                // closed: answered with what is expected.
                self.send_ack(state);
            }
            return;
        }
        if before(seq, state.rcv_nxt) {
            let before = past(seq, state.rcv_nxt) as usize;
            if before > at.len() || before == at.len() && !fin {
                // Sent again, or a keepalive.
                self.send_ack(state);
                return;
            }
            seq = state.rcv_nxt;
            at.start += before;
        }
        if state.rcv_fin {
            self.send_ack(state);
            return;
        }
        if state.closed && !at.is_empty() {
            // Nobody reads it anymore.
            self.reset(state, wakes);
            return;
        }
        // They are told at once when something is wrong, or they send more of
        // the same.
        let mut now = !state.held.is_empty();
        let ahead = past(state.rcv_nxt, seq) as usize;
        // No more than they were told, and when too much waits in all
        // connections together, no more than a packet for each. What the rest
        // waits for is taken all the same, or nobody could ever read it.
        let mut room = (state.told() as usize).saturating_sub(ahead);
        if self.stack.full() {
            let behind = if ahead == 0 { 0 } else { state.held_bytes };
            let waits = state.received.len + behind;
            room = room.min(self.stack.mtu().saturating_sub(waits));
        }
        if at.len() > room {
            at.end = at.start + room;
            fin = false;
            now = true;
        }
        if seq != state.rcv_nxt {
            // Something before it was lost, it waits for that, and so does
            // the end if this is it.
            state.hold(seq, &packet[at.clone()]);
            if fin {
                state.rcv_end = Some(seq.wrapping_add(at.len() as u32));
            }
            self.count(state);
            self.send_ack(state);
            return;
        }
        if state.received.len == 0 && !at.is_empty() {
            state.came = Some(Instant::now());
        }
        state.rcv_nxt = state.rcv_nxt.wrapping_add(at.len() as u32);
        if at.len() >= KEPT.max(packet.capacity() / 2) {
            let kept = packet.split_to(at.end).freeze().slice(at);
            state.received.keep(kept);
        } else if !at.is_empty() {
            state.received.copy(&packet[at]);
        }
        while !fin
            && state
                .held
                .first()
                .is_some_and(|&(start, _)| upto(start, state.rcv_nxt))
        {
            let (start, bytes) = state.held.remove(0);
            state.held_bytes -= bytes.len();
            let known = past(start, state.rcv_nxt) as usize;
            if known < bytes.len() {
                state.received.copy(&bytes[known..]);
                state.rcv_nxt = start.wrapping_add(bytes.len() as u32);
            }
        }
        fin |= state.rcv_end == Some(state.rcv_nxt);
        if fin {
            state.rcv_fin = true;
            state.rcv_nxt = state.rcv_nxt.wrapping_add(1);
            // Nothing comes after the end.
            state.drop_held();
        }
        self.count(state);
        wakes.reader(state);
        // The reader acknowledges what it takes, with one segment for all
        // that came by then. It is not waited for when it does not read for
        // long: they have the other half of the window meanwhile.
        if fin || now || past(state.rcv_acked, state.rcv_nxt) >= state.window / 2 {
            self.send_ack(state);
        } else {
            self.arm(state);
        }
    }

    /// Tells the stack how much waits here now.
    fn count(&self, state: &mut State) {
        let waits = state.received.len + state.held_bytes;
        self.stack.waits(state.counted, waits);
        state.counted = waits;
    }

    /// Waits until the connection is no more.
    pub(crate) fn poll_gone(&self, cx: &Context<'_>) -> Poll<()> {
        let mut state = self.lock();
        if state.gone.is_some() {
            return Poll::Ready(());
        }
        keep(&mut state.watcher, cx);
        Poll::Pending
    }

    pub(crate) fn poll_opened(&self, cx: &Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.lock();
        if let Some(gone) = state.gone {
            return Poll::Ready(Err(gone.into()));
        }
        if state.phase == Phase::Open {
            return Poll::Ready(Ok(()));
        }
        keep(&mut state.writer, cx);
        Poll::Pending
    }

    pub(crate) fn poll_read(
        self: &Arc<Self>,
        cx: &Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_received(cx, |received| {
            received.read(out);
        })
        .map_ok(|_| ())
    }

    pub(crate) fn poll_take(
        self: &Arc<Self>,
        cx: &Context<'_>,
        most: usize,
        out: &mut VecDeque<Bytes>,
    ) -> Poll<io::Result<usize>> {
        self.poll_received(cx, |received| {
            received.take(most, out);
        })
    }

    pub(crate) fn poll_arrived(&self, cx: &Context<'_>) -> Poll<io::Result<usize>> {
        Self::arrived(&mut self.lock(), cx)
    }

    /// How much there is to take. Nothing is the end.
    fn arrived(state: &mut State, cx: &Context<'_>) -> Poll<io::Result<usize>> {
        if state.received.len > 0 || state.rcv_fin {
            // It may look for more without a wait, and come back much later.
            let came = state.came.take();
            state.waited |= came.is_some_and(|came| came.elapsed() <= AT_ONCE);
            return Poll::Ready(Ok(state.received.len));
        }
        if let Some(gone) = state.gone {
            return Poll::Ready(Err(gone.into()));
        }
        keep(&mut state.reader, cx);
        Poll::Pending
    }

    /// Has `take` take of what has come. Answers how much it took: nothing is
    /// the end.
    fn poll_received(
        self: &Arc<Self>,
        cx: &Context<'_>,
        take: impl FnOnce(&mut Received),
    ) -> Poll<io::Result<usize>> {
        let mut state = self.lock();
        let had = ready!(Self::arrived(&mut state, cx))?;
        if had == 0 {
            return Poll::Ready(Ok(0));
        }
        take(&mut state.received);
        let taken = had - state.received.len;
        self.count(&mut state);
        state.read += taken;
        if state.read >= state.window as usize {
            let now = Instant::now();
            let took = now - std::mem::replace(&mut state.read_since, now);
            state.read = 0;
            if std::mem::take(&mut state.waited) || took <= WINDOW_LASTS {
                state.window = self.window.min(state.window * 2);
            } else if took > WINDOW_LASTS * 2 {
                state.window = (state.window / 2).max(self.stack.least_window());
            }
        }
        // They may also have stopped at the window they were told.
        if state.gone.is_none()
            && (state.rcv_acked != state.rcv_nxt
                || state.told() < self.stack.share(state.window) / 2)
        {
            self.send_ack(&mut state);
            drop(self.push(state));
        }
        Poll::Ready(Ok(taken))
    }

    pub(crate) fn poll_write(
        self: &Arc<Self>,
        cx: &Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let (mut state, room) = ready!(self.poll_window(cx, input.len()))?;
        let size = input.len().min(room);
        if size > 0 {
            state
                .queue
                .push_back(Bytes::copy_from_slice(&input[..size]));
            state.snd_end = state.snd_end.wrapping_add(size as u32);
            drop(self.push(state));
        }
        Poll::Ready(Ok(size))
    }

    pub(crate) fn poll_room(self: &Arc<Self>, cx: &Context<'_>) -> Poll<io::Result<()>> {
        self.poll_window(cx, usize::MAX).map_ok(|_| ())
    }

    /// Waits until some of `size` bytes can be sent, and says how much.
    fn poll_window<'a>(
        self: &'a Arc<Self>,
        cx: &Context<'_>,
        size: usize,
    ) -> Poll<io::Result<(MutexGuard<'a, State>, usize)>> {
        let mut state = self.lock();
        self.writable(&state)?;
        let mut room = self.room(&state, size);
        if room.is_none() {
            drop(state);
            self.stack.look();
            state = self.lock();
            self.writable(&state)?;
            room = self.room(&state, size);
        }
        let Some(room) = room else {
            state.blocked = true;
            keep(&mut state.writer, cx);
            self.arm(&mut state);
            return Poll::Pending;
        };
        Poll::Ready(Ok((state, room)))
    }

    /// How much can be written now, when it is worth a segment.
    fn room(&self, state: &State, size: usize) -> Option<usize> {
        // Not a part of a segment when all of it can go later, with what is
        // acknowledged by then.
        let room = state
            .space(self.stack.flight())
            .saturating_sub(state.unsent()) as usize;
        let idle = state.snd_una == state.snd_end;
        let waits = room < size.min(state.mss) && !(idle && room > 0);
        (state.phase == Phase::Open && !waits).then_some(room)
    }

    fn writable(&self, state: &State) -> io::Result<()> {
        match state.gone {
            Some(gone) => Err(gone.into()),
            None if state.ending => Err(io::ErrorKind::BrokenPipe.into()),
            None => Ok(()),
        }
    }

    /// Sends `bytes`, now as far as the window goes and the rest as it opens.
    pub(crate) fn send_bytes(self: &Arc<Self>, bytes: Bytes) -> io::Result<()> {
        let mut state = self.lock();
        self.writable(&state)?;
        if !bytes.is_empty() {
            state.snd_end = state.snd_end.wrapping_add(bytes.len() as u32);
            state.queue.push_back(bytes);
            drop(self.push(state));
        }
        Ok(())
    }

    /// The most of `size` bytes that leaves in whole segments, as large as
    /// the system takes them.
    pub(crate) fn whole(&self, size: usize) -> usize {
        let mss = self.lock().mss;
        let largest = if self.stack.segments() && mss < LARGEST_SEGMENT {
            LARGEST_SEGMENT - LARGEST_SEGMENT % mss
        } else {
            mss
        };
        match [largest, mss].into_iter().find(|segment| *segment <= size) {
            Some(segment) => size - size % segment,
            None => size,
        }
    }

    /// Sends what is to be sent: what was written, as far as the window goes,
    /// then the acknowledgments no segment of that took along, and the end
    /// after all that was written. The lock is released while a segment is
    /// written. What comes meanwhile is taken, and whoever finds another at it
    /// leaves the rest to it.
    fn push<'a>(self: &'a Arc<Self>, mut state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        while !state.sending && state.gone.is_none() {
            let mut out = Headers::default();
            let mut parts = [const { Bytes::new() }; PARTS];
            let start = state.snd_nxt;
            let size = self.next(&state);
            let (headers, count, size) = if size > 0 {
                let (count, size) = state.queued(start, size, &mut parts);
                let last = size == state.unsent() as usize;
                let flags = if last { ACK | PSH } else { ACK };
                let headers = self.headers(&mut state, &mut out, start, flags, &[], size);
                if state.held.is_empty() {
                    // It is an acknowledgment as well.
                    state.acks = 0;
                }
                if state.snd_una == start {
                    // Counted from the first segment that waits for one.
                    state.stalled = 0;
                }
                state.snd_nxt = start.wrapping_add(size as u32);
                if state.timed.is_none() {
                    state.timed = Some((state.snd_nxt, Instant::now()));
                }
                self.arm(&mut state);
                (headers, count, size)
            } else if state.acks > 0 {
                state.acks -= 1;
                (self.acknowledgment(&mut state, &mut out), 0, 0)
            } else if state.ending && !state.snd_fin && state.unsent() == 0 {
                let headers = self.headers(&mut state, &mut out, start, FIN | ACK, &[], 0);
                state.snd_fin = true;
                state.snd_nxt = start.wrapping_add(1);
                self.arm(&mut state);
                (headers, 0, 0)
            } else {
                break;
            };
            state.sending = true;
            let mss = state.mss;
            drop(state);
            let written = self.write(&mut out.0[..headers], &parts[..count], size, mss);
            state = self.lock();
            state.sending = false;
            if size > 0 && written.is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock) {
                // The device had no room. It is not on its way, and goes with
                // the next that is written or acknowledged, or at the tick.
                state.unsend(start);
                break;
            }
        }
        state
    }

    /// How much of what was written the next segment takes, if there is to be
    /// one now.
    fn next(&self, state: &State) -> usize {
        let left = state.unsent() as usize;
        let flight = self.stack.flight();
        let space = state.space(flight) as usize;
        // Nothing is on its way: no acknowledgment would make more room.
        let enough = if state.snd_una == state.snd_nxt {
            1
        } else {
            let window = state.snd_window.min(flight).min(state.cwnd) as usize;
            left.min(LARGEST_SEGMENT)
                .min((window / ROOM).max(state.mss))
        };
        if left == 0 || space < enough {
            return 0;
        }
        let most = if self.stack.segments() {
            LARGEST_SEGMENT
        } else {
            state.mss
        };
        let size = left.min(space).min(most);
        if size > state.mss && size < left {
            // Whole segments, as long as more follows.
            size - size % state.mss
        } else {
            size
        }
    }

    /// Ends what is sent.
    pub(crate) fn finish(self: &Arc<Self>) {
        let mut state = self.lock();
        state.ending = true;
        drop(self.push(state));
    }

    /// The stream here is dropped.
    pub(crate) fn close(self: &Arc<Self>) {
        let mut wakes = Wakes::default();
        let mut state = self.lock();
        if !state.closed {
            state.closed = true;
            let unread = state.received.len > 0;
            state.received.clear();
            self.count(&mut state);
            if state.gone.is_none() {
                if state.phase != Phase::Open || unread {
                    // They have to know that something was not read.
                    self.reset(&mut state, &mut wakes);
                } else {
                    state.ending = true;
                    self.arm(&mut state);
                    state = self.push(state);
                }
            }
        }
        drop(state);
        wakes.wake();
    }

    /// Ends the connection from here, with a word to the other side.
    pub(crate) fn cut(&self) {
        let mut wakes = Wakes::default();
        let mut state = self.lock();
        if state.gone.is_none() {
            self.reset(&mut state, &mut wakes);
        }
        drop(state);
        wakes.wake();
    }

    fn reset(&self, state: &mut State, wakes: &mut Wakes) {
        self.send(state, state.snd_nxt, RST | ACK, &[], &[]);
        self.abort(state, io::ErrorKind::BrokenPipe, wakes);
    }

    /// Ends the connection without another word. What they have sent is still
    /// there to read.
    fn abort(&self, state: &mut State, why: io::ErrorKind, wakes: &mut Wakes) {
        if state.gone.is_some() {
            return;
        }
        state.gone = Some(why);
        state.drop_held();
        self.count(state);
        state.queue = VecDeque::new();
        state.sacked = Vec::new();
        wakes.reader(state);
        wakes.writer(state);
        wakes.watcher = state.watcher.take();
        self.stack.forget(self, state.phase == Phase::Open);
    }

    fn arm(self: &Arc<Self>, state: &mut State) {
        if !state.armed {
            state.armed = true;
            self.stack.arm(Arc::clone(self));
        }
    }

    /// Does what was put off and what has to be done again.
    pub(crate) fn tick(self: &Arc<Self>) {
        let mut wakes = Wakes::default();
        let mut state = self.lock();
        state.armed = false;
        if state.gone.is_none() {
            self.ticked(&mut state, &mut wakes);
            state = self.push(state);
        }
        drop(state);
        wakes.wake();
    }

    fn ticked(self: &Arc<Self>, state: &mut State, wakes: &mut Wakes) {
        if state.rcv_acked != state.rcv_nxt {
            self.send_ack(state);
        }
        if state.snd_una != state.snd_nxt {
            state.stalled += 1;
            let mut due = state.stalled >= state.retransmit;
            if state.phase == Phase::Open && state.retransmits > 0 {
                let often = RETRANSMIT_OPEN.max(state.answer_ticks());
                due |= state.stalled >= often << (state.lost_ticks / MINUTE).min(8);
            }
            if due && !self.again(state, wakes) {
                return;
            }
            self.arm(state);
        } else if state.blocked || state.unsent() > 0 {
            // The segment that opens the window may have been lost, this one
            // is answered with the window.
            state.stalled += 1;
            if state.stalled.is_multiple_of(PROBE) {
                self.send(state, state.snd_una.wrapping_sub(1), ACK, &[], &[]);
            }
            self.arm(state);
        }
        if state.closed && state.snd_una == state.snd_nxt {
            state.lingered += 1;
            if state.snd_fin && state.lingered > LINGER {
                // Only their end is missing. It is not waited for any longer,
                // and they are not told: a program may still read what it has,
                // which some systems take from it with a reset.
                self.abort(state, io::ErrorKind::BrokenPipe, wakes);
                return;
            }
            if state.lingered > GIVE_UP {
                // What was written last is not read.
                self.reset(state, wakes);
                return;
            }
            self.arm(state);
        }
    }

    /// Sends again what was not acknowledged in time. Answers `false` when
    /// the connection was given up.
    fn again(self: &Arc<Self>, state: &mut State, wakes: &mut Wakes) -> bool {
        state.retransmits += 1;
        if state.retransmits == 1 {
            state.lost_ticks = 0;
        } else {
            state.lost_ticks += state.stalled;
        }
        let open = state.phase == Phase::Open;
        if open && state.lost_ticks > GIVE_UP || !open && state.retransmits > SYN_RETRANSMITS {
            self.abort(state, io::ErrorKind::TimedOut, wakes);
            return false;
        }
        state.stalled = 0;
        state.retransmit = (state.retransmit * 2).min(RETRANSMIT_MOST);
        if open {
            // What they do not say they have is lost, and the way is tried
            // with a segment again. It takes half of what it took before the
            // loss, not half of that again if the loss was seen already.
            let (threshold, recovering) = (state.threshold, state.recovering);
            state.congested();
            if recovering.is_some() {
                state.threshold = threshold;
            }
            state.cwnd = state.mss as u32;
            state.lost = state.snd_nxt;
            self.resend(state);
        } else {
            self.send_syn(state);
            state.timed = None;
        }
        true
    }

    /// Makes the segments fit a link on the way that takes packets of `mtu`
    /// bytes, when the one at `seq` did not.
    pub(crate) fn shrink(&self, seq: u32, mtu: usize) {
        let mut state = self.lock();
        let mss = mtu
            .saturating_sub(self.header.size() + TCP_HEADER)
            .max(SMALLEST_MSS);
        let sent = past(state.snd_una, state.snd_nxt);
        if state.gone.is_some()
            || state.phase != Phase::Open
            || past(state.snd_una, seq) >= sent
            || mss >= state.mss
        {
            return;
        }
        state.mss = mss;
        // As what is lost, without the way taking less for it: it is the size
        // that it did not take.
        state.recovering = Some(state.snd_nxt);
        state.lost = state.snd_nxt;
        state.timed = None;
        state.resent = state.snd_una.wrapping_add((mss as u32).min(sent));
        state.head_at = Some(Instant::now());
        let (start, end) = (state.snd_una, state.resent);
        self.retransmit(&mut state, start, end);
    }

    /// Ends the wait for the answer to the SYN at `seq`, which a router on the
    /// way could not deliver.
    pub(crate) fn unreachable(&self, seq: u32) {
        let mut wakes = Wakes::default();
        let mut state = self.lock();
        if state.phase == Phase::Opening && seq == state.snd_una {
            self.abort(&mut state, io::ErrorKind::HostUnreachable, &mut wakes);
        }
        drop(state);
        wakes.wake();
    }

    /// The SYN, or the answer to theirs.
    fn send_syn(&self, state: &mut State) {
        let mss = (self.stack.mtu() - self.header.size() - TCP_HEADER) as u16;
        let mut options = [0; 12];
        options[..2].copy_from_slice(&[2, 4]);
        options[2..4].copy_from_slice(&mss.to_be_bytes());
        let mut size = 4;
        if state.sack {
            options[size..size + 4].copy_from_slice(&[1, 1, 4, 2]);
            size += 4;
        }
        if state.our_shift != 0 {
            options[size..size + 4].copy_from_slice(&[1, 3, 3, state.our_shift]);
            size += 4;
        }
        let flags = if state.phase == Phase::Opening {
            SYN
        } else {
            SYN | ACK
        };
        self.send(state, state.snd_una, flags, &options[..size], &[]);
    }

    /// Has what was received acknowledged by the next [`Self::push`].
    fn send_ack(&self, state: &mut State) {
        if state.sack || state.held.is_empty() {
            state.acks = 1;
        } else {
            // They count these, as they cannot be told what is missing.
            state.acks += 1;
        }
    }

    /// An acknowledgment that says what of `held` waits for a lost segment.
    fn acknowledgment(&self, state: &mut State, out: &mut Headers) -> usize {
        let mut options = [1; 36];
        let mut size = 0;
        if state.sack && !state.held.is_empty() {
            // The part with the segment that came last goes first.
            let mut parts = [(0, 0); 4];
            let (mut count, mut newest) = (1, false);
            let mut held = state.held.iter().peekable();
            while let Some((start, bytes)) = held.next() {
                let mut recent = *start == state.held_last;
                let mut end = start.wrapping_add(bytes.len() as u32);
                while let Some((next, bytes)) = held.next_if(|(next, _)| *next == end) {
                    recent |= *next == state.held_last;
                    end = end.wrapping_add(bytes.len() as u32);
                }
                if recent {
                    parts[0] = (*start, end);
                    newest = true;
                } else if count < parts.len() {
                    parts[count] = (*start, end);
                    count += 1;
                }
            }
            let parts = &parts[usize::from(!newest)..count];
            size = 4 + 8 * parts.len();
            options[2..4].copy_from_slice(&[5, 2 + 8 * parts.len() as u8]);
            for (out, (start, end)) in options[4..].chunks_exact_mut(8).zip(parts) {
                out[..4].copy_from_slice(&start.to_be_bytes());
                out[4..].copy_from_slice(&end.to_be_bytes());
            }
        }
        let seq = state.snd_nxt;
        self.headers(state, out, seq, ACK, &options[..size], 0)
    }

    fn send(&self, state: &mut State, seq: u32, flags: u8, options: &[u8], payload: &[Bytes]) {
        let size = payload.iter().map(Bytes::len).sum();
        let mut out = Headers::default();
        let headers = self.headers(state, &mut out, seq, flags, options, size);
        // A segment that is not written is one that is lost.
        let _ = self.write(&mut out.0[..headers], payload, size, state.mss);
    }

    /// Writes the headers of a segment, without the checksum of TCP.
    fn headers(
        &self,
        state: &mut State,
        out: &mut Headers,
        seq: u32,
        flags: u8,
        options: &[u8],
        payload: usize,
    ) -> usize {
        let size = TCP_HEADER + options.len();
        let ip = self.header.write(&mut out.0, size + payload);
        let tcp = &mut out.0[ip..ip + size];
        // Never less than they were told already, unless too much waits: then
        // what is sent is not taken, and who knows sends what is.
        let mut window = self.stack.share(state.window);
        window = window.saturating_sub(state.received.len as u32);
        let full = self.stack.full();
        if !full {
            window = window.max(state.told());
        }
        let ack = if flags & ACK == 0 { 0 } else { state.rcv_nxt };
        // The window of a SYN is not scaled.
        let shift = if flags & SYN == 0 { state.our_shift } else { 0 };
        tcp[..2].copy_from_slice(&self.flow.ours.port().to_be_bytes());
        tcp[2..4].copy_from_slice(&self.flow.theirs.port().to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = ((size / 4) as u8) << 4;
        tcp[13] = flags;
        let told = (window >> shift).min(u32::from(u16::MAX)) as u16;
        tcp[14..16].copy_from_slice(&told.to_be_bytes());
        tcp[TCP_HEADER..].copy_from_slice(options);
        state.rcv_acked = state.rcv_nxt;
        // The scale leaves out the last bytes of a window. They may have sent
        // those by what they were told before, so they are taken all the same.
        let edge = state.rcv_nxt.wrapping_add(u32::from(told) << shift);
        if full || before(state.rcv_edge, edge) {
            state.rcv_edge = edge;
        }
        ip + size
    }

    /// Completes the headers with the checksum and writes the segment.
    fn write(
        &self,
        headers: &mut [u8],
        payload: &[Bytes],
        size: usize,
        mss: usize,
    ) -> io::Result<()> {
        let ip = self.header.size();
        let covered = headers.len() - ip + size;
        let mut total = self.header.pseudo(covered);
        let field = ip + 16..ip + 18;
        let offload = self.stack.segments() && size > 0;
        let check = if offload {
            // The system adds the rest, for each segment that it makes.
            !checksum(total)
        } else {
            total = sum(&headers[ip..], total);
            let mut odd = false;
            for bytes in payload {
                let part = u64::from(!checksum(sum(bytes, 0)));
                total += if odd {
                    u64::from((part as u16).swap_bytes())
                } else {
                    part
                };
                odd ^= bytes.len() % 2 == 1;
            }
            checksum(total)
        };
        headers[field].copy_from_slice(&check.to_ne_bytes());
        let offload = offload.then(|| Offload {
            network: ip,
            v4: self.header.is_v4(),
            segment: (size > mss).then_some(mss as u16),
        });
        let mut parts = [IoSlice::new(&[]); PARTS];
        for (part, bytes) in parts.iter_mut().zip(payload) {
            *part = IoSlice::new(bytes);
        }
        self.stack.write(headers, &parts[..payload.len()], offload)
    }
}

/// Room for the headers of a segment.
struct Headers([u8; IPV6_HEADER + TCP_HEADER + 40]);

impl Default for Headers {
    fn default() -> Self {
        Self([0; IPV6_HEADER + TCP_HEADER + 40])
    }
}
