//! One end of a TCP connection that this end opened (RFC 9293).
//!
//! It says what came although something before it did not (RFC 2018), finds
//! out what was lost from what arrived (RFC 8985), and sends as much as the
//! line takes ([`super::bbr`]). The window it tells the other side grows with
//! what the application reads, as far as the memory for all connections
//! allows, and is never taken back.
//!
//! Nothing here waits or sends by itself: the stack hands over what came and
//! what time it is, asks when to look again, and gives room for packets.
//! Bytes are counted from the first one of each direction, the end of a
//! direction as one more.

use super::bbr::{Bbr, Told};
use super::later::Later;
use super::memory::{Chain, Holding, Memory};
use super::packet::{Ends, Header, Segment, Undelivered, Written, ACK, FIN, PSH, RST, SYN};
use super::sent::{Delivery, Sent, Time};
use ghostlane_atomic64::AtomicU64;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::task::Waker;
use tokio::io::ReadBuf;

pub(super) const NEVER: Time = Time::MAX;
const MILLISECOND: Time = 1_000;
const SECOND: Time = 1_000 * MILLISECOND;

/// The window a connection tells at first: what the first segment can say.
const FIRST_WINDOW: u64 = 65_535;
/// Windows of up to 16 MiB fit the 16 bits a segment has for them.
const SHIFT: u8 = 8;
/// How many acknowledgments go at once, and one for every two segments, when a
/// connection is new or was quiet: many senders go faster for each.
const QUICK: u8 = 64;
/// How long a single segment waits for something its acknowledgment can go
/// with.
const PATIENCE: Time = 40 * MILLISECOND;

/// How long the first segment waits for an answer before it is sent again
/// (RFC 6298).
const FIRST_TIMEOUT: Time = SECOND;
/// How much longer than a round trip an acknowledgment may take before what
/// was sent is taken for lost, at least. Above the time the common systems
/// wait with one.
const SHORTEST_TIMEOUT: Time = 200 * MILLISECOND;
const LONGEST_TIMEOUT: Time = 60 * SECOND;
/// Timeouts one after another, each twice as long as the one before, until
/// the other side is given up: about a quarter of an hour.
const GIVE_UP: u8 = 15;
/// How long the rest of what an application wrote may take to arrive once it
/// has let go of the connection. The other side could make it last for ever,
/// and the connection keeps its place and its memory for so long.
const LEAVES: Time = 10 * 60 * SECOND;

/// The segment size of a peer that names none (RFC 9293), and the smallest
/// that one is believed.
const UNNAMED_IPV4: u16 = 536;
const UNNAMED_IPV6: u16 = 1220;
const SMALLEST_SEGMENT: u16 = 88;
/// What the clocks take of a segment.
const CLOCKS: usize = 12;

/// Bytes written and not sent that are kept for the time until the
/// application writes again.
const LEAST_AHEAD: u64 = 128 * 1024;
const MOST_AHEAD: u64 = 1024 * 1024;

/// A round trip that took less went to the same machine or the same building.
const NEARBY: Time = MILLISECOND;
/// A connection's way is short when a round trip of its own took no longer
/// than this and the tunnel's other end is nearby. The trip was that long in
/// the queue of the other connections then.
const SHORT_WAY: Time = 5 * MILLISECOND;
/// It is another way by now when nothing came back sooner than this for a
/// second.
const LONG_WAY: Time = 20 * MILLISECOND;
/// How long what comes over a short way may wait for what came before it. All
/// of it waits in one queue, and a small page beside a few downloads waits for
/// all of theirs at every step.
const WAITS: Time = MILLISECOND;
/// A connection that brought less than this so far is a small one, and how long
/// after something of it has come the others leave the way to it: the next
/// comes when this end has answered.
const SMALL: u64 = 256 * 1024;
const SMALL_STAYS: Time = 3 * MILLISECOND;

/// The windows on a short way, which depend on who sends there.
#[derive(Debug, Clone, Copy)]
pub(super) struct Nearby {
    /// The least they are made. With less there are more acknowledgments and
    /// smaller bursts than the time is worth.
    pub least: u64,
    /// The most of them for as long as a small connection is there.
    pub beside_small: u64,
}

/// What all connections of a stack share.
#[derive(Debug)]
pub(super) struct Common {
    pub mtu: usize,
    /// The most one connection's window grows to, either way.
    pub window: u64,
    /// What came and has not been read, and what was written and has not
    /// arrived.
    pub memory: Arc<Memory>,
    /// Packets come faster than this end takes them, and have for a while:
    /// larger windows would make them wait longer and arrive no sooner.
    pub behind: AtomicBool,
    /// The tunnel's other end is nearby: a round trip of some connection took
    /// less than [`NEARBY`].
    pub nearby: AtomicBool,
    pub windows: Nearby,
    /// Until when a small connection is taken to be there.
    pub small_until: AtomicU64,
}

/// Where packets go.
pub(super) trait Outlet {
    /// How many there is room for now.
    fn room(&self) -> usize;
    /// Sends the packet of `size` bytes that `write` makes. There is room.
    fn packet(&mut self, size: usize, write: impl FnOnce(&mut [u8]));
}

/// Why a connection is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    /// Both sides have sent everything and said so.
    Finished,
    /// Nobody listens there, or there is no way.
    Refused,
    /// The other side has broken it off.
    Reset,
    /// The other side is gone.
    Silent,
    /// This end has broken it off.
    Dropped,
    /// The stack has stopped.
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// The first segment is out, or about to be.
    Opening,
    Open,
    Over(End),
}

/// The bytes from here on are not the first ones that were lost: until they
/// have arrived, lost ones are being sent again.
#[derive(Debug, Clone, Copy)]
struct Repair {
    until: u64,
    /// The clock when nothing was heard for too long, if that began it.
    timeout: Option<u32>,
}

#[derive(Debug)]
pub(super) struct Connection {
    ends: Ends,
    stage: Stage,

    // What this end sends.
    first: u32,
    /// Bytes before this were acknowledged, bytes before `next` were sent.
    acknowledged: u64,
    next: u64,
    /// From `acknowledged` on, as far as the application has written.
    out: Chain,
    out_holds: Holding,
    /// The application has written everything.
    finishing: bool,
    /// The other side takes bytes before this one, by a segment of its own
    /// that began at `edge_from`.
    edge: u64,
    edge_from: u64,
    their_shift: u8,
    segment: u16,
    sent: Sent,
    bbr: Bbr,
    repair: Option<Repair>,
    smoothed: Time,
    deviation: Time,
    /// Timeouts since anything was heard.
    silent: u8,
    /// One segment more than is allowed, to find out whether the last ones
    /// arrived; and it is out.
    probe: bool,
    probed: bool,
    /// Their window is closed: asks for it, and how often it has.
    ask: bool,
    asked: u8,

    // What it takes.
    their_first: u32,
    answered: bool,
    expected: u64,
    unread: Chain,
    later: Later,
    in_holds: Holding,
    their_end: Option<u64>,
    /// They may send bytes before this one.
    told: u64,
    /// The next byte expected when an acknowledgment was sent last. What came
    /// after `fresh` came one after another since.
    confirmed: u64,
    fresh: u64,
    window: u64,
    shift: u8,
    /// The bytes read before this round trip and the most that one brought.
    read_before: u64,
    read_most: u64,
    read_since: Time,
    /// The shortest round trip this way, and since when and where on what was told
    /// then is on its way. For a window on a short way.
    shortest: Time,
    round_since: Time,
    round_from: u64,
    round_to: u64,
    /// A round trip as the reader sees it.
    trip: Time,
    trip_at: Time,
    largest_in: usize,
    /// An acknowledgment is due now.
    owed: bool,
    quick: u8,
    last_in: Time,
    /// Bytes that came twice.
    twice: Option<(u64, u64)>,
    /// How often to acknowledge the same: a peer that does not read what is
    /// missing counts.
    repeats: u8,

    // What both sides can do.
    selective: bool,
    clocks: bool,
    clock: u32,
    their_clock: u32,
    their_clock_at: Time,

    // When to look again.
    timeout_at: Time,
    probe_at: Time,
    look_at: Time,
    pace_at: Time,
    answer_at: Time,

    /// The first segment is due.
    knock: bool,
    /// The last one is, with these flags.
    farewell: Option<u8>,
    /// The application has let go of the connection.
    alone: bool,
    /// Until when it may go on then. 0 before the time was looked at.
    leaves_at: Time,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Connection {
    pub(super) fn new(ends: Ends, common: &Common) -> Self {
        let largest = common.mtu - ends.network_header() - super::packet::TCP_HEADER;
        Self {
            ends,
            stage: Stage::Opening,
            first: rand::random(),
            acknowledged: 0,
            next: 0,
            out: Chain::new(0),
            out_holds: Holding::of(&common.memory),
            finishing: false,
            edge: 0,
            edge_from: 0,
            their_shift: 0,
            segment: largest as u16,
            sent: Sent::default(),
            bbr: Bbr::new(largest as u64),
            repair: None,
            smoothed: 0,
            deviation: 0,
            silent: 0,
            probe: false,
            probed: false,
            ask: false,
            asked: 0,
            their_first: 0,
            answered: false,
            expected: 0,
            unread: Chain::new(0),
            later: Later::default(),
            in_holds: Holding::of(&common.memory),
            their_end: None,
            told: FIRST_WINDOW,
            confirmed: 0,
            fresh: 0,
            window: FIRST_WINDOW,
            shift: 0,
            read_before: 0,
            read_most: 0,
            read_since: 0,
            shortest: NEVER,
            round_since: NEVER,
            round_from: 0,
            round_to: 0,
            trip: NEVER,
            trip_at: 0,
            largest_in: 0,
            owed: false,
            quick: QUICK,
            last_in: 0,
            twice: None,
            repeats: 0,
            selective: false,
            clocks: false,
            clock: rand::random(),
            their_clock: 0,
            their_clock_at: 0,
            timeout_at: NEVER,
            probe_at: NEVER,
            look_at: NEVER,
            pace_at: NEVER,
            answer_at: NEVER,
            knock: true,
            farewell: None,
            alone: false,
            leaves_at: NEVER,
            reader: None,
            writer: None,
        }
    }

    // ------------------------------------------------------ the application

    /// Whether the other side has answered; why not, if it will not.
    pub(super) fn opened(&self) -> Result<bool, End> {
        match self.stage {
            Stage::Over(end) if !self.answered => Err(end),
            _ => Ok(self.answered),
        }
    }

    pub(super) fn over(&self) -> Option<End> {
        match self.stage {
            Stage::Over(end) => Some(end),
            _ => None,
        }
    }

    /// Whether the connection is over and has nothing left to say.
    pub(super) fn gone(&self) -> bool {
        matches!(self.stage, Stage::Over(_)) && self.farewell.is_none()
    }

    /// Whether there may be something to send, or a closed window to wait
    /// for.
    pub(super) fn speaks(&self) -> bool {
        self.owes()
            || self.probe
            || self.sent.lost() != 0
            || (self.stage == Stage::Open
                && self.next < self.out.end() + u64::from(self.finishing)
                && (self.next < self.edge || self.waits_for_their_window()))
    }

    /// Nothing is on the way whose answer would say that their window is
    /// open, and nothing asks for it yet.
    fn waits_for_their_window(&self) -> bool {
        self.next == self.acknowledged && self.timeout_at == NEVER
    }

    /// Whether something is to be sent whatever the line takes.
    pub(super) fn owes(&self) -> bool {
        self.owed || self.knock || self.ask || self.farewell.is_some()
    }

    /// Hands over what came. `None`: nothing yet.
    pub(super) fn read(
        &mut self,
        out: &mut ReadBuf<'_>,
        now: Time,
        common: &Common,
    ) -> Option<Result<(), End>> {
        if !self.unread.is_empty() {
            self.unread.read(out, &mut self.in_holds);
            self.was_read(now, common);
            return Some(Ok(()));
        }
        if self.their_end == Some(self.unread.end()) {
            return Some(Ok(()));
        }
        match self.stage {
            Stage::Over(end) => Some(Err(end)),
            _ => None,
        }
    }

    pub(super) fn wait_to_read(&mut self, waker: &Waker) {
        set(&mut self.reader, waker);
    }

    /// Takes as many of `data` as there is room for.
    pub(super) fn write(&mut self, data: &[u8], now: Time, common: &Common) -> Result<usize, End> {
        if let Stage::Over(end) = self.stage {
            return Err(end);
        }
        let count = data.len().min(self.room(common) as usize);
        if count == 0 {
            return Ok(0);
        }
        if self.unsent() == 0 && self.sent.lost() == 0 && self.stage == Stage::Open {
            if self.sent.flying() == 0 {
                self.bbr.wake(now);
            }
            if self.sent.flying() < self.bbr.window() {
                self.sent.limit();
            }
        }
        self.out.push(&data[..count], &mut self.out_holds);
        Ok(count)
    }

    /// How much the application may write now.
    fn room(&self, common: &Common) -> u64 {
        let held = self.out.len() as u64;
        // However little is left, a connection always goes on.
        let least = if held == 0 {
            u64::from(self.segment)
        } else {
            0
        };
        self.ahead()
            .saturating_sub(self.unsent())
            .min(common.window.saturating_sub(held))
            .min(self.out_holds.room() as u64)
            .max(least)
    }

    pub(super) fn wait_to_write(&mut self, waker: &Waker) {
        set(&mut self.writer, waker);
    }

    /// The application has written everything it will.
    pub(super) fn finish(&mut self) {
        self.finishing = true;
        self.writer = None;
    }

    /// The application has let go of the connection. What it wrote before it
    /// said that this was all still arrives; otherwise the other side is told
    /// that the connection is broken off.
    pub(super) fn close(&mut self) {
        (self.reader, self.writer) = (None, None);
        self.alone = true;
        match self.stage {
            Stage::Over(_) => {}
            Stage::Opening => self.end(End::Dropped),
            Stage::Open if self.finishing && self.unread.is_empty() && self.later.is_empty() => {
                self.leaves_at = 0;
                self.settle();
            }
            Stage::Open => self.break_off(End::Dropped),
        }
        self.unread.clear(&mut self.in_holds);
        self.later.clear(&mut self.in_holds);
    }

    /// The stack stops: the connection is over, and the other side told so
    /// with a last segment if it is to be.
    pub(super) fn stop(&mut self, tell: bool) {
        match self.stage {
            Stage::Over(_) => {}
            Stage::Open if tell => self.break_off(End::Stopped),
            _ => self.end(End::Stopped),
        }
    }

    /// Who waits for something that has come about. Who waits for the
    /// connection to open waits to write.
    pub(super) fn wakers(&mut self, common: &Common) -> [Option<Waker>; 2] {
        let over = matches!(self.stage, Stage::Over(_));
        let readable = !self.unread.is_empty() || self.their_end == Some(self.unread.end());
        // Not for every little that arrives, unless that is all there is.
        let much = self.ahead() / 2;
        let writable = self.writer.is_some() && self.stage == Stage::Open && {
            let room = self.room(common);
            room >= much || (room != 0 && self.out.len() as u64 <= much)
        };
        [
            self.reader.take_if(|_| over || readable),
            self.writer.take_if(|_| over || writable),
        ]
    }

    /// How much is kept for the time until the application writes again.
    fn ahead(&self) -> u64 {
        (self.bbr.window() / 2).clamp(LEAST_AHEAD, MOST_AHEAD)
    }

    fn unsent(&self) -> u64 {
        self.out.end().saturating_sub(self.next)
    }

    fn break_off(&mut self, end: End) {
        self.end(end);
        self.farewell = Some(RST);
    }

    fn end(&mut self, end: End) {
        self.stage = Stage::Over(end);
        self.out.clear(&mut self.out_holds);
        self.later.clear(&mut self.in_holds);
        self.sent = Sent::default();
        self.repair = None;
        (self.owed, self.knock, self.ask, self.probe) = (false, false, false, false);
        self.farewell = None;
        self.timeout_at = NEVER;
        self.probe_at = NEVER;
        self.look_at = NEVER;
        self.pace_at = NEVER;
        self.answer_at = NEVER;
        self.leaves_at = NEVER;
    }
}

impl Connection {
    // ----------------------------------------------------------- what comes

    /// The number of our byte `place` in the segments.
    fn number(&self, place: u64) -> u32 {
        self.first.wrapping_add(1).wrapping_add(place as u32)
    }

    fn clock(&self, now: Time) -> u32 {
        self.clock.wrapping_add((now / MILLISECOND) as u32)
    }

    /// Takes a segment that came. Whether it is this connection's: one of
    /// before it may have had the same ends, and the other side has it still.
    pub(super) fn receive(&mut self, segment: &Segment<'_>, now: Time) -> bool {
        match self.stage {
            Stage::Over(_) => {}
            Stage::Opening => {
                if segment.has(ACK) && segment.acknowledged != self.number(0) {
                    if self.silent == 0 && !segment.has(RST) {
                        // Once that one is gone, this one may begin.
                        self.timeout_at = now;
                    }
                    return false;
                }
                if self.accept(segment, now) && !segment.data.is_empty() {
                    self.take(segment, 0, now);
                }
            }
            Stage::Open => self.receive_open(segment, now),
        }
        true
    }

    fn receive_open(&mut self, segment: &Segment<'_>, now: Time) {
        // Where it begins, from the next byte expected, and where it ends.
        let next = self
            .their_first
            .wrapping_add(1)
            .wrapping_add(self.expected as u32);
        let ahead = i64::from(segment.sequence.wrapping_sub(next) as i32);
        let end = ahead + segment.data.len() as i64 + i64::from(segment.has(FIN));
        let clocks = segment.options.clocks.filter(|_| self.clocks);
        if let Some((theirs, _)) = clocks {
            // From before the numbers began anew (RFC 7323), unless nothing
            // came for longer than the clock can tell.
            if (theirs.wrapping_sub(self.their_clock) as i32) < 0
                && now - self.their_clock_at < 24 * 24 * 3600 * SECOND
                && !segment.has(RST)
            {
                self.owed = true;
                return;
            }
        }
        // It has to touch what was not acknowledged yet and what they were
        // told that they may send.
        let confirmed = self.confirmed as i64 - self.expected as i64;
        let window = self.told.saturating_sub(self.expected) as i64;
        if end < confirmed || ahead > window {
            if !segment.has(RST) {
                self.owed = true;
                if ahead < 0 {
                    self.came_twice(ahead, segment.data);
                }
            }
            return;
        }
        if segment.has(RST) {
            // Who only guesses hits the window sooner than the very byte. The
            // other side, asked, answers with that one (RFC 5961).
            if ahead == 0 {
                self.end(End::Reset);
            } else {
                self.owed = true;
            }
            return;
        }
        if segment.has(SYN) {
            self.owed = true;
            return;
        }
        if !segment.has(ACK) {
            return;
        }
        if let Some((theirs, _)) = clocks.filter(|_| ahead <= confirmed) {
            self.their_clock = theirs;
            self.their_clock_at = now;
        }
        let place = self.expected.saturating_add_signed(ahead);
        if !self.acknowledge(segment, place, now) {
            return;
        }
        if end != ahead {
            if self.alone && end > 0 && !segment.data.is_empty() {
                // Nobody is there to read it.
                self.break_off(End::Dropped);
                return;
            }
            self.take(segment, ahead, now);
        }
        self.settle();
    }

    /// Takes the other side's first segment. Whether the connection is open.
    fn accept(&mut self, segment: &Segment<'_>, now: Time) -> bool {
        if !segment.has(ACK) {
            return false;
        }
        if segment.has(RST) {
            self.end(End::Refused);
            return false;
        }
        if !segment.has(SYN) {
            return false;
        }
        let options = &segment.options;
        self.stage = Stage::Open;
        self.answered = true;
        self.their_first = segment.sequence;
        self.edge = u64::from(segment.window);
        self.selective = options.selective;
        if let Some(shift) = options.shift {
            self.shift = SHIFT;
            self.their_shift = shift.min(14);
        }
        // How long the answer took: since the segment was sent, if that was
        // once, or else by the clock that it was sent with.
        let mut trip =
            (self.silent == 0).then(|| (now + FIRST_TIMEOUT).saturating_sub(self.timeout_at));
        if let Some((theirs, ours)) = options.clocks {
            self.clocks = true;
            self.their_clock = theirs;
            self.their_clock_at = now;
            trip = trip.or_else(|| self.since(ours, now));
        }
        let trip = trip.map(|trip| trip.max(1));
        if let Some(trip) = trip {
            self.took(trip);
        }
        let unnamed = if self.ends.local.is_ipv4() {
            UNNAMED_IPV4
        } else {
            UNNAMED_IPV6
        };
        let largest = options.largest.unwrap_or(unnamed).max(SMALLEST_SEGMENT);
        self.segment = self.segment.min(largest) - if self.clocks { CLOCKS as u16 } else { 0 };
        self.bbr.open(u64::from(self.segment), trip, now);
        self.silent = 0;
        self.timeout_at = NEVER;
        self.last_in = now;
        self.read_since = now;
        self.owed = true;
        true
    }

    /// The time since our clock was `then`; `None` if it never was.
    fn since(&self, then: u32, now: Time) -> Option<Time> {
        let passed = Time::from(self.clock(now).wrapping_sub(then)) * MILLISECOND;
        (passed <= now).then_some(passed)
    }

    /// A moment before which everything was sent that says our clock was
    /// `then`.
    fn sent_before(&self, then: u32, now: Time) -> Option<Time> {
        let passed = self.since(then, now)?;
        Some((now - passed) / MILLISECOND * MILLISECOND + MILLISECOND)
    }

    /// Takes a round trip into what is known of them (RFC 6298).
    fn took(&mut self, trip: Time) {
        self.shortest = self.shortest.min(trip);
        if self.smoothed == 0 {
            self.smoothed = trip;
            self.deviation = trip / 2;
        } else {
            self.deviation = (3 * self.deviation + self.smoothed.abs_diff(trip)) / 4;
            self.smoothed = ((7 * self.smoothed + trip) / 8).max(1);
        }
    }

    /// Takes what `segment`, which begins at `place` of theirs, says of what
    /// this end has sent. Whether the rest of the segment counts.
    fn acknowledge(&mut self, segment: &Segment<'_>, place: u64, now: Time) -> bool {
        let ahead = segment
            .acknowledged
            .wrapping_sub(self.number(self.acknowledged)) as i32;
        if ahead < 0 {
            // One that others have overtaken.
            return true;
        }
        let to = self.acknowledged + ahead as u64;
        if to > self.next {
            self.owed = true;
            return false;
        }
        let advanced = to > self.acknowledged;
        let edge = to + (u64::from(segment.window) << self.their_shift);
        if advanced
            || place > self.edge_from
            || (place == self.edge_from && (edge > self.edge || segment.window == 0))
        {
            self.edge = edge;
            self.edge_from = place;
        }
        let ranges = segment.options.ranges();
        if !advanced && (ranges.is_empty() || !self.selective) {
            if self.next == self.acknowledged {
                // An answer to the question for their window.
                self.silent = 0;
                self.timeout_at = NEVER;
            }
            return true;
        }
        let ours = segment.options.clocks.filter(|_| self.clocks);
        let before = self.sent.flying();
        let mut told = Delivery::default();
        if advanced {
            told.sent_before = ours.and_then(|(_, ours)| self.sent_before(ours, now));
            self.sent.arrived(self.acknowledged, to, now, &mut told);
            told.sent_before = None;
            self.acknowledged = to;
            self.out.release(to, &mut self.out_holds);
            self.silent = 0;
        }
        if self.selective {
            self.arrived_early(ranges, now, &mut told);
        }
        if let (true, Some((_, ours)), Some(repair)) = (advanced, ours, &mut self.repair) {
            let sent_before = repair
                .timeout
                .take()
                .is_some_and(|then| (ours.wrapping_sub(then) as i32) < 0);
            if sent_before {
                // It answers what was sent before the silence, not what was
                // sent again after it (RFC 3522).
                self.repair = None;
                self.sent.take_back();
                self.bbr.heard_after_all();
            }
        }
        let by_clock = || ours.and_then(|(_, ours)| self.since(ours, now));
        let trip = told.trip.or_else(|| by_clock().filter(|_| advanced));
        if let Some(trip) = trip {
            self.took(trip);
        }
        if advanced || told.bytes != 0 {
            self.probed = false;
            self.learn(before, &told, trip, now);
            self.set_timers(now);
        }
        true
    }

    /// Takes the ranges of a selective acknowledgment.
    fn arrived_early(&mut self, ranges: &[(u32, u32)], now: Time, told: &mut Delivery) {
        let mut places = [(0, 0); super::packet::RANGES];
        let first = self.number(self.acknowledged);
        let on_the_way = self.next - self.acknowledged;
        let mut count = 0;
        for (index, &(from, to)) in ranges.iter().enumerate() {
            let (from, to) = (from.wrapping_sub(first), to.wrapping_sub(first));
            let known = from as i32;
            if index == 0 && known < 0 && (to as i32) <= 0 {
                // They have had this before: what was sent again was late.
                self.sent.be_patient();
            } else if known >= 0 && from < to && u64::from(to) <= on_the_way {
                places[count] = (u64::from(from), u64::from(to));
                count += 1;
            }
        }
        // The first ones first, or what is told next would look late.
        let places = &mut places[..count];
        places.sort_unstable();
        for &(from, to) in places.iter() {
            self.sent
                .arrived(self.acknowledged + from, self.acknowledged + to, now, told);
        }
    }

    /// Finds out what was lost, and tells the sender what it may do.
    fn learn(&mut self, before: u64, told: &Delivery, trip: Option<Time>, now: Time) {
        let shortest = self.bbr.shortest();
        let rate = self.sent.rate(told, shortest);
        let (lost, look) = self.sent.judge(
            now,
            shortest,
            self.smoothed,
            (self.silent == 0).then(|| self.late()),
            self.repair.is_some(),
            u64::from(self.segment),
        );
        self.look_at = look.unwrap_or(NEVER);
        if self
            .repair
            .is_some_and(|repair| self.acknowledged >= repair.until)
        {
            self.repair = None;
        }
        if lost != 0 && self.repair.is_none() {
            self.repair = Some(Repair {
                until: self.next,
                timeout: None,
            });
        }
        self.bbr.acknowledged(Told {
            now,
            arrived: told.bytes,
            lost,
            before,
            flying: self.sent.flying(),
            delivered: self.sent.delivered(),
            rate,
            trip,
            repairing: self.repair.is_some(),
        });
        if self.bbr.holds_back() {
            self.sent.limit();
        }
        self.sent.rest();
    }

    /// Takes the data of a segment, which begins `ahead` bytes after the next
    /// one expected, and the end if it has that.
    fn take(&mut self, segment: &Segment<'_>, ahead: i64, now: Time) {
        let mut data = segment.data;
        self.largest_in = self.largest_in.max(data.len());
        self.see_the_trip(segment, now);
        if now - self.last_in > SECOND {
            // They begin to send anew, and faster if they are answered.
            self.quick = QUICK;
            if now - self.last_in > 10 * SECOND {
                // The window they had they still have; a new one they earn.
                self.window = FIRST_WINDOW;
                self.read_most = 0;
            }
        }
        self.last_in = now;
        let mut start = self.expected.saturating_add_signed(ahead);
        if ahead < 0 {
            let known = (-ahead) as usize;
            if known >= data.len() {
                if !data.is_empty() {
                    self.came_twice(ahead, data);
                }
                self.owed = true;
                data = &[];
            } else {
                data = &data[known..];
            }
            start = self.expected;
        }
        // No further than they were told, nor than they said there is.
        let limit = self.told.min(self.their_end.unwrap_or(u64::MAX));
        let room = limit.saturating_sub(start);
        let whole = data.len() as u64 <= room;
        if !whole {
            data = &data[..room as usize];
            self.owed = true;
        }
        let waited_for = start == self.expected && self.unread.is_empty();
        if !waited_for && !self.in_holds.has_room() {
            // Dropped, to be sent again when somebody has read something. What
            // a reader waits for is not, or nobody would.
            self.owed = true;
            return;
        }
        if start != self.expected {
            self.owed = true;
            if !self.selective {
                self.repeats = (self.repeats + 1).min(8);
            }
            if !data.is_empty() && self.later.insert(start, data, &mut self.in_holds) {
                self.came_twice(ahead, data);
            }
        } else if !data.is_empty() {
            self.unread.push(data, &mut self.in_holds);
            self.expected += data.len() as u64;
            // An answer at once when something is missing still, or no more.
            self.owed |= !self.later.is_empty();
            while let Some(part) = self.later.take(self.expected) {
                self.unread.join(part, &mut self.in_holds);
                self.expected = self.unread.end();
                self.fresh = self.expected;
            }
        }
        if segment.has(FIN)
            && whole
            && self.their_end.is_none()
            && ahead + (segment.data.len() as i64) >= 0
        {
            self.their_end = Some(start + data.len() as u64);
        }
        if self.their_end == Some(self.expected) {
            self.expected += 1;
            self.later.clear(&mut self.in_holds);
            self.owed = true;
        }
        if self.quick != 0 || self.expected - self.confirmed >= 2 * self.largest_in as u64 {
            self.owed = true;
        } else if self.answer_at == NEVER {
            self.answer_at = now + PATIENCE;
        }
    }

    /// Bytes came that had come before: the other side is told, and learns
    /// that it sent them again too soon (RFC 2883).
    fn came_twice(&mut self, ahead: i64, data: &[u8]) {
        let from = self.expected as i64 + ahead;
        if from >= 0 && !data.is_empty() {
            self.twice = Some((from as u64, from as u64 + data.len() as u64));
        }
    }

    /// How long a round trip is for who only reads: since what the other side
    /// answers was sent. The shortest of the last second, as it may have had
    /// nothing to send for a while.
    fn see_the_trip(&mut self, segment: &Segment<'_>, now: Time) {
        let Some((_, ours)) = segment.options.clocks.filter(|_| self.clocks) else {
            return;
        };
        let Some(trip) = self.since(ours, now) else {
            return;
        };
        let trip = trip.max(MILLISECOND);
        if trip <= self.trip || now - self.trip_at > SECOND {
            self.trip = trip;
            self.trip_at = now;
        }
    }

    /// Whether everything is said, now that something came or the
    /// application has let go.
    fn settle(&mut self) {
        if self.stage != Stage::Open || !self.finishing || self.acknowledged <= self.out.end() {
            return;
        }
        if self.their_end.is_some_and(|end| self.expected > end) {
            let owed = self.owed;
            self.end(End::Finished);
            self.farewell = owed.then_some(ACK);
        } else if self.alone {
            // All has arrived; nobody waits for the other side's.
            self.break_off(End::Dropped);
        }
    }

    /// A packet of ours was not delivered.
    pub(super) fn undelivered(&mut self, what: Undelivered, now: Time) {
        if self.stage == Stage::Opening {
            if what.sequence == self.first && what.largest.is_none() {
                self.end(End::Refused);
            }
            return;
        }
        let ahead = what.sequence.wrapping_sub(self.number(self.acknowledged));
        if self.stage != Stage::Open || u64::from(ahead) >= self.next - self.acknowledged {
            return;
        }
        let Some(largest) = what.largest else {
            // They may be back before the connection is given up.
            return;
        };
        let around = self.ends.network_header() + super::packet::TCP_HEADER + self.options_size();
        let segment = (largest as usize)
            .saturating_sub(around)
            .max(usize::from(SMALLEST_SEGMENT));
        if segment < usize::from(self.segment) {
            self.segment = segment as u16;
            self.bbr.shorten(segment as u64);
            // What was too large is gone, and what is as large goes the same
            // way: all of it is sent again in smaller pieces.
            self.sent.give_up(self.acknowledged, now, 0);
            self.repair.get_or_insert(Repair {
                until: self.next,
                timeout: None,
            });
        }
    }

    /// The packets go another way from now on: what was on the way is most
    /// likely lost, and nothing is known of the new one.
    pub(super) fn way_changed(&mut self, now: Time) {
        if self.stage != Stage::Open {
            self.knock |= self.stage == Stage::Opening;
            return;
        }
        self.silent = 0;
        self.shortest = NEVER;
        self.round_since = NEVER;
        self.read_most = 0;
        self.read_before = self.unread.start();
        self.read_since = now;
        self.bbr = Bbr::new(u64::from(self.segment));
        self.bbr.open(u64::from(self.segment), None, now);
        if self.next != self.acknowledged {
            self.sent.give_up(self.acknowledged, now, 0);
            self.repair = Some(Repair {
                until: self.next,
                timeout: None,
            });
            self.timeout_at = now + self.timeout();
        }
        if now - self.last_in < 10 * SECOND {
            // Three of the same tell the other side to send again what it
            // sent the old way.
            self.owed = true;
            self.repeats = 3;
        }
    }

    // -------------------------------------------------------------- the time

    /// When something is to be done next if nothing comes.
    pub(super) fn due(&self) -> Time {
        self.timeout_at
            .min(self.probe_at)
            .min(self.look_at)
            .min(self.pace_at)
            .min(self.answer_at)
            .min(self.leaves_at)
    }

    /// Does what is due.
    pub(super) fn expire(&mut self, now: Time) {
        if self.answer_at <= now {
            self.answer_at = NEVER;
            self.owed = true;
        }
        if self.pace_at <= now {
            self.pace_at = NEVER;
        }
        if self.look_at <= now {
            self.look_at = NEVER;
            self.learn(self.sent.flying(), &Delivery::default(), None, now);
        }
        if self.probe_at <= now {
            self.probe_at = NEVER;
            self.probe = true;
        }
        if self.timeout_at <= now {
            self.timeout_at = NEVER;
            self.heard_nothing(now);
        }
        if self.leaves_at == 0 {
            self.leaves_at = now + LEAVES;
        } else if self.leaves_at <= now {
            self.break_off(End::Dropped);
        }
    }

    fn heard_nothing(&mut self, now: Time) {
        self.silent += 1;
        if self.silent > GIVE_UP {
            self.end(End::Silent);
        } else if self.stage == Stage::Opening {
            self.knock = true;
        } else if self.next == self.acknowledged {
            self.ask = true;
            self.asked = (self.asked + 1).min(GIVE_UP);
        } else {
            self.sent
                .give_up(self.acknowledged, now, self.smoothed + self.smoothed / 4);
            let first = self.repair.and_then(|repair| repair.timeout);
            self.repair = Some(Repair {
                until: self.next,
                timeout: Some(first.unwrap_or_else(|| self.clock(now))),
            });
            self.look_at = NEVER;
            self.probe = false;
            self.bbr.silence(self.sent.flying());
        }
    }

    /// How long what was sent again may take before it is sent once more.
    fn late(&self) -> Time {
        self.smoothed + (4 * self.deviation).max(self.smoothed / 4 + 5 * MILLISECOND)
    }

    /// How long to wait for an acknowledgment.
    fn timeout(&self) -> Time {
        let wait = if self.smoothed == 0 {
            FIRST_TIMEOUT
        } else {
            self.smoothed + (4 * self.deviation).max(SHORTEST_TIMEOUT)
        };
        (wait << self.silent.min(GIVE_UP)).min(LONGEST_TIMEOUT)
    }

    /// Waits anew for what is on the way.
    fn set_timers(&mut self, now: Time) {
        (self.timeout_at, self.probe_at) = (NEVER, NEVER);
        if self.next != self.acknowledged {
            self.timeout_at = now + self.timeout();
            self.set_probe(now);
        }
    }

    /// If the last segments are lost, nothing after them tells so. One more
    /// does, sooner than the timeout would (RFC 8985).
    fn set_probe(&mut self, now: Time) {
        self.probe_at = NEVER;
        if self.probed || self.repair.is_some() || self.sent.has_gaps() {
            return;
        }
        let answer = if self.sent.flying() <= u64::from(self.segment) {
            // The other side may wait with it as well.
            SHORTEST_TIMEOUT
        } else {
            2 * MILLISECOND
        };
        let wait = 2 * self.smoothed + answer;
        if wait < self.timeout() {
            self.probe_at = now + wait;
        }
    }

    // --------------------------------------------------------- what is sent

    /// Sends what there is to say. Whether there is more than there is room
    /// for.
    pub(super) fn send(&mut self, now: Time, common: &Common, outlet: &mut impl Outlet) -> bool {
        match self.stage {
            Stage::Over(_) => {
                if self.farewell.is_some() && outlet.room() == 0 {
                    return true;
                }
                if let Some(flags) = self.farewell.take() {
                    self.say(flags | ACK, self.next, now, common, outlet);
                }
                return false;
            }
            Stage::Opening => {
                if self.knock && outlet.room() == 0 {
                    return true;
                }
                if std::mem::take(&mut self.knock) {
                    self.greet(now, common, outlet);
                }
                return false;
            }
            Stage::Open => {}
        }
        // What is missing is told by itself; that something came goes with
        // what is sent.
        if self.owed && (!self.later.is_empty() || self.twice.is_some() || self.repeats != 0) {
            if outlet.room() == 0 {
                return true;
            }
            self.answer(now, common, outlet);
        }
        if self.send_data(now, common, outlet) {
            return true;
        }
        if self.ask {
            if outlet.room() == 0 {
                return true;
            }
            // A byte they have had makes them say what they expect, and how
            // much they take.
            self.ask = false;
            self.say(ACK, self.next.wrapping_sub(1), now, common, outlet);
            self.timeout_at = now + (self.timeout() << self.asked).min(LONGEST_TIMEOUT);
        }
        if self.owed {
            if outlet.room() == 0 {
                return true;
            }
            self.answer(now, common, outlet);
        }
        false
    }

    fn send_data(&mut self, now: Time, common: &Common, outlet: &mut impl Outlet) -> bool {
        self.pace_at = NEVER;
        let segment = u64::from(self.segment);
        loop {
            let data_end = self.out.end();
            let end = data_end + u64::from(self.finishing);
            let lost = self.sent.first_lost();
            let (from, to) = lost.unwrap_or((self.next, end.min(self.edge)));
            if from >= to {
                break;
            }
            let packets = outlet.room() as u64;
            if packets == 0 {
                return true;
            }
            let room = match self.bbr.allowance(now, self.sent.flying()) {
                Ok(room) => room,
                Err(_) if self.probe => segment,
                Err(at) => {
                    self.pace_at = at.unwrap_or(NEVER);
                    return false;
                }
            };
            let mut count = (to - from).min(room).min(packets * segment);
            if from + count < to || (lost.is_none() && to < end) {
                // More comes after it, so whole segments, unless nothing is
                // on the way whose arrival would make room for one.
                let whole = count - count % segment;
                if whole != 0 {
                    count = whole;
                } else if self.sent.flying() != 0 {
                    return false;
                }
            }
            if to > data_end && from + count == data_end {
                // The end goes with the last data.
                count += 1;
            }
            self.emit(from, from + count, now, common, outlet);
            if lost.is_some() {
                let again = self.sent.resend(count, now);
                self.timeout_at = now + self.timeout();
                if self.silent == 0 {
                    let late = super::sent::doubled(self.late(), again);
                    self.look_at = self.look_at.min(now + late);
                }
            } else {
                self.sent.send(from, from + count, now);
                self.next = from + count;
                self.asked = 0;
                if self.timeout_at == NEVER {
                    self.timeout_at = now + self.timeout();
                }
                self.probed |= std::mem::take(&mut self.probe);
                self.set_probe(now);
            }
            self.bbr.sent(count, now);
        }
        if self.probe {
            // There is nothing new to find out with.
            if outlet.room() == 0 {
                return true;
            }
            self.probe = false;
            self.probed = true;
            if let Some((from, to)) = self.sent.resend_last(segment, now) {
                self.emit(from, to, now, common, outlet);
                self.bbr.sent(to - from, now);
            }
            self.timeout_at = now + self.timeout();
        }
        if self.waits_for_their_window() && self.next < self.out.end() + u64::from(self.finishing) {
            // Their window is closed, and that it opens may get lost.
            self.timeout_at = now + (self.timeout() << self.asked).min(LONGEST_TIMEOUT);
        }
        false
    }

    /// Sends bytes `from..to`, the last of which may be the end.
    fn emit(&mut self, from: u64, to: u64, now: Time, common: &Common, outlet: &mut impl Outlet) {
        let header = self.header(now, common);
        let options = self.options(now);
        let around = self.ends.network_header() + super::packet::TCP_HEADER + options.len();
        let data_end = self.out.end();
        let mut at = from;
        while at < to {
            let size = (data_end.min(to) - at).min(u64::from(self.segment));
            let mut flags = ACK;
            let mut next = at + size;
            if next == data_end {
                if size != 0 {
                    flags |= PSH;
                }
                if to > data_end {
                    flags |= FIN;
                    next += 1;
                }
            }
            let header = Header {
                sequence: self.number(at),
                flags,
                ..header
            };
            outlet.packet(around + size as usize, |bytes| {
                self.ends
                    .write_segment(bytes, header, &options, |data| self.out.copy(at, data));
            });
            at = next;
        }
    }

    /// The first segment.
    fn greet(&mut self, now: Time, common: &Common, outlet: &mut impl Outlet) {
        let around = self.ends.network_header() + super::packet::TCP_HEADER;
        let options = Written::opening((common.mtu - around) as u16, SHIFT, self.clock(now));
        let header = Header {
            sequence: self.first,
            flags: SYN,
            window: FIRST_WINDOW as u16,
            ..Header::default()
        };
        outlet.packet(around + options.len(), |bytes| {
            self.ends.write_segment(bytes, header, &options, |_| {});
        });
        self.timeout_at = now + (FIRST_TIMEOUT << self.silent).min(LONGEST_TIMEOUT);
    }

    /// Tells what came.
    fn answer(&mut self, now: Time, common: &Common, outlet: &mut impl Outlet) {
        let all = self.expected;
        let mut place = self.confirmed.max(self.fresh) + 2 * self.largest_in as u64;
        while self.quick > 1 && place < all && self.largest_in != 0 && outlet.room() > 1 {
            self.expected = place;
            self.say(ACK, self.next, now, common, outlet);
            place += 2 * self.largest_in as u64;
            self.quick -= 1;
        }
        self.expected = all;
        for _ in 0..self.repeats.max(1) {
            if outlet.room() == 0 {
                break;
            }
            self.say(ACK, self.next, now, common, outlet);
        }
        self.repeats = 0;
        self.twice = None;
        self.quick = self.quick.saturating_sub(1);
    }

    /// Sends a segment without data.
    fn say(&mut self, flags: u8, place: u64, now: Time, common: &Common, outlet: &mut impl Outlet) {
        let header = Header {
            sequence: self.number(place),
            flags,
            ..self.header(now, common)
        };
        let mut options = self.options(now);
        if self.selective && flags == ACK {
            let first = self.their_first.wrapping_add(1);
            let number = |place: u64| first.wrapping_add(place as u32);
            options.add_ranges(
                self.twice
                    .into_iter()
                    .chain(self.later.ranges())
                    .map(|(from, to)| (number(from), number(to))),
            );
        }
        let around = self.ends.network_header() + super::packet::TCP_HEADER;
        outlet.packet(around + options.len(), |bytes| {
            self.ends.write_segment(bytes, header, &options, |_| {});
        });
    }

    fn options_size(&self) -> usize {
        if self.clocks {
            CLOCKS
        } else {
            0
        }
    }

    fn options(&self, now: Time) -> Written {
        if self.clocks {
            Written::clocks(self.clock(now), self.their_clock)
        } else {
            Written::NONE
        }
    }

    /// What every segment says of what came, which is then told.
    fn header(&mut self, now: Time, common: &Common) -> Header {
        let edge = self.offer(now, common);
        // Rounded up: what they were told once they may use.
        let window = edge
            .saturating_sub(self.expected)
            .div_ceil(1 << self.shift)
            .min(u64::from(u16::MAX));
        self.told = self.told.max(self.expected + (window << self.shift));
        self.owed = false;
        self.answer_at = NEVER;
        if common.windows.beside_small == 0 && self.leaves(now, common) {
            self.answer_at = common.small_until.load(Ordering::Relaxed);
        }
        self.confirmed = self.expected;
        Header {
            sequence: 0,
            acknowledged: self
                .their_first
                .wrapping_add(1)
                .wrapping_add(self.expected as u32),
            flags: ACK,
            window: window as u16,
        }
    }

    /// The byte before which they may send: as many after the next one as the
    /// connection's window has room for and its share of the memory. Steps
    /// smaller than a segment are not worth telling.
    fn offer(&self, now: Time, common: &Common) -> u64 {
        let unread = self.unread.len() as u64;
        let free = self.in_holds.room();
        let mut window = self.window;
        if self.leaves(now, common) {
            if common.windows.beside_small == 0 {
                return self.told;
            }
            window = window.min(common.windows.beside_small);
        }
        let mut room = window.saturating_sub(unread).min(free as u64);
        if unread == 0 {
            room = room.max(2 * common.mtu as u64);
        }
        let edge = self.expected + room;
        if edge < self.told + (self.window / 2).min(common.mtu as u64) {
            self.told
        } else {
            edge
        }
    }

    fn leaves(&self, now: Time, common: &Common) -> bool {
        now < common.small_until.load(Ordering::Relaxed)
            && self.expected >= SMALL
            && self.short_way(common).is_some()
    }

    /// The application has read something: the window grows with what it
    /// reads in a round trip, so that the other side can go on sending while
    /// the acknowledgments travel, and faster than before.
    fn was_read(&mut self, now: Time, common: &Common) {
        if let Some(way) = self.short_way(common) {
            let lately = xray_transport::lab_knob!("GL_WGLATELY", 0) as Time;
            let small = now < common.small_until.load(Ordering::Relaxed) + 100 * MILLISECOND && now > 200 * MILLISECOND;
            let waits = if lately != 0 && small { lately } else { xray_transport::lab_knob!("GL_WGWAITS", 1000) as Time };
            self.fit(way + waits, now, common);
        } else {
            self.grow(now, common);
        }
        // They are told at once when they may send twice what they knew of.
        let known = self.told.saturating_sub(self.expected);
        let offered = self.offer(now, common).saturating_sub(self.expected);
        if self.stage == Stage::Open
            && self.their_end.is_none()
            && offered >= 2 * known
            && offered - known >= 2 * self.largest_in as u64
        {
            self.owed = true;
        }
    }

    /// What it has brought so far, and that it is open.
    pub(super) fn brought(&self) -> u64 {
        self.expected + u64::from(self.stage != Stage::Opening)
    }

    /// Something came: the others leave the way to a small connection.
    pub(super) fn asks_for_the_way(&self, now: Time, common: &Common) {
        if self.expected < SMALL && self.shortest < LONG_WAY {
            let until = now + xray_transport::lab_knob!("GL_WGSTAYS", 3000) as Time;
            common.small_until.store(until, Ordering::Relaxed);
        }
    }

    /// How long the way there and back is, if it is a short one.
    fn short_way(&self, common: &Common) -> Option<Time> {
        let longer = self.trip != NEVER && self.trip >= LONG_WAY;
        if self.shift == 0 || self.shortest >= SHORT_WAY || longer {
            return None;
        }
        let nearby = common.nearby.load(Ordering::Relaxed);
        if self.shortest < NEARBY && !nearby {
            common.nearby.store(true, Ordering::Relaxed);
        }
        (nearby || self.shortest < NEARBY).then_some(self.shortest)
    }

    /// On a short way the window holds what comes in `time`. A larger one
    /// brings nothing sooner: the bytes wait in a queue, and with them what
    /// other connections are sent.
    fn fit(&mut self, time: Time, now: Time, common: &Common) {
        if self.expected < self.round_to {
            return;
        }
        if self.round_since != NEVER {
            let took = (now - self.round_since).max(1);
            let came = self.expected - self.round_from;
            let fits = (came * time / took).clamp(self.window / 2, self.window * 2);
            self.window = fits.clamp(common.windows.least, common.window);
        }
        self.round_since = now;
        self.round_from = self.expected;
        self.round_to = self.told;
    }

    /// On a longer way the window grows with what is read in a round trip.
    fn grow(&mut self, now: Time, common: &Common) {
        let trip = if self.trip == NEVER {
            self.smoothed.max(MILLISECOND)
        } else {
            self.trip
        };
        if now - self.read_since >= trip {
            let read = self.unread.start() - self.read_before;
            let behind = common.behind.load(Ordering::Relaxed);
            if read > self.read_most && !behind && self.shift != 0 {
                let read = read.min(common.window);
                let most = self.read_most.max(FIRST_WINDOW / 4);
                let mut window = 2 * read + 16 * self.largest_in as u64;
                window += 2 * window * read.saturating_sub(most) / most;
                self.window = self.window.max(window.min(common.window));
                self.read_most = read;
            }
            self.read_before = self.unread.start();
            self.read_since = now;
        }
    }
}

fn set(slot: &mut Option<Waker>, waker: &Waker) {
    match slot {
        Some(known) if known.will_wake(waker) => {}
        _ => *slot = Some(waker.clone()),
    }
}

#[cfg(test)]
impl Connection {
    /// Whether everything this end takes for arrived is at the other one.
    pub(super) fn agrees_with(&self, other: &Self) -> bool {
        let mut at = self.acknowledged;
        self.sent.open_ranges(self.next).all(|(from, to)| {
            let arrived = at..from;
            at = to;
            arrived.is_empty()
                || arrived.end <= other.expected
                || other
                    .later
                    .has_all(arrived.start.max(other.expected), arrived.end)
        })
    }
}
