//! A peer that says exactly what a test has it say, one segment at a time.

use super::super::memory::Holding;
use super::super::packet::{Undelivered, FIN, PSH, RANGES, RST};
use super::super::sent::Time;
use super::super::tcp::{Connection, End, NEVER};
use super::*;
use std::task::Waker;
use tokio::io::ReadBuf;

const MTU: usize = 1420;
const MILLISECOND: Time = 1_000;
const SECOND: Time = 1_000_000;
/// How long the peer's first answer takes.
const TRIP: Time = 10 * MILLISECOND;

/// What the peer says of itself in its first segment.
#[derive(Debug, Clone, Copy)]
struct Can {
    largest: Option<u16>,
    shift: Option<u8>,
    selective: bool,
    clocks: bool,
}

/// What the common systems do.
const ALL: Can = Can {
    largest: Some(1380),
    shift: Some(7),
    selective: true,
    clocks: true,
};
const NOTHING: Can = Can {
    largest: Some(1380),
    shift: None,
    selective: false,
    clocks: false,
};

/// A segment that was sent, its numbers as places in the two streams.
#[derive(Debug)]
struct Seen {
    from: u64,
    data: Vec<u8>,
    flags: u8,
    acknowledged: u64,
    window: u16,
    ranges: Vec<(u64, u64)>,
    clocks: Option<(u32, u32)>,
}

struct Peer {
    now: Time,
    common: Common,
    connection: Connection,
    /// The connection's ends as the peer has them.
    ends: Ends,
    can: Can,
    /// The number of the peer's first segment, and of the connection's.
    first: u32,
    theirs: u32,
    /// The connection's clock as it came last.
    clock: u32,
    /// The window the peer tells.
    window: u16,
    /// Where the peer's next segment begins.
    said: u64,
    most_told: u64,
}

impl Peer {
    /// One whose answer to the first segment is still to come.
    fn opening(limits: FlowLimits, can: Can) -> Self {
        let near = "10.44.0.2:40000".parse().unwrap();
        let far = "198.51.100.7:443".parse().unwrap();
        let common = common(limits, MTU);
        let mut peer = Self {
            now: SECOND,
            connection: Connection::new(Ends::new(near, far), &common),
            common,
            ends: Ends::new(far, near),
            can,
            first: 0xffff_fc00,
            theirs: 0,
            clock: 0,
            window: u16::MAX,
            said: 0,
            most_told: 0,
        };
        let packets = peer.packets();
        assert_eq!(packets.len(), 1);
        let packet = packet::read(&packets[0]).unwrap();
        let greeting = segment(&packet).unwrap();
        assert_eq!(greeting.flags, SYN);
        peer.theirs = greeting.sequence;
        peer.clock = greeting.options.clocks.unwrap().0;
        peer
    }

    fn open(limits: FlowLimits, can: Can) -> Self {
        let mut peer = Self::opening(limits, can);
        peer.now += TRIP;
        peer.greet();
        assert_eq!(peer.connection.opened(), Ok(true));
        let seen = peer.sent();
        assert_eq!((seen.len(), seen[0].flags), (1, ACK));
        peer
    }

    fn greet(&mut self) {
        let mut options = Vec::new();
        if let Some(largest) = self.can.largest {
            options.extend([2, 4]);
            options.extend(largest.to_be_bytes());
        }
        if let Some(shift) = self.can.shift {
            options.extend([1, 3, 3, shift]);
        }
        if self.can.selective {
            options.extend([1, 1, 4, 2]);
        }
        if self.can.clocks {
            options.extend([1, 1, 8, 10]);
            options.extend(self.own_clock().to_be_bytes());
            options.extend(self.clock.to_be_bytes());
        }
        let header = Header {
            sequence: self.first,
            acknowledged: self.theirs.wrapping_add(1),
            flags: SYN | ACK,
            window: self.window,
        };
        assert!(self.deliver(header, &Written::raw(&options), &[]));
    }

    fn own_clock(&self) -> u32 {
        77_000 + (self.now / MILLISECOND) as u32
    }

    /// Whether the connection took it for its own.
    fn deliver(&mut self, header: Header, options: &Written, data: &[u8]) -> bool {
        let size = self.ends.network_header() + TCP_HEADER + options.len() + data.len();
        let mut bytes = vec![0; size];
        self.ends
            .write_segment(&mut bytes, header, options, |out| out.copy_from_slice(data));
        let packet = packet::read(&bytes).unwrap();
        self.connection.receive(segment(&packet).unwrap(), self.now)
    }

    fn header(&self, flags: u8, from: u64, acknowledged: u64) -> Header {
        Header {
            sequence: self.first.wrapping_add(1).wrapping_add(from as u32),
            acknowledged: self
                .theirs
                .wrapping_add(1)
                .wrapping_add(acknowledged as u32),
            flags,
            window: self.window,
        }
    }

    fn options(&self) -> Written {
        if self.can.clocks {
            Written::clocks(self.own_clock(), self.clock)
        } else {
            Written::NONE
        }
    }

    /// A segment that begins at `from`, and says that all before
    /// `acknowledged` came.
    fn says(&mut self, flags: u8, from: u64, acknowledged: u64, data: &[u8]) {
        let header = self.header(flags, from, acknowledged);
        self.deliver(header, &self.options(), data);
        self.said = self.said.max(from + data.len() as u64);
    }

    /// A segment without data, which says that `ranges` came as well.
    fn has(&mut self, acknowledged: u64, ranges: &[(u64, u64)]) {
        let first = self.theirs.wrapping_add(1);
        let mut options = self.options();
        options.add_ranges(ranges.iter().map(|&(from, to)| {
            (
                first.wrapping_add(from as u32),
                first.wrapping_add(to as u32),
            )
        }));
        let header = self.header(ACK, self.said, acknowledged);
        self.deliver(header, &options, &[]);
    }

    fn packets(&mut self) -> Vec<Vec<u8>> {
        let mut kept = Kept::new();
        assert!(!self.connection.send(self.now, &self.common, &mut kept));
        kept.packets
    }

    fn sent(&mut self) -> Vec<Seen> {
        let packets = self.packets();
        packets.iter().map(|bytes| self.see(bytes)).collect()
    }

    fn see(&mut self, bytes: &[u8]) -> Seen {
        let packet = packet::read(bytes).expect("a whole packet");
        assert_eq!(packet.remote, self.ends.remote);
        assert_eq!(packet.local, self.ends.local);
        let segment = segment(&packet).unwrap();
        let place = |number: u32, first: u32| u64::from(number.wrapping_sub(first.wrapping_add(1)));
        if let Some((theirs, _)) = segment.options.clocks {
            self.clock = theirs;
        }
        let acknowledged = place(segment.acknowledged, self.first);
        if !segment.has(RST) {
            let shift = if self.can.shift.is_some() { 8 } else { 0 };
            let told = acknowledged + (u64::from(segment.window) << shift);
            assert!(told >= self.most_told, "what was told once stays so");
            self.most_told = told;
        }
        Seen {
            from: place(segment.sequence, self.theirs),
            data: segment.data.to_vec(),
            flags: segment.flags,
            acknowledged,
            window: segment.window,
            ranges: segment
                .options
                .ranges()
                .iter()
                .map(|&(from, to)| (place(from, self.first), place(to, self.first)))
                .collect(),
            clocks: segment.options.clocks,
        }
    }

    /// What is sent until `until` when nothing comes, and when.
    fn waits(&mut self, until: Time) -> Vec<(Time, Seen)> {
        let mut all: Vec<_> = self
            .sent()
            .into_iter()
            .map(|seen| (self.now, seen))
            .collect();
        while self.connection.due() <= until {
            let due = self.connection.due();
            assert!(due > self.now || all.is_empty(), "it does not wait");
            self.now = due.max(self.now);
            self.connection.expire(self.now);
            all.extend(self.sent().into_iter().map(|seen| (self.now, seen)));
        }
        self.now = until;
        all
    }

    fn write(&mut self, data: &[u8]) -> Result<usize, End> {
        self.connection.write(data, self.now, &self.common)
    }

    fn read(&mut self, most: usize) -> Option<Result<Vec<u8>, End>> {
        let mut space = vec![0; most];
        let mut out = ReadBuf::new(&mut space);
        let read = self.connection.read(&mut out, self.now, &self.common)?;
        Some(read.map(|()| out.filled().to_vec()))
    }

    /// The size of the segments the connection sends.
    fn segment(&self) -> u64 {
        1380 - if self.can.clocks { 12 } else { 0 }
    }
}

fn places(seen: &[(Time, Seen)]) -> Vec<(u64, u64)> {
    seen.iter()
        .filter(|(_, seen)| !seen.data.is_empty())
        .map(|(_, seen)| (seen.from, seen.from + seen.data.len() as u64))
        .collect()
}

#[test]
fn the_first_segment_says_what_this_end_can() {
    for (near, far, largest) in [
        ("10.44.0.2:40000", "198.51.100.7:443", 1380),
        ("[2001:db8::2]:40000", "[2001:db8::7]:443", 1360),
    ] {
        let common = common(FlowLimits::MOBILE, MTU);
        let ends = Ends::new(near.parse().unwrap(), far.parse().unwrap());
        let mut connection = Connection::new(ends, &common);
        let mut kept = Kept::new();
        connection.send(SECOND, &common, &mut kept);
        let packet = packet::read(&kept.packets[0]).unwrap();
        let first = segment(&packet).unwrap();
        assert_eq!((first.flags, first.window), (SYN, u16::MAX));
        assert_eq!(first.options.largest, Some(largest));
        assert_eq!(first.options.shift, Some(8));
        assert!(first.options.selective);
        assert_eq!(first.options.clocks.map(|(_, theirs)| theirs), Some(0));
    }
}

#[test]
fn the_first_segment_is_sent_again_until_somebody_answers() {
    let mut peer = Peer::opening(FlowLimits::MOBILE, ALL);
    let began = peer.now;
    let again = peer.waits(began + 10 * SECOND);
    let times: Vec<_> = again.iter().map(|(at, _)| (at - began) / SECOND).collect();
    assert_eq!(times, [1, 3, 7]);
    assert!(again.iter().all(|(_, seen)| seen.flags == SYN));
    peer.greet();
    assert_eq!(peer.connection.opened(), Ok(true));
}

#[test]
fn nobody_there_ends_it_at_once() {
    let mut peer = Peer::opening(FlowLimits::MOBILE, ALL);
    // Not an answer to what was sent: whoever says it does not know.
    peer.says(RST | ACK, 0, 77, &[]);
    peer.connection.undelivered(
        Undelivered {
            sequence: peer.theirs.wrapping_add(9),
            largest: None,
        },
        peer.now,
    );
    assert_eq!(peer.connection.opened(), Ok(false));
    peer.says(RST | ACK, 0, 0, &[]);
    assert_eq!(peer.connection.opened(), Err(End::Refused));
    assert!(peer.connection.gone());

    let mut peer = Peer::opening(FlowLimits::MOBILE, ALL);
    let what = Undelivered {
        sequence: peer.theirs,
        largest: None,
    };
    peer.connection.undelivered(what, peer.now);
    assert_eq!(peer.connection.opened(), Err(End::Refused));
}

/// The other side still has a connection with the same ends: it is told that
/// there is no such, and the new one begins without waiting for the timeout.
#[test]
fn an_answer_from_before_does_not_hold_a_new_connection_up() {
    let mut peer = Peer::opening(FlowLimits::MOBILE, ALL);
    peer.now += TRIP;
    let header = peer.header(ACK, 5_000, 123_456);
    assert!(!peer.deliver(header, &Written::NONE, &[]), "not its own");
    let until = peer.now + MILLISECOND;
    let again = peer.waits(until);
    assert_eq!((again.len(), again[0].1.flags), (1, SYN));
    // Only the first of them does that.
    assert!(!peer.deliver(header, &Written::NONE, &[]));
    assert!(peer.waits(until + SECOND).is_empty());
    peer.greet();
    assert_eq!(peer.connection.opened(), Ok(true));
}

#[test]
fn each_retransmission_is_acknowledged_at_once() {
    for can in [ALL, NOTHING] {
        let mut peer = Peer::open(FlowLimits::MOBILE, can);
        peer.says(ACK | PSH, 0, 0, b"*");
        assert_eq!(peer.read(9).unwrap().unwrap(), b"*");
        peer.sent();
        // The acknowledgments were lost: the peer sends what was read already.
        for _ in 0..3 {
            peer.now += MILLISECOND;
            peer.says(ACK | PSH, 0, 0, b"*");
            let seen = peer.sent();
            assert_eq!(seen.len(), 1);
            assert_eq!((seen[0].flags, seen[0].acknowledged), (ACK, 1));
            assert_eq!(seen[0].clocks.is_some(), can.clocks);
            // Which it had is told to a peer that can read it.
            assert_eq!(seen[0].ranges.first(), can.selective.then_some(&(0, 1)));
        }
    }
}

#[test]
fn a_segment_waits_a_moment_for_company_once_the_line_is_warm() {
    let mut peer = Peer::open(FlowLimits::MOBILE, ALL);
    let mut place = 0;
    let mut say = |peer: &mut Peer| {
        peer.says(ACK, place, 0, &[7; 1000]);
        place += 1000;
    };
    for _ in 0..80 {
        say(&mut peer);
        peer.sent();
    }
    peer.now += SECOND / 2;
    peer.connection.expire(peer.now);
    peer.sent();
    say(&mut peer);
    assert!(peer.sent().is_empty());
    let until = peer.now + 100 * MILLISECOND;
    let began = peer.now;
    let later = peer.waits(until);
    assert_eq!((later.len(), later[0].0 - began), (1, 40 * MILLISECOND));
    // Two do not wait.
    say(&mut peer);
    say(&mut peer);
    assert_eq!(peer.sent().len(), 1);
}

#[test]
fn what_fills_a_gap_is_acknowledged_at_once() {
    const PARTS: u64 = 100;
    for can in [ALL, NOTHING] {
        let mut peer = Peer::open(FlowLimits::MOBILE, can);
        // Every second byte.
        for n in 0..PARTS {
            let at = 2 * n + 1;
            peer.says(ACK, at, 0, &[at as u8]);
            let seen = peer.sent();
            assert_eq!((seen.len(), seen[0].acknowledged), (1, 0));
            let ranges = if can.selective {
                // The last first, and those before it, as many as fit.
                let count = (n + 1).min(if can.clocks { 3 } else { RANGES as u64 });
                (0..count)
                    .map(|back| (at - 2 * back, at - 2 * back + 1))
                    .collect()
            } else {
                Vec::new()
            };
            assert_eq!(seen[0].ranges, ranges);
        }
        // And what is between them.
        for n in 0..PARTS {
            peer.says(ACK, 2 * n, 0, &[2 * n as u8]);
            let seen = peer.sent();
            assert_eq!((seen.len(), seen[0].acknowledged), (1, 2 * n + 2));
        }
        let read = peer.read(1000).unwrap().unwrap();
        assert!(read.iter().copied().eq(0..2 * PARTS as u8));
        assert_eq!(peer.common.memory.held(), 0);
    }
}

#[test]
fn a_peer_that_reads_no_ranges_is_told_as_often_as_something_came() {
    let mut peer = Peer::open(FlowLimits::MOBILE, NOTHING);
    for n in 1..5 {
        peer.says(ACK, n * 1000, 0, &[0; 1000]);
    }
    assert_eq!(peer.sent().len(), 4, "three of them make it send again");
    peer.says(ACK, 0, 0, &[0; 1000]);
    let seen = peer.sent();
    assert_eq!((seen.len(), seen[0].acknowledged), (1, 5000));
}

#[test]
fn ten_segments_go_before_the_first_acknowledgment() {
    for can in [ALL, NOTHING] {
        let mut peer = Peer::open(FlowLimits::DESKTOP, can);
        assert_eq!(peer.write(&[7; 64 * 1024]), Ok(64 * 1024));
        let until = peer.now + TRIP;
        let sent = places(&peer.waits(until));
        let segment = peer.segment();
        let expected: Vec<_> = (0..10).map(|n| (n * segment, (n + 1) * segment)).collect();
        assert_eq!(sent, expected);
    }
}

#[test]
fn a_lost_burst_is_sent_again_at_once() {
    let mut peer = Peer::open(FlowLimits::DESKTOP, ALL);
    let segment = peer.segment();
    peer.write(&[7; 64 * 1024]).unwrap();
    let until = peer.now + TRIP;
    assert_eq!(places(&peer.waits(until)).len(), 10);
    // All that the peer has is what came after three segments.
    peer.has(0, &[(3 * segment, 10 * segment)]);
    let until = peer.now + TRIP;
    let again = places(&peer.waits(until));
    let lost: Vec<_> = (0..3).map(|n| (n * segment, (n + 1) * segment)).collect();
    assert_eq!(again[..3], lost);
    assert!(again[3..].iter().all(|&(from, _)| from >= 10 * segment));
}

/// A peer whose window is closed until the first segment is there, which was
/// lost: nothing that is sent later can tell whether its copy arrives.
fn without_its_first_segment() -> Peer {
    let mut peer = Peer::opening(FlowLimits::DESKTOP, ALL);
    let segment = peer.segment();
    peer.window = 4 * segment as u16;
    peer.now += TRIP;
    peer.greet();
    peer.window /= 128;
    peer.write(&[7; 64 * 1024]).unwrap();
    let until = peer.now + TRIP;
    assert_eq!(places(&peer.waits(until)).len(), 4);
    peer.has(0, &[(segment, 4 * segment)]);
    peer
}

/// When the first segment is sent until `until`, if nothing comes.
fn copies(peer: &mut Peer, until: Time) -> Vec<Time> {
    let seen = peer.waits(until);
    let first = seen.iter().filter(|(_, seen)| seen.from == 0);
    first.map(|&(at, _)| at).collect()
}

#[test]
fn a_second_copy_that_is_lost_is_found_before_the_timeout() {
    let mut peer = without_its_first_segment();
    let began = peer.now;
    let copies = copies(&mut peer, began + 4 * TRIP);
    assert_eq!(copies[0], began);
    assert!((TRIP..3 * TRIP).contains(&(copies[1] - began)));
}

/// The line is dead while something is missing: copies get rarer, and the
/// connection ends as any other that hears nothing.
#[test]
fn copies_nobody_answers_get_rarer_and_the_connection_ends() {
    let mut peer = without_its_first_segment();
    let began = peer.now;
    let first = copies(&mut peer, began + 60 * SECOND);
    assert!((8..16).contains(&first.len()), "{first:?}");
    let rarer = first
        .windows(3)
        .skip(4)
        .all(|at| at[2] - at[1] >= at[1] - at[0]);
    assert!(rarer, "{first:?}");
    let rest = copies(&mut peer, began + 3600 * SECOND);
    assert!(rest.len() < 16, "{rest:?}");
    assert_eq!(peer.connection.over(), Some(End::Silent));
}

#[test]
fn a_lost_end_is_found_before_the_timeout() {
    let mut peer = Peer::open(FlowLimits::DESKTOP, ALL);
    let segment = peer.segment();
    peer.write(&vec![7; 3 * segment as usize]).unwrap();
    let began = peer.now;
    let sent = peer.waits(began + 2 * TRIP + 5 * MILLISECOND);
    let sent_at: Vec<_> = sent.iter().map(|(at, _)| at - began).collect();
    assert_eq!(places(&sent)[3..], [(2 * segment, 3 * segment)]);
    assert!(sent_at[3] <= 2 * TRIP + 3 * MILLISECOND, "{sent_at:?}");
    // The answer to that shows what is missing before it.
    let until = peer.now + TRIP;
    assert!(peer.waits(until).is_empty());
    peer.has(0, &[(2 * segment, 3 * segment)]);
    let until = peer.now + TRIP;
    assert_eq!(
        places(&peer.waits(until)),
        [(0, segment), (segment, 2 * segment)]
    );
    peer.has(3 * segment, &[]);
    assert_eq!(peer.connection.due(), NEVER, "nothing is on the way");
    assert_eq!(peer.common.memory.held(), 0);
}

#[test]
fn silence_is_waited_out_longer_each_time_and_then_ends_it() {
    let mut peer = Peer::open(FlowLimits::DESKTOP, ALL);
    peer.write(b"anybody there?").unwrap();
    let began = peer.now;
    let sent = peer.waits(began + 3600 * SECOND);
    let waits: Vec<_> = sent.windows(2).map(|pair| pair[1].0 - pair[0].0).collect();
    // A probe, and then each time twice as long, a minute at most.
    assert!(waits[0] < 300 * MILLISECOND, "{waits:?}");
    assert!(waits[1..]
        .windows(2)
        .all(|pair| { pair[1] == (2 * pair[0]).min(60 * SECOND) || pair[1] == 60 * SECOND }));
    assert_eq!(peer.connection.over(), Some(End::Silent));
    let ended = sent.last().unwrap().0 - began;
    assert!((5 * 60 * SECOND..30 * 60 * SECOND).contains(&ended));
    assert_eq!(peer.read(1), Some(Err(End::Silent)));
    assert_eq!(peer.write(b"?"), Err(End::Silent));
    assert_eq!(peer.common.memory.held(), 0);
}

/// The answers took longer than ever before, and came after all: what had
/// arrived is not sent again, and the sender goes on as it did.
#[test]
fn a_delay_taken_for_silence_is_forgotten() {
    let mut peer = Peer::open(FlowLimits::DESKTOP, ALL);
    let segment = peer.segment();
    peer.write(&[7; 64 * 1024]).unwrap();
    let until = peer.now + TRIP;
    peer.waits(until);
    let clock = peer.clock;
    let until = peer.now + SECOND / 2;
    let again = peer.waits(until);
    assert!(!again.is_empty(), "taken for lost");
    // Each answer has the clock of the segment it answers: from before.
    peer.clock = clock;
    peer.has(segment, &[]);
    let until = peer.now + TRIP;
    let sent = places(&peer.waits(until));
    assert!(
        sent.iter().all(|&(from, _)| from >= 10 * segment),
        "{sent:?}"
    );
    peer.has(10 * segment, &[]);
    let until = peer.now + TRIP;
    assert!(places(&peer.waits(until)).len() >= 8);
}

#[test]
fn a_reset_has_to_name_the_next_byte() {
    let mut peer = Peer::open(FlowLimits::MOBILE, ALL);
    peer.says(ACK, 0, 0, b"received");
    peer.sent();
    // Somebody who guesses: the peer is asked.
    for from in [9, 1000, 60_000] {
        peer.says(RST, from, 0, &[]);
        let seen = peer.sent();
        assert_eq!((seen.len(), seen[0].acknowledged), (1, 8));
        assert_eq!(peer.connection.over(), None);
    }
    // Far away from anything: not even that.
    for from in [7, 1 << 30, 1 << 31] {
        peer.says(RST, from, 0, &[]);
        assert!(peer.sent().is_empty());
        assert_eq!(peer.connection.over(), None);
    }
    // A first segment inside of the stream is asked about too.
    peer.says(SYN, 8, 0, &[]);
    assert_eq!(peer.sent().len(), 1);
    peer.says(RST, 8, 0, &[]);
    assert_eq!(peer.connection.over(), Some(End::Reset));
    assert!(peer.connection.gone());
    // What had come is still read before the error.
    assert_eq!(peer.read(100), Some(Ok(b"received".to_vec())));
    assert_eq!(peer.read(100), Some(Err(End::Reset)));
}

#[test]
fn what_comes_from_before_the_numbers_began_anew_is_not_taken() {
    let mut peer = Peer::open(FlowLimits::MOBILE, ALL);
    peer.says(ACK, 0, 0, b"now");
    peer.sent();
    let header = peer.header(ACK, 3, 0);
    let old = Written::clocks(peer.own_clock() - 1000, peer.clock);
    peer.deliver(header, &old, b"old");
    assert_eq!(peer.sent()[0].acknowledged, 3);
    peer.says(ACK, 3, 0, b"new");
    assert_eq!(peer.read(100), Some(Ok(b"nownew".to_vec())));
}

#[test]
fn what_was_not_sent_cannot_have_come() {
    let mut peer = Peer::open(FlowLimits::DESKTOP, ALL);
    let segment = peer.segment();
    peer.write(&[7; 64 * 1024]).unwrap();
    let until = peer.now + TRIP;
    peer.waits(until);
    peer.says(ACK, 0, 11 * segment, &[]);
    assert_eq!(peer.sent()[0].flags, ACK, "asked what that is about");
    // Ranges of bytes that are not on the way, that end before they begin,
    // that are empty.
    for ranges in [
        &[(10 * segment, 10 * segment + 1)][..],
        &[(2 * segment, segment), (3 * segment, 3 * segment)],
        &[(1 << 31, (1 << 31) + 5), (u64::from(u32::MAX), 4)],
    ] {
        peer.has(0, ranges);
    }
    assert_eq!(peer.common.memory.held() / 1024, 64);
    let until = peer.now + TRIP / 2;
    assert!(places(&peer.waits(until)).is_empty());
    peer.has(10 * segment, &[]);
    let until = peer.now + TRIP;
    assert!(!places(&peer.waits(until)).is_empty());
}

/// A peer short of memory may let go of what it said it has.
#[test]
fn what_the_peer_let_go_of_is_sent_again() {
    let mut peer = Peer::open(FlowLimits::DESKTOP, ALL);
    let segment = peer.segment();
    let all = 10 * segment;
    peer.write(&vec![7; all as usize]).unwrap();
    let until = peer.now + TRIP;
    peer.waits(until);
    peer.has(0, &[(3 * segment, all)]);
    let until = peer.now + TRIP;
    peer.waits(until);
    peer.has(3 * segment, &[]);
    let until = peer.now + 2 * SECOND;
    let again = places(&peer.waits(until));
    assert_eq!(again.first(), Some(&(3 * segment, 4 * segment)));
    // The peer takes them one by one.
    for n in 4..=10 {
        peer.has(n * segment, &[]);
        let until = peer.now + TRIP;
        peer.waits(until);
    }
    assert_eq!(peer.common.memory.held(), 0);
    assert_eq!(peer.connection.due(), NEVER);
}

#[test]
fn a_closed_window_is_asked_about_until_it_opens() {
    let mut peer = Peer::open(FlowLimits::DESKTOP, ALL);
    peer.write(&[7; 1000]).unwrap();
    assert_eq!(places(&peer.waits(peer.now)), [(0, 1000)]);
    peer.window = 0;
    peer.says(ACK, 0, 1000, &[]);
    peer.write(&[8; 1000]).unwrap();
    assert!(peer.connection.speaks(), "or nobody would keep the time");
    assert!(peer.sent().is_empty());
    let began = peer.now;
    let mut asked = Vec::new();
    while asked.len() < 20 {
        let until = peer.now.max(peer.connection.due());
        for (at, seen) in peer.waits(until) {
            // The byte before the next one: nothing new, but answered.
            assert_eq!((seen.from, seen.data.len()), (999, 0));
            asked.push(at);
            peer.says(ACK, 0, 1000, &[]);
            assert!(peer.sent().is_empty());
        }
    }
    let waits: Vec<_> = asked.windows(2).map(|pair| pair[1] - pair[0]).collect();
    assert!(waits.windows(2).all(|pair| pair[0] <= pair[1]), "{waits:?}");
    assert!(asked[0] - began < SECOND);
    assert_eq!(waits.last(), Some(&(60 * SECOND)));
    assert_eq!(peer.connection.over(), None, "it answers");
    peer.window = 100;
    peer.says(ACK, 0, 1000, &[]);
    assert_eq!(places(&peer.waits(peer.now)), [(1000, 2000)]);
}

#[test]
fn a_window_that_was_taken_back_stops_the_sender() {
    let mut peer = Peer::open(FlowLimits::DESKTOP, NOTHING);
    peer.write(&[7; 4000]).unwrap();
    let until = peer.now + TRIP;
    assert_eq!(places(&peer.waits(until)).len(), 3);
    peer.window = 100;
    peer.says(ACK, 0, 1380, &[]);
    peer.write(&[7; 4000]).unwrap();
    let until = peer.now + TRIP;
    assert!(places(&peer.waits(until)).is_empty());
    peer.window = u16::MAX;
    peer.says(ACK, 0, 4000, &[]);
    let until = peer.now + TRIP;
    assert_eq!(places(&peer.waits(until)).len(), 3);
}

#[test]
fn segments_shrink_to_what_the_way_takes() {
    let mut peer = Peer::open(FlowLimits::DESKTOP, ALL);
    let segment = peer.segment();
    peer.write(&vec![7; 4 * segment as usize]).unwrap();
    let until = peer.now + TRIP;
    assert_eq!(places(&peer.waits(until)).len(), 4);
    // From somebody who does not know the connection.
    let mut what = Undelivered {
        sequence: peer.theirs.wrapping_sub(5000),
        largest: Some(1280),
    };
    peer.connection.undelivered(what, peer.now);
    let until = peer.now + MILLISECOND;
    assert!(places(&peer.waits(until)).is_empty());
    what.sequence = peer.theirs.wrapping_add(1);
    peer.connection.undelivered(what, peer.now);
    let until = peer.now + TRIP;
    let again = places(&peer.waits(until));
    let smaller = 1280 - 20 - 20 - 12;
    assert_eq!(again[0], (0, smaller));
    assert!(again.iter().all(|(from, to)| to - from <= smaller));
    assert_eq!(again.last().unwrap().1, 4 * segment, "all of it");
}

#[test]
fn after_a_change_of_the_way_both_sides_send_again() {
    let mut peer = Peer::open(FlowLimits::DESKTOP, ALL);
    let segment = peer.segment();
    peer.write(&vec![7; 4 * segment as usize]).unwrap();
    let until = peer.now + TRIP;
    peer.waits(until);
    peer.says(ACK, 0, 0, b"received");
    peer.sent();
    peer.connection.way_changed(peer.now);
    let seen = peer.sent();
    let told = seen.iter().filter(|seen| seen.data.is_empty()).count();
    assert!(told >= 3, "the peer finds out from three of the same");
    assert!(seen
        .iter()
        .any(|seen| seen.from == 0 && !seen.data.is_empty()));
    let until = peer.now + TRIP;
    peer.waits(until);
    peer.has(4 * segment, &[]);
    peer.read(100);
    assert_eq!(peer.common.memory.held(), 0);
}

/// Has the peer send as much as it is told that it may, from `place` on.
/// Where that ends.
fn flood(peer: &mut Peer, mut place: u64) -> u64 {
    loop {
        peer.sent();
        let told = peer.most_told;
        if place == told {
            return place;
        }
        while place < told {
            let size = (told - place).min(1368);
            peer.says(ACK, place, 0, &vec![place as u8; size as usize]);
            place += size;
        }
        peer.now += TRIP;
        peer.connection.expire(peer.now);
    }
}

#[test]
fn a_reader_that_stops_holds_no_more_than_its_window() {
    for limits in [
        FlowLimits::LOW_MEMORY,
        FlowLimits::MOBILE,
        FlowLimits::DESKTOP,
    ] {
        let mut peer = Peer::open(limits, ALL);
        // One that has read as fast as things came for a while.
        let mut place = 0;
        for _ in 0..12 {
            place = flood(&mut peer, place);
            while peer.read(256 * 1024).is_some() {}
        }
        peer.sent();
        assert!(peer.most_told - place >= limits.window() as u64 / 2);
        let end = flood(&mut peer, place);
        let held = peer.common.memory.held();
        assert!(end - place <= limits.window() as u64 + 256);
        assert!(held <= limits.memory(), "{held} for {limits:?}");
        // The peer sends more all the same, and none of it is kept.
        for n in 0..100 {
            peer.says(ACK, end + n * 1000, 0, &[1; 1000]);
        }
        assert_eq!(peer.common.memory.held(), held);
        assert_eq!(peer.sent().last().unwrap().window, 0);
        // It is told at once when there is room again.
        let mut read = 0;
        while read < end - place {
            read += peer.read(256 * 1024).unwrap().unwrap().len() as u64;
        }
        let told = peer.sent();
        assert_eq!(told.len(), 1);
        assert!(u64::from(told[0].window) << 8 >= limits.window() as u64 / 2);
        assert_eq!(peer.common.memory.held(), 0);
    }
}

#[test]
fn crumbs_out_of_order_hold_little() {
    let mut peer = Peer::open(FlowLimits::LOW_MEMORY, ALL);
    // As many as the window lets in, with a byte missing between each two.
    let mut place = 1;
    while place < peer.most_told {
        peer.says(ACK, place, 0, b"x");
        peer.sent();
        place += 2;
    }
    let held = peer.common.memory.held();
    assert!(held <= 2 * MIB, "{held}");
    assert!(Holding::of(&peer.common.memory).room() >= 2 * MIB);
    // The stream goes on all the same once its first byte comes.
    peer.says(ACK, 0, 0, b"y");
    assert_eq!(peer.read(100), Some(Ok(b"yx".to_vec())));
}

#[test]
fn what_comes_after_the_end_is_nothing() {
    let mut peer = Peer::open(FlowLimits::MOBILE, ALL);
    peer.says(ACK | FIN, 0, 0, b"the end");
    peer.says(ACK, 7, 0, b"not");
    peer.says(ACK, 8, 0, b"not");
    peer.says(ACK | FIN, 20, 0, b"not");
    assert_eq!(peer.read(100), Some(Ok(b"the end".to_vec())));
    assert_eq!(peer.read(100), Some(Ok(Vec::new())));
    assert_eq!(peer.read(100), Some(Ok(Vec::new())));
    assert_eq!(peer.common.memory.held(), 0);
    // This end may go on.
    assert_eq!(peer.write(b"more"), Ok(4));
    assert_eq!(peer.sent().last().unwrap().data, b"more");
}

#[test]
fn letting_go_breaks_off_what_is_not_finished() {
    // While it opens: nobody has to know.
    let mut peer = Peer::opening(FlowLimits::MOBILE, ALL);
    peer.connection.close();
    assert!(peer.connection.gone());
    // Open, with something unread.
    let mut peer = Peer::open(FlowLimits::MOBILE, ALL);
    peer.says(ACK, 0, 0, b"unread");
    peer.write(b"unsent").unwrap();
    peer.connection.close();
    let seen = peer.sent();
    assert_eq!((seen.len(), seen[0].flags), (1, RST | ACK));
    assert!(peer.connection.gone());
    assert_eq!(peer.common.memory.held(), 0);
    // Everything was written: that arrives first. Then nobody waits for what
    // the other side may still say.
    let mut peer = Peer::open(FlowLimits::MOBILE, ALL);
    peer.write(b"last words").unwrap();
    peer.connection.finish();
    peer.connection.close();
    let seen = peer.sent();
    assert_eq!(seen[0].flags, ACK | PSH | FIN);
    assert_eq!(seen[0].data, b"last words");
    assert!(!peer.connection.gone());
    peer.says(ACK, 0, 11, &[]);
    peer.sent();
    assert!(peer.connection.gone());
}

/// Whatever comes, whenever: nothing breaks, nothing holds more than it may,
/// and the time to look again never lies in the past.
#[test]
fn whatever_comes_is_borne() {
    for seed in 1..400 {
        let mut numbers = Numbers(seed * 0x9e37_79b9);
        let can = Can {
            largest: [None, Some(0), Some(88), Some(1380), Some(65_535)]
                [numbers.next() as usize % 5],
            shift: [None, Some(0), Some(7), Some(14), Some(255)][numbers.next() as usize % 5],
            selective: numbers.once_in(2),
            clocks: numbers.once_in(2),
        };
        let limits = FlowLimits::LOW_MEMORY;
        let mut peer = Peer::opening(limits, can);
        peer.now += numbers.next() % SECOND;
        peer.greet();
        for _ in 0..300 {
            step(&mut peer, &mut numbers);
            peer.connection.expire(peer.now);
            let mut kept = Kept::new();
            assert!(!peer.connection.send(peer.now, &peer.common, &mut kept));
            for bytes in &kept.packets {
                assert!(bytes.len() <= MTU);
                peer.see(bytes);
            }
            assert!(peer.connection.due() > peer.now, "seed {seed}");
            assert!(peer.common.memory.held() <= limits.memory() + 64 * 1024);
            assert_eq!(
                peer.connection.over().is_some(),
                peer.connection.gone(),
                "the last word is said"
            );
        }
        peer.connection.close();
        drop(peer.connection);
        assert_eq!(peer.common.memory.held(), 0, "seed {seed}");
    }
}

fn step(peer: &mut Peer, numbers: &mut Numbers) {
    let any = numbers.next();
    match numbers.next() % 12 {
        0 => peer.now += any % (3 * SECOND),
        1 => peer.now += any % (20 * MILLISECOND),
        2 => {
            let _ = peer.write(&vec![1; any as usize % 200_000]);
        }
        3 => {
            let _ = peer.read(any as usize % 100_000 + 1);
        }
        4 if numbers.once_in(40) => peer.connection.finish(),
        5 if numbers.once_in(40) => peer.connection.close(),
        6 if numbers.once_in(4) => peer.connection.way_changed(peer.now),
        7 => {
            let what = Undelivered {
                sequence: peer.theirs.wrapping_add(any as u32 % 5_000),
                largest: numbers.once_in(2).then_some(any as u32 % 3_000),
            };
            peer.connection.undelivered(what, peer.now);
        }
        _ => {
            let near = |numbers: &mut Numbers, place: u64| match numbers.next() % 8 {
                0 => numbers.next(),
                1 => place.wrapping_add(numbers.next() % 100_000),
                2 => place.wrapping_sub(numbers.next() % 5_000),
                _ => place.wrapping_add(numbers.next() % 3 * 1000),
            };
            // The next byte is where the last one told ends, or so.
            let expected = peer.most_told.saturating_sub(60_000);
            let flags = match numbers.next() % 40 {
                0 => RST | ACK,
                1 => SYN | ACK,
                2 => FIN | ACK,
                3 => any as u8,
                _ => ACK,
            };
            peer.window = numbers.next() as u16;
            let first = peer.theirs.wrapping_add(1);
            let mut options = match numbers.next() % 6 {
                0 => Written::raw(&any.to_be_bytes()),
                1 => Written::clocks(any as u32, peer.clock),
                _ => peer.options(),
            };
            let sent = numbers.next() % 100_000;
            let ranges: Vec<_> = (0..numbers.next() % 4)
                .map(|_| {
                    let from = near(numbers, sent);
                    let to = near(numbers, from);
                    (
                        first.wrapping_add(from as u32),
                        first.wrapping_add(to as u32),
                    )
                })
                .collect();
            options.add_ranges(ranges.into_iter());
            let from = near(numbers, expected);
            let header = peer.header(flags, from, near(numbers, sent / 2));
            let data = vec![9; numbers.next() as usize % 1300];
            peer.deliver(header, &options, &data);
        }
    }
}

#[test]
fn who_waits_is_woken_by_what_it_waits_for() {
    let mut peer = Peer::opening(FlowLimits::MOBILE, ALL);
    peer.connection.wait_to_write(Waker::noop());
    peer.connection.wait_to_read(Waker::noop());
    let woken = |peer: &mut Peer| {
        let [reader, writer] = peer.connection.wakers(&peer.common);
        (reader.is_some(), writer.is_some())
    };
    assert_eq!(woken(&mut peer), (false, false));
    peer.greet();
    assert_eq!(woken(&mut peer), (false, true));
    peer.says(ACK, 0, 0, b"received");
    assert_eq!(woken(&mut peer), (true, false));
    peer.read(100);
    peer.connection.wait_to_read(Waker::noop());
    // Full: until half of what waits has gone.
    while peer.write(&[7; 64 * 1024]).unwrap() != 0 {}
    peer.connection.wait_to_write(Waker::noop());
    assert_eq!(woken(&mut peer), (false, false));
    let mut arrived = 0;
    while woken(&mut peer) == (false, false) {
        let until = peer.now + TRIP;
        let sent = places(&peer.waits(until));
        arrived = sent.last().map_or(arrived, |&(_, to)| to);
        peer.has(arrived, &[]);
    }
    assert!(arrived >= 40_000, "{arrived}");
    peer.connection.stop(false);
    peer.connection.wait_to_read(Waker::noop());
    assert_eq!(woken(&mut peer), (true, false));
}

/// 63 of them would say what the opening has said.
#[test]
fn an_end_with_nothing_before_it_is_acknowledged_once() {
    let mut peer = Peer::open(FlowLimits::MOBILE, ALL);
    peer.now += 5 * SECOND;
    peer.says(ACK | FIN, 0, 0, &[]);
    assert_eq!(peer.sent().len(), 1);
}

/// The application has gone, and what it wrote is taken byte by byte or not at
/// all. The question for the window is answered every time.
#[test]
fn nobody_keeps_a_connection_that_was_let_go_of() {
    for takes in [0, 1] {
        let mut peer = Peer::open(FlowLimits::MOBILE, ALL);
        peer.window = 0;
        peer.says(ACK, 0, 0, &[]);
        peer.write(&[8; 100_000]).unwrap();
        peer.connection.finish();
        peer.connection.close();
        peer.sent();
        let began = peer.now;
        let mut taken = 0;
        while !peer.connection.gone() && peer.now - began < 24 * 3600 * SECOND {
            let until = peer.now.max(peer.connection.due());
            for _ in peer.waits(until) {
                taken += takes;
                peer.window = takes as u16;
                peer.says(ACK, 0, taken, &[]);
                peer.sent();
            }
        }
        let passed = (peer.now - began) / SECOND;
        let held = peer.common.memory.held();
        assert!(peer.connection.gone(), "{held} bytes after {passed} s");
        assert!((600..700).contains(&passed), "{passed} s");
        assert_eq!(held, 0);
    }
}
