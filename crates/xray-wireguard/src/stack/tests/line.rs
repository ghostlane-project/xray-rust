//! Whole transfers over a line on a clock of its own, which does to packets
//! what lines do, and in the same way every time. The far end is smoltcp's
//! TCP, or a second connection of the same kind: smoltcp says little of what
//! it has when much is missing, and what a sender makes of that is slow.

use super::super::packet::{Ends, SYN};
use super::super::sent::Time;
use super::super::tcp::{Common, Connection, End, NEVER};
use super::*;
use crate::test_wire::Wire;
use bytes::Bytes;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    socket::tcp,
    time::Instant,
    wire::{HardwareAddress, IpCidr, Ipv4Address},
};
use std::{cmp::Reverse, collections::BinaryHeap};
use tokio::io::ReadBuf;

const MTU: usize = 1280;
/// What a segment carries.
const SEGMENT: u64 = MTU as u64 - 52;
const SECOND: Time = 1_000_000;
const MILLISECOND: Time = 1_000;
const NEAR: &str = "10.66.0.2:40000";
const FAR: &str = "192.0.2.10:80";

/// What the line does to a packet: it arrives so many times, each as much
/// later than usual. The packets of each way are counted.
type Fate = Box<dyn FnMut(Way, u64) -> Vec<Time>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Way {
    Up,
    Down,
}

/// One end of a connection, with an application at it.
trait Party {
    /// Takes a packet that came.
    fn take(&mut self, packet: &Bytes, now: Time);
    /// Does what is due and says what there is to say.
    fn act(&mut self, now: Time) -> Vec<Bytes>;
    fn due(&mut self, now: Time) -> Time;
    fn is_open(&mut self) -> bool;
    /// Writes as much of `data` as it takes.
    fn write(&mut self, data: &[u8], now: Time) -> usize;
    /// Hands over what has come.
    fn read(&mut self, now: Time, take: &mut dyn FnMut(&[u8]));
    /// The connection, if it is one of ours.
    fn ours(&self) -> Option<&Connection> {
        None
    }
}

struct Ours {
    connection: Connection,
    common: Common,
    space: Vec<u8>,
    /// The largest window it told.
    most_told: u64,
}

impl Ours {
    fn new(near: &str, far: &str, limits: FlowLimits) -> Self {
        let common = common(limits, MTU);
        let ends = Ends::new(near.parse().unwrap(), far.parse().unwrap());
        Self {
            connection: Connection::new(ends, &common),
            common,
            space: vec![0; 256 * 1024],
            most_told: 0,
        }
    }
}

impl Party for Ours {
    fn take(&mut self, packet: &Bytes, now: Time) {
        let packet = packet::read(packet).expect("a whole packet");
        let segment = segment(&packet).expect("a segment");
        self.connection.receive(segment, now);
    }

    fn act(&mut self, now: Time) -> Vec<Bytes> {
        self.connection.expire(now);
        let mut kept = Kept::new();
        self.connection.send(now, &self.common, &mut kept);
        for packet in &kept.packets {
            if let Content::Segment(segment) = packet::read(packet).unwrap().content {
                if !segment.has(SYN) {
                    self.most_told = self.most_told.max(u64::from(segment.window) << 8);
                }
            }
        }
        kept.packets.into_iter().map(Bytes::from).collect()
    }

    fn due(&mut self, _: Time) -> Time {
        self.connection.due()
    }

    fn is_open(&mut self) -> bool {
        self.connection.opened() == Ok(true)
    }

    fn write(&mut self, data: &[u8], now: Time) -> usize {
        self.connection.write(data, now, &self.common).unwrap()
    }

    fn read(&mut self, now: Time, take: &mut dyn FnMut(&[u8])) {
        loop {
            let mut out = ReadBuf::new(&mut self.space);
            let read = self.connection.read(&mut out, now, &self.common);
            if read.is_none() || out.filled().is_empty() {
                return;
            }
            take(out.filled());
        }
    }

    fn ours(&self) -> Option<&Connection> {
        Some(&self.connection)
    }
}

struct Smoltcp {
    wire: Wire,
    interface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
}

impl Smoltcp {
    fn new(receives: usize, sends: usize) -> Self {
        let address = Ipv4Address::new(192, 0, 2, 10);
        let mut wire = Wire::default();
        let mut interface =
            Interface::new(Config::new(HardwareAddress::Ip), &mut wire, Instant::ZERO);
        interface.update_ip_addrs(|ips| ips.push(IpCidr::new(address.into(), 32)).unwrap());
        interface
            .routes_mut()
            .add_default_ipv4_route(address)
            .unwrap();
        interface.set_tcp_egress_burst(32);
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; receives]),
            tcp::SocketBuffer::new(vec![0; sends]),
        );
        // How fast it sends is for the line and the other window to say.
        socket.set_congestion_control(tcp::CongestionControl::None);
        socket.set_loss_recovery(true);
        socket.set_nagle_enabled(false);
        socket.set_quick_ack(true);
        socket.listen(80).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);
        Self {
            wire,
            interface,
            sockets,
            handle,
        }
    }

    fn socket(&mut self) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut(self.handle)
    }
}

impl Party for Smoltcp {
    fn take(&mut self, packet: &Bytes, _: Time) {
        self.wire.rx.push_back(packet.clone());
    }

    fn act(&mut self, now: Time) -> Vec<Bytes> {
        let time = Instant::from_micros(now as i64);
        let mut packets = Vec::new();
        loop {
            self.interface.poll(time, &mut self.wire, &mut self.sockets);
            if self.wire.tx.is_empty() {
                return packets;
            }
            packets.append(&mut self.wire.tx);
        }
    }

    fn due(&mut self, now: Time) -> Time {
        self.interface
            .poll_at(Instant::from_micros(now as i64), &self.sockets)
            .map_or(NEVER, |at| (at.total_micros() as Time).max(now + 1))
    }

    fn is_open(&mut self) -> bool {
        self.socket().may_send()
    }

    fn write(&mut self, data: &[u8], _: Time) -> usize {
        self.socket().send_slice(data).unwrap()
    }

    fn read(&mut self, _: Time, take: &mut dyn FnMut(&[u8])) {
        while self.socket().can_recv() {
            self.socket()
                .recv(|data| {
                    take(data);
                    (data.len(), ())
                })
                .unwrap();
        }
    }
}

struct Line<F> {
    now: Time,
    near: Ours,
    far: F,
    /// One way.
    delay: Time,
    /// Bytes a second each way, and how much waits when they are too many.
    rate: Option<(u64, Time)>,
    busy_until: [Time; 2],
    fate: Fate,
    /// The timers of the near end are no finer.
    grain: Time,
    on_the_way: BinaryHeap<Reverse<(Time, u64, Way, Bytes)>>,
    count: [u64; 2],
}

impl Line<Smoltcp> {
    fn with_smoltcp(limits: FlowLimits, delay: Time, receives: usize, sends: usize) -> Self {
        Self::between(
            Ours::new(NEAR, FAR, limits),
            Smoltcp::new(receives, sends),
            delay,
        )
    }
}

impl Line<Ours> {
    fn with_ours(limits: FlowLimits, delay: Time) -> Self {
        let mut line = Self::between(
            Ours::new(NEAR, FAR, limits),
            Ours::new(FAR, NEAR, FlowLimits::DESKTOP),
            delay,
        );
        let up = line.near.act(line.now).remove(0);
        let down = line.far.act(line.now).remove(0);
        line.now += 2 * delay;
        line.far.take(&answer(&up, &down).into(), line.now);
        line.near.take(&answer(&down, &up).into(), line.now);
        line
    }
}

impl<F: Party> Line<F> {
    fn between(near: Ours, far: F, delay: Time) -> Self {
        Self {
            now: SECOND,
            near,
            far,
            delay,
            rate: None,
            busy_until: [0; 2],
            fate: Box::new(|_, _| vec![0]),
            grain: 1,
            on_the_way: BinaryHeap::new(),
            count: [0; 2],
        }
    }

    fn send(&mut self, way: Way, packet: Bytes) {
        let index = way as usize;
        let number = self.count[index];
        self.count[index] += 1;
        let mut leaves = self.now;
        if let Some((rate, patience)) = self.rate {
            let begins = self.busy_until[index].max(self.now);
            if begins - self.now > patience {
                return;
            }
            leaves = begins + packet.len() as u64 * SECOND / rate;
            self.busy_until[index] = leaves;
        }
        for later in (self.fate)(way, number) {
            self.on_the_way.push(Reverse((
                leaves + self.delay + later,
                number,
                way,
                packet.clone(),
            )));
        }
    }

    /// Both ends say what they have to say now.
    fn speak(&mut self) {
        for packet in self.far.act(self.now) {
            self.send(Way::Down, packet);
        }
        for packet in self.near.act(self.now) {
            self.send(Way::Up, packet);
        }
    }

    /// Goes on to the next thing that happens. Whether there is one.
    fn step(&mut self) -> bool {
        self.speak();
        let due = self.near.due(self.now);
        let next = self
            .on_the_way
            .peek()
            .map_or(NEVER, |arrival| arrival.0 .0)
            .min(due.checked_next_multiple_of(self.grain).unwrap_or(NEVER))
            .min(self.far.due(self.now));
        if next == NEVER {
            return false;
        }
        self.now = next.max(self.now);
        while let Some(Reverse((at, _, way, packet))) = self.on_the_way.peek() {
            if *at > self.now {
                break;
            }
            match way {
                Way::Up => self.far.take(packet, self.now),
                Way::Down => self.near.take(packet, self.now),
            }
            self.on_the_way.pop();
        }
        self.speak();
        true
    }

    fn open(&mut self) {
        while !self.near.is_open() || !self.far.is_open() {
            assert!(self.step(), "nothing more happens before it opens");
        }
    }

    /// The far end sends `bytes`, and this end reads them as they come. How
    /// long that takes.
    fn download(&mut self, bytes: u64) -> Time {
        self.transfer(bytes, Way::Down)
    }

    /// This end sends `bytes`, and the far end reads them as they come.
    fn upload(&mut self, bytes: u64) -> Time {
        self.transfer(bytes, Way::Up)
    }

    fn transfer(&mut self, bytes: u64, way: Way) -> Time {
        self.open();
        let stream = Stream::new();
        let began = self.now;
        let (mut written, mut read) = (0, 0);
        let mut steps = 0;
        while read < bytes {
            let (from, to): (&mut dyn Party, &mut dyn Party) = match way {
                Way::Up => (&mut self.near, &mut self.far),
                Way::Down => (&mut self.far, &mut self.near),
            };
            while written < bytes {
                let data = stream.at(written, (bytes - written) as usize);
                let count = from.write(data, self.now);
                written += count as u64;
                if count == 0 {
                    break;
                }
            }
            to.read(self.now, &mut |data| {
                stream.check(read, data);
                read += data.len() as u64;
            });
            if read >= bytes {
                break;
            }
            assert!(self.step(), "stuck with {read} of {bytes} read");
            assert!(self.now < began + 600 * SECOND, "{read} of {bytes} read");
            steps += 1;
            if let (0, Some(far)) = (steps % 64, self.far.ours()) {
                let near = &self.near.connection;
                assert!(near.agrees_with(far) && far.agrees_with(near));
            }
        }
        self.now - began
    }
}

/// Loses one packet of `times`, doubles one of as many, and has one of
/// `times` overtaken by those within the next `late`.
fn unkind(times: u64, late: Time) -> Fate {
    let mut numbers = Numbers(0x5eed);
    Box::new(move |_, _| {
        if numbers.once_in(times) {
            return Vec::new();
        }
        let mut copies = vec![if numbers.once_in(times) { late } else { 0 }];
        if numbers.once_in(times) {
            copies.push(late / 2);
        }
        copies
    })
}

/// Loses one packet of `times`.
fn lossy(times: u64) -> Fate {
    let mut numbers = Numbers(0xf00d);
    Box::new(move |_, _| {
        if numbers.once_in(times) {
            Vec::new()
        } else {
            vec![0]
        }
    })
}

const LONG_WAY: Time = 50 * MILLISECOND;

/// A window of 64 KiB carries a megabyte in 1.6 s when a round trip takes
/// 100 ms; the one a connection begins with would need 51 s for this.
#[test]
fn a_window_grows_on_a_long_way_as_far_as_the_device_has_room() {
    for (limits, most, least) in [
        (FlowLimits::DESKTOP, 8 * MIB, 7 * MIB),
        (FlowLimits::MOBILE, 4 * MIB, 3 * MIB),
        (FlowLimits::LOW_MEMORY, 4 * MIB, 3 * MIB),
    ] {
        let mut line = Line::with_smoltcp(limits, LONG_WAY, 64 * 1024, 16 * MIB);
        let took = line.download(32 * MIB as u64);
        assert!(took < 3 * SECOND, "{limits:?}: {took} us");
        let told = line.near.most_told as usize;
        assert!((least..=most + 256).contains(&told), "{limits:?}: {told}");
        assert_eq!(line.near.common.memory.held(), 0, "all of it was read");
    }
}

/// A gigabit a second from the same room. The far end sends all it is told of
/// at once, and what the line has not carried yet waits.
#[test]
fn a_window_on_a_short_way_is_what_comes_in_a_millisecond() {
    const A_SECOND: u64 = 125_000_000;
    let download = |delay: Time, nearby: bool| {
        let mut line = Line::with_smoltcp(FlowLimits::DESKTOP, delay, 64 * 1024, 16 * MIB);
        line.rate = Some((A_SECOND, SECOND));
        line.near
            .common
            .nearby
            .store(nearby, std::sync::atomic::Ordering::Relaxed);
        let took = line.download(25_000_000);
        assert!(took < SECOND / 4, "0.2 s at the line's rate: {took} us");
        assert_eq!(line.near.common.memory.held(), 0, "all of it was read");
        line.near.most_told
    };
    // 125 KB come in a millisecond; the window is found by halves and doubles.
    let told = download(50, false);
    assert!((125_000..=3 * 125_000).contains(&told), "{told}");

    // Three milliseconds there and back: a site behind the other end, or the
    // queue of the downloads that were there first.
    let told = download(1500, true);
    assert!((3 * 125_000..=3 * 4 * 125_000).contains(&told), "{told}");
    // As far without anything nearby the window grows as it does everywhere.
    let told = download(1500, false);
    assert!(told > 4 * MIB as u64, "{told}");
}

/// What was learnt nearby is worth nothing on another network, whether this
/// end is told of it or sees it by the clocks: 32 KiB carry a megabyte a second
/// when a round trip takes 30 ms, and 250 of them would take 4 minutes.
#[test]
fn a_window_grows_when_the_way_gets_longer() {
    fn see<F: Party>(mut line: Line<F>, told: bool, most: Time) {
        line.rate = Some((125_000_000, SECOND));
        line.download(25_000_000);
        assert!(line.near.most_told < 3 * 125_000);

        let nearby = &line.near.common.nearby;
        assert!(nearby.load(std::sync::atomic::Ordering::Relaxed));
        if told {
            nearby.store(false, std::sync::atomic::Ordering::Relaxed);
            line.near.connection.way_changed(line.now);
        }
        line.delay = 15 * MILLISECOND;
        let took = line.download(250_000_000);
        assert!(took < most, "2 s at the line's rate: {took} us, {told}");
    }
    let limits = FlowLimits::DESKTOP;
    let far = Line::with_smoltcp(limits, 50, 64 * 1024, 16 * MIB);
    see(far, true, 6 * SECOND);
    // The far end believes in the shortest trip of the last ten seconds.
    see(Line::with_ours(limits, 50), false, 16 * SECOND);
}

/// A few packets there, and what comes for the others waits before them.
#[test]
fn a_download_leaves_a_short_way_to_a_small_connection() {
    use std::sync::atomic::Ordering::Relaxed;
    for (delay, leaves) in [(50, true), (LONG_WAY, false)] {
        let mut line = Line::with_ours(FlowLimits::DESKTOP, delay);
        line.rate = Some((125_000_000, SECOND));
        let near = &line.near;
        near.connection.asks_for_the_way(line.now, &near.common);
        let until = near.common.small_until.swap(0, Relaxed);
        assert_eq!(until > line.now, leaves, "it has brought nothing yet");

        line.download(25_000_000);
        let near = &line.near;
        near.connection.asks_for_the_way(line.now, &near.common);
        let until = near.common.small_until.load(Relaxed);
        assert_eq!(until, 0, "it is a large one");

        // One stays there for a second.
        near.common.small_until.store(line.now + SECOND, Relaxed);
        line.download(5_000_000);
        line.near.most_told = 0;
        line.download(5_000_000);
        let told = line.near.most_told;
        let most = WINDOWS.beside_small + 256;
        assert_eq!(told <= most, leaves, "{told} bytes");
    }
}

#[test]
fn an_upload_fills_a_long_way() {
    // 200 Mbit/s and 100 ms: 2.5 MB are on the way.
    for grain in [1, MILLISECOND] {
        let mut line = Line::with_ours(FlowLimits::DESKTOP, LONG_WAY);
        line.rate = Some((25_000_000, 100 * MILLISECOND));
        line.grain = grain;
        let took = line.upload(50_000_000);
        assert!(took < 3 * SECOND, "2 s at the line's rate: {took} us");
        while line.near.common.memory.held() != 0 {
            assert!(line.step(), "the last acknowledgment comes");
        }
    }
}

/// Small messages, one after another, say nothing of what the line carries.
#[test]
fn an_upload_after_small_talk_is_as_fast_as_before() {
    let mut line = Line::with_ours(FlowLimits::DESKTOP, LONG_WAY);
    line.rate = Some((25_000_000, 100 * MILLISECOND));
    let upload = |line: &mut Line<Ours>, bytes| {
        let took = line.upload(bytes);
        while line.near.common.memory.held() != 0 {
            assert!(line.step(), "the last acknowledgment comes");
        }
        took
    };
    upload(&mut line, 50_000_000);
    let before = upload(&mut line, 5_000_000);
    for _ in 0..20 {
        upload(&mut line, 100);
        line.now += SECOND;
    }
    let after = upload(&mut line, 5_000_000);
    assert!(after < 2 * before, "{before} us, and {after} us after it");
}

/// One packet of a hundred lost is nothing a line's rate has to do with. A
/// sender that takes it for that moves 1.4 Mbit/s here.
#[test]
fn an_upload_goes_on_through_loss() {
    let mut line = Line::with_ours(FlowLimits::DESKTOP, LONG_WAY);
    line.rate = Some((12_500_000, 100 * MILLISECOND));
    line.fate = lossy(100);
    let took = line.upload(25_000_000);
    assert!(took < 4 * SECOND, "2 s at the line's rate: {took} us");
}

#[test]
fn a_download_arrives_whole_through_loss() {
    let mut line = Line::with_smoltcp(FlowLimits::MOBILE, 10 * MILLISECOND, 64 * 1024, MIB);
    line.fate = lossy(50);
    line.download(4 * MIB as u64);
    assert_eq!(line.near.common.memory.held(), 0);
}

#[test]
fn everything_a_line_does_to_packets_leaves_the_bytes_as_they_were() {
    for (times, late) in [(20, 3 * MILLISECOND), (7, 30 * MILLISECOND)] {
        for way in [Way::Down, Way::Up] {
            let mut line = Line::with_smoltcp(FlowLimits::MOBILE, 5 * MILLISECOND, MIB, MIB);
            line.fate = unkind(times, late);
            line.transfer(MIB as u64, way);
            let mut line = Line::with_ours(FlowLimits::MOBILE, 5 * MILLISECOND);
            line.fate = unkind(times, late);
            line.transfer(MIB as u64, way);
        }
    }
}

/// The same way, but the packets only change their order: what was late is
/// not taken for lost for long, and hardly anything is sent twice.
#[test]
fn what_is_only_late_is_not_sent_again_for_long() {
    let mut line = Line::with_ours(FlowLimits::DESKTOP, 20 * MILLISECOND);
    line.rate = Some((25_000_000, 100 * MILLISECOND));
    let mut numbers = Numbers(7);
    line.fate = Box::new(move |way, _| {
        let late = way == Way::Up && numbers.once_in(50);
        vec![if late { 4 * MILLISECOND } else { 0 }]
    });
    let bytes = 20_000_000;
    let took = line.upload(bytes);
    assert!(took < 2 * SECOND, "0.8 s at the line's rate: {took} us");
    let needed = bytes / SEGMENT;
    let sent = line.count[Way::Up as usize];
    assert!(sent < needed + needed / 50, "{sent} packets for {needed}");
}

/// A line shorter than what the sender would like to have on it: it finds
/// the rate without flooding the queue in front of it.
#[test]
fn an_upload_does_not_flood_a_short_queue() {
    let mut line = Line::with_ours(FlowLimits::DESKTOP, 20 * MILLISECOND);
    line.rate = Some((2_500_000, 20 * MILLISECOND));
    let bytes = 12_500_000;
    let took = line.upload(bytes);
    assert!(took < 7 * SECOND, "5 s at the line's rate: {took} us");
    let needed = bytes / SEGMENT;
    let sent = line.count[Way::Up as usize];
    assert!(sent < needed + needed / 5, "{sent} packets for {needed}");
}

#[test]
fn both_ends_say_that_they_are_done() {
    let mut line = Line::with_smoltcp(FlowLimits::MOBILE, 10 * MILLISECOND, MIB, MIB);
    line.open();
    assert_eq!(line.near.write(b"question", line.now), 8);
    line.near.connection.finish();
    while line.far.socket().state() != tcp::State::CloseWait {
        assert!(line.step());
    }
    let mut question = [0; 16];
    assert_eq!(line.far.socket().recv_slice(&mut question), Ok(8));
    line.far.socket().send_slice(b"answer").unwrap();
    line.far.socket().close();
    while line.near.connection.over().is_none() {
        assert!(line.step());
    }
    assert_eq!(line.near.connection.over(), Some(End::Finished));
    let mut answer = Vec::new();
    line.near
        .read(line.now, &mut |data| answer.extend_from_slice(data));
    assert_eq!(answer, b"answer");
    while line.far.socket().state() != tcp::State::Closed {
        assert!(line.step(), "the last word was said");
    }
}

/// What was written before the application said that this was all arrives,
/// although it lets go of the connection at once.
#[test]
fn a_connection_let_go_after_its_end_still_delivers() {
    let mut line = Line::with_smoltcp(FlowLimits::DESKTOP, LONG_WAY, 64 * 1024, 64 * 1024);
    line.fate = lossy(20);
    line.open();
    let stream = Stream::new();
    let bytes = 100_000;
    let mut written = 0;
    while written < bytes {
        let data = stream.at(written, (bytes - written) as usize);
        written += line.near.write(data, line.now) as u64;
    }
    line.near.connection.finish();
    line.near.connection.close();
    let mut read = 0;
    while read < bytes {
        line.far.read(line.now, &mut |data| {
            stream.check(read, data);
            read += data.len() as u64;
        });
        assert!(line.step(), "{read} arrived");
    }
    assert!(!line.near.connection.gone(), "it waits to hear so");
    while !line.near.connection.gone() {
        assert!(line.step());
    }
}

/// How long transfers take over many kinds of lines, beside what the line
/// takes for the bytes alone, and how much is sent for nothing.
#[test]
#[ignore = "a table to look at"]
fn table() {
    eprintln!(
        "Mbit/s  trip ms  queue ms  loss 1/n  grain | way     took ms    ideal   part  sent again"
    );
    for (mbit, trip, queue, loss, grain) in [
        (200, 100, 100, 0, 1000),
        (200, 100, 20, 0, 1000),
        (200, 100, 100, 100, 1000),
        (200, 100, 20, 100, 1000),
        (1000, 100, 50, 0, 1000),
        (1000, 100, 50, 100, 1000),
        (1000, 100, 50, 1000, 1000),
        (50, 40, 200, 0, 1000),
        (50, 40, 200, 100, 1000),
        (50, 40, 10, 0, 1000),
        (20, 200, 100, 50, 1000),
        (1000, 10, 10, 0, 1000),
        (1000, 10, 10, 0, 1),
        (1000, 10, 2, 0, 1000),
        (1000, 10, 10, 100, 1000),
        (1000, 2, 5, 0, 1000),
        (1000, 2, 5, 0, 1),
        (1000, 1, 5, 0, 1000),
        (5000, 1, 5, 0, 1000),
        (5000, 1, 1, 0, 1000),
        (100, 1, 10, 0, 1000),
        (10, 5, 100, 0, 1000),
        (100, 20, 20, 20, 1000),
        (5, 60, 100, 0, 1000),
    ] {
        for way in [Way::Up, Way::Down] {
            let mut line = Line::with_ours(FlowLimits::DESKTOP, trip * MILLISECOND / 2);
            line.rate = Some((mbit * 125_000, queue * MILLISECOND));
            line.grain = grain;
            if loss != 0 {
                line.fate = lossy(loss);
            }
            let bytes = (mbit * 125_000 * 5).min(200_000_000);
            let took = line.transfer(bytes, way);
            let ideal = bytes * MTU as u64 / SEGMENT * 1000 / (mbit * 125_000);
            let sent = line.count[way as usize];
            let needed = bytes / SEGMENT;
            eprintln!(
                "{mbit:6}  {trip:7}  {queue:8}  {loss:8}  {grain:5} | {way:?} {:8} {ideal:8}  {:3} %  {:.1} %",
                took / 1000,
                ideal * 100_000 / took,
                (sent as f64 - needed as f64) * 100.0 / needed as f64
            );
        }
    }
}
