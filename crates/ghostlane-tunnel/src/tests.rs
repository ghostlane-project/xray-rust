//! Two tunnels back to back: what one writes to its interface is what the
//! other reads. The link in between can lose, delay and mix up packets, and
//! looks at each of them as a system would.

use std::collections::{HashMap, VecDeque};
use std::future::{poll_fn, Future};
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, timeout, Instant, Sleep};

use crate::device::{Device, Offload};
use crate::packet::{self, checksum, sum, u16_at, Packet, TCP, UDP};
use crate::stack::Used;
use crate::{Arrivals, Options, Stream, Tunnel};

const CLIENT: &str = "10.0.0.2";
const SERVER: &str = "10.0.0.1:443";

/// What becomes of a packet on the link.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fate {
    Passes,
    Late(Duration),
    Lost,
    Twice,
}

type Rule = Box<dyn FnMut(&[u8]) -> Fate + Send>;

/// One direction of a link.
#[derive(Default)]
struct Way {
    packets: VecDeque<(Instant, Vec<u8>)>,
    reader: Option<Waker>,
    sleep: Option<Pin<Box<Sleep>>>,
    rule: Option<Rule>,
    /// Whether the interface has no room for what is written to it.
    full: Option<Box<dyn FnMut() -> bool + Send>>,
    delay: Duration,
    /// Bytes a second, and how many bytes wait for their turn at most.
    rate: Option<(u64, usize)>,
    /// When the link is free again.
    free: Option<Instant>,
    seen: Vec<Vec<u8>>,
    keeps: bool,
    broken: bool,
}

#[derive(Clone)]
struct Link {
    out: Arc<Mutex<Way>>,
    back: Arc<Mutex<Way>>,
    /// The interface takes segments larger than its MTU, and gives them on as
    /// they are when the other one does.
    segments: bool,
    whole: bool,
    mtu: usize,
}

impl Way {
    /// The next packet, if it has come.
    fn take(&mut self, buffer: &mut BytesMut) -> Option<Range<usize>> {
        let (_, packet) = self.packets.pop_front_if(|(at, _)| *at <= Instant::now())?;
        let start = buffer.len();
        buffer.put_slice(&[0; 10]);
        buffer.put_slice(&packet);
        Some(start + 10..buffer.len())
    }

    fn send(&mut self, packet: Vec<u8>) {
        let now = Instant::now();
        let fate = self
            .rule
            .as_mut()
            .map_or(Fate::Passes, |rule| rule(&packet));
        if self.keeps {
            self.seen.push(packet.clone());
        }
        let mut at = now + self.delay;
        if let Some((rate, room)) = self.rate {
            let free = self.free.map_or(now, |free| free.max(now));
            let queued = (free - now).as_secs_f64() * rate as f64;
            if queued as usize + packet.len() > room {
                return;
            }
            let free = free + Duration::from_secs_f64(packet.len() as f64 / rate as f64);
            self.free = Some(free);
            at = free + self.delay;
        }
        match fate {
            Fate::Passes => self.packets.push_back((at, packet)),
            Fate::Late(more) => {
                let at = at + more;
                let place = self.packets.partition_point(|(due, _)| *due <= at);
                self.packets.insert(place, (at, packet));
            }
            Fate::Lost => {}
            Fate::Twice => {
                self.packets.push_back((at, packet.clone()));
                self.packets.push_back((at, packet));
            }
        }
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
    }
}

/// Fails when the packet is not what a system would take.
fn sound(packet: &[u8], mtu: usize) {
    assert!(packet.len() <= mtu, "a packet of {} bytes", packet.len());
    let parsed = Packet::parse(packet).expect("a packet");
    assert_eq!(
        parsed.payload().end,
        packet.len(),
        "the length in the header"
    );
    if packet[0] >> 4 == 4 {
        assert_eq!(
            checksum(sum(&packet[..20], 0)),
            0,
            "the checksum of the header"
        );
    }
    if parsed.fragment.is_none() {
        assert!(
            parsed.verified(&packet[parsed.payload()]),
            "the checksum of the payload"
        );
    }
}

impl Device for Link {
    fn segments(&self) -> bool {
        self.segments
    }

    fn room(&self) -> usize {
        10 + 65535
    }

    fn poll_read(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut BytesMut,
    ) -> Poll<io::Result<Range<usize>>> {
        let mut way = self.back.lock().unwrap();
        if way.broken {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        loop {
            if let Some(at) = way.take(buffer) {
                return Poll::Ready(Ok(at));
            }
            let Some((at, _)) = way.packets.front() else {
                way.sleep = None;
                way.reader = Some(cx.waker().clone());
                return Poll::Pending;
            };
            let mut sleep = Box::pin(sleep_until(*at));
            if sleep.as_mut().poll(cx).is_pending() {
                way.sleep = Some(sleep);
                way.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
    }

    fn read_now(&self, buffer: &mut BytesMut) -> Option<Range<usize>> {
        self.back.lock().unwrap().take(buffer)
    }

    fn write(
        &self,
        headers: &[u8],
        payload: &[IoSlice<'_>],
        offload: Option<Offload>,
    ) -> io::Result<()> {
        let mut packet = headers.to_vec();
        for bytes in payload {
            packet.extend_from_slice(bytes);
        }
        let mut way = self.out.lock().unwrap();
        if way.full.as_mut().is_some_and(|full| full()) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let Some(offload) = offload else {
            sound(&packet, self.mtu);
            way.send(packet);
            return Ok(());
        };
        assert!(self.segments);
        if self.whole {
            way.send(packet);
            return Ok(());
        }
        // What a system does with a segment that is left to it.
        let (ip, tcp) = (offload.network, headers.len());
        let size = offload.segment.map_or(packet.len() - tcp, usize::from);
        let (mut at, start) = (tcp, packet::u32_at(&packet, ip + 4));
        while at < packet.len() {
            let end = (at + size).min(packet.len());
            let mut one = packet[..tcp].to_vec();
            one.extend_from_slice(&packet[at..end]);
            let seq = start.wrapping_add((at - tcp) as u32);
            one[ip + 4..ip + 8].copy_from_slice(&seq.to_be_bytes());
            if end < packet.len() {
                one[ip + 13] &= !9; // FIN and PSH go with the last one.
            }
            let covered = one.len() - ip;
            if offload.v4 {
                let total = one.len() as u16;
                one[2..4].copy_from_slice(&total.to_be_bytes());
                one[10..12].fill(0);
                let check = checksum(sum(&one[..ip], 0));
                one[10..12].copy_from_slice(&check.to_ne_bytes());
            } else {
                one[4..6].copy_from_slice(&(covered as u16).to_be_bytes());
            }
            // The field holds the pseudo header's sum with the length of the
            // whole, which is taken out and that of this one put in.
            let was = (packet.len() - ip) as u16;
            let mut total = sum(&one[ip..], 0);
            total += u64::from((!was).to_be()) + u64::from((covered as u16).to_be());
            one[ip + 16..ip + 18].copy_from_slice(&checksum(total).to_ne_bytes());
            sound(&one, self.mtu);
            way.send(one);
            at = end;
        }
        Ok(())
    }
}

/// Two tunnels and the link between them.
struct Pair {
    client: Tunnel,
    server: Tunnel,
    arrivals: Arrivals,
    /// Datagrams that came to the client.
    answers: Arrivals,
    up: Arc<Mutex<Way>>,
    down: Arc<Mutex<Way>>,
    tasks: Vec<JoinHandle<io::Result<()>>>,
}

#[derive(Clone, Copy, Debug)]
struct Kind {
    mtu: usize,
    segments: bool,
    whole: bool,
    window: u32,
}

const SMALL: Kind = Kind {
    mtu: 1500,
    segments: false,
    whole: false,
    window: 256 * 1024,
};
const SPLIT: Kind = Kind {
    segments: true,
    window: 1 << 20,
    ..SMALL
};
const WHOLE: Kind = Kind {
    whole: true,
    ..SPLIT
};
const KINDS: [Kind; 3] = [SMALL, SPLIT, WHOLE];

impl Pair {
    fn new(kind: Kind) -> Self {
        let mut options = Options::new(kind.mtu);
        options.window = kind.window;
        Self::held_to(kind, &options)
    }

    fn held_to(kind: Kind, options: &Options) -> Self {
        let up = Arc::new(Mutex::new(Way::default()));
        let down = Arc::new(Mutex::new(Way::default()));
        let link = |out: &Arc<Mutex<Way>>, back: &Arc<Mutex<Way>>| Link {
            out: Arc::clone(out),
            back: Arc::clone(back),
            segments: kind.segments,
            whole: kind.whole,
            mtu: kind.mtu,
        };
        let (client, answers) = Tunnel::new(Box::new(link(&up, &down)), options);
        let (server, arrivals) = Tunnel::new(Box::new(link(&down, &up)), options);
        let tasks = [&client, &server]
            .map(|tunnel| {
                let tunnel = tunnel.clone();
                tokio::spawn(async move { tunnel.run().await })
            })
            .into();
        Self {
            client,
            server,
            arrivals,
            answers,
            up,
            down,
            tasks,
        }
    }

    fn slow(&self, delay: Duration, rate: Option<(u64, usize)>) {
        for way in [&self.up, &self.down] {
            let mut way = way.lock().unwrap();
            (way.delay, way.rate) = (delay, rate);
        }
    }

    fn rule(
        &self,
        up: impl FnMut(&[u8]) -> Fate + Send + 'static,
        down: impl FnMut(&[u8]) -> Fate + Send + 'static,
    ) {
        self.up.lock().unwrap().rule = Some(Box::new(up));
        self.down.lock().unwrap().rule = Some(Box::new(down));
    }

    async fn open(&mut self) -> (Stream, Stream) {
        let from: IpAddr = CLIENT.parse().unwrap();
        let to: SocketAddr = SERVER.parse().unwrap();
        let (client, server) =
            tokio::join!(self.client.connect(from, to), self.arrivals.streams.recv());
        let (client, server) = (client.expect("opened"), server.expect("arrived"));
        assert_eq!(server.local_addr(), to);
        assert_eq!(client.peer_addr(), to);
        assert_eq!(server.peer_addr(), client.local_addr());
        (client, server)
    }

    fn connections(&self) -> usize {
        self.client.0.count() + self.server.0.count()
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Numbers that look random and are the same each time.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.next().is_multiple_of(n)
    }

    fn bytes(&mut self, size: usize) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(size + 8);
        while out.len() < size {
            out.extend_from_slice(&self.next().to_le_bytes());
        }
        out.truncate(size);
        out
    }
}

/// Sends `data` one way and reads it on the other, in pieces of all sizes.
async fn carry(mut from: Stream, mut to: Stream, data: &[u8], seed: u64) -> (Stream, Stream) {
    let mut dice = Dice(seed);
    let write = async {
        let mut rest = data;
        while !rest.is_empty() {
            let size = (1 + dice.next() as usize % 200_000).min(rest.len());
            from.write_all(&rest[..size]).await.expect("written");
            rest = &rest[size..];
        }
        from
    };
    let read = async {
        let mut came = Vec::with_capacity(data.len());
        let mut dice = Dice(seed ^ 77);
        while came.len() < data.len() {
            let most = (1 + dice.next() as usize % 150_000).min(data.len() - came.len());
            let mut piece = vec![0; most];
            let size = to.read(&mut piece).await.expect("read");
            assert_ne!(size, 0, "the end after {} bytes", came.len());
            came.extend_from_slice(&piece[..size]);
        }
        assert!(came == data, "what came is not what was sent");
        to
    };
    tokio::join!(write, read)
}

async fn end(mut one: Stream, mut other: Stream) {
    one.shutdown().await.unwrap();
    assert_eq!(other.read(&mut [0; 16]).await.unwrap(), 0);
    other.write_all(b"still").await.unwrap();
    other.shutdown().await.unwrap();
    let mut rest = Vec::new();
    one.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"still");
}

#[tokio::test(start_paused = true)]
async fn carries_both_ways_and_ends() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        let (client, server) = pair.open().await;
        let data = Dice(1).bytes(3 << 20);
        let (client, server) = carry(client, server, &data, 5).await;
        let (server, client) = carry(server, client, &data, 6).await;
        end(client, server).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(pair.connections(), 0, "a connection was not let go");
    }
}

#[tokio::test(start_paused = true)]
async fn both_ways_at_once() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        pair.slow(Duration::from_millis(3), None);
        let (client, server) = pair.open().await;
        let (up, down) = (Dice(3).bytes(2 << 20), Dice(4).bytes(2 << 20));
        let talk = |stream: Stream, out: Vec<u8>, size: usize| async move {
            let (mut read, mut write) = tokio::io::split(stream);
            let writer = tokio::spawn(async move {
                write.write_all(&out).await.unwrap();
                write.shutdown().await.unwrap();
            });
            let mut came = Vec::new();
            read.read_to_end(&mut came).await.unwrap();
            writer.await.unwrap();
            assert_eq!(came.len(), size);
            came
        };
        let (a, b) = tokio::join!(
            talk(client, up.clone(), down.len()),
            talk(server, down.clone(), up.len())
        );
        assert!(a == down && b == up);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(pair.connections(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn what_is_lost_or_mixed_up_comes_all_the_same() {
    for (index, kind) in KINDS.into_iter().enumerate() {
        for seed in 1..=6_u64 {
            let mut pair = Pair::new(kind);
            pair.slow(Duration::from_millis(5 * seed), None);
            let rule = |seed: u64| {
                let mut dice = Dice(seed);
                move |_: &[u8]| match dice.next() % 200 {
                    0..=3 => Fate::Lost,
                    4..=7 => Fate::Late(Duration::from_millis(dice.next() % 40)),
                    8 | 9 => Fate::Twice,
                    _ => Fate::Passes,
                }
            };
            pair.rule(rule(seed * 17 + index as u64), rule(seed * 31));
            for way in [&pair.up, &pair.down] {
                let mut dice = Dice(seed * 3);
                way.lock().unwrap().full = Some(Box::new(move || dice.one_in(200)));
            }
            let (client, server) = pair.open().await;
            let data = Dice(seed).bytes(2 << 20);
            let carried = async {
                let (client, server) = carry(client, server, &data, seed).await;
                let (server, client) = carry(server, client, &data, seed + 9).await;
                end(client, server).await;
            };
            timeout(Duration::from_secs(120), carried)
                .await
                .unwrap_or_else(|_| panic!("kind {index}, seed {seed} did not finish"));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_link_is_used_as_far_as_it_goes() {
    // 100 Mbit/s with 20 ms there and back and a queue of 100 packets.
    for kind in [SMALL, SPLIT] {
        let mut pair = Pair::new(kind);
        let rate = 100_000_000 / 8;
        pair.slow(Duration::from_millis(10), Some((rate, 150_000)));
        let (client, server) = pair.open().await;
        let data = Dice(8).bytes(50 << 20);
        let started = Instant::now();
        carry(server, client, &data, 3).await;
        let took = started.elapsed().as_secs_f64();
        let used = data.len() as f64 / took / rate as f64;
        assert!(used > 0.7, "{:.0} % of the link", used * 100.0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_reader_that_waits_holds_the_writer_and_goes_on() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        let (mut client, mut server) = pair.open().await;
        let data = Dice(2).bytes(7 << 20);
        let (out, size) = (data.clone(), 4 << 20);
        let writer = tokio::spawn(async move {
            client.write_all(&out).await.unwrap();
            client
        });
        let mut came = vec![0; data.len()];
        let mut read = 0;
        // Little is taken before it was read at all, as much as may be after.
        for window in [64 * 1024, kind.window as usize] {
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert!(!writer.is_finished());
            let held = pair.server.0.held();
            assert!(held <= window, "{held} bytes wait to be read");
            assert!(held > window * 9 / 10, "only {held} bytes were taken");
            server
                .read_exact(&mut came[read..read + size / 2])
                .await
                .unwrap();
            read += size / 2;
        }
        let started = Instant::now();
        server.read_exact(&mut came[read..]).await.unwrap();
        assert!(came == data);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        drop(writer.await.unwrap());
    }
}

/// An upload has a few buffers, which go around for as long as it lasts.
#[tokio::test(start_paused = true)]
async fn buffers_are_given_up_once_no_packet_is_kept() {
    const ROOM: usize = 1000;
    let mut used = Used::new(ROOM);
    let mut buffer = BytesMut::with_capacity(ROOM);
    let mut waiting = VecDeque::new();
    for byte in 0..100 {
        buffer.extend_from_slice(&[byte; ROOM]);
        waiting.push_back(buffer.split().freeze());
        buffer = used.instead_of(buffer);
        assert!(buffer.is_empty() && buffer.capacity() >= ROOM);
        if waiting.len() > 3 {
            assert!(waiting.pop_front().unwrap() == [byte - 3; ROOM][..]);
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        poll_fn(|cx| {
            used.rest(cx);
            Poll::Ready(())
        })
        .await;
        assert!((1..=4).contains(&used.len()), "{} buffers", used.len());
    }
    let given_up = poll_fn(|cx| {
        used.rest(cx);
        if used.len() == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    let soon = timeout(Duration::from_millis(250), given_up).await;
    assert!(soon.is_ok(), "the buffers of an upload that is over stay");
}

/// What a large window would have more of would only wait here.
#[tokio::test(start_paused = true)]
async fn who_reads_slowly_is_not_sent_much_ahead() {
    const LARGE: usize = 2 << 20;
    let kind = Kind {
        window: LARGE as u32,
        ..WHOLE
    };
    let mut pair = Pair::new(kind);
    let (mut client, server) = pair.open().await;
    let writer = tokio::spawn(async move {
        // Until nobody is there any more.
        while client.write_all(&[1; 64 * 1024]).await.is_ok() {}
    });
    let mut pieces = VecDeque::new();
    for slowly in [true, false, true] {
        let (mut came, mut held) = (0, 0);
        while came < 16 << 20 {
            if slowly {
                // It takes a whole packet, and so about 30 MB a second.
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            // What was sent ahead before is still to be read at first.
            if came > 8 << 20 {
                held = held.max(pair.server.0.held());
            }
            came += poll_fn(|cx| server.poll_take(cx, 32 * 1024, &mut pieces))
                .await
                .unwrap();
            pieces.clear();
        }
        if slowly {
            assert!(held <= LARGE / 4, "{held} bytes waited to be read");
        } else {
            // As much as there may be for one that read fast.
            tokio::time::sleep(Duration::from_secs(1)).await;
            let held = pair.server.0.held();
            assert!(held > LARGE / 10 * 9, "only {held} bytes were sent ahead");
        }
    }
    drop(server);
    writer.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn many_that_nobody_reads_hold_little_together() {
    for kind in KINDS {
        let mut options = Options::new(kind.mtu);
        (options.window, options.unread) = (256 * 1024, 2 << 20);
        let mut pair = Pair::held_to(kind, &options);
        let (first, size) = (1 << 20, 2 << 20);
        let mut open = Vec::new();
        for seed in 1..=40 {
            let (mut client, server) = pair.open().await;
            let data = Dice(seed).bytes(size);
            let out = data.clone();
            let writer = tokio::spawn(async move {
                client.write_all(&out).await.unwrap();
                client
            });
            open.push((server, data, writer));
        }
        // Each was read for a while and then no more.
        for (server, data, _) in &mut open {
            let mut came = vec![0; first];
            server.read_exact(&mut came).await.unwrap();
            assert!(came == data[..first]);
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
        let held = pair.server.0.held();
        assert!(held > options.unread / 2, "only {held} bytes were taken");
        assert!(held < options.unread * 2, "{held} bytes wait to be read");
        for (server, data, _) in &mut open {
            let mut came = vec![0; size - first];
            server.read_exact(&mut came).await.unwrap();
            assert!(came == data[first..]);
        }
        assert_eq!(pair.server.0.held(), 0);
        // What is not read when its connection ends is not held either.
        let (mut client, server) = pair.open().await;
        client.write_all(&[1; 1000]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(pair.server.0.held(), 1000);
        drop(server);
        assert_eq!(pair.server.0.held(), 0);
    }
}

/// Opens `count` connections whose programs all write `data` at once.
async fn all_at_once(
    pair: &mut Pair,
    count: usize,
    data: &[u8],
) -> Vec<(Stream, JoinHandle<Stream>)> {
    let mut open = Vec::new();
    for _ in 0..count {
        open.push(pair.open().await);
    }
    let write = |(mut client, server): (Stream, Stream)| {
        let data = data.to_vec();
        let writer = tokio::spawn(async move {
            client.write_all(&data).await.unwrap();
            client
        });
        (server, writer)
    };
    open.into_iter().map(write).collect()
}

/// Reads what [`all_at_once`] has them write, of all of them at once.
async fn all_is_there(open: Vec<(Stream, JoinHandle<Stream>)>, data: &[u8]) {
    let read = |(mut server, writer): (Stream, JoinHandle<Stream>)| {
        let mut came = vec![0; data.len()];
        tokio::spawn(async move {
            server.read_exact(&mut came).await.unwrap();
            writer.await.unwrap();
            came
        })
    };
    let all: Vec<_> = open.into_iter().map(read).collect();
    for one in all {
        let came = timeout(Duration::from_secs(60), one)
            .await
            .expect("it goes on once it is read");
        assert!(came.unwrap() == data);
    }
}

#[tokio::test(start_paused = true)]
async fn many_at_once_are_held_to_a_bound() {
    for kind in KINDS {
        let mut options = Options::new(kind.mtu);
        options.unread = 1 << 20;
        let mut pair = Pair::held_to(kind, &options);
        // Each was told of room as if it were alone.
        let data = Dice(21).bytes(100_000);
        let mut open = all_at_once(&mut pair, 300, &data).await;
        tokio::time::sleep(Duration::from_secs(20)).await;
        let held = pair.server.0.held();
        assert!(held > options.unread, "only {held} bytes were taken");
        assert!(
            held <= 2 * options.unread + (300 + 1) * kind.mtu,
            "{held} bytes wait to be read"
        );
        // One that is read goes on while nobody reads the others.
        let others = open.split_off(1);
        let started = Instant::now();
        all_is_there(open, &data).await;
        let took = started.elapsed();
        assert!(took < Duration::from_secs(5), "{took:?} for one");
        all_is_there(others, &data).await;
        assert_eq!(pair.server.0.held(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn what_waits_for_a_lost_segment_is_held_to_a_bound() {
    for kind in [SMALL, SPLIT] {
        let mut options = Options::new(kind.mtu);
        options.unread = 1 << 20;
        let mut pair = Pair::held_to(kind, &options);
        // The first bytes of each connection are lost, again and again.
        let lossy = Arc::new(Mutex::new(true));
        let still = Arc::clone(&lossy);
        let mut first = HashMap::new();
        pair.rule(
            move |packet| {
                let tcp = &packet[Packet::parse(packet).unwrap().payload()];
                if tcp.len() == usize::from(tcp[12] >> 4) * 4 {
                    return Fate::Passes;
                }
                let seq = packet::u32_at(tcp, 4);
                let start = *first.entry(u16_at(tcp, 0)).or_insert(seq);
                if start == seq && *still.lock().unwrap() {
                    Fate::Lost
                } else {
                    Fate::Passes
                }
            },
            |_| Fate::Passes,
        );
        let data = Dice(22).bytes(60_000);
        let open = all_at_once(&mut pair, 100, &data).await;
        tokio::time::sleep(Duration::from_secs(20)).await;
        let held = pair.server.0.held();
        assert!(held > options.unread, "only {held} bytes were taken");
        assert!(
            held <= 2 * options.unread + (100 + 1) * kind.mtu,
            "{held} bytes wait for what is before them"
        );
        *lossy.lock().unwrap() = false;
        all_is_there(open, &data).await;
        assert_eq!(pair.server.0.held(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn nothing_is_taken_that_was_not_asked_for() {
    let mut pair = Pair::new(SMALL);
    let (hand, mut server) = ByHand::open(&mut pair, 5555).await;
    // What a window without a scale can say, a byte less than it is.
    let told = usize::from(u16::MAX);
    let data = Dice(23).bytes(3 * told);
    let segments = || data.chunks(1000).zip((1001..).step_by(1000));
    // Ahead of the first, and then all of them.
    for (bytes, seq) in segments().skip(1) {
        hand.give(seq, 0, 16, u16::MAX, bytes);
    }
    assert_eq!(pair.server.0.held(), told - 1000);
    for (bytes, seq) in segments() {
        hand.give(seq, 0, 16, u16::MAX, bytes);
    }
    assert_eq!(pair.server.0.held(), told + 1);
    let mut came = vec![0; told + 1];
    server.read_exact(&mut came).await.unwrap();
    assert!(came == data[..=told]);
    assert_eq!(pair.server.0.held(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_way_that_is_back_is_soon_used_as_before() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        let (mut client, mut server) = pair.open().await;
        client.write_all(b"before").await.unwrap();
        server.read_exact(&mut [0; 6]).await.unwrap();
        // For three minutes nothing arrives, and then not all at once.
        let back = Instant::now() + Duration::from_secs(180);
        let mut tries = 0;
        pair.rule(
            move |_| {
                tries += usize::from(Instant::now() > back);
                if tries % 3 == 1 {
                    Fate::Passes
                } else {
                    Fate::Lost
                }
            },
            |_| Fate::Passes,
        );
        let data = Dice(34).bytes(20_000);
        let out = data.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&out).await.unwrap();
            client
        });
        let mut came = vec![0; data.len()];
        server.read_exact(&mut came).await.unwrap();
        assert!(came == data);
        let took = back.elapsed();
        assert!(took < Duration::from_secs(60), "{took:?} after it was back");
        writer.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn who_has_the_end_and_reads_late_is_not_reset() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        pair.down.lock().unwrap().keeps = true;
        let (mut client, mut server) = pair.open().await;
        let data = Dice(31).bytes(50_000);
        server.write_all(&data).await.unwrap();
        drop(server);
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert_eq!(pair.server.0.count(), 0, "it is waited for no longer");
        assert!(flags(&pair.down).iter().all(|flags| flags & 4 == 0));
        let mut came = Vec::new();
        client.read_to_end(&mut came).await.unwrap();
        assert!(came == data);
    }
}

#[tokio::test(start_paused = true)]
async fn what_was_written_last_waits_for_a_slow_reader() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        let data = Dice(32).bytes(600_000);
        // All of it is sent at once and the stream dropped.
        let written = |server: Stream| {
            server.send(Bytes::from(data.clone())).unwrap();
            drop(server);
        };
        let (mut client, server) = pair.open().await;
        written(server);
        let mut came = vec![0; data.len()];
        for piece in came.chunks_mut(40_000) {
            tokio::time::sleep(Duration::from_secs(100)).await;
            client.read_exact(piece).await.unwrap();
        }
        assert!(came == data);
        assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
        // One that reads nothing at all is waited for a few minutes.
        let (mut client, server) = pair.open().await;
        written(server);
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(pair.server.0.count(), 0, "they are waited for no longer");
        let error = client.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }
}

#[tokio::test(start_paused = true)]
async fn datagrams_that_nobody_takes_are_held_to_a_bound() {
    let mut options = Options::new(1500);
    options.datagrams = 1 << 20;
    let mut pair = Pair::held_to(SMALL, &options);
    let to: SocketAddr = "10.0.0.1:53".parse().unwrap();
    let send = |port: u16, bytes: &[u8]| {
        let from = SocketAddr::new(CLIENT.parse().unwrap(), port);
        pair.client.send_datagram(from, to, bytes).unwrap();
    };
    for port in 1..=100 {
        send(port, &[7; 60_000]);
    }
    // The large ones of one program leave room for the small ones of others.
    send(101, b"small");
    tokio::time::sleep(Duration::from_millis(10)).await;
    let mut taken = Vec::new();
    while let Ok(one) = pair.arrivals.datagrams.try_recv() {
        taken.push(one);
    }
    assert_eq!(taken.pop().unwrap().payload, &b"small"[..]);
    let bytes: usize = taken.iter().map(|one| one.payload.len()).sum();
    assert!((400_000..1 << 20).contains(&bytes), "{bytes} bytes");
    // They count for as long as somebody has any of them.
    let parts: Vec<_> = taken.iter().map(|one| one.payload.slice(..9)).collect();
    drop(taken);
    for (parts, comes) in [(parts, false), (Vec::new(), true)] {
        send(1, &[8; 60_000]);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(pair.arrivals.datagrams.try_recv().is_ok(), comes);
        drop(parts);
    }
}

#[tokio::test(start_paused = true)]
async fn fragments_whose_others_are_lost_are_let_go_of() {
    let mut options = Options::new(1500);
    options.datagrams = 1 << 20;
    let pair = Pair::held_to(SMALL, &options);
    // Of each datagram the first fragment is lost.
    let more = |packet: &[u8]| u16_at(packet, 6) & 0x1fff != 0;
    pair.rule(
        move |packet| {
            if more(packet) {
                Fate::Passes
            } else {
                Fate::Lost
            }
        },
        |_| Fate::Passes,
    );
    let to: SocketAddr = "10.0.0.1:53".parse().unwrap();
    for port in 1..=20 {
        let from = SocketAddr::new(CLIENT.parse().unwrap(), port);
        pair.client.send_datagram(from, to, &[7; 60_000]).unwrap();
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let bytes = pair.server.0.fragmented();
    assert!((180_000..=256 * 1024).contains(&bytes), "{bytes} bytes");
    // Nothing else comes that would have them looked at.
    tokio::time::sleep(Duration::from_secs(70)).await;
    assert_eq!(pair.server.0.fragmented(), 0);
}

#[tokio::test(start_paused = true)]
async fn who_waits_for_the_program_to_leave_is_told() {
    let mut pair = Pair::new(SMALL);
    let (mut client, mut server) = pair.open().await;
    let gone = tokio::spawn(server.gone());
    client.shutdown().await.unwrap();
    assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
    server.write_all(b"an answer").await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!gone.is_finished(), "it still waits for the answer");
    // It leaves without having read it.
    drop(client);
    timeout(Duration::from_secs(1), gone)
        .await
        .expect("at once")
        .unwrap();
    server.gone().await;
}

#[cfg(unix)]
#[tokio::test]
async fn an_interface_that_has_ended_is_read_no_more() {
    use crate::device::{Descriptor, Framing};

    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    drop(theirs);
    let device = Descriptor::new(ours.into(), Framing::None, 1500).unwrap();
    let (tunnel, _arrivals) = Tunnel::new(Box::new(device), &Options::new(1500));
    let ended = timeout(Duration::from_secs(20), tunnel.run()).await;
    let error = ended.expect("at once").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(tunnel.traffic().packets(), 0);
}

#[tokio::test(start_paused = true)]
async fn what_is_carried_is_counted() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        for way in [&pair.up, &pair.down] {
            way.lock().unwrap().keeps = true;
        }
        let traffic = pair.server.traffic();
        let (client, server) = pair.open().await;
        let (server, client) = carry(server, client, &Dice(17).bytes(1 << 20), 18).await;
        drop((server, client));
        let (one, other) = (
            "10.0.0.2:5353".parse().unwrap(),
            "10.0.0.1:53".parse().unwrap(),
        );
        pair.client.send_datagram(one, other, &[1; 5000]).unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        let seen = |way: &Arc<Mutex<Way>>| {
            let way = way.lock().unwrap();
            (
                way.seen.len() as u64,
                way.seen.iter().map(Vec::len).sum::<usize>() as u64,
            )
        };
        assert_eq!((traffic.packets(), traffic.sent()), seen(&pair.up));
        let (received, (_, bytes)) = (traffic.received(), seen(&pair.down));
        if kind.segments {
            // A large segment is written with one header, and the system makes
            // one for each packet of it.
            assert!(
                (1 << 20) < received && received <= bytes,
                "{received} of {bytes}"
            );
        } else {
            assert_eq!(received, bytes);
        }
    }
}

/// A connection knows its tunnel and the tunnel its connections.
#[tokio::test(start_paused = true)]
async fn a_tunnel_that_nobody_has_lets_go_of_its_interface() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        pair.slow(Duration::from_millis(3), None);
        let (mut client, server) = pair.open().await;
        // One whose end is not answered yet, and one in the middle of a write.
        let (closing, other) = pair.open().await;
        drop(closing);
        let writer = tokio::spawn(async move { client.write_all(&[1; 4 << 20]).await });
        let both_wait = async {
            while pair.client.0.waiting() == 0 || pair.server.0.waiting() == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        timeout(Duration::from_secs(1), both_wait).await.unwrap();
        let ways = [Arc::clone(&pair.up), Arc::clone(&pair.down)];
        drop((pair, server, other));
        assert!(writer.await.unwrap().is_err());
        tokio::time::sleep(Duration::from_secs(1)).await;
        for way in ways {
            assert_eq!(Arc::strong_count(&way), 1, "the interface is still there");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_closed_tunnel_opens_nothing() {
    let pair = Pair::new(SMALL);
    pair.client.close();
    let connecting = pair
        .client
        .connect(CLIENT.parse().unwrap(), SERVER.parse().unwrap());
    assert_eq!(
        connecting.await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(pair.client.0.count(), 0);
}

#[tokio::test(start_paused = true)]
async fn an_acknowledgment_that_opens_the_window_may_be_lost() {
    let mut pair = Pair::new(SMALL);
    let (mut client, mut server) = pair.open().await;
    let data = Dice(2).bytes(1 << 20);
    let out = data.clone();
    let writer = tokio::spawn(async move {
        client.write_all(&out).await.unwrap();
        client
    });
    tokio::time::sleep(Duration::from_secs(5)).await;
    // Everything that says that there is room again is lost for a while.
    let until = Instant::now() + Duration::from_millis(500);
    pair.rule(
        |_| Fate::Passes,
        move |_| {
            if Instant::now() < until {
                Fate::Lost
            } else {
                Fate::Passes
            }
        },
    );
    let mut came = vec![0; data.len()];
    timeout(Duration::from_secs(10), server.read_exact(&mut came))
        .await
        .expect("the writer goes on")
        .unwrap();
    assert!(came == data);
    drop(writer.await.unwrap());
}

#[tokio::test(start_paused = true)]
async fn nothing_waits_for_the_timer_on_a_quick_link() {
    // A question and an answer, a thousand times.
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        let (mut client, mut server) = pair.open().await;
        let echo = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            loop {
                let size = server.read(&mut buffer).await.unwrap();
                if size == 0 {
                    return server.shutdown().await.unwrap();
                }
                server.write_all(&buffer[..size]).await.unwrap();
            }
        });
        let started = Instant::now();
        for size in 1..1000 {
            client.write_all(&vec![7; size]).await.unwrap();
            client.read_exact(&mut vec![0; size]).await.unwrap();
        }
        client.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0; 9]).await.unwrap(), 0);
        echo.await.unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO);
    }
}

#[tokio::test(start_paused = true)]
async fn an_idle_connection_ticks_no_more() {
    let mut pair = Pair::new(SMALL);
    let (mut client, mut server) = pair.open().await;
    client.write_all(b"a question").await.unwrap();
    server.read_exact(&mut [0; 10]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(pair.client.0.waiting() + pair.server.0.waiting(), 0);
    pair.up.lock().unwrap().keeps = true;
    pair.down.lock().unwrap().keeps = true;
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(pair.up.lock().unwrap().seen.len(), 0);
    assert_eq!(pair.down.lock().unwrap().seen.len(), 0);
    client.write_all(b"another").await.unwrap();
    server.read_exact(&mut [0; 7]).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn what_the_interface_has_no_room_for_goes_a_little_later() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        let (client, server) = pair.open().await;
        let mut dice = Dice(5);
        pair.up.lock().unwrap().full = Some(Box::new(move || dice.one_in(3)));
        let data = Dice(6).bytes(1 << 20);
        timeout(Duration::from_secs(60), carry(client, server, &data, 4))
            .await
            .expect("all of it came");
    }
}

#[tokio::test(start_paused = true)]
async fn the_end_follows_what_the_interface_had_no_room_for() {
    let mut pair = Pair::new(SMALL);
    let (mut client, mut server) = pair.open().await;
    pair.up.lock().unwrap().full = Some(Box::new(|| true));
    client.write_all(&[5; 5000]).await.unwrap();
    client.shutdown().await.unwrap();
    pair.up.lock().unwrap().full = None;
    let mut came = Vec::new();
    timeout(Duration::from_secs(5), server.read_to_end(&mut came))
        .await
        .expect("the end came")
        .unwrap();
    assert_eq!(came, [5; 5000]);
}

#[tokio::test(start_paused = true)]
async fn what_has_arrived_is_told_and_stays() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        let (mut client, server) = pair.open().await;
        let arrived = || poll_fn(|cx| server.poll_arrived(cx));
        let none = timeout(Duration::from_secs(1), arrived()).await;
        assert!(none.is_err(), "nothing was sent");
        client.write_all(&[1; 300]).await.unwrap();
        for _ in 0..2 {
            assert_eq!(arrived().await.unwrap(), 300);
        }
        let mut pieces = VecDeque::new();
        client.shutdown().await.unwrap();
        for left in [300, 0] {
            let taken = poll_fn(|cx| server.poll_take(cx, 1000, &mut pieces)).await;
            assert_eq!(taken.unwrap(), left);
        }
        // The end, which stays too.
        for _ in 0..2 {
            assert_eq!(arrived().await.unwrap(), 0);
        }

        let (client, server) = pair.open().await;
        client.refuse();
        let gone = poll_fn(|cx| server.poll_arrived(cx)).await;
        assert!(gone.is_err(), "the connection was reset");
    }
}

#[tokio::test(start_paused = true)]
async fn what_is_taken_in_pieces_is_what_came() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        let (mut client, server) = pair.open().await;
        let data = Dice(11).bytes(3 << 20);
        let out = data.clone();
        let writer = tokio::spawn(async move {
            // Small ones between large ones.
            let mut dice = Dice(12);
            let mut rest = &out[..];
            while !rest.is_empty() {
                let most = if dice.one_in(3) { 200_000 } else { 3000 };
                let size = (1 + dice.next() as usize % most).min(rest.len());
                client.write_all(&rest[..size]).await.unwrap();
                rest = &rest[size..];
            }
            client.shutdown().await.unwrap();
            client
        });
        let mut pieces = VecDeque::new();
        let (mut came, mut largest) = (Vec::new(), 0);
        loop {
            let most = 100_000;
            let size = poll_fn(|cx| server.poll_take(cx, most, &mut pieces))
                .await
                .unwrap();
            assert_eq!(size, pieces.iter().map(Bytes::len).sum::<usize>());
            let last = pieces.back().map_or(0, Bytes::len);
            assert!(
                size < most + last,
                "a piece was taken after there were enough"
            );
            if size == 0 {
                break;
            }
            for piece in pieces.drain(..) {
                largest = largest.max(piece.len());
                came.extend_from_slice(&piece);
            }
        }
        assert!(came == data);
        // A large segment stays in the buffer it was read into.
        assert!(
            !kind.whole || largest > 60_000,
            "pieces of {largest} bytes at most"
        );
        // The end is the end for as long as it is asked for.
        assert_eq!(
            poll_fn(|cx| server.poll_take(cx, 1, &mut pieces))
                .await
                .unwrap(),
            0
        );
        drop(writer.await.unwrap());
    }
}

/// Bytes that say when nobody holds them any longer.
struct Watched(Vec<u8>, Arc<Mutex<usize>>);

impl AsRef<[u8]> for Watched {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        *self.1.lock().unwrap() -= self.0.len();
    }
}

#[tokio::test(start_paused = true)]
async fn bytes_are_sent_from_where_they_are_and_held_until_they_arrive() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        pair.slow(Duration::from_millis(1), None);
        let (mut client, server) = pair.open().await;
        let held = Arc::new(Mutex::new(0));
        let data = Dice(13).bytes(3 << 20);
        let (out, holds) = (data.clone(), Arc::clone(&held));
        let writer = tokio::spawn(async move {
            for piece in out.chunks(100_000) {
                poll_fn(|cx| server.poll_room(cx)).await.unwrap();
                *holds.lock().unwrap() += piece.len();
                let piece = Watched(piece.to_vec(), Arc::clone(&holds));
                server.send(Bytes::from_owner(piece)).unwrap();
            }
            server.finish();
            let error = server.send(Bytes::from_static(b"more")).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            let error = poll_fn(|cx| server.poll_room(cx)).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            server
        });
        // Nobody reads: as much is held as the window takes, and the one that
        // was sent when there was still room.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(!writer.is_finished());
        let most = 2 * kind.window as usize + 100_000;
        assert!(
            (1..=most).contains(&*held.lock().unwrap()),
            "{:?} are held",
            held
        );
        let mut came = Vec::new();
        client.read_to_end(&mut came).await.unwrap();
        assert!(came == data);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(*held.lock().unwrap(), 0, "the other side has all of it");
        drop(writer.await.unwrap());
    }
}

/// The other side takes 1 MiB, and what it has acknowledged is news of 100 ms
/// ago: without a limit all of that would be held here.
/// A relay looks for more as long as its buffer has room, and has much to do
/// when there is no more.
#[tokio::test(start_paused = true)]
async fn who_looks_for_more_does_not_wait_for_it() {
    let kind = Kind {
        window: 2 << 20,
        ..WHOLE
    };
    let mut pair = Pair::new(kind);
    let (mut client, mut server) = pair.open().await;
    tokio::spawn(async move { while client.write_all(&[1; 64 * 1024]).await.is_ok() {} });
    let mut buffer = vec![0; 128 * 1024];
    let mut cx = Context::from_waker(Waker::noop());
    let (mut came, mut held) = (0, 0);
    while came < 8 << 20 {
        tokio::time::sleep(Duration::from_millis(65)).await;
        if came > 1 << 20 {
            held = held.max(pair.server.0.held());
        }
        let mut read = ReadBuf::new(&mut buffer);
        while read.remaining() > 16 * 1024
            && Pin::new(&mut server)
                .poll_read(&mut cx, &mut read)
                .is_ready()
        {}
        came += read.filled().len();
    }
    assert!(held <= 128 * 1024, "{held} bytes waited to be read");
}

/// A system with less than a segment of its window left sends nothing until it
/// is told of more, or a timer ends.
#[tokio::test(start_paused = true)]
async fn who_has_read_all_leaves_room_for_a_segment() {
    const SEGMENT: usize = 65_535 - 40;
    let mut pair = Pair::new(Kind {
        mtu: 65_535,
        ..SMALL
    });
    // A window scale, as every system has one.
    let (hand, mut server) = ByHand::with(&mut pair, 5555, &[1, 3, 3, 7]).await;
    let (data, mut came) = (vec![7; SEGMENT], vec![0; SEGMENT]);
    let (mut seq, mut edge) = (1001_u32, 0);
    for number in 0..60 {
        hand.give(seq, 0, 16, u16::MAX, &data);
        seq += SEGMENT as u32;
        if number >= 20 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // In parts, as a relay's buffer may be a small one.
        let (first, rest) = came.split_at_mut(32 * 1024);
        server.read_exact(first).await.unwrap();
        server.read_exact(rest).await.unwrap();
        for packet in std::mem::take(&mut pair.down.lock().unwrap().seen) {
            let window = u32::from(u16_at(&packet, hand.tcp + 14)) << 5;
            edge = packet::u32_at(&packet, hand.tcp + 8) + window;
        }
        let left = edge - seq;
        assert!(left as usize >= SEGMENT, "{left} bytes after {number}");
    }
}

/// The most a connection has on its way when there are `many`.
async fn on_its_way(many: usize) -> usize {
    let mut pair = Pair::new(SPLIT);
    pair.slow(Duration::from_millis(50), None);
    let mut others = Vec::new();
    for _ in 1..many {
        others.push(pair.open().await);
    }
    let (mut client, server) = pair.open().await;
    let held = Arc::new(Mutex::new(0));
    let data = Dice(17).bytes(6 << 20);
    let out = data.clone();
    let writer = tokio::spawn(async move {
        let mut most = 0;
        for piece in out.chunks(10_000) {
            poll_fn(|cx| server.poll_room(cx)).await.unwrap();
            *held.lock().unwrap() += piece.len();
            most = most.max(*held.lock().unwrap());
            let piece = Watched(piece.to_vec(), Arc::clone(&held));
            server.send(Bytes::from_owner(piece)).unwrap();
        }
        server.finish();
        (server, most)
    });
    let mut came = Vec::new();
    client.read_to_end(&mut came).await.unwrap();
    assert!(came == data);
    writer.await.unwrap().1
}

#[tokio::test(start_paused = true)]
async fn what_is_on_its_way_is_held_to_its_limit() {
    for (many, limit) in [(1, 512), (2, 512), (4, 256), (8, 128), (20, 128)] {
        let most = on_its_way(many).await;
        // A piece is held until the last of it has arrived.
        let limit = limit * 1024;
        assert!(
            most > limit * 9 / 10 && most <= limit + 20_000,
            "{most} of one in {many}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn who_has_no_room_takes_the_answers_that_are_there() {
    let mut pair = Pair::new(SMALL);
    let (hand, server) = ByHand::open(&mut pair, 5555).await;
    let mut cx = Context::from_waker(Waker::noop());
    let mut sent = 0;
    while server.poll_room(&mut cx).is_ready() {
        server.send(Bytes::from_static(&[7; 1460])).unwrap();
        sent += 1460;
    }
    assert!(sent > 0);
    // What the interface brings, and nobody had a turn since.
    let answer = hand.segment(1001, sent, 16, u16::MAX, &[]);
    pair.up.lock().unwrap().send(answer);
    assert!(server.poll_room(&mut cx).is_ready());
    assert_eq!(pair.server.traffic().packets(), 1);
}

/// A program that reads in small pieces makes room in small pieces.
#[tokio::test(start_paused = true)]
async fn room_is_used_once_there_is_enough_of_it() {
    let mut pair = Pair::new(WHOLE);
    let (hand, server) = ByHand::open(&mut pair, 5555).await;
    let sent = || {
        let mut down = hand.down.lock().unwrap();
        let sizes = down.seen.iter().map(|packet| packet.len() - 40);
        let sizes: Vec<_> = sizes.filter(|size| *size > 0).collect();
        down.seen.clear();
        sizes
    };
    // The way is used more and more, until only the program's window of 65,535
    // bytes bounds what is on it.
    sent();
    server.send(Bytes::from(vec![7; 600_000])).unwrap();
    let mut acked = 0;
    while acked < 600_000 {
        let more: usize = sent().iter().sum();
        assert!(more > 0, "nothing follows {acked} bytes");
        acked += more;
        hand.give(1001, acked as u32, 16, u16::MAX, &[]);
    }
    server.send(Bytes::from(vec![7; 200_000])).unwrap();
    let mut out = acked + sent().iter().sum::<usize>();
    assert_eq!(out, acked + 44 * 1460);
    // What is free grows by two segments with every acknowledgment.
    let mut pieces = Vec::new();
    while acked + 2920 < out && out < 700_000 {
        acked += 2920;
        hand.give(1001, acked as u32, 16, u16::MAX, &[]);
        let more = sent();
        out += more.iter().sum::<usize>();
        pieces.extend(more);
    }
    assert!(
        pieces.len() > 1 && pieces.iter().all(|size| *size >= 11 * 1460),
        "{pieces:?}"
    );
    // The end of it does not wait for more room than it takes.
    while out < 800_000 {
        hand.give(1001, out as u32, 16, u16::MAX, &[]);
        let more: usize = sent().iter().sum();
        assert!(more > 0, "nothing follows {out} bytes");
        out += more;
    }
    assert_eq!(out, 800_000);
}

#[tokio::test(start_paused = true)]
async fn a_size_that_leaves_in_whole_segments() {
    for (kind, sizes) in [
        (
            SMALL,
            [(1000, 1000), (1460, 1460), (4000, 2920), (131_072, 129_940)],
        ),
        // 44 of 1460 bytes are the most that fit one large segment.
        (
            SPLIT,
            [
                (1000, 1000),
                (4000, 2920),
                (65_536, 64_240),
                (131_072, 128_480),
            ],
        ),
        (
            Kind {
                mtu: 65535,
                ..SMALL
            },
            [
                (1000, 1000),
                (65_495, 65_495),
                (65_536, 65_495),
                (131_072, 130_990),
            ],
        ),
        (
            Kind {
                mtu: 65535,
                ..SPLIT
            },
            [
                (1000, 1000),
                (65_494, 65_494),
                (65_536, 65_495),
                (131_072, 130_990),
            ],
        ),
    ] {
        let mut pair = Pair::new(kind);
        let (_client, server) = pair.open().await;
        for (size, whole) in sizes {
            assert_eq!(
                server.whole(size),
                whole,
                "{size} bytes at an MTU of {}",
                kind.mtu
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn nobody_waits_for_a_segment_to_be_written() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        let (client, server) = pair.open().await;
        // Asked by the interface while it is written to.
        let connection = Arc::downgrade(&server.0);
        let written = Arc::new(Mutex::new(0));
        let count = Arc::clone(&written);
        pair.down.lock().unwrap().full = Some(Box::new(move || {
            if let Some(connection) = connection.upgrade() {
                assert!(connection.free(), "a segment is written under the lock");
                *count.lock().unwrap() += 1;
            }
            false
        }));
        let data = Dice(14).bytes(2 << 20);
        let (server, client) = carry(server, client, &data, 15).await;
        let _open = carry(client, server, &data, 16).await;
        assert!(*written.lock().unwrap() > 40);
        // The end of a connection is written as it comes.
        pair.down.lock().unwrap().full = None;
    }
}

#[tokio::test(start_paused = true)]
async fn who_reads_has_a_turn_before_all_is_taken() {
    // One thread, on which the packets are read and so is the connection, in
    // tasks of their own.
    let kind = Kind {
        window: 2 << 20,
        ..WHOLE
    };
    let mut pair = Pair::new(kind);
    let (mut client, server) = pair.open().await;
    let writer = tokio::spawn(async move {
        client.write_all(&vec![1; 32 << 20]).await.unwrap();
        client
    });
    let reader = tokio::spawn(async move {
        let (mut came, mut most) = (0, 0);
        let mut pieces = VecDeque::new();
        while came < 32 << 20 {
            let size = poll_fn(|cx| server.poll_take(cx, usize::MAX, &mut pieces))
                .await
                .unwrap();
            pieces.clear();
            most = most.max(size);
            came += size;
        }
        most
    });
    let most = reader.await.unwrap();
    assert!(most <= crate::stack::BULK + 65_535, "{most} bytes waited");
    drop(writer.await.unwrap());
}

/// A window is told in steps of 32 bytes, and what came is seldom a multiple
/// of that. A side that sends all it was told it may, while the reader is
/// behind, has none of it to send again.
#[tokio::test(start_paused = true)]
async fn all_that_was_asked_for_is_taken() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        pair.slow(Duration::from_micros(50), None);
        pair.up.lock().unwrap().keeps = true;
        let (mut client, mut server) = pair.open().await;
        let data = Dice(6).bytes(6 << 20);
        let out = data.clone();
        let writer = tokio::spawn(async move {
            for piece in out.chunks(70_001) {
                client.write_all(piece).await.unwrap();
            }
            client
        });
        let mut came = Vec::with_capacity(data.len());
        while came.len() < data.len() {
            tokio::time::sleep(Duration::from_micros(900)).await;
            let read = server.read_buf(&mut (&mut came).limit(90_001)).await;
            assert_ne!(read.unwrap(), 0);
        }
        assert!(came == data);
        drop(writer.await.unwrap());
        let up = pair.up.lock().unwrap();
        let sent = up.seen.iter().map(|packet| {
            let segment = &packet[Packet::parse(packet).unwrap().payload()];
            segment.len() - usize::from(segment[12] >> 4) * 4
        });
        assert_eq!(sent.sum::<usize>(), data.len(), "{kind:?}");
    }
}

/// The flags of the segments of a connection in one direction.
fn flags(way: &Arc<Mutex<Way>>) -> Vec<u8> {
    let way = way.lock().unwrap();
    let packets = way.seen.iter();
    let segments =
        packets.map(|packet| packet[Packet::parse(packet).unwrap().payload().start + 13]);
    segments.collect()
}

#[tokio::test(start_paused = true)]
async fn an_end_is_said_once_and_answered() {
    for (first, kind) in [(true, SMALL), (false, SMALL), (true, WHOLE), (false, WHOLE)] {
        let mut pair = Pair::new(kind);
        pair.up.lock().unwrap().keeps = true;
        pair.down.lock().unwrap().keeps = true;
        let (client, server) = pair.open().await;
        if first {
            end(client, server).await;
        } else {
            end(server, client).await;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(pair.connections(), 0);
        for way in [&pair.up, &pair.down] {
            let flags = flags(way);
            assert_eq!(
                flags.iter().filter(|flags| *flags & 1 != 0).count(),
                1,
                "one end"
            );
            assert!(flags.iter().all(|flags| flags & 4 == 0), "no reset");
        }
    }
}

/// A connection whose program is written by hand, for what no system does
/// when it is asked to. It does not say that it understands what is missing
/// (SACK), and its first byte is at 1001.
struct ByHand {
    tunnel: Tunnel,
    port: u16,
    /// What its SYN says beside.
    options: &'static [u8],
    /// Where the other side's first byte is.
    ack: u32,
    /// Where TCP begins in a packet.
    tcp: usize,
    down: Arc<Mutex<Way>>,
}

impl ByHand {
    async fn open(pair: &mut Pair, port: u16) -> (Self, Stream) {
        Self::with(pair, port, &[]).await
    }

    async fn with(pair: &mut Pair, port: u16, options: &'static [u8]) -> (Self, Stream) {
        // The tunnel at the other end knows nothing of it, and would say so.
        pair.rule(|_| Fate::Passes, |_| Fate::Lost);
        pair.down.lock().unwrap().keeps = true;
        let mut one = Self {
            tunnel: pair.server.clone(),
            port,
            options,
            ack: 0,
            tcp: 20,
            down: Arc::clone(&pair.down),
        };
        one.give(1000, 0, 2, u16::MAX, &[]);
        let answer = one.last().expect("an answer to the SYN");
        assert_eq!(Packet::parse(&answer).unwrap().payload().start, one.tcp);
        one.ack = packet::u32_at(&answer, one.tcp + 4).wrapping_add(1);
        one.give(1001, 0, 16, u16::MAX, &[]);
        let server = pair.arrivals.streams.recv().await.unwrap();
        (one, server)
    }

    /// The packet the other side sent last.
    fn last(&self) -> Option<Vec<u8>> {
        self.down.lock().unwrap().seen.pop()
    }

    /// A segment that has taken `acked` bytes of the other side's.
    fn segment(&self, seq: u32, acked: u32, flags: u8, window: u16, payload: &[u8]) -> Vec<u8> {
        let (from, to) = (CLIENT.parse().unwrap(), "10.0.0.1".parse().unwrap());
        let header = packet::IpHeader::new(TCP, from, to);
        let mut tcp = vec![0; 20];
        tcp[..2].copy_from_slice(&self.port.to_be_bytes());
        tcp[2..4].copy_from_slice(&443_u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&self.ack.wrapping_add(acked).to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&window.to_be_bytes());
        if flags & 2 != 0 {
            tcp[12] += (self.options.len() as u8 / 4) << 4;
            tcp.extend_from_slice(self.options);
        }
        tcp.extend_from_slice(payload);
        let check = checksum(sum(&tcp, header.pseudo(tcp.len())));
        tcp[16..18].copy_from_slice(&check.to_ne_bytes());
        let mut whole = vec![0; header.size()];
        header.write(&mut whole, tcp.len());
        packet::finish(&mut whole, tcp.len());
        whole.extend_from_slice(&tcp);
        sound(&whole, usize::from(u16::MAX));
        whole
    }

    fn give(&self, seq: u32, acked: u32, flags: u8, window: u16, payload: &[u8]) {
        give(
            &self.tunnel,
            &self.segment(seq, acked, flags, window, payload),
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_side_that_counts_acknowledgments_has_one_for_every_segment() {
    let mut pair = Pair::new(SMALL);
    let (hand, mut server) = ByHand::open(&mut pair, 5555).await;
    let tcp = hand.tcp;
    // The first of five is lost. They come while a segment is being written,
    // when nothing else can be.
    let mut late: Vec<_> = (1..5)
        .map(|number| {
            let seq = 1001 + 100 * number;
            hand.segment(seq, 0, 16, u16::MAX, &[number as u8; 100])
        })
        .collect();
    let (tunnel, connection) = (pair.server.clone(), Arc::downgrade(&server.0));
    pair.down.lock().unwrap().full = Some(Box::new(move || {
        assert!(connection
            .upgrade()
            .is_none_or(|connection| connection.free()));
        for one in late.drain(..) {
            give(&tunnel, &one);
        }
        false
    }));
    server.write_all(b"something").await.unwrap();
    let said: Vec<u32> = {
        let mut way = pair.down.lock().unwrap();
        way.full = None;
        let seen = std::mem::take(&mut way.seen);
        assert_eq!(seen[0].len(), tcp + 20 + 9);
        seen[1..]
            .iter()
            .map(|packet| packet::u32_at(packet, tcp + 8))
            .collect()
    };
    assert_eq!(said, [1001; 4], "the same acknowledgment for each");
    hand.give(1001, 0, 16, u16::MAX, &[0; 100]);
    let mut came = [9; 500];
    server.read_exact(&mut came).await.unwrap();
    assert!(came
        .chunks(100)
        .zip(0..)
        .all(|(part, number)| part == [number; 100]));
    let last = hand.last().expect("all of it is acknowledged");
    assert_eq!(packet::u32_at(&last, tcp + 8), 1501);
}

#[tokio::test(start_paused = true)]
async fn nothing_waits_behind_the_end() {
    let mut pair = Pair::new(SMALL);
    let (hand, mut server) = ByHand::open(&mut pair, 5555).await;
    let data = Dice(33).bytes(300);
    // A part comes ahead of the rest, then all of it at once and the end.
    hand.give(1101, 0, 16, u16::MAX, &data[100..200]);
    assert_eq!(pair.server.0.held(), 100);
    hand.give(1001, 0, 17, u16::MAX, &data);
    assert_eq!(pair.server.0.held(), 300);
    let mut came = Vec::new();
    server.read_to_end(&mut came).await.unwrap();
    assert!(came == data);
    assert_eq!(pair.server.0.held(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_program_that_says_it_has_no_room_is_waited_for() {
    let mut pair = Pair::new(SMALL);
    let (hand, mut server) = ByHand::open(&mut pair, 5555).await;
    server.write_all(b"some").await.unwrap();
    // It has lost the segment, and has no room for it either.
    for _ in 0..1200 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        hand.give(1001, 0, 16, 0, &[]);
    }
    hand.give(1001, 4, 16, u16::MAX, &[]);
    server.write_all(b"more").await.expect("still open");
    // One that says nothing at all is given up.
    tokio::time::sleep(Duration::from_secs(600)).await;
    let error = server.write_all(b"more").await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test(start_paused = true)]
async fn nobody_there_is_told_at_once_and_after_a_while() {
    // Nobody takes connections there.
    let mut pair = Pair::new(SMALL);
    pair.arrivals.streams.close();
    let from: IpAddr = CLIENT.parse().unwrap();
    let to: SocketAddr = SERVER.parse().unwrap();
    let error = pair.client.connect(from, to).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    // Nothing comes back at all.
    pair.rule(|_| Fate::Lost, |_| Fate::Lost);
    let error = pair.client.connect(from, to).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(pair.connections(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_stream_dropped_unread_resets_the_other_side() {
    for kind in KINDS {
        let mut pair = Pair::new(kind);
        let (mut client, server) = pair.open().await;
        client.write_all(&[1; 100]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(server);
        let error = client.read(&mut [0; 10]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(pair.connections(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_that_ends_ends_its_connections() {
    let mut pair = Pair::new(SMALL);
    let (mut client, mut server) = pair.open().await;
    pair.tasks[1].abort();
    let error = client.read(&mut [0; 10]).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert!(server.read(&mut [0; 10]).await.is_err());
    pair.server.closed().await;
    // As it does when its interface is gone.
    let pair = Pair::new(SMALL);
    pair.up.lock().unwrap().broken = true;
    assert!(pair.server.0.read().await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_tunnel_that_is_closed_ends_who_runs_it() {
    let mut pair = Pair::new(SMALL);
    let (mut client, mut server) = pair.open().await;
    let tunnel = pair.client.clone();
    let waiting = tokio::spawn(async move { tunnel.closed().await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!waiting.is_finished() && !pair.tasks[0].is_finished());
    pair.client.close();
    (&mut pair.tasks[0]).await.unwrap().unwrap();
    waiting.await.unwrap();
    let error = client.read(&mut [0; 10]).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    let error = server.read(&mut [0; 10]).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    // It is closed for who runs it later, too.
    pair.client.run().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_quietest_connection_makes_room_for_a_new_one() {
    let mut options = Options::new(1500);
    options.connections = 3;
    let mut pair = Pair::held_to(SMALL, &options);
    async fn talk((client, server): &mut (Stream, Stream)) -> io::Result<()> {
        client.write_all(b"here").await?;
        server.read_exact(&mut [0; 4]).await?;
        server.write_all(b"there").await?;
        client.read_exact(&mut [0; 5]).await.map(drop)
    }
    let mut open = Vec::new();
    for _ in 0..3 {
        open.push(pair.open().await);
    }
    // The first is heard from again: the second is the quietest then.
    talk(&mut open[0]).await.unwrap();
    open.push(pair.open().await);
    assert_eq!(pair.server.0.count(), 3);
    for (at, one) in open.iter_mut().enumerate() {
        assert_eq!(talk(one).await.is_ok(), at != 1, "connection {at}");
    }
}

#[tokio::test(start_paused = true)]
async fn connections_nobody_answers_do_not_end_the_open_ones() {
    let mut options = Options::new(1500);
    options.connections = 8;
    let mut pair = Pair::held_to(SMALL, &options);
    let mut open = Vec::new();
    for _ in 0..6 {
        open.push(pair.open().await);
    }
    // Two more find room. The rest is not answered.
    let (hand, _open) = {
        let mut other = Pair::new(SMALL);
        ByHand::open(&mut other, 1).await
    };
    for port in 1..=100 {
        let one = ByHand {
            tunnel: pair.server.clone(),
            port,
            down: Arc::clone(&pair.down),
            ..hand
        };
        one.give(1000, 0, 2, u16::MAX, &[]);
    }
    assert_eq!(pair.server.0.count(), 8);
    for (client, server) in &mut open {
        client.write_all(b"here").await.unwrap();
        server.read_exact(&mut [0; 4]).await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn datagrams_of_all_sizes() {
    for (one, other) in [
        ("10.0.0.2:5353", "10.0.0.1:53"),
        ("[fd00::2]:5353", "[fd00::1]:53"),
    ] {
        let (one, other): (SocketAddr, SocketAddr) = (one.parse().unwrap(), other.parse().unwrap());
        let mut pair = Pair::new(SMALL);
        for size in [0, 1, 512, 1452, 1453, 1472, 1473, 9000, 65000] {
            let data = Dice(size as u64 + 1).bytes(size);
            pair.client.send_datagram(one, other, &data).unwrap();
            let came = pair.arrivals.datagrams.recv().await.unwrap();
            assert_eq!((came.source, came.destination), (one, other));
            assert!(came.payload == data, "{size} bytes to {other}");
            pair.server.send_datagram(other, one, &data).unwrap();
            let came = pair.answers.datagrams.recv().await.unwrap();
            assert!(came.payload == data, "{size} bytes back");
        }
        assert!(pair.client.send_datagram(one, other, &[0; 65535]).is_err());
    }
    let pair = Pair::new(SMALL);
    let (v4, v6) = (
        "10.0.0.2:1".parse().unwrap(),
        "[fd00::2]:1".parse().unwrap(),
    );
    assert!(pair.client.send_datagram(v4, v6, b"").is_err());
}

/// Hands a packet to the tunnel as its interface would.
fn give(tunnel: &Tunnel, packet: &[u8]) {
    let mut buffer = BytesMut::from(packet);
    let all = 0..buffer.len();
    tunnel.0.input(&mut buffer, all);
}

#[tokio::test(start_paused = true)]
async fn a_ping_is_answered() {
    let pair = Pair::new(SMALL);
    pair.down.lock().unwrap().keeps = true;
    for (protocol, one, other, asks, answers) in [
        (packet::ICMPV4, "10.0.0.2", "8.8.8.8", 8, 0),
        (packet::ICMPV6, "fd00::2", "2001:db8::8", 128, 129),
    ] {
        let (one, other): (IpAddr, IpAddr) = (one.parse().unwrap(), other.parse().unwrap());
        let mut message = vec![asks, 0, 0, 0, 1, 2, 3, 4];
        message.extend_from_slice(&[9; 56]);
        let header = packet::IpHeader::new(protocol, one, other);
        let pseudo = if one.is_ipv4() {
            0
        } else {
            header.pseudo(message.len())
        };
        let check = checksum(sum(&message, pseudo));
        message[2..4].copy_from_slice(&check.to_ne_bytes());
        let mut whole = vec![0; header.size()];
        header.write(&mut whole, message.len());
        whole.extend_from_slice(&message);
        sound(&whole, 1500);
        give(&pair.server, &whole);
        let answer = pair.down.lock().unwrap().seen.pop().expect("an answer");
        sound(&answer, 1500);
        let parsed = Packet::parse(&answer).unwrap();
        assert_eq!((parsed.source, parsed.destination), (other, one));
        let carried = &answer[parsed.payload()];
        assert_eq!(carried[0], answers);
        assert_eq!(carried[4..], message[4..]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_link_with_a_smaller_mtu_on_the_way() {
    let mut pair = Pair::new(SMALL);
    let (client, server) = pair.open().await;
    // A router takes packets of 1200 bytes at most and says so.
    let refused: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let told = Arc::clone(&refused);
    pair.rule(
        |_| Fate::Passes,
        move |packet| {
            if packet.len() <= 1200 {
                return Fate::Passes;
            }
            told.lock().unwrap().push(packet[..28].to_vec());
            Fate::Lost
        },
    );
    let router = pair.server.clone();
    let words = tokio::spawn(async move {
        loop {
            let packets = std::mem::take(&mut *refused.lock().unwrap());
            for packet in packets {
                let header = packet::IpHeader::new(
                    packet::ICMPV4,
                    "10.0.0.254".parse().unwrap(),
                    "10.0.0.1".parse().unwrap(),
                );
                let mut message = vec![3, 4, 0, 0, 0, 0];
                message.extend_from_slice(&1200_u16.to_be_bytes());
                message.extend_from_slice(&packet);
                let mut whole = vec![0; header.size()];
                header.write(&mut whole, message.len());
                whole.extend_from_slice(&message);
                give(&router, &whole);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    let data = Dice(7).bytes(1 << 20);
    timeout(Duration::from_secs(3), carry(server, client, &data, 2))
        .await
        .expect("it goes on in smaller packets");
    words.abort();
}

#[tokio::test(start_paused = true)]
async fn nothing_that_comes_breaks_it() {
    let mut pair = Pair::new(SMALL);
    pair.up.lock().unwrap().keeps = true;
    let (client, server) = pair.open().await;
    let data = Dice(7).bytes(100_000);
    let (_client, _server) = carry(client, server, &data, 2).await;
    pair.client
        .send_datagram(
            "10.0.0.2:9".parse().unwrap(),
            "10.0.0.1:9".parse().unwrap(),
            &data[..5000],
        )
        .unwrap();
    let seen = pair.up.lock().unwrap().seen.clone();
    assert!(seen.len() > 50);
    let mut dice = Dice(99);
    for round in 0..200_000 {
        let mut packet = seen[dice.next() as usize % seen.len()].clone();
        for _ in 0..1 + dice.next() % 6 {
            // Mostly in the headers.
            let size = if dice.one_in(4) {
                packet.len()
            } else {
                packet.len().min(60)
            };
            let at = dice.next() as usize % size;
            packet[at] = dice.next() as u8;
        }
        if dice.one_in(5) {
            packet.truncate(dice.next() as usize % packet.len());
        }
        give(&pair.server, &packet);
        if round % 100 == 0 {
            tokio::time::advance(Duration::from_millis(100)).await;
            while pair.arrivals.streams.try_recv().is_ok() {}
            while pair.arrivals.datagrams.try_recv().is_ok() {}
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_port_is_opened_again_soon_after() {
    // The system opens the same ports again while this side still waits for
    // the other's end.
    let mut pair = Pair::new(SMALL);
    pair.up.lock().unwrap().keeps = true;
    let (client, server) = pair.open().await;
    drop(server);
    tokio::time::sleep(Duration::from_millis(1)).await;
    let mut syn = pair.up.lock().unwrap().seen[0].clone();
    let parsed = Packet::parse(&syn).unwrap();
    assert_eq!(parsed.protocol, TCP);
    let tcp = parsed.payload().start;
    syn[tcp + 4] ^= 0x55;
    // The checksum is not looked at.
    pair.down.lock().unwrap().keeps = true;
    give(&pair.server, &syn);
    let answer = pair.down.lock().unwrap().seen.pop().unwrap();
    let ip = Packet::parse(&answer).unwrap().payload().start;
    assert_eq!(answer[ip + 13], 0x12, "a SYN is answered");
    assert_eq!(
        packet::u32_at(&answer, ip + 8),
        packet::u32_at(&syn, tcp + 4).wrapping_add(1)
    );
    drop(client);
}

#[test]
fn a_sum_is_that_of_the_words() {
    let mut dice = Dice(12);
    for size in 0..200 {
        let bytes = dice.bytes(size);
        let mut total = 0_u32;
        for word in bytes.chunks(2) {
            total += u32::from(u16_at(&[word[0], *word.get(1).unwrap_or(&0)], 0));
        }
        while total >> 16 != 0 {
            total = (total >> 16) + (total & 0xffff);
        }
        assert_eq!(
            checksum(sum(&bytes, 0)).to_ne_bytes(),
            (!(total as u16)).to_be_bytes(),
            "{size}"
        );
    }
}

#[test]
fn what_is_not_a_packet() {
    for bytes in [
        &[][..],
        &[0x45],
        &[0x45; 19],
        &[0x65; 39],
        &[0x05; 60],
        // Its header is shorter than one can be, or longer than it is.
        &[
            0x44, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        ],
        &[
            0x46, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        ],
        // It says that it is longer than what came.
        &[
            0x45, 0, 0, 21, 0, 0, 0, 0, 64, 6, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        ],
    ] {
        assert_eq!(Packet::parse(bytes), None, "{bytes:?}");
    }
    let mut v6 = [0; 40];
    v6[0] = 0x60;
    v6[6] = UDP;
    assert!(Packet::parse(&v6).is_some());
    v6[5] = 1;
    assert_eq!(Packet::parse(&v6), None);
}

#[tokio::test(start_paused = true)]
async fn the_test_link_itself() {
    let way = Arc::new(Mutex::new(Way::default()));
    way.lock().unwrap().delay = Duration::from_millis(7);
    let link = Link {
        out: Arc::clone(&way),
        back: Arc::clone(&way),
        segments: false,
        whole: false,
        mtu: 1500,
    };
    way.lock().unwrap().send(vec![1, 2, 3]);
    let started = Instant::now();
    let mut buffer = BytesMut::with_capacity(link.room());
    let at = poll_fn(|cx| link.poll_read(cx, &mut buffer)).await.unwrap();
    assert_eq!(buffer[at], [1, 2, 3]);
    assert_eq!(started.elapsed(), Duration::from_millis(7));
}
