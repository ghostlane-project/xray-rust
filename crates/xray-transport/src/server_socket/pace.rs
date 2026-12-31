//! A server nearby, read at the pace it keeps.
//!
//! What a server on the same machine or in the same room sends is here at
//! once. A reader that is faster than it finds the socket empty after every
//! record. The server's system then sends each record by itself, the moment it
//! is written, and this one's hands each over by itself, and both spend more on
//! that than on the bytes: half as fast a download for twice the work. A
//! slower reader has it better. Its window closes now and then, the records
//! gather in the server's own queue, and leave it in segments of 64 KiB.
//!
//! So a reader that is fast does as a slower one would: it reads no faster than
//! the server writes, and leaves some in the server's queue. How fast that is
//! shows when the queue runs out, which is when the socket is empty after it
//! gave little. What came since that happened last is what the server makes.
//! The reader rests until a [`RESERVE`] has gathered and goes on at that pace,
//! and a little faster all the time, until the queue runs out again.
//!
//! A server that is faster than its reader never comes to that. Nor is one held
//! up that answers questions: a pace is kept from [`SLOWEST`] on, and only
//! where much comes for each thing that was said.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::socket_options::sys::data_segments_sent;

/// A server that had more ready would have sent more than this since the
/// socket was last empty, with a large window and with a small one: a segment
/// from a full queue is up to 64 KiB, and no more than the window.
const LITTLE: [usize; 2] = [48 * 1024, 16 * 1024];

/// What a pace is taken from, at least.
const PROOF: u64 = 1 << 20;

/// The slowest pace that is kept, in bytes a second.
const SLOWEST: u64 = 125_000_000;

/// What the server makes before it is read again after its queue ran out. Some
/// of it fills the window, and only behind a closed one does the queue gather.
const RESERVE: i64 = 768 * 1024;

/// What the server makes in one rest. Its queue has room for that: it does not
/// wait for the reader.
const SHARE: i64 = 256 * 1024;

/// The most that is read at once of what the server made while it was not
/// read. One that serves several downloads has each of them wait for its turn
/// at the processor. If the reader then took all of it as it is made, that turn
/// would last until the scheduler ends it, ten milliseconds in a Go server, and
/// a small page would wait for the turn of every download at every step.
const BURST: i64 = 512 * 1024;

/// The longest rest, for what the server leaves in the socket when it stops.
const LONGEST: Duration = Duration::from_millis(1);

/// The time in which the pace doubles while the server keeps it, about: a
/// pace that is a little too fast empties its queue every time.
const DOUBLES: Duration = Duration::from_millis(256);

/// A server that has kept the pace for so long makes more than that, and the
/// pace doubles eight times as soon.
const KEEPS: Duration = Duration::from_millis(64);

/// Lab: what came of every empty socket.
pub(super) static SAYS: [std::sync::atomic::AtomicU64; 9] = [const { std::sync::atomic::AtomicU64::new(0) }; 9];
fn say(which: usize) { SAYS[which].fetch_add(1, std::sync::atomic::Ordering::Relaxed); }

/// The reads of one socket whose server is nearby.
pub(super) struct Pace {
    count: Count,
    /// Ends a rest. None where the system has no more descriptors: the socket
    /// is read as it comes then.
    clock: Option<Clock>,
    resting: bool,
}

impl Pace {
    pub(super) fn new() -> Self {
        Self {
            count: Count::new(Instant::now()),
            clock: Clock::new().ok(),
            resting: false,
        }
    }

    pub(super) fn speed(&self) -> u64 { self.count.speed() }
    /// A read gave `bytes`.
    pub(super) fn took(&mut self, bytes: usize) {
        self.count.took(bytes);
    }

    /// Whether the reader leaves the socket alone for now, whose window is a
    /// `large` one or not. The task of `cx` is woken when it may go on.
    pub(super) fn holds(&mut self, large: bool, cx: &mut Context<'_>) -> bool {
        self.count.little = LITTLE[usize::from(!large)];
        let told = if large { crate::lab_knob!("GL_BIG", 0) } else { crate::lab_knob!("GL_SMALL", 0) };
        if told != 0 { self.count.little = told * 1024; }
        if self.resting {
            if self.clock.as_ref().is_some_and(|clock| !clock.has_rung(cx)) {
                return true;
            }
            self.resting = false;
            say(7);
            self.count.rested(Instant::now());
        }
        match self.count.next_rest(Instant::now()) {
            Some(rest) => self.rest(rest, cx),
            None => false,
        }
    }

    /// `socket` was found empty.
    pub(super) fn ran_empty(&mut self, socket: &TcpStream, cx: &mut Context<'_>) {
        // The task's turn may be over, which says nothing of the socket.
        if !tokio::task::coop::has_budget_remaining() || self.clock.is_none() {
            return;
        }
        let sent = || data_segments_sent(socket.as_raw_fd()).unwrap_or(0);
        if let Some(rest) = self.count.ran_empty(Instant::now(), sent) {
            self.rest(rest, cx);
        }
    }

    fn rest(&mut self, rest: Duration, cx: &mut Context<'_>) -> bool {
        self.resting = self
            .clock
            .as_ref()
            .is_some_and(|clock| clock.set(rest).is_ok() && !clock.has_rung(cx));
        self.resting
    }
}

/// How fast the server is, and how much of it may be read now.
pub(super) struct Count {
    /// In bytes a second, 0 while no pace is kept.
    speed: u64,
    /// What may be read before the next rest. Less than nothing is what the
    /// server is to make first.
    allowed: i64,
    /// When `allowed` was last added to, and `speed`.
    since: Instant,
    faster: Instant,
    /// What the reads gave since the server's queue ran out, and when it did.
    brought: u64,
    ran_out: Instant,
    /// What they gave since the socket was last empty.
    since_empty: usize,
    /// Of [`LITTLE`], for the window there is.
    little: usize,
    /// The segments that had been sent to the server when that was last asked,
    /// and what it gave since.
    said: u32,
    heard: u64,
}

impl Count {
    fn new(now: Instant) -> Self {
        Self {
            speed: 0,
            allowed: 0,
            since: now,
            faster: now,
            brought: 0,
            ran_out: now,
            since_empty: 0,
            little: LITTLE[0],
            said: 0,
            heard: 0,
        }
    }

    pub(super) fn speed(&self) -> u64 { self.speed }
    fn took(&mut self, bytes: usize) {
        self.since_empty += bytes;
        self.brought += bytes as u64;
        self.heard += bytes as u64;
        self.allowed -= bytes as i64;
    }

    /// The rest that is due before the next read.
    fn next_rest(&mut self, now: Instant) -> Option<Duration> {
        if self.speed == 0 {
            return None;
        }
        let passed = now.saturating_duration_since(self.since).min(LONGEST * 2);
        self.since = now;
        self.allowed = (crate::lab_knob!("GL_BURST", 512) as i64 * 1024).min(self.allowed + self.made_in(passed));
        (self.allowed <= 0).then(|| self.time_for(crate::lab_knob!("GL_SHARE", 256) as i64 * 1024 - self.allowed))
    }

    /// What the server makes in `time`.
    fn made_in(&self, time: Duration) -> i64 {
        let made = u128::from(self.speed) * time.as_nanos() / 1_000_000_000;
        i64::try_from(made).unwrap_or(i64::MAX)
    }

    /// How long the server takes to make `bytes`, within [`LONGEST`].
    fn time_for(&self, bytes: i64) -> Duration {
        let nanos = bytes.max(0) as u128 * 1_000_000_000 / u128::from(self.speed.max(1));
        LONGEST.min(Duration::from_nanos(
            u64::try_from(nanos).unwrap_or(u64::MAX),
        ))
    }

    /// A rest is over that was due: the server has kept the pace, and may have
    /// more to give.
    fn rested(&mut self, now: Instant) {
        let passed = now.saturating_duration_since(self.faster).min(LONGEST * 2);
        self.faster = now;
        let doubles = if now.saturating_duration_since(self.ran_out) < Duration::from_millis(crate::lab_knob!("GL_KEEPS", 64) as u64) {
            Duration::from_millis(crate::lab_knob!("GL_DOUBLES", 256) as u64)
        } else {
            Duration::from_millis(crate::lab_knob!("GL_DOUBLES", 256) as u64) / crate::lab_knob!("GL_SOONER", 8) as u32
        };
        self.speed += self.made_in(passed) as u64 * 1_000_000_000 / doubles.as_nanos() as u64;
    }

    /// Whether little comes for each thing that was said to the server, now
    /// that enough has come to tell. What a client of HTTP/2 says of its
    /// windows comes a few times in a megabyte.
    fn answers(&mut self, sent: impl FnOnce() -> u32) -> bool {
        if self.heard < PROOF {
            return false;
        }
        let sent = sent();
        let said = sent.wrapping_sub(std::mem::replace(&mut self.said, sent));
        crate::lab_knob!("GL_SAID", 1) != 0 && u64::from(said) * self.little as u64 >= std::mem::take(&mut self.heard)
    }

    /// The socket is empty. The rest that is due, if the server has no more
    /// ready and is fast enough for a pace. `sent` tells how many segments went
    /// to it so far.
    fn ran_empty(&mut self, now: Instant, sent: impl FnOnce() -> u32) -> Option<Duration> {
        let gave = std::mem::take(&mut self.since_empty);
        if gave == 0 || gave >= self.little {
            say(usize::from(gave != 0));
            return None;
        }
        let passed = now.saturating_duration_since(self.ran_out);
        let made = u128::from(self.brought) * 1_000_000_000 / passed.as_nanos().max(1);
        let speed = u64::try_from(made).unwrap_or(u64::MAX);
        if speed < SLOWEST {
            say(2);
            self.speed = 0;
        } else if self.brought < PROOF && self.speed == 0 {
            // Fast so far, and not long enough to tell.
            say(3);
            return None;
        } else if self.answers(sent) {
            // The next one begins when the reader has asked for it.
            say(4);
            self.speed = 0;
        } else if self.brought >= PROOF {
            // One that only hesitated is soon as fast again.
            say(5);
            self.speed = speed.max(self.speed / 10 * 9);
        }
        self.brought = 0;
        self.ran_out = now;
        self.since = now;
        self.allowed = -(crate::lab_knob!("GL_RESERVE", 768) as i64 * 1024);
        self.next_rest(now)
    }
}

/// A clock for times shorter than the millisecond of the runtime's.
struct Clock(AsyncFd<OwnedFd>);

impl Clock {
    fn new() -> io::Result<Self> {
        // SAFETY: the call takes no pointer.
        let fd = unsafe {
            libc::timerfd_create(
                libc::CLOCK_MONOTONIC,
                libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call made the descriptor, and nobody else has it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: the clock owns the descriptor until it is dropped, and
        // nothing replaces it meanwhile.
        let clock = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }?;
        Ok(Self(clock))
    }

    /// Rings once, `after` from now.
    fn set(&self, after: Duration) -> io::Result<()> {
        // Not written out: on 32-bit musl the struct has a field of its own.
        // SAFETY: a plain struct of numbers, for which zero is a value.
        let mut once: libc::itimerspec = unsafe { std::mem::zeroed() };
        // Zero would stop it.
        once.it_value.tv_nsec = after.subsec_nanos().max(1) as libc::c_long;
        // SAFETY: the descriptor is an open clock, `once` is a whole value,
        // and the null pointer says that the old one is not asked for.
        let set = unsafe {
            libc::timerfd_settime(self.0.get_ref().as_raw_fd(), 0, &once, std::ptr::null_mut())
        };
        if set == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Whether it has rung since it was set. The task of `cx` is woken when it
    /// does.
    fn has_rung(&self, cx: &mut Context<'_>) -> bool {
        loop {
            let Poll::Ready(ready) = self.0.poll_read_ready(cx) else {
                return false;
            };
            let Ok(mut ready) = ready else {
                // The runtime is going: nothing rings any more.
                return true;
            };
            let mut times = [0u8; 8];
            // SAFETY: `times` is writable and as long as told.
            let read = unsafe {
                libc::read(
                    self.0.get_ref().as_raw_fd(),
                    times.as_mut_ptr().cast(),
                    times.len(),
                )
            };
            ready.clear_ready();
            if read > 0 {
                return true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::super::{window, ServerSocket, BEGINNING};
    use super::*;
    use crate::socket_options::sys::get_int;
    use crate::TransportStream;

    /// A server that makes so many bytes a second in records of 4 KiB, with a
    /// queue that holds 1 MiB, and a reader that takes twice as many when they
    /// are there.
    struct Play {
        count: Count,
        now: Instant,
        makes: f64,
        queue: f64,
        read: f64,
        ran_empty: usize,
        rested: Duration,
    }

    impl Play {
        const QUEUE: f64 = (1 << 20) as f64;
        const RECORD: f64 = 4096.0;
        const READ: f64 = 64.0 * 1024.0;

        fn new(makes: f64) -> Self {
            Self::with_window(makes, true)
        }

        fn with_window(makes: f64, large: bool) -> Self {
            let now = Instant::now();
            let mut count = Count::new(now);
            count.little = LITTLE[usize::from(!large)];
            Self {
                count,
                now,
                makes,
                queue: 0.0,
                read: 0.0,
                ran_empty: 0,
                rested: Duration::ZERO,
            }
        }

        fn pass(&mut self, time: Duration) {
            self.now += time;
            self.queue = (self.queue + self.makes * time.as_secs_f64()).min(Self::QUEUE);
        }

        fn rest(&mut self, rest: Duration) {
            assert!(rest <= LONGEST, "{rest:?}");
            self.rested += rest;
            self.pass(rest);
            self.count.rested(self.now);
        }

        fn run(&mut self, time: Duration) {
            let until = self.now + time;
            while self.now < until {
                if let Some(rest) = self.count.next_rest(self.now) {
                    self.rest(rest);
                    continue;
                }
                let read = (self.queue / Self::RECORD).floor() * Self::RECORD;
                let read = read.min(Self::READ);
                if read == 0.0 {
                    self.ran_empty += 1;
                    match self.count.ran_empty(self.now, || 1) {
                        Some(rest) => self.rest(rest),
                        // Woken by the next record.
                        None => self.pass(Duration::from_secs_f64(Self::RECORD / self.makes)),
                    }
                    continue;
                }
                self.count.took(read as usize);
                self.queue -= read;
                self.read += read;
                self.pass(Duration::from_secs_f64(read / (2.0 * self.makes)));
            }
        }
    }

    #[test]
    fn a_server_nearby_is_read_as_fast_as_it_writes_and_its_queue_seldom_runs_out() {
        for (makes, large) in [(0.4e9, true), (1.0e9, false), (1.0e9, true), (2.5e9, true)] {
            let mut play = Play::with_window(makes, large);
            play.run(Duration::from_millis(20));
            (play.read, play.ran_empty, play.rested) = (0.0, 0, Duration::ZERO);
            let time = Duration::from_millis(500);
            play.run(time);

            let speed = play.read / time.as_secs_f64();
            assert!(speed > 0.98 * makes, "{speed} of {makes}");
            // Empty after every record, it would be 50,000 times and more.
            assert!(play.ran_empty < 400, "{} times", play.ran_empty);
            // It takes half of the time to read, and rests in the other.
            assert!(play.rested > time * 2 / 5, "{:?}", play.rested);
        }
    }

    #[test]
    fn a_server_that_becomes_faster_is_followed() {
        let mut play = Play::new(0.5e9);
        play.run(Duration::from_millis(50));
        play.makes = 1.0e9;
        play.run(Duration::from_millis(100));
        play.read = 0.0;
        let time = Duration::from_millis(100);
        play.run(time);
        assert!(play.read / time.as_secs_f64() > 0.95e9, "{}", play.read);
    }

    #[test]
    fn a_server_that_hesitates_is_read_as_fast_as_before() {
        let mut play = Play::new(1.0e9);
        play.run(Duration::from_millis(100));
        (play.read, play.makes) = (0.0, 0.1e9);
        play.run(Duration::from_millis(5));
        play.makes = 1.0e9;
        let time = Duration::from_millis(50);
        play.run(time);
        assert!(play.read / time.as_secs_f64() > 0.95e9, "{}", play.read);
    }

    #[test]
    fn no_pace_is_kept_of_a_slower_server_or_of_one_that_answers() {
        let mut play = Play::new(0.1e9);
        play.run(Duration::from_millis(200));
        assert_eq!((play.count.speed, play.rested), (0, Duration::ZERO));

        // An answer of 2 MiB at once, every ten milliseconds.
        let mut count = Count::new(play.now);
        let mut now = play.now;
        for asked in 1..=10 {
            for _ in 0..32 {
                count.took(64 * 1024);
            }
            now += Duration::from_millis(1);
            assert_eq!(count.ran_empty(now, || asked), None, "it brought a lot");
            // The next begins with a little.
            now += Duration::from_millis(9);
            count.took(1000);
            let rest = count.ran_empty(now, || asked).unwrap_or_default();
            assert!(rest <= LONGEST);
            count.rested(now);
        }
        // Nor does a question and its answer, over and over, wait for a rest,
        // however fast the answers come.
        for large in [true, false] {
            for (answer, micros) in [(1000, 30), (8 * 1024, 30), (32 * 1024, 90), (44 * 1024, 90)] {
                count.little = LITTLE[usize::from(!large)];
                for asked in 100..5100 {
                    now += Duration::from_micros(micros);
                    count.took(answer);
                    assert_eq!(count.ran_empty(now, || asked), None, "{answer}, {large}");
                }
                assert_eq!((count.speed, count.next_rest(now)), (0, None));
            }
        }
    }

    #[test]
    fn a_server_that_was_waited_for_is_not_read_faster_for_long() {
        let mut play = Play::new(1.0e9);
        play.run(Duration::from_millis(20));
        assert!(play.count.speed > 900_000_000, "{}", play.count.speed);
        // Nothing for twenty milliseconds, and then more than can be read.
        let mut now = play.now + Duration::from_millis(20);
        let mut read = 0;
        while play.count.next_rest(now).is_none() {
            play.count.took(64 * 1024);
            read += 64 * 1024;
            now += Duration::from_micros(1);
        }
        assert!(read <= BURST as usize + 128 * 1024, "{read}");
    }

    /// Records one by one, faster than any pace, and the end of each stretch
    /// with nothing after it.
    #[tokio::test]
    async fn all_that_a_server_nearby_sends_arrives() {
        const STRETCH: usize = 24 << 20;
        const LARGE: libc::c_int = 2 * 208 * 1024;
        for (in_halves, small_pieces) in [(false, false), (true, false), (false, true)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let mut server = listener.accept().await.unwrap().0;
            assert!(window::is_nearby(&client));
            let fd = client.as_raw_fd();
            let room = || get_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF).unwrap();
            let mut client: Box<dyn TransportStream> = Box::new(ServerSocket::from(client));
            // The kernel counts twice what it is told.
            let first = if small_pieces { 2 * 64 * 1024 } else { LARGE };
            if small_pieces {
                client.expect_small_pieces();
            }
            let mut before = 0;
            let (mut read, mut write) = if in_halves {
                client.into_io_halves()
            } else {
                let (read, write) = tokio::io::split(client);
                (Box::new(read) as _, Box::new(write) as _)
            };
            let sender = tokio::spawn(async move {
                let mut next = 0u8;
                for _ in 0..4 {
                    for _ in 0..STRETCH / 4096 {
                        server.write_all(&[next; 4096]).await.unwrap();
                        next = next.wrapping_add(1);
                    }
                    let mut asked = [0];
                    server.read_exact(&mut asked).await.unwrap();
                }
            });
            let mut buffer = vec![0; 128 * 1024];
            for stretch in 0..4 {
                let mut at = stretch * STRETCH;
                while at < (stretch + 1) * STRETCH {
                    let read =
                        tokio::time::timeout(Duration::from_secs(20), read.read(&mut buffer));
                    let read = read.await.expect("the rest arrives").unwrap();
                    assert!(read > 0, "the stream ended at {at}");
                    if at + read >= BEGINNING as usize {
                        assert!(before > 0 || room() == first, "{}", room());
                        // What was told may be on its way.
                        assert!(room() >= before, "a buffer became smaller at {at}");
                        before = room();
                    }
                    for (byte, place) in buffer[..read].iter().zip(at..) {
                        assert_eq!(*byte, (place / 4096) as u8, "at {place}");
                    }
                    at += read;
                }
                assert_eq!(at, (stretch + 1) * STRETCH);
                write.write_all(&[1]).await.unwrap();
            }
            sender.await.unwrap();
            assert_eq!(before, LARGE, "a single one is one of a few");
        }
    }

    #[tokio::test]
    async fn a_clock_rings_when_it_is_told_to_and_again_when_it_is_set_again() {
        let clock = Clock::new().unwrap();
        for micros in [1, 200, 700] {
            let set = std::time::Instant::now();
            let after = Duration::from_micros(micros);
            clock.set(after).unwrap();
            std::future::poll_fn(|cx| {
                if clock.has_rung(cx) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            assert!(set.elapsed() >= after);
        }
    }
}
