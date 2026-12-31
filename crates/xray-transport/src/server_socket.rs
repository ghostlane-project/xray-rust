//! Linux: a server's TCP socket, read in larger pieces while it brings a lot.
//!
//! A reader that keeps up with its sender empties the socket after every few
//! packets and sleeps again. Each of these wake-ups costs a turn of the
//! runtime and some system calls, whatever it brings: on a fast download they
//! can cost more than the bytes do. So a socket that has been fast for a while
//! is told, with `SO_RCVLOWAT`, to wake its reader once it holds what arrives
//! in a quarter to half of a millisecond. The end of the stream and an error
//! wake it as before, the kernel acknowledges what is below the mark at once,
//! and a read takes whatever is there.
//!
//! What a server leaves below the mark when it pauses is what a mark could
//! hold up. [`BulkReads`] waits for the mark a millisecond, then takes it
//! back, and the kernel reports what is queued.

use std::future::Future;
use std::io::{self, IoSlice};
use std::ops::RangeInclusive;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};

use crate::socket_options::sys::{get_int, set_int};
use crate::{Carrier, ParallelRead, ParallelWrite, RawRead, RawWrite, TransportStream};

/// What a socket brings each time before its speed is taken.
const PROOF: usize = 1 << 20;

/// What a mark may take to arrive. It is a power of two, so it takes half of
/// this at least.
const ARRIVAL: Duration = Duration::from_micros(500);

/// The marks set. Under the least, below 260 Mbit/s, the kernel's own merging
/// of packets does as well; past the largest there is little left to save.
const MARKS: RangeInclusive<usize> = 16 * 1024..=256 * 1024;

/// How long a mark is waited for. The runtime's timer rounds it up, to two
/// milliseconds at most.
const PATIENCE: Duration = Duration::from_millis(1);

/// How long a socket goes without a mark after one was waited for in vain. It
/// bounds what the waits can cost, near a hundredth of the time, however often
/// the server comes to an end of what it sends.
const REST: Duration = Duration::from_millis(100);

/// Watches the reads of one socket, and sets how much it wakes its reader for.
/// Whoever reads the socket tells it of what every read gave
/// ([`took`](Self::took)) and of every wait ([`waits`](Self::waits)).
#[derive(Default)]
pub struct BulkReads {
    /// What the reads gave since the clock was last read.
    taken: usize,
    /// Made once a socket has brought [`PROOF`]. Most never do.
    bulk: Option<Box<Bulk>>,
}

/// A socket that brought a lot.
struct Bulk {
    /// `SO_RCVLOWAT`, where this set it.
    mark: Option<usize>,
    /// When the clock was last read.
    since: Instant,
    rests_until: Option<Instant>,
    /// Ends the wait for a mark.
    alarm: Option<Pin<Box<Sleep>>>,
    /// Whether the alarm is set for the wait under way.
    waiting: bool,
    /// Lab: no read until the alarm.
    pausing: bool,
    /// Lab: whether the server is near, once asked.
    near: Option<bool>,
    /// Lab: when the last pause ended.
    kicked: Option<Instant>,
    /// Lab: a clock finer than the runtime's.
    fine: Option<Fine>,
    /// Lab: what a second brings, in bytes.
    speed: u64,
    /// Lab: whether the last wait was a plain one.
    graced: bool,
    /// Lab: whether the mark is the whole window.
    shut: bool,
    /// Lab: the socket is read by the clock, and what it gave since it was last found empty.
    polled: bool,
    since_empty: usize,
    /// Lab: the most the socket held.
    most: usize,
    /// Lab: bytes a millisecond that are read, what is left of them, and since when they count.
    pace: u64,
    quota: i64,
    ticked: Instant,
    refill: bool,
    /// Lab: what came since the server had nothing ready.
    since_short: u64,
    short_since: Instant,
    /// Lab: when the pace grew last.
    grown: Instant,
}

/// Lab: a wait of some microseconds.
struct Fine(tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>);

impl Fine {
    fn new() -> Option<Self> {
        use std::os::fd::FromRawFd;
        // SAFETY: lab only; a new descriptor, owned at once.
        let fd = unsafe {
            libc::timerfd_create(
                libc::CLOCK_MONOTONIC,
                libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: as above.
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        // SAFETY: the clock owns the descriptor, and nobody replaces or closes it.
        unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE)
        }
        .ok()
        .map(Self)
    }

    fn set(&self, wait: Duration) {
        // SAFETY: lab only; a local value.
        unsafe {
            let mut value: libc::itimerspec = std::mem::zeroed();
            value.it_value.tv_nsec = wait.as_nanos().clamp(1, 999_999_999) as libc::c_long;
            libc::timerfd_settime(
                self.0.get_ref().as_raw_fd(),
                0,
                &value,
                std::ptr::null_mut(),
            );
        }
    }

    fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        loop {
            match self.0.poll_read_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => return Poll::Ready(()),
                Poll::Ready(Ok(mut guard)) => {
                    let mut ticks = [0u8; 8];
                    // SAFETY: lab only; a local buffer and its length.
                    let read = unsafe {
                        libc::read(self.0.get_ref().as_raw_fd(), ticks.as_mut_ptr().cast(), 8)
                    };
                    guard.clear_ready();
                    if read == 8 {
                        return Poll::Ready(());
                    }
                }
            }
        }
    }
}

impl BulkReads {
    /// A read of `socket` gave `bytes`.
    pub fn took(&mut self, socket: &TcpStream, bytes: usize) {
        if crate::lab_knob!("GL_MARKS", 1) == 0 {
            return;
        }
        self.taken += bytes;
        if let Some(bulk) = &mut self.bulk {
            if bulk.near != Some(true) {
                bulk.waiting = false;
            }
            bulk.since_empty += bytes;
            bulk.since_short += bytes as u64;
            bulk.quota -= bytes as i64;
        }
        if self.taken < PROOF {
            return;
        }
        let taken = std::mem::take(&mut self.taken);
        match &mut self.bulk {
            Some(bulk) => bulk.brought(socket, taken),
            // The first of them only starts the clock.
            None => self.bulk = Some(Box::new(Bulk::new())),
        }
    }

    /// `socket` had nothing to read, and the task of `cx` waits for it.
    pub fn waits(&mut self, socket: &TcpStream, cx: &mut Context<'_>) {
        if let Some(bulk) = &mut self.bulk {
            bulk.waits(socket, cx);
        }
    }

    /// `socket` wakes its reader for any byte again, one that is queued
    /// already included. Whoever leaves the reads to another calls it: nobody
    /// else takes the mark back.
    pub fn stop(&mut self, socket: &TcpStream) {
        if let Some(bulk) = &mut self.bulk {
            bulk.stop(socket);
        }
    }
}

/// Lab: reads what the socket holds, whatever the runtime knows of it.
fn read_now(socket: &TcpStream, output: &mut ReadBuf<'_>) -> io::Result<usize> {
    // SAFETY: lab only; the kernel writes what it says it wrote.
    unsafe {
        let room = output.unfilled_mut();
        let read = libc::recv(
            socket.as_raw_fd(),
            room.as_mut_ptr().cast(),
            room.len(),
            libc::MSG_DONTWAIT,
        );
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        output.assume_init(read as usize);
        output.advance(read as usize);
        Ok(read as usize)
    }
}

impl BulkReads {
    /// Lab: a read by the clock. `None` is for the caller to read as ever.
    fn polled(
        &mut self,
        socket: &TcpStream,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Option<Poll<io::Result<()>>> {
        let bulk = self.bulk.as_mut()?;
        if !bulk.polled || output.remaining() == 0 {
            return None;
        }
        if bulk.pausing {
            if bulk.fine.as_ref()?.poll(cx).is_pending() {
                return Some(Poll::Pending);
            }
            bulk.pausing = false;
        }
        if !tokio::task::coop::has_budget_remaining() {
            return None;
        }
        match read_now(socket, output) {
            Ok(read) => {
                bulk.since_empty += read;
                Some(Poll::Ready(Ok(())))
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let gave = std::mem::take(&mut bulk.since_empty);
                if gave == 0 {
                    bulk.polled = false;
                    let _ = set_int(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVLOWAT, 1);
                    return None;
                }
                let wait = if gave >= crate::lab_knob!("GL_BIG", 96) * 1024 {
                    crate::lab_knob!("GL_SHORT", 40)
                } else {
                    match crate::lab_knob!("GL_G", 0) * 1024 {
                        0 => crate::lab_knob!("GL_P", 400),
                        gathers => (gathers as u64 * 1_000_000 / bulk.speed.max(1)).clamp(
                            crate::lab_knob!("GL_LEAST", 100) as u64,
                            crate::lab_knob!("GL_MOST", 3000) as u64,
                        ) as usize,
                    }
                };
                let fine = bulk.fine.as_ref()?;
                fine.set(Duration::from_micros(wait as u64));
                bulk.pausing = fine.poll(cx).is_pending();
                if bulk.pausing {
                    return Some(Poll::Pending);
                }
                None
            }
            Err(error) => Some(Poll::Ready(Err(error))),
        }
    }

    /// Lab: whether what the socket holds is left there for now, so that the window stays closed
    /// while the server gathers.
    fn leaves(&mut self, socket: &TcpStream, cx: &mut Context<'_>) -> bool {
        self.bulk
            .as_mut()
            .is_some_and(|bulk| bulk.leaves(socket, cx))
    }

    /// Lab: whether the reader has to wait whatever the socket holds.
    fn pauses(&mut self, socket: &TcpStream, cx: &mut Context<'_>) -> bool {
        self.bulk
            .as_mut()
            .is_some_and(|bulk| bulk.pauses(socket, cx))
    }
}

impl Bulk {
    fn new() -> Self {
        Self {
            mark: None,
            since: Instant::now(),
            rests_until: None,
            alarm: None,
            waiting: false,
            pausing: false,
            near: None,
            kicked: None,
            fine: None,
            speed: 0,
            graced: false,
            shut: false,
            polled: false,
            since_empty: 0,
            most: 0,
            pace: 0,
            quota: 0,
            ticked: Instant::now(),
            refill: false,
            since_short: 0,
            short_since: Instant::now(),
            grown: Instant::now(),
        }
    }

    /// Lab: holds a near server's window, and tells whether it is near.
    fn near(&mut self, socket: &TcpStream) -> bool {
        if crate::lab_knob!("GL_PAUSE", 0) == 0 {
            return false;
        }
        *self.near.get_or_insert_with(|| {
            let fd = socket.as_raw_fd();
            let mut info = [0u8; 152];
            let mut length = info.len() as libc::socklen_t;
            // SAFETY: lab only; a local buffer and its length.
            let result = unsafe {
                libc::getsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_INFO,
                    info.as_mut_ptr().cast(),
                    &mut length,
                )
            };
            let min_rtt = u32::from_ne_bytes([info[148], info[149], info[150], info[151]]) as usize;
            let near = result == 0 && length >= 152 && min_rtt < crate::lab_knob!("GL_NEAR", 300);
            static SAID: OnceLock<()> = OnceLock::new();
            SAID.get_or_init(|| eprintln!("lab: min rtt {min_rtt} us, near {near}"));
            if near {
                let window = crate::lab_knob!("GL_WIN", 208) * 1024;
                // The kernel's own tuning undoes a clamp; a buffer that was set it leaves alone.
                if window > 0 && crate::lab_knob!("GL_PAUSE", 0) != 6 {
                    let _ = set_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, window as libc::c_int);
                }
            }
            near
        })
    }

    /// Lab: a pause until the runtime's next tick.
    fn ticks(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        // By a clock finer than the runtime's, for as long as the server needs for so many bytes.
        let quantum = crate::lab_knob!("GL_Q", 0) as u64 * 1024;
        if quantum > 0 {
            if self.fine.is_none() {
                self.fine = Fine::new();
            }
            if let Some(fine) = &self.fine {
                let need = quantum + self.quota.min(0).unsigned_abs();
                let rest = (need * 1000 / self.pace.max(1)).clamp(30, 1000);
                fine.set(Duration::from_micros(rest));
                self.pausing = fine.poll(cx).is_pending();
                return self.pausing;
            }
        }
        let rest = Duration::from_micros(crate::lab_knob!("GL_REST_US", 10) as u64);
        let alarm = self
            .alarm
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(rest)));
        alarm.as_mut().reset(now + rest);
        self.pausing = alarm.as_mut().poll(cx).is_pending();
        self.pausing
    }

    /// Lab: no more is read in a tick than the server makes in one, so that it always has some ready.
    fn paces(&mut self, cx: &mut Context<'_>) -> bool {
        if self.near != Some(true) || self.pace == 0 {
            return false;
        }
        let now = Instant::now();
        let burst = crate::lab_knob!("GL_BURST", 0) as i64 * 1024;
        if burst > 0 {
            // What the server makes counts all the time, and no more than a burst of it is kept.
            let passed = (now - self.ticked).as_nanos().min(20_000_000) as u64;
            self.ticked = now;
            let made = (self.pace as u128 * passed as u128 / 1_000_000) as i64;
            self.quota = (self.quota + made).min(burst);
            if self.refill {
                self.refill = false;
                let passed = (now - self.grown).as_micros().min(2_000) as u64;
                self.grown = now;
                self.pace +=
                    self.pace * passed / (crate::lab_knob!("GL_FASTER", 64) as u64 * 1000);
            }
        } else if self.refill {
            // The pause is over: what may be read until the next one.
            self.refill = false;
            let passed = (now - self.ticked).as_micros().min(20_000) as i64;
            self.ticked = now;
            self.quota = self.quota.min(0) + self.pace as i64 * passed / 1000;
            // All of it was there: a little faster from now on.
            self.pace += self.pace * passed as u64
                / (crate::lab_knob!("GL_FASTER", 64) as u64 * 1000);
        }
        if self.quota > 0 {
            return false;
        }
        self.refill = true;
        self.ticks(cx, now)
    }

    /// Lab: the socket ran empty. Whether the server has no more ready, and how fast it is then.
    fn ran_empty(&mut self, socket: &TcpStream, cx: &mut Context<'_>, now: Instant) {
        let gave = std::mem::take(&mut self.since_empty);
        if gave == 0 || gave >= crate::lab_knob!("GL_BIG", 48) * 1024 {
            return;
        }
        let passed = (now - self.short_since).as_micros().max(1) as u64;
        let speed = self.since_short * 1000 / passed;
        // Slower than a gigabit a second is not worth it, and a rest that is over says nothing.
        if speed < 125_000 || passed > 1_000_000 {
            self.pace = 0;
        } else if self.since_short >= PROOF as u64 {
            if self.pace == 0 {
                let window = crate::lab_knob!("GL_WIN", 208) * 1024;
                if window > 0 {
                    let _ = set_int(
                        socket.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_RCVBUF,
                        window as libc::c_int,
                    );
                }
            }
            let least = self.pace * crate::lab_knob!("GL_DROP", 0) as u64 / 100;
            self.pace = (speed * crate::lab_knob!("GL_CUT", 100) as u64 / 100).max(least);
        } else if self.pace == 0 {
            return;
        }
        self.since_short = 0;
        self.short_since = now;
        if self.pace == 0 {
            return;
        }
        // The server gathers a reserve, beside what it makes in every pause.
        self.quota = -(crate::lab_knob!("GL_RESERVE", 384) as i64 * 1024);
        self.ticked = now;
        self.refill = true;
        self.ticks(cx, now);
    }

    /// Lab: see [`BulkReads::leaves`].
    fn leaves(&mut self, socket: &TcpStream, cx: &mut Context<'_>) -> bool {
        if crate::lab_knob!("GL_PAUSE", 0) == 6 {
            return self.paces(cx);
        }
        if crate::lab_knob!("GL_PAUSE", 0) != 5 || self.near != Some(true) || self.waiting {
            return false;
        }
        let now = Instant::now();
        if now - self.since > Duration::from_millis(crate::lab_knob!("GL_STALE", 8) as u64) {
            return false;
        }
        let mut holds: libc::c_int = 0;
        // SAFETY: lab only; a local value.
        if unsafe { libc::ioctl(socket.as_raw_fd(), libc::FIONREAD, &mut holds) } != 0 {
            return false;
        }
        let holds = holds as usize;
        self.most = self.most.max(holds);
        if holds >= self.most * crate::lab_knob!("GL_PCT", 50) / 100 {
            self.graced = false;
            return false;
        }
        // The pause is over, and no more has come: all of it is read, and the next wait is a plain one.
        if self.graced {
            if holds == 0 {
                self.graced = false;
            }
            return false;
        }
        let rest = Duration::from_micros(crate::lab_knob!("GL_REST_US", 10) as u64);
        let alarm = self
            .alarm
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(rest)));
        alarm.as_mut().reset(now + rest);
        self.pausing = alarm.as_mut().poll(cx).is_pending();
        self.graced = self.pausing;
        self.pausing
    }

    /// Lab: whether a pause is on, which ends with the alarm.
    fn pauses(&mut self, socket: &TcpStream, cx: &mut Context<'_>) -> bool {
        if self.pausing && self.fine.is_some() {
            self.pausing = self
                .fine
                .as_ref()
                .is_some_and(|fine| fine.poll(cx).is_pending());
            if !self.pausing && std::mem::take(&mut self.shut) {
                let _ = set_int(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVLOWAT, 1);
            }
        } else if self.pausing {
            if let Some(alarm) = &mut self.alarm {
                self.pausing = alarm.as_mut().poll(cx).is_pending();
            }
        }
        self.pausing
    }

    /// `socket` brought `taken` bytes since the last time.
    fn brought(&mut self, socket: &TcpStream, taken: usize) {
        let now = Instant::now();
        let since = std::mem::replace(&mut self.since, now);
        if self.near(socket) {
            // Only what comes at a gigabit and more is worth a pause.
            self.near = Some(true);
            self.speed = (taken as u128 * 1_000_000 / (now - since).as_micros().max(1)) as u64;
            if crate::lab_knob!("GL_PAUSE", 0) == 3
                && !self.polled
                && self.speed >= crate::lab_knob!("GL_FAST", 1000) as u64 * 125_000
            {
                if self.fine.is_none() {
                    self.fine = Fine::new();
                }
                let window = crate::lab_knob!("GL_WIN", 208) * 1024;
                // The buffer is set and stays as it is: room for the small pieces' own weight. The
                // window is a part of it.
                let clamp = crate::lab_knob!("GL_CLAMP", 0) * 1024;
                if clamp > 0 {
                    let _ = set_int(
                        socket.as_raw_fd(),
                        libc::IPPROTO_TCP,
                        libc::TCP_WINDOW_CLAMP,
                        clamp as libc::c_int,
                    );
                }
                if crate::lab_knob!("GL_MARK", 0) == 1 {
                    let _ = set_int(
                        socket.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_RCVLOWAT,
                        window as libc::c_int,
                    );
                }
                self.polled = self.fine.is_some();
                self.since_empty = 1;
            }
            self.waiting = taken as u128 * 1000 / (now - since).as_micros().max(1) < 125;
            return;
        }
        if self.rests_until.is_some_and(|until| now < until) {
            return;
        }
        let mark = mark_for(taken, now - since);
        if mark != self.mark && kernel_reports_the_rest() {
            self.set(socket, mark);
        }
    }

    fn waits(&mut self, socket: &TcpStream, cx: &mut Context<'_>) {
        if self.near == Some(true) {
            let now = Instant::now();
            // The runtime's turn is over, which says nothing of the socket; or no download is under way.
            if !tokio::task::coop::has_budget_remaining()
                || now - self.since > Duration::from_millis(crate::lab_knob!("GL_STALE", 8) as u64)
            {
                return;
            }
            if crate::lab_knob!("GL_PAUSE", 0) == 6 {
                self.ran_empty(socket, cx, now);
                return;
            }
            if matches!(crate::lab_knob!("GL_PAUSE", 0), 3 | 5) {
                return;
            }
            if crate::lab_knob!("GL_PAUSE", 0) == 4 {
                // What came since the socket was last found empty: a lot, and the server has more; little, and
                // it sends each record by itself, so it is left to gather some.
                let gave = std::mem::take(&mut self.since_empty);
                if self.waiting || gave == 0 || gave >= crate::lab_knob!("GL_BIG", 64) * 1024 {
                    return;
                }
                let rest = Duration::from_micros(crate::lab_knob!("GL_REST_US", 10) as u64);
                let alarm = self
                    .alarm
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(rest)));
                alarm.as_mut().reset(now + rest);
                self.pausing = alarm.as_mut().poll(cx).is_pending();
                return;
            }
            if crate::lab_knob!("GL_PAUSE", 0) == 2 {
                self.shuts(socket, cx, now);
                return;
            }
            if !self.waiting && self.rests_until.is_none_or(|until| now >= until) {
                if let Some(last) = self.kicked {
                    if now - last < Duration::from_micros(crate::lab_knob!("GL_WORTH", 0) as u64) {
                        self.kicked = None;
                        self.rests_until = Some(
                            now + Duration::from_millis(crate::lab_knob!("GL_REST", 100) as u64),
                        );
                        return;
                    }
                }
                self.kicked = Some(now + PATIENCE + PATIENCE);
                // The runtime's clock ticks a millisecond: less than one is the next tick.
                let rest = Duration::from_micros(crate::lab_knob!("GL_REST_US", 1000) as u64);
                let alarm = self
                    .alarm
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(rest)));
                alarm.as_mut().reset(Instant::now() + rest);
                self.pausing = alarm.as_mut().poll(cx).is_pending();
            }
            return;
        }
        if self.mark.is_none() {
            return;
        }
        let alarm = self
            .alarm
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(PATIENCE)));
        if !std::mem::replace(&mut self.waiting, true) {
            alarm.as_mut().reset(Instant::now() + PATIENCE);
        }
        if alarm.as_mut().poll(cx).is_ready() {
            self.rests_until = Some(Instant::now() + REST);
            self.stop(socket);
        }
    }

    /// Lab: the socket is left alone until the server has gathered.
    fn shuts(&mut self, socket: &TcpStream, cx: &mut Context<'_>, now: Instant) {
        // A MiB in 8 ms is a gigabit a second.
        if self.waiting || now - self.since > Duration::from_millis(8) {
            return;
        }
        if crate::lab_knob!("GL_GRACE", 0) == 1 && !std::mem::replace(&mut self.graced, true) {
            return;
        }
        self.graced = false;
        if self.fine.is_none() {
            self.fine = Fine::new();
        }
        let Some(fine) = &self.fine else { return };
        let window = (crate::lab_knob!("GL_WIN", 208) * 1024) as u64;
        let gathers = window * crate::lab_knob!("GL_FILL", 20) as u64 * 100_000 / self.speed.max(1);
        let wait = gathers.clamp(
            crate::lab_knob!("GL_LEAST", 100) as u64,
            crate::lab_knob!("GL_MOST", 1000) as u64,
        );
        let _ = set_int(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVLOWAT,
            window as libc::c_int,
        );
        self.shut = true;
        fine.set(Duration::from_micros(wait));
        self.pausing = fine.poll(cx).is_pending();
    }

    fn stop(&mut self, socket: &TcpStream) {
        self.waiting = false;
        if self.mark.is_some() {
            self.set(socket, None);
        }
    }

    fn set(&mut self, socket: &TcpStream, mark: Option<usize>) {
        let fd = socket.as_raw_fd();
        // A buffer too small for its mark is enlarged by the kernel, which
        // then holds the window to the mark. So a mark is a quarter of the
        // buffer at most.
        let mark = mark.and_then(|mark| {
            let room = get_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF).ok()?;
            in_marks(mark.min(usize::try_from(room).ok()? / 4))
        });
        let least = mark.unwrap_or(1) as libc::c_int;
        if mark != self.mark && set_int(fd, libc::SOL_SOCKET, libc::SO_RCVLOWAT, least).is_ok() {
            self.mark = mark;
        }
    }
}

/// The mark for a socket that brought `taken` bytes in `elapsed`.
fn mark_for(taken: usize, elapsed: Duration) -> Option<usize> {
    let arrives = taken as u128 * ARRIVAL.as_nanos() / elapsed.as_nanos().max(1);
    in_marks(usize::try_from(arrives).unwrap_or(usize::MAX))
}

/// The largest mark within `bytes`.
fn in_marks(bytes: usize) -> Option<usize> {
    (bytes >= *MARKS.start()).then(|| 1 << bytes.min(*MARKS.end()).ilog2())
}

/// Whether the kernel, when a mark is taken back, wakes the reader for what is
/// queued below it: Linux 4.18 is the first to.
fn kernel_reports_the_rest() -> bool {
    static REPORTS: OnceLock<bool> = OnceLock::new();
    *REPORTS.get_or_init(|| {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease");
        release.is_ok_and(|release| release_reports_the_rest(&release))
    })
}

fn release_reports_the_rest(release: &str) -> bool {
    let mut numbers = release
        .split(|letter: char| !letter.is_ascii_digit())
        .map(|number| number.parse::<u32>().unwrap_or(0));
    (numbers.next(), numbers.next()) >= (Some(4), Some(18))
}

/// A connected TCP socket to a server.
pub(crate) struct ServerSocket {
    socket: TcpStream,
    reads: BulkReads,
}

impl From<TcpStream> for ServerSocket {
    fn from(socket: TcpStream) -> Self {
        // Lab: a nearby server has a small window from the first byte on, and so a small queue of its own.
        #[cfg(target_os = "linux")]
        {
            let first = crate::lab_knob!("GL_WINFIRST", 0) * 1024;
            if first > 0 && BulkReads::default().near(&socket) {
                let _ = set_int(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    first as libc::c_int,
                );
            }
        }
        Self {
            socket,
            reads: BulkReads::default(),
        }
    }
}

impl ServerSocket {
    /// The socket for a reader of its own, who may ask for it at every read:
    /// a mark that reader set stays.
    fn bare(&mut self) -> &TcpStream {
        self.reads.stop(&self.socket);
        &self.socket
    }
}

impl AsyncRead for ServerSocket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.reads.pauses(&this.socket, cx) || this.reads.leaves(&this.socket, cx) {
            return Poll::Pending;
        }
        let held = output.filled().len();
        if let Some(read) = this.reads.polled(&this.socket, cx, output) {
            if read.is_ready() {
                this.reads.took(&this.socket, output.filled().len() - held);
            }
            return read;
        }
        let read = Pin::new(&mut this.socket).poll_read(cx, output);
        match read {
            Poll::Pending => this.reads.waits(&this.socket, cx),
            Poll::Ready(_) => this.reads.took(&this.socket, output.filled().len() - held),
        }
        read
    }
}

impl AsyncWrite for ServerSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, input)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        inputs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write_vectored(cx, inputs)
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

impl TransportStream for ServerSocket {
    fn into_io_halves(self: Box<Self>) -> (ParallelRead, ParallelWrite) {
        let Self { socket, reads } = *self;
        let (half, write) = socket.into_split();
        (Box::new(ServerReadHalf { half, reads }), Box::new(write))
    }

    fn raw_read(&mut self) -> RawRead<'_> {
        RawRead::Socket(self.bare())
    }

    fn raw_read_direct(&mut self) -> RawRead<'_> {
        RawRead::Socket(self.bare())
    }

    fn raw_write(&mut self) -> RawWrite<'_> {
        RawWrite::Socket(&self.socket)
    }

    fn raw_write_direct(&mut self) -> RawWrite<'_> {
        RawWrite::Socket(&self.socket)
    }

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_read(cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write(cx, input)
    }
}

impl Carrier for ServerSocket {
    fn raw_read(&mut self) -> RawRead<'_> {
        RawRead::Socket(self.bare())
    }

    fn raw_write(&mut self) -> RawWrite<'_> {
        RawWrite::Socket(&self.socket)
    }
}

/// [`ServerSocket`]'s reads, where its writes went their own way.
struct ServerReadHalf {
    half: OwnedReadHalf,
    reads: BulkReads,
}

impl AsyncRead for ServerReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.reads.pauses(this.half.as_ref(), cx) {
            return Poll::Pending;
        }
        let held = output.filled().len();
        if let Some(read) = this.reads.polled(this.half.as_ref(), cx, output) {
            if read.is_ready() {
                this.reads
                    .took(this.half.as_ref(), output.filled().len() - held);
            }
            return read;
        }
        let read = Pin::new(&mut this.half).poll_read(cx, output);
        let socket = this.half.as_ref();
        match read {
            Poll::Pending => this.reads.waits(socket, cx),
            Poll::Ready(_) => this.reads.took(socket, output.filled().len() - held),
        }
        read
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsFd, OwnedFd};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    const BULK: usize = 32 << 20;

    /// A client's socket and the server's end of it.
    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (client, listener.accept().await.unwrap().0)
    }

    fn mark_of(socket: &impl AsRawFd) -> usize {
        let mark = get_int(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVLOWAT).unwrap();
        usize::try_from(mark).unwrap()
    }

    /// Reads [`BULK`], and tells the marks `socket` had on the way.
    async fn download(client: &mut (impl AsyncRead + Unpin), socket: &OwnedFd) -> Vec<usize> {
        let mut buffer = vec![0; 128 * 1024];
        let mut marks = Vec::new();
        let mut left = BULK;
        while left > 0 {
            let most = left.min(buffer.len());
            let read = client.read(&mut buffer[..most]).await.unwrap();
            assert!(read > 0, "the stream ended {left} bytes early");
            left -= read;
            marks.push(mark_of(socket));
        }
        marks
    }

    #[test]
    fn a_mark_is_what_arrives_in_a_quarter_to_half_of_a_millisecond() {
        let second = Duration::from_secs(1);
        for (megabits, mark) in [
            (0, None),
            (100, None),
            (262, None),
            (263, Some(16 * 1024)),
            (1_000, Some(32 * 1024)),
            (4_000, Some(128 * 1024)),
            (10_000, Some(256 * 1024)),
            (100_000, Some(256 * 1024)),
        ] {
            let mark_at = mark_for(megabits * 1_000_000 / 8, second);
            assert_eq!(mark_at, mark, "{megabits} Mbit/s");
        }
        assert_eq!(mark_for(PROOF, Duration::ZERO), Some(256 * 1024));
    }

    #[test]
    fn kernels_from_4_18_on_report_what_is_left_below_a_mark() {
        for release in [
            "4.18.0",
            "5.4.0-26-generic",
            "6.12.0-116.el10.x86_64\n",
            "7",
        ] {
            assert!(release_reports_the_rest(release), "{release}");
        }
        for release in ["4.17.19", "4.9.337-perf", "3.10.0-1160", "", "unknown"] {
            assert!(!release_reports_the_rest(release), "{release}");
        }
    }

    /// The clock moves only while everything waits for it. So the bytes come
    /// as fast as can be, and what is held up takes as long as its alarm.
    #[tokio::test(start_paused = true)]
    async fn what_a_server_leaves_below_the_mark_arrives() {
        for in_halves in [false, true] {
            let (client, mut server) = pair().await;
            let socket = client.as_fd().try_clone_to_owned().unwrap();
            let client: Box<dyn TransportStream> = Box::new(ServerSocket::from(client));
            let (mut read, mut write) = if in_halves {
                client.into_io_halves()
            } else {
                let (read, write) = tokio::io::split(client);
                (
                    Box::new(read) as ParallelRead,
                    Box::new(write) as ParallelWrite,
                )
            };
            let sender = tokio::spawn(async move {
                server.write_all(&vec![7; BULK]).await.unwrap();
                server.write_all(&[8; 1000]).await.unwrap();
                let mut asked = [0];
                server.read_exact(&mut asked).await.unwrap();
                server.write_all(&asked).await.unwrap();
                server
            });

            let marks = download(&mut read, &socket).await;
            // Nothing before the second MiB is in.
            assert!(marks[..8].iter().all(|mark| *mark == 1), "{marks:?}");
            let most = marks.iter().copied().max().unwrap();
            assert!(MARKS.contains(&most), "{most}");

            let before = Instant::now();
            let mut rest = [0; 1000];
            read.read_exact(&mut rest).await.unwrap();
            assert_eq!(rest, [8; 1000]);
            write.write_all(&[9]).await.unwrap();
            let mut answer = [0];
            read.read_exact(&mut answer).await.unwrap();
            assert_eq!((answer, mark_of(&socket)), ([9], 1));
            assert!(before.elapsed() <= Duration::from_millis(4));
            sender.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_end_of_the_stream_does_not_wait_for_a_mark() {
        let (client, mut server) = pair().await;
        let socket = client.as_fd().try_clone_to_owned().unwrap();
        let mut client = ServerSocket::from(client);
        let sender = tokio::spawn(async move {
            server.write_all(&vec![7; BULK + 1000]).await.unwrap();
        });
        let marks = download(&mut client, &socket).await;
        assert!(marks.iter().any(|mark| *mark > 1));
        sender.await.unwrap();
        // The kernel's own time, not the test's.
        let mut end = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLRDHUP,
            revents: 0,
        };
        // SAFETY: `end` is one writable `pollfd`, and its socket is open.
        assert_eq!(unsafe { libc::poll(&mut end, 1, 20_000) }, 1);

        let before = Instant::now();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert_eq!((rest.len(), before.elapsed()), (1000, Duration::ZERO));
    }

    /// Whoever asks for the bare socket reads it from then on, and starts
    /// with no mark; one it sets itself stays, however often it asks.
    #[tokio::test]
    async fn a_socket_is_handed_over_without_a_mark() {
        let (client, _server) = pair().await;
        let mut client = ServerSocket::from(client);
        client.reads.took(&client.socket, PROOF);
        client.reads.took(&client.socket, PROOF);
        assert!(mark_of(&client.socket) > 1);

        let RawRead::Socket(socket) = TransportStream::raw_read(&mut client) else {
            panic!("a bare socket hides itself");
        };
        assert_eq!(mark_of(socket), 1);
        Bulk::new().set(socket, Some(16 * 1024));
        let RawRead::Socket(socket) = TransportStream::raw_read(&mut client) else {
            panic!("a bare socket hides itself");
        };
        assert_eq!(mark_of(socket), 16 * 1024);
    }

    /// Without the rest, a server that sends a few megabytes for each question
    /// would have the end of every answer waited for.
    #[tokio::test(start_paused = true)]
    async fn a_socket_rests_after_a_mark_was_waited_for_in_vain() {
        let (client, _server) = pair().await;
        let mut reads = BulkReads::default();
        let wait = async |reads: &mut BulkReads| {
            std::future::poll_fn(|cx| {
                reads.waits(&client, cx);
                Poll::Ready(())
            })
            .await;
        };
        for _ in 0..3 {
            reads.took(&client, PROOF);
            reads.took(&client, PROOF);
            assert!(mark_of(&client) > 1);
            wait(&mut reads).await;
            tokio::time::advance(PATIENCE / 2).await;
            // Woken for something else: the wait goes on.
            wait(&mut reads).await;
            assert!(mark_of(&client) > 1);
            tokio::time::advance(PATIENCE).await;
            wait(&mut reads).await;
            assert_eq!(mark_of(&client), 1);

            for _ in 0..8 {
                reads.took(&client, PROOF);
            }
            assert_eq!(mark_of(&client), 1);
            tokio::time::advance(REST).await;
            // The bytes of the time since are slow; the next are not.
            reads.took(&client, PROOF);
        }
    }
}
