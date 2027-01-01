//! How much a server nearby may have on its way.
//!
//! The kernel's own window for it grows to megabytes, and with it the queue
//! that the server's system lets a connection fill: a dozen windows and more.
//! A server that has more to do than its readers writes for one download until
//! that queue is full, then for the next, and a small page waits for the turn
//! of every one of them at every step. With a smaller window the turns are
//! short, and the most a system gives to who asks as it comes is enough for
//! any speed over a way as short as that.
//!
//! A server that writes a few kilobytes at a time takes twice as long to fill
//! the same queue. Its window is a small one, until it has brought a lot and is
//! one of a few: one download alone waits for nobody, and is faster with the
//! larger one.
//!
//! The other way round does not go: what was told once is on its way, and what
//! a buffer has no room for is lost.

use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use crate::socket_options::sys::{set_int, shortest_round_trip};

/// The round trip from which on a server is not nearby. One in the next room
/// answers in a third of that; between two buildings it takes longer.
const NEARBY: Duration = Duration::from_micros(100);

/// So many downloads at once are more than a few.
const MANY: usize = 4;

/// What a socket brings before it is looked at how many there are, and before
/// every other look.
const LOOK: usize = 16 << 20;

/// How long ago one that counts has brought something, in milliseconds.
const LATELY: u32 = 250;

/// Whether the server of `socket` is nearby.
pub(super) fn is_nearby(socket: &TcpStream) -> bool {
    shortest_round_trip(socket.as_raw_fd()).is_ok_and(|trip| trip < NEARBY)
}

/// The sizes of a window that is made for a server nearby.
pub(super) enum Size {
    /// 64 KiB, as large as the one that a system begins with.
    Small,
    /// 208 KiB, the most that a system gives to who asks as it comes.
    Large,
}

impl Size {
    /// For a server that writes a few kilobytes at a time, or not.
    pub(super) fn for_pieces(small: bool) -> Self {
        if small {
            Self::Small
        } else {
            Self::Large
        }
    }

    /// Gives `socket` a window of that size. Refused, it is as large as the
    /// system makes it.
    pub(super) fn make(&self, socket: &TcpStream) -> bool {
        let fd = socket.as_raw_fd();
        let buffer: libc::c_int = match self {
            Self::Small => 64 * 1024,
            Self::Large => 208 * 1024,
        };
        if set_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, buffer).is_err() {
            return false;
        }
        // The system does not let the window grow past what the buffer was
        // good for before.
        let clamp = libc::TCP_WINDOW_CLAMP;
        matches!(self, Self::Small) || set_int(fd, libc::IPPROTO_TCP, clamp, 2 * buffer).is_ok()
    }
}

/// When each of the sockets that bring a lot in small pieces did so last, in
/// milliseconds of one clock. More than there are places for share one: that
/// they are many is seen all the same.
struct Downloads {
    places: [AtomicU32; 16],
    next: AtomicUsize,
}

static DOWNLOADS: Downloads = Downloads::new();

impl Downloads {
    const fn new() -> Self {
        Self {
            places: [const { AtomicU32::new(0) }; 16],
            next: AtomicUsize::new(0),
        }
    }

    fn place(&self) -> usize {
        self.next.fetch_add(1, Ordering::Relaxed) % self.places.len()
    }

    /// How many there are at `now`.
    fn count(&self, now: u32) -> usize {
        let lately = |place: &&AtomicU32| now.wrapping_sub(place.load(Ordering::Relaxed)) <= LATELY;
        self.places.iter().filter(lately).count()
    }
}

/// The time for [`Downloads`]. It begins when nothing that was never set is
/// lately any more.
fn clock() -> u32 {
    static BEGAN: OnceLock<Instant> = OnceLock::new();
    let passed = BEGAN.get_or_init(Instant::now).elapsed().as_millis();
    (passed as u32).wrapping_add(LATELY + 1)
}

/// The window of a socket that has brought a lot in small pieces: a small one
/// at first.
pub(super) struct Window {
    place: usize,
    since_look: usize,
    pub(super) large: bool,
}

impl Window {
    pub(super) fn new() -> Self {
        Self::among(&DOWNLOADS)
    }

    fn among(downloads: &Downloads) -> Self {
        Self {
            place: downloads.place(),
            since_look: 0,
            large: false,
        }
    }

    /// The socket has brought `bytes` more. Whether it is to have a large
    /// window from now on. One that has it still counts.
    pub(super) fn is_due(&mut self, bytes: usize) -> bool {
        self.is_due_among(&DOWNLOADS, clock(), bytes)
    }

    fn is_due_among(&mut self, downloads: &Downloads, now: u32, bytes: usize) -> bool {
        downloads.places[self.place].store(now, Ordering::Relaxed);
        self.since_look += bytes;
        if self.large || self.since_look < LOOK {
            return false;
        }
        self.since_look = 0;
        downloads.count(now) < MANY
    }
}

/// A socket and its server's, which is nearby. On a busy machine the first
/// round trip of a pair may take longer than one to a server elsewhere.
#[cfg(test)]
pub(super) async fn nearby_pair() -> (TcpStream, TcpStream) {
    for _ in 0..200 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let server = listener.accept().await.unwrap().0;
        if is_nearby(&client) {
            return (client, server);
        }
    }
    panic!("no round trip of this machine is a short one");
}

#[cfg(test)]
mod tests {
    use super::*;

    const STEP: usize = 1 << 20;

    #[test]
    fn a_window_becomes_larger_when_there_are_few() {
        for (others, large) in [(0, true), (2, true), (3, false), (40, false)] {
            let downloads = Downloads::new();
            let now = LATELY + 1;
            let mut others: Vec<_> = (0..others).map(|_| Window::among(&downloads)).collect();
            let mut window = Window::among(&downloads);
            for step in 1..=LOOK / STEP {
                for other in &mut others {
                    other.is_due_among(&downloads, now, STEP);
                }
                let due = window.is_due_among(&downloads, now, STEP);
                assert_eq!(due, large && step == LOOK / STEP, "{} others", others.len());
            }
            if large {
                continue;
            }
            // The others come to their end, and it is alone.
            let now = now + LATELY + 1;
            for step in 1..=LOOK / STEP {
                let due = window.is_due_among(&downloads, now, STEP);
                assert_eq!(due, step == LOOK / STEP);
            }
        }
    }

    #[test]
    fn those_with_a_large_one_count_as_well() {
        let downloads = Downloads::new();
        let mut now = LATELY + 1;
        let mut windows: Vec<Window> = Vec::new();
        for before in 0..8 {
            windows.push(Window::among(&downloads));
            // Each begins when those before it have gone on for a while.
            for _ in 0..LOOK / STEP {
                now += 20;
                for window in &mut windows {
                    window.large |= window.is_due_among(&downloads, now, STEP);
                }
            }
            assert_eq!(windows[before].large, before + 1 < MANY, "after {before}");
        }
    }

    #[test]
    fn nothing_is_counted_that_never_was() {
        let downloads = Downloads::new();
        assert_eq!(downloads.count(LATELY + 1), 0);
        assert!(clock() > LATELY);
    }
}
