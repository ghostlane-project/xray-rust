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
//!
//! A server nearby gets no mark: each acknowledgment below it costs that
//! server more than the wake-up costs here, and with a round trip of nothing
//! there are many. Its socket is read at the server's own [`pace`], with a
//! [`window`] that is right for it.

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

mod pace;
mod window;

use pace::Pace;
use window::Window;

/// What a socket brings before its window is looked at. The system does not
/// make it larger before that, and where the kernel is to move the bytes it has
/// taken over by then.
const BEGINNING: u32 = 16 * 1024;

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
    taken: u32,
    /// The kernel moves the bytes, and takes as many at a time as there are.
    by_the_kernel: bool,
    /// The server writes a few kilobytes at a time.
    small_pieces: bool,
    /// Whether the window was made one for a server nearby.
    made: bool,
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
    /// Whether the server is nearby. Then there is no mark.
    nearby: bool,
    /// While it is a small one.
    window: Option<Window>,
    /// Of a server nearby, once its reader has asked for it.
    pace: Option<Pace>,
}

impl BulkReads {
    /// For a server that is not nearby, whatever its socket says: over the
    /// loopback everything is.
    #[doc(hidden)]
    #[must_use]
    pub fn distant() -> Self {
        Self {
            bulk: Some(Box::new(Bulk::new(false, None))),
            ..Self::default()
        }
    }

    /// For a socket whose bytes the kernel moves.
    #[must_use]
    pub fn by_the_kernel() -> Self {
        Self {
            by_the_kernel: true,
            ..Self::default()
        }
    }

    /// Whether the reader leaves the socket alone for now. It asks before
    /// every read, and the task of `cx` is woken when it may go on. The kernel
    /// that moves the bytes itself has no use for a pace, and does not ask.
    fn holds(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(bulk) = &mut self.bulk else {
            return false;
        };
        if !bulk.nearby {
            return false;
        }
        let large = bulk.window.is_none();
        bulk.pace.get_or_insert_with(Pace::new).holds(large, cx)
    }

    /// A read of `socket` gave `bytes`.
    pub fn took(&mut self, socket: &TcpStream, bytes: usize) {
        let before = self.taken;
        self.taken = before.saturating_add(u32::try_from(bytes).unwrap_or(u32::MAX));
        if let Some(bulk) = &mut self.bulk {
            bulk.waiting = false;
            if let Some(pace) = &mut bulk.pace {
                pace.took(bytes);
            }
        } else if before < BEGINNING && self.taken >= BEGINNING && !self.by_the_kernel {
            let size = window::Size::for_pieces(self.small_pieces);
            self.made = window::is_nearby(socket) && size.make(socket);
        }
        if (self.taken as usize) < PROOF {
            return;
        }
        let taken = std::mem::take(&mut self.taken) as usize;
        match &mut self.bulk {
            Some(bulk) => bulk.brought(socket, taken),
            // The first of them only starts the clock.
            None => {
                let nearby = self.made || window::is_nearby(socket);
                let small = self.made && self.small_pieces;
                self.bulk = Some(Box::new(Bulk::new(nearby, small.then(Window::new))));
            }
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

impl Bulk {
    fn new(nearby: bool, window: Option<Window>) -> Self {
        Self {
            mark: None,
            since: Instant::now(),
            rests_until: None,
            alarm: None,
            waiting: false,
            nearby,
            window,
            pace: None,
        }
    }

    /// `socket` brought `taken` bytes since the last time.
    fn brought(&mut self, socket: &TcpStream, taken: usize) {
        if crate::lab_knob!("GL_SAY", 0) != 0 {
            use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
            static ALL: AtomicU64 = AtomicU64::new(0);
            let before = ALL.fetch_add(taken as u64, Relaxed);
            if before >> 28 != (before + taken as u64) >> 28 {
                let counts: Vec<u64> = pace::SAYS.iter().map(|n| n.swap(0, Relaxed)).collect();
                eprintln!("SAY {} MiB nearby {} rtt {:?} window {} speed {:?} MB/s sent {:?} [nothing, much, slow, short, answers, kept, -, rests] {:?}", before >> 20, self.nearby,
                    crate::socket_options::sys::shortest_round_trip(socket.as_raw_fd()), if self.window.is_some() { "small" } else { "large" }, self.pace.as_ref().map(|p| p.speed() / 1_000_000),
                    crate::socket_options::sys::data_segments_sent(socket.as_raw_fd()), counts);
            }
        }
        if let Some(window) = &mut self.window {
            if window.is_due(taken) && window::Size::Large.make(socket) {
                self.window = None;
            }
        }
        if self.nearby {
            return;
        }
        let now = Instant::now();
        let since = std::mem::replace(&mut self.since, now);
        if self.rests_until.is_some_and(|until| now < until) {
            return;
        }
        let mark = mark_for(taken, now - since);
        if mark != self.mark && kernel_reports_the_rest() {
            self.set(socket, mark);
        }
    }

    fn waits(&mut self, socket: &TcpStream, cx: &mut Context<'_>) {
        if let Some(pace) = &mut self.pace {
            pace.ran_empty(socket, cx);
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

    fn stop(&mut self, socket: &TcpStream) {
        self.waiting = false;
        self.pace = None;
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
        let most = crate::lab_knob!("GL_SNDBUF", 0);
        if most > 0 {
            let _ = socket2::SockRef::from(&socket).set_send_buffer_size(most * 1024);
        }
        let unsent = crate::lab_knob!("GL_NOTSENT", 0);
        if unsent > 0 {
            let value = (unsent * 1024) as libc::c_int;
            // SAFETY: the descriptor is open, and the option is an int.
            unsafe {
                libc::setsockopt(
                    std::os::fd::AsRawFd::as_raw_fd(&socket),
                    libc::IPPROTO_TCP,
                    libc::TCP_NOTSENT_LOWAT,
                    (&raw const value).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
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
        if this.reads.holds(cx) {
            return Poll::Pending;
        }
        let held = output.filled().len();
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
    fn expect_small_pieces(&mut self) {
        self.reads.small_pieces = true;
    }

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
        if this.reads.holds(cx) {
            return Poll::Pending;
        }
        let held = output.filled().len();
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

    /// `client` as if its server were not on the same machine.
    fn distant(client: TcpStream) -> ServerSocket {
        ServerSocket {
            socket: client,
            reads: BulkReads::distant(),
        }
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
            let client: Box<dyn TransportStream> = Box::new(distant(client));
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
            // Nothing before the first MiB is in.
            assert!(marks[..7].iter().all(|mark| *mark == 1), "{marks:?}");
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
        let mut client = distant(client);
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
        let mut client = distant(client);
        client.reads.took(&client.socket, PROOF);
        assert!(mark_of(&client.socket) > 1);

        let RawRead::Socket(socket) = TransportStream::raw_read(&mut client) else {
            panic!("a bare socket hides itself");
        };
        assert_eq!(mark_of(socket), 1);
        Bulk::new(false, None).set(socket, Some(16 * 1024));
        let RawRead::Socket(socket) = TransportStream::raw_read(&mut client) else {
            panic!("a bare socket hides itself");
        };
        assert_eq!(mark_of(socket), 16 * 1024);
    }

    /// The kernel moves what there is, and a small window would only have it
    /// move less at a time.
    #[tokio::test]
    async fn the_window_is_the_systems_where_the_kernel_moves_the_bytes() {
        let (client, _server) = pair().await;
        let room = || get_int(client.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF).unwrap();
        let bring_much = |mut reads: BulkReads| {
            for _ in 0..40 {
                reads.took(&client, PROOF);
            }
        };
        let before = room();
        bring_much(BulkReads::by_the_kernel());
        assert_eq!(room(), before);
        bring_much(BulkReads::default());
        assert_eq!(room(), 2 * 208 * 1024);
    }

    /// Without the rest, a server that sends a few megabytes for each question
    /// would have the end of every answer waited for.
    #[tokio::test(start_paused = true)]
    async fn a_socket_rests_after_a_mark_was_waited_for_in_vain() {
        let (client, _server) = pair().await;
        let mut reads = BulkReads::distant();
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
