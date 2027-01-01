//! Linux: a TCP relay's directions, moved in the kernel.
//!
//! Where what is left of a direction goes from one TCP socket to another
//! unchanged, the bytes go through a pipe with `splice(2)` and never enter
//! this process. The inbound is a TCP socket; the outbound is one from its
//! first byte with freedom, and with VLESS Vision once that direction
//! switched to direct mode: a direct upload leaves past the TLS session as a
//! direct download arrives. Xray-core's `proxy.CopyRawConnIfExist` moves the
//! same downloads this way and copies the uploads.
//!
//! Xray-core parks its idle timers for 24 hours while it splices and adds the
//! transfer to its counters when it ends. Here every chunk that lands counts
//! as activity and reaches the counters at once, so `connIdle`, the two
//! half-close timeouts and the connection's traffic stay what they are on the
//! copying path.
//!
//! Xray-core's `xray.buf.splice` environment flag (`XRAY_BUF_SPLICE`) turns
//! it off: unset, `auto` and `enable` splice, anything else copies. Xray-core
//! reads the flag for its freedom outbound alone and splices Vision's direct
//! download whatever it says; here it stops every direction, so one switch
//! takes the kernel path out of a process that must not use it.

use std::cell::RefCell;
use std::ffi::OsStr;
use std::fs::File;
use std::future::{poll_fn, Future};
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::pin::pin;
use std::sync::OnceLock;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::tcp::{ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use xray_transport::{BoxedTransportStream, BulkReads, RawRead, RawWrite};

use super::shared::{Delivered, ReadSide, Rest, SharedStream, WriteSide};
use super::{
    copy_direction_with_counter, relay_until_done_or_idle, RelayActivity, RelayTimeouts,
    MIN_COPY_BUFFER_SIZE,
};
use crate::connection::ConnectionTraffic;

/// The pipe size asked for: Go's `maxSpliceSize`, which Xray-core's splice
/// runs with. A pipe counts what it holds in pieces, and a piece from a
/// network card may be no more than one packet.
const PIPE_CAPACITY: usize = 1024 * 1024;

/// The least a pipe has to hold for splicing through it to beat copying: a
/// pipe of the kernel's default size. Past `fs.pipe-user-pages-soft` (64 MiB
/// of pipes for one user) a process without `CAP_SYS_RESOURCE` gets pipes of
/// two pages, which would move a packet or two with each pair of calls.
const MIN_PIPE_CAPACITY: libc::c_int = 64 * 1024;
/// What a direction moves before its task lets the others of its thread run.
/// More than one that copies may (`super::TURN`): the kernel moves it for a
/// fraction of the cost, and whoever reads it is woken less often.
const TURN: usize = 2 * 1024 * 1024;

/// Empty pipes a thread keeps for the next bytes that come.
const KEPT_PIPES: usize = 4;

/// Xray-core's `UseFreedomSplice` flag and the name `NormalizeEnvName` gives
/// it; `EnvFlag.GetValue` looks the first up, then the second.
const SPLICE_FLAGS: [&str; 2] = ["xray.buf.splice", "XRAY_BUF_SPLICE"];

/// Whether this process splices: Xray-core's `reloadEnvSettings` on the first
/// of [`SPLICE_FLAGS`] that is set, read once.
fn splice_enabled() -> bool {
    #[cfg(test)]
    if let Some(forced) = tests::SPLICE_FLAG.with(std::cell::Cell::get) {
        return forced;
    }
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        let value = SPLICE_FLAGS.iter().find_map(std::env::var_os);
        splice_flag_enables(value.as_deref())
    })
}

/// `reloadEnvSettings`: an unset flag, `auto` and `enable` splice; any other
/// value, the empty one included, does not.
fn splice_flag_enables(value: Option<&OsStr>) -> bool {
    match value {
        None => true,
        Some(value) => value == "auto" || value == "enable",
    }
}

/// [`copy_bidirectional_with_idle_timeout_and_traffic`] for a TCP inbound,
/// with each direction spliced once the outbound carries it on a bare socket.
///
/// [`copy_bidirectional_with_idle_timeout_and_traffic`]: super::copy_bidirectional_with_idle_timeout_and_traffic
pub(crate) fn copy_bidirectional_with_splice<'a>(
    inbound: &'a mut TcpStream,
    outbound: &'a mut BoxedTransportStream,
    timeouts: &'a RelayTimeouts,
    buffer_size: usize,
    traffic: &'a ConnectionTraffic,
) -> impl Future<Output = io::Result<(u64, u64)>> + 'a {
    let (mut inbound_read, mut inbound_write) = inbound.split();
    let upload_size = outbound.whole_write(buffer_size);
    let outbound = SharedStream::new(outbound);
    async move {
        let activity = RelayActivity::default();
        let (up, down) = (&traffic.uplink_bytes, &traffic.downlink_bytes);
        let upload = pin!(copy_upload(
            &mut inbound_read,
            &outbound,
            upload_size,
            Delivered::new(up, &activity).beside(down),
        ));
        let download = pin!(copy_download(
            &outbound,
            &mut inbound_write,
            buffer_size,
            Delivered::new(down, &activity).beside(up),
        ));
        let idle = pin!(tokio::time::sleep(timeouts.conn_idle));
        relay_until_done_or_idle(upload, download, idle, &activity, timeouts).await
    }
}

/// The upload: copied until the stream settles on its socket, moved by the
/// kernel from there on, and copied again where the kernel would not.
fn copy_upload<'a, 's>(
    inbound: &'a mut ReadHalf<'s>,
    outbound: &'a SharedStream<'s>,
    buffer_size: usize,
    mut delivered: Delivered<'a>,
) -> impl Future<Output = io::Result<u64>> + use<'a, 's> {
    let mut writer = WriteSide(outbound);
    let mut sink = Rest::Undecided;
    async move {
        loop {
            // What the stream took is flushed when the copying hands over, so
            // nothing of it is behind what is spliced. The inbound is a
            // socket: an end its last read met is there again for the kernel.
            let copied = copy_direction_with_counter(
                inbound,
                &mut writer,
                &mut delivered,
                buffer_size,
                || {
                    if matches!(sink, Rest::Undecided) {
                        sink = if splice_enabled() {
                            outbound.sink()
                        } else {
                            Rest::Coded
                        };
                    }
                    matches!(sink, Rest::Socket)
                },
            );
            copied.await?;
            if !matches!(sink, Rest::Socket) {
                return Ok(delivered.total);
            }
            let passed = pass(
                Way::Up,
                &mut writer,
                &mut delivered,
                |passage, cx, outbound, delivered| match outbound.0.lock().raw_write() {
                    RawWrite::Socket(sink) => {
                        passage.poll_pass(cx, (*inbound).as_ref(), sink, delivered)
                    }
                    _ => Poll::Ready(Ok(Passed::Refused)),
                },
            );
            if passed.await? {
                return Ok(delivered.total);
            }
            sink = Rest::Coded;
        }
    }
}

/// [`copy_upload`] for the other direction. What the stream decoded before
/// its socket took over leaves through its reads, ahead of what is spliced.
/// A stream that settles in the middle of a read may have met its end in the
/// same read: the socket tells it again.
fn copy_download<'a, 's>(
    outbound: &'a SharedStream<'s>,
    inbound: &'a mut WriteHalf<'s>,
    buffer_size: usize,
    mut delivered: Delivered<'a>,
) -> impl Future<Output = io::Result<u64>> + use<'a, 's> {
    let mut reader = ReadSide(outbound);
    let mut source = Rest::Undecided;
    async move {
        loop {
            let copied = copy_direction_with_counter(
                &mut reader,
                inbound,
                &mut delivered,
                buffer_size,
                || {
                    if matches!(source, Rest::Undecided) {
                        source = if splice_enabled() {
                            outbound.source()
                        } else {
                            Rest::Coded
                        };
                    }
                    matches!(source, Rest::Socket)
                },
            );
            copied.await?;
            if !matches!(source, Rest::Socket) {
                return Ok(delivered.total);
            }
            let passed = pass(
                Way::Down,
                inbound,
                &mut delivered,
                |passage, cx, inbound, delivered| match outbound.lock().raw_read() {
                    RawRead::Socket(source) => {
                        let passed = passage.poll_pass(cx, source, inbound.as_ref(), delivered);
                        if let Poll::Ready(Ok(Passed::Refused)) = passed {
                            // What is copied from here on is waited for byte
                            // by byte.
                            passage.reads.stop(source);
                        }
                        passed
                    }
                    _ => Poll::Ready(Ok(Passed::Refused)),
                },
            );
            if passed.await? {
                return Ok(delivered.total);
            }
            source = Rest::Coded;
        }
    }
}

/// Has the kernel move the rest of a direction into `sink`, and tells whether
/// it moved all of it. Where it would not go on, what it had taken is written
/// when this returns.
///
/// The passage is this future's alone, so a direction that is copied has no
/// room for it.
fn pass<'f, 'c, W, P>(
    way: Way,
    sink: &'f mut W,
    delivered: &'f mut Delivered<'c>,
    mut poll: P,
) -> impl Future<Output = io::Result<bool>> + use<'f, 'c, W, P>
where
    W: AsyncWrite + Unpin,
    P: FnMut(&mut Passage, &mut Context<'_>, &W, &mut Delivered<'_>) -> Poll<io::Result<Passed>>,
{
    let mut passage = Passage::new(way);
    async move {
        let passed = poll_fn(|cx| poll(&mut passage, cx, sink, delivered)).await?;
        if let Passed::End = passed {
            sink.shutdown().await?;
            return Ok(true);
        }
        passage.rescue(sink, delivered).await?;
        Ok(false)
    }
}

/// Which direction a passage carries.
#[derive(Clone, Copy)]
enum Way {
    Up,
    Down,
}

/// How a passage came to its end.
enum Passed {
    /// The source is at its end, and all of it reached the sink.
    End,
    /// The kernel would not splice; the pipe may hold bytes.
    Refused,
}

/// One direction's way through the kernel: a pipe while there are bytes in
/// it. A connection that waits holds none, so what bounds the pipes is how
/// many directions have bytes under way at one moment, not how many are open.
struct Passage {
    pipe: Option<Pipe>,
    /// Bytes in the pipe.
    holds: usize,
    /// How much a server's socket wakes the relay for, on the way down.
    reads: BulkReads,
    way: Way,
}

impl Passage {
    fn new(way: Way) -> Self {
        Self {
            pipe: None,
            holds: 0,
            reads: Self::reads(),
            way,
        }
    }

    fn reads() -> BulkReads {
        #[cfg(test)]
        if tests::DISTANT.get() {
            return BulkReads::distant();
        }
        BulkReads::by_the_kernel()
    }

    /// Moves `source`'s bytes into `sink` until `source` ends, a turn at a
    /// time. The pipe is drained before it is filled again, so a fill that
    /// finds nothing means the source has nothing.
    fn poll_pass(
        &mut self,
        cx: &mut Context<'_>,
        source: &TcpStream,
        sink: &TcpStream,
        delivered: &mut Delivered<'_>,
    ) -> Poll<io::Result<Passed>> {
        let mut left = turn();
        loop {
            if self.holds == 0 {
                if left == 0 {
                    self.rest();
                    return poll_give_way(cx);
                }
                match source.poll_read_ready(cx) {
                    Poll::Ready(ready) => ready?,
                    Poll::Pending => {
                        if let Way::Down = self.way {
                            self.reads.waits(source, cx);
                        }
                        self.rest();
                        return Poll::Pending;
                    }
                }
                if self.pipe.is_none() {
                    self.pipe = take_pipe();
                }
                let Some(pipe) = &self.pipe else {
                    // No pipe to be had: copy.
                    return Poll::Ready(Ok(Passed::Refused));
                };
                let fill = || self.splice(source.as_fd(), pipe.write.as_fd(), left);
                match source.try_io(Interest::READABLE, fill) {
                    Ok(0) => {
                        self.rest();
                        return Poll::Ready(Ok(Passed::End));
                    }
                    Ok(filled) => {
                        if let Way::Down = self.way {
                            self.reads.took(source, filled);
                        }
                        self.holds = filled;
                        left = left.saturating_sub(filled);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(error) if refused(&error) => return Poll::Ready(Ok(Passed::Refused)),
                    Err(error) => return Poll::Ready(Err(error)),
                }
            }
            ready!(sink.poll_write_ready(cx))?;
            let Some(pipe) = &self.pipe else {
                unreachable!("what is held is held in the pipe");
            };
            let drain = || self.splice(pipe.read.as_fd(), sink.as_fd(), self.holds);
            match sink.try_io(Interest::WRITABLE, drain) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(moved) => {
                    #[cfg(test)]
                    tests::count_spliced(self.way, moved);
                    self.holds -= moved;
                    delivered.add(moved);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if refused(&error) => return Poll::Ready(Ok(Passed::Refused)),
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }

    /// Writes what the pipe holds, after the kernel would not go on. It was
    /// taken from the source already, so it goes ahead of what is copied.
    #[allow(clippy::manual_async_fn)] // it would hold its arguments twice
    fn rescue<'f, 'c, W>(
        &'f mut self,
        sink: &'f mut W,
        delivered: &'f mut Delivered<'c>,
    ) -> impl Future<Output = io::Result<()>> + use<'f, 'c, W>
    where
        W: AsyncWrite + Unpin,
    {
        async move {
            let Some(pipe) = self.pipe.take() else {
                return Ok(());
            };
            let mut rescued = vec![0; self.holds.min(MIN_COPY_BUFFER_SIZE)];
            while self.holds > 0 {
                let want = rescued.len().min(self.holds);
                let len = (&pipe.read).read(&mut rescued[..want])?;
                if len == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                sink.write_all(&rescued[..len]).await?;
                self.holds -= len;
                delivered.add(len);
            }
            Ok(())
        }
    }

    fn splice(&self, from: BorrowedFd<'_>, to: BorrowedFd<'_>, len: usize) -> io::Result<usize> {
        #[cfg(test)]
        tests::before_splice(self.way)?;
        splice(from, to, len)
    }

    /// Nothing is under way: the pipe is another direction's to use.
    fn rest(&mut self) {
        if let Some(pipe) = self.pipe.take() {
            keep_pipe(pipe);
        }
    }
}

fn turn() -> usize {
    #[cfg(test)]
    if let Some(turn) = tests::TURN_SEEN.with(std::cell::Cell::get) {
        return turn;
    }
    static IT: OnceLock<usize> = OnceLock::new();
    *IT.get_or_init(|| crate::policy::lab("GL_SPLICE_TURN", TURN))
}

/// Waits until the thread's other tasks, and its sockets, had their turn.
fn poll_give_way<T>(cx: &mut Context<'_>) -> Poll<T> {
    // Its first poll asks to be woken once the runtime has looked around, and
    // that is all of it that is needed.
    let _ = pin!(tokio::task::yield_now()).poll(cx);
    Poll::Pending
}

/// Whether the kernel declined to splice these descriptors at all, rather
/// than failed the transfer: no `splice_read` or `splice_write` for the
/// socket's protocol, or a sandbox without the call.
fn refused(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::EPERM | libc::EOPNOTSUPP)
    )
}

fn splice(from: BorrowedFd<'_>, to: BorrowedFd<'_>, len: usize) -> io::Result<usize> {
    loop {
        // SAFETY: both descriptors stay open for the call, and a null offset
        // is the one a pipe and a socket take.
        let moved = unsafe {
            libc::splice(
                from.as_raw_fd(),
                std::ptr::null_mut(),
                to.as_raw_fd(),
                std::ptr::null_mut(),
                len,
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        };
        if let Ok(moved) = usize::try_from(moved) {
            return Ok(moved);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

thread_local! {
    /// This thread's empty pipes, up to [`KEPT_PIPES`].
    static IDLE_PIPES: RefCell<Vec<Pipe>> = const { RefCell::new(Vec::new()) };
}

/// An empty pipe worth splicing through: a kept one, or a new one. `None`
/// when the kernel has none to give.
fn take_pipe() -> Option<Pipe> {
    IDLE_PIPES
        .with(|idle| idle.borrow_mut().pop())
        .or_else(|| Pipe::new().ok())
}

/// Keeps an empty pipe for the next bytes of any direction on this thread.
fn keep_pipe(pipe: Pipe) {
    IDLE_PIPES.with(|idle| {
        let mut idle = idle.borrow_mut();
        if idle.len() < KEPT_PIPES {
            idle.push(pipe);
        }
    });
}

/// What bytes are spliced through: two descriptors, and no memory of this
/// process.
struct Pipe {
    read: File,
    write: OwnedFd,
}

impl Pipe {
    fn new() -> io::Result<Self> {
        let mut ends: [RawFd; 2] = [0; 2];
        // SAFETY: `ends` is the two descriptors `pipe2` fills in.
        if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe2` just opened both, and nothing else owns them.
        let (read, write) =
            unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        // A larger pipe moves more with each call. The kernel refuses one
        // once the user's pipe pages are spent; the default size works too.
        // SAFETY: `write` is an open pipe, and the size is the int F_SETPIPE_SZ takes.
        unsafe {
            libc::fcntl(
                write.as_raw_fd(),
                libc::F_SETPIPE_SZ,
                PIPE_CAPACITY as libc::c_int,
            )
        };
        // SAFETY: `write` is an open pipe; F_GETPIPE_SZ takes no argument.
        let capacity = unsafe { libc::fcntl(write.as_raw_fd(), libc::F_GETPIPE_SZ) };
        #[cfg(test)]
        let capacity = tests::PIPE_CAPACITY_SEEN.with(|seen| seen.get().unwrap_or(capacity));
        if !worth_splicing_through(capacity) {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        Ok(Self {
            read: File::from(read),
            write,
        })
    }
}

fn worth_splicing_through(pipe_capacity: libc::c_int) -> bool {
    pipe_capacity >= MIN_PIPE_CAPACITY
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::pin::Pin;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use bytes::BytesMut;
    use ghostlane_atomic64::AtomicU64;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};
    use xray_proxy::vless::{VisionCommand, VisionPadding};

    use super::*;

    thread_local! {
        /// Bytes `splice` put into the clients' and the servers' sockets on
        /// this thread, the downloads' and the uploads'.
        static SPLICED: [Cell<u64>; 2] = const { [Cell::new(0), Cell::new(0)] };
        /// How many more `splice` calls of a download and of an upload
        /// succeed before each fails with EINVAL.
        static SPLICES_ALLOWED: [Cell<Option<usize>>; 2] =
            const { [Cell::new(None), Cell::new(None)] };
        /// What a direction moves in one turn on this thread, in place of
        /// [`TURN`].
        pub(super) static TURN_SEEN: Cell<Option<usize>> = const { Cell::new(None) };
        /// The size a new pipe reports on this thread, in place of its own.
        pub(super) static PIPE_CAPACITY_SEEN: Cell<Option<libc::c_int>> = const { Cell::new(None) };
        /// Whether the servers of this thread are not nearby, as those over
        /// the loopback are.
        pub(super) static DISTANT: Cell<bool> = const { Cell::new(false) };
        /// What the splice flag says on this thread, in place of the
        /// environment.
        pub(super) static SPLICE_FLAG: Cell<Option<bool>> = const { Cell::new(None) };
    }

    const fn slot(way: Way) -> usize {
        match way {
            Way::Down => 0,
            Way::Up => 1,
        }
    }

    pub(super) fn before_splice(way: Way) -> io::Result<()> {
        SPLICES_ALLOWED.with(|allowed| match allowed[slot(way)].get() {
            None => Ok(()),
            Some(0) => Err(io::Error::from_raw_os_error(libc::EINVAL)),
            Some(left) => {
                allowed[slot(way)].set(Some(left - 1));
                Ok(())
            }
        })
    }

    fn allow_splices(way: Way, allowed: Option<usize>) {
        SPLICES_ALLOWED.with(|left| left[slot(way)].set(allowed));
    }

    pub(super) fn count_spliced(way: Way, bytes: usize) {
        SPLICED.with(|spliced| {
            let spliced = &spliced[slot(way)];
            spliced.set(spliced.get() + bytes as u64);
        });
    }

    /// What was spliced of the downloads on this thread.
    fn spliced() -> u64 {
        SPLICED.with(|spliced| spliced[slot(Way::Down)].get())
    }

    /// What was spliced of the uploads on this thread.
    fn spliced_up() -> u64 {
        SPLICED.with(|spliced| spliced[slot(Way::Up)].get())
    }

    fn forget_spliced() {
        SPLICED.with(|spliced| spliced.iter().for_each(|way| way.set(0)));
    }

    fn idle_pipes() -> usize {
        IDLE_PIPES.with(|idle| idle.borrow().len())
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connect = TcpStream::connect(listener.local_addr().unwrap());
        let (connected, accepted) = tokio::join!(connect, listener.accept());
        (connected.unwrap(), accepted.unwrap().0)
    }

    /// Eight downloads that move fast and then go on in small pieces, as the
    /// streams of one QUIC connection do when all of them load at once. Their
    /// programs' sockets make the segments, so a download holds no more than
    /// the little it gathers for a write, and the relay sees to it that all
    /// of it leaves.
    #[tokio::test]
    async fn fast_downloads_in_small_pieces_hold_little() {
        const PIECE: usize = 6000;
        const GATHERS: isize = 32 * 1024;
        let held = || super::super::relay_buffer::tests::HELD.with(Cell::get);
        let keeps = |socket: &OwnedFd| socket2::SockRef::from(socket).tcp_cork().unwrap();
        let mut downloads = Vec::new();
        for _ in 0..8 {
            let (program, inbound) = tcp_pair().await;
            crate::policy::accepted(&inbound);
            let socket = inbound.as_fd().try_clone_to_owned().unwrap();
            let (server, outbound) = tokio::io::duplex(1 << 20);
            let relay = spawn_relay(
                inbound,
                Box::new(outbound),
                timeouts(Duration::from_secs(20)),
                Arc::default(),
            );
            downloads.push((server, program, socket, relay));
        }

        // It fills every read, from 4 KiB to seven of 128 KiB, so that no
        // small one at its end has the download pass for a slow one.
        let bulk = pattern((124 + 7 * 128) * 1024);
        let mut received = vec![0; bulk.len()];
        let (mut kept, mut gathered, mut rounds) = (0, 0, 0);
        // A machine that is busy with something else may let a download pause
        // and its piece leave before anybody looks.
        while kept == 0 || gathered == 0 || rounds < 3 {
            rounds += 1;
            assert!(rounds < 100, "no socket kept a piece");
            for (server, program, ..) in &mut downloads {
                let (sent, got) =
                    tokio::join!(server.write_all(&bulk), program.read_exact(&mut received));
                sent.and(got).unwrap();
                assert!(received == bulk);
            }
            for (server, ..) in &mut downloads {
                server.write_all(&[rounds; PIECE]).await.unwrap();
            }
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            gathered += held();
            assert!(held() <= 8 * GATHERS, "{} bytes", held());
            assert_eq!(held() % GATHERS, 0);
            for (_, program, socket, _) in &mut downloads {
                kept += usize::from(keeps(socket));
                program.read_exact(&mut received[..PIECE]).await.unwrap();
                assert_eq!(received[..PIECE], [rounds; PIECE]);
                assert!(!keeps(socket), "the system let it go by itself");
            }
        }
    }

    /// Bytes whose value depends on where they sit, so a reordering shows.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| (index.wrapping_mul(31) ^ (index >> 11)) as u8)
            .collect()
    }

    fn timeouts(idle: Duration) -> RelayTimeouts {
        RelayTimeouts::uniform(idle)
    }

    type Relay = tokio::task::JoinHandle<io::Result<(u64, u64)>>;

    fn spawn_relay(
        mut inbound: TcpStream,
        mut outbound: BoxedTransportStream,
        timeouts: RelayTimeouts,
        traffic: Arc<ConnectionTraffic>,
    ) -> Relay {
        tokio::spawn(async move {
            copy_bidirectional_with_splice(
                &mut inbound,
                &mut outbound,
                &timeouts,
                128 * 1024,
                &traffic,
            )
            .await
        })
    }

    /// One request up and `response` down through a relay over `outbound`,
    /// each side closing after it sent; returns what the client received.
    async fn exchange(
        outbound: BoxedTransportStream,
        mut server: TcpStream,
        response: Vec<u8>,
    ) -> (Vec<u8>, (u64, u64), Arc<ConnectionTraffic>) {
        let (mut client, inbound) = tcp_pair().await;
        let traffic = Arc::new(ConnectionTraffic::default());
        let relay = spawn_relay(
            inbound,
            outbound,
            timeouts(Duration::from_secs(20)),
            traffic.clone(),
        );
        let server = tokio::spawn(async move {
            let mut request = [0; 7];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"request");
            server.write_all(&response).await.unwrap();
            server.shutdown().await.unwrap();
            let mut rest = Vec::new();
            server.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
        });
        client.write_all(b"request").await.unwrap();
        let mut received = Vec::new();
        // The download has to end while the upload is still open.
        tokio::time::timeout(Duration::from_secs(30), client.read_to_end(&mut received))
            .await
            .expect("the server's close reaches the client")
            .unwrap();
        client.shutdown().await.unwrap();
        server.await.unwrap();
        let copied = relay.await.unwrap().unwrap();
        (received, copied, traffic)
    }

    #[tokio::test]
    async fn download_from_a_bare_socket_is_spliced_whole() {
        let (outbound, server) = tcp_pair().await;
        let response = pattern(5 * 1024 * 1024 + 123);

        let (received, copied, traffic) =
            exchange(Box::new(outbound), server, response.clone()).await;

        assert!(received == response, "download differs");
        assert_eq!(copied, (7, response.len() as u64));
        assert_eq!(traffic.uplink_bytes.load(Ordering::Relaxed), 7);
        assert_eq!(
            traffic.downlink_bytes.load(Ordering::Relaxed),
            response.len() as u64
        );
        assert_eq!(spliced(), response.len() as u64);
    }

    /// A fast download's socket wakes its reader for tens of kilobytes at a
    /// time, and its end, smaller than that, is not left in the socket. The
    /// clock moves only while everything waits, and then to the next alarm:
    /// the download runs without a relay's idle limit, which it would come to
    /// where the kernel is late with a packet.
    #[tokio::test(start_paused = true)]
    async fn the_end_of_a_fast_download_arrives_while_the_server_stays() {
        DISTANT.set(true);
        let (outbound, mut server) = tcp_pair().await;
        let watched = outbound.as_fd().try_clone_to_owned().unwrap();
        let (mut client, mut inbound) = tcp_pair().await;
        let download = tokio::spawn(async move {
            let mut outbound: BoxedTransportStream = Box::new(outbound);
            let delivered = Delivered {
                total: 0,
                counter: &AtomicU64::new(0),
                other: None,
                activity: &RelayActivity::default(),
            };
            let outbound = SharedStream::new(&mut outbound);
            copy_download(&outbound, &mut inbound.split().1, 128 * 1024, delivered).await
        });

        let bulk = pattern(32 * 1024 * 1024);
        let mut received = vec![0; bulk.len()];
        let mut most = 0;
        let (sent, _) = tokio::join!(server.write_all(&bulk), async {
            for piece in received.chunks_mut(64 * 1024) {
                client.read_exact(piece).await.unwrap();
                most = most.max(wakes_for(&watched));
            }
        });
        sent.unwrap();
        assert!(received == bulk, "download differs");
        assert!(most >= 16 * 1024, "{most}");

        let before = tokio::time::Instant::now();
        server.write_all(b"the end").await.unwrap();
        let mut end = [0; 7];
        client.read_exact(&mut end).await.unwrap();
        assert_eq!(&end, b"the end");
        assert!(before.elapsed() <= Duration::from_millis(4));
        // It may have come before the download went to wait for it.
        tokio::time::sleep(Duration::from_millis(4)).await;
        assert_eq!(wakes_for(&watched), 1);
        download.abort();
    }

    /// The kernel refuses in the middle of a fast download, whose socket wakes
    /// its reader for tens of kilobytes. What is copied from there on arrives
    /// whole, the little at its end too, while the server stays.
    #[tokio::test]
    async fn a_fast_download_the_kernel_refuses_wakes_for_any_byte_again() {
        DISTANT.set(true);
        let (outbound, mut server) = tcp_pair().await;
        let watched = outbound.as_fd().try_clone_to_owned().unwrap();
        let (mut client, mut inbound) = tcp_pair().await;
        let download = tokio::spawn(async move {
            let mut outbound: BoxedTransportStream = Box::new(outbound);
            let delivered = Delivered {
                total: 0,
                counter: &AtomicU64::new(0),
                other: None,
                activity: &RelayActivity::default(),
            };
            let outbound = SharedStream::new(&mut outbound);
            copy_download(&outbound, &mut inbound.split().1, 128 * 1024, delivered).await
        });

        let bulk = pattern(32 * 1024 * 1024);
        let mut received = vec![0; bulk.len()];
        let mut refused = false;
        let (sent, arrived) = tokio::join!(server.write_all(&bulk), async {
            for piece in received.chunks_mut(64 * 1024) {
                let read = client.read_exact(piece);
                tokio::time::timeout(Duration::from_secs(20), read).await??;
                if !refused && wakes_for(&watched) >= 16 * 1024 {
                    allow_splices(Way::Down, Some(0));
                    refused = true;
                }
            }
            io::Result::Ok(())
        });
        allow_splices(Way::Down, None);
        assert!(refused, "the download was never fast");
        sent.unwrap();
        arrived.expect("all of it arrives");
        assert!(received == bulk, "download differs");
        assert_eq!(wakes_for(&watched), 1);
        server.write_all(b"the end").await.unwrap();
        let mut end = [0; 7];
        let read = client.read_exact(&mut end);
        let read = tokio::time::timeout(Duration::from_secs(20), read).await;
        read.expect("the end arrives").unwrap();
        assert_eq!(&end, b"the end");
        download.abort();
    }

    /// How many bytes a socket wakes its reader for.
    fn wakes_for(socket: &OwnedFd) -> usize {
        let mut least: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&least) as libc::socklen_t;
        // SAFETY: the socket is open, and `least` and `len` describe a
        // writable `c_int`.
        let answer = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVLOWAT,
                (&raw mut least).cast(),
                &mut len,
            )
        };
        assert_eq!(answer, 0);
        usize::try_from(least).unwrap()
    }

    #[tokio::test]
    async fn stream_that_decodes_to_the_end_is_copied() {
        let (outbound, mut far) = tokio::io::duplex(64 * 1024);
        let (server, mut bridge) = tcp_pair().await;
        // The duplex stands for a stream that never is a socket; the bridge
        // joins it to a server that speaks TCP like the other tests'.
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut far, &mut bridge).await;
        });
        let response = pattern(1024 * 1024 + 5);

        let (received, copied, _) = exchange(Box::new(outbound), server, response.clone()).await;

        assert!(received == response, "download differs");
        assert_eq!(copied, (7, response.len() as u64));
        assert_eq!(spliced(), 0);
    }

    #[tokio::test]
    async fn refused_splice_falls_back_to_copying_without_losing_or_reordering() {
        // 0 refuses the first fill; 1 refuses the first drain, with the bytes
        // already in the pipe; the others refuse further into the download.
        for allowed in [0, 1, 2, 3, 8] {
            forget_spliced();
            allow_splices(Way::Down, Some(allowed));
            let (outbound, server) = tcp_pair().await;
            let response = pattern(3 * 1024 * 1024 + 17);

            let (received, copied, traffic) =
                exchange(Box::new(outbound), server, response.clone()).await;

            assert!(received == response, "download differs after {allowed}");
            assert_eq!(copied, (7, response.len() as u64));
            assert_eq!(
                traffic.downlink_bytes.load(Ordering::Relaxed),
                response.len() as u64
            );
            assert!(spliced() < response.len() as u64, "after {allowed}");
            assert_eq!(spliced() == 0, allowed < 2, "after {allowed}");
        }
        allow_splices(Way::Down, None);
    }

    #[tokio::test]
    async fn download_is_copied_when_the_kernel_hands_out_a_two_page_pipe() {
        assert!(worth_splicing_through(64 * 1024));
        assert!(!worth_splicing_through(64 * 1024 - 1));
        // What a pipe is past the user's soft limit of pipe pages.
        PIPE_CAPACITY_SEEN.with(|seen| seen.set(Some(8 * 1024)));
        let (outbound, server) = tcp_pair().await;
        let response = pattern(1024 * 1024 + 9);

        let (received, copied, _) = exchange(Box::new(outbound), server, response.clone()).await;

        PIPE_CAPACITY_SEEN.with(|seen| seen.set(None));
        assert!(received == response, "download differs");
        assert_eq!(copied, (7, response.len() as u64));
        assert_eq!(spliced(), 0);
    }

    /// `request` up and a short answer down through a relay over `outbound`,
    /// whose far end `server` is: the client closes after its request, and
    /// the server answers what it received.
    async fn upload(
        outbound: BoxedTransportStream,
        mut server: TcpStream,
        request: Vec<u8>,
    ) -> (Vec<u8>, (u64, u64), Arc<ConnectionTraffic>) {
        let (mut client, inbound) = tcp_pair().await;
        let traffic = Arc::new(ConnectionTraffic::default());
        let relay = spawn_relay(
            inbound,
            outbound,
            timeouts(Duration::from_secs(20)),
            traffic.clone(),
        );
        let server = tokio::spawn(async move {
            let mut received = Vec::new();
            // The upload has to end while the download is still open.
            tokio::time::timeout(Duration::from_secs(30), server.read_to_end(&mut received))
                .await
                .expect("the client's close reaches the server")
                .unwrap();
            server.write_all(b"answer").await.unwrap();
            server.shutdown().await.unwrap();
            received
        });
        client.write_all(&request).await.unwrap();
        client.shutdown().await.unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"answer");
        let received = server.await.unwrap();
        (received, relay.await.unwrap().unwrap(), traffic)
    }

    #[tokio::test]
    async fn upload_to_a_bare_socket_is_spliced_whole() {
        let (outbound, server) = tcp_pair().await;
        let request = pattern(5 * 1024 * 1024 + 123);

        let (received, copied, traffic) = upload(Box::new(outbound), server, request.clone()).await;

        assert!(received == request, "upload differs");
        assert_eq!(copied, (request.len() as u64, 6));
        assert_eq!(
            traffic.uplink_bytes.load(Ordering::Relaxed),
            request.len() as u64
        );
        assert_eq!(spliced_up(), request.len() as u64);
        assert_eq!(spliced(), 6);
    }

    #[tokio::test]
    async fn upload_into_a_stream_that_encodes_to_the_end_is_copied() {
        let (outbound, mut far) = tokio::io::duplex(64 * 1024);
        let (server, mut bridge) = tcp_pair().await;
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut far, &mut bridge).await;
        });
        let request = pattern(1024 * 1024 + 5);

        let (received, copied, _) = upload(Box::new(outbound), server, request.clone()).await;

        assert!(received == request, "upload differs");
        assert_eq!(copied, (request.len() as u64, 6));
        assert_eq!(spliced_up(), 0);
    }

    #[tokio::test]
    async fn refused_upload_falls_back_to_copying_without_losing_or_reordering() {
        for allowed in [0, 1, 2, 3, 8] {
            forget_spliced();
            allow_splices(Way::Up, Some(allowed));
            let (outbound, server) = tcp_pair().await;
            let request = pattern(3 * 1024 * 1024 + 17);

            let (received, copied, traffic) =
                upload(Box::new(outbound), server, request.clone()).await;

            assert!(received == request, "upload differs after {allowed}");
            assert_eq!(copied, (request.len() as u64, 6));
            assert_eq!(
                traffic.uplink_bytes.load(Ordering::Relaxed),
                request.len() as u64
            );
            assert!(spliced_up() < request.len() as u64, "after {allowed}");
            assert_eq!(spliced_up() == 0, allowed < 2, "after {allowed}");
        }
        allow_splices(Way::Up, None);
    }

    /// Inner TLS 1.3 as Vision's filter needs to see it: a ClientHello, the
    /// ServerHello that answers it, and records of application data.
    fn client_hello() -> Vec<u8> {
        let mut hello = vec![0x16, 3, 1, 0, 40, 1, 0, 0, 36];
        hello.resize(45, 7);
        hello
    }

    fn server_hello() -> Vec<u8> {
        // A 122-byte record: its session id is 32 bytes long, the suite
        // TLS_AES_128_GCM_SHA256 follows, and supported_versions names 1.3.
        let mut hello = vec![0x16, 3, 3, 0, 117, 2, 0, 0, 113, 3, 3];
        hello.resize(43, 9);
        hello.push(32);
        hello.resize(76, 9);
        hello.extend_from_slice(&[0x13, 0x01, 0]);
        hello.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        hello.resize(122, 0);
        hello
    }

    fn application_data(len: usize) -> Vec<u8> {
        let mut records = Vec::new();
        for piece in pattern(len).chunks(16_000) {
            records.extend_from_slice(&[0x17, 3, 3]);
            records.extend_from_slice(&(piece.len() as u16).to_be_bytes());
            records.extend_from_slice(piece);
        }
        records
    }

    /// The next of Vision's frames that carries anything: its command and
    /// what it carries.
    async fn read_frame(server: &mut TcpStream) -> (u8, Vec<u8>) {
        loop {
            let mut head = [0; 5];
            server.read_exact(&mut head).await.unwrap();
            let mut content = vec![0; usize::from(u16::from_be_bytes([head[1], head[2]]))];
            server.read_exact(&mut content).await.unwrap();
            let mut padding = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
            server.read_exact(&mut padding).await.unwrap();
            if !content.is_empty() {
                return (head[0], content);
            }
        }
    }

    #[tokio::test]
    async fn vision_upload_is_spliced_once_its_frame_that_says_direct_went() {
        const USER: [u8; 16] = [7; 16];
        let (carrier, mut server) = tcp_pair().await;
        let outbound = crate::outbound::vision_stream_for_tests(Box::new(carrier), USER);
        let (mut client, inbound) = tcp_pair().await;
        let traffic = Arc::new(ConnectionTraffic::default());
        let relay = spawn_relay(
            inbound,
            outbound,
            timeouts(Duration::from_secs(20)),
            traffic.clone(),
        );

        // The inner handshake, which is padded both ways.
        client.write_all(&client_hello()).await.unwrap();
        let mut user = [0; 16];
        server.read_exact(&mut user).await.unwrap();
        assert_eq!(user, USER);
        assert_eq!(
            read_frame(&mut server).await,
            (VisionCommand::Continue as u8, client_hello())
        );
        let mut answer = vec![0, 0];
        answer.extend_from_slice(
            &VisionPadding::new(USER, [0; 4])
                .pad(
                    BytesMut::from(&server_hello()[..]),
                    VisionCommand::Continue,
                    0,
                )
                .unwrap(),
        );
        server.write_all(&answer).await.unwrap();
        let mut hello = vec![0; server_hello().len()];
        client.read_exact(&mut hello).await.unwrap();
        assert!(hello == server_hello());

        // The first record of application data goes in the frame that says
        // the rest is direct. An upload behind it is the socket's.
        let request = application_data(100);
        client.write_all(&request).await.unwrap();
        assert_eq!(
            read_frame(&mut server).await,
            (VisionCommand::Direct as u8, request.clone())
        );
        let upload = application_data(6 * 1024 * 1024 + 77);
        let server = tokio::spawn(async move {
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.unwrap();
            server.shutdown().await.unwrap();
            received
        });
        client.write_all(&upload).await.unwrap();
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        let received = server.await.unwrap();
        let copied = relay.await.unwrap().unwrap();

        assert!(received == upload, "upload differs");
        let sent = (client_hello().len() + request.len() + upload.len()) as u64;
        assert_eq!(copied.0, sent);
        assert_eq!(traffic.uplink_bytes.load(Ordering::Relaxed), sent);
        // The handshake and the request were copied, and so were the reads
        // under way before the flush behind the frame was over.
        let copied_first = sent - spliced_up();
        assert!(
            copied_first <= 64 * 1024,
            "{copied_first} bytes were copied"
        );
    }

    #[tokio::test]
    async fn plain_vless_is_spliced_both_ways_behind_its_headers() {
        let (carrier, mut server) = tcp_pair().await;
        let outbound = crate::outbound::plain_vless_for_tests(Box::new(carrier), b"header");
        let (mut client, inbound) = tcp_pair().await;
        let traffic = Arc::new(ConnectionTraffic::default());
        let relay = spawn_relay(
            inbound,
            outbound,
            timeouts(Duration::from_secs(20)),
            traffic.clone(),
        );
        client.write_all(b"request").await.unwrap();
        let mut first = [0; 13];
        server.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"headerrequest");
        // The answer's header has three bytes of addons.
        server.write_all(&[0, 3, 9, 9, 9, b'x']).await.unwrap();
        let mut answer = [0; 1];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"x");

        let sent = pattern(3 * 1024 * 1024 + 7);
        let (mut client_read, mut client_write) = client.split();
        let (mut server_read, mut server_write) = server.split();
        let mut up = vec![0; sent.len()];
        let mut down = vec![0; sent.len()];
        let done = tokio::join!(
            client_write.write_all(&sent),
            server_write.write_all(&sent),
            server_read.read_exact(&mut up),
            client_read.read_exact(&mut down),
        );
        assert!(done.0.is_ok() && done.1.is_ok() && done.2.is_ok() && done.3.is_ok());
        assert!(up == sent, "upload differs");
        assert!(down == sent, "download differs");
        assert!(sent.len() as u64 - spliced_up() <= 8 * 1024);
        assert!(sent.len() as u64 - spliced() <= 8 * 1024);
        assert_eq!(
            traffic.uplink_bytes.load(Ordering::Relaxed),
            sent.len() as u64 + 7
        );
        assert_eq!(
            traffic.downlink_bytes.load(Ordering::Relaxed),
            sent.len() as u64 + 1
        );
        relay.abort();
    }

    #[tokio::test]
    async fn a_connection_that_waits_holds_no_pipe() {
        let (outbound, mut server) = tcp_pair().await;
        let (mut client, inbound) = tcp_pair().await;
        let relay = spawn_relay(
            inbound,
            Box::new(outbound),
            timeouts(Duration::from_secs(20)),
            Arc::default(),
        );
        assert_eq!(idle_pipes(), 0);
        let chunk = pattern(32 * 1024);
        let mut received = vec![0; chunk.len()];
        for _ in 0..3 {
            server.write_all(&chunk).await.unwrap();
            client.read_exact(&mut received).await.unwrap();
            assert!(received == chunk);
            client.write_all(&chunk).await.unwrap();
            server.read_exact(&mut received).await.unwrap();
            assert!(received == chunk);
        }
        // Both directions went through the kernel, one pipe after the other's
        // use of it, and it waits for the next bytes of any connection.
        tokio::task::yield_now().await;
        assert_eq!(spliced(), 3 * chunk.len() as u64);
        assert_eq!(spliced_up(), 3 * chunk.len() as u64);
        assert_eq!(idle_pipes(), 1);
        relay.abort();
    }

    #[tokio::test]
    async fn a_direction_gives_way_after_its_turn() {
        TURN_SEEN.with(|turn| turn.set(Some(16 * 1024)));
        let (source, mut far) = tcp_pair().await;
        let (sink, mut client) = tcp_pair().await;
        let sent = pattern(40 * 1024);
        far.write_all(&sent).await.unwrap();
        // All of it waits in the source's socket.
        let mut seen = vec![0; sent.len()];
        while source.peek(&mut seen).await.unwrap() < sent.len() {
            tokio::task::yield_now().await;
        }

        let counter = AtomicU64::default();
        let activity = RelayActivity::default();
        let mut delivered = Delivered {
            total: 0,
            counter: &counter,
            other: None,
            activity: &activity,
        };
        let mut passage = Passage::new(Way::Down);
        let mut turns = Vec::new();
        while delivered.total < sent.len() as u64 {
            let before = delivered.total;
            let passed =
                poll_fn(|cx| Poll::Ready(passage.poll_pass(cx, &source, &sink, &mut delivered)));
            assert!(passed.await.is_pending());
            turns.push(delivered.total - before);
            // Woken by itself: nothing else will.
            tokio::task::yield_now().await;
        }
        TURN_SEEN.with(|turn| turn.set(None));

        turns.retain(|moved| *moved > 0);
        assert_eq!(turns, [16 * 1024, 16 * 1024, 8 * 1024]);
        let mut received = vec![0; sent.len()];
        client.read_exact(&mut received).await.unwrap();
        assert!(received == sent);
    }

    /// Xray-core's `reloadEnvSettings`: only an unset flag, `auto` and
    /// `enable` splice, compared as they are.
    #[test]
    fn the_splice_flag_reads_as_xray_cores() {
        assert!(splice_flag_enables(None));
        for value in ["auto", "enable"] {
            assert!(splice_flag_enables(Some(OsStr::new(value))), "{value}");
        }
        for value in ["", "disable", "0", "false", "Enable", "AUTO", " enable"] {
            assert!(!splice_flag_enables(Some(OsStr::new(value))), "{value:?}");
        }
        assert_eq!(SPLICE_FLAGS, ["xray.buf.splice", "XRAY_BUF_SPLICE"]);
    }

    /// With the flag off a bare socket's download is copied like any other
    /// stream's, whole and counted.
    #[tokio::test]
    async fn download_is_copied_with_the_splice_flag_off() {
        SPLICE_FLAG.with(|flag| flag.set(Some(false)));
        let (outbound, server) = tcp_pair().await;
        let response = pattern(1024 * 1024 + 11);

        let (received, copied, traffic) =
            exchange(Box::new(outbound), server, response.clone()).await;

        SPLICE_FLAG.with(|flag| flag.set(None));
        assert!(received == response, "download differs");
        assert_eq!(copied, (7, response.len() as u64));
        assert_eq!(
            traffic.downlink_bytes.load(Ordering::Relaxed),
            response.len() as u64
        );
        assert_eq!(spliced(), 0);
    }

    #[tokio::test]
    async fn bytes_vision_decoded_before_direct_precede_the_spliced_ones() {
        const USER: [u8; 16] = [7; 16];
        let (carrier, mut server) = tcp_pair().await;
        let outbound = crate::outbound::vision_stream_for_tests(Box::new(carrier), USER);
        let (mut client, inbound) = tcp_pair().await;
        let traffic = Arc::new(ConnectionTraffic::default());
        let relay = spawn_relay(
            inbound,
            outbound,
            timeouts(Duration::from_secs(20)),
            traffic.clone(),
        );

        // The client speaks first, as it does before any server goes direct.
        client.write_all(b"request").await.unwrap();
        let mut padded_request = [0; 1];
        server.read_exact(&mut padded_request).await.unwrap();

        // A VLESS response header, a Vision block that ends in `Direct`, and
        // from there the raw stream. Its start shares a segment with the
        // block, so Vision reads it into its own buffer before the switch.
        let in_block = pattern(700);
        let raw = pattern(4 * 1024 * 1024 + 321);
        let mut first = vec![0, 0];
        first.extend_from_slice(
            &VisionPadding::new(USER, [0; 4])
                .pad(BytesMut::from(&in_block[..]), VisionCommand::Direct, 0)
                .unwrap(),
        );
        let block_end = first.len();
        first.extend_from_slice(&raw[..12 * 1024]);
        let server = tokio::spawn(async move {
            server.write_all(&first).await.unwrap();
            server.write_all(&raw[12 * 1024..]).await.unwrap();
            server.shutdown().await.unwrap();
            let mut rest = Vec::new();
            server.read_to_end(&mut rest).await.unwrap();
        });

        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        client.shutdown().await.unwrap();
        server.await.unwrap();
        let copied = relay.await.unwrap().unwrap();

        let expected = [in_block, pattern(4 * 1024 * 1024 + 321)].concat();
        assert!(received == expected, "download differs");
        assert_eq!(copied, (7, expected.len() as u64));
        assert_eq!(
            traffic.downlink_bytes.load(Ordering::Relaxed),
            expected.len() as u64
        );
        // Vision read 8 KiB at most past the response header: the block and
        // the raw bytes behind it. Those were copied, and so was the rest of
        // the read that was taking them out when they ran out (a read takes
        // what the stream has ready, up to its size, here 8 KiB). Everything
        // else was spliced.
        assert!(block_end < 8 * 1024);
        let copied_first = expected.len() as u64 - spliced();
        assert!(
            (701..=16 * 1024).contains(&copied_first),
            "{copied_first} bytes were copied"
        );
    }

    #[tokio::test]
    async fn held_header_still_leaves_when_the_server_goes_direct_before_any_upload() {
        const USER: [u8; 16] = [7; 16];
        let (carrier, mut server) = tcp_pair().await;
        let outbound = crate::outbound::vision_stream_for_tests(Box::new(carrier), USER);
        let (mut client, inbound) = tcp_pair().await;
        let relay = spawn_relay(
            inbound,
            outbound,
            timeouts(Duration::from_secs(20)),
            Arc::default(),
        );

        // No upload yet, and the server already switched its side to direct.
        let mut direct = vec![0, 0];
        direct.extend_from_slice(
            &VisionPadding::new(USER, [0; 4])
                .pad(BytesMut::from(&b"hello"[..]), VisionCommand::Direct, 0)
                .unwrap(),
        );
        server.write_all(&direct).await.unwrap();
        let mut hello = [0; 5];
        client.read_exact(&mut hello).await.unwrap();
        assert_eq!(&hello, b"hello");

        // Reads drive the wait for the first payload. Had the download left
        // them for the socket, the request would never reach the server.
        let mut request = [0; 1];
        tokio::time::timeout(Duration::from_secs(10), server.read_exact(&mut request))
            .await
            .expect("the held request leaves when its wait for a payload ends")
            .unwrap();

        // From there the download is the socket's, but for the one read
        // that was already waiting when the raw bytes came.
        let raw = pattern(256 * 1024);
        server.write_all(&raw).await.unwrap();
        let mut received = vec![0; raw.len()];
        client.read_exact(&mut received).await.unwrap();
        assert!(received == raw, "download differs");
        let read = raw.len() as u64 - spliced();
        let one_read = crate::policy::INITIAL_COPY_BUFFER_SIZE as u64;
        assert!(read <= one_read, "{read} bytes read");
        relay.abort();
    }

    #[tokio::test]
    async fn spliced_bytes_keep_the_connection_from_idling_out() {
        let (outbound, mut server) = tcp_pair().await;
        let (mut client, inbound) = tcp_pair().await;
        let idle = Duration::from_millis(1500);
        let relay = spawn_relay(inbound, Box::new(outbound), timeouts(idle), Arc::default());

        // Only the download moves, in steps shorter than the idle bound, for
        // longer than the bound in all.
        let started = tokio::time::Instant::now();
        let chunk = pattern(32 * 1024);
        let mut received = vec![0; chunk.len()];
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            server.write_all(&chunk).await.unwrap();
            client.read_exact(&mut received).await.unwrap();
            assert!(received == chunk);
        }
        assert!(started.elapsed() > idle);
        assert!(!relay.is_finished());
        assert_eq!(spliced(), 10 * chunk.len() as u64);

        // Then nothing moves, and the bound ends the relay.
        let ended = tokio::time::timeout(Duration::from_secs(10), relay)
            .await
            .expect("idle relay must end");
        assert_eq!(ended.unwrap().unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    /// Where a scripted stream's reads come from, as `raw_read` tells it.
    #[derive(Clone, Copy)]
    enum Mode {
        Undecided,
        Socket,
        Decoded,
    }

    enum Piece {
        /// Bytes, and the mode the stream is in from this read on.
        Bytes(Vec<u8>, Option<Mode>),
        End,
        Fail(io::ErrorKind),
    }

    /// A stream whose reads are all ready at once and that fails the test
    /// if it is read after it gave its end or an error.
    struct Scripted {
        pieces: std::collections::VecDeque<Piece>,
        mode: Mode,
        ended: bool,
        socket: TcpStream,
    }

    /// A stream that sends no record of its own shorter than `RECORD` while
    /// it is written `RECORD` bytes at a time or a multiple of it.
    #[derive(Default)]
    struct Framed(std::sync::Arc<Mutex<Vec<usize>>>);

    const RECORD: usize = 10_000;

    impl AsyncRead for Framed {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Framed {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().unwrap().push(input.len());
            Poll::Ready(Ok(input.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl xray_transport::TransportStream for Framed {
        fn whole_write(&self, most: usize) -> usize {
            most / RECORD * RECORD
        }
        fn poll_read_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            AsyncRead::poll_read(self, cx, output)
        }
        fn poll_write_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            AsyncWrite::poll_write(self, cx, input)
        }
    }

    /// An upload with more at hand than a relay writes at once is written in
    /// the lengths its stream asked for, by both relays.
    #[tokio::test]
    async fn a_fast_upload_is_written_in_whole_records() {
        const UPLOAD: usize = 2 << 20;
        let timeouts = RelayTimeouts::uniform(Duration::from_secs(10));
        for spliced in [true, false] {
            let (mut client, mut inbound) = tcp_pair().await;
            // All of it lies in the sockets before the relay starts.
            for socket in [&client, &inbound] {
                let socket = socket2::SockRef::from(socket);
                socket.set_send_buffer_size(UPLOAD).unwrap();
                socket.set_recv_buffer_size(UPLOAD).unwrap();
            }
            client.write_all(&pattern(UPLOAD / 4)).await.unwrap();
            client.shutdown().await.unwrap();
            let framed = Framed::default();
            let writes = framed.0.clone();
            let mut stream: BoxedTransportStream = Box::new(framed);
            let traffic = ConnectionTraffic::default();
            let relayed = if spliced {
                copy_bidirectional_with_splice(
                    &mut inbound,
                    &mut stream,
                    &timeouts,
                    128 * 1024,
                    &traffic,
                )
                .await
            } else {
                super::super::copy_bidirectional_with_idle_timeout_and_traffic(
                    &mut inbound,
                    &mut stream,
                    &timeouts,
                    128 * 1024,
                    &traffic,
                )
                .await
            };
            assert_eq!(relayed.unwrap().0, (UPLOAD / 4) as u64);
            let writes = writes.lock().unwrap().clone();
            let largest = 128 * 1024 / RECORD * RECORD;
            assert_eq!(writes.iter().max(), Some(&largest), "{writes:?}");
        }
    }

    impl AsyncRead for Scripted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            assert!(!self.ended, "read after the end or an error");
            match self.pieces.pop_front().expect("the script ran out") {
                Piece::Bytes(bytes, mode) => {
                    assert!(bytes.len() <= buf.remaining(), "a piece fits one read");
                    buf.put_slice(&bytes);
                    if let Some(mode) = mode {
                        self.mode = mode;
                    }
                    Poll::Ready(Ok(()))
                }
                Piece::End => {
                    self.ended = true;
                    Poll::Ready(Ok(()))
                }
                Piece::Fail(kind) => {
                    self.ended = true;
                    Poll::Ready(Err(kind.into()))
                }
            }
        }
    }

    impl AsyncWrite for Scripted {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            b: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl xray_transport::TransportStream for Scripted {
        fn poll_read_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            AsyncRead::poll_read(self, cx, output)
        }

        fn raw_read(&mut self) -> RawRead<'_> {
            match self.mode {
                Mode::Undecided => RawRead::NotYet,
                Mode::Socket => RawRead::Socket(&self.socket),
                Mode::Decoded => RawRead::Never,
            }
        }

        fn poll_write_direct(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(input.len()))
        }
    }

    /// `copy_download` over a scripted stream, whose first read settles its
    /// mode, takes the bytes and then meets `last` in the same read.
    async fn download_that_settles_then_ends(
        mode: Mode,
        last: Piece,
    ) -> (io::Result<u64>, Vec<u8>, Vec<u8>) {
        let (bridge, peer) = tcp_pair().await;
        // The socket under the stream has nothing more and is closed.
        drop(peer);
        let (mut client, mut inbound) = tcp_pair().await;
        let block = pattern(100);
        let raw = pattern(300);
        let mut stream: BoxedTransportStream = Box::new(Scripted {
            pieces: [
                Piece::Bytes(block.clone(), Some(mode)),
                Piece::Bytes(raw.clone(), None),
                last,
            ]
            .into(),
            mode: Mode::Undecided,
            ended: false,
            socket: bridge,
        });
        let outbound = SharedStream::new(&mut stream);
        let result = {
            let (_read, mut write) = inbound.split();
            let counter = AtomicU64::default();
            let activity = RelayActivity::default();
            let delivered = Delivered {
                total: 0,
                counter: &counter,
                other: None,
                activity: &activity,
            };
            tokio::time::timeout(
                Duration::from_secs(10),
                copy_download(&outbound, &mut write, 128 * 1024, delivered),
            )
            .await
            .expect("the download ends")
        };
        drop(inbound);
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        (result, received, [block, raw].concat())
    }

    #[tokio::test]
    async fn an_error_kept_by_the_read_that_settled_on_the_socket_is_returned() {
        let (result, received, sent) = download_that_settles_then_ends(
            Mode::Socket,
            Piece::Fail(io::ErrorKind::ConnectionReset),
        )
        .await;
        assert!(received == sent, "the bytes before the error are delivered");
        assert_eq!(
            result.expect_err("the error is not a clean end").kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    #[tokio::test]
    async fn an_end_kept_by_the_read_that_settled_on_decoding_closes_without_a_read() {
        let (result, received, sent) =
            download_that_settles_then_ends(Mode::Decoded, Piece::End).await;
        assert!(received == sent);
        assert_eq!(result.unwrap(), sent.len() as u64);
    }

    #[tokio::test]
    async fn an_error_kept_by_the_read_that_settled_on_decoding_is_returned() {
        let (result, received, sent) = download_that_settles_then_ends(
            Mode::Decoded,
            Piece::Fail(io::ErrorKind::ConnectionReset),
        )
        .await;
        assert!(received == sent);
        assert_eq!(
            result.expect_err("the error is returned").kind(),
            io::ErrorKind::ConnectionReset
        );
    }
}
