use std::future::{poll_fn, Future};
use std::io;
use std::pin::{pin, Pin};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use tokio::io::{split, AsyncRead, AsyncWrite, AsyncWriteExt};
#[cfg(test)]
use tokio::io::{ReadHalf, WriteHalf};
use tokio::time::{Instant, Sleep};
use xray_config::CoreConfig;

use self::pieces::KeepPieces;
use self::shared::Delivered;
use crate::connection::ConnectionTraffic;
use crate::outbound::TcpOutbound;

mod pieces;
mod relay_buffer;
mod shared;
#[cfg(test)]
mod size_tests;
#[cfg(target_os = "linux")]
mod splice;
mod split_relay;
mod tunnel;
#[cfg(target_os = "linux")]
pub(crate) use splice::copy_bidirectional_with_splice;
pub(crate) use split_relay::copy_split_with_idle_timeout;
pub(crate) use tunnel::copy_bidirectional_with_tunnel;
pub use tunnel::tunnel_options;

pub(crate) fn release_kept_buffers() -> usize {
    relay_buffer::relieve()
}

pub(crate) fn kept_buffer_bytes() -> usize {
    relay_buffer::kept_now()
}

pub(crate) fn mapped_buffer_bytes() -> usize {
    relay_buffer::mapped_now()
}

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const DEFAULT_UPLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(1);
const DEFAULT_DOWNLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(1);
const DEFAULT_COPY_BUFFER_SIZE: usize = 128 * 1024;
/// How long a relay task runs before the scheduler is likely to run another:
/// about a millisecond, a tokio worker's slice between polls of a busy flow.
const SCHEDULER_SLICE_MICROS: u64 = 1_000;
/// A constrained host's (a phone's) largest relay read, unless the config
/// sets `bufferSize`: what the phone's link brings in one scheduler slice,
/// 200 Mbit/s × 1 ms = 25,000 bytes, rounded up to the buffer size above,
/// 32 KiB. A larger read only holds more bytes waiting for the writer. Lab
/// runs found 32 KiB moves as fast as 128 KiB, at no CPU cost, and lowers
/// the macOS peak by 26 % (Reality) and 17 % (WebTunnel).
const CONSTRAINED_COPY_BUFFER_SIZE: usize =
    ((xray_transport::memory_budget::CONSTRAINED_BUDGET_RATE_BITS_PER_SECOND / 8
        * SCHEDULER_SLICE_MICROS
        / 1_000_000) as usize)
        .next_power_of_two();
const INITIAL_COPY_BUFFER_SIZE: usize = 4 * 1024;
const MIN_COPY_BUFFER_SIZE: usize = 1024;
const MAX_COPY_BUFFER_SIZE: usize = 1024 * 1024;
const COPY_FLUSH_THRESHOLD: usize = 64 * 1024;
const COPY_FLUSH_INTERVAL: Duration = Duration::from_millis(2);
/// How long a direction that moves fast gathers small pieces for one write.
const COPY_GATHER_INTERVAL: Duration = Duration::from_millis(1);
/// Takes a program's connection as it was accepted. What is written to it
/// leaves at once: Nagle's algorithm would hold a small piece back until the
/// program's system acknowledges the one before, and that waits 40 ms on Linux
/// and up to 200 ms elsewhere for something to send along.
pub(crate) fn accepted(stream: &tokio::net::TcpStream) {
    // Refused when the program has gone already, which the first read says.
    let _ = stream.set_nodelay(true);
}

/// What a direction moves without having to wait for more before its task lets
/// the others of its thread run ([`relay_buffer::RelayBuffer::turn_is_over`]).
/// A fast sender has more ready by the time this much is moved: without a
/// bound one download would hold the thread until the runtime's own budget is
/// spent, megabytes later, and with a few of them at once whatever is asked
/// for beside them would wait for all of that at every step.
const TURN: usize = 512 * 1024;

/// [`TURN`] of a download that waits in a socket of its own
/// ([`TransportStream::has_own_socket`](xray_transport::TransportStream::has_own_socket)).
/// To open what a cipher closed costs the thread ten times what it costs to
/// move it: eight downloads with turns of this size let others run every
/// quarter of a millisecond, and nothing is lost by it. Of a connection with
/// many streams each of them would hold megabytes.
const SHORT_TURN: usize = 64 * 1024;

/// How long the turns of a direction are.
#[derive(Clone, Copy)]
enum Turns {
    /// [`TURN`].
    Long,
    /// [`SHORT_TURN`].
    Short,
}

impl Turns {
    /// For the download from `outbound`.
    fn of(outbound: &shared::SharedStream<'_>) -> Self {
        if outbound.lock().has_own_socket() {
            Self::Short
        } else {
            Self::Long
        }
    }

    fn bytes(self) -> usize {
        match self {
            Self::Long => TURN,
            Self::Short => SHORT_TURN,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EffectivePolicy {
    pub handshake: Duration,
    pub conn_idle: Duration,
    pub uplink_only: Duration,
    pub downlink_only: Duration,
    pub buffer_size: Option<usize>,
}

impl Default for EffectivePolicy {
    fn default() -> Self {
        Self {
            handshake: DEFAULT_HANDSHAKE_TIMEOUT,
            conn_idle: DEFAULT_CONN_IDLE_TIMEOUT,
            uplink_only: DEFAULT_UPLINK_ONLY_TIMEOUT,
            downlink_only: DEFAULT_DOWNLINK_ONLY_TIMEOUT,
            buffer_size: None,
        }
    }
}

impl EffectivePolicy {
    /// Like the `connIdle` bound, each half-close phase takes the shorter of
    /// the inbound and outbound levels.
    pub(crate) fn relay_timeouts(self, outbound: Self) -> RelayTimeouts {
        RelayTimeouts {
            conn_idle: self.conn_idle.min(outbound.conn_idle),
            uplink_only: self.uplink_only.min(outbound.uplink_only),
            downlink_only: self.downlink_only.min(outbound.downlink_only),
        }
    }

    pub(crate) fn relay_buffer_size(self) -> usize {
        self.buffer_size
            .map(|size_kib| size_kib.saturating_mul(1024))
            .unwrap_or_else(default_copy_buffer_size)
            .clamp(MIN_COPY_BUFFER_SIZE, MAX_COPY_BUFFER_SIZE)
    }
}

/// The largest relay read when the config sets no `bufferSize`, by the
/// host's memory class.
fn default_copy_buffer_size() -> usize {
    copy_buffer_size_for(xray_transport::memory_class())
}

fn copy_buffer_size_for(class: xray_transport::MemoryClass) -> usize {
    match class {
        xray_transport::MemoryClass::Standard => DEFAULT_COPY_BUFFER_SIZE,
        xray_transport::MemoryClass::Constrained => CONSTRAINED_COPY_BUFFER_SIZE,
    }
}

/// Inactivity bounds of one relayed stream. As in Xray-core's outbound
/// handlers, `conn_idle` applies while both directions are open; once the
/// client finished sending, the timer switches to `downlink_only`, and once
/// the server finished sending, to `uplink_only`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RelayTimeouts {
    pub conn_idle: Duration,
    pub uplink_only: Duration,
    pub downlink_only: Duration,
}

impl RelayTimeouts {
    #[cfg(test)]
    pub(crate) fn uniform(timeout: Duration) -> Self {
        Self {
            conn_idle: timeout,
            uplink_only: timeout,
            downlink_only: timeout,
        }
    }
}

const ACCEPT_BACKOFF_INITIAL_DELAY: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX_DELAY: Duration = Duration::from_secs(1);

// A client that resets while queued in the backlog surfaces ECONNABORTED from
// accept(); that is not resource exhaustion, so pausing the listener for it
// would stall unrelated clients (Go's poller retries it silently).
pub(crate) fn accept_error_wants_backoff(kind: io::ErrorKind) -> bool {
    kind != io::ErrorKind::ConnectionAborted
}

// Accept errors such as EMFILE stay hot until fds free up; retrying without a
// pause turns the listener loop into a busy spin that starves the process.
#[derive(Debug, Default)]
pub(crate) struct AcceptBackoff {
    delay: Option<Duration>,
}

impl AcceptBackoff {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn next_delay(&mut self) -> Duration {
        let delay = self.delay.unwrap_or(ACCEPT_BACKOFF_INITIAL_DELAY);
        self.delay = Some((delay * 2).min(ACCEPT_BACKOFF_MAX_DELAY));
        delay
    }

    pub(crate) fn reset(&mut self) {
        self.delay = None;
    }

    pub(crate) fn is_backing_off(&self) -> bool {
        self.delay.is_some()
    }
}

pub(crate) fn effective_policy_for_level(
    config: &CoreConfig,
    level: Option<u32>,
) -> EffectivePolicy {
    let level = level.unwrap_or(0);
    let Some(policy) = config.policy.levels.get(&level) else {
        return EffectivePolicy::default();
    };
    let defaults = EffectivePolicy::default();
    EffectivePolicy {
        handshake: policy.handshake.map(seconds).unwrap_or(defaults.handshake),
        conn_idle: policy.conn_idle.map(seconds).unwrap_or(defaults.conn_idle),
        uplink_only: policy
            .uplink_only
            .map(seconds)
            .unwrap_or(defaults.uplink_only),
        downlink_only: policy
            .downlink_only
            .map(seconds)
            .unwrap_or(defaults.downlink_only),
        buffer_size: policy
            .buffer_size
            .and_then(|size| usize::try_from(size).ok())
            .filter(|size| *size > 0),
    }
}

/// Policy for a pending TCP open. The tunnel outbounds treat a zero
/// handshake as no policy deadline and keep their own transport limits.
pub(crate) fn tcp_outbound_policy(
    config: &CoreConfig,
    inbound: EffectivePolicy,
    outbound: &TcpOutbound,
) -> (Option<Duration>, EffectivePolicy) {
    let outbound = outbound.primary();
    let level = match outbound {
        TcpOutbound::Freedom(_) => return (Some(inbound.handshake), inbound),
        TcpOutbound::Hysteria(_)
        | TcpOutbound::Tuic(_)
        | TcpOutbound::Wireguard(_)
        | TcpOutbound::Masque(_) => 0,
        TcpOutbound::Trojan(outbound) => outbound.level(),
        TcpOutbound::Anytls(outbound) => outbound.level(),
        TcpOutbound::Socks(outbound) => outbound.level(),
        TcpOutbound::Http(outbound) => outbound.level(),
        TcpOutbound::Vmess(outbound) => outbound.level(),
        TcpOutbound::Shadowsocks2022(outbound) => outbound.level(),
        TcpOutbound::Vless(outbound) => outbound.user().level,
        TcpOutbound::Chained { .. } => unreachable!("primary outbound is never a chain wrapper"),
    };
    let policy = effective_policy_for_level(config, Some(level));
    let handshake = policy.handshake;
    let open_timeout = match outbound {
        TcpOutbound::Masque(_) => {
            (!handshake.is_zero()).then(|| crate::outbound::masque::open_timeout(handshake))
        }
        TcpOutbound::Hysteria(_) | TcpOutbound::Tuic(_) | TcpOutbound::Wireguard(_) => {
            (!handshake.is_zero()).then_some(handshake)
        }
        _ => Some(handshake),
    };
    (open_timeout, policy)
}

/// `future` under `timeout`, or to its end without one: `None` when the
/// timeout ran out first.
///
/// What it returns is `future` itself with the timer beside it. An `async fn`
/// here held `future` twice, as its argument and where it awaited it, and
/// every flow kept the largest future it passes through here at that size.
pub(crate) fn await_with_optional_timeout<F>(
    timeout: Option<Duration>,
    future: F,
) -> impl std::future::Future<Output = Option<F::Output>>
where
    F: std::future::Future,
{
    use futures_util::future::Either;
    use futures_util::FutureExt as _;

    match timeout {
        Some(timeout) => Either::Left(tokio::time::timeout(timeout, future).map(Result::ok)),
        None => Either::Right(future.map(Some)),
    }
}

fn seconds(value: u32) -> Duration {
    Duration::from_secs(u64::from(value))
}

/// A relay whose traffic nobody counts.
#[cfg(test)]
pub(crate) async fn copy_bidirectional_with_idle_timeout<A>(
    client: &mut A,
    mut outbound: xray_transport::BoxedTransportStream,
    timeouts: RelayTimeouts,
    buffer_size: usize,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
{
    let traffic = ConnectionTraffic::default();
    copy_bidirectional_with_idle_timeout_and_traffic(
        client,
        &mut outbound,
        &timeouts,
        buffer_size,
        &traffic,
    )
    .await
}

/// Relays between a client and the outbound's stream, which says how much of
/// an upload it is given at a time.
///
/// The relay itself, not a future around it: a second one would hold the
/// arguments again for as long as the connection lives. Like every future
/// here that lives that long, it is a block that uses its arguments where they
/// are. An `async fn` moves them into variables of its own and keeps the room
/// of both, and with a relay inside a relay's task inside a connection's that
/// was half of what a quiet connection held.
pub(crate) fn copy_bidirectional_with_idle_timeout_and_traffic<'a, A>(
    client: &'a mut A,
    outbound: &'a mut xray_transport::BoxedTransportStream,
    timeouts: &'a RelayTimeouts,
    buffer_size: usize,
    traffic: &'a ConnectionTraffic,
) -> impl Future<Output = io::Result<(u64, u64)>> + 'a
where
    A: AsyncRead + AsyncWrite + Unpin,
{
    let upload_size = outbound.whole_write(buffer_size);
    let (mut client_read, mut client_write) = split(client);
    // Its write side is asked to encrypt an upload where that is, which half
    // of any stream cannot be.
    let outbound = shared::SharedStream::new(outbound);
    async move {
        let activity = RelayActivity::default();
        let (up, down) = (&traffic.uplink_bytes, &traffic.downlink_bytes);
        let mut write = shared::WriteSide(&outbound);
        let mut uplink = Delivered::new(up, &activity).beside(down);
        let upload = pin!(copy_direction_with_counter(
            &mut client_read,
            &mut write,
            &mut uplink,
            upload_size,
            Turns::Long,
            to_the_end,
        ));
        let mut read = shared::ReadSide(&outbound);
        let mut downlink = Delivered::new(down, &activity).beside(up);
        let download = pin!(copy_direction_with_counter(
            &mut read,
            &mut client_write,
            &mut downlink,
            buffer_size,
            Turns::of(&outbound),
            to_the_end,
        ));
        let idle = pin!(tokio::time::sleep(timeouts.conn_idle));
        relay_until_done_or_idle(upload, download, idle, &activity, timeouts).await
    }
}

/// Whether a direction of a relay has moved bytes since the relay's idle
/// timer last asked.
///
/// The directions and the timer are parts of one future, polled by one task:
/// a direction moves bytes only while that future is being polled, and the
/// future asks after it has polled them. So a mark is enough, where a channel
/// between the directions and the timer cost every connection its own
/// allocations and woke the task once more for every burst it relayed.
#[derive(Default)]
struct RelayActivity {
    moved: std::sync::atomic::AtomicBool,
    /// Whether the client takes no more of the download for now.
    client_waits: std::sync::atomic::AtomicBool,
}

impl RelayActivity {
    /// Whether a direction recorded bytes since the last call.
    fn take(&self) -> bool {
        // One task polls the directions and asks: nothing runs between the
        // load and the store.
        let moved = self.moved.load(std::sync::atomic::Ordering::Relaxed);
        if moved {
            self.moved
                .store(false, std::sync::atomic::Ordering::Relaxed);
        }
        moved
    }

    /// Says whether the download waits for the client, which has not read
    /// what it was sent.
    fn wait_for_client(&self, waits: bool) {
        self.client_waits
            .store(waits, std::sync::atomic::Ordering::Relaxed);
    }

    fn client_waits(&self) -> bool {
        self.client_waits.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Runs the two directions of a relay to their ends under its inactivity
/// bounds. Each direction marks what it moved on `activity`, and `idle` is
/// the timer of the first bound, set.
///
/// The directions and the timer are pinned where their relay made them. Taken
/// by value they would be held twice for as long as the relay runs, once as
/// this function received them and once where it pinned them: the largest
/// things a connection that carries nothing keeps.
fn relay_until_done_or_idle<'a>(
    mut a_to_b: Pin<&'a mut impl Future<Output = io::Result<u64>>>,
    mut b_to_a: Pin<&'a mut impl Future<Output = io::Result<u64>>>,
    mut idle: Pin<&'a mut Sleep>,
    activity: &'a RelayActivity,
    timeouts: &'a RelayTimeouts,
) -> impl Future<Output = io::Result<(u64, u64)>> + 'a {
    // The direction that has ended, whether it was `a`'s, with its bytes.
    let mut ended: Option<(bool, u64)> = None;
    let mut client_waits = false;
    // The direction polled first changes with every poll. A direction with
    // bytes always at hand could otherwise spend the whole of the task's
    // budget on each of them and leave the other none.
    let mut a_first = false;

    poll_fn(move |cx| {
        a_first = !a_first;
        // A direction that ends changes which bound applies, and the bound
        // counts from that moment, as it does from any byte moved.
        let mut restart = false;
        for a_turn in [a_first, !a_first] {
            let other = match ended {
                Some((a, _)) if a == a_turn => continue,
                Some((_, total)) => Some(total),
                None => None,
            };
            let polled = if a_turn {
                a_to_b.as_mut().poll(cx)
            } else {
                b_to_a.as_mut().poll(cx)
            };
            let Poll::Ready(total) = polled else {
                continue;
            };
            let total = total?;
            if let Some(other) = other {
                return Poll::Ready(Ok(if a_turn {
                    (total, other)
                } else {
                    (other, total)
                }));
            }
            ended = Some((a_turn, total));
            restart = true;
        }
        let bound = match ended {
            Some((true, _)) => timeouts.downlink_only,
            Some((false, _)) => timeouts.uplink_only,
            None => timeouts.conn_idle,
        };
        // A client that has ended its upload may still read slowly. What is
        // left of the download is held for it as long as anything is.
        if client_waits != activity.client_waits() {
            client_waits = !client_waits;
            restart = true;
        }
        let bound = if client_waits {
            timeouts.conn_idle
        } else {
            bound
        };
        // Asked before the timer is, so bytes moved in this poll keep a
        // timer that came due during it from ending the relay.
        if activity.take() || restart {
            idle.as_mut().reset(Instant::now() + bound);
        }
        idle.as_mut().poll(cx).map(|()| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection idle timeout",
            ))
        })
    })
}

#[cfg(test)]
async fn copy_direction<R, W>(
    reader: &mut ReadHalf<R>,
    writer: &mut WriteHalf<W>,
    activity: &RelayActivity,
    buffer_size: usize,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let counter = ghostlane_atomic64::AtomicU64::new(0);
    let mut delivered = Delivered::new(&counter, activity);
    let turns = Turns::Long;
    copy_direction_with_counter(
        reader,
        writer,
        &mut delivered,
        buffer_size,
        turns,
        to_the_end,
    )
    .await
}

trait CopyActivity {
    fn record(&mut self, bytes: usize);
}
impl CopyActivity for &RelayActivity {
    #[inline]
    fn record(&mut self, _: usize) {
        self.moved.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// A direction nobody takes over: it is copied until its reader ends.
fn to_the_end() -> bool {
    false
}

/// The timer of a direction with bytes that wait: those its writer, or the
/// writer's system, may still hold, or those that a read of a fast direction
/// gathers. It is made when the first of them comes and gone once it has run
/// out, so a direction that waits for its reader has none: a timer in every
/// direction's future was a quarter of what a quiet connection's relay took.
#[derive(Default)]
struct Deadline(Option<Pin<Box<Sleep>>>);

impl Deadline {
    /// Begins to count, unless it counts for bytes that came before.
    fn start(&mut self, after: Duration) {
        if self.0.is_none() {
            self.set(after);
        }
    }

    /// Begins to count from now.
    fn set(&mut self, after: Duration) {
        let at = Instant::now() + after;
        match &mut self.0 {
            Some(timer) => timer.as_mut().reset(at),
            None => self.0 = Some(Box::pin(tokio::time::sleep_until(at))),
        }
    }

    /// Whether the time is up. It is told once.
    fn poll_passed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(timer) = &mut self.0 else {
            return Poll::Pending;
        };
        ready!(timer.as_mut().poll(cx));
        self.0 = None;
        Poll::Ready(())
    }
}

/// What a direction goes on with.
enum Next {
    /// A read brought this many bytes; none is the reader's end.
    Read(usize),
    /// Bytes have waited for as long as they may.
    Due,
}

/// Copies `reader` to `writer` until the reader ends, then ends the writer.
/// Returns all that was `delivered`.
///
/// `taken_over` is asked before each read. Once it says so the copying stops
/// between two reads: what the writer took is flushed, the reader and the
/// writer stay open, and the caller moves the rest. An end that the last read
/// met behind its bytes is not told then, so the caller's reader has to be
/// one that tells its end again, as a socket does.
fn copy_direction_with_counter<'a, 'c, R, W, A, T>(
    reader: &'a mut R,
    writer: &'a mut W,
    delivered: &'a mut Delivered<'c, A>,
    buffer_size: usize,
    turns: Turns,
    mut taken_over: T,
) -> impl Future<Output = io::Result<u64>> + use<'a, 'c, R, W, A, T>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + KeepPieces + Unpin,
    A: CopyActivity,
    T: FnMut() -> bool,
{
    // A read borrows a buffer sized for it from the process's pool and gives
    // it back once its bytes are written (`relay_buffer`): reads start small
    // so idle and chatty connections stay cheap, and double toward the cap
    // only while they keep filling. Bytes beyond the flow's floor, in the
    // buffer and in the writer until it is flushed, are taken from the
    // process's byte budget.
    let buffer_cap = buffer_size.clamp(MIN_COPY_BUFFER_SIZE, MAX_COPY_BUFFER_SIZE);
    let mut buffer = relay_buffer::RelayBuffer::new(
        buffer_cap,
        &relay_buffer::PROCESS_POOL,
        xray_transport::memory_budget::ByteBudget::process(),
    );
    async move {
        let mut deadline = Deadline::default();
        loop {
            let taken = taken_over();
            // Whether nothing may wait any longer: neither what the reads
            // gathered nor what the writer or its system may still hold.
            let mut due = taken;
            let len = if taken {
                0
            } else {
                // What the writer may still hold leaves no room within the
                // budget for even the smallest read: it gives those bytes up
                // first.
                if buffer.must_flush() {
                    writer.flush().await?;
                    buffer.flushed();
                }
                // Known before the read, which goes by it: the system that
                // puts together what it is given is given it sooner.
                if buffer.is_fast() && !buffer.writer_keeps {
                    buffer.writer_keeps = writer.keep_pieces(true);
                }
                match poll_fn(|cx| poll_next(cx, reader, &mut buffer, &mut deadline)).await? {
                    Next::Read(0) => {
                        if buffer.unflushed() > 0 {
                            writer.flush().await?;
                            buffer.flushed();
                        }
                        writer.shutdown().await?;
                        return Ok(delivered.total);
                    }
                    Next::Read(len) => {
                        buffer.more_came(delivered.by_the_other());
                        len
                    }
                    Next::Due => {
                        due = true;
                        buffer.time_is_up(delivered.by_the_other())
                    }
                }
            };

            let mut full = false;
            if len > 0 {
                write_out(writer, &mut buffer, len).await?;
                let was_clean = buffer.unflushed() == 0;
                buffer.written(len);
                delivered.add(len);
                full = buffer.unflushed() >= COPY_FLUSH_THRESHOLD;
                if full {
                    buffer.moved_much();
                }
                if due {
                    // None of it stays behind.
                } else if !buffer.writer_keeps {
                    if was_clean && !full {
                        deadline.set(COPY_FLUSH_INTERVAL);
                    }
                } else if full {
                    // All has left but the end, which fills no segment.
                    deadline.set(COPY_GATHER_INTERVAL);
                } else {
                    deadline.start(COPY_GATHER_INTERVAL);
                }
            }
            if (due || full) && buffer.unflushed() > 0 {
                writer.flush().await?;
                buffer.flushed();
            }
            if due && buffer.writer_keeps {
                buffer.writer_keeps = writer.keep_pieces(false);
            }
            if taken {
                return match buffer.take_end() {
                    Some(Err(error)) => Err(error),
                    _ => Ok(delivered.total),
                };
            }
            if buffer.turn_is_over(turns) {
                tokio::task::yield_now().await;
            }
        }
    }
}

/// Writes the `len` bytes of the last read. The writer may have done something
/// else with them where they are.
fn write_out<'a, 'p, W>(
    writer: &'a mut W,
    buffer: &'a mut relay_buffer::RelayBuffer<'p>,
    len: usize,
) -> impl Future<Output = io::Result<()>> + use<'a, 'p, W>
where
    W: AsyncWrite + KeepPieces + Unpin,
{
    // A relay's task keeps the room of this for as long as it lives.
    let (mut written, len) = (0, len as u32);
    poll_fn(move |cx| {
        while written < len {
            let rest = &mut buffer.whole()[written as usize..];
            let left = (len - written) as usize;
            match ready!(Pin::new(&mut *writer).poll_write_in_place(cx, rest, left))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                took => written += took as u32,
            }
        }
        Poll::Ready(Ok(()))
    })
}

/// The next read of a direction, or the end of the time that what it read
/// before may wait.
fn poll_next<R>(
    cx: &mut Context<'_>,
    reader: &mut R,
    buffer: &mut relay_buffer::RelayBuffer<'_>,
    deadline: &mut Deadline,
) -> Poll<io::Result<Next>>
where
    R: AsyncRead + Unpin,
{
    let gathered = buffer.gathered();
    let waits = gathered + buffer.unflushed() > 0 || buffer.writer_keeps;
    // Asked first: a reader that always has a few bytes more does not keep
    // the ones before them.
    if deadline.poll_passed(cx).is_ready() && waits {
        return Poll::Ready(Ok(Next::Due));
    }
    let read = buffer.poll_read(cx, Pin::new(reader));
    if read.is_pending() && gathered == 0 && buffer.gathered() > 0 {
        // The read began to gather, and its time runs from here, or from the
        // bytes before it that the writer's system still has.
        if buffer.writer_keeps {
            deadline.start(COPY_GATHER_INTERVAL);
        } else {
            deadline.set(COPY_GATHER_INTERVAL);
        }
        ready!(deadline.poll_passed(cx));
        return Poll::Ready(Ok(Next::Due));
    }
    read.map_ok(Next::Read)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use std::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use xray_config::{
        CoreConfig, OutboundConfig, OutboundSettings, PolicyConfig, PolicyLevelConfig,
        StreamSecurity, StreamSettings, StreamTransport,
    };

    use super::{
        copy_bidirectional_with_idle_timeout, copy_direction, effective_policy_for_level,
        AcceptBackoff, RelayActivity, RelayTimeouts, Turns, TURN,
    };

    #[derive(Default)]
    struct RecordingWriteState {
        bytes_written: usize,
        write_lengths: Vec<usize>,
        flushes: usize,
        shutdowns: usize,
    }

    struct RecordingIo {
        state: Arc<Mutex<RecordingWriteState>>,
    }

    struct ChunkedReadIo {
        remaining: usize,
        chunk_size: usize,
    }

    impl AsyncRead for ChunkedReadIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let len = self.remaining.min(self.chunk_size).min(buf.remaining());
            buf.initialize_unfilled_to(len).fill(0);
            buf.advance(len);
            self.remaining -= len;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ChunkedReadIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for RecordingIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for RecordingIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let mut state = self.state.lock().unwrap();
            state.bytes_written += buf.len();
            state.write_lengths.push(buf.len());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.state.lock().unwrap().flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.state.lock().unwrap().shutdowns += 1;
            Poll::Ready(Ok(()))
        }
    }

    fn config_with_policy(level: u32, policy: PolicyLevelConfig) -> CoreConfig {
        CoreConfig {
            inbounds: Vec::new(),
            outbounds: vec![OutboundConfig {
                mux: None,
                tag: Some("direct".to_owned()),
                proxy_settings: None,
                stream: StreamSettings {
                    tcp_proxy_protocol: None,
                    network: xray_config::Network::Tcp,
                    transport: StreamTransport::Raw,
                    security: StreamSecurity::None,
                    quic_params: None,
                    tcp_fragment: None,
                    tcp_header_custom: None,
                    udp_header_custom: None,
                    tcp_sudoku: None,
                    tcp_xmc: None,
                    udp_xdns: None,
                    udp_realm: None,
                    udp_xicmp: None,
                    udp_relay: None,
                    udp_salamander: None,
                    raw_http_header: None,
                    udp_sudoku: None,
                    udp_noise: None,
                    socket_options: None,
                },
                settings: OutboundSettings::Freedom(Default::default()),
            }],
            default_outbound_tag: Some("direct".to_owned()),
            routing: Default::default(),
            observatory: None,
            burst_observatory: None,
            dns: Default::default(),
            policy: PolicyConfig {
                levels: BTreeMap::from([(level, policy)]),
                system: Default::default(),
            },
        }
    }

    #[test]
    fn effective_policy_uses_configured_level_values() {
        let config = config_with_policy(
            7,
            PolicyLevelConfig {
                handshake: Some(3),
                conn_idle: Some(4),
                uplink_only: Some(5),
                downlink_only: Some(6),
                buffer_size: Some(8),
                ..Default::default()
            },
        );

        let policy = effective_policy_for_level(&config, Some(7));

        assert_eq!(policy.handshake, Duration::from_secs(3));
        assert_eq!(policy.conn_idle, Duration::from_secs(4));
        assert_eq!(policy.uplink_only, Duration::from_secs(5));
        assert_eq!(policy.downlink_only, Duration::from_secs(6));
        assert_eq!(policy.buffer_size, Some(8));
    }

    #[test]
    fn effective_policy_defaults_missing_level_to_compatible_values() {
        let config = config_with_policy(1, PolicyLevelConfig::default());

        let policy = effective_policy_for_level(&config, Some(9));

        assert_eq!(policy.handshake, Duration::from_secs(10));
        assert_eq!(policy.conn_idle, Duration::from_secs(300));
        // Xray-core features/policy SessionDefault: both half-close timeouts are 1 s.
        assert_eq!(policy.uplink_only, Duration::from_secs(1));
        assert_eq!(policy.downlink_only, Duration::from_secs(1));
        assert_eq!(policy.buffer_size, None);
    }

    #[tokio::test(start_paused = true)]
    async fn tunnel_tcp_opens_skip_only_the_zero_policy_deadline() {
        use serde_json::json;

        let wireguard = json!({
            "protocol": "wireguard",
            "settings": {
                "secretKey": "4242424242424242424242424242424242424242424242424242424242424242",
                "address": ["10.44.0.2/32"],
                "peers": [{
                    "publicKey": "5353535353535353535353535353535353535353535353535353535353535353",
                    "endpoint": "server.example:51820",
                    "allowedIPs": ["0.0.0.0/0"]
                }]
            }
        });
        let hysteria = json!({
            "protocol": "hysteria",
            "settings": {"version": 2, "address": "server.example", "port": 443},
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": {"serverName": "server.example", "alpn": ["h3"]},
                "hysteriaSettings": {"version": 2, "auth": "synthetic-example-auth"}
            }
        });
        let masque = json!({
            "protocol": "masque",
            "settings": {"address": "server.example", "port": 443},
            "streamSettings": {"network": "masque", "security": "tls"}
        });
        let freedom = json!({"protocol": "freedom"});
        for (outbound, zero_timeout, positive_seconds) in [
            (wireguard, None, 4),
            (hysteria, None, 4),
            (masque, None, 14),
            (freedom, Some(Duration::ZERO), 4),
        ] {
            let config = json!({
                "policy": {"levels": {"0": {"handshake": 0}}},
                "outbounds": [outbound],
            });
            let mut config = xray_config::parse_xray_json(&config.to_string())
                .unwrap()
                .config;
            let outbound = crate::OutboundRouter::new(Arc::new(config.clone()))
                .select_tcp_outbound()
                .unwrap();
            let inbound = effective_policy_for_level(&config, Some(0));
            let (open_timeout, _, _) = crate::socks::tcp_relay_policy(&config, &inbound, &outbound);
            assert_eq!(open_timeout, zero_timeout);
            let delay = tokio::time::sleep(Duration::from_secs(1));
            assert_eq!(
                super::await_with_optional_timeout(open_timeout, delay).await,
                zero_timeout.is_none().then_some(()),
            );

            config.policy.levels.get_mut(&0).unwrap().handshake = Some(4);
            let inbound = effective_policy_for_level(&config, Some(0));
            let (open_timeout, _) = super::tcp_outbound_policy(&config, inbound, &outbound);
            assert_eq!(open_timeout, Some(Duration::from_secs(positive_seconds)));
            assert_eq!(
                super::await_with_optional_timeout(open_timeout, std::future::pending::<()>())
                    .await,
                None,
            );
        }
    }

    #[test]
    fn relay_timeouts_take_the_shorter_level_in_each_phase() {
        let config = config_with_policy(
            1,
            PolicyLevelConfig {
                conn_idle: Some(30),
                uplink_only: Some(7),
                downlink_only: Some(0),
                ..Default::default()
            },
        );
        let inbound = effective_policy_for_level(&config, Some(0));
        let outbound = effective_policy_for_level(&config, Some(1));

        assert_eq!(
            inbound.relay_timeouts(outbound),
            RelayTimeouts {
                conn_idle: Duration::from_secs(30),
                uplink_only: Duration::from_secs(1),
                downlink_only: Duration::ZERO,
            }
        );
    }

    fn half_close_timeouts() -> RelayTimeouts {
        RelayTimeouts {
            conn_idle: Duration::from_secs(300),
            uplink_only: Duration::from_secs(5),
            downlink_only: Duration::from_secs(2),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn relay_uses_downlink_only_after_client_finishes_sending() {
        let (mut left, mut client) = tokio::io::duplex(64);
        let (right, mut server) = tokio::io::duplex(64);
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(
                &mut left,
                Box::new(right),
                half_close_timeouts(),
                4096,
            )
            .await
        });
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        let mut request = Vec::new();
        server.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"request");

        // Response activity keeps refreshing the downlink-only deadline.
        tokio::time::advance(Duration::from_millis(1900)).await;
        server.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        tokio::time::advance(Duration::from_millis(1900)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_millis(101)).await;
        // The paused clock would auto-advance to connIdle; the deadline is already due.
        let relayed = tokio::time::timeout(Duration::from_millis(1), relay)
            .await
            .expect("half-close timeout");
        assert_eq!(
            relayed.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_uses_uplink_only_after_server_finishes_sending() {
        let (mut left, mut client) = tokio::io::duplex(64);
        let (right, mut server) = tokio::io::duplex(64);
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(
                &mut left,
                Box::new(right),
                half_close_timeouts(),
                4096,
            )
            .await
        });
        server.write_all(b"banner").await.unwrap();
        server.shutdown().await.unwrap();
        let mut banner = Vec::new();
        client.read_to_end(&mut banner).await.unwrap();
        assert_eq!(banner, b"banner");

        tokio::time::advance(Duration::from_millis(4900)).await;
        client.write_all(b"upload").await.unwrap();
        let mut upload = [0; 6];
        server.read_exact(&mut upload).await.unwrap();
        tokio::time::advance(Duration::from_millis(4900)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_millis(101)).await;
        // The paused clock would auto-advance to connIdle; the deadline is already due.
        let relayed = tokio::time::timeout(Duration::from_millis(1), relay)
            .await
            .expect("half-close timeout");
        assert_eq!(
            relayed.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn copy_bidirectional_returns_idle_timeout() {
        let (mut left, _right_peer) = tokio::io::duplex(64);
        let (right, _left_peer) = tokio::io::duplex(64);

        let error = copy_bidirectional_with_idle_timeout(
            &mut left,
            Box::new(right),
            RelayTimeouts::uniform(Duration::from_millis(1)),
            8 * 1024,
        )
        .await
        .unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn relay_activity_in_either_direction_extends_idle_deadline() {
        let (mut left, mut client) = tokio::io::duplex(64);
        let (right, mut server) = tokio::io::duplex(64);
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(
                &mut left,
                Box::new(right),
                RelayTimeouts::uniform(Duration::from_secs(10)),
                4096,
            )
            .await
        });
        tokio::task::yield_now().await;
        for reverse in [false, true, false, true] {
            tokio::time::advance(Duration::from_secs(4)).await;
            let (sender, receiver) = if reverse {
                (&mut server, &mut client)
            } else {
                (&mut client, &mut server)
            };
            sender.write_all(b"active").await.unwrap();
            let mut received = [0; 6];
            receiver.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"active");
            assert!(!relay.is_finished());
        }
        tokio::time::advance(Duration::from_secs(9)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_millis(1001)).await;
        assert_eq!(
            relay.await.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn relay_preserves_half_close_backpressure_and_traffic_counts() {
        let (mut left, mut client) = tokio::io::duplex(16);
        let (right, mut server) = tokio::io::duplex(16);
        let mut right: xray_transport::BoxedTransportStream = Box::new(right);
        let traffic = Arc::new(crate::connection::ConnectionTraffic::default());
        let relay_traffic = traffic.clone();
        let relay = tokio::spawn(async move {
            super::copy_bidirectional_with_idle_timeout_and_traffic(
                &mut left,
                &mut right,
                &RelayTimeouts::uniform(Duration::from_secs(10)),
                4096,
                &relay_traffic,
            )
            .await
        });
        let client = async move {
            client.write_all(&[7; 1024]).await.unwrap();
            client.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, vec![9; 2048]);
        };
        let server = async move {
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, vec![7; 1024]);
            server.write_all(&[9; 2048]).await.unwrap();
            server.shutdown().await.unwrap();
        };
        let ((), (), copied) = tokio::join!(client, server, relay);
        assert_eq!(copied.unwrap().unwrap(), (1024, 2048));
        assert_eq!(traffic.uplink_bytes.load(Ordering::Relaxed), 1024);
        assert_eq!(traffic.downlink_bytes.load(Ordering::Relaxed), 2048);
    }

    /// A stream that encrypts where the bytes are: it leaves none of what it
    /// took in the buffer, and takes no more than `most` at once.
    struct InPlace {
        took: Arc<Mutex<Vec<u8>>>,
        most: usize,
        roomy: Arc<AtomicUsize>,
    }

    impl AsyncRead for InPlace {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for InPlace {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            panic!("an upload is written in place");
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl xray_transport::TransportStream for InPlace {
        fn whole_write(&self, most: usize) -> usize {
            most - 100
        }

        fn poll_write_in_place(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut [u8],
            len: usize,
        ) -> Poll<std::io::Result<usize>> {
            let taken = len.min(self.most);
            self.took
                .lock()
                .unwrap()
                .extend_from_slice(&buffer[..taken]);
            buffer[..taken].fill(0xee);
            if buffer.len() > len {
                self.roomy.fetch_add(taken, Ordering::Relaxed);
            }
            Poll::Ready(Ok(taken))
        }

        fn poll_read_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.poll_read(cx, output)
        }

        fn poll_write_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.poll_write(cx, input)
        }
    }

    /// The outbound's stream has the relay's own buffer of an upload, with
    /// room behind the bytes once the reads are as long as it takes them.
    #[tokio::test]
    async fn an_upload_is_the_streams_to_encrypt_where_it_is() {
        for most in [70_000, usize::MAX] {
            let (mut left, mut client) = tokio::io::duplex(1 << 20);
            let (took, roomy) = <(Arc<Mutex<Vec<u8>>>, Arc<AtomicUsize>)>::default();
            let stream = InPlace {
                took: took.clone(),
                most,
                roomy: roomy.clone(),
            };
            let relay = tokio::spawn(async move {
                let mut stream: xray_transport::BoxedTransportStream = Box::new(stream);
                super::copy_bidirectional_with_idle_timeout_and_traffic(
                    &mut left,
                    &mut stream,
                    &RelayTimeouts::uniform(Duration::from_secs(10)),
                    128 * 1024,
                    &crate::connection::ConnectionTraffic::default(),
                )
                .await
            });
            let data: Vec<u8> = (0..4_000_000u32).map(|i| (i % 251) as u8).collect();
            client.write_all(&data).await.unwrap();
            client.shutdown().await.unwrap();
            assert_eq!(relay.await.unwrap().unwrap().0, data.len() as u64);
            assert!(*took.lock().unwrap() == data);
            let roomy = roomy.load(Ordering::Relaxed);
            assert!(roomy > 3_000_000, "{roomy} bytes had room behind them");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn relay_blocked_write_allows_reverse_traffic_then_times_out() {
        let (mut left, mut client) = tokio::io::duplex(64);
        let (right, mut server) = tokio::io::duplex(1);
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(
                &mut left,
                Box::new(right),
                RelayTimeouts::uniform(Duration::from_secs(10)),
                4096,
            )
            .await
        });
        client.write_all(&[1; 64]).await.unwrap();
        // No server read: forwarding the request must block on the tiny buffer.
        server.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        tokio::time::advance(Duration::from_secs(9)).await;
        tokio::task::yield_now().await;
        assert!(!relay.is_finished());
        tokio::time::advance(Duration::from_millis(1001)).await;
        assert_eq!(
            relay.await.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_polls_its_directions_first_in_turn() {
        // Each direction notes that it was polled, asks to be polled again,
        // and ends at its fourth poll.
        let polled = Mutex::new(Vec::new());
        let direction = |name: char| {
            let polled = &polled;
            let mut polls = 0;
            std::future::poll_fn(move |cx: &mut Context<'_>| {
                polled.lock().unwrap().push(name);
                polls += 1;
                if polls == 4 {
                    return Poll::Ready(Ok(u64::from(name)));
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            })
        };
        let up = std::pin::pin!(direction('u'));
        let down = std::pin::pin!(direction('d'));
        let activity = RelayActivity::default();
        let timeouts = RelayTimeouts::uniform(Duration::from_secs(10));
        let idle = std::pin::pin!(tokio::time::sleep(timeouts.conn_idle));

        let relayed = super::relay_until_done_or_idle(up, down, idle, &activity, &timeouts)
            .await
            .unwrap();

        assert_eq!(relayed, (u64::from('u'), u64::from('d')));
        assert_eq!(
            *polled.lock().unwrap(),
            ['u', 'd', 'd', 'u', 'u', 'd', 'd', 'u']
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_counts_its_idle_bound_from_the_bytes_a_poll_moved() {
        // The download marks bytes at every poll until it is told to stop;
        // the upload never moves any.
        let moving = std::sync::atomic::AtomicBool::new(true);
        let activity = RelayActivity::default();
        let up = std::pin::pin!(std::future::pending::<std::io::Result<u64>>());
        let down = std::pin::pin!(std::future::poll_fn(|_| {
            if moving.load(Ordering::Relaxed) {
                super::CopyActivity::record(&mut &activity, 1);
            }
            Poll::<std::io::Result<u64>>::Pending
        }));
        let timeouts = RelayTimeouts::uniform(Duration::from_secs(10));
        let idle = std::pin::pin!(tokio::time::sleep(timeouts.conn_idle));
        let relay = super::relay_until_done_or_idle(up, down, idle, &activity, &timeouts);
        let mut relay = std::pin::pin!(relay);
        // Whether one poll of the relay ended it.
        let mut ended = |cx: &mut Context<'_>| {
            Poll::Ready(std::future::Future::poll(relay.as_mut(), cx).is_ready())
        };

        assert!(!std::future::poll_fn(&mut ended).await);
        // Polled a second short of the bound, with bytes moved: it starts over.
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(!std::future::poll_fn(&mut ended).await);
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(!std::future::poll_fn(&mut ended).await);
        // Nothing moves any more, and the bound runs out ten seconds after
        // the last bytes.
        moving.store(false, Ordering::Relaxed);
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(!std::future::poll_fn(&mut ended).await);
        tokio::time::advance(Duration::from_millis(1001)).await;
        assert!(
            std::future::poll_fn(&mut ended).await,
            "idle for ten seconds"
        );
    }

    #[tokio::test]
    async fn copy_direction_flushes_after_forwarding_chunk() {
        let (reader_io, mut reader_peer) = tokio::io::duplex(64);
        let (mut reader, _unused_writer) = tokio::io::split(reader_io);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let writer_io = RecordingIo {
            state: state.clone(),
        };
        let (_unused_reader, mut writer) = tokio::io::split(writer_io);
        let activity = RelayActivity::default();

        reader_peer.write_all(b"hello").await.unwrap();
        reader_peer.shutdown().await.unwrap();
        let copied = copy_direction(&mut reader, &mut writer, &activity, 8 * 1024)
            .await
            .unwrap();

        let state = state.lock().unwrap();
        assert_eq!(copied, 5);
        assert_eq!(state.bytes_written, 5);
        assert_eq!(state.flushes, 1);
        assert_eq!(state.shutdowns, 1);
    }

    #[tokio::test]
    async fn copy_direction_coalesces_flushes_and_marks_its_activity() {
        let reader_io = ChunkedReadIo {
            remaining: 128 * 1024,
            chunk_size: 8 * 1024,
        };
        let (mut reader, _unused_writer) = tokio::io::split(reader_io);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let writer_io = RecordingIo {
            state: state.clone(),
        };
        let (_unused_reader, mut writer) = tokio::io::split(writer_io);
        let activity = RelayActivity::default();
        assert!(!activity.take(), "nothing has moved yet");

        let copied = copy_direction(&mut reader, &mut writer, &activity, 8 * 1024)
            .await
            .unwrap();

        assert_eq!(copied, 128 * 1024);
        assert_eq!(state.lock().unwrap().flushes, 2);
        assert!(activity.take());
        assert!(!activity.take(), "asking clears the mark");
    }

    /// What fills every read of a direction with the cap of 128 KiB: 4, 8,
    /// 16, 32 and 64 KiB, and then the cap seven times.
    const WHOLE_READS: usize = (124 + 7 * 128) * 1024;

    /// A download that has moved a megabyte at once goes on in pieces of
    /// 8 KiB, one at each step of its sender.
    #[tokio::test(start_paused = true)]
    async fn copy_direction_gathers_the_small_pieces_of_a_fast_download() {
        const PIECE: usize = 8 * 1024;
        let (mut sender, source) = tokio::io::duplex(4 * 1024 * 1024);
        let (mut reader, _source) = tokio::io::split(source);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let (_sink, mut writer) = tokio::io::split(RecordingIo {
            state: state.clone(),
        });
        let activity = RelayActivity::default();
        let written = || state.lock().unwrap().bytes_written;
        let feed = async {
            sender.write_all(&[1; WHOLE_READS]).await.unwrap();
            while written() < WHOLE_READS {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let writes = state.lock().unwrap().write_lengths.len();
            for _ in 0..37 {
                sender.write_all(&[2; PIECE]).await.unwrap();
                tokio::task::yield_now().await;
            }
            // A write for each 64 KiB, or for a piece more.
            let together = state.lock().unwrap().write_lengths[writes..].to_vec();
            assert_eq!(together.len(), 4, "{together:?}");
            assert!(together.iter().all(|len| (8..=9).contains(&(len / PIECE))));

            // What is left is less, and does not wait for the rest.
            assert!(written() < WHOLE_READS + 37 * PIECE);
            let waited = tokio::time::Instant::now();
            while written() < WHOLE_READS + 37 * PIECE {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert!(waited.elapsed() <= Duration::from_millis(3));

            // Nor does a piece that comes alone, and soon none waits at all.
            for piece in 38..44 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let sent = tokio::time::Instant::now();
                sender.write_all(&[3; PIECE]).await.unwrap();
                while written() < WHOLE_READS + piece * PIECE {
                    if piece == 38 {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    } else {
                        tokio::task::yield_now().await;
                    }
                }
                let most = if piece == 38 { 3 } else { 0 };
                assert!(sent.elapsed() <= Duration::from_millis(most), "{piece}");
            }
            drop(sender);
        };
        let (copied, ()) = tokio::join!(
            copy_direction(&mut reader, &mut writer, &activity, 128 * 1024),
            feed,
        );
        assert_eq!(copied.unwrap() as usize, WHOLE_READS + 43 * PIECE);
        assert_eq!(state.lock().unwrap().shutdowns, 1);
    }

    /// One of the streams that a QUIC connection brings at once: far from
    /// [`super::COPY_FLUSH_THRESHOLD`], and three pieces every millisecond.
    #[tokio::test(start_paused = true)]
    async fn copy_direction_gathers_the_many_pieces_of_a_slower_download() {
        const PIECE: usize = 1300;
        let (mut sender, source) = tokio::io::duplex(1024 * 1024);
        let (mut reader, _source) = tokio::io::split(source);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let (_sink, mut writer) = tokio::io::split(RecordingIo {
            state: state.clone(),
        });
        let activity = RelayActivity::default();
        let writes = || state.lock().unwrap().write_lengths.clone();
        let feed = async {
            for _ in 0..40 {
                for _ in 0..3 {
                    sender.write_all(&[1; PIECE]).await.unwrap();
                    tokio::task::yield_now().await;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            tokio::time::sleep(Duration::from_millis(3)).await;
            let lengths = writes();
            assert_eq!(lengths.iter().sum::<usize>(), 120 * PIECE);
            // Each by itself in the first ten milliseconds, and three to a
            // write from there on.
            assert!(lengths.len() <= 30 + 30 + 2, "{lengths:?}");

            // One a millisecond is not many: none of them waits.
            for _ in 0..8 {
                sender.write_all(&[2; PIECE]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(3)).await;
            }
            let before = writes().len();
            for piece in 1..=20 {
                sender.write_all(&[3; PIECE]).await.unwrap();
                tokio::task::yield_now().await;
                assert_eq!(writes().len(), before + piece);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            drop(sender);
        };
        let (copied, ()) = tokio::join!(
            copy_direction(&mut reader, &mut writer, &activity, 128 * 1024),
            feed,
        );
        assert_eq!(copied.unwrap() as usize, 148 * PIECE);
    }

    /// Questions one after another, each answered in a few pieces: whoever asks
    /// waits for the last of them, so what is held is held in vain, every time.
    #[tokio::test(start_paused = true)]
    async fn a_relay_does_not_hold_the_answers_of_a_conversation() {
        const QUESTIONS: usize = 1000;
        for (pieces, size) in [(2, 600), (4, 1300), (3, 14_000)] {
            let (mut client, mut left) = tokio::io::duplex(1024 * 1024);
            let (mut server, right) = tokio::io::duplex(1024 * 1024);
            let relay = tokio::spawn(async move {
                let timeouts = RelayTimeouts::uniform(Duration::from_secs(60));
                copy_bidirectional_with_idle_timeout(
                    &mut left,
                    Box::new(right),
                    timeouts,
                    128 * 1024,
                )
                .await
            });
            let answers = tokio::spawn(async move {
                let answer = vec![1; size];
                for _ in 0..QUESTIONS {
                    server.read_u8().await.unwrap();
                    // As far away as that.
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    for _ in 0..pieces {
                        server.write_all(&answer).await.unwrap();
                        tokio::task::yield_now().await;
                    }
                }
            });
            let began = tokio::time::Instant::now();
            let mut answer = vec![0; pieces * size];
            for _ in 0..QUESTIONS {
                client.write_all(b"?").await.unwrap();
                client.read_exact(&mut answer).await.unwrap();
            }
            let waited = began.elapsed() - Duration::from_millis(QUESTIONS as u64);
            assert!(waited < Duration::from_millis(50), "{waited:?}, {pieces}");
            drop(client);
            answers.await.unwrap();
            let moved = relay.await.unwrap().unwrap();
            assert_eq!(moved, (1000, (QUESTIONS * pieces * size) as u64));
        }
    }

    /// A copy is taken over between two reads, and a read that gathers ends
    /// with a write.
    #[tokio::test(start_paused = true)]
    async fn copy_direction_loses_nothing_gathered_when_it_is_taken_over() {
        let (mut sender, source) = tokio::io::duplex(4 * 1024 * 1024);
        let (mut reader, _source) = tokio::io::split(source);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let (_sink, mut writer) = tokio::io::split(RecordingIo {
            state: state.clone(),
        });
        let activity = RelayActivity::default();
        let counter = ghostlane_atomic64::AtomicU64::new(0);
        sender.write_all(&[1; WHOLE_READS]).await.unwrap();
        // The next read is asked for with 5000 bytes there, and gathers.
        let mut sent = 0;
        let copied = super::copy_direction_with_counter(
            &mut reader,
            &mut writer,
            &mut super::Delivered::new(&counter, &activity),
            128 * 1024,
            super::Turns::Long,
            || {
                if sent == 0 && state.lock().unwrap().bytes_written == WHOLE_READS {
                    sent = sender.try_write_now(&[2; 5000]);
                    return false;
                }
                sent > 0
            },
        )
        .await;
        assert_eq!(copied.unwrap() as usize, WHOLE_READS + 5000);
        let state = state.lock().unwrap();
        assert_eq!(state.bytes_written, WHOLE_READS + 5000);
        assert!(state.flushes > 0);
        assert_eq!(state.shutdowns, 0, "the writer goes on");
    }

    /// Writes to a pipe that has room, from where nothing can wait.
    trait TryWriteNow {
        fn try_write_now(&mut self, bytes: &[u8]) -> usize;
    }

    impl TryWriteNow for tokio::io::DuplexStream {
        fn try_write_now(&mut self, bytes: &[u8]) -> usize {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            match Pin::new(self).poll_write(&mut cx, bytes) {
                Poll::Ready(sent) => sent.unwrap(),
                Poll::Pending => 0,
            }
        }
    }

    /// A reader with so many pieces of 16 KiB for this run of its task.
    struct PiecesARun {
        left: usize,
        pieces: Arc<AtomicUsize>,
    }

    impl AsyncRead for PiecesARun {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let len = self.left.min(16 * 1024).min(buf.remaining());
            if len > 0 {
                let pieces = self.pieces.load(Ordering::Relaxed);
                if pieces == 0 {
                    return Poll::Pending;
                }
                self.pieces.store(pieces - 1, Ordering::Relaxed);
            }
            buf.initialize_unfilled_to(len).fill(0);
            buf.advance(len);
            self.left -= len;
            Poll::Ready(Ok(()))
        }
    }

    /// A copy that waits for its reader lets the other tasks run each time.
    /// It gives way for nothing else: the runtime would bring it back late,
    /// and what came for it meanwhile would be held.
    #[tokio::test]
    async fn copy_direction_that_waits_for_its_reader_takes_no_turns() {
        let pieces = Arc::new(AtomicUsize::new(0));
        let source = PiecesARun {
            left: 8 * TURN,
            pieces: pieces.clone(),
        };
        let (mut reader, _source) = tokio::io::split(tokio::io::join(source, tokio::io::sink()));
        let (_sink, mut writer) = tokio::io::split(RecordingIo {
            state: Arc::default(),
        });
        let activity = RelayActivity::default();
        let copy = copy_direction(&mut reader, &mut writer, &activity, 128 * 1024);
        let mut copy = std::pin::pin!(copy);
        let copied = std::future::poll_fn(|cx| {
            let polled = copy.as_mut().poll(cx);
            if polled.is_pending() {
                // Three a run, so that no turn's end falls on the end of one.
                let left = pieces.swap(3, Ordering::Relaxed);
                assert_eq!(left, 0, "it gave way with more to read");
                cx.waker().wake_by_ref();
            }
            polled
        });
        assert_eq!(copied.await.unwrap() as usize, 8 * TURN);
    }

    /// Neither side of this copy ever waits, so nothing but the turn's end
    /// lets another task run.
    #[tokio::test]
    async fn copy_direction_lets_the_other_tasks_run_after_every_turn() {
        const COUNT: usize = 16;
        for turns in [Turns::Long, Turns::Short] {
            let source = ChunkedReadIo {
                remaining: COUNT * turns.bytes(),
                chunk_size: usize::MAX,
            };
            let (mut reader, _source) = tokio::io::split(source);
            let sink = RecordingIo {
                state: Arc::default(),
            };
            let (_sink, mut writer) = tokio::io::split(sink);
            let activity = RelayActivity::default();
            let counter = ghostlane_atomic64::AtomicU64::new(0);
            let mut delivered = super::Delivered::new(&counter, &activity);
            let mut others = 0;
            tokio::select! {
                biased;
                copied = super::copy_direction_with_counter(
                    &mut reader,
                    &mut writer,
                    &mut delivered,
                    32 * 1024,
                    turns,
                    super::to_the_end,
                ) => {
                    assert_eq!(copied.unwrap(), (COUNT * turns.bytes()) as u64);
                }
                () = async {
                    loop {
                        others += 1;
                        tokio::task::yield_now().await;
                    }
                } => {}
            }
            assert!((COUNT - 1..=COUNT).contains(&others), "{others}");
        }
    }

    /// What a download leaves in a socket of its own costs nothing there. What
    /// it leaves to the task of a connection with many streams is held by that.
    #[tokio::test]
    async fn only_a_download_with_a_socket_of_its_own_has_short_turns() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
        let mut own: xray_transport::BoxedTransportStream = Box::new(socket.await.unwrap());
        let mut shared: xray_transport::BoxedTransportStream = Box::new(tokio::io::duplex(64).0);
        let turns = |stream| Turns::of(&super::shared::SharedStream::new(stream)).bytes();
        assert_eq!(turns(&mut own), super::SHORT_TURN);
        assert_eq!(turns(&mut shared), TURN);
    }

    #[tokio::test]
    async fn copy_direction_grows_buffer_toward_cap_on_full_reads() {
        let reader_io = ChunkedReadIo {
            remaining: 1024 * 1024,
            chunk_size: 1024 * 1024,
        };
        let (mut reader, _unused_writer) = tokio::io::split(reader_io);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let writer_io = RecordingIo {
            state: state.clone(),
        };
        let (_unused_reader, mut writer) = tokio::io::split(writer_io);
        let activity = RelayActivity::default();

        let copied = copy_direction(&mut reader, &mut writer, &activity, 128 * 1024)
            .await
            .unwrap();

        assert_eq!(copied, 1024 * 1024);
        let state = state.lock().unwrap();
        assert_eq!(
            state.write_lengths[..6],
            [
                4 * 1024,
                8 * 1024,
                16 * 1024,
                32 * 1024,
                64 * 1024,
                128 * 1024
            ]
        );
        let (last, steady) = state.write_lengths[6..].split_last().unwrap();
        assert!(steady.iter().all(|len| *len == 128 * 1024));
        assert!(*last <= 128 * 1024);
    }

    #[tokio::test]
    async fn copy_direction_writes_what_the_reader_has_ready_in_one_write() {
        const TOTAL: usize = 4 * 1024 * 1024;
        // A reader that gives at most 16 KiB at a time, as a TLS session
        // does, and is always ready.
        let reader_io = ChunkedReadIo {
            remaining: TOTAL,
            chunk_size: 16 * 1024,
        };
        let (mut reader, _unused_writer) = tokio::io::split(reader_io);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let writer_io = RecordingIo {
            state: state.clone(),
        };
        let (_unused_reader, mut writer) = tokio::io::split(writer_io);
        let activity = RelayActivity::default();

        let copied = copy_direction(&mut reader, &mut writer, &activity, 128 * 1024)
            .await
            .unwrap();

        assert_eq!(copied as usize, TOTAL);
        let state = state.lock().unwrap();
        assert_eq!(state.bytes_written, TOTAL);
        // The first writes follow the doubling (4, 8, 16, 32 and 64 KiB:
        // 124 KiB in five writes), the rest are 128 KiB each: 3,972 KiB make
        // 32 writes, 37 in all. One write per 16 KiB piece would be 256.
        assert!(
            state.write_lengths.len() <= 40,
            "{} writes: {:?}",
            state.write_lengths.len(),
            state.write_lengths
        );
        assert!(state.write_lengths.iter().all(|len| *len <= 128 * 1024));
    }

    #[tokio::test]
    async fn copy_direction_keeps_buffer_at_configured_cap_when_small() {
        let reader_io = ChunkedReadIo {
            remaining: 8 * 1024,
            chunk_size: 8 * 1024,
        };
        let (mut reader, _unused_writer) = tokio::io::split(reader_io);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let writer_io = RecordingIo {
            state: state.clone(),
        };
        let (_unused_reader, mut writer) = tokio::io::split(writer_io);
        let activity = RelayActivity::default();

        let copied = copy_direction(&mut reader, &mut writer, &activity, 4 * 1024)
            .await
            .unwrap();

        assert_eq!(copied, 8 * 1024);
        let state = state.lock().unwrap();
        assert!(state.write_lengths.iter().all(|len| *len <= 4 * 1024));
    }

    #[tokio::test]
    #[ignore = "manual relay throughput microbenchmark"]
    async fn relay_copy_microbenchmark() {
        const BYTES: usize = 64 * 1024 * 1024;
        let reader_io = ChunkedReadIo {
            remaining: BYTES,
            chunk_size: 32 * 1024,
        };
        let (mut reader, _unused_writer) = tokio::io::split(reader_io);
        let state = Arc::new(Mutex::new(RecordingWriteState::default()));
        let writer_io = RecordingIo {
            state: state.clone(),
        };
        let (_unused_reader, mut writer) = tokio::io::split(writer_io);
        let activity = RelayActivity::default();
        let started = std::time::Instant::now();

        let copied = copy_direction(&mut reader, &mut writer, &activity, 32 * 1024)
            .await
            .expect("relay benchmark should complete");
        let elapsed = started.elapsed();
        let mib_per_second = copied as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();

        eprintln!(
            "relay_copy_microbenchmark bytes={copied} elapsed_ms={} mib_per_second={mib_per_second:.1}",
            elapsed.as_millis()
        );
        assert_eq!(copied as usize, BYTES);
    }

    #[test]
    fn accept_error_backoff_skips_connection_aborted() {
        use std::io;

        assert!(!super::accept_error_wants_backoff(
            io::ErrorKind::ConnectionAborted
        ));
        assert!(super::accept_error_wants_backoff(io::ErrorKind::Other));
        assert!(super::accept_error_wants_backoff(io::ErrorKind::WouldBlock));
    }

    #[test]
    fn accept_backoff_escalates_delays_up_to_the_cap() {
        let mut backoff = AcceptBackoff::new();

        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
        assert_eq!(backoff.next_delay(), Duration::from_millis(20));
        assert_eq!(backoff.next_delay(), Duration::from_millis(40));

        let mut last = Duration::ZERO;
        for _ in 0..16 {
            last = backoff.next_delay();
        }
        assert_eq!(last, Duration::from_secs(1));
        assert_eq!(backoff.next_delay(), Duration::from_secs(1));
    }

    #[test]
    fn accept_backoff_reset_returns_to_the_initial_delay() {
        let mut backoff = AcceptBackoff::new();
        assert!(!backoff.is_backing_off());

        backoff.next_delay();
        backoff.next_delay();
        assert!(backoff.is_backing_off());

        backoff.reset();
        assert!(!backoff.is_backing_off());
        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
    }

    #[test]
    fn a_phone_reads_at_most_what_its_link_brings_in_a_slice() {
        assert_eq!(super::CONSTRAINED_COPY_BUFFER_SIZE, 32 * 1024);
        assert_eq!(
            super::copy_buffer_size_for(xray_transport::MemoryClass::Constrained),
            32 * 1024
        );
        assert_eq!(
            super::copy_buffer_size_for(xray_transport::MemoryClass::Standard),
            128 * 1024
        );
    }

    #[test]
    fn relay_buffer_size_interprets_policy_value_as_kibibytes() {
        let policy = super::EffectivePolicy {
            buffer_size: Some(32),
            ..Default::default()
        };

        assert_eq!(policy.relay_buffer_size(), 32 * 1024);
    }

    #[test]
    fn relay_buffer_size_caps_untrusted_configuration() {
        let policy = super::EffectivePolicy {
            buffer_size: Some(usize::MAX),
            ..Default::default()
        };

        assert_eq!(policy.relay_buffer_size(), 1024 * 1024);
    }
}
