use crate::{
    carrier::{Carrier, Masks},
    line::{In, Line, Out},
    stack, Config, FlowLimits,
};
use bytes::Bytes;
use std::{
    fmt,
    future::{poll_fn, Future},
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{watch, Notify, OwnedSemaphorePermit, Semaphore},
};
use xray_transport::{SocketProtector, TransportStream};

/// Datagrams of one UDP flow that wait for room in the way out.
pub(crate) const PACKET_QUEUE: usize = 8;
/// Packets between a stack and what carries them, each way.
pub(crate) const IP_PACKET_QUEUE: usize = 32;
pub(crate) const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a TCP flow waits for a place when every one is taken. It ends
/// well inside the deadlines around an open, the outbound's ten seconds and
/// the inbound's handshake timeout (ten by default), which start earlier: a
/// wait that runs out is `Busy`, not the caller's timeout. It is short
/// because a waiting TUN flow holds one of the TUN's pending-open permits,
/// which every outbound shares. A place held by an idle connection is not
/// taken back, so waiting helps a burst of short flows, not a stack whose
/// places idle connections hold.
pub(crate) const TCP_SLOT_WAIT: Duration = Duration::from_secs(3);
const _: () = assert!(TCP_SLOT_WAIT.as_millis() < OPEN_TIMEOUT.as_millis());
/// How long a stopping client gives its TCP flows' resets at most, from the
/// stop to the last of them on the carrier, before its sockets close. Sealing
/// and sending one RST per flow takes well under a millisecond for 64 flows
/// on a laptop; the rest is room for a slow phone and a busy runtime. It is
/// short beside the seconds a mobile platform gives a tunnel to stop, and
/// nothing in it waits for the network: a reset that is not out by then is
/// dropped.
pub(crate) const RESET_GRACE: Duration = Duration::from_millis(250);
/// A session older than this may expire before its resets are encrypted, and
/// a packet with no session starts a handshake: WireGuard's keys are good for
/// 180 s (`REJECT_AFTER_TIME`), and ten seconds is the margin.
const RESET_SESSION_AGE: Duration = Duration::from_secs(170);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid or unsupported WireGuard configuration")]
    Configuration,
    #[error("WireGuard client is closed")]
    Closed,
    /// No flow slot: every UDP one is taken, or every TCP one is and the
    /// queue for them is full or was waited in for its three seconds.
    #[error("WireGuard flow budget exhausted")]
    Busy,
    #[error("WireGuard destination is outside allowed IPs or has no local address")]
    NoRoute,
    #[error("WireGuard operation timed out")]
    Timeout,
    #[error("WireGuard TCP connection failed")]
    Connect,
    #[error("WireGuard UDP payload exceeds the configured MTU")]
    PacketTooLarge,
    #[error("WireGuard socket protection failed")]
    SocketProtection,
    #[error("WireGuard I/O failed: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone)]
pub(crate) struct Stop(Arc<StopState>);
struct StopState {
    closed: AtomicBool,
    wake: Notify,
}
impl Stop {
    pub(crate) fn new() -> Self {
        Self(Arc::new(StopState {
            closed: AtomicBool::new(false),
            wake: Notify::new(),
        }))
    }
    pub(crate) fn close(&self) {
        if !self.0.closed.swap(true, Ordering::AcqRel) {
            self.0.wake.notify_waiters();
        }
    }
    pub(crate) fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::Acquire)
    }
    pub(crate) async fn cancelled(&self) {
        if self.is_closed() {
            return;
        }
        let notified = self.0.wake.notified();
        tokio::pin!(notified);
        // Register before the second state check: close may race with waiter
        // creation. The monotonic flag also covers all future subscribers.
        notified.as_mut().enable();
        if self.is_closed() {
            return;
        }
        notified.await;
    }
}

/// Where a stack's flows may go.
pub(crate) enum Routes {
    /// WireGuard's cryptokey routing: the peers' allowed IPs.
    AllowedIps(Vec<xray_proxy::wireguard::AllowedIp>),
    /// Anywhere the stack has a local address of the family for.
    Everywhere,
}

/// The front of a userspace stack, shared by a WireGuard client and a bare
/// [`crate::Netstack`]: route checks, flow slots and opens.
pub(crate) struct Flows {
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) mtu: u16,
    pub(crate) routes: Routes,
    pub(crate) stack: Arc<stack::Stack>,
    pub(crate) stop: Stop,
    /// Places for open TCP flows. Tokio hands a released place to the
    /// longest waiter, and an abandoned wait leaves the queue.
    pub(crate) tcp: Arc<Semaphore>,
    /// Places in the queue for `tcp`, its hard bound.
    pub(crate) tcp_waiting: Arc<Semaphore>,
    pub(crate) udp: Arc<Semaphore>,
    pub(crate) limits: FlowLimits,
}

struct Owner {
    flows: Flows,
    finished: watch::Receiver<bool>,
    rebind: Arc<RebindRequest>,
}

#[derive(Default)]
struct RebindRequest {
    pending: AtomicBool,
    wake: Notify,
}

/// Runs the stack until it fails or the client is stopped. A stop hands the
/// stack back, to reset its flows while the line still has its sockets.
async fn run_client<S: stack::Source, F: Future<Output = Result<(), Error>>>(
    stack: stack::Runner<S>,
    stop: &Stop,
    requests: &RebindRequest,
    rebind: impl Fn() -> F,
) -> Option<stack::Runner<S>> {
    let mut stack_task = Box::pin(stack.run(stop.clone()));
    // `None` until the stack ends; it hands itself back only on the stop,
    // which it may see before this loop does.
    let ended = loop {
        tokio::select! { biased;
            _ = stop.cancelled() => break None,
            stack = &mut stack_task => break Some(stack),
            // Opening a masked carrier can wait on the network. Keep polling
            // the same stack until the replacement finishes.
            result = async {
                requests.wake.notified().await;
                requests.pending.store(false, Ordering::Release);
                rebind().await
            } => if result.is_err() { break Some(None); },
        }
    };
    stop.close();
    match ended {
        Some(stack) => stack,
        // The stack sees the stop at once.
        None => stack_task.await,
    }
}

/// Resets the TCP flows of a stopping client: one RST each to a peer it has a
/// session with, sealed and sent within [`RESET_GRACE`] of the stop. A peer
/// without a session gets none, as a packet to it would start a handshake.
/// WireGuard has no close of its own, and without this the remote end of each
/// flow learns nothing.
async fn reset_flows(mut stack: stack::Runner<In>, line: &Line, session_age: Duration) {
    let deadline = tokio::time::Instant::now() + RESET_GRACE;
    let resets = stack
        .reset_flows(|ip| line.has_session(ip, session_age), deadline)
        .await;
    drop(stack);
    if resets != 0 {
        if let Some(sockets) = line.carrier.sockets() {
            let _ = tokio::time::timeout_at(deadline, sockets.finish()).await;
        }
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.flows.stop.close();
    }
}

#[derive(Clone)]
pub struct Client(Arc<Owner>);
impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardClient")
            .field("closed", &self.0.flows.stop.is_closed())
            .finish_non_exhaustive()
    }
}
impl Client {
    pub async fn start(
        config: Config,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self, Error> {
        Self::start_with_masks(config, None, protector).await
    }

    /// [`Self::start`] with `finalmask.udp` over the socket. Xray-core's
    /// client dials its masked socket to the first peer's endpoint, so masks
    /// take one peer.
    pub async fn start_with_masks(
        config: Config,
        masks: Option<Arc<xray_transport::hysteria::HysteriaCarrierConfig>>,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self, Error> {
        Self::start_with_limits(config, masks, FlowLimits::default(), protector).await
    }

    /// [`Self::start_with_masks`] with the flow limits of a runtime profile.
    pub async fn start_with_limits(
        config: Config,
        masks: Option<Arc<xray_transport::hysteria::HysteriaCarrierConfig>>,
        limits: FlowLimits,
        protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self, Error> {
        config.validate()?;
        if let Some(masks) = &masks {
            if config.peers.len() != 1 || xray_transport::MaskedUdpSocket::validate(masks).is_err()
            {
                return Err(Error::Configuration);
            }
        }
        // `stop` ends the client's flows; `wire` its I/O, which outlives
        // `stop` for as long as the flows' resets take.
        let stop = Stop::new();
        let wire = Stop::new();
        // If creation is cancelled or fails, every injected I/O boundary is cancelled.
        let mut guard = StartGuard(Some(stop.clone()), Some(wire.clone()));
        let carrier = Carrier {
            ipv4: config.peers.iter().any(|p| p.endpoint.is_ipv4()),
            ipv6: config.peers.iter().any(|p| p.endpoint.is_ipv6()),
            protector,
            masks: masks.map(|config_masks| Masks {
                config: config_masks,
                peer: config.peers[0].endpoint,
            }),
            stop: wire.clone(),
            current: Mutex::default(),
        };
        let line = Line::new(&config, carrier)?;
        line.open().await.map_err(|error| match error {
            Error::SocketProtection => error,
            _ => Error::Connect,
        })?;
        let stack = stack::Stack::new(
            &config.addresses,
            config.mtu,
            limits,
            stack::Egress::Line(Box::new(Out::new(line.clone()))),
        );
        let runner = stack::Runner::new(stack.clone(), In::new(line.clone(), limits.reads()));
        let (finished, done) = watch::channel(false);
        let task_stop = stop.clone();
        let rebind = Arc::new(RebindRequest::default());
        let rebind_request = rebind.clone();
        let task_stack = stack.clone();
        // Resets go only where the server still takes the session.
        let session_age = config
            .amnezia
            .as_ref()
            .and_then(|parameters| parameters.timers().reject_after)
            .map_or(RESET_SESSION_AGE, |reject| {
                let seconds = u64::from(reject.bounds().0).saturating_sub(10);
                RESET_SESSION_AGE.min(Duration::from_secs(seconds))
            });
        tokio::spawn(async move {
            let rebind = || async {
                line.open().await?;
                task_stack.way_changed();
                Ok(())
            };
            let stopped = run_client(runner, &task_stop, &rebind_request, rebind).await;
            if let Some(stack) = stopped {
                reset_flows(stack, &line, session_age).await;
            }
            wire.close();
            line.carrier.close();
            finished.send_replace(true);
        });
        // Drop must no longer cancel after the owner has taken responsibility.
        guard.0 = None;
        guard.1 = None;
        let routes = Routes::AllowedIps(
            config
                .peers
                .iter()
                .flat_map(|peer| peer.allowed_ips.iter().cloned())
                .collect(),
        );
        Ok(Self(Arc::new(Owner {
            flows: Flows::new(config.addresses, config.mtu, routes, stack, stop, limits),
            finished: done,
            rebind,
        })))
    }
    pub fn is_live(&self) -> bool {
        self.0.flows.is_live()
    }
    /// Requests fresh protected carrier sockets while retaining WireGuard
    /// sessions, pending packets, the inner stack and its flows. This does not resolve endpoints.
    /// A bind/protection failure closes the client; no old socket is reused.
    /// Returns whether the live client accepted the coalesced request.
    pub fn rebind(&self) -> bool {
        if !self.is_live() {
            return false;
        }
        if !self.0.rebind.pending.swap(true, Ordering::AcqRel) {
            self.0.rebind.wake.notify_one();
        }
        true
    }
    /// Stops the client: open flows fail and new ones are refused. Its TCP
    /// flows send their resets, and its device stops, on its own task;
    /// [`Self::shutdown`] waits for that.
    pub fn close(&self) {
        self.0.flows.stop.close();
    }
    /// [`Self::close`], then waits until the flows' resets are out (within
    /// a quarter of a second of the close) and the device has stopped.
    pub async fn shutdown(&self) {
        self.close();
        let mut done = self.0.finished.clone();
        if !*done.borrow() {
            let _ = done.changed().await;
        }
    }
    pub fn available_tcp_slots(&self) -> usize {
        self.0.flows.tcp.available_permits()
    }
    /// TCP flows waiting for a place.
    pub fn waiting_tcp_flows(&self) -> usize {
        self.0.flows.waiting_tcp_flows()
    }
    pub fn available_udp_slots(&self) -> usize {
        self.0.flows.udp.available_permits()
    }
    /// Flows that hold or wait for a place in the client; zero when idle.
    pub fn open_flows(&self) -> usize {
        self.0.flows.open_flows()
    }
    /// Waits for a place, then opens a TCP flow in it.
    pub async fn connect(&self, remote: SocketAddr) -> Result<TcpStream, Error> {
        self.0.flows.connect(remote).await
    }
    /// Waits for a TCP place, as [`Self::connect`] does, without opening a
    /// flow in it yet: a caller that tries several addresses in turn, each
    /// under its own deadline, waits outside them.
    pub async fn tcp_slot(&self) -> Result<TcpSlot, Error> {
        self.0.flows.tcp_slot().await
    }
    /// Opens a TCP flow in a place [`Self::tcp_slot`] gave. The place is
    /// spent: the flow keeps it while open, a failed open gives it back.
    pub async fn connect_with_slot(
        &self,
        slot: TcpSlot,
        remote: SocketAddr,
    ) -> Result<TcpStream, Error> {
        self.0.flows.connect_with_slot(slot, remote).await
    }
    pub async fn open_udp(&self, remote: SocketAddr) -> Result<UdpSession, Error> {
        self.0.flows.open_udp(remote).await
    }
}

/// A place for one TCP flow, from [`Client::tcp_slot`] or
/// [`crate::Netstack::tcp_slot`]; dropping it gives it back.
#[derive(Debug)]
pub struct TcpSlot(OwnedSemaphorePermit);

impl Flows {
    pub(crate) fn new(
        addresses: Vec<IpAddr>,
        mtu: u16,
        routes: Routes,
        stack: Arc<stack::Stack>,
        stop: Stop,
        limits: FlowLimits,
    ) -> Self {
        Self {
            addresses,
            mtu,
            routes,
            stack,
            stop,
            tcp: Arc::new(Semaphore::new(limits.tcp())),
            tcp_waiting: Arc::new(Semaphore::new(limits.tcp_waiting())),
            udp: Arc::new(Semaphore::new(limits.udp())),
            limits,
        }
    }
    pub(crate) fn waiting_tcp_flows(&self) -> usize {
        self.limits.tcp_waiting() - self.tcp_waiting.available_permits()
    }
    /// Flows holding or waiting for a place: open TCP and UDP flows, a
    /// [`TcpSlot`] not yet spent, and TCP flows queued for a place.
    pub(crate) fn open_flows(&self) -> usize {
        (self.limits.tcp() - self.tcp.available_permits())
            + self.waiting_tcp_flows()
            + (self.limits.udp() - self.udp.available_permits())
    }
    pub(crate) fn is_live(&self) -> bool {
        !self.stop.is_closed()
    }
    /// The local address a flow to `remote` leaves from.
    fn local_for(&self, remote: SocketAddr) -> Result<IpAddr, Error> {
        if remote.port() == 0
            || !crate::config::usable_ip(remote.ip())
            || crate::config::scoped(remote)
            || match &self.routes {
                Routes::AllowedIps(allowed) => !allowed.iter().any(|p| p.contains(remote.ip())),
                Routes::Everywhere => false,
            }
        {
            return Err(Error::NoRoute);
        }
        self.addresses
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() == remote.is_ipv4())
            .ok_or(Error::NoRoute)
    }
    /// A place for a TCP flow: a free one, or the next one freed, waited for
    /// behind earlier waiters for up to [`TCP_SLOT_WAIT`]. A full queue, or
    /// a wait that runs out, is `Busy`.
    pub(crate) async fn tcp_slot(&self) -> Result<TcpSlot, Error> {
        if !self.is_live() {
            return Err(Error::Closed);
        }
        // A freed place goes to the longest waiter, never back to the free
        // count while anyone waits, so this cannot jump the queue.
        if let Ok(permit) = self.tcp.clone().try_acquire_owned() {
            return Ok(TcpSlot(permit));
        }
        // Held for the wait alone; a caller that gives up drops both.
        let _queued = self
            .tcp_waiting
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Busy)?;
        tokio::select! { biased;
            _ = self.stop.cancelled() => Err(Error::Closed),
            permit = tokio::time::timeout(TCP_SLOT_WAIT, self.tcp.clone().acquire_owned()) => match permit {
                Ok(Ok(permit)) => Ok(TcpSlot(permit)),
                Ok(Err(_)) => Err(Error::Closed),
                Err(_) => Err(Error::Busy),
            },
        }
    }
    pub(crate) async fn connect(&self, remote: SocketAddr) -> Result<TcpStream, Error> {
        // An unroutable flow is refused before it takes or waits for a place.
        self.local_for(remote)?;
        let slot = self.tcp_slot().await?;
        self.connect_with_slot(slot, remote).await
    }
    pub(crate) async fn connect_with_slot(
        &self,
        slot: TcpSlot,
        remote: SocketAddr,
    ) -> Result<TcpStream, Error> {
        let TcpSlot(permit) = slot;
        if !Arc::ptr_eq(permit.semaphore(), &self.tcp) {
            return Err(Error::Configuration);
        }
        if !self.is_live() {
            return Err(Error::Closed);
        }
        let local = self.local_for(remote)?;
        let flow = self.stack.connect(local, remote, permit)?;
        let open = tokio::time::timeout(OPEN_TIMEOUT, poll_fn(|cx| flow.poll_open(cx)));
        tokio::select! { biased;
            _ = self.stop.cancelled() => Err(Error::Closed),
            opened = open => opened.map_err(|_| Error::Timeout)?,
        }?;
        Ok(TcpStream(flow))
    }
    pub(crate) async fn open_udp(&self, remote: SocketAddr) -> Result<UdpSession, Error> {
        let local = self.local_for(remote)?;
        if !self.is_live() {
            return Err(Error::Closed);
        }
        let permit = self
            .udp
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Busy)?;
        Ok(UdpSession {
            remote,
            flow: self.stack.open_udp(local, remote, permit)?,
            stop: self.stop.clone(),
            max_payload: usize::from(self.mtu) - if remote.is_ipv4() { 28 } else { 48 },
        })
    }
}
struct StartGuard(Option<Stop>, Option<Stop>);
impl Drop for StartGuard {
    fn drop(&mut self) {
        for stop in [&self.0, &self.1].into_iter().flatten() {
            stop.close();
        }
    }
}

/// A TCP connection through the tunnel. Dropping it breaks it off, unless it
/// was shut down before: then what was written still arrives.
pub struct TcpStream(stack::Tcp);
impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.poll_read(cx, buf)
    }
}
impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_write(cx, buf)
    }
    /// What was written is on its way, or goes as soon as it may.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.finish();
        Poll::Ready(Ok(()))
    }
}
impl TransportStream for TcpStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, buf)
    }
    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, buf)
    }
}

/// What the inner UDP socket did with a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpSendOutcome {
    /// Accepted by the socket. Delivery to the peer is still best effort.
    Accepted,
    /// The socket's send queue was full. The datagram will never be sent.
    DroppedFull,
}

pub struct UdpSession {
    remote: SocketAddr,
    flow: stack::Udp,
    stop: Stop,
    max_payload: usize,
}
impl UdpSession {
    pub fn peer_addr(&self) -> SocketAddr {
        self.remote
    }
    /// The largest payload [`Self::send`] accepts: the tunnel MTU less the
    /// inner IP and UDP headers. Larger datagrams fail with `PacketTooLarge`.
    pub fn max_payload(&self) -> usize {
        self.max_payload
    }
    /// Best-effort send. Use [`Self::send_with_outcome`] to account for local queue drops.
    pub async fn send(&self, payload: &[u8]) -> Result<(), Error> {
        self.send_with_outcome(payload).await.map(|_| ())
    }

    /// Like [`Self::send`], but reports a full UDP socket queue separately.
    /// The session remains open and does not wait for the queue to drain.
    pub async fn send_with_outcome(&self, payload: &[u8]) -> Result<UdpSendOutcome, Error> {
        if payload.len() > self.max_payload {
            return Err(Error::PacketTooLarge);
        }
        if self.stop.is_closed() {
            return Err(Error::Closed);
        }
        // A sender that never waits still lets others have their turn.
        tokio::task::consume_budget().await;
        self.flow.send(payload)
    }
    pub async fn recv(&self) -> Result<Bytes, Error> {
        tokio::select! { biased;
            _ = self.stop.cancelled() => Err(Error::Closed),
            payload = self.flow.receive() => payload,
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod stop_tests {
    use super::*;
    #[tokio::test]
    async fn close_wakes_all_live_waiters_and_is_sticky_for_late_waiters() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let stop = Stop::new();
            let mut waiting = tokio::task::JoinSet::new();
            let cancelled = tokio::spawn({
                let stop = stop.clone();
                async move { stop.cancelled().await }
            });
            for _ in 0..64 {
                waiting.spawn({
                    let stop = stop.clone();
                    async move { stop.cancelled().await }
                });
            }
            tokio::task::yield_now().await;
            cancelled.abort();
            assert!(cancelled.await.unwrap_err().is_cancelled());
            stop.close();
            stop.close();
            while let Some(result) = waiting.join_next().await {
                result.unwrap();
            }
            for _ in 0..4 {
                stop.cancelled().await;
            }
            assert!(stop.is_closed());
        })
        .await
        .unwrap();
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn waiter_registration_can_race_close_without_losing_wakeup() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for _ in 0..128 {
                let stop = Stop::new();
                let barrier = Arc::new(tokio::sync::Barrier::new(2));
                let waiter = tokio::spawn({
                    let stop = stop.clone();
                    let barrier = barrier.clone();
                    async move {
                        barrier.wait().await;
                        stop.cancelled().await;
                    }
                });
                barrier.wait().await;
                stop.close();
                waiter.await.unwrap();
                stop.cancelled().await;
            }
        })
        .await
        .unwrap();
    }
}
