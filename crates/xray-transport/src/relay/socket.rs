//! A made allocation as the carrier's socket: every datagram to the server
//! leaves as ChannelData to the relay, and ChannelData from the relay comes
//! back as the server's datagram.
use std::{
    collections::VecDeque,
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    task::{ready, Context, Poll, Waker},
    time::Duration,
};

use async_trait::async_trait;
use quinn::{udp, AsyncUdpSocket, Runtime as _, UdpPoller};
use tokio::{net::UdpSocket, sync::mpsc, task::AbortHandle};

use super::{
    allocation::{self, Allocation, Link, Path, CHANNEL},
    codec::{self, CHANNEL_HEADER},
};

/// Requests' answers on their way to the refresh task.
const ANSWERS: usize = 8;
/// Datagrams read from a TCP relay that the carrier has not taken yet; the
/// reader then waits.
const TCP_INBOUND: usize = 256;
/// The largest UDP payload.
const MAX_DATAGRAM: usize = 65_507;
/// How long a released allocation still carries, so that the connection's
/// close reaches the server.
const RELEASE_DELAY: Duration = Duration::from_millis(100);
/// The datagrams Quinn may hand over at once.
const TCP_SEGMENTS: usize = 10;

/// Whether the relay still carries.
#[derive(Default)]
struct State {
    dead: AtomicBool,
    reader: Mutex<Option<Waker>>,
}

impl State {
    fn die(&self) {
        self.dead.store(true, Ordering::Release);
        if let Some(waker) = self.reader.lock().unwrap_or_else(|e| e.into_inner()).take() {
            waker.wake();
        }
    }

    /// Fails once the relay is gone; until then `cx` is woken when it goes.
    fn check(&self, cx: Option<&Context<'_>>) -> io::Result<()> {
        if let Some(cx) = cx {
            *self.reader.lock().unwrap_or_else(|e| e.into_inner()) = Some(cx.waker().clone());
        }
        if self.dead.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the TURN relay allocation is lost",
            ));
        }
        Ok(())
    }
}

/// The refresh task's way to the relay.
struct Maintenance {
    to: To,
    answers: mpsc::Receiver<Vec<u8>>,
}

enum To {
    Udp(Arc<UdpSocket>, SocketAddr),
    Tcp(mpsc::Sender<Vec<u8>>),
}

#[async_trait]
impl Link for Maintenance {
    async fn send(&mut self, message: &[u8]) -> io::Result<()> {
        match &self.to {
            To::Udp(socket, relay) => socket.send_to(message, *relay).await.map(|_| ()),
            // Requests wait for room: only datagrams are dropped.
            To::Tcp(queue) => queue
                .send(message.to_vec())
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe.into()),
        }
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        self.answers
            .recv()
            .await
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
}

/// A ready relay. Dropping it, or [`Self::release`], gives the allocation
/// back.
pub struct RelayClient {
    socket: Arc<dyn AsyncUdpSocket>,
    held: Mutex<Option<Held>>,
}

struct Held {
    allocation: Allocation,
    tasks: Vec<AbortHandle>,
}

impl Drop for Held {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        self.allocation.release();
    }
}

impl fmt::Debug for RelayClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayClient").finish_non_exhaustive()
    }
}

impl RelayClient {
    /// Starts carrying to `peer` and keeping the allocation. Fails only as
    /// the runtime refuses the socket, which [`super::connect`] reports.
    pub(super) fn new(mut allocation: Allocation, peer: SocketAddr) -> io::Result<Self> {
        let state = Arc::new(State::default());
        let (answer, answers) = mpsc::channel(ANSWERS);
        let mut tasks = Vec::new();
        let (socket, to): (Arc<dyn AsyncUdpSocket>, To) = match &mut allocation.path {
            Path::Udp {
                socket,
                data,
                relay,
            } => {
                let data = data.take().ok_or(io::ErrorKind::NotConnected)?;
                let inner = quinn::TokioRuntime.wrap_udp_socket(data)?;
                let port = inner.local_addr()?.port();
                (
                    Arc::new(UdpRelaySocket {
                        inner,
                        relay: *relay,
                        peer,
                        port,
                        state: Arc::clone(&state),
                        answer,
                        send: Mutex::new(Vec::with_capacity(2048)),
                        receive: Mutex::new(Receive::new()),
                    }),
                    To::Udp(Arc::clone(socket), *relay),
                )
            }
            Path::Tcp { queue, reader } => {
                let mut reader =
                    tokio::io::BufReader::new(reader.take().ok_or(io::ErrorKind::NotConnected)?);
                let (datagrams, inbound) = mpsc::channel(TCP_INBOUND);
                let dying = Arc::clone(&state);
                let reading = tokio::spawn(async move {
                    while let Ok(mut frame) = allocation::read_frame(&mut reader).await {
                        if codec::is_stun(&frame) {
                            let _ = answer.try_send(frame);
                            continue;
                        }
                        let Some(length) = codec::channel_payload(&frame, CHANNEL).map(<[u8]>::len)
                        else {
                            continue;
                        };
                        frame.truncate(CHANNEL_HEADER + length);
                        frame.drain(..CHANNEL_HEADER);
                        if datagrams.send(frame).await.is_err() {
                            break;
                        }
                    }
                    dying.die();
                });
                tasks.push(reading.abort_handle());
                (
                    Arc::new(TcpRelaySocket {
                        queue: queue.clone(),
                        inbound: Mutex::new(inbound),
                        peer,
                        state: Arc::clone(&state),
                    }),
                    To::Tcp(queue.clone()),
                )
            }
        };
        let session = Arc::clone(&allocation.session);
        let lifetime = allocation.lifetime;
        let mut link = Maintenance { to, answers };
        let keeping = tokio::spawn(async move {
            allocation::keep(&mut link, &session, peer, lifetime).await;
            state.die();
        });
        tasks.push(keeping.abort_handle());
        Ok(Self {
            socket,
            held: Mutex::new(Some(Held { allocation, tasks })),
        })
    }

    /// The socket the carrier drives; its peer is the server's address.
    pub fn socket(&self) -> Arc<dyn AsyncUdpSocket> {
        Arc::clone(&self.socket)
    }

    /// Gives the allocation back, a moment from now so that what was just
    /// sent still goes through.
    pub fn release(&self) {
        let Some(held) = self.held.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    tokio::time::sleep(RELEASE_DELAY).await;
                    drop(held);
                });
            }
            Err(_) => drop(held),
        }
    }
}

impl Drop for RelayClient {
    fn drop(&mut self) {
        self.release();
    }
}

/// The server's address as Quinn expects the socket's own: of its family.
fn local(peer: SocketAddr, port: u16) -> SocketAddr {
    let ip: IpAddr = if peer.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    SocketAddr::new(ip, port)
}

fn check_transmit(transmit: &udp::Transmit, peer: SocketAddr) -> io::Result<usize> {
    let segment = transmit.segment_size.unwrap_or(transmit.contents.len());
    if transmit.destination != peer
        || segment == 0 && !transmit.contents.is_empty()
        || segment > MAX_DATAGRAM - CHANNEL_HEADER
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a relay socket takes bounded datagrams to its one peer",
        ));
    }
    Ok(segment.max(1))
}

struct UdpRelaySocket {
    inner: Arc<dyn AsyncUdpSocket>,
    relay: SocketAddr,
    peer: SocketAddr,
    port: u16,
    state: Arc<State>,
    answer: mpsc::Sender<Vec<u8>>,
    send: Mutex<Vec<u8>>,
    receive: Mutex<Receive>,
}

struct Receive {
    scratch: Box<[u8]>,
    /// Payloads the last read had no buffer for.
    pending: VecDeque<Vec<u8>>,
}

impl Receive {
    fn new() -> Self {
        Self {
            scratch: vec![0; 65_536].into_boxed_slice(),
            pending: VecDeque::new(),
        }
    }
}

/// Quinn's buffers being filled: one holds datagrams of one length, the
/// last of them possibly shorter.
struct Filling<'a, 'b> {
    bufs: &'a mut [IoSliceMut<'b>],
    meta: &'a mut [udp::RecvMeta],
    used: usize,
}

impl Filling<'_, '_> {
    /// Takes `payload`, unless every buffer is taken.
    fn push(&mut self, payload: &[u8], from: &udp::RecvMeta) -> bool {
        if payload.is_empty() {
            return true;
        }
        if let Some(last) = self.used.checked_sub(1) {
            let meta = &mut self.meta[last];
            if payload.len() <= meta.stride
                && meta.len.is_multiple_of(meta.stride)
                && meta.ecn == from.ecn
                && meta.len + payload.len() <= self.bufs[last].len()
            {
                self.bufs[last][meta.len..meta.len + payload.len()].copy_from_slice(payload);
                meta.len += payload.len();
                return true;
            }
        }
        if self.used >= self.bufs.len().min(self.meta.len()) {
            return false;
        }
        // One longer than the buffer is lost, as the socket would lose it.
        if payload.len() <= self.bufs[self.used].len() {
            self.bufs[self.used][..payload.len()].copy_from_slice(payload);
            self.meta[self.used] = udp::RecvMeta {
                len: payload.len(),
                stride: payload.len(),
                dst_ip: None,
                ..*from
            };
            self.used += 1;
        }
        true
    }
}

impl fmt::Debug for UdpRelaySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySocket")
            .field("transport", &"udp")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for UdpRelaySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        self.state.check(None)?;
        let segment = check_transmit(transmit, self.peer)?;
        let mut framed = self.send.lock().unwrap_or_else(|e| e.into_inner());
        framed.clear();
        // Over UDP ChannelData needs no padding, so equal datagrams stay
        // equal and the kernel still splits the batch.
        for datagram in transmit.contents.chunks(segment) {
            framed.extend_from_slice(&codec::channel_header(CHANNEL, datagram.len()));
            framed.extend_from_slice(datagram);
        }
        self.inner.try_send(&udp::Transmit {
            destination: self.relay,
            ecn: transmit.ecn,
            contents: &framed,
            segment_size: transmit.segment_size.map(|_| segment + CHANNEL_HEADER),
            src_ip: None,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.state.check(Some(cx))?;
        let mut receive = self.receive.lock().unwrap_or_else(|e| e.into_inner());
        let Receive { scratch, pending } = &mut *receive;
        let mut out = Filling {
            bufs,
            meta,
            used: 0,
        };
        let plain = udp::RecvMeta {
            addr: self.peer,
            ..Default::default()
        };
        while let Some(payload) = pending.front() {
            if !out.push(payload, &plain) {
                break;
            }
            pending.pop_front();
        }
        while out.used == 0 {
            let mut wire = [IoSliceMut::new(scratch)];
            let mut read = [udp::RecvMeta::default()];
            let count = ready!(self.inner.poll_recv(cx, &mut wire, &mut read))?;
            let read = read[0];
            if count == 0 || crate::canonicalize_socket_addr(read.addr) != self.relay {
                continue;
            }
            let from = udp::RecvMeta {
                addr: self.peer,
                ..read
            };
            for datagram in scratch[..read.len].chunks(read.stride.max(1)) {
                if codec::is_stun(datagram) {
                    let _ = self.answer.try_send(datagram.to_vec());
                } else if let Some(payload) = codec::channel_payload(datagram, CHANNEL) {
                    // Order is kept: once one waits, the rest wait too.
                    if !pending.is_empty() || !out.push(payload, &from) {
                        pending.push_back(payload.to_vec());
                    }
                }
            }
        }
        Poll::Ready(Ok(out.used))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(local(self.peer, self.port))
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

struct TcpRelaySocket {
    queue: mpsc::Sender<Vec<u8>>,
    inbound: Mutex<mpsc::Receiver<Vec<u8>>>,
    peer: SocketAddr,
    state: Arc<State>,
}

impl fmt::Debug for TcpRelaySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySocket")
            .field("transport", &"tcp")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// A send never waits: a full queue drops the datagram.
#[derive(Debug)]
struct Always;

impl UdpPoller for Always {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for TcpRelaySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Always)
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        self.state.check(None)?;
        let segment = check_transmit(transmit, self.peer)?;
        for datagram in transmit.contents.chunks(segment) {
            let Ok(room) = self.queue.try_reserve() else {
                break;
            };
            let padded = CHANNEL_HEADER + datagram.len().next_multiple_of(4);
            let mut frame = Vec::with_capacity(padded);
            frame.extend_from_slice(&codec::channel_header(CHANNEL, datagram.len()));
            frame.extend_from_slice(datagram);
            frame.resize(padded, 0);
            room.send(frame);
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.state.check(Some(cx))?;
        let mut inbound = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = 0;
        while count < bufs.len().min(meta.len()) {
            let datagram = match inbound.poll_recv(cx) {
                Poll::Ready(Some(datagram)) => datagram,
                // The reader is gone, and with it the connection.
                Poll::Ready(None) if count == 0 => {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
                }
                _ => break,
            };
            if datagram.is_empty() || datagram.len() > bufs[count].len() {
                continue;
            }
            bufs[count][..datagram.len()].copy_from_slice(&datagram);
            meta[count] = udp::RecvMeta {
                addr: self.peer,
                len: datagram.len(),
                stride: datagram.len(),
                ..Default::default()
            };
            count += 1;
        }
        if count == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(count))
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(local(self.peer, 0))
    }

    fn may_fragment(&self) -> bool {
        false
    }

    fn max_transmit_segments(&self) -> usize {
        TCP_SEGMENTS
    }
}
