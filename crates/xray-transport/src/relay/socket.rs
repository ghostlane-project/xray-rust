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
                        pending: Mutex::new(VecDeque::new()),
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
    /// Payloads the last read had no place for.
    pending: Mutex<VecDeque<Vec<u8>>>,
}

/// Takes the frames' heads out of what one buffer was filled with, in place,
/// and leaves the server's datagrams end to end: their bytes in all, and the
/// length of each but the last. One buffer holds datagrams of one length, the
/// last of them possibly shorter. A relay that pads its frames can break that:
/// what follows a shorter one then waits in `pending`.
fn unframe(
    wire: &mut [u8],
    stride: usize,
    answer: &mpsc::Sender<Vec<u8>>,
    pending: &mut VecDeque<Vec<u8>>,
) -> (usize, usize) {
    let stride = stride.max(1);
    let (mut kept, mut size) = (0usize, 1usize);
    for at in (0..wire.len()).step_by(stride) {
        let datagram = &wire[at..(at + stride).min(wire.len())];
        if codec::is_stun(datagram) {
            let _ = answer.try_send(datagram.to_vec());
            continue;
        }
        let length = codec::channel_payload(datagram, CHANNEL).map_or(0, <[u8]>::len);
        if length == 0 {
            continue;
        }
        let payload = at + CHANNEL_HEADER..at + CHANNEL_HEADER + length;
        if kept == 0 {
            size = length;
        }
        // Order is kept: once one waits, the rest wait too.
        if !pending.is_empty() || length > size || !kept.is_multiple_of(size) {
            pending.push_back(wire[payload].to_vec());
            continue;
        }
        wire.copy_within(payload, kept);
        kept += length;
    }
    (kept, size)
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
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if !pending.is_empty() {
                let room = bufs.len().min(meta.len()).min(pending.len());
                for ((payload, buffer), meta) in pending.drain(..room).zip(bufs).zip(meta) {
                    // One longer than the buffer is lost, as the socket would lose it.
                    let length = if payload.len() <= buffer.len() {
                        payload.len()
                    } else {
                        0
                    };
                    buffer[..length].copy_from_slice(&payload[..length]);
                    *meta = udp::RecvMeta {
                        addr: self.peer,
                        len: length,
                        stride: length.max(1),
                        ..Default::default()
                    };
                }
                return Poll::Ready(Ok(room));
            }
            let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            let mut carried = 0;
            for (buffer, meta) in bufs.iter_mut().zip(meta.iter_mut()).take(count) {
                let wire = if crate::canonicalize_socket_addr(meta.addr) == self.relay {
                    &mut buffer[..meta.len]
                } else {
                    &mut []
                };
                (meta.len, meta.stride) = unframe(wire, meta.stride, &self.answer, &mut pending);
                meta.addr = self.peer;
                meta.dst_ip = None;
                carried += meta.len;
            }
            // Answers to the refreshing task alone are nothing for the carrier.
            if carried > 0 {
                return Poll::Ready(Ok(count));
            }
        }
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

    /// Two at least: the largest datagram has its frame's head beside it in
    /// the buffer.
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments().max(2)
    }

    fn max_receive_batch(&self) -> usize {
        self.inner.max_receive_batch()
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

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(channel: u16, payload: &[u8], size: usize) -> Vec<u8> {
        let mut frame = codec::channel_header(channel, payload.len()).to_vec();
        frame.extend_from_slice(payload);
        frame.resize(size, 0);
        frame
    }

    /// Splits what a buffer holds as Quinn does.
    fn split(wire: &[u8], (length, stride): (usize, usize)) -> Vec<&[u8]> {
        wire[..length].chunks(stride).collect()
    }

    #[test]
    fn one_read_gives_the_servers_datagrams_and_the_answers_apart() {
        let (answer, mut answers) = mpsc::channel(ANSWERS);
        let mut pending = VecDeque::new();
        let mut request = vec![0; 24];
        request[4..8].copy_from_slice(&codec::MAGIC.to_be_bytes());
        let mut wire = [
            frame(CHANNEL, &[1; 20], 24),
            request.clone(),
            frame(CHANNEL + 1, &[9; 20], 24),
            frame(CHANNEL, &[], 24),
            frame(CHANNEL, &[2; 20], 24),
            frame(CHANNEL, &[3; 7], 11),
        ]
        .concat();
        let taken = unframe(&mut wire, 24, &answer, &mut pending);
        assert_eq!(split(&wire, taken), [&[1; 20][..], &[2; 20], &[3; 7]]);
        assert_eq!(answers.try_recv().unwrap(), request);
        assert!(answers.try_recv().is_err() && pending.is_empty());

        let mut nothing = frame(CHANNEL + 1, &[9; 20], 24);
        assert_eq!(unframe(&mut nothing, 24, &answer, &mut pending).0, 0);
        assert_eq!(unframe(&mut [], 0, &answer, &mut pending).0, 0);
    }

    #[test]
    fn padded_frames_of_several_lengths_keep_their_order() {
        let (answer, _answers) = mpsc::channel(ANSWERS);
        let mut pending = VecDeque::new();
        let mut wire = [
            frame(CHANNEL, &[1; 20], 24),
            frame(CHANNEL, &[2; 18], 24),
            frame(CHANNEL, &[3; 20], 24),
            frame(CHANNEL, &[4; 17], 24),
        ]
        .concat();
        let taken = unframe(&mut wire, 24, &answer, &mut pending);
        assert_eq!(split(&wire, taken), [&[1; 20][..], &[2; 18]]);
        assert_eq!(pending, [vec![3; 20], vec![4; 17]]);
        // What the next buffer brings comes after them.
        let mut next = frame(CHANNEL, &[5; 20], 24);
        assert_eq!(unframe(&mut next, 24, &answer, &mut pending).0, 0);
        assert_eq!(pending.back().unwrap(), &vec![5; 20]);
    }
}
