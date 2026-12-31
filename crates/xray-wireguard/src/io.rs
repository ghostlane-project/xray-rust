use crate::amnezia::{Opened, Sealed, Wire};
use crate::client::{Stop, IP_PACKET_QUEUE};
use bytes::Buf;
use ghostlane_atomic64::AtomicU64;
use gotatun::{
    packet::{Ip, Packet, PacketBufPool},
    tun::{IpRecv, IpSend, MtuWatcher},
    udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams},
};
use rand::RngCore;
use std::{
    io::{self, IoSlice},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use tokio::{
    io::Interest,
    net::UdpSocket,
    sync::{mpsc, watch, Notify},
};
use xray_transport::SocketProtector;
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "WireGuard closed")
}

/// The device's outgoing path from one end to the other, for a stopping
/// client to wait until it is empty: the inner packets [`IpRx`] handed to the
/// device, and the data datagrams [`Udp`] sent, one for each. A packet the
/// device drops leaves the second count short for good; the wait has a
/// deadline for that.
#[derive(Default)]
pub(crate) struct Outgoing {
    /// Inner packets handed to the device, added once per batch.
    taken: AtomicU64,
    /// Data datagrams that carry a packet, added once per datagram.
    sent: AtomicU64,
    /// Keepalives AmneziaWG filled, which `sent` counts as carrying one.
    pub(crate) keepalives: Arc<AtomicU64>,
    /// `taken` is final: the stack's channel is closed and empty.
    drained: AtomicBool,
    /// A stopping client waits on `wake`: only then does a send ring it.
    waiting: AtomicBool,
    wake: Notify,
}
impl Outgoing {
    /// The datagram that WireGuard's transport data message with `len`
    /// bytes is: longer than an empty keepalive (32 bytes), so it carries
    /// an inner packet.
    fn carries_packet(datagram: &[u8]) -> bool {
        datagram.first() == Some(&4) && datagram.len() > 32
    }
    fn sent_one(&self) {
        self.sent.fetch_add(1, Ordering::Relaxed);
        if self.waiting.load(Ordering::Relaxed) {
            self.wake.notify_waiters();
        }
    }
    /// What was handed to the device and not sent yet; `None` while the
    /// stack may still hand over more.
    fn in_flight(&self) -> Option<u64> {
        self.drained.load(Ordering::Acquire).then(|| {
            (self.taken.load(Ordering::Acquire) + self.keepalives.load(Ordering::Relaxed))
                .saturating_sub(self.sent.load(Ordering::Acquire))
        })
    }
    /// Waits until the stack's channel is closed and empty and every packet
    /// handed to the device has left as a datagram. A wake the relaxed flag
    /// misses costs at most the 2 ms of the look again.
    pub(crate) async fn flushed(&self) {
        self.waiting.store(true, Ordering::Release);
        loop {
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.in_flight() == Some(0) {
                return;
            }
            let _ = tokio::time::timeout(std::time::Duration::from_millis(2), notified).await;
        }
    }
}

#[derive(Clone)]
pub(crate) struct Factory {
    pub(crate) ipv4: bool,
    pub(crate) ipv6: bool,
    pub(crate) protector: Option<Arc<dyn SocketProtector>>,
    pub(crate) protection_failed: Arc<AtomicBool>,
    pub(crate) stop: Stop,
    pub(crate) carrier: watch::Sender<Option<Arc<Sockets>>>,
    /// `finalmask.udp`, which takes one socket to the one peer.
    pub(crate) masks: Option<Masks>,
    /// Xray-core's `reserved`: bytes 1..3 of every datagram sent.
    pub(crate) reserved: Option<[u8; 3]>,
    /// AmneziaWG over the engine's messages.
    pub(crate) amnezia: Option<Arc<Wire>>,
    pub(crate) outgoing: Arc<Outgoing>,
}
/// A published carrier: a socket per enabled family, or one socket under
/// `finalmask.udp` to the one peer.
pub(crate) enum Sockets {
    Plain([Option<Arc<UdpSocket>>; 2]),
    Masked(Arc<xray_transport::MaskedUdpSocket>),
}
/// `finalmask.udp` and the peer endpoint its socket is opened for.
#[derive(Clone)]
pub(crate) struct Masks {
    pub(crate) config: Arc<xray_transport::hysteria::HysteriaCarrierConfig>,
    pub(crate) peer: SocketAddr,
}

#[derive(Clone)]
pub(crate) struct Udp {
    carrier: watch::Receiver<Option<Arc<Sockets>>>,
    next: usize,
    // Populated only by the receive half; cloned send handles hold no retired sockets.
    receiving: Option<Arc<Sockets>>,
    previous: Option<(Arc<Sockets>, tokio::time::Instant)>,
    stop: Stop,
    reserved: Option<[u8; 3]>,
    amnezia: Option<Arc<Wire>>,
    outgoing: Arc<Outgoing>,
}
impl Factory {
    /// Publish a complete, protected socket set in one step. The engine and its
    /// sessions keep running; the receive half drains one retired set briefly.
    pub(crate) async fn rebind(&self) -> io::Result<()> {
        if self.stop.is_closed() {
            return Err(closed());
        }
        let sockets = match &self.masks {
            // Xray-core opens its masked socket anew, the masks' state with
            // it, whenever WireGuard binds again.
            Some(masks) => {
                let socket = self.socket(masks.peer.is_ipv6())?;
                let masked = tokio::select! { biased;
                    _ = self.stop.cancelled() => return Err(closed()),
                    result = xray_transport::MaskedUdpSocket::connect(
                        socket,
                        masks.peer,
                        &masks.config,
                        self.protector.clone(),
                    ) => result?,
                };
                Sockets::Masked(Arc::new(masked))
            }
            None => {
                // If the second protection fails, the first socket is also
                // dropped.
                let mut sockets = [None, None];
                for (index, enabled) in [self.ipv4, self.ipv6].into_iter().enumerate() {
                    if enabled {
                        sockets[index] =
                            Some(Arc::new(UdpSocket::from_std(self.socket(index == 1)?)?));
                    }
                }
                Sockets::Plain(sockets)
            }
        };
        if self.stop.is_closed() {
            return Err(closed());
        }
        self.carrier.send_replace(Some(Arc::new(sockets)));
        Ok(())
    }

    /// A protected, nonblocking socket of one family.
    fn socket(&self, ipv6: bool) -> io::Result<std::net::UdpSocket> {
        let bind = if ipv6 {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        };
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(bind),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if ipv6 {
            socket.set_only_v6(true)?;
        }
        // Concurrent inner TCP windows can arrive in one carrier burst.
        // A small system UDP queue loses those packets before the bounded
        // engine sees them, producing long TCP retransmission tails. This
        // matches both pinned wireguard-go socket-buffer requests. It is
        // kernel storage per enabled family, not part of process RSS;
        // the OS may clamp or reject the request under its own limits.
        let _ = socket.set_recv_buffer_size(7 * 1024 * 1024);
        let _ = socket.set_send_buffer_size(7 * 1024 * 1024);
        socket.bind(&bind.into())?;
        let socket: std::net::UdpSocket = socket.into();
        // Protect every socket before the factory publishes either half.
        xray_transport::protect_std_udp_socket(&socket, self.protector.as_deref()).map_err(
            |_| {
                self.protection_failed.store(true, Ordering::Release);
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "WireGuard socket protection failed",
                )
            },
        )?;
        if self.stop.is_closed() {
            return Err(closed());
        }
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}
impl UdpTransportFactory for Factory {
    type Send = Udp;
    type Recv = Udp;
    async fn bind(&mut self, _: &UdpTransportFactoryParams) -> io::Result<(Udp, Udp)> {
        self.rebind().await?;
        let udp = Udp {
            carrier: self.carrier.subscribe(),
            next: 0,
            receiving: None,
            previous: None,
            stop: self.stop.clone(),
            reserved: self.reserved,
            amnezia: self.amnezia.clone(),
            outgoing: self.outgoing.clone(),
        };
        Ok((udp.clone(), udp))
    }
}
impl UdpSend for Udp {
    type SendManyBuf = ();
    // Reuse Gotatun's bounded recv_many path to amortize channel selection.
    // The default send_many_to keeps the existing per-packet socket selection,
    // cancellation, protection and roaming behavior, including mixed peers.
    fn max_number_of_packets_to_send(&self) -> usize {
        16
    }
    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        // A transport data message with an inner IP packet in it.
        let carries = Outgoing::carries_packet(&packet);
        let result = self.send_datagram(packet, destination).await;
        if carries {
            // Sent or failed, it has left the device's path.
            self.outgoing.sent_one();
        }
        result
    }
}
impl Udp {
    async fn send_datagram(&self, mut packet: Packet, destination: SocketAddr) -> io::Result<()> {
        let mut sealed = Sealed::default();
        if let Some(wire) = &self.amnezia {
            if wire.withholds(&packet) {
                return Ok(());
            }
            // A handshake initiation: what goes ahead of it goes first. One of
            // those that cannot be sent does not keep the handshake back.
            if packet.len() == 148 && packet.first() == Some(&1) {
                for ahead in wire.ahead_of_initiation() {
                    let _ = self.transmit(&ahead, destination).await;
                }
            }
            // With the messages left as they are, the engine reads its cookie
            // replies itself and its MACs stand.
            if wire.changes_messages() {
                sealed = wire.seal(&mut packet).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "not a WireGuard message")
                })?;
                if sealed.trailer != 0 {
                    let length = packet.len();
                    let buffer = packet.buf_mut();
                    buffer.resize(length + sealed.trailer, 0);
                    rand::thread_rng().fill_bytes(&mut buffer[length..]);
                }
            }
        }
        // Xray-core's `bind.Send` writes `reserved` over bytes 1..3 of every
        // datagram longer than three bytes, inside any mask, after the engine
        // computed mac1 over the zeros.
        if let Some(reserved) = self.reserved {
            if let Some(bytes) = packet.get_mut(1..4) {
                bytes.copy_from_slice(&reserved);
            }
        }
        if sealed.padding == 0 {
            self.transmit(&packet, destination).await
        } else {
            self.transmit_padded(&mut packet, &sealed, destination)
                .await
        }
    }

    /// The published socket for `destination`, or the masked one.
    async fn carrier_for(&self, destination: SocketAddr) -> io::Result<Carrier> {
        // The ready path must retain Tokio's cooperative scheduling budget.
        // Register a cancellation waiter only when sending actually blocks.
        tokio::task::consume_budget().await;
        if self.stop.is_closed() {
            return Err(closed());
        }
        let sockets = self.carrier.borrow().as_ref().ok_or_else(closed)?.clone();
        match &*sockets {
            Sockets::Plain(sockets) => sockets[usize::from(destination.is_ipv6())]
                .clone()
                .map(Carrier::Plain)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "WireGuard endpoint family unavailable",
                    )
                }),
            // The masks were opened for the one peer's endpoint, which the
            // masked socket reports every reply from.
            Sockets::Masked(socket) if socket.peer() == destination => {
                Ok(Carrier::Masked(socket.clone()))
            }
            Sockets::Masked(_) => Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "WireGuard masks carry one peer",
            )),
        }
    }

    async fn transmit(&self, datagram: &[u8], destination: SocketAddr) -> io::Result<()> {
        let socket = match self.carrier_for(destination).await? {
            Carrier::Plain(socket) => socket,
            Carrier::Masked(socket) => {
                return tokio::select! { biased;
                    _ = self.stop.cancelled() => Err(closed()),
                    result = socket.send(datagram) => result,
                };
            }
        };
        match socket.try_send_to(datagram, destination) {
            Ok(n) => return whole(n, datagram.len()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        tokio::select! { biased;
            _ = self.stop.cancelled() => Err(closed()),
            result = socket.send_to(datagram, destination) => whole(result?, datagram.len()),
        }
    }

    /// `packet` behind `padding` random bytes: the two are gathered by the
    /// system, so the message is not moved.
    async fn transmit_padded(
        &self,
        packet: &mut Packet,
        &Sealed { padding, nonce, .. }: &Sealed,
        destination: SocketAddr,
    ) -> io::Result<()> {
        let wire = self.amnezia.as_ref().ok_or_else(closed)?;
        let socket = match self.carrier_for(destination).await? {
            Carrier::Plain(socket) => socket,
            // The masks take one slice: the message makes room within its own
            // buffer.
            Carrier::Masked(_) => {
                let length = packet.len();
                let buffer = packet.buf_mut();
                buffer.resize(length + padding, 0);
                buffer.copy_within(..length, padding);
                wire.with_padding(padding, nonce, |bytes| {
                    buffer[..padding].copy_from_slice(bytes)
                });
                return self.transmit(packet, destination).await;
            }
        };
        let address = socket2::SockAddr::from(destination);
        loop {
            let sent = wire.with_padding(padding, nonce, |bytes| {
                socket.try_io(Interest::WRITABLE, || {
                    socket2::SockRef::from(&*socket)
                        .send_to_vectored(&[IoSlice::new(bytes), IoSlice::new(packet)], &address)
                })
            });
            match sent {
                Ok(n) => return whole(n, padding + packet.len()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
            tokio::select! { biased;
                _ = self.stop.cancelled() => return Err(closed()),
                ready = socket.writable() => ready?,
            }
        }
    }
}
/// A socket a datagram leaves by.
enum Carrier {
    Plain(Arc<UdpSocket>),
    Masked(Arc<xray_transport::MaskedUdpSocket>),
}
fn whole(sent: usize, length: usize) -> io::Result<()> {
    if sent != length {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short WireGuard datagram",
        ));
    }
    Ok(())
}
/// How long a carrier that failed to receive is left alone before it is read
/// again: as long as wireguard-go waits.
const RECEIVE_RETRY: std::time::Duration = std::time::Duration::from_millis(333);

impl Udp {
    /// Waits until a carrier whose receive failed can be read again; fails when
    /// the tunnel has ended, and for no other reason. The engine takes an error
    /// for the tunnel's end and never reads a carrier after it, not even the
    /// one a change of network opens.
    async fn read_again(&self, error: &io::Error) -> io::Result<()> {
        if xray_transport::concerns_one_datagram(error) {
            return Ok(());
        }
        tokio::select! { biased;
            _ = self.stop.cancelled() => Err(closed()),
            _ = tokio::time::sleep(RECEIVE_RETRY) => Ok(()),
        }
    }
}

impl UdpRecv for Udp {
    type RecvManyBuf = ();
    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        loop {
            let (mut packet, source) = self.recv_datagram(pool).await?;
            match &self.amnezia {
                Some(wire) if wire.changes_messages() => {
                    // What is no message of this server's is read over: junk,
                    // signatures, a stranger's datagrams.
                    let Some(Opened { padding, length }) = wire.open(&mut packet) else {
                        continue;
                    };
                    packet.truncate(padding + length);
                    packet.buf_mut().advance(padding);
                }
                // Xray-core's bind clears bytes 1..3 of every datagram longer
                // than three bytes, `reserved` set or not, before WireGuard
                // reads it: a peer may echo its client id there, and mac1
                // covers those bytes.
                _ => {
                    if let Some(bytes) = packet.get_mut(1..4) {
                        bytes.fill(0);
                    }
                }
            }
            return Ok((packet, source));
        }
    }
}

impl Udp {
    /// The next datagram of the carrier, as it came.
    async fn recv_datagram(
        &mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<(Packet, SocketAddr)> {
        let mut packet = pool.get();
        let (n, source) = loop {
            // Observe each published socket set even if replacement raced with
            // the previous recv call. Keep at most one old set for a bounded
            // drain: an authenticated reply can still be in flight to its port.
            let sockets = self
                .carrier
                .borrow_and_update()
                .as_ref()
                .ok_or_else(closed)?
                .clone();
            if self
                .receiving
                .as_ref()
                .is_some_and(|old| !Arc::ptr_eq(old, &sockets))
            {
                self.previous = self.receiving.take().map(|old| {
                    (
                        old,
                        tokio::time::Instant::now() + std::time::Duration::from_secs(3),
                    )
                });
            }
            self.receiving = Some(sockets.clone());
            let expires = self.previous.as_ref().map(|(_, expires)| *expires);
            if expires.is_some_and(|expires| expires <= tokio::time::Instant::now()) {
                self.previous = None;
                continue;
            }
            tokio::select! { biased;
                _ = self.stop.cancelled() => return Err(closed()),
                result = self.carrier.changed() => { result.map_err(|_| closed())?; },
                _ = async { match expires {
                    Some(expires) => tokio::time::sleep_until(expires).await,
                    None => std::future::pending().await,
                }} => { self.previous = None; },
                result = std::future::poll_fn(|cx| {
                    // Prefer the new carrier; alternate family priority. Old
                    // packets still pass the engine's authentication/replay checks.
                    for sockets in std::iter::once(&sockets).chain(self.previous.as_ref().map(|(sockets, _)| sockets)) {
                        let sockets = match &**sockets {
                            Sockets::Plain(sockets) => sockets,
                            Sockets::Masked(socket) => {
                                if let std::task::Poll::Ready(result) = socket.poll_recv(cx, &mut packet) {
                                    return std::task::Poll::Ready(result);
                                }
                                continue;
                            }
                        };
                        for offset in 0..2 {
                            let index = (self.next + offset) % 2;
                            if let Some(socket) = &sockets[index] {
                                let mut buf = tokio::io::ReadBuf::new(&mut packet);
                                if let std::task::Poll::Ready(result) = socket.poll_recv_from(cx, &mut buf) {
                                    self.next = 1 - index;
                                    return std::task::Poll::Ready(result.map(|source| (buf.filled().len(), source)));
                                }
                            }
                        }
                    }
                    std::task::Poll::Pending
                }) => match result {
                    Ok(received) => break received,
                    Err(error) => self.read_again(&error).await?,
                },
            }
        };
        packet.truncate(n);
        Ok((packet, source))
    }
}
pub(crate) struct IpTx {
    pub(crate) tx: mpsc::Sender<Packet<Ip>>,
    pub(crate) stop: Stop,
}
pub(crate) struct IpRx {
    pub(crate) batch: Vec<Packet<Ip>>,
    pub(crate) rx: mpsc::Receiver<Packet<Ip>>,
    pub(crate) mtu: u16,
    pub(crate) stop: Stop,
    pub(crate) wake: Arc<Notify>,
    pub(crate) outgoing: Arc<Outgoing>,
}
impl IpSend for IpTx {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        tokio::select! { biased;
            _ = self.stop.cancelled() => Err(closed()),
            result = self.tx.send(packet) => result.map_err(|_| closed()),
        }
    }
}
impl IpRecv for IpRx {
    async fn recv<'a>(
        &'a mut self,
        _: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        // Drain only an already available bounded batch. recv_many waits for
        // one packet, never for a full batch, so sparse traffic gains no delay.
        self.batch.clear();
        let count = tokio::select! { biased;
            _ = self.stop.cancelled() => return Err(closed()),
            count = self.rx.recv_many(&mut self.batch, IP_PACKET_QUEUE) => count,
        };
        if count == 0 {
            // The stack closed its channel, and all it sent is handed over.
            self.outgoing.drained.store(true, Ordering::Release);
            self.outgoing.wake.notify_waiters();
            return Err(closed());
        }
        self.outgoing
            .taken
            .fetch_add(count as u64, Ordering::Release);
        // One notification exposes all newly freed channel slots to the stack.
        self.wake.notify_one();
        Ok(self.batch.drain(..))
    }
    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(self.mtu)
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use std::time::Duration;

    fn packet(id: u8) -> Packet<Ip> {
        let mut bytes = bytes::BytesMut::zeroed(20);
        bytes[0] = 0x45;
        bytes[3] = 20;
        bytes[5] = id;
        Packet::from_bytes(bytes).try_into_ip().unwrap()
    }

    fn pair() -> (mpsc::Sender<Packet<Ip>>, IpRx) {
        let (tx, rx) = mpsc::channel(IP_PACKET_QUEUE * 2);
        (
            tx,
            IpRx {
                rx,
                batch: Vec::with_capacity(IP_PACKET_QUEUE),
                mtu: 1420,
                stop: Stop::new(),
                wake: Arc::new(Notify::new()),
                outgoing: Arc::default(),
            },
        )
    }

    #[tokio::test]
    async fn available_batch_is_bounded_ordered_and_notifies_capacity() {
        let (tx, mut rx) = pair();
        let mut pool = PacketBufPool::new(0);
        for id in 0..(IP_PACKET_QUEUE + 1) as u8 {
            tx.send(packet(id)).await.unwrap();
        }
        let batch: Vec<_> = rx
            .recv(&mut pool)
            .await
            .unwrap()
            .map(|p| p.into_bytes()[5])
            .collect();
        assert_eq!(batch, (0..IP_PACKET_QUEUE as u8).collect::<Vec<_>>());
        tokio::time::timeout(Duration::from_secs(1), rx.wake.notified())
            .await
            .unwrap();
        let batch: Vec<_> = tokio::time::timeout(Duration::from_secs(1), rx.recv(&mut pool))
            .await
            .unwrap()
            .unwrap()
            .map(|p| p.into_bytes()[5])
            .collect();
        assert_eq!(batch, [IP_PACKET_QUEUE as u8]);
        drop(tx);
        assert!(
            matches!(rx.recv(&mut pool).await, Err(e) if e.kind() == io::ErrorKind::BrokenPipe)
        );
    }

    #[tokio::test]
    async fn cancellation_wins_over_queued_packets_and_wakes_empty_reader() {
        let (tx, mut rx) = pair();
        let mut pool = PacketBufPool::new(0);
        tx.send(packet(1)).await.unwrap();
        rx.stop.close();
        assert!(
            matches!(rx.recv(&mut pool).await, Err(e) if e.kind() == io::ErrorKind::BrokenPipe)
        );
        assert_eq!(rx.rx.len(), 1);

        let (_tx, mut rx) = pair();
        let stop = rx.stop.clone();
        let pending = async {
            assert!(
                matches!(rx.recv(&mut pool).await, Err(e) if e.kind() == io::ErrorKind::BrokenPipe)
            );
        };
        let close = async {
            tokio::task::yield_now().await;
            stop.close();
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(pending, close);
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod udp_ready_send_tests {
    use super::*;
    use std::time::Duration;
    async fn sender() -> (watch::Sender<Option<Arc<Sockets>>>, Udp, Arc<UdpSocket>) {
        let local = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        local.writable().await.unwrap();
        let (carrier, receive) =
            watch::channel(Some(Arc::new(Sockets::Plain([Some(local.clone()), None]))));
        let udp = Udp {
            carrier: receive,
            next: 0,
            receiving: None,
            previous: None,
            stop: Stop::new(),
            reserved: None,
            amnezia: None,
            outgoing: Arc::default(),
        };
        (carrier, udp, local)
    }
    fn packet(data: &[u8]) -> Packet {
        Packet::from_bytes(bytes::BytesMut::from(data))
    }
    #[tokio::test]
    async fn ready_send_preserves_stop_destination_and_rebind() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (carrier, udp, first) = sender().await;
            udp.send_to(packet(b"a"), a.local_addr().unwrap())
                .await
                .unwrap();
            let mut bytes = [0; 16];
            let (n, source) = a.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..n], b"a");
            assert_eq!(source, first.local_addr().unwrap());
            let second = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            second.writable().await.unwrap();
            carrier.send_replace(Some(Arc::new(Sockets::Plain([Some(second.clone()), None]))));
            udp.send_to(packet(b"b"), b.local_addr().unwrap())
                .await
                .unwrap();
            let (n, source) = b.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..n], b"b");
            assert_eq!(source, second.local_addr().unwrap());
            udp.stop.close();
            assert_eq!(
                udp.send_to(packet(b"cancelled"), a.local_addr().unwrap())
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::BrokenPipe
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(20), a.recv_from(&mut bytes))
                    .await
                    .is_err()
            );
        })
        .await
        .unwrap();
    }
    /// Xray-core's `bind`: `reserved` over bytes 1..3 of each datagram
    /// longer than three bytes sent, and those bytes cleared on each one
    /// received, `reserved` set or not. Without `reserved` a datagram leaves
    /// exactly as the engine made it.
    #[tokio::test]
    async fn reserved_bytes_are_written_on_send_and_cleared_on_receive() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer_addr = peer.local_addr().unwrap();
            let mut bytes = [0; 64];
            let data = [4, 0, 0, 0, 0xaa, 0xbb, 0xcc];
            for (reserved, short, long) in [
                (None, [1, 0, 0], data),
                (Some([7, 8, 9]), [1, 0, 0], [4, 7, 8, 9, 0xaa, 0xbb, 0xcc]),
            ] {
                let (_carrier, mut udp, local) = sender().await;
                udp.reserved = reserved;
                for (sent, expected) in [
                    (&data[..], &long[..]),
                    (&data[..4], &long[..4]),
                    (&short[..], &short[..]),
                ] {
                    udp.send_to(packet(sent), peer_addr).await.unwrap();
                    let (n, _) = peer.recv_from(&mut bytes).await.unwrap();
                    assert_eq!(&bytes[..n], expected, "{reserved:?}");
                }
                let mut pool = PacketBufPool::new(1);
                for (echoed, expected) in [
                    (&[2, 9, 9, 9, 0xaa][..], &[2, 0, 0, 0, 0xaa][..]),
                    (&[4, 9, 9, 9][..], &[4, 0, 0, 0][..]),
                    (&[4, 9, 9][..], &[4, 9, 9][..]),
                ] {
                    peer.send_to(echoed, local.local_addr().unwrap())
                        .await
                        .unwrap();
                    let (received, source) = udp.recv_from(&mut pool).await.unwrap();
                    assert_eq!(&received[..], expected, "{reserved:?}");
                    assert_eq!(source, peer_addr);
                }
            }
        })
        .await
        .unwrap();
    }
    #[tokio::test(flavor = "current_thread")]
    async fn continuously_ready_send_yields_to_other_tasks() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_carrier, udp, _local) = sender().await;
        let ran = Arc::new(AtomicBool::new(false));
        let mark = ran.clone();
        let task = tokio::spawn(async move {
            mark.store(true, Ordering::Release);
        });
        for _ in 0..512 {
            udp.send_to(packet(b"x"), peer.local_addr().unwrap())
                .await
                .unwrap();
        }
        assert!(
            ran.load(Ordering::Acquire),
            "ready UDP sends must honor the cooperative budget"
        );
        task.await.unwrap();
    }
}

#[cfg(test)]
mod udp_receive_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// A carrier as the engine reads it, its IPv4 socket, and where that is reached.
    async fn bound() -> (Factory, Udp, Arc<UdpSocket>, SocketAddr) {
        let mut factory = Factory {
            ipv4: true,
            ipv6: false,
            protector: None,
            protection_failed: Arc::new(AtomicBool::new(false)),
            stop: Stop::new(),
            carrier: watch::channel(None).0,
            masks: None,
            reserved: None,
            amnezia: None,
            outgoing: Arc::default(),
        };
        let (_, receive) = factory
            .bind(&UdpTransportFactoryParams {
                addr: None,
                port: 0,
                #[cfg(target_os = "linux")]
                fwmark: None,
            })
            .await
            .unwrap();
        let socket = match &**factory.carrier.borrow().as_ref().unwrap() {
            Sockets::Plain([Some(socket), None]) => Arc::clone(socket),
            _ => panic!("one IPv4 socket"),
        };
        let reached = (Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port()).into();
        (factory, receive, socket, reached)
    }

    /// An address of this machine whose port is closed: its system refuses what comes.
    /// Not of the loopback address the other tests take ports of, where there is another.
    async fn closed_port() -> SocketAddr {
        let host = if cfg!(target_vendor = "apple") {
            "127.0.0.1"
        } else {
            "127.0.0.2"
        };
        let socket = UdpSocket::bind((host, 0)).await.unwrap();
        socket.local_addr().unwrap()
    }

    /// Reads until `wanted` comes, past no more than one other datagram. Its
    /// bytes 1..3 come cleared, as the carrier clears those of every datagram.
    async fn until(receive: &mut Udp, wanted: &[u8]) {
        let mut wanted = wanted.to_vec();
        wanted[1..4].fill(0);
        let mut pool = PacketBufPool::new(1);
        for _ in 0..2 {
            let (packet, _) =
                tokio::time::timeout(Duration::from_secs(5), receive.recv_from(&mut pool))
                    .await
                    .expect("nothing was received")
                    .expect("the carrier ended");
            if packet[..] == wanted[..] {
                return;
            }
        }
        panic!("the datagram did not come");
    }

    /// A server that restarts: its system refuses what comes meanwhile.
    #[tokio::test]
    async fn a_refused_datagram_does_not_end_the_carrier() {
        let (_factory, mut receive, socket, reached) = bound().await;
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket
            .send_to(b"request", closed_port().await)
            .await
            .unwrap();
        server.send_to(b"reply", reached).await.unwrap();
        until(&mut receive, b"reply").await;
        // Every system reports it to a socket that has a peer; Windows also to one that has none.
        #[cfg(unix)]
        {
            socket.connect(closed_port().await).await.unwrap();
            socket.send(b"request").await.unwrap();
            let mut pool = PacketBufPool::new(1);
            let waited =
                tokio::time::timeout(Duration::from_millis(100), receive.recv_from(&mut pool));
            assert!(waited.await.is_err(), "the refusal was said to the engine");
            socket.connect(server.local_addr().unwrap()).await.unwrap();
            server
                .send_to(b"another", socket.local_addr().unwrap())
                .await
                .unwrap();
            until(&mut receive, b"another").await;
        }
    }

    /// Windows reports it, other systems cut it to the buffer.
    #[tokio::test]
    async fn a_datagram_larger_than_the_buffer_does_not_end_the_carrier() {
        let (_factory, mut receive, _socket, reached) = bound().await;
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        server.send_to(&[1; 6000], reached).await.unwrap();
        server.send_to(b"reply", reached).await.unwrap();
        until(&mut receive, b"reply").await;
    }

    #[tokio::test]
    async fn a_carrier_that_fails_is_read_again_until_the_tunnel_ends() {
        let (factory, receive, _socket, _reached) = bound().await;
        let started = Instant::now();
        receive
            .read_again(&io::ErrorKind::NetworkDown.into())
            .await
            .unwrap();
        assert!(
            started.elapsed() >= RECEIVE_RETRY,
            "a socket that fails for good would spin"
        );
        factory.stop.close();
        let started = Instant::now();
        let ended = receive.read_again(&io::ErrorKind::NetworkDown.into()).await;
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert!(started.elapsed() < RECEIVE_RETRY);
    }
}

#[cfg(test)]
mod amnezia_carrier_tests {
    use super::*;
    use std::time::Duration;
    use xray_proxy::wireguard::{Amnezia, AmneziaFields};

    /// A transport message of nine bytes' padding and type 700 leaves and
    /// comes back the same by the system's gathering and through a masked
    /// socket, which takes one slice; what is no message of the server's is
    /// read over.
    #[tokio::test]
    async fn padded_messages_cross_plain_and_masked_sockets() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let parameters = Amnezia::new(AmneziaFields {
                s: [None, None, None, Some(9)],
                h: [None, None, None, Some("700")],
                ..Default::default()
            })
            .unwrap()
            .unwrap();
            for masked in [false, true] {
                let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let peer = server.local_addr().unwrap();
                let mut factory = Factory {
                    ipv4: true,
                    ipv6: false,
                    protector: None,
                    protection_failed: Arc::new(AtomicBool::new(false)),
                    stop: Stop::new(),
                    carrier: watch::channel(None).0,
                    masks: masked.then(|| Masks {
                        config: Arc::default(),
                        peer,
                    }),
                    reserved: None,
                    amnezia: Some(Arc::new(Wire::new(parameters.clone(), &[1; 32], [[2; 32]]))),
                    outgoing: Arc::default(),
                };
                let (send, mut receive) = factory
                    .bind(&UdpTransportFactoryParams {
                        addr: None,
                        port: 0,
                        #[cfg(target_os = "linux")]
                        fwmark: None,
                    })
                    .await
                    .unwrap();
                let mut message = [0xab; 1452];
                message[..4].copy_from_slice(&[4, 0, 0, 0]);
                send.send_to(
                    Packet::from_bytes(bytes::BytesMut::from(&message[..])),
                    peer,
                )
                .await
                .unwrap();
                let mut bytes = [0; 2048];
                let (n, client) = server.recv_from(&mut bytes).await.unwrap();
                assert_eq!(n, 9 + message.len(), "masked: {masked}");
                assert_eq!(bytes[9..13], 700u32.to_le_bytes());
                assert_eq!(bytes[13..n], message[4..]);

                // Junk of the server's, plain WireGuard, then the message.
                server.send_to(&[7; 60], client).await.unwrap();
                server.send_to(&message, client).await.unwrap();
                server.send_to(&bytes[..n], client).await.unwrap();
                let mut pool = PacketBufPool::new(1);
                let (packet, source) = receive.recv_from(&mut pool).await.unwrap();
                assert_eq!(&packet[..], &message[..]);
                assert_eq!(source, peer);
            }
        })
        .await
        .unwrap();
    }
}
