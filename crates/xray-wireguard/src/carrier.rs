//! The sockets a tunnel's datagrams go through: opened, protected and
//! replaced together.

use crate::client::{Error, Stop};
use crate::socket::{Inbox, Socket};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinHandle};
use xray_transport::{MaskedUdpSocket, SocketProtector};

/// Datagrams that wait for the masks.
const MASK_QUEUE: usize = 32;

/// `finalmask.udp` and the peer endpoint its socket is opened for.
#[derive(Clone)]
pub(crate) struct Masks {
    pub(crate) config: Arc<xray_transport::hysteria::HysteriaCarrierConfig>,
    pub(crate) peer: SocketAddr,
}

/// A tunnel's sockets, now and after a change of network.
pub(crate) struct Carrier {
    pub(crate) ipv4: bool,
    pub(crate) ipv6: bool,
    pub(crate) protector: Option<Arc<dyn SocketProtector>>,
    /// `finalmask.udp`, which takes one socket to the one peer.
    pub(crate) masks: Option<Masks>,
    pub(crate) stop: Stop,
    pub(crate) current: Mutex<Option<Arc<Sockets>>>,
}

/// A socket for each enabled family, or one under `finalmask.udp` to the one
/// peer.
pub(crate) enum Sockets {
    Plain([Option<Socket>; 2]),
    Masked(Masked),
}

/// A masked socket. A mask may take its time over a datagram, so a task hands
/// them to it one after another.
pub(crate) struct Masked {
    socket: Arc<MaskedUdpSocket>,
    queue: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    writer: Mutex<Option<JoinHandle<()>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Any address of one family and any port.
fn unspecified(ipv6: bool) -> SocketAddr {
    if ipv6 {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    }
}

impl Carrier {
    /// The sockets there are now.
    pub(crate) fn sockets(&self) -> Option<Arc<Sockets>> {
        lock(&self.current).clone()
    }

    /// Opens new sockets and puts them in place of those there were in one
    /// step; when one cannot be opened or protected, none is.
    pub(crate) async fn open(&self) -> Result<(), Error> {
        let sockets = match &self.masks {
            // Xray-core opens its masked socket anew, the masks' state with
            // it, whenever WireGuard binds again.
            Some(masks) => {
                let socket = self.socket(unspecified(masks.peer.is_ipv6()))?;
                let masked = tokio::select! { biased;
                    () = self.stop.cancelled() => return Err(Error::Closed),
                    result = MaskedUdpSocket::connect(
                        socket,
                        masks.peer,
                        &masks.config,
                        self.protector.clone(),
                    ) => result?,
                };
                Sockets::Masked(Masked::new(masked, self.stop.clone()))
            }
            None => {
                let mut sockets = [None, None];
                for (index, enabled) in [self.ipv4, self.ipv6].into_iter().enumerate() {
                    if enabled {
                        let socket = UdpSocket::from_std(self.socket(unspecified(index == 1))?)?;
                        sockets[index] = Some(Socket::new(socket));
                    }
                }
                Sockets::Plain(sockets)
            }
        };
        if self.stop.is_closed() {
            return Err(Error::Closed);
        }
        *lock(&self.current) = Some(Arc::new(sockets));
        Ok(())
    }

    /// Lets go of the sockets.
    pub(crate) fn close(&self) {
        *lock(&self.current) = None;
    }

    /// A socket beside the one in `sockets` that `from` writes to, which
    /// takes what comes from there ([`Socket::beside`]).
    #[cfg(target_os = "linux")]
    pub(crate) fn beside(&self, sockets: &Sockets, from: SocketAddr) -> Result<Socket, Error> {
        match sockets {
            Sockets::Plain(sockets) => match &sockets[usize::from(from.is_ipv6())] {
                Some(socket) => socket.beside(from, |bind| self.socket(bind)),
                None => Err(Error::Closed),
            },
            Sockets::Masked(_) => Err(Error::Closed),
        }
    }

    /// A protected, nonblocking socket bound to `bind`: to a port of its own,
    /// or to one that is shared.
    fn socket(&self, bind: SocketAddr) -> Result<std::net::UdpSocket, Error> {
        let ipv6 = bind.is_ipv6();
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(bind),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if ipv6 {
            socket.set_only_v6(true)?;
        }
        // The windows of many flows can arrive in one burst, and what does not
        // fit a small queue is lost, each time for a round trip or more. As
        // much as wireguard-go asks for; it is the system's memory and not
        // the process's, and the system may give less.
        let _ = socket.set_recv_buffer_size(7 * 1024 * 1024);
        let _ = socket.set_send_buffer_size(7 * 1024 * 1024);
        #[cfg(target_os = "linux")]
        if bind.port() != 0 {
            socket.set_reuse_port(true)?;
        }
        socket.bind(&bind.into())?;
        let socket: std::net::UdpSocket = socket.into();
        xray_transport::protect_std_udp_socket(&socket, self.protector.as_deref())
            .map_err(|_| Error::SocketProtection)?;
        if self.stop.is_closed() {
            return Err(Error::Closed);
        }
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

impl Sockets {
    /// [`Socket::try_send`] by the socket for `to`. What none of them reaches
    /// is lost.
    pub(crate) fn try_send(&self, batch: &[u8], size: usize, to: SocketAddr) -> usize {
        match self {
            Self::Plain(sockets) => match &sockets[usize::from(to.is_ipv6())] {
                Some(socket) => socket.try_send(batch, size, to),
                None => batch.len(),
            },
            Self::Masked(masked) => masked.try_send(batch, size, to),
        }
    }

    /// Waits until the socket for `to` may have room again.
    pub(crate) async fn writable(&self, to: SocketAddr) {
        match self {
            Self::Plain(sockets) => {
                if let Some(socket) = &sockets[usize::from(to.is_ipv6())] {
                    let _ = socket.writable().await;
                }
            }
            Self::Masked(masked) => {
                let queue = lock(&masked.queue).clone();
                if let Some(queue) = queue {
                    let _ = queue.reserve().await;
                }
            }
        }
    }

    /// Reads what has come, from the socket at `first` if there is any and
    /// from the other one the next time.
    pub(crate) fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        first: &mut usize,
        inbox: &mut Inbox,
    ) -> Poll<io::Result<()>> {
        match self {
            Self::Plain(sockets) => {
                for index in [*first, 1 - *first] {
                    if let Some(socket) = &sockets[index] {
                        if let Poll::Ready(read) = socket.poll_receive(cx, inbox) {
                            *first = 1 - index;
                            return Poll::Ready(read);
                        }
                    }
                }
                Poll::Pending
            }
            Self::Masked(masked) => inbox.poll_each(|slot| masked.socket.poll_recv(cx, slot)),
        }
    }

    /// Waits until everything is sent that was handed over.
    pub(crate) async fn finish(&self) {
        if let Self::Masked(masked) = self {
            lock(&masked.queue).take();
            let writer = lock(&masked.writer).take();
            if let Some(writer) = writer {
                let _ = writer.await;
            }
        }
    }
}

impl Drop for Masked {
    /// The masks may wait for a peer that is not heard from any more.
    fn drop(&mut self) {
        if let Some(writer) = lock(&self.writer).take() {
            writer.abort();
        }
    }
}

impl Masked {
    fn new(socket: MaskedUdpSocket, stop: Stop) -> Self {
        let socket = Arc::new(socket);
        let (queue, mut datagrams) = mpsc::channel::<Vec<u8>>(MASK_QUEUE);
        let masks = Arc::clone(&socket);
        let writer = tokio::spawn(async move {
            while let Some(datagram) = datagrams.recv().await {
                tokio::select! { biased;
                    () = stop.cancelled() => return,
                    // One the system refuses is lost, as on any way.
                    _ = masks.send(&datagram) => {}
                }
            }
        });
        Self {
            socket,
            queue: Mutex::new(Some(queue)),
            writer: Mutex::new(Some(writer)),
        }
    }

    fn try_send(&self, batch: &[u8], size: usize, to: SocketAddr) -> usize {
        let queue = lock(&self.queue);
        // The masks were opened for the one peer's endpoint, which the masked
        // socket reports every reply from.
        let Some(queue) = queue.as_ref().filter(|_| to == self.socket.peer()) else {
            return batch.len();
        };
        let mut done = 0;
        for datagram in batch.chunks(size.max(1)) {
            if let Err(mpsc::error::TrySendError::Full(_)) = queue.try_send(datagram.to_vec()) {
                break;
            }
            done += datagram.len();
        }
        done
    }
}
