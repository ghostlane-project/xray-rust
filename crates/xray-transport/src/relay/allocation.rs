//! One allocation on one TURN server: Allocate, CreatePermission and
//! ChannelBind for the server, then the refreshes that keep them.
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket},
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use rand::RngCore;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{tcp::OwnedReadHalf, TcpStream, UdpSocket},
    sync::mpsc,
    time::Instant,
};
use zeroize::Zeroizing;

use super::{codec, RelayEnv, RelayError};
use crate::TransportError;

/// The channel the server's address is bound to.
pub(super) const CHANNEL: u16 = 0x4000;
/// The datagrams a TCP relay connection holds for the writer; more are
/// dropped, and QUIC sends them again.
const TCP_QUEUE: usize = 256;
/// TURN's default allocation lifetime, when a server names none.
const DEFAULT_LIFETIME: u32 = 600;
/// A permission lasts five minutes and a channel ten (RFC 8656).
const PERMISSION_EVERY: Duration = Duration::from_secs(240);
const CHANNEL_EVERY: Duration = Duration::from_secs(480);
/// When a request is sent again over UDP; after the last wait it has failed.
/// Over TCP it is sent once and waited for as long.
const RETRANSMIT: [Duration; 4] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

/// How requests travel and their answers come back.
#[async_trait]
pub(super) trait Link: Send {
    async fn send(&mut self, message: &[u8]) -> io::Result<()>;
    /// The next STUN message from the relay. Dropping this future loses
    /// nothing.
    async fn receive(&mut self) -> io::Result<Vec<u8>>;
}

struct UdpLink {
    socket: Arc<UdpSocket>,
    relay: SocketAddr,
    buffer: Vec<u8>,
}

#[async_trait]
impl Link for UdpLink {
    async fn send(&mut self, message: &[u8]) -> io::Result<()> {
        self.socket.send_to(message, self.relay).await.map(|_| ())
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        loop {
            let (length, from) = self.socket.recv_from(&mut self.buffer).await?;
            if crate::canonicalize_socket_addr(from) == self.relay
                && codec::is_stun(&self.buffer[..length])
            {
                return Ok(self.buffer[..length].to_vec());
            }
        }
    }
}

/// One frame of a TURN TCP stream (RFC 8656 section 12.5): a STUN message,
/// or ChannelData padded to four bytes.
pub(super) async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut header = [0; codec::CHANNEL_HEADER];
    stream.read_exact(&mut header).await?;
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let rest = if header[0] & 0xc0 == 0 {
        codec::HEADER - codec::CHANNEL_HEADER + length
    } else {
        length.next_multiple_of(4)
    };
    let mut frame = vec![0; codec::CHANNEL_HEADER + rest];
    frame[..codec::CHANNEL_HEADER].copy_from_slice(&header);
    stream
        .read_exact(&mut frame[codec::CHANNEL_HEADER..])
        .await?;
    Ok(frame)
}

struct TcpLink {
    stream: TcpStream,
}

#[async_trait]
impl Link for TcpLink {
    async fn send(&mut self, message: &[u8]) -> io::Result<()> {
        self.stream.write_all(message).await
    }

    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        // Only before the channel is bound, so every frame is a STUN
        // message and nothing races this read.
        read_frame(&mut self.stream).await
    }
}

/// The requests of one allocation and what signs them.
#[derive(Clone)]
pub(super) struct Session {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    realm: Vec<u8>,
    nonce: Vec<u8>,
    key: Option<Zeroizing<[u8; 16]>>,
    reliable: bool,
}

/// The body of a request.
#[derive(Clone, Copy)]
enum Request {
    Allocate { ipv6: bool },
    Permission(SocketAddr),
    Channel(SocketAddr),
    Refresh(Option<u32>),
}

impl Session {
    fn message(&self, request: Request, id: codec::TransactionId) -> Vec<u8> {
        let method = match request {
            Request::Allocate { .. } => codec::ALLOCATE,
            Request::Permission(_) => codec::CREATE_PERMISSION,
            Request::Channel(_) => codec::CHANNEL_BIND,
            Request::Refresh(_) => codec::REFRESH,
        };
        let mut message = codec::Builder::request(method, id);
        match request {
            Request::Allocate { ipv6 } => {
                // 17: the relayed transport is UDP.
                message.attribute(codec::ATTR_REQUESTED_TRANSPORT, &[17, 0, 0, 0]);
                if ipv6 {
                    message.attribute(codec::ATTR_REQUESTED_ADDRESS_FAMILY, &[2, 0, 0, 0]);
                }
            }
            Request::Permission(peer) => {
                message.peer_address(peer);
            }
            Request::Channel(peer) => {
                let [a, b] = CHANNEL.to_be_bytes();
                message.attribute(codec::ATTR_CHANNEL_NUMBER, &[a, b, 0, 0]);
                message.peer_address(peer);
            }
            Request::Refresh(lifetime) => {
                if let Some(lifetime) = lifetime {
                    message.attribute(codec::ATTR_LIFETIME, &lifetime.to_be_bytes());
                }
            }
        }
        if self.key.is_some() {
            message
                .attribute(codec::ATTR_USERNAME, self.username.as_bytes())
                .attribute(codec::ATTR_REALM, &self.realm)
                .attribute(codec::ATTR_NONCE, &self.nonce);
        }
        message.finish(self.key.as_deref())
    }

    /// Sends `request` until the relay accepts it, taking its realm and
    /// nonce as it asks for them. The success response's lifetime.
    async fn transact(
        &mut self,
        link: &mut dyn Link,
        request: Request,
    ) -> Result<Option<u32>, RelayError> {
        // A first challenge, and stale nonces.
        for _ in 0..4 {
            let mut id = [0; 12];
            rand::rngs::OsRng.fill_bytes(&mut id);
            let message = self.message(request, id);
            let response = self.exchange(link, &message, id).await?;
            let response = codec::Response::parse(&response).ok_or(RelayError::Unreachable)?;
            if response.success {
                return Ok(response.lifetime());
            }
            match response.error_code().unwrap_or(0) {
                401 if self.key.is_none() => self.challenge(&response)?,
                438 => self.challenge(&response)?,
                401 | 441 => return Err(RelayError::Credentials),
                440 | 443 => return Err(RelayError::NoIpv6),
                code => return Err(RelayError::Refused(code)),
            }
        }
        Err(RelayError::Refused(438))
    }

    fn challenge(&mut self, response: &codec::Response<'_>) -> Result<(), RelayError> {
        if let Some(realm) = response.attribute(codec::ATTR_REALM) {
            self.realm = realm.to_vec();
        }
        self.nonce = response
            .attribute(codec::ATTR_NONCE)
            .ok_or(RelayError::Credentials)?
            .to_vec();
        self.key = Some(codec::long_term_key(
            &self.username,
            &self.realm,
            &self.password,
        ));
        Ok(())
    }

    /// Sends `message` and waits for the response to `id`, sending it again
    /// over UDP.
    async fn exchange(
        &self,
        link: &mut dyn Link,
        message: &[u8],
        id: codec::TransactionId,
    ) -> Result<Vec<u8>, RelayError> {
        for (attempt, wait) in RETRANSMIT.into_iter().enumerate() {
            if attempt == 0 || !self.reliable {
                link.send(message)
                    .await
                    .map_err(|_| RelayError::Unreachable)?;
            }
            let until = Instant::now() + wait;
            while let Ok(received) = tokio::time::timeout_at(until, link.receive()).await {
                let received = received.map_err(|_| RelayError::Unreachable)?;
                let Some(response) = codec::Response::parse(&received) else {
                    continue;
                };
                let forged = self.key.as_deref().is_some_and(|key| response.forged(key));
                if response.id == id
                    && message.starts_with(&response.method.to_be_bytes())
                    && !forged
                {
                    return Ok(received);
                }
            }
        }
        Err(RelayError::Unreachable)
    }

    /// The Refresh that releases the allocation.
    fn release_message(&self) -> Vec<u8> {
        let mut id = [0; 12];
        rand::rngs::OsRng.fill_bytes(&mut id);
        self.message(Request::Refresh(Some(0)), id)
    }
}

/// The path to the relay of a made allocation.
pub(super) enum Path {
    Udp {
        socket: Arc<UdpSocket>,
        /// A second handle of the socket, for the carrier.
        data: Option<StdUdpSocket>,
        relay: SocketAddr,
    },
    Tcp {
        queue: mpsc::Sender<Vec<u8>>,
        reader: Option<OwnedReadHalf>,
    },
}

/// An allocation on a relay. Dropping it releases it.
pub(super) struct Allocation {
    pub(super) path: Path,
    pub(super) session: Arc<Mutex<Session>>,
    pub(super) lifetime: Duration,
    released: bool,
}

impl Allocation {
    /// Refresh with lifetime zero, sent once without waiting.
    pub(super) fn release(&mut self) {
        if std::mem::replace(&mut self.released, true) {
            return;
        }
        let message = self
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release_message();
        match &self.path {
            Path::Udp { socket, relay, .. } => {
                let _ = socket.try_send_to(&message, *relay);
            }
            Path::Tcp { queue, .. } => {
                let _ = queue.try_send(message);
            }
        }
    }
}

impl Drop for Allocation {
    fn drop(&mut self) {
        self.release();
    }
}

/// Releases an allocation whose permission or channel did not follow, also
/// when the dial is dropped in between.
struct Unfinished<'a> {
    session: &'a Session,
    udp: Option<(&'a UdpSocket, SocketAddr)>,
    done: bool,
}

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        // A TCP allocation ends with its connection.
        if let (false, Some((socket, relay))) = (self.done, self.udp) {
            let _ = socket.try_send_to(&self.session.release_message(), relay);
        }
    }
}

/// Allocate, then CreatePermission and ChannelBind for `peer`.
async fn set_up(
    link: &mut dyn Link,
    session: &mut Session,
    peer: SocketAddr,
    udp: Option<(&UdpSocket, SocketAddr)>,
) -> Result<u32, RelayError> {
    let lifetime = session
        .transact(
            link,
            Request::Allocate {
                ipv6: peer.is_ipv6(),
            },
        )
        .await?
        .unwrap_or(DEFAULT_LIFETIME);
    // A copy: the guard signs with the session as it is now.
    let guard_session = session.clone();
    let mut guard = Unfinished {
        session: &guard_session,
        udp,
        done: false,
    };
    session.transact(link, Request::Permission(peer)).await?;
    session.transact(link, Request::Channel(peer)).await?;
    guard.done = true;
    Ok(lifetime)
}

pub(super) async fn allocate(
    relay: SocketAddr,
    tcp: bool,
    peer: SocketAddr,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    env: &RelayEnv,
) -> Result<Allocation, RelayError> {
    let mut session = Session {
        username,
        password,
        realm: Vec::new(),
        nonce: Vec::new(),
        key: None,
        reliable: tcp,
    };
    let relay = crate::canonicalize_socket_addr(relay);
    let (path, lifetime) = if tcp {
        let mut link = TcpLink {
            stream: crate::connect_tcp_stream(relay, env.protector.as_deref())
                .await
                .map_err(|error| match error {
                    TransportError::SocketProtection(_) => RelayError::Protection,
                    _ => RelayError::Unreachable,
                })?,
        };
        let lifetime = set_up(&mut link, &mut session, peer, None).await?;
        let (reader, mut writer) = link.stream.into_split();
        let (queue, mut queued) = mpsc::channel::<Vec<u8>>(TCP_QUEUE);
        // Ends, closing the connection, once the queue's senders are gone
        // and it is drained.
        tokio::spawn(async move {
            while let Some(message) = queued.recv().await {
                if writer.write_all(&message).await.is_err() {
                    break;
                }
            }
        });
        (
            Path::Tcp {
                queue,
                reader: Some(reader),
            },
            lifetime,
        )
    } else {
        let (socket, data) = open_udp(relay, env)?;
        let socket = Arc::new(socket);
        let mut link = UdpLink {
            socket: Arc::clone(&socket),
            relay,
            buffer: vec![0; 2048],
        };
        let lifetime = set_up(&mut link, &mut session, peer, Some((&socket, relay))).await?;
        (
            Path::Udp {
                socket,
                data: Some(data),
                relay,
            },
            lifetime,
        )
    };
    Ok(Allocation {
        path,
        session: Arc::new(Mutex::new(session)),
        lifetime: Duration::from_secs(lifetime.into()),
        released: false,
    })
}

fn open_udp(relay: SocketAddr, env: &RelayEnv) -> Result<(UdpSocket, StdUdpSocket), RelayError> {
    let bind: SocketAddr = if relay.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = StdUdpSocket::bind(bind).map_err(|_| RelayError::Unreachable)?;
    crate::stream::configure_quic_datagram_socket(&socket);
    crate::protect_std_udp_socket(&socket, env.protector.as_deref())
        .map_err(|_| RelayError::Protection)?;
    socket
        .set_nonblocking(true)
        .map_err(|_| RelayError::Unreachable)?;
    let data = socket.try_clone().map_err(|_| RelayError::Unreachable)?;
    let socket = UdpSocket::from_std(socket).map_err(|_| RelayError::Unreachable)?;
    Ok((socket, data))
}

/// Keeps the allocation, its permission and its channel while the relay
/// carries; returns when one of them cannot be kept.
pub(super) async fn keep(
    link: &mut dyn Link,
    session: &Mutex<Session>,
    peer: SocketAddr,
    mut lifetime: Duration,
) {
    let start = Instant::now();
    // Half the lifetime, never a busy loop for a server that names a tiny one.
    let half = |lifetime: Duration| (lifetime / 2).max(Duration::from_secs(1));
    let mut refresh = start + half(lifetime);
    let mut permission = start + PERMISSION_EVERY;
    let mut channel = start + CHANNEL_EVERY;
    loop {
        let due = refresh.min(permission).min(channel);
        // Answers to nothing, such as a late duplicate, are read and dropped
        // while waiting.
        tokio::select! {
            () = tokio::time::sleep_until(due) => {}
            message = link.receive() => match message {
                Ok(_) => continue,
                Err(_) => return,
            },
        }
        let request = if due == refresh {
            Request::Refresh(None)
        } else if due == permission {
            Request::Permission(peer)
        } else {
            Request::Channel(peer)
        };
        // The request works on a copy, so a release signs with the last
        // nonce without waiting for it.
        let mut current = session.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let Ok(granted) = current.transact(link, request).await else {
            return;
        };
        *session.lock().unwrap_or_else(|e| e.into_inner()) = current;
        match request {
            Request::Refresh(_) => {
                if let Some(granted) = granted {
                    lifetime = Duration::from_secs(granted.into());
                }
                refresh = Instant::now() + half(lifetime);
            }
            Request::Permission(_) => permission = Instant::now() + PERMISSION_EVERY,
            _ => channel = Instant::now() + CHANNEL_EVERY,
        }
    }
}
