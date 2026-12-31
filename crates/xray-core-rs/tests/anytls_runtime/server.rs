//! A small AnyTLS server for the runtime tests: protocol version 2 with TCP
//! streams and UDP over TCP version 2, any number of streams on a session.

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, watch},
    task::JoinSet,
};
use xray_proxy::anytls::{decode_datagram, push_datagram, WireError, UDP_OVER_TCP_ADDRESS};
use xray_routing::{Network, Target, TargetAddr};

pub const PASSWORD: &str = "synthetic-local-anytls-test-password";

const PSH: u8 = 2;
const SYN: u8 = 1;
const FIN: u8 = 3;
const SETTINGS: u8 = 4;
const SYNACK: u8 = 7;
const SERVER_SETTINGS: u8 = 10;

#[derive(Default)]
pub struct Counts {
    /// Connections that authenticated, and those of them still open.
    pub sessions: AtomicUsize,
    pub open: AtomicUsize,
    pub streams: AtomicUsize,
    pub datagram_streams: AtomicUsize,
    pub refused: AtomicUsize,
}

impl Counts {
    pub fn read(&self) -> (usize, usize, usize) {
        (
            self.sessions.load(Ordering::SeqCst),
            self.open.load(Ordering::SeqCst),
            self.streams.load(Ordering::SeqCst),
        )
    }
}

pub struct Server {
    pub address: SocketAddr,
    pub counts: Arc<Counts>,
    /// Bumped to drop every connection, as a server that dies does.
    kill: watch::Sender<u32>,
    accept: tokio::task::JoinHandle<()>,
}

impl Server {
    pub async fn start(acceptor: tokio_rustls::TlsAcceptor) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let counts = Arc::new(Counts::default());
        let (kill, killed) = watch::channel(0);
        let accept = tokio::spawn({
            let counts = counts.clone();
            async move {
                let mut sessions = JoinSet::new();
                loop {
                    let (socket, _) = listener.accept().await.unwrap();
                    socket.set_nodelay(true).unwrap();
                    let acceptor = acceptor.clone();
                    let counts = counts.clone();
                    let mut killed = killed.clone();
                    killed.borrow_and_update();
                    sessions.spawn(async move {
                        let Ok(tls) = acceptor.accept(socket).await else {
                            return;
                        };
                        tokio::select! {
                            _ = session(tls, counts) => {}
                            _ = killed.changed() => {}
                        }
                    });
                }
            }
        });
        Self {
            address,
            counts,
            kill,
            accept,
        }
    }

    pub fn kill_sessions(&self) {
        self.kill.send_modify(|generation| *generation += 1);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

/// Counts a session open while it lives.
struct Open(Arc<Counts>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn session<T: AsyncRead + AsyncWrite + Send + 'static>(
    tls: T,
    counts: Arc<Counts>,
) -> std::io::Result<()> {
    let (mut read, mut write) = tokio::io::split(tls);
    let mut hash = [0; 32];
    read.read_exact(&mut hash).await?;
    let mut padding = vec![0; usize::from(read.read_u16().await?)];
    read.read_exact(&mut padding).await?;
    if hash[..] != Sha256::digest(PASSWORD.as_bytes())[..] {
        counts.refused.fetch_add(1, Ordering::SeqCst);
        return Ok(());
    }
    counts.sessions.fetch_add(1, Ordering::SeqCst);
    counts.open.fetch_add(1, Ordering::SeqCst);
    let _open = Open(counts.clone());

    let (frames, mut queued) = mpsc::channel::<(u8, u32, Vec<u8>)>(16);
    let writer = async move {
        while let Some((command, stream, data)) = queued.recv().await {
            let mut frame = vec![command];
            frame.extend_from_slice(&stream.to_be_bytes());
            frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
            frame.extend_from_slice(&data);
            write.write_all(&frame).await?;
            write.flush().await?;
        }
        Ok::<_, std::io::Error>(())
    };
    let reader = async move {
        let mut streams: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();
        let mut tasks = JoinSet::new();
        loop {
            let command = read.read_u8().await?;
            let id = read.read_u32().await?;
            let mut data = vec![0; usize::from(read.read_u16().await?)];
            read.read_exact(&mut data).await?;
            match command {
                SETTINGS => {
                    assert!(data.starts_with(b"v=2\n"));
                    let _ = frames.send((SERVER_SETTINGS, 0, b"v=2".to_vec())).await;
                }
                SYN => {
                    counts.streams.fetch_add(1, Ordering::SeqCst);
                    let (sender, inbound) = mpsc::channel(16);
                    streams.insert(id, sender);
                    tasks.spawn(stream(id, inbound, frames.clone(), counts.clone()));
                }
                PSH => {
                    if let Some(stream) = streams.get(&id) {
                        let _ = stream.send(data).await;
                    }
                }
                FIN => {
                    streams.remove(&id);
                }
                _ => {}
            }
        }
        #[allow(unreachable_code)]
        Ok::<_, std::io::Error>(())
    };
    tokio::select! {
        result = writer => result,
        result = reader => result,
    }
}

async fn stream(
    id: u32,
    mut inbound: mpsc::Receiver<Vec<u8>>,
    frames: mpsc::Sender<(u8, u32, Vec<u8>)>,
    counts: Arc<Counts>,
) {
    let Some(first) = inbound.recv().await else {
        return;
    };
    let (host, port, used) = socks_address(&first);
    let rest = first[used..].to_vec();
    if host == UDP_OVER_TCP_ADDRESS {
        counts.datagram_streams.fetch_add(1, Ordering::SeqCst);
        let _ = frames.send((SYNACK, id, vec![])).await;
        datagrams(id, rest, inbound, frames).await;
        return;
    }
    let host = if host == "localhost" {
        "127.0.0.1".to_owned()
    } else {
        host
    };
    let destination = match TcpStream::connect((host.as_str(), port)).await {
        Ok(destination) => destination,
        Err(error) => {
            let _ = frames
                .send((SYNACK, id, error.to_string().into_bytes()))
                .await;
            return;
        }
    };
    let _ = frames.send((SYNACK, id, vec![])).await;
    let (mut from, mut to) = destination.into_split();
    let up = async move {
        to.write_all(&rest).await?;
        while let Some(data) = inbound.recv().await {
            to.write_all(&data).await?;
        }
        Ok::<_, std::io::Error>(())
    };
    let down = async {
        let mut buffer = vec![0; 32 * 1024];
        loop {
            let length = from.read(&mut buffer).await?;
            if length == 0 {
                let _ = frames.send((FIN, id, vec![])).await;
                return Ok::<_, std::io::Error>(());
            }
            if frames
                .send((PSH, id, buffer[..length].to_vec()))
                .await
                .is_err()
            {
                return Ok(());
            }
        }
    };
    // Either end closes the stream: the client's FIN ends `up`.
    tokio::select! {
        _ = up => {}
        _ = down => {}
    }
}

fn socks_address(data: &[u8]) -> (String, u16, usize) {
    let (host, at) = match data[0] {
        1 => (
            Ipv4Addr::new(data[1], data[2], data[3], data[4]).to_string(),
            5,
        ),
        3 => {
            let length = usize::from(data[1]);
            (
                String::from_utf8(data[2..2 + length].to_vec()).unwrap(),
                2 + length,
            )
        }
        4 => {
            let octets: [u8; 16] = data[1..17].try_into().unwrap();
            (std::net::Ipv6Addr::from(octets).to_string(), 17)
        }
        other => panic!("address type {other}"),
    };
    (host, u16::from_be_bytes([data[at], data[at + 1]]), at + 2)
}

/// UDP over TCP version 2 without a connected destination: each datagram
/// names its own, and each reply its source.
async fn datagrams(
    id: u32,
    mut pending: Vec<u8>,
    mut inbound: mpsc::Receiver<Vec<u8>>,
    frames: mpsc::Sender<(u8, u32, Vec<u8>)>,
) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut request_read = false;
    let mut reply = vec![0; 65536];
    loop {
        if !request_read && !pending.is_empty() {
            assert_eq!(pending[0], 0, "the client names each destination");
            let (_, _, used) = socks_address(&pending[1..]);
            pending.drain(..1 + used);
            request_read = true;
        }
        while request_read && !pending.is_empty() {
            let (target, payload, used) = match decode_datagram(&pending) {
                Ok(decoded) => decoded,
                Err(WireError::Incomplete) => break,
                Err(error) => panic!("{error}"),
            };
            let TargetAddr::Ip(ip) = target.addr else {
                panic!("an address")
            };
            socket.send_to(payload, (ip, target.port)).await.unwrap();
            pending.drain(..used);
        }
        tokio::select! {
            data = inbound.recv() => {
                let Some(data) = data else { return };
                pending.extend_from_slice(&data);
            }
            received = socket.recv_from(&mut reply) => {
                let (length, source) = received.unwrap();
                let source = Target::new(TargetAddr::Ip(source.ip()), source.port(), Network::Udp);
                let mut datagram = Vec::new();
                push_datagram(&mut datagram, &source, &reply[..length]).unwrap();
                for chunk in datagram.chunks(65535) {
                    if frames.send((PSH, id, chunk.to_vec())).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}
