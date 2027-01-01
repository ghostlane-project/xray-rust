//! A small TUIC server and echo destinations for the client tests.
#![allow(dead_code)]

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use xray_proxy::tuic::{
    authenticate, decode_command, fragment_packet, put_packet_header, Address, Command,
    OwnedAddress, Packet, Reassembler, ReassemblyLimits, MAX_COMMAND_LENGTH,
};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::tuic::{TuicConfig, TuicTcpStream};
use xray_transport::{TlsClientConfig, TlsConnector};

pub const UUID: [u8; 16] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
pub const PASSWORD: &str = "synthetic-tuic-test-password";
pub const DEADLINE: Duration = Duration::from_secs(10);

pub struct Task<T>(pub JoinHandle<T>);
impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
pub struct Seen {
    pub connections: AtomicUsize,
    pub heartbeats: AtomicUsize,
    pub early_streams: AtomicUsize,
    pub early_data_bytes: AtomicUsize,
    pub refused_passwords: AtomicUsize,
    pub tcp_streams: AtomicUsize,
    pub reset_streams: AtomicUsize,
    pub stream_packets: AtomicUsize,
    /// Unidirectional streams that ended before their command did.
    pub cut_commands: AtomicUsize,
    pub datagram_packets: AtomicUsize,
    pub dissociated: Mutex<Vec<u16>>,
    pub live: Mutex<Vec<quinn::Connection>>,
}

pub struct Server {
    pub endpoint: quinn::Endpoint,
    pub address: SocketAddr,
    pub seen: Arc<Seen>,
    pub connector: TlsConnector,
    certificate: CertificateDer<'static>,
    key: Vec<u8>,
    transport: Arc<quinn::TransportConfig>,
    _accept: Task<()>,
}

impl Server {
    pub async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    /// A server whose transport `change` sets up.
    pub async fn start_with(change: impl FnOnce(&mut quinn::TransportConfig)) -> Self {
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(1024u32.into());
        change(&mut transport);
        let transport = Arc::new(transport);
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate = cert.cert.der().clone();
        let key = cert.signing_key.serialize_der();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let endpoint = quinn::Endpoint::server(
            server_config(&certificate, &key, &transport, &["h3"]),
            (Ipv4Addr::LOCALHOST, 0).into(),
        )
        .unwrap();
        let address = endpoint.local_addr().unwrap();
        let seen = Arc::new(Seen::default());
        let accepting = endpoint.clone();
        let accept_seen = seen.clone();
        let accept = Task(tokio::spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                let Ok(connecting) = incoming.accept() else {
                    continue;
                };
                let seen = accept_seen.clone();
                tokio::spawn(async move {
                    // A server reads early data before the handshake ends.
                    let (connection, _) = connecting.into_0rtt().expect("server side");
                    seen.connections.fetch_add(1, Ordering::SeqCst);
                    seen.live.lock().unwrap().push(connection.clone());
                    serve(connection, seen).await;
                });
            }
        }));
        Self {
            endpoint,
            address,
            seen,
            connector: TlsConnector::with_pinned_client_config(Arc::new(client)),
            certificate,
            key,
            transport,
            _accept: accept,
        }
    }

    /// Forgets the session tickets it gave out, so that the early data of a
    /// client that holds one is refused.
    pub fn forget_sessions(&self) {
        self.forget_sessions_for(Arc::clone(&self.transport));
    }

    /// [`Self::forget_sessions`], and offers `transport` from then on.
    pub fn forget_sessions_for(&self, transport: Arc<quinn::TransportConfig>) {
        self.endpoint.set_server_config(Some(server_config(
            &self.certificate,
            &self.key,
            &transport,
            &["h3"],
        )));
    }

    /// Takes these application protocols from then on, or clients that offer
    /// none when there are none.
    pub fn speak(&self, alpn: &[&str]) {
        self.endpoint.set_server_config(Some(server_config(
            &self.certificate,
            &self.key,
            &self.transport,
            alpn,
        )));
    }

    /// Closes every connection it has.
    pub fn drop_connections(&self) {
        for connection in self.seen.live.lock().unwrap().drain(..) {
            connection.close(0u32.into(), b"");
        }
    }

    pub fn config(&self) -> TuicConfig {
        TuicConfig::new(
            self.address,
            TlsClientConfig {
                server_name: "localhost".into(),
                allow_insecure: false,
                pinned_peer_cert_sha256: vec![],
                verify_peer_cert_by_name: vec![],
                alpn: vec![],
                fingerprint: None,
            },
            UUID,
            PASSWORD.into(),
        )
    }
}

fn server_config(
    certificate: &CertificateDer<'static>,
    key: &[u8],
    transport: &Arc<quinn::TransportConfig>,
    alpn: &[&str],
) -> quinn::ServerConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
        )
        .unwrap();
    tls.alpn_protocols = alpn.iter().map(|alpn| alpn.as_bytes().to_vec()).collect();
    tls.max_early_data_size = u32::MAX;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    server.transport_config(Arc::clone(transport));
    server
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Datagram,
    Stream,
}

struct Association {
    socket: Arc<UdpSocket>,
    _replies: Task<()>,
}

struct Connection {
    quic: quinn::Connection,
    seen: Arc<Seen>,
    authenticated: watch::Receiver<bool>,
    associations: tokio::sync::Mutex<HashMap<u16, Association>>,
    reassembly: Mutex<Reassembler>,
}

impl Connection {
    /// A command that comes before the password is checked waits for it.
    async fn authenticated(&self) -> bool {
        self.authenticated
            .clone()
            .wait_for(|authenticated| *authenticated)
            .await
            .is_ok()
    }

    async fn packet(self: &Arc<Self>, packet: Packet<'_>, mode: Mode) {
        let whole = self
            .reassembly
            .lock()
            .unwrap()
            .feed(&packet, std::time::Instant::now())
            .expect("the client's fragments are consistent");
        let Some(whole) = whole else {
            return;
        };
        let destination: SocketAddr = match whole.address {
            OwnedAddress::Ip(address) => address,
            OwnedAddress::Domain(name, port) => tokio::net::lookup_host((name.as_str(), port))
                .await
                .unwrap()
                .find(SocketAddr::is_ipv4)
                .unwrap(),
        };
        let mut associations = self.associations.lock().await;
        let association = match associations.entry(whole.association) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
                let replies = Task(tokio::spawn(replies(
                    socket.clone(),
                    self.quic.clone(),
                    whole.association,
                    mode,
                )));
                entry.insert(Association {
                    socket,
                    _replies: replies,
                })
            }
        };
        let _ = association
            .socket
            .send_to(&whole.payload, destination)
            .await;
    }
}

async fn replies(socket: Arc<UdpSocket>, quic: quinn::Connection, association: u16, mode: Mode) {
    let mut buffer = vec![0; 65536];
    let mut packet_id = 0u16;
    loop {
        let Ok((count, source)) = socket.recv_from(&mut buffer).await else {
            return;
        };
        packet_id = packet_id.wrapping_add(1);
        send_packet(
            &quic,
            mode_packet(association, packet_id, source, &buffer[..count]),
            mode,
        )
        .await;
    }
}

fn mode_packet(association: u16, packet_id: u16, source: SocketAddr, payload: &[u8]) -> Packet<'_> {
    Packet {
        association,
        packet_id,
        fragment_total: 1,
        fragment_id: 0,
        address: Address::Ip(source),
        payload,
    }
}

async fn send_packet(quic: &quinn::Connection, packet: Packet<'_>, mode: Mode) {
    let wire = |packet: &Packet<'_>| {
        let mut wire = Vec::new();
        put_packet_header(&mut wire, packet).unwrap();
        wire.extend_from_slice(packet.payload);
        Bytes::from(wire)
    };
    match mode {
        Mode::Datagram => {
            let limit = quic.max_datagram_size().unwrap();
            for fragment in fragment_packet(packet, limit).unwrap() {
                let _ = quic.send_datagram_wait(wire(&fragment)).await;
            }
        }
        Mode::Stream => {
            if let Ok(mut send) = quic.open_uni().await {
                let _ = send.write_all(&wire(&packet)).await;
                let _ = send.finish();
            }
        }
    }
}

async fn serve(quic: quinn::Connection, seen: Arc<Seen>) {
    let (authenticated_tx, authenticated) = watch::channel(false);
    let authenticated_tx = Arc::new(authenticated_tx);
    let connection = Arc::new(Connection {
        quic: quic.clone(),
        seen: seen.clone(),
        authenticated,
        associations: Default::default(),
        reassembly: Mutex::new(Reassembler::new(ReassemblyLimits::default())),
    });
    let mut tasks = tokio::task::JoinSet::new();
    // Datagrams are handled in order, so that fragments meet, by a task of
    // their own: they wait for the authentication this loop accepts.
    let (packets, mut queued) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
    let datagrams = connection.clone();
    tasks.spawn(async move {
        while let Some(datagram) = queued.recv().await {
            if !datagrams.authenticated().await {
                return;
            }
            let Command::Packet(packet) = decode_command(&datagram).expect("a whole command").0
            else {
                unreachable!("only packets are queued");
            };
            datagrams.packet(packet, Mode::Datagram).await;
        }
    });
    loop {
        tokio::select! {
            stream = quic.accept_uni() => {
                let Ok(mut stream) = stream else { break };
                let connection = connection.clone();
                let authenticated = authenticated_tx.clone();
                tasks.spawn(async move {
                    let Ok(command) = stream.read_to_end(MAX_COMMAND_LENGTH).await else {
                        connection.seen.cut_commands.fetch_add(1, Ordering::SeqCst);
                        return;
                    };
                    let Ok((command_read, _)) = decode_command(&command) else {
                        connection.seen.cut_commands.fetch_add(1, Ordering::SeqCst);
                        return;
                    };
                    match command_read {
                        Command::Authenticate { uuid, token } => {
                            let mut expected = [0; 32];
                            connection
                                .quic
                                .export_keying_material(&mut expected, &uuid, PASSWORD.as_bytes())
                                .unwrap();
                            // The command as the client must have sent it.
                            if uuid == UUID && command == authenticate(&UUID, &expected) && token == expected {
                                authenticated.send_replace(true);
                            } else {
                                connection.seen.refused_passwords.fetch_add(1, Ordering::SeqCst);
                                connection.quic.close(0xfff0u32.into(), b"authentication");
                            }
                        }
                        Command::Packet(packet) => {
                            connection.seen.stream_packets.fetch_add(1, Ordering::SeqCst);
                            if connection.authenticated().await {
                                connection.packet(packet, Mode::Stream).await;
                            }
                        }
                        Command::Dissociate(association) => {
                            connection.associations.lock().await.remove(&association);
                            connection.seen.dissociated.lock().unwrap().push(association);
                        }
                        other => panic!("on a unidirectional stream: {other:?}"),
                    }
                });
            }
            stream = quic.accept_bi() => {
                let Ok((send, recv)) = stream else { break };
                let connection = connection.clone();
                tasks.spawn(tcp(connection, send, recv));
            }
            datagram = quic.read_datagram() => {
                let Ok(datagram) = datagram else { break };
                match decode_command(&datagram).expect("a whole command").0 {
                    Command::Heartbeat => {
                        seen.heartbeats.fetch_add(1, Ordering::SeqCst);
                    }
                    Command::Packet(_) => {
                        seen.datagram_packets.fetch_add(1, Ordering::SeqCst);
                        let _ = packets.send(datagram.clone());
                    }
                    other => panic!("in a datagram: {other:?}"),
                }
            }
        }
    }
}

async fn tcp(
    connection: Arc<Connection>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let early = recv.is_0rtt();
    let mut received = Vec::new();
    let mut chunk = vec![0; 64 * 1024];
    let (address, header) = loop {
        match decode_command(&received) {
            Ok((Command::Connect(address), length)) => {
                let target = match address {
                    Address::Ip(address) => address.to_string(),
                    Address::Domain(name, port) => format!("{name}:{port}"),
                    Address::None => panic!("a Connect without an address"),
                };
                break (target, length);
            }
            Ok((other, _)) => panic!("on a bidirectional stream: {other:?}"),
            Err(_) => {}
        }
        match recv.read(&mut chunk).await {
            Ok(Some(count)) => received.extend_from_slice(&chunk[..count]),
            _ => return,
        }
    };
    connection.seen.tcp_streams.fetch_add(1, Ordering::SeqCst);
    if early {
        connection.seen.early_streams.fetch_add(1, Ordering::SeqCst);
        connection
            .seen
            .early_data_bytes
            .fetch_add(received.len() - header, Ordering::SeqCst);
    }
    if !connection.authenticated().await {
        return;
    }
    let Ok(target) = TcpStream::connect(address).await else {
        let _ = send.reset(0u32.into());
        return;
    };
    let (mut target_read, mut target_write) = target.into_split();
    let up = async {
        if target_write.write_all(&received[header..]).await.is_err() {
            return;
        }
        loop {
            match recv.read(&mut chunk).await {
                Ok(Some(count)) => {
                    if target_write.write_all(&chunk[..count]).await.is_err() {
                        return;
                    }
                }
                Ok(None) => break,
                Err(quinn::ReadError::Reset(_)) => {
                    connection.seen.reset_streams.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                Err(_) => break,
            }
        }
        let _ = target_write.shutdown().await;
    };
    let down = async {
        let mut chunk = vec![0; 64 * 1024];
        loop {
            match target_read.read(&mut chunk).await {
                Ok(0) => break,
                Ok(count) => {
                    if send.write_all(&chunk[..count]).await.is_err() {
                        return;
                    }
                }
                Err(_) => {
                    let _ = send.reset(0u32.into());
                    return;
                }
            }
        }
        let _ = send.finish();
    };
    tokio::join!(up, down);
}

pub const TRAILER: &[u8] = b"after your FIN";

/// Echoes each connection, and after its FIN sends [`TRAILER`] and closes.
pub async fn tcp_echo() -> (Target, Task<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = Task(tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut chunk = vec![0; 64 * 1024];
                loop {
                    match socket.read(&mut chunk).await {
                        Ok(0) => break,
                        Ok(count) => {
                            if socket.write_all(&chunk[..count]).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let _ = socket.write_all(TRAILER).await;
            });
        }
    }));
    (
        Target::new(TargetAddr::Ip(address.ip()), address.port(), Network::Tcp),
        task,
    )
}

pub async fn udp_echo() -> (Target, Task<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = Task(tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        loop {
            let (count, remote) = socket.recv_from(&mut buffer).await.unwrap();
            let _ = socket.send_to(&buffer[..count], remote).await;
        }
    }));
    (
        Target::new(TargetAddr::Ip(address.ip()), address.port(), Network::Udp),
        task,
    )
}

/// Writes the request and `data` in one write, as the core's outbound does,
/// and reads the echo of `data`.
pub async fn request_echo(stream: &mut TuicTcpStream, request: &[u8], data: &[u8]) {
    let mut first = request.to_vec();
    first.extend_from_slice(data);
    stream.write_all(&first).await.unwrap();
    let mut echoed = vec![0; data.len()];
    tokio::time::timeout(DEADLINE, stream.read_exact(&mut echoed))
        .await
        .expect("echo in time")
        .unwrap();
    assert!(echoed == data, "the echo differs");
}

/// Sends `data` while reading it back, and checks it.
pub async fn echo(stream: &mut TuicTcpStream, data: &[u8]) {
    let mut echoed = vec![0; data.len()];
    let (mut read, mut write) = tokio::io::split(stream);
    let (written, read_result) = tokio::time::timeout(DEADLINE, async {
        tokio::join!(write.write_all(data), read.read_exact(&mut echoed))
    })
    .await
    .expect("echo in time");
    written.unwrap();
    read_result.unwrap();
    assert!(echoed == data, "the echo differs");
}

pub fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at % 251) as u8).collect()
}

/// Waits until `done`, which the server's side of things makes true.
pub async fn eventually(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(DEADLINE, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}
