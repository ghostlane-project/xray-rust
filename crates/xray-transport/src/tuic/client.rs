use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::stream::{FuturesUnordered, StreamExt};
use quinn::{Connection, Endpoint, RecvStream, VarInt, ZeroRttAccepted};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant, MissedTickBehavior};
use xray_proxy::tuic::{authenticate, dissociate, HEARTBEAT, MAX_COMMAND_LENGTH};
use zeroize::Zeroizing;

use super::udp::Registry;
use crate::hysteria::carrier::{CarrierOpenError, CarrierSession};
use crate::hysteria::client::RELAY_FIRST_ANSWER;
use crate::hysteria::{HysteriaCarrierConfig, HysteriaLimits, HysteriaWindows};
use crate::stream::{
    move_udp_carrier, start_quic_transport, CarrierSocket, H3ConnectConfig, H3Error, H3QuicConfig,
    QuicDial, QuicSendWindow, QUIC_SEND_WINDOW_FLOOR,
};
use crate::{
    memory_class, NetworkChanges, SocketProtector, TlsClientConfig, TlsConnector, TransportError,
};

/// The room QUIC datagrams wait in, each way.
const DATAGRAM_BUFFER: usize = 256 * 1024;
/// The server's streams a connection lets be open at once: in `quic` relay
/// mode every packet towards the client is one, and each takes its turn only
/// while it arrives.
const MAX_SERVER_STREAMS: u32 = 1024;
/// What the server's unfinished streams may hold between them. Reading a
/// stream gives its flow control back, so the windows do not bound this.
const UNFINISHED_COMMAND_BYTES: usize = 1024 * 1024;
/// The most `Dissociate` commands waiting for a stream of their own.
const MAX_WAITING_DISSOCIATIONS: usize = 256;
/// What early data may hold of packets to send again if the server refuses it.
const EARLY_PACKET_BYTES: usize = 64 * 1024;
const AUTHENTICATION_FAILED: u32 = 0x101;
const CLOSED: u32 = 0x100;

/// How a packet travels to the server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TuicUdpRelayMode {
    /// In QUIC datagrams, lost ones staying lost.
    #[default]
    Native,
    /// In a unidirectional stream of its own.
    Quic,
}

/// One resolved server candidate. Endpoint resolution belongs to the core DNS
/// policy; the socket protector is taken from the supplied TLS connector.
pub struct TuicConfig {
    pub remote_addr: SocketAddr,
    /// An empty `alpn` offers `h3`.
    pub tls: TlsClientConfig,
    pub uuid: [u8; 16],
    pub password: Zeroizing<String>,
    pub quic: H3QuicConfig,
    pub limits: HysteriaLimits,
    pub carrier: HysteriaCarrierConfig,
    pub udp_relay: TuicUdpRelayMode,
    /// Send the first flows in early data when a session ticket allows it.
    /// Not through a `relay` mask, whose first handshake may be tried again.
    pub zero_rtt: bool,
    /// How often a heartbeat goes out while a flow is open.
    pub heartbeat: Duration,
    /// The connection takes a fresh socket whenever these report that the
    /// OS network changed.
    pub network_changes: Option<NetworkChanges>,
    pub realm: Option<crate::realm::RealmEnv>,
    pub relay: Option<crate::relay::RelayEnv>,
}

impl TuicConfig {
    /// Native relay, a 10 s heartbeat, no early data, and the windows of the
    /// host's memory class ([`HysteriaWindows::for_class`]).
    pub fn new(
        remote_addr: SocketAddr,
        tls: TlsClientConfig,
        uuid: [u8; 16],
        password: String,
    ) -> Self {
        let windows = HysteriaWindows::for_class(memory_class());
        Self {
            remote_addr,
            tls,
            uuid,
            password: Zeroizing::new(password),
            quic: H3QuicConfig {
                max_idle_timeout: Duration::from_secs(30),
                initial_stream_receive_window: windows.stream_receive,
                initial_connection_receive_window: windows.connection_receive,
                ..H3QuicConfig::default()
            },
            limits: HysteriaLimits {
                max_send_window: windows.max_send,
                ..HysteriaLimits::default()
            },
            carrier: HysteriaCarrierConfig::default(),
            udp_relay: TuicUdpRelayMode::default(),
            zero_rtt: false,
            heartbeat: Duration::from_secs(10),
            network_changes: None,
            realm: None,
            relay: None,
        }
    }

    fn validate(&self) -> Result<(), TuicError> {
        self.limits
            .validate()
            .map_err(|_| TuicError::Configuration)?;
        self.carrier
            .validate()
            .map_err(|_| TuicError::Configuration)?;
        self.quic
            .diagnostics()
            .map_err(|_| TuicError::Configuration)?;
        if self.remote_addr.port() == 0
            || self.password.is_empty()
            || self.tls.fingerprint.is_some()
            || self.quic.chrome_parrot
            || self.heartbeat.is_zero()
            || self.heartbeat > Duration::from_secs(60)
            || self
                .tls
                .alpn
                .iter()
                .any(|alpn| alpn.is_empty() || alpn.len() > 255)
        {
            return Err(TuicError::Configuration);
        }
        Ok(())
    }
}

impl fmt::Debug for TuicConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicConfig")
            .field("remote_addr", &self.remote_addr)
            .field("uuid", &"<redacted>")
            .field("password", &"<redacted>")
            .field("quic", &self.quic)
            .field("limits", &self.limits)
            .field("carrier", &self.carrier)
            .field("udp_relay", &self.udp_relay)
            .field("zero_rtt", &self.zero_rtt)
            .field("heartbeat", &self.heartbeat)
            .finish_non_exhaustive()
    }
}

/// Stage-specific errors omit server messages, credentials and QUIC
/// application-close reason bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TuicError {
    #[error("invalid or unsupported TUIC configuration")]
    Configuration,
    #[error("could not build TUIC TLS configuration")]
    TlsConfiguration,
    #[error("TUIC UDP socket protection failed")]
    SocketProtection,
    #[error("TUIC QUIC connection failed")]
    Connect,
    #[error("TUIC operation timed out")]
    Timeout,
    #[error("TUIC connection is closed")]
    Closed,
    #[error("TUIC session limit reached")]
    SessionLimit,
    #[error("invalid TUIC target")]
    Target,
    #[error("TUIC stream failed")]
    Stream,
    #[error("TUIC UDP message exceeds the supported size")]
    DatagramSize,
    #[error("TUIC UDP send failed")]
    DatagramSend,
    /// The `relay` mask's allocation could not be made.
    #[error("{0}")]
    Relay(crate::relay::RelayError),
}

/// What the server made of the connection's early data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    Unknown,
    Taken,
    Refused,
}

/// Packets sent in early data, until the server says what it made of it;
/// `None` from then on, and on a connection without early data.
pub(super) struct EarlyPackets(Mutex<Option<(Vec<Bytes>, usize)>>);

impl EarlyPackets {
    fn new(early: bool) -> Self {
        Self(Mutex::new(early.then(|| (Vec::new(), 0))))
    }

    /// Keeps a copy of a packet that goes out in early data. `false` when
    /// there is no room left, and the packet has to wait for the answer.
    pub(super) fn keep(&self, command: &Bytes) -> bool {
        match &mut *self.0.lock().unwrap_or_else(|e| e.into_inner()) {
            Some((packets, bytes)) => {
                if *bytes + command.len() > EARLY_PACKET_BYTES {
                    return false;
                }
                *bytes += command.len();
                packets.push(command.clone());
                true
            }
            None => true,
        }
    }

    fn take(&self) -> Vec<Bytes> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .map_or_else(Vec::new, |(packets, _)| packets)
    }
}

pub(super) struct Shared {
    pub connection: Connection,
    endpoint: Endpoint,
    send_window: QuicSendWindow,
    driver: Mutex<Option<JoinHandle<()>>>,
    follower: Option<JoinHandle<()>>,
    relay: Option<Arc<crate::relay::RelayClient>>,
    /// Whether a new socket keeps the connection: not behind `realm` or
    /// `relay`, which belong to the network they were made on.
    movable: bool,
    closed: AtomicBool,
    pub verdict: watch::Receiver<Verdict>,
    pub early_packets: Arc<EarlyPackets>,
    pub limits: HysteriaLimits,
    pub tcp_slots: Arc<Semaphore>,
    pub udp: Arc<Registry>,
    pub udp_relay: TuicUdpRelayMode,
}

impl Shared {
    // Called only after another MiB has been written, never from an idle timer.
    pub(super) fn track_send_window(&self) {
        self.send_window.track(&self.connection);
    }

    pub(super) fn is_live(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.connection.close_reason().is_none()
    }

    pub(super) fn is_early(&self) -> bool {
        *self.verdict.borrow() == Verdict::Unknown
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.connection.close(VarInt::from_u32(CLOSED), b"");
        self.endpoint.close(VarInt::from_u32(CLOSED), b"");
        if let Some(relay) = &self.relay {
            relay.release();
        }
        if let Some(follower) = &self.follower {
            follower.abort();
        }
        if let Some(driver) = self.driver.lock().unwrap_or_else(|e| e.into_inner()).take() {
            driver.abort();
        }
        self.tcp_slots.close();
        self.udp.close();
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.close();
    }
}

/// One multiplexed QUIC connection. Clones and live TCP streams and UDP
/// sessions share it; dropping the last of them closes sockets and tasks.
/// `close` closes them all; to reconnect, `connect` again.
#[derive(Clone)]
pub struct TuicClient {
    pub(super) shared: Arc<Shared>,
}

impl fmt::Debug for TuicClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicClient")
            .field("live", &self.is_live())
            .finish_non_exhaustive()
    }
}

struct Dialed {
    endpoint: Endpoint,
    connection: Connection,
    early: Option<ZeroRttAccepted>,
    wire_peer: SocketAddr,
}

/// Awaits the handshake, or only its first flight when `early` and the
/// session ticket allow it.
async fn establish(
    dial: impl Future<Output = Result<QuicDial, H3Error>>,
    early: bool,
) -> Result<Dialed, TuicError> {
    let failed = |error| match error {
        H3Error::Transport(TransportError::SocketProtection(_)) => TuicError::SocketProtection,
        _ => TuicError::Connect,
    };
    let QuicDial {
        endpoint,
        mut connecting,
        wire_peer,
        installed,
        ..
    } = dial.await.map_err(failed)?;
    if early {
        match connecting.into_0rtt() {
            Ok((connection, accepted)) => {
                installed.install();
                return Ok(Dialed {
                    endpoint,
                    connection,
                    early: Some(accepted),
                    wire_peer,
                });
            }
            Err(full) => connecting = full,
        }
    }
    let connection = connecting.await.map_err(|_| TuicError::Connect)?;
    installed.install();
    Ok(Dialed {
        endpoint,
        connection,
        early: None,
        wire_peer,
    })
}

impl TuicClient {
    /// Opens the connection. With early data it returns as soon as the first
    /// flight is out; a server that refuses the password closes the
    /// connection, which the flows then report.
    pub async fn connect(config: TuicConfig, tls: &TlsConnector) -> Result<Self, TuicError> {
        config.validate()?;
        // A realm introduction or a relay allocation comes before the QUIC
        // handshake; a relay may be allocated twice.
        let deadline = config.limits.operation_timeout
            + if config.carrier.realm.is_some() {
                crate::realm::ESTABLISH_BUDGET
            } else if config.carrier.relay.is_some() {
                2 * crate::relay::ESTABLISH_BUDGET
            } else {
                Duration::ZERO
            };
        timeout(deadline, Self::connect_inner(config, tls))
            .await
            .map_err(|_| TuicError::Timeout)?
    }

    async fn connect_inner(config: TuicConfig, tls: &TlsConnector) -> Result<Self, TuicError> {
        let tls_config = tls
            .tuic_client_config_for(&config.tls, config.zero_rtt)
            .map_err(|_| TuicError::TlsConfiguration)?;
        let protector: Option<Arc<dyn SocketProtector>> = tls.socket_protector_arc();
        let relayed = config.carrier.relay.is_some();
        let early = config.zero_rtt && !relayed;
        // Followed from before the socket is made, so that a change while
        // this dials moves the connection too.
        let network = config.network_changes.as_ref().map(NetworkChanges::follow);
        let mut second = false;
        let (session, dialed) = loop {
            let session = CarrierSession::open(
                &config.carrier,
                config.remote_addr,
                config.relay.as_ref(),
                protector.clone(),
            )
            .await
            .map_err(|error| match error {
                CarrierOpenError::Configuration => TuicError::Configuration,
                CarrierOpenError::Connect => TuicError::Connect,
                CarrierOpenError::Relay(crate::relay::RelayError::Protection) => {
                    TuicError::SocketProtection
                }
                CarrierOpenError::Relay(error) => TuicError::Relay(error),
            })?;
            let attempt = establish(
                start_quic_transport(
                    H3ConnectConfig {
                        remote_addr: config.remote_addr,
                        server_name: config.tls.server_name.clone(),
                        tls_config: Arc::clone(&tls_config),
                        socket_protector: protector.clone(),
                        quic: config.quic.clone(),
                        realm: config.realm.clone(),
                        // Followed below, with the carrier's session.
                        network_changes: None,
                    },
                    // Datagrams as large as the path takes.
                    Some((DATAGRAM_BUFFER, DATAGRAM_BUFFER, u16::MAX)),
                    Some(&config.carrier),
                    session.clone(),
                    None,
                ),
                early,
            );
            let dialed = if relayed && !second {
                match timeout(RELAY_FIRST_ANSWER, attempt).await {
                    Ok(dialed) => dialed,
                    Err(_) => {
                        second = true;
                        continue;
                    }
                }
            } else {
                attempt.await
            };
            break (session, dialed?);
        };
        let Dialed {
            endpoint,
            connection,
            early,
            wire_peer,
        } = dialed;
        connection.set_send_window(QUIC_SEND_WINDOW_FLOOR);
        connection.set_max_concurrent_uni_streams(VarInt::from_u32(MAX_SERVER_STREAMS));
        let movable = config.carrier.realm.is_none() && !relayed;
        // A connection that cannot move and was dialed across a change is
        // on the old network.
        if !movable
            && network
                .as_ref()
                .is_some_and(|network| network.has_changed().unwrap_or(false))
        {
            return Err(TuicError::Connect);
        }
        let relay = session.relay.clone();
        let follower = move_udp_carrier(
            &endpoint,
            &connection,
            config.carrier.clone(),
            protector,
            wire_peer,
            CarrierSocket::Datagrams,
            session,
            network,
        );
        let (verdict_tx, verdict) = watch::channel(if early.is_some() {
            Verdict::Unknown
        } else {
            Verdict::Taken
        });
        let early_packets = Arc::new(EarlyPackets::new(early.is_some()));
        let tcp_slots = Arc::new(Semaphore::new(config.limits.max_tcp_streams));
        let (dissociated, dissociations) = mpsc::unbounded_channel();
        let udp = Arc::new(Registry::new(config.limits, dissociated));
        let driver = tokio::spawn(
            Driver {
                connection: connection.clone(),
                udp: Arc::clone(&udp),
                tcp_slots: Arc::clone(&tcp_slots),
                max_tcp_streams: config.limits.max_tcp_streams,
                early,
                verdict: verdict_tx,
                early_packets: Arc::clone(&early_packets),
                udp_relay: config.udp_relay,
                uuid: config.uuid,
                password: config.password,
                heartbeat: config.heartbeat,
                packet_timeout: config.limits.operation_timeout,
                dissociations,
            }
            .run(),
        );
        Ok(Self {
            shared: Arc::new(Shared {
                connection,
                endpoint,
                send_window: QuicSendWindow::new(config.limits.max_send_window),
                driver: Mutex::new(Some(driver)),
                follower,
                relay,
                movable,
                closed: AtomicBool::new(false),
                verdict,
                early_packets,
                limits: config.limits,
                tcp_slots,
                udp,
                udp_relay: config.udp_relay,
            }),
        })
    }

    pub fn is_live(&self) -> bool {
        self.shared.is_live()
    }

    /// Called when the OS network changed. A connection that cannot take a
    /// new socket closes, and `true` says so; the others move on their own
    /// ([`TuicConfig::network_changes`]).
    pub fn network_changed(&self) -> bool {
        if self.shared.movable || !self.is_live() {
            return false;
        }
        self.close();
        true
    }

    pub fn local_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.shared.endpoint.local_addr()
    }

    pub fn close(&self) {
        self.shared.close();
    }

    pub fn active_udp_sessions(&self) -> usize {
        self.shared.udp.len()
    }

    /// UDP sessions closed so that a new one could open at
    /// `max_udp_sessions`.
    pub fn evicted_udp_sessions(&self) -> u64 {
        self.shared.udp.evicted()
    }
}

/// What a unidirectional stream of one command is sent with.
pub(super) async fn send_command(connection: &Connection, command: Bytes) -> Result<(), TuicError> {
    let mut send = connection.open_uni().await.map_err(|_| TuicError::Closed)?;
    send.write_chunk(command)
        .await
        .map_err(|_| TuicError::DatagramSend)?;
    send.finish().map_err(|_| TuicError::DatagramSend)
}

/// One stream's part of [`UNFINISHED_COMMAND_BYTES`].
struct Held {
    total: Arc<AtomicUsize>,
    own: usize,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.total.fetch_sub(self.own, Ordering::Relaxed);
    }
}

/// A server's stream, which holds one command. It is dropped, and so stopped,
/// when it takes too long or the unfinished ones hold too much.
async fn read_command(
    mut stream: RecvStream,
    total: Arc<AtomicUsize>,
    limit: Duration,
) -> Option<Vec<u8>> {
    let mut held = Held { total, own: 0 };
    let mut command = Vec::new();
    timeout(limit, async {
        while let Some(chunk) = stream.read_chunk(MAX_COMMAND_LENGTH, true).await.ok()? {
            let length = chunk.bytes.len();
            held.own += length;
            let all = held.total.fetch_add(length, Ordering::Relaxed) + length;
            if held.own > MAX_COMMAND_LENGTH || all > UNFINISHED_COMMAND_BYTES {
                return None;
            }
            command.extend_from_slice(&chunk.bytes);
        }
        Some(())
    })
    .await
    .ok()??;
    Some(command)
}

async fn send_token(
    connection: &Connection,
    uuid: &[u8; 16],
    password: &str,
) -> Result<(), TuicError> {
    // The token is secrets exported by this TLS session, so it cannot be
    // made before the handshake is over, nor replayed on another.
    let mut token = Zeroizing::new([0; 32]);
    connection
        .export_keying_material(&mut token[..], uuid, password.as_bytes())
        .map_err(|_| TuicError::Connect)?;
    let command = Zeroizing::new(authenticate(uuid, &token));
    let mut send = connection.open_uni().await.map_err(|_| TuicError::Closed)?;
    send.write_all(&command[..])
        .await
        .map_err(|_| TuicError::Stream)?;
    send.finish().map_err(|_| TuicError::Stream)
}

/// The connection's one task: authentication, what the server sends,
/// dissociations and heartbeats. No flow waits for any of it.
struct Driver {
    connection: Connection,
    udp: Arc<Registry>,
    tcp_slots: Arc<Semaphore>,
    max_tcp_streams: usize,
    early: Option<ZeroRttAccepted>,
    verdict: watch::Sender<Verdict>,
    early_packets: Arc<EarlyPackets>,
    udp_relay: TuicUdpRelayMode,
    uuid: [u8; 16],
    password: Zeroizing<String>,
    heartbeat: Duration,
    packet_timeout: Duration,
    dissociations: mpsc::UnboundedReceiver<u16>,
}

impl Driver {
    async fn run(mut self) {
        let connection = self.connection.clone();
        let early = self.early.take();
        let uuid = self.uuid;
        let password = std::mem::take(&mut self.password);
        let verdict = self.verdict;
        let early_packets = self.early_packets;
        let udp_relay = self.udp_relay;
        // Its own future: what the server sends is read while this waits.
        let greet = async {
            let taken = match early {
                Some(accepted) => accepted.await,
                None => true,
            };
            // Taken before the flows hear of it, so that a packet is either
            // in this list or sent after it.
            let packets = early_packets.take();
            let _ = verdict.send(if taken {
                Verdict::Taken
            } else {
                Verdict::Refused
            });
            if send_token(&connection, &uuid, &password).await.is_err() {
                connection.close(VarInt::from_u32(AUTHENTICATION_FAILED), b"");
                return;
            }
            drop(password);
            if !taken {
                for command in packets {
                    let sent = match udp_relay {
                        TuicUdpRelayMode::Native => {
                            connection.send_datagram_wait(command).await.is_ok()
                        }
                        TuicUdpRelayMode::Quic => send_command(&connection, command).await.is_ok(),
                    };
                    if !sent {
                        break;
                    }
                }
            }
        };
        tokio::pin!(greet);
        let mut greeted = false;
        let mut streams = FuturesUnordered::new();
        let mut commands = FuturesUnordered::new();
        let unfinished = Arc::new(AtomicUsize::new(0));
        let mut heartbeat =
            tokio::time::interval_at(Instant::now() + self.heartbeat, self.heartbeat);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut expiry = tokio::time::interval(Duration::from_secs(1));
        expiry.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = &mut greet, if !greeted => greeted = true,
                datagram = connection.read_datagram() => match datagram {
                    Ok(datagram) => self.udp.deliver(&datagram).await,
                    Err(_) => break,
                },
                stream = connection.accept_uni() => match stream {
                    Ok(stream) => streams.push(read_command(
                        stream,
                        Arc::clone(&unfinished),
                        self.packet_timeout,
                    )),
                    Err(_) => break,
                },
                Some(command) = streams.next() => {
                    if let Some(command) = command {
                        self.udp.deliver(&command).await;
                    }
                }
                Some(association) = self.dissociations.recv() => {
                    // A server that gives no streams is not told.
                    if commands.len() < MAX_WAITING_DISSOCIATIONS {
                        let command = Bytes::copy_from_slice(&dissociate(association));
                        commands.push(send_command(&connection, command));
                    }
                }
                Some(_) = commands.next() => {}
                _ = heartbeat.tick() => {
                    let flows = self.tcp_slots.available_permits() < self.max_tcp_streams
                        || self.udp.len() > 0;
                    if flows {
                        // Lost or refused, the next one follows.
                        let _ = connection.send_datagram(Bytes::from_static(&HEARTBEAT));
                    }
                }
                _ = expiry.tick(), if self.udp.has_partial() => self.udp.expire(),
            }
        }
        self.udp.close();
    }
}

/// A command and the payload behind it, in one buffer.
pub(super) fn packet_command(packet: &xray_proxy::tuic::Packet<'_>) -> Result<Bytes, TuicError> {
    let header = xray_proxy::tuic::packet_header_length(&packet.address);
    let mut command = BytesMut::with_capacity(header + packet.payload.len());
    xray_proxy::tuic::put_packet_header(&mut command, packet)
        .map_err(|_| TuicError::DatagramSize)?;
    command.extend_from_slice(packet.payload);
    Ok(command.freeze())
}
