use async_trait::async_trait;
use std::net::{SocketAddr, SocketAddrV4, UdpSocket as StdUdpSocket};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::{fmt, io, sync::Arc};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use xray_routing::{Target, TargetAddr};
use zeroize::Zeroize;

#[cfg(unix)]
use std::os::fd::AsRawFd;

#[cfg(windows)]
use std::os::windows::io::AsRawSocket;

mod chrome_parrot;
#[cfg(target_os = "macos")]
mod connected_quic;

mod dialer;
mod fragment;
pub use fragment::{FragmentPackets, TcpFragmentConfig};
mod dns;
mod dns_pool;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod happy_eyeballs;
pub mod header_custom;
pub mod hysteria;
pub mod kcp;
pub mod masque;
// The process's byte budget and memory class live in ghostlane-runtime, which
// the olcRTC client shares with this core; the paths here are as they were.
pub use ghostlane_runtime::memory_budget;
mod network_change;
pub mod realm;
pub mod relay;
pub mod sudoku;
pub mod tuic;
pub mod xdns;
pub mod xdrive;
pub mod xicmp;
pub mod xmc;

/// Validate a TLS DNS/IP verification name without performing network I/O.
pub fn validate_tls_server_name(server_name: &str) -> Result<(), TransportError> {
    tls::parse_tls_server_name(server_name).map(|_| ())
}
pub mod httpupgrade_key_fallback;
mod penetrating_tls;
pub mod process_owner;
mod quic_congestion;
mod quic_pieces;
mod quic_receive_batch;
pub mod reality;
pub mod reality_connector;
pub mod reality_hello_fallback;
pub mod reality_runtime;
mod reality_rustls;
mod reality_spider;
mod route_probe;
#[cfg(target_os = "linux")]
mod server_socket;
mod socket_options;
pub mod stream;
mod system_records;
mod tls;
mod tls_receive;
#[cfg(test)]
mod tls_send;
mod tls_stream;
mod utls_profiles;
mod utls_shaping;
mod utls_tls;

pub use dialer::{TcpPreamble, TransportDialer};
pub use dns::{
    dns_response_matches_query, exchange_dns_https_h2, exchange_dns_https_pooled,
    exchange_dns_quic_candidates, exchange_system_dns_query, select_name_server_indices,
    CachingDnsResolver, CompiledNameServerPolicies, ConfiguredDnsResolver, DnsConnectionPools,
    DnsHttpsDialer, DnsLookup, DnsQueryDispatch, DnsQueryMetadata, DnsQueryStrategy,
    DnsQueryTransport, DnsQueryTransportKind, DnsResolver, FakeAddressSource, FakeDnsPolicy,
    FakeDnsSplit, FakeIpv4Error, FakeSplitDnsResolver, NameServer, NameServerPolicy,
    NameServerTransport, SystemDnsResolver, SystemRouteDnsResolver,
};
pub use dns_pool::{DnsConnectionKey, DnsConnectionRoute};
pub use ghostlane_runtime::{memory_class, set_memory_class, MemoryClass};
pub use happy_eyeballs::{connect_tcp_dual_stack, connect_tcp_happy_eyeballs, HappyEyeballsConfig};
pub use httpupgrade_key_fallback::{HttpUpgradeKeyEvent, HttpUpgradeKeyReport, Refusal};
pub use memory_budget::{
    byte_budget, byte_budget_usage, reset_byte_budget_peak, set_byte_budget, ByteBudgetSettings,
    ByteBudgetUsage,
};
pub use network_change::NetworkChanges;
pub(crate) use penetrating_tls::{Carrier, PenetratingTlsStream};
pub use reality_connector::{RealityTlsSession, RealityTlsSessionProvider};
pub use reality_hello_fallback::{RealityHelloEvent, RealityHelloReport, ShortHelloVerdict};
pub use reality_runtime::{
    RealityHandshakeContextProvider, RealityRuntimeEngine, SystemRealityHandshakeContextProvider,
};
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use reality_rustls::extract_server_hello_for_fuzzing;
pub use reality_rustls::RustlsRealityTlsSessionProvider;
pub use route_probe::{RouteFamilies, RouteProbe, SystemRouteProbe};
#[cfg(target_os = "linux")]
pub use server_socket::BulkReads;
#[cfg(windows)]
pub use socket_options::windows as windows_interface;
pub use socket_options::{
    concerns_one_datagram, CustomSocketOption, SocketOptions, SocketOptionsProtector,
    SocketOptionsReport, DEFAULT_TCP_KEEPALIVE_SECS,
};
pub use system_records::{
    is_domain_name, ConfiguredRecordResolver, RecordResolver, RecordResolverSlot, RecordServer,
    SrvRecord, SystemRecordResolver,
};
pub use tls::{
    browser_tls_client_hello_bytes, plain_tls_client_hello_bytes, TlsConnector, WarpTls,
};
pub(crate) use tls_stream::{ClientTlsStream, ServerReadLog};
pub use utls_profiles::draw_modern_fingerprint;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorConfig {
    Tcp,
    Tls(TlsClientConfig),
    Reality(RealityClientConfig),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientConfig {
    pub server_name: String,
    /// Skips the certificate check (chain, name, dates) while the handshake
    /// signature is still checked, unless a pin or a verification name is
    /// set, which then checks the certificate instead. The ClientHello is
    /// the same either way.
    pub allow_insecure: bool,
    /// SHA-256 hashes of complete DER-encoded peer certificates. A matching
    /// leaf is accepted directly; a matching presented CA becomes the sole
    /// trust anchor and still verifies the leaf chain, time, and server name.
    pub pinned_peer_cert_sha256: Vec<[u8; 32]>,
    /// Alternative certificate verification names. Verification succeeds
    /// when any DNS or IP SAN matches; the handshake still sends
    /// `server_name` as SNI independently.
    pub verify_peer_cert_by_name: Vec<String>,
    /// `tlsSettings.alpn`. The TLS dial combines this list with the stream
    /// transport's handshake policy: RAW follows Xray's exact-list gate,
    /// WebSocket/HTTPUpgrade force HTTP/1.1 except for Xray's h2/http1
    /// compatibility pair, and gRPC forces h2. An unshaped `unsafe` hello uses
    /// the same transport policy through stock rustls ALPN configuration.
    pub alpn: Vec<String>,
    /// Normalized `tlsSettings.fingerprint`. `None` and `Some("unsafe")` both
    /// mean no shaping; `None` is the value used by call sites that predate
    /// fingerprint support.
    pub fingerprint: Option<String>,
}

impl TlsClientConfig {
    /// Whether `alpn` asks for `h3` and nothing beside it: by saying nothing,
    /// or by the lone `h3` that panels write into every server of a list made
    /// for Clash, whether the server names a protocol or not.
    pub(crate) fn asks_for_h3_alone(&self) -> bool {
        self.alpn.is_empty() || self.alpn == ["h3"]
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RealityClientConfig {
    pub server_name: String,
    pub fingerprint: String,
    pub public_key: [u8; 32],
    pub short_id: Vec<u8>,
    pub spider_x: String,
    pub mldsa65_verify: Option<Vec<u8>>,
}

impl fmt::Debug for RealityClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityClientConfig")
            .field("server_name", &self.server_name)
            .field("fingerprint", &self.fingerprint)
            .field("public_key", &self.public_key)
            .field("short_id", &"<redacted>")
            .field("spider_x", &self.spider_x)
            .field(
                "mldsa65_verify_len",
                &self.mldsa65_verify.as_ref().map(Vec::len),
            )
            .finish()
    }
}

impl Drop for RealityClientConfig {
    fn drop(&mut self) {
        self.short_id.zeroize();
    }
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("domain resolution is required for {0}")]
    NeedsDns(String),
    #[error("dns lookup failed for {domain}:{port}: {source}")]
    Dns {
        domain: String,
        port: u16,
        source: std::io::Error,
    },
    #[error("dns server reports that {0}:{1} does not exist")]
    DnsNameError(String, u16),
    #[error("dns server returned no A or AAAA records for {0}:{1}")]
    DnsNoData(String, u16),
    /// A DNS answer with an RCODE other than NOERROR or NXDOMAIN, such as a
    /// `dns.hosts` `"#N"` target.
    #[error("dns answered {0}:{1} with rcode {2}")]
    DnsRcode(String, u16, u8),
    #[error("dns lookup returned no addresses for {0}:{1}")]
    NoResolvedAddress(String, u16),
    #[error("tcp connect failed: {0}")]
    Tcp(std::io::Error),
    #[error("socket protection failed: {0}")]
    SocketProtection(std::io::Error),
    #[error("tls connect failed: {0}")]
    Tls(std::io::Error),
    #[error("tls configuration failed: {0}")]
    TlsConfig(String),
    #[error("invalid tls server name `{0}`")]
    InvalidTlsServerName(String),
    #[error("{0} connector config is not supported by TcpConnector")]
    UnsupportedConnectorConfig(&'static str),
    #[error("HTTP/3 requires stock TLS and cannot use the {0} security connector")]
    UnsupportedHttp3Security(&'static str),
    #[error("{0} cannot use a chained TCP carrier")]
    UnsupportedChainedTransport(&'static str),
    #[error("chained outbound failed: {0}")]
    ChainedOutbound(String),
    #[error("unsupported REALITY fingerprint {0}")]
    UnsupportedRealityFingerprint(String),
    #[error("unsupported TLS fingerprint {0}")]
    UnsupportedTlsFingerprint(String),
    /// A fingerprint this client knows but cannot use: every cipher suite its
    /// ClientHello advertises is one rustls does not implement, so whichever
    /// the server picks is one we cannot speak. Distinct from
    /// `UnsupportedTlsFingerprint`, which means the name itself is unknown.
    #[error("TLS fingerprint {0} advertises no cipher suite this client implements")]
    UnnegotiableTlsFingerprint(String),
    #[error("httpupgrade handshake rejected: {0}")]
    HttpUpgradeRejected(String),
    #[error("websocket protocol error: {0}")]
    WebSocketProtocol(String),
    #[error("grpc transport error: {0}")]
    Grpc(String),
    #[error("xhttp transport error: {0}")]
    Xhttp(String),
    #[error("xdrive transport error: {0}")]
    Xdrive(String),
    #[error("mKCP dial failed: {0}")]
    Kcp(std::io::Error),
    #[error("realm socket failed: {0}")]
    RealmSocket(std::io::Error),
    #[error(transparent)]
    Http2Connect(#[from] stream::Http2ConnectError),
    #[error("reality handshake failed: {0}")]
    Reality(#[from] reality::RealityError),
    #[error("REALITY live TLS completion is not implemented")]
    RealityTlsCompletionUnsupported,
}

#[cfg(target_os = "linux")]
pub use xray_proxy::vless::{RawRead, RawWrite};

pub type ParallelRead = Box<dyn AsyncRead + Send + Unpin>;
pub type ParallelWrite = Box<dyn AsyncWrite + Send + Unpin>;

pub trait TransportStream: AsyncRead + AsyncWrite + Send + Unpin {
    /// Consume the underlying carrier without a codec-wide lock. Raw TCP
    /// overrides the generic split with Tokio's independent owned halves.
    fn into_io_halves(self: Box<Self>) -> (ParallelRead, ParallelWrite)
    where
        Self: 'static,
    {
        let (read, write) = tokio::io::split(self);
        (Box::new(read), Box::new(write))
    }

    /// Notify the transport that no consumer will ever switch this stream
    /// into Vision direct mode, so any record-boundary read alignment kept
    /// for a lossless direct-mode unwrap can be dropped. Default: no-op.
    fn release_record_alignment(&mut self) {}

    /// The longest write of at most `most` bytes that this stream sends in
    /// whole records, and its socket in whole segments: what a relay with more
    /// than that at hand writes at a time. A socket answers less than `most`,
    /// and so does a stream with a framing of its own. One byte more, and a
    /// packet or a record of a few bytes follows each of the relay's writes,
    /// which the server acknowledges, reads, and hands on, by itself.
    fn whole_write(&self, most: usize) -> usize {
        most
    }

    /// [`poll_write`](AsyncWrite::poll_write) of `buffer[..len]` for a writer
    /// that has no more use for it: a stream that encrypts does it where the
    /// bytes are, and copies nothing. So many of them as were written, the
    /// answer, may be anything from then on; the others and what is behind
    /// them are as they were. TLS needs a byte behind the data for a moment,
    /// and copies the last record of a buffer that has none.
    fn poll_write_in_place(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
        len: usize,
    ) -> Poll<io::Result<usize>> {
        self.poll_write(cx, &buffer[..len])
    }

    /// Says that the server writes a few kilobytes at a time, as one behind a
    /// WebSocket does, whatever it has. A stream passes it on to the socket
    /// that it reads.
    fn expect_small_pieces(&mut self) {}

    /// Whether what a reader leaves for later waits in the system, in a socket
    /// that is this stream's alone. Such a reader may let others go first as
    /// often as it likes. What comes over a connection of many streams is taken
    /// by a task of the connection, and what that keeps for a reader who lets
    /// others go first grows to the stream's whole window.
    fn has_own_socket(&self) -> bool {
        false
    }

    /// The application protocol that this stream's own TLS handshake
    /// negotiated (ALPN). Only the raw transport's TLS reports one, the
    /// session Xray-core's HTTP outbound reads it from; any other stream,
    /// including TLS under an HTTP-based transport, reports `None`.
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        None
    }

    /// Consuming capability for independently owned protocol directions.
    fn take_parallel_halves(&mut self) -> Option<(ParallelRead, ParallelWrite)> {
        None
    }

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>;

    /// Whether what `poll_read` has yet to return is a TCP socket's bytes
    /// unchanged, so that a relay may move them in the kernel instead. Only
    /// a stream that reads a bare socket, or one that has become such a
    /// stream for good, answers anything but [`RawRead::Never`].
    #[cfg(target_os = "linux")]
    fn raw_read(&mut self) -> RawRead<'_> {
        RawRead::Never
    }

    /// [`raw_read`](Self::raw_read) for what `poll_read_direct` returns.
    /// Asking commits the stream to direct reads, as the first
    /// `poll_read_direct` does.
    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> RawRead<'_> {
        RawRead::Never
    }

    /// Whether what `poll_write` is given from now on reaches a TCP socket
    /// unchanged, so that a relay may move it there in the kernel instead.
    /// Only a stream that writes a bare socket, or one that has become such a
    /// stream for good, answers anything but [`RawWrite::Never`].
    #[cfg(target_os = "linux")]
    fn raw_write(&mut self) -> RawWrite<'_> {
        RawWrite::Never
    }

    /// [`raw_write`](Self::raw_write) for what `poll_write_direct` is given.
    #[cfg(target_os = "linux")]
    fn raw_write_direct(&mut self) -> RawWrite<'_> {
        RawWrite::Never
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>>;

    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }

    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(self, cx)
    }
}

impl TransportStream for TcpStream {
    fn whole_write(&self, most: usize) -> usize {
        socket_options::whole_segments(self, most)
    }

    fn has_own_socket(&self) -> bool {
        true
    }

    fn into_io_halves(self: Box<Self>) -> (ParallelRead, ParallelWrite) {
        let (read, write) = (*self).into_split();
        (Box::new(read), Box::new(write))
    }

    #[cfg(target_os = "linux")]
    fn raw_read(&mut self) -> RawRead<'_> {
        RawRead::Socket(self)
    }

    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> RawRead<'_> {
        RawRead::Socket(self)
    }

    #[cfg(target_os = "linux")]
    fn raw_write(&mut self) -> RawWrite<'_> {
        RawWrite::Socket(self)
    }

    #[cfg(target_os = "linux")]
    fn raw_write_direct(&mut self) -> RawWrite<'_> {
        RawWrite::Socket(self)
    }

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

impl TransportStream for tokio::io::DuplexStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

pub type BoxedTransportStream = Box<dyn TransportStream>;

/// Opens the raw TCP carrier used by [`TransportDialer`].
///
/// The default dialer opens and protects a platform socket. A core may replace
/// that one operation with a validated outbound chain; TLS and stream
/// transports are still applied by `TransportDialer` above the returned
/// carrier, so they cannot bypass the chain accidentally. `candidates` may be
/// empty when the replacement is expected to forward `original_target` as a
/// domain without local resolution.
#[async_trait]
pub trait ResolvedTcpConnector: Send + Sync {
    async fn connect_resolved(
        &self,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError>;

    /// Looks the next server's name up for a dial through this connector as
    /// the hop it leads to would: no addresses when the far end looks the
    /// name up itself, `None` to leave the lookup to the caller.
    async fn lookup_server(
        &self,
        _domain: &str,
        _port: u16,
        _resolver: &dyn DnsResolver,
    ) -> Option<Result<Vec<SocketAddr>, TransportError>> {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketHandle {
    raw: i64,
}

impl SocketHandle {
    pub fn raw(self) -> i64 {
        self.raw
    }

    /// The handle of a socket another crate of the process opened and hands
    /// to a protector it was lent.
    pub fn from_raw(raw: i64) -> Self {
        Self { raw }
    }

    #[cfg(unix)]
    fn from_tcp_socket(socket: &TcpSocket) -> Self {
        Self {
            raw: socket.as_raw_fd() as i64,
        }
    }

    #[cfg(unix)]
    fn from_udp_socket(socket: &UdpSocket) -> Self {
        Self {
            raw: socket.as_raw_fd() as i64,
        }
    }

    #[cfg(unix)]
    fn from_std_udp_socket(socket: &StdUdpSocket) -> Self {
        Self {
            raw: socket.as_raw_fd() as i64,
        }
    }

    #[cfg(windows)]
    fn from_tcp_socket(socket: &TcpSocket) -> Self {
        Self {
            raw: socket.as_raw_socket() as i64,
        }
    }

    #[cfg(windows)]
    fn from_udp_socket(socket: &UdpSocket) -> Self {
        Self {
            raw: socket.as_raw_socket() as i64,
        }
    }

    #[cfg(windows)]
    fn from_std_udp_socket(socket: &StdUdpSocket) -> Self {
        Self {
            raw: socket.as_raw_socket() as i64,
        }
    }
}

/// The platform's hold on the sockets a dialer opens: each one is handed to
/// it after it is made and before it connects or sends (Android's
/// `VpnService.protect`, the iOS extension's interface pin, a desktop's
/// binding to the physical interface).
pub trait SocketProtector: Send + Sync {
    /// Protects `socket`, whose peer the opener does not know or does not
    /// say.
    fn protect(&self, socket: SocketHandle) -> io::Result<()>;

    /// Protects `socket`, which will connect or send to `peer`: the address
    /// a TCP socket connects to, or the server a UDP socket is opened for.
    /// The openers that know the peer call this one instead of
    /// [`Self::protect`]; by default it is [`Self::protect`], so a protector
    /// that does not need the peer is handed every socket as before, once
    /// each and in the same order.
    fn protect_to(&self, socket: SocketHandle, peer: SocketAddr) -> io::Result<()> {
        let _ = peer;
        self.protect(socket)
    }

    /// Asked when the system refused to connect a TCP socket this protector
    /// was handed for `peer`: it may make `socket`, a fresh one, ready for one
    /// more dial, in another way. An error ends the dial: by default it is
    /// `refusal`, the system's own.
    fn protect_again(
        &self,
        socket: SocketHandle,
        peer: SocketAddr,
        refusal: io::Error,
    ) -> io::Result<()> {
        let _ = (socket, peer);
        Err(refusal)
    }

    /// Whether TCP sockets ask for Multipath TCP, as Go's
    /// `Dialer.SetMultipathTCP(true)` does for `sockopt.tcpMptcp`.
    fn multipath_tcp(&self) -> bool {
        false
    }
}

#[async_trait]
pub trait PreparedRealityTlsConnection: Send {
    /// Completes the one-shot REALITY handshake over an already connected TCP stream.
    async fn complete(
        self: Box<Self>,
        tcp_stream: TcpStream,
    ) -> Result<BoxedTransportStream, TransportError>;

    /// Arms the first-answer watch for [`Self::complete`]: it then fails
    /// with [`reality::RealityError::ClientHelloUnanswered`] when the server
    /// sends not one byte within `window` of the ClientHello, the signal
    /// [`reality_hello_fallback`] retries on. Any byte ends the watch. An
    /// engine that cannot watch ignores it and is never retried.
    fn watch_first_answer(&mut self, _window: std::time::Duration) {}

    /// Optional one-shot record transform. Legacy engines fail explicitly.
    async fn complete_fragmented(
        self: Box<Self>,
        _tcp_stream: TcpStream,
        _fragment: Arc<TcpFragmentConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        Err(TransportError::UnsupportedConnectorConfig(
            "REALITY tlshello fragmentation",
        ))
    }

    /// Completes the handshake over a carrier that TCP masks already wrap,
    /// such as `sudoku`. Legacy engines fail explicitly.
    async fn complete_over_stream(
        self: Box<Self>,
        _stream: BoxedTransportStream,
    ) -> Result<BoxedTransportStream, TransportError> {
        Err(TransportError::UnsupportedConnectorConfig(
            "REALITY over a masked carrier",
        ))
    }
}

#[async_trait]
pub trait RealityTlsEngine: Send + Sync {
    async fn connect(
        &self,
        config: &RealityClientConfig,
        target: &Target,
    ) -> Result<BoxedTransportStream, TransportError>;

    /// Connects one already resolved socket candidate.
    ///
    /// Engines that need IPv6 scope or flow metadata can override this method.
    /// The compatibility default maps the address into the legacy [`Target`]
    /// representation, which cannot carry those two IPv6 fields.
    async fn connect_socket_addr(
        &self,
        config: &RealityClientConfig,
        original_target: &Target,
        candidate: SocketAddr,
    ) -> Result<BoxedTransportStream, TransportError> {
        self.connect(
            config,
            &Target::new(
                TargetAddr::Ip(candidate.ip()),
                candidate.port(),
                original_target.network,
            ),
        )
        .await
    }

    /// Prepares a one-shot REALITY handshake for a caller-managed TCP connection.
    ///
    /// The default keeps existing third-party engines source-compatible. Returning
    /// `None` means that the engine cannot accept a preconnected stream, so callers
    /// must use [`RealityTlsEngine::connect`] with a single target.
    fn prepare_preconnected(
        &self,
        _config: &RealityClientConfig,
        _target: &Target,
    ) -> Result<Option<Box<dyn PreparedRealityTlsConnection>>, TransportError> {
        Ok(None)
    }
}

#[async_trait]
pub trait TransportConnector: Send + Sync {
    async fn connect(&self, target: &Target) -> Result<BoxedTransportStream, TransportError>;

    fn describe_target(&self, target: &Target) -> String {
        match &target.addr {
            TargetAddr::Ip(ip) => format!("{ip}:{}", target.port),
            TargetAddr::Domain(domain) => format!("{domain}:{}", target.port),
        }
    }
}

pub struct TcpConnector {
    config: ConnectorConfig,
    socket_protector: Option<Arc<dyn SocketProtector>>,
}

impl fmt::Debug for TcpConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpConnector")
            .field("config", &self.config)
            .field("socket_protector", &self.socket_protector.is_some())
            .finish()
    }
}

impl Clone for TcpConnector {
    fn clone(&self) -> Self {
        Self {
            config: self.config.clone(),
            socket_protector: self.socket_protector.clone(),
        }
    }
}

impl TcpConnector {
    pub fn new(config: ConnectorConfig) -> Self {
        Self {
            config,
            socket_protector: None,
        }
    }

    pub fn with_socket_protector(mut self, protector: Arc<dyn SocketProtector>) -> Self {
        self.socket_protector = Some(protector);
        self
    }
}

#[async_trait]
impl TransportConnector for TcpConnector {
    async fn connect(&self, target: &Target) -> Result<BoxedTransportStream, TransportError> {
        match &self.config {
            ConnectorConfig::Tcp => {}
            ConnectorConfig::Tls(_) => {
                return Err(TransportError::UnsupportedConnectorConfig("tls"));
            }
            ConnectorConfig::Reality(_) => {
                return Err(TransportError::UnsupportedConnectorConfig("reality"));
            }
        }

        let stream = connect_tcp_target(target, self.socket_protector.as_deref()).await?;
        Ok(Box::new(server_socket(stream)))
    }
}

pub async fn connect_tcp_target(
    target: &Target,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<TcpStream, TransportError> {
    let addr = match &target.addr {
        TargetAddr::Ip(ip) => SocketAddr::new(*ip, target.port),
        TargetAddr::Domain(domain) => return Err(TransportError::NeedsDns(domain.clone())),
    };

    connect_tcp_stream(addr, socket_protector).await
}

pub async fn connect_tcp_stream(
    addr: SocketAddr,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<TcpStream, TransportError> {
    let addr = canonicalize_socket_addr(addr);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(protector) = socket_protector.filter(|protector| protector.multipath_tcp()) {
        // Go's `dialMPTCP` dials plain TCP after any Multipath TCP failure.
        if let Ok(stream) = connect_multipath_tcp_stream(addr, protector).await {
            return Ok(stream);
        }
    }
    let stream = match socket_protector {
        None => TcpStream::connect(addr)
            .await
            .map_err(TransportError::Tcp)?,
        Some(socket_protector) => {
            let fresh = || {
                if addr.is_ipv4() {
                    TcpSocket::new_v4()
                } else {
                    TcpSocket::new_v6()
                }
                .map_err(TransportError::Tcp)
            };

            let socket = fresh()?;
            socket_protector
                .protect_to(SocketHandle::from_tcp_socket(&socket), addr)
                .map_err(TransportError::SocketProtection)?;
            match socket.connect(addr).await {
                Ok(stream) => stream,
                Err(refusal) => {
                    let Ok(socket) = fresh() else {
                        return Err(TransportError::Tcp(refusal));
                    };
                    socket_protector
                        .protect_again(SocketHandle::from_tcp_socket(&socket), addr, refusal)
                        .map_err(TransportError::Tcp)?;
                    socket.connect(addr).await.map_err(TransportError::Tcp)?
                }
            }
        }
    };

    // The relay carries many latency-sensitive small frames (VLESS headers,
    // Vision blocks, TLS records); Nagle would delay them behind ACKs.
    stream.set_nodelay(true).map_err(TransportError::Tcp)?;
    Ok(stream)
}

/// What a connection to a server reads and writes: its socket, on Linux with
/// fewer wake-ups while the server sends a lot.
#[cfg(target_os = "linux")]
pub(crate) fn server_socket(stream: TcpStream) -> server_socket::ServerSocket {
    stream.into()
}

/// What a connection to a server reads and writes: its socket.
#[cfg(not(target_os = "linux"))]
pub(crate) fn server_socket(stream: TcpStream) -> TcpStream {
    stream
}

/// Opens a protected Multipath TCP socket to `addr`.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn connect_multipath_tcp_stream(
    addr: SocketAddr,
    socket_protector: &dyn SocketProtector,
) -> io::Result<TcpStream> {
    const IPPROTO_MPTCP: i32 = 262;
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::from(IPPROTO_MPTCP)),
    )?;
    socket.set_nonblocking(true)?;
    let socket = TcpSocket::from_std_stream(std::net::TcpStream::from(socket));
    socket_protector.protect_to(SocketHandle::from_tcp_socket(&socket), addr)?;
    let stream = socket.connect(addr).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

pub(crate) fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    let SocketAddr::V6(ipv6) = addr else {
        return addr;
    };
    match ipv6.ip().to_ipv4_mapped() {
        Some(ipv4) => SocketAddr::V4(SocketAddrV4::new(ipv4, ipv6.port())),
        None => addr,
    }
}

/// Windows alone reports to an unconnected socket what became of a datagram it
/// sent. One that cannot be told not to is left to its reader
/// ([`concerns_one_datagram`]).
fn ignore_refusals(socket: &StdUdpSocket) {
    #[cfg(windows)]
    let _ =
        socket_options::windows::ignore_refusals(SocketHandle::from_std_udp_socket(socket).raw());
    #[cfg(not(windows))]
    let _ = socket;
}

/// Protect a bound UDP socket before async registration or any network I/O.
///
/// Every carrier's socket comes through here (or
/// [`protect_std_udp_socket_to`]) and outlives the network's answer to one of
/// its datagrams: Windows is told to keep those to itself. The sockets of one
/// DNS question go through [`protect_udp_socket`] and hear them, as a quick no.
pub fn protect_std_udp_socket(
    socket: &StdUdpSocket,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<(), TransportError> {
    ignore_refusals(socket);
    if let Some(protector) = socket_protector {
        protector
            .protect(SocketHandle::from_std_udp_socket(socket))
            .map_err(TransportError::SocketProtection)?;
    }
    Ok(())
}

pub fn protect_udp_socket(
    socket: &UdpSocket,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<(), TransportError> {
    if let Some(protector) = socket_protector {
        protector
            .protect(SocketHandle::from_udp_socket(socket))
            .map_err(TransportError::SocketProtection)?;
    }

    Ok(())
}

/// [`protect_std_udp_socket`] for a socket opened for `peer`: the protector
/// is told it ([`SocketProtector::protect_to`]).
pub fn protect_std_udp_socket_to(
    socket: &StdUdpSocket,
    peer: SocketAddr,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<(), TransportError> {
    ignore_refusals(socket);
    if let Some(protector) = socket_protector {
        protector
            .protect_to(SocketHandle::from_std_udp_socket(socket), peer)
            .map_err(TransportError::SocketProtection)?;
    }
    Ok(())
}

/// [`protect_udp_socket`] for a socket opened for `peer`: the protector is
/// told it ([`SocketProtector::protect_to`]).
pub fn protect_udp_socket_to(
    socket: &UdpSocket,
    peer: SocketAddr,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<(), TransportError> {
    if let Some(protector) = socket_protector {
        protector
            .protect_to(SocketHandle::from_udp_socket(socket), peer)
            .map_err(TransportError::SocketProtection)?;
    }
    Ok(())
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

mod udp_mask;
pub use udp_mask::MaskedUdpSocket;
pub mod udp_noise;
