//! AnyTLS client lifecycle over the shared protected stream carrier.
use super::*;
use tokio::io::{AsyncReadExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;
use xray_proxy::anytls::{self as wire, Client, IdlePolicy, Stream, WireError};

#[derive(Debug, Clone)]
pub struct AnytlsOutbound(Arc<Payload>);

#[derive(Debug)]
struct Payload {
    carrier: StreamCarrier,
    sessions: Client<BoxedTransportStream>,
}

impl AnytlsOutbound {
    pub(super) fn new(config: &OutboundConfig) -> Result<Self, CoreError> {
        let OutboundSettings::Anytls(settings) = &config.settings else {
            return Err(CoreError::NoSupportedOutbound);
        };
        if settings.port == 0
            || matches!(&settings.server, TargetAddr::Domain(d) if d.is_empty() || d.len() > 255 || d.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(CoreError::UnsupportedOutboundServerAddress);
        }
        if config.stream.security == StreamSecurity::None
            || config.stream.transport != StreamTransport::Raw
            || config.stream.raw_http_header.is_some()
        {
            return Err(CoreError::UnsupportedOutboundSecurity);
        }
        if config.mux.is_some() {
            return Err(CoreError::UnsupportedOutboundNetwork);
        }
        let seconds = |seconds: u32| Duration::from_secs(u64::from(seconds));
        let sessions = Client::new(
            &settings.password,
            IdlePolicy {
                check_interval: seconds(settings.idle_session_check_interval),
                timeout: seconds(settings.idle_session_timeout),
                min_idle: settings.min_idle_session as usize,
            },
        )?;
        Ok(Self(Arc::new(Payload {
            carrier: StreamCarrier::new(
                &config.stream,
                &settings.server,
                settings.port,
                true,
                carrier::ANYTLS_PATHS,
            )?,
            sessions,
        })))
    }

    pub(super) fn close(&self) {
        self.0.sessions.close();
    }
    /// The network changed: idle sessions go, and those carrying a stream
    /// finish it and close.
    pub(super) fn network_changed(&self) {
        self.0.sessions.retire();
    }
    pub(super) async fn join(&self) {
        self.0.sessions.join().await;
    }

    pub fn server(&self) -> &Target {
        &self.0.carrier.server
    }
    pub(super) fn carrier(&self) -> &super::carrier::StreamCarrier {
        &self.0.carrier
    }
    /// AnyTLS names no policy level.
    pub fn level(&self) -> u32 {
        0
    }

    pub(super) async fn open(
        &self,
        target: &Target,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError> {
        // A session kept from an earlier stream needs no lookup and no dial.
        if let Some(stream) = self.0.sessions.reuse(target)? {
            return Ok(held(stream));
        }
        let candidates = self.0.carrier.resolve_server(resolver, dialer).await?;
        let download = ResolvedDownload::default();
        self.dial(target, &candidates, &download, dialer)
            .await
            .map(held)
    }

    pub(super) async fn open_resolved(
        &self,
        target: &Target,
        candidates: &[SocketAddr],
        download: &ResolvedDownload,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError> {
        if let Some(stream) = self.0.sessions.reuse(target)? {
            return Ok(held(stream));
        }
        self.dial(target, candidates, download, dialer)
            .await
            .map(held)
    }

    async fn dial(
        &self,
        target: &Target,
        candidates: &[SocketAddr],
        download: &ResolvedDownload,
        dialer: &TransportDialer,
    ) -> Result<Stream<BoxedTransportStream>, CoreError> {
        // Refused before the dial, as `reuse` refuses it.
        wire::stream_target(target)?;
        let mut carrier = self.0.carrier.open(candidates, download, dialer).await?;
        carrier.release_record_alignment();
        Ok(self.0.sessions.open(carrier, target)?)
    }

    /// UDP over TCP version 2 on a stream of its own, whose datagrams each
    /// name their destination.
    pub(super) async fn open_udp(
        &self,
        target: &Target,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<UdpSession, CoreError> {
        if target.network != RoutingNetwork::Udp {
            return Err(CoreError::UnsupportedOutboundNetwork);
        }
        let request = wire::datagram_request(target)?;
        let server = Target::new(
            RoutingTargetAddr::Domain(wire::UDP_OVER_TCP_ADDRESS.into()),
            0,
            RoutingNetwork::Tcp,
        );
        let stream = match self.0.sessions.reuse(&server)? {
            Some(stream) => stream,
            None => {
                let candidates = self.0.carrier.resolve_server(resolver, dialer).await?;
                self.dial(&server, &candidates, &ResolvedDownload::default(), dialer)
                    .await?
            }
        };
        Ok(UdpSession::new(Box::new(Carried(stream)), request))
    }
}

/// The stream as a relay meets it: the stream's target waits a moment for the
/// first data, so both leave at once.
fn held(stream: Stream<BoxedTransportStream>) -> BoxedTransportStream {
    Box::new(FirstPayloadDeadline::new(
        Carried(stream),
        TROJAN_FIRST_PAYLOAD_WAIT,
        flush_header_alone,
    ))
}

struct Carried(Stream<BoxedTransportStream>);

impl AsyncRead for Carried {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, output)
    }
}

impl AsyncWrite for Carried {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

impl TransportStream for Carried {
    fn whole_write(&self, most: usize) -> usize {
        wire::whole_write(self.0.carrier().whole_write(most))
    }

    fn has_own_socket(&self) -> bool {
        self.0.carrier().has_own_socket()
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

/// No detached tasks. Dropping the session drops both halves and its bounded
/// buffer, and the stream's session goes back to the outbound.
pub(crate) struct UdpSession {
    writer: AsyncMutex<Option<Writer>>,
    reader: AsyncMutex<Reader>,
}
struct Writer {
    stream: WriteHalf<BoxedTransportStream>,
    /// What the stream starts with, sent with the first datagram.
    request: Vec<u8>,
}
struct Reader {
    stream: ReadHalf<BoxedTransportStream>,
    pending: Vec<u8>,
    closed: bool,
}

impl UdpSession {
    pub(super) fn new(stream: BoxedTransportStream, request: Vec<u8>) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            writer: AsyncMutex::new(Some(Writer {
                stream: writer,
                request,
            })),
            reader: AsyncMutex::new(Reader {
                stream: reader,
                pending: Vec::new(),
                closed: false,
            }),
        }
    }

    pub(super) async fn send(&self, target: &Target, payload: &[u8]) -> Result<(), CoreError> {
        let mut owner = self.writer.lock().await;
        let header = owner
            .as_ref()
            .map_or(0, |writer| writer.request.len() + 260);
        let mut frame = Vec::with_capacity(header + payload.len());
        if let Some(writer) = owner.as_ref() {
            frame.extend_from_slice(&writer.request);
        }
        wire::push_datagram(&mut frame, target, payload)?;
        // Cancellation after any partial write permanently closes this writer.
        let mut writer = owner
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS UDP writer closed"))?;
        writer.stream.write_all(&frame).await?;
        writer.stream.flush().await?;
        writer.request = Vec::new();
        *owner = Some(writer);
        Ok(())
    }

    pub(super) async fn recv(&self) -> Result<datagram::Datagram, CoreError> {
        let mut reader = self.reader.lock().await;
        let reader = &mut *reader;
        if reader.closed {
            return Err(
                io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS UDP reader closed").into(),
            );
        }
        loop {
            match wire::decode_datagram(&reader.pending) {
                Ok((source, payload, consumed)) => {
                    let packet = datagram::Datagram {
                        source,
                        payload: payload.to_vec(),
                    };
                    reader.pending.drain(..consumed);
                    if reader.pending.is_empty() && reader.pending.capacity() > UDP_KEPT {
                        reader.pending = Vec::new();
                    }
                    return Ok(packet);
                }
                Err(WireError::Incomplete) => {}
                Err(error) => {
                    reader.closed = true;
                    return Err(error.into());
                }
            }
            // A whole datagram is never longer than this, so the buffer is
            // bounded.
            if reader.pending.len() >= wire::MAX_DATAGRAM_FRAME {
                reader.closed = true;
                return Err(WireError::PayloadLength.into());
            }
            reader.pending.reserve(UDP_READ);
            // read_buf is cancellation-safe: what it read is in `pending`.
            match reader.stream.read_buf(&mut reader.pending).await {
                Ok(n) if n > 0 => {}
                Ok(_) => {
                    reader.closed = true;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "AnyTLS UDP stream closed",
                    )
                    .into());
                }
                Err(error) => {
                    reader.closed = true;
                    return Err(error.into());
                }
            }
        }
    }
}

/// The room one read of datagrams asks for, and the most kept between them.
const UDP_READ: usize = 4 * 1024;
const UDP_KEPT: usize = 16 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (UdpSession, tokio::io::DuplexStream) {
        let (client, peer) = tokio::io::duplex(64);
        (UdpSession::new(Box::new(client), vec![0xee; 3]), peer)
    }
    fn target() -> Target {
        Target::new(
            RoutingTargetAddr::Domain("example.test".into()),
            53,
            RoutingNetwork::Udp,
        )
    }
    fn datagram(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        wire::push_datagram(&mut out, &target(), payload).unwrap();
        out
    }

    /// An upload that goes on when the server has closed the stream does not
    /// cost the program the end of its download.
    #[tokio::test]
    async fn a_download_is_whole_though_the_upload_goes_on_past_its_end() {
        let sessions = Client::<BoxedTransportStream>::new(
            "made-up",
            IdlePolicy {
                check_interval: Duration::from_secs(30),
                timeout: Duration::from_secs(30),
                min_idle: 0,
            },
        )
        .unwrap();
        let (carrier, mut server) = tokio::io::duplex(1 << 20);
        let target = Target::new(
            RoutingTargetAddr::Domain("example.test".into()),
            443,
            RoutingNetwork::Tcp,
        );
        let stream = held(sessions.open(Box::new(carrier), &target).unwrap());
        let (mut inbound, mut program) = tokio::io::duplex(1024);
        let relay = tokio::spawn(async move {
            crate::policy::copy_bidirectional_with_idle_timeout(
                &mut inbound,
                stream,
                crate::policy::RelayTimeouts::uniform(Duration::from_secs(5)),
                64 * 1024,
            )
            .await
        });
        program.write_all(b"request").await.unwrap();
        // A frame of 3000 bytes for stream 1, more than the program has room
        // for, and its close.
        let mut frames = vec![2, 0, 0, 0, 1, 0x0b, 0xb8];
        frames.resize(frames.len() + 3000, 0x5a);
        frames.extend([3, 0, 0, 0, 1, 0, 0]);
        server.write_all(&frames).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        program.write_all(b"more").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut downloaded = vec![0; 3000];
        program.read_exact(&mut downloaded).await.unwrap();
        assert!(downloaded.iter().all(|byte| *byte == 0x5a));
        drop(program);
        relay.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn the_request_goes_with_the_first_datagram_alone() {
        let (session, mut peer) = pair();
        let (first, second) = (datagram(b"one"), datagram(b"two"));
        let expected = [&[0xee; 3][..], &first, &second].concat();
        let sending = async {
            session.send(&target(), b"one").await?;
            session.send(&target(), b"two").await
        };
        let receiving = async {
            let mut got = vec![0; expected.len()];
            peer.read_exact(&mut got).await.map(|_| got)
        };
        let (sent, got) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(sending, receiving)
        })
        .await
        .expect("all of it in time");
        sent.unwrap();
        assert_eq!(got.unwrap(), expected);
    }

    #[tokio::test]
    async fn canceled_receive_keeps_a_partial_datagram_and_the_ones_behind_it() {
        let (session, mut peer) = pair();
        let frame = datagram(b"reply");
        peer.write_all(&frame[..5]).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), session.recv())
                .await
                .is_err()
        );
        let rest = [&frame[5..], &frame, &frame].concat();
        let (_, _) = tokio::join!(peer.write_all(&rest), async {
            for _ in 0..3 {
                let packet = session.recv().await.unwrap();
                assert_eq!(packet.source, target());
                assert_eq!(packet.payload, b"reply");
            }
        });
    }

    #[tokio::test]
    async fn a_malformed_datagram_poisons_the_reader() {
        let (session, mut peer) = pair();
        peer.write_all(&[9, 0, 0, 0]).await.unwrap();
        assert!(session.recv().await.is_err());
        assert!(session.recv().await.is_err());
    }

    #[tokio::test]
    async fn a_canceled_partial_write_cannot_be_reused() {
        let (session, _peer) = pair();
        assert!(tokio::time::timeout(
            Duration::from_millis(10),
            session.send(&target(), &[7; 8192])
        )
        .await
        .is_err());
        assert!(session.send(&target(), b"second").await.is_err());
    }
}
