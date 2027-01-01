//! Runtime ownership of one TUIC connection per configured outbound: dialed
//! by its first flow, shared while it lives, dialed again when it is gone.
use super::hysteria::{attempt_timeout, DerivedDialer, DIAL_DEADLINE};
use super::*;
use std::sync::atomic::AtomicBool;
use tokio::sync::Mutex as AsyncMutex;
use xray_transport::hysteria::{HysteriaCarrierConfig, HysteriaLimits, HysteriaWindows};
use xray_transport::tuic::{TuicClient, TuicConfig, TuicError, TuicUdpRelayMode, TuicUdpSession};

#[derive(Clone, Debug)]
pub struct TuicOutbound {
    inner: Arc<SessionOwner>,
}

#[derive(Debug)]
struct SessionOwner {
    limits: HysteriaLimits,
    carrier: HysteriaCarrierConfig,
    quic: H3QuicConfig,
    server: Target,
    tls: TlsClientConfig,
    settings: xray_config::TuicOutboundSettings,
    dialer: DerivedDialer,
    /// `sockopt.addressPortStrategy`, for the server's address and port.
    address_port: xray_config::AddressPortStrategy,
    /// `sockopt.domainStrategy`, for the address a domain server resolves to.
    domain_strategy: xray_config::DomainStrategy,
    // Synchronous ownership permits deterministic close even while a dial is pending.
    session: Mutex<Option<CachedSession>>,
    /// Whether the server has turned out to name no application protocol.
    unnamed: Arc<AtomicBool>,
    /// One dial at a time. Holds the server address that answered last, the
    /// only one early data goes to: a connection in early data is up before
    /// the server has said anything, so a dead address would take the flows
    /// and the other addresses would not be tried.
    connecting: AsyncMutex<Option<SocketAddr>>,
    closed: AtomicBool,
    shutdown: tokio::sync::watch::Sender<bool>,
}

#[derive(Debug)]
struct CachedSession {
    client: TuicClient,
    connector: xray_transport::TlsConnector,
}

impl Drop for CachedSession {
    fn drop(&mut self) {
        self.client.close();
    }
}

impl TuicOutbound {
    pub(crate) fn new(config: &OutboundConfig) -> Result<Self, CoreError> {
        Self::with_stream_limits(config, crate::HysteriaStreamLimits::default())
    }

    pub(crate) fn with_stream_limits(
        config: &OutboundConfig,
        limits: crate::HysteriaStreamLimits,
    ) -> Result<Self, CoreError> {
        let (OutboundSettings::Tuic(settings), StreamTransport::Tuic, StreamSecurity::Tls(tls)) = (
            &config.settings,
            &config.stream.transport,
            &config.stream.security,
        ) else {
            return Err(CoreError::UnsupportedOutboundSecurity);
        };
        if config.stream.tcp_fragment.is_some()
            || config.stream.network != Network::Udp
            || config.proxy_settings.is_some()
            || tls.fingerprint.is_some()
            || tls
                .alpn
                .iter()
                .any(|alpn| alpn.is_empty() || alpn.len() > 255)
            || settings.port == 0
            || settings.password.is_empty()
            || !(3..=60).contains(&settings.heartbeat_secs)
        {
            return Err(CoreError::UnsupportedOutboundNetwork);
        }
        let mut carrier = super::carrier::quic_udp_masks(&config.stream)?;
        if let Some(mask) = &config.stream.udp_salamander {
            let salamander = super::carrier::quic_salamander(mask)?;
            carrier.salamander_password = Some(salamander.password);
            carrier.gecko = salamander.gecko;
        }
        super::carrier::check_relay_masks(&carrier)?;
        super::carrier::check_xicmp_server(&config.stream, &settings.server)?;
        let windows = HysteriaWindows::for_class(xray_transport::memory_class());
        let quic = tuic_quic_config(config.stream.quic_params.as_ref(), windows, settings)?;
        let server_name = tls
            .server_name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| match &settings.server {
                TargetAddr::Domain(domain) => domain.clone(),
                TargetAddr::Ip(ip) => ip.to_string(),
            });
        xray_transport::validate_tls_server_name(&server_name)
            .map_err(|_| CoreError::UnsupportedOutboundSecurity)?;
        Ok(Self {
            inner: Arc::new(SessionOwner {
                // The host's limits on a connection's streams and sessions
                // are for either QUIC protocol.
                limits: HysteriaLimits {
                    max_send_window: windows.max_send,
                    ..limits.transport_limits()
                },
                carrier,
                quic,
                server: Target::new(
                    match &settings.server {
                        TargetAddr::Domain(domain) => RoutingTargetAddr::Domain(domain.clone()),
                        TargetAddr::Ip(ip) => RoutingTargetAddr::Ip(*ip),
                    },
                    settings.port,
                    RoutingNetwork::Udp,
                ),
                tls: TlsClientConfig {
                    server_name,
                    allow_insecure: tls.allow_insecure,
                    pinned_peer_cert_sha256: tls.pinned_peer_cert_sha256.clone(),
                    verify_peer_cert_by_name: tls.verify_peer_cert_by_name.clone(),
                    alpn: tls.alpn.clone(),
                    fingerprint: None,
                },
                settings: settings.clone(),
                dialer: DerivedDialer::new(&config.stream),
                address_port: super::carrier::address_port_strategy(&config.stream),
                domain_strategy: super::carrier::domain_strategy(&config.stream),
                session: Mutex::new(None),
                unnamed: Arc::default(),
                connecting: AsyncMutex::new(None),
                closed: AtomicBool::new(false),
                shutdown: tokio::sync::watch::channel(false).0,
            }),
        })
    }

    pub(super) fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.shutdown.send_replace(true);
        // Dropping the entry closes the connection.
        drop(self.cached().take());
    }

    /// A connection that can take a new socket does so on its own; one that
    /// cannot, behind `realm` or `relay`, closes, and the next flow dials.
    pub(super) fn network_changed(&self) {
        let mut cached = self.cached();
        if cached
            .as_ref()
            .is_some_and(|session| session.client.network_changed())
        {
            *cached = None;
        }
    }

    fn cached(&self) -> std::sync::MutexGuard<'_, Option<CachedSession>> {
        self.inner.session.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `dialer` with this outbound's socket options.
    pub(super) fn socket_dialer<'a>(
        &self,
        dialer: &'a TransportDialer,
    ) -> std::borrow::Cow<'a, TransportDialer> {
        self.inner.dialer.of(dialer)
    }

    /// How long a realm introduction or a relay allocation, made twice at
    /// most, may add to a dial.
    fn carrier_budget(&self) -> Duration {
        if self.inner.carrier.realm.is_some() {
            xray_transport::realm::ESTABLISH_BUDGET
        } else if self.inner.carrier.relay.is_some() {
            2 * xray_transport::relay::ESTABLISH_BUDGET
        } else {
            Duration::ZERO
        }
    }

    async fn client(
        &self,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<TuicClient, CoreError> {
        let mut shutdown = self.inner.shutdown.subscribe();
        if *shutdown.borrow() {
            return Err(TuicError::Closed.into());
        }
        let dialer = self.socket_dialer(dialer);
        // One total deadline includes contention, endpoint DNS and candidate
        // attempts, and a realm introduction before them.
        let deadline = tokio::time::Instant::now() + DIAL_DEADLINE + self.carrier_budget();
        tokio::select! {
            biased;
            _ = shutdown.changed() => Err(TuicError::Closed.into()),
            result = tokio::time::timeout_at(deadline, self.client_inner(resolver, &dialer, deadline)) => result.map_err(|_| TuicError::Timeout)?,
        }
    }

    async fn client_inner(
        &self,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
        deadline: tokio::time::Instant,
    ) -> Result<TuicClient, CoreError> {
        let mut answered = self.inner.connecting.lock().await;
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(TuicError::Closed.into());
        }
        {
            let mut cached = self.cached();
            if let Some(session) = cached.as_ref().filter(|s| s.client.is_live()) {
                if !session
                    .connector
                    .shares_session_context(dialer.tls_connector())
                {
                    return Err(TuicError::Configuration.into());
                }
                return Ok(session.client.clone());
            }
            if cached
                .take()
                .is_some_and(|session| session.client.is_unanswered())
            {
                *answered = None;
            }
        }
        let resolver = super::domain_strategy::DomainStrategyResolver::new(
            resolver,
            self.inner.domain_strategy,
        );
        let candidates = super::address_port::resolve_server(
            &self.inner.server,
            self.inner.address_port,
            &resolver,
            dialer,
        )
        .await?;
        let carrier = &self.inner.carrier;
        // A realm introduction and a relay allocation are made once a dial,
        // and an xicmp client sends to the one literal address it needs.
        let attempts =
            if carrier.realm.is_some() || carrier.relay.is_some() || carrier.xicmp.is_some() {
                1
            } else {
                8
            };
        let attempts = candidates.len().min(attempts);
        let carrier_budget = self.carrier_budget();
        let mut last = TuicError::Connect;
        for (index, candidate) in candidates.into_iter().take(attempts).enumerate() {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let attempt = tokio::time::timeout(
                attempt_timeout(attempts - index, left.saturating_sub(carrier_budget))
                    + carrier_budget,
                TuicClient::connect(
                    self.config(candidate, *answered == Some(candidate), dialer),
                    dialer.tls_connector(),
                ),
            )
            .await;
            match attempt.unwrap_or(Err(TuicError::Timeout)) {
                Ok(client) => {
                    *answered = Some(candidate);
                    let mut cached = self.cached();
                    if self.inner.closed.load(Ordering::Acquire) {
                        client.close();
                        return Err(TuicError::Closed.into());
                    }
                    *cached = Some(CachedSession {
                        client: client.clone(),
                        connector: dialer.tls_connector().clone(),
                    });
                    return Ok(client);
                }
                Err(
                    error @ (TuicError::SocketProtection
                    | TuicError::Configuration
                    | TuicError::TlsConfiguration),
                ) => return Err(error.into()),
                Err(error) => last = error,
            }
        }
        Err(last.into())
    }

    fn config(
        &self,
        candidate: SocketAddr,
        answered: bool,
        dialer: &TransportDialer,
    ) -> TuicConfig {
        let settings = &self.inner.settings;
        let mut config = TuicConfig::new(
            candidate,
            self.inner.tls.clone(),
            settings.uuid.into_bytes(),
            String::new(),
        );
        config.password = settings.password.clone();
        config.unnamed = Arc::clone(&self.inner.unnamed);
        config.limits = self.inner.limits;
        config.carrier = self.inner.carrier.clone();
        config.quic = self.inner.quic.clone();
        config.udp_relay = match settings.udp_relay_mode {
            xray_config::TuicUdpRelayMode::Native => TuicUdpRelayMode::Native,
            xray_config::TuicUdpRelayMode::Quic => TuicUdpRelayMode::Quic,
        };
        config.zero_rtt = settings.zero_rtt && answered;
        config.heartbeat = Duration::from_secs(u64::from(settings.heartbeat_secs));
        config.network_changes = Some(dialer.network_changes().clone());
        config.realm = self
            .inner
            .carrier
            .realm
            .as_ref()
            .map(|_| dialer.realm_env());
        config.relay = self
            .inner
            .carrier
            .relay
            .as_ref()
            .map(|_| dialer.relay_env());
        config
    }

    pub(crate) async fn open_tcp(
        &self,
        target: &Target,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError> {
        let (stream, request) = self
            .client(resolver, dialer)
            .await?
            .open_tcp(target)
            .await?;
        // The request leaves with the first payload, in one write.
        Ok(Box::new(FirstPayloadDeadline::new(
            HeldHeader::new(Box::new(stream), &request),
            TUIC_FIRST_PAYLOAD_WAIT,
            flush_header_alone,
        )))
    }

    pub(crate) async fn open_udp(
        &self,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<TuicUdpSession, CoreError> {
        Ok(self.client(resolver, dialer).await?.open_udp()?)
    }
}

/// The QUIC settings of `finalmask.quicParams`, as a Hysteria outbound reads
/// them, under `settings.congestion`. TUIC's handshake is not shaped, and the
/// idle timeout outlasts the heartbeats that hold an open flow's connection.
fn tuic_quic_config(
    params: Option<&QuicParamsSettings>,
    windows: HysteriaWindows,
    settings: &xray_config::TuicOutboundSettings,
) -> Result<H3QuicConfig, CoreError> {
    let (mut quic, _) = super::hysteria::hysteria_quic_config(params, windows)?;
    // That one offers from the start what a configuration lets a window grow
    // to. Without a word there they grow here on their own.
    if params.is_some_and(|params| params.max_stream_receive_window != 0) {
        quic.max_stream_receive_window = Some(quic.initial_stream_receive_window);
    }
    if params.is_some_and(|params| params.max_connection_receive_window != 0) {
        quic.max_connection_receive_window = Some(quic.initial_connection_receive_window);
    }
    quic.chrome_parrot = false;
    quic.congestion = match settings.congestion {
        xray_config::TuicCongestion::Bbr => H3Congestion::BbrStandard,
        xray_config::TuicCongestion::Cubic => H3Congestion::Cubic,
        xray_config::TuicCongestion::NewReno => H3Congestion::Reno,
    };
    if params.is_none_or(|params| params.max_idle_timeout_secs == 0) {
        let heartbeats = 3 * Duration::from_secs(u64::from(settings.heartbeat_secs));
        quic.max_idle_timeout = quic.max_idle_timeout.max(heartbeats);
    }
    quic.diagnostics()
        .map_err(|_| CoreError::UnsupportedOutboundNetwork)?;
    Ok(quic)
}

#[cfg(test)]
mod tests;
