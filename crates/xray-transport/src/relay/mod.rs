//! The `relay` UDP mask: the carrier's datagrams go to the server through a
//! TURN relay (RFC 8656), so the network the client is on sees only the
//! relay's address.
//!
//! The client allocates on the relay, permits the server's address and binds
//! a channel to it. Every QUIC datagram then travels as ChannelData, over UDP
//! or over TCP, and the server sees ordinary datagrams from the relay. The
//! server changes nothing.
//!
//! The relay's addresses and credentials are either given ([`RelaySource::
//! Static`]) or asked from a service for a room ([`RelaySource::Service`])
//! through the provider the program installs with
//! [`set_relay_pass_provider`].
mod allocation;
mod codec;
mod socket;

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use tokio::{sync::mpsc, time::Instant};
use zeroize::Zeroizing;

use crate::{ConfiguredDnsResolver, DnsQueryStrategy, DnsResolver, NameServer, SocketProtector};

pub use socket::RelayClient;

/// What ChannelData adds to every datagram.
pub(crate) const CHANNEL_OVERHEAD: usize = codec::CHANNEL_HEADER;

/// The longest a relay takes to be ready: every server tried, the pass
/// included. Carriers add it to their dial deadlines.
pub const ESTABLISH_BUDGET: Duration = Duration::from_secs(12);
/// How long the UDP servers have alone, from the first one's address on,
/// before the TCP ones join them.
const TCP_DELAY: Duration = Duration::from_millis(1500);
/// How long the TCP servers wait for a UDP server's address.
const LOOKUP_DELAY: Duration = Duration::from_secs(6);
/// TURN's port when a URL names none.
const DEFAULT_PORT: u16 = 3478;

/// Where the relay's addresses and credentials come from.
#[derive(Clone, PartialEq, Eq)]
pub enum RelaySource {
    /// `turn:` URLs and their long-term credential.
    Static {
        servers: Vec<String>,
        username: Zeroizing<String>,
        password: Zeroizing<String>,
    },
    /// A guest's pass of a meeting service, for a room of it.
    Service {
        name: String,
        room: Zeroizing<String>,
    },
}

/// The `relay` mask's settings.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayConfig {
    pub source: RelaySource,
    /// Asked for the names on the way to the relay in place of the dial's
    /// resolver, which inside a tunnel may be the tunnel's own: the relay
    /// would then wait for the tunnel it is for.
    pub resolvers: Vec<SocketAddr>,
}

impl fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.source {
            RelaySource::Static { servers, .. } => f
                .debug_struct("RelayConfig")
                .field("servers", &servers.len())
                .finish_non_exhaustive(),
            RelaySource::Service { name, .. } => f
                .debug_struct("RelayConfig")
                .field("service", name)
                .finish_non_exhaustive(),
        }
    }
}

/// The addresses and the credential one client uses.
#[derive(Clone)]
pub struct RelayPass {
    /// `turn:host[:port][?transport=udp|tcp]` URLs.
    pub servers: Vec<String>,
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
}

impl fmt::Debug for RelayPass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayPass")
            .field("servers", &self.servers.len())
            .finish_non_exhaustive()
    }
}

/// Why a provider gave no pass, in words that hold no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RelayPassError(pub &'static str);

/// Gets passes from meeting services.
#[async_trait]
pub trait RelayPassProvider: Send + Sync {
    /// A pass of `service` for `room`, which may be one handed out before.
    /// `env` is the dial's: the service is asked through its socket
    /// protection and resolver, so that under a VPN the request does not
    /// enter the tunnel it is for.
    async fn pass(
        &self,
        service: &str,
        room: &str,
        env: &RelayEnv,
    ) -> Result<RelayPass, RelayPassError>;

    /// The relay refused the pass: the next call asks for a new one.
    fn forget(&self, service: &str, room: &str);
}

static PROVIDER: RwLock<Option<Arc<dyn RelayPassProvider>>> = RwLock::new(None);

/// Installs the process's provider of [`RelaySource::Service`] passes.
pub fn set_relay_pass_provider(provider: Arc<dyn RelayPassProvider>) {
    *PROVIDER.write().unwrap_or_else(|e| e.into_inner()) = Some(provider);
}

fn provider() -> Option<Arc<dyn RelayPassProvider>> {
    PROVIDER.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// What a dial lends the relay: the resolver for the relay servers' names and
/// the platform's socket protection.
#[derive(Clone)]
pub struct RelayEnv {
    pub resolver: Arc<dyn DnsResolver>,
    pub protector: Option<Arc<dyn SocketProtector>>,
}

impl RelayEnv {
    /// This environment with `servers` for its resolver, when there are any.
    fn asking(&self, servers: &[SocketAddr]) -> Self {
        if servers.is_empty() {
            return self.clone();
        }
        let servers = servers.iter().copied().map(NameServer::Socket).collect();
        let hosts = xray_routing::DomainHostIndex::default();
        let resolver = ConfiguredDnsResolver::new(hosts, servers, self.resolver.clone())
            .with_parallel_query(true);
        let resolver = match &self.protector {
            Some(protector) => resolver.with_socket_protector(protector.clone()),
            None => resolver,
        };
        Self {
            resolver: Arc::new(resolver),
            protector: self.protector.clone(),
        }
    }
}

impl fmt::Debug for RelayEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayEnv")
            .field("protected", &self.protector.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    #[error("this build has no relay pass provider")]
    NoProvider,
    #[error("no relay pass: {0}")]
    Pass(RelayPassError),
    #[error("the relay has no usable turn: server")]
    NoServer,
    #[error("the TURN relay did not answer")]
    Unreachable,
    #[error("the TURN relay refused the username or password")]
    Credentials,
    #[error("the TURN relay cannot relay to an IPv6 server")]
    NoIpv6,
    #[error("the TURN relay refused the request (error {0})")]
    Refused(u16),
    #[error("protecting the relay socket failed")]
    Protection,
}

impl RelayError {
    /// How much an error says about why no server worked.
    fn weight(self) -> u8 {
        match self {
            Self::Protection => 3,
            Self::Credentials | Self::NoIpv6 | Self::Refused(_) => 2,
            _ => 1,
        }
    }
}

/// One `turn:` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Server {
    host: String,
    port: u16,
    tcp: bool,
}

/// `turn:host[:port][?transport=udp|tcp]`; `turns:`, `stun:` and anything
/// else are none.
fn parse_server(url: &str) -> Option<Server> {
    let rest = url.strip_prefix("turn:")?;
    let (address, query) = rest.split_once('?').unwrap_or((rest, ""));
    let tcp = match query {
        "" | "transport=udp" => false,
        "transport=tcp" => true,
        _ => return None,
    };
    let (host, port) = match address.strip_prefix('[') {
        Some(rest) => {
            let (host, after) = rest.split_once(']')?;
            match after {
                "" => (host, None),
                port => (host, Some(port.strip_prefix(':')?)),
            }
        }
        None => match address.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (address, None),
        },
    };
    let port = match port {
        Some(port) => port.parse().ok().filter(|&port| port != 0)?,
        None => DEFAULT_PORT,
    };
    (!host.is_empty()).then(|| Server {
        host: host.to_owned(),
        port,
        tcp,
    })
}

/// A relay towards `server`, ready to carry: the pass, then an allocation on
/// the first of its servers that completes one.
pub async fn connect(
    config: &RelayConfig,
    server: SocketAddr,
    env: &RelayEnv,
) -> Result<RelayClient, RelayError> {
    let deadline = Instant::now() + ESTABLISH_BUDGET;
    let server = crate::canonicalize_socket_addr(server);
    let env = &env.asking(&config.resolvers);
    let (pass, service) = match &config.source {
        RelaySource::Static {
            servers,
            username,
            password,
        } => (
            RelayPass {
                servers: servers.clone(),
                username: username.clone(),
                password: password.clone(),
            },
            None,
        ),
        RelaySource::Service { name, room } => {
            let provider = provider().ok_or(RelayError::NoProvider)?;
            let pass = tokio::time::timeout_at(deadline, provider.pass(name, room, env))
                .await
                .map_err(|_| RelayError::Pass(RelayPassError("the service did not answer")))?
                .map_err(RelayError::Pass)?;
            (pass, Some((provider, name, room)))
        }
    };
    let result = race(&pass, server, env, deadline).await;
    if let (Err(RelayError::Credentials), Some((provider, name, room))) = (&result, service) {
        provider.forget(name, room);
    }
    RelayClient::new(result?, server).map_err(|_| RelayError::Unreachable)
}

/// The UDP servers at once, the TCP ones [`TCP_DELAY`] after the first UDP
/// server's name has its address, or as soon as every UDP one has failed; the
/// first allocation wins. One that completes later is dropped, which releases
/// it.
async fn race(
    pass: &RelayPass,
    peer: SocketAddr,
    env: &RelayEnv,
    deadline: Instant,
) -> Result<allocation::Allocation, RelayError> {
    let servers: Vec<Server> = pass
        .servers
        .iter()
        .filter_map(|url| parse_server(url))
        .collect();
    if servers.is_empty() {
        return Err(RelayError::NoServer);
    }
    let (sender, mut results) = mpsc::unbounded_channel();
    let (found, mut addressed) = mpsc::unbounded_channel();
    let start = |tcp: bool| {
        let mut started = 0;
        for server in servers.iter().filter(|server| server.tcp == tcp) {
            let (server, env) = (server.clone(), env.clone());
            let (username, password) = (pass.username.clone(), pass.password.clone());
            let (sender, found) = (sender.clone(), found.clone());
            tokio::spawn(async move {
                let attempt = async {
                    let address = resolve(&server, &env).await?;
                    let _ = found.send(());
                    allocation::allocate(address, server.tcp, peer, username, password, &env).await
                };
                let result = tokio::time::timeout_at(deadline, attempt)
                    .await
                    .unwrap_or(Err(RelayError::Unreachable));
                let _ = sender.send(result);
            });
            started += 1;
        }
        started
    };
    let mut running = start(false);
    let mut tcp_started = false;
    let mut tcp_at = Instant::now() + LOOKUP_DELAY;
    let mut head_start = false;
    let mut error = RelayError::Unreachable;
    loop {
        if running == 0 {
            if tcp_started {
                return Err(error);
            }
            running = start(true);
            tcp_started = true;
            continue;
        }
        tokio::select! {
            result = results.recv() => match result {
                Some(Ok(allocation)) => return Ok(allocation),
                Some(Err(next)) => {
                    running -= 1;
                    if next.weight() > error.weight() {
                        error = next;
                    }
                }
                None => return Err(error),
            },
            Some(()) = addressed.recv(), if !head_start => {
                head_start = true;
                tcp_at = tcp_at.min(Instant::now() + TCP_DELAY);
            }
            () = tokio::time::sleep_until(tcp_at), if !tcp_started => {
                running += start(true);
                tcp_started = true;
            }
        }
    }
}

/// The server's address, IPv4 before IPv6.
async fn resolve(server: &Server, env: &RelayEnv) -> Result<SocketAddr, RelayError> {
    if let Ok(ip) = server.host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, server.port));
    }
    let lookup = env
        .resolver
        .resolve_all_with_strategy(&server.host, server.port, DnsQueryStrategy::UseIp)
        .await
        .map_err(|_| RelayError::Unreachable)?;
    let ips: Vec<IpAddr> = lookup.ips().collect();
    ips.iter()
        .find(|ip| ip.is_ipv4())
        .or(ips.first())
        .map(|&ip| SocketAddr::new(ip, server.port))
        .ok_or(RelayError::Unreachable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_urls() {
        let server = |host: &str, port, tcp| {
            Some(Server {
                host: host.into(),
                port,
                tcp,
            })
        };
        assert_eq!(
            parse_server("turn:relay.example.com"),
            server("relay.example.com", 3478, false)
        );
        assert_eq!(
            parse_server("turn:203.0.113.5:443?transport=tcp"),
            server("203.0.113.5", 443, true)
        );
        assert_eq!(
            parse_server("turn:[2001:db8::1]:3478?transport=udp"),
            server("2001:db8::1", 3478, false)
        );
        for url in [
            "turns:relay.example.com:443",
            "stun:relay.example.com",
            "turn:",
            "turn:host:0",
            "turn:host:x",
            "turn:host?transport=sctp",
            "relay.example.com:3478",
        ] {
            assert_eq!(parse_server(url), None, "{url}");
        }
    }
}
