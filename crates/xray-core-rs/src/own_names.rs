//! The names the core dials itself, asked straight out of the device.
//!
//! With `dns.dialTag` an outbound's server, and a site a freedom outbound
//! reaches, are looked up at the servers of one DNS outbound: its
//! `rewriteAddress`, and its `rewriteFallbacks` when that one refuses, fails
//! or keeps silent. The questions leave as every other socket of the core
//! does, past the tunnel, and no rule routes them. The host's resolver is
//! asked for nothing: behind a tunnel of this core it would answer with the
//! tunnel's own addresses.
//!
//! `dns.servers` are then left to the rules by address and to the DNS
//! outbounds' own answers. Their questions may go through an outbound, whose
//! server's name is asked here, so neither waits for the other.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use xray_config::{CoreConfig, OutboundSettings};
use xray_routing::{Network as RoutingNetwork, Target, TargetAddr};
use xray_transport::{
    CachingDnsResolver, ConfiguredDnsResolver, DnsQueryMetadata, DnsQueryTransport,
    DnsQueryTransportKind, DnsResolver, NameServer, SystemRouteDnsResolver, TransportDialer,
};

use crate::dns_admission::DnsAdmission;
use crate::dns_outbound_runtime::DnsDirectExecutor;
use crate::outbound::DnsOutbound;
use crate::policy::effective_policy_for_level;
use crate::CoreError;

/// How many lookups wait behind each one that runs. Every member of a group
/// with a name of its own is looked up as the group is asked who answers.
const WAITERS_PER_LOOKUP: usize = 32;

/// Who is asked for the names the core dials.
pub(crate) struct OwnNames {
    /// Answers them, kept for as long as the servers say and until the
    /// network changes. It does not read `dns.hosts`.
    pub(crate) resolver: Arc<dyn DnsResolver>,
    /// What it asks with. The DNS outbounds of the core ask with the same
    /// sockets and connections, so they stay one budget.
    pub(crate) executor: DnsDirectExecutor,
}

impl OwnNames {
    /// The resolver `dns.dialTag` names, if the configuration has one.
    /// `executor` makes what it asks with.
    pub(crate) fn from_config(
        config: &CoreConfig,
        dialer: &TransportDialer,
        lookups: usize,
        executor: impl FnOnce() -> DnsDirectExecutor,
    ) -> Result<Option<Self>, CoreError> {
        let Some(tag) = config.dns.dial_tag.as_deref() else {
            return Ok(None);
        };
        // The parser refuses what is refused here; a configuration made in
        // code comes past it.
        let configured = config
            .outbounds
            .iter()
            .find(|outbound| outbound.tag.as_deref() == Some(tag))
            .ok_or(CoreError::InvalidDnsDialTag)?;
        let OutboundSettings::Dns(settings) = &configured.settings else {
            return Err(CoreError::InvalidDnsDialTag);
        };
        let (Some(xray_config::TargetAddr::Ip(address)), port @ 1..) =
            (&settings.rewrite_address, settings.rewrite_port)
        else {
            return Err(CoreError::InvalidDnsDialTag);
        };
        let first = SocketAddr::new(*address, port);
        let idle = effective_policy_for_level(config, Some(settings.user_level)).conn_idle;
        let outbound = DnsOutbound::new_with_stream(settings.clone(), &configured.stream, idle)?;
        let executor = executor();
        let transport = Arc::new(Servers {
            outbound,
            executor: executor.clone(),
            lookups: DnsAdmission::new(lookups, WAITERS_PER_LOOKUP),
        });
        let asking = ConfiguredDnsResolver::new(
            xray_routing::DomainHostIndex::default(),
            vec![NameServer::Socket(first)],
            Arc::new(crate::FailClosedDnsResolver),
        )
        .with_query_transport(transport);
        let kept = CachingDnsResolver::new(Arc::new(asking))
            .following_network_changes(dialer.network_changes());
        // Ahead of the cache, so that an answer belongs to the address
        // families the network had when it was given.
        let resolver = SystemRouteDnsResolver::new(Arc::new(kept), dialer.route_probe());
        Ok(Some(Self {
            resolver: Arc::new(resolver),
            executor,
        }))
    }
}

/// The servers of one DNS outbound, whoever a question is addressed to.
struct Servers {
    outbound: DnsOutbound,
    executor: DnsDirectExecutor,
    lookups: DnsAdmission,
}

#[async_trait]
impl DnsQueryTransport for Servers {
    async fn exchange(
        &self,
        server: &NameServer,
        transport: DnsQueryTransportKind,
        _: DnsQueryMetadata<'_>,
        query: &[u8],
    ) -> io::Result<Vec<u8>> {
        let NameServer::Socket(server) = server else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the resolver of the core's own names has an address",
            ));
        };
        let network = match transport {
            DnsQueryTransportKind::Tcp => RoutingNetwork::Tcp,
            _ => RoutingNetwork::Udp,
        };
        let target = Target::new(TargetAddr::Ip(server.ip()), server.port(), network);
        let _place = self.lookups.reserve().await?;
        self.executor
            .exchange_stateless(&self.outbound, &target, query)
            .await
    }
}
