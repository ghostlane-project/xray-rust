//! The DNS outbound's `forward` rule: one query, unchanged, to the rule's
//! server through the outbound the rule names, as a flow of its own.
//!
//! The query is dispatched as Xray-core's DNS sends a query to a tagged
//! server: a new flow to the server's address through the outbound, not a
//! dialer chain under the DNS outbound. So any outbound that carries a flow
//! will do, REALITY included.
//!
//! Resources: one flow per query, opened here and closed when the answer is
//! read, the deadline passes or the caller drops the future. Nothing is
//! spawned and nothing is queued; the caller holds one DNS operation permit
//! for the whole exchange, so the flows open at once never exceed the DNS
//! runtime's operation limit. Each holds at most one answer (64 KiB).

use std::io;
use std::net::SocketAddr;

use tokio::io::AsyncWriteExt;
use tokio::time::{timeout_at, Instant};
use xray_config::{DnsForwardTarget, RoutingRuleTarget};
use xray_proxy::vless::{
    encode_udp_packet, encode_xudp_new_packet, read_udp_packet, read_xudp_packet,
};
use xray_routing::{Network as RoutingNetwork, Target, TargetAddr};

use crate::dns::{
    direct_dns_response_matches_query, exchange_correlated_dns_tcp_message, exchange_freedom_udp,
    exchange_masked_freedom_udp, open_routed_freedom_dns_tcp_stream,
};
use crate::dns_outbound::parse_dns_query_prefix;
use crate::dns_outbound_runtime::DnsDirectExecutor;
use crate::outbound::{
    open_tcp_stream_with_resolver_and_dialer, open_vless_udp_stream_with_resolver_and_dialer,
    FlowSite, FreedomOutbound, GroupPath, OutboundNode, OutboundNodeId, OutboundNodeKind,
    TcpOutbound, UdpOutbound, VlessUdpFraming,
};
use crate::OutboundRouter;

/// TC in the second byte of the flags.
const DNS_FLAG_TC_BYTE: u8 = 0x02;

/// Datagrams on a forwarded flow that are not the answer, before the flow
/// is given up. The flow is the query's own, so there should be none.
const MAX_UNRELATED_ANSWERS: usize = 8;

/// Sends `query` to the forward rule's server through its outbound and
/// returns the answer, unchanged.
///
/// Over UDP when `prefer_udp` and the outbound carries UDP; over TCP when it
/// does not, when the client itself asked over TCP, or when the UDP answer is
/// truncated. Everything ends by `deadline`: past it the exchange fails,
/// except that a truncated UDP answer whose TCP retry did not finish in time
/// is returned as it is, for the client to retry.
pub(crate) async fn exchange(
    router: &OutboundRouter,
    executor: &DnsDirectExecutor,
    forward: &DnsForwardTarget,
    query: &[u8],
    prefer_udp: bool,
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let node = carrier_node(router, &forward.through, query)?;
    let server = not_ours(executor, SocketAddr::new(forward.address, forward.port))?;

    let udp = prefer_udp
        .then(|| router.factory().cached_udp_outbound(node).ok())
        .flatten()
        // Nor does a chain carry UDP whose hop takes no datagrams.
        .filter(|udp| udp.check_datagram_hops(Some(&udp_target(server))).is_ok());
    let Some(udp) = udp else {
        return timeout_at(
            deadline,
            exchange_tcp(router, node, server, query, executor),
        )
        .await
        .map_err(|_| timed_out())?;
    };
    let answer = timeout_at(deadline, exchange_udp(udp, server, query, executor))
        .await
        .map_err(|_| timed_out())??;
    if !is_truncated(&answer) {
        return Ok(answer);
    }
    match timeout_at(
        deadline,
        exchange_tcp(router, node, server, query, executor),
    )
    .await
    {
        Ok(Ok(full)) => Ok(full),
        Ok(Err(_)) | Err(_) => Ok(answer),
    }
}

/// The outbound a forward rule names, or the one its balancer picks for the
/// name `query` asks for, if it carries flows. The parser refuses an outbound
/// that does not; a balancer may pick one, such as a blackhole.
fn carrier_node(
    router: &OutboundRouter,
    through: &RoutingRuleTarget,
    query: &[u8],
) -> io::Result<OutboundNodeId> {
    let asked = match through {
        RoutingRuleTarget::Outbound(_) => None,
        RoutingRuleTarget::Balancer(_) => parse_dns_query_prefix(query).ok(),
    };
    let site = FlowSite {
        domain: asked.as_ref().map(|query| query.domain()),
        ip: None,
    };
    let node = router
        .node_by(through, site, &mut GroupPath::default())
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "dns forward outbound was not found",
            )
        })?;
    let graph = router.graph();
    match graph.node(node).map(OutboundNode::kind) {
        Some(
            OutboundNodeKind::Dns
            | OutboundNodeKind::Blackhole
            | OutboundNodeKind::Loopback
            | OutboundNodeKind::Selector,
        )
        | None => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "dns forward outbound does not carry flows",
        )),
        Some(_) => Ok(node),
    }
}

fn udp_target(server: SocketAddr) -> Target {
    Target::new(
        TargetAddr::Ip(server.ip()),
        server.port(),
        RoutingNetwork::Udp,
    )
}

/// Where a direct outbound sends a query meant for `server`: its `redirect`
/// moves it as it moves every other flow of that outbound.
async fn moved_by(
    freedom: &FreedomOutbound,
    server: SocketAddr,
    network: RoutingNetwork,
    executor: &DnsDirectExecutor,
) -> io::Result<SocketAddr> {
    let target = Target::new(TargetAddr::Ip(server.ip()), server.port(), network);
    let Some(moved) = freedom.redirect(&target) else {
        return Ok(server);
    };
    let server = match &moved.addr {
        TargetAddr::Ip(ip) => SocketAddr::new(*ip, moved.port),
        TargetAddr::Domain(name) => {
            let resolver = executor.bootstrap();
            let resolved = resolver.resolve_all(name, moved.port).await;
            let resolved = resolved.map_err(io::Error::other)?;
            resolved.socket_addrs().first().copied().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "a redirect's name has no address")
            })?
        }
    };
    not_ours(executor, server)
}

/// `server`, unless the core itself listens there.
fn not_ours(executor: &DnsDirectExecutor, server: SocketAddr) -> io::Result<SocketAddr> {
    if executor.refuses_server(server) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "dns forward server is a runtime-local address",
        ));
    }
    Ok(server)
}

fn is_truncated(answer: &[u8]) -> bool {
    answer
        .get(2)
        .is_some_and(|flags| flags & DNS_FLAG_TC_BYTE != 0)
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "dns forward timed out")
}

async fn exchange_udp(
    outbound: UdpOutbound,
    server: SocketAddr,
    query: &[u8],
    executor: &DnsDirectExecutor,
) -> io::Result<Vec<u8>> {
    let target = udp_target(server);
    // A chain's outbound opens through its hops.
    let (outbound, chained) = outbound
        .into_flow(&target, executor.bootstrap(), executor.dialer(), None)
        .await
        .map_err(io::Error::other)?;
    let dialer = chained.as_ref().unwrap_or(executor.dialer());
    match outbound {
        UdpOutbound::Freedom(freedom) => {
            let server = moved_by(&freedom, server, RoutingNetwork::Udp, executor).await?;
            // Direct DNS and dns.servers share this budget of UDP sockets.
            let _udp_exchange_permit = executor.reserve_udp_exchange().await?;
            let dialer = freedom.dialer(dialer);
            if freedom.has_udp_masks() {
                return exchange_masked_freedom_udp(&freedom, server, query, &dialer).await;
            }
            exchange_freedom_udp(server, query, dialer.socket_protector(), false).await
        }
        UdpOutbound::Vless(outbound) if !outbound.udp_uses_mux(&target) => {
            let (mut stream, framing) = open_vless_udp_stream_with_resolver_and_dialer(
                &outbound,
                &target,
                executor.bootstrap(),
                dialer,
            )
            .await
            .map_err(io::Error::other)?;
            let frame = match framing {
                VlessUdpFraming::LengthPrefixed => {
                    encode_udp_packet(query).map_err(io::Error::other)?
                }
                VlessUdpFraming::Xudp => {
                    encode_xudp_new_packet(&target, query, [0; 8]).map_err(io::Error::other)?
                }
            };
            stream.write_all(&frame).await?;
            stream.flush().await?;
            for _ in 0..=MAX_UNRELATED_ANSWERS {
                let answer = match framing {
                    VlessUdpFraming::LengthPrefixed => read_udp_packet(&mut stream).await?,
                    VlessUdpFraming::Xudp => read_xudp_packet(&mut stream).await?.payload,
                };
                if direct_dns_response_matches_query(query, &answer) {
                    return Ok(answer.to_vec());
                }
            }
            Err(unrelated_answers())
        }
        // Connection-oriented outbounds, and VLESS flows its Mux pool owns.
        outbound => {
            let session = Box::pin(crate::outbound::datagram::open(
                &outbound,
                &target,
                executor.bootstrap(),
                executor.bootstrap(),
                dialer,
                [0; 8],
            ))
            .await
            .map_err(io::Error::other)?;
            session
                .send(&target, query)
                .await
                .map_err(io::Error::other)?;
            for _ in 0..=MAX_UNRELATED_ANSWERS {
                let datagram = session.recv().await.map_err(io::Error::other)?;
                if direct_dns_response_matches_query(query, &datagram.payload) {
                    return Ok(datagram.payload);
                }
            }
            Err(unrelated_answers())
        }
    }
}

async fn exchange_tcp(
    router: &OutboundRouter,
    node: OutboundNodeId,
    server: SocketAddr,
    query: &[u8],
    executor: &DnsDirectExecutor,
) -> io::Result<Vec<u8>> {
    let outbound = router
        .factory()
        .cached_tcp_outbound(node)
        .map_err(io::Error::other)?;
    let target = Target::new(
        TargetAddr::Ip(server.ip()),
        server.port(),
        RoutingNetwork::Tcp,
    );
    let mut stream = match &outbound {
        TcpOutbound::Freedom(freedom) => {
            let server = moved_by(freedom, server, RoutingNetwork::Tcp, executor).await?;
            let target = Target::new(
                TargetAddr::Ip(server.ip()),
                server.port(),
                RoutingNetwork::Tcp,
            );
            open_routed_freedom_dns_tcp_stream(
                &outbound.freedom_dialer(executor.dialer()),
                &target,
                &[server],
                outbound.freedom_happy_eyeballs(),
            )
            .await?
        }
        _ => open_tcp_stream_with_resolver_and_dialer(
            &outbound,
            &target,
            executor.bootstrap(),
            executor.dialer(),
        )
        .await
        .map_err(io::Error::other)?,
    };
    exchange_correlated_dns_tcp_message(&mut stream, query).await
}

fn unrelated_answers() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "too many unrelated answers on a dns forward flow",
    )
}
