//! What the programs of the system send through its tunnel, handed to the
//! outbounds without a proxy's handshake in between.

use super::*;
use ghostlane_tunnel::{Arrivals, Tunnel};
use xray_routing::Network;

fn target(address: SocketAddr, network: Network) -> Target {
    Target::new(TargetAddr::Ip(address.ip()), address.port(), network)
}

/// Serves what comes through the tunnel until the shutdown, or until its
/// interface is gone.
pub(crate) async fn serve(
    tunnel: Tunnel,
    mut arrivals: Arrivals,
    context: ListenerContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut connections = JoinSet::new();
    let mut flows = HashMap::new();
    let mut flow_tasks = JoinSet::new();
    let mut activity_sequence = 0;
    let budgets = SocksUdpBudgets {
        // One tunnel has the flows of every program.
        flows_per_association: SOCKS_UDP_MAX_FLOWS_GLOBAL,
        ..SocksUdpBudgets::default()
    };
    // Its packets are read in a task of their own, which has nothing else to
    // look at between two of them.
    let mut packets = JoinSet::new();
    let running = tunnel.clone();
    packets.spawn(async move { running.run().await });
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            ended = packets.join_next() => {
                if let Some(Ok(Err(error))) = ended {
                    context.logger.error(|| format!("the tunnel's interface: {error}"));
                }
                break;
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            Some(joined) = flow_tasks.join_next_with_id(), if !flow_tasks.is_empty() => match joined {
                Ok((id, key)) => remove_socks_udp_flow_by_task_id(&mut flows, id, Some(&key)),
                Err(error) => remove_socks_udp_flow_by_task_id(&mut flows, error.id(), None),
            },
            Some(stream) = arrivals.streams.recv() => {
                let target = target(stream.local_addr(), Network::Tcp);
                let ctx = context.clone();
                connections.spawn(serve_connection(handle_socks_connect::<false>(
                    stream.into(),
                    target,
                    None,
                    ctx.inbound_tag,
                    ctx.config,
                    ctx.router,
                    ctx.dns,
                    ctx.dialer,
                    ctx.sniffing,
                    ctx.policy,
                    ctx.logger,
                    ctx.registry,
                )));
            }
            Some(datagram) = arrivals.datagrams.recv() => {
                if datagram.payload.is_empty() || datagram.destination.port() == 0 {
                    continue;
                }
                let key = (datagram.source, target(datagram.destination, Network::Udp));
                dispatch_socks_udp_datagram(
                    &mut flows,
                    &mut flow_tasks,
                    &mut activity_sequence,
                    &budgets,
                    &context.logger,
                    &shutdown,
                    key,
                    datagram.payload,
                    || SocksUdpFlowContext {
                        reply: UdpReply::Tunnel {
                            tunnel: tunnel.clone(),
                            destination: datagram.destination,
                        },
                        client_addr: datagram.source,
                        local_addr: Some(datagram.destination),
                        user: None,
                        inbound_tag: context.inbound_tag.clone(),
                        config: Arc::clone(&context.config),
                        outbound_router: Arc::clone(&context.router),
                        dns_resolvers: context.dns.clone(),
                        transport_dialer: Arc::clone(&context.dialer),
                        sniffing: context.sniffing.clone(),
                        runtime_logger: context.logger.clone(),
                        connection_registry: Arc::clone(&context.registry),
                    },
                );
            }
        }
    }
    connections.abort_all();
    flow_tasks.abort_all();
    while connections.join_next().await.is_some() {}
    while flow_tasks.join_next().await.is_some() {}
    // Last, so that the ends of the connections still get through.
    packets.abort_all();
    while packets.join_next().await.is_some() {}
}
