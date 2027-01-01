//! What the programs of the system send through its tunnel, handed to the
//! outbounds without a proxy's handshake in between.

use super::*;
use crate::{TunAdmissionPolicy, TunFlow};
use ghostlane_tunnel::{Arrivals, Stream, Tunnel};
use xray_proxy::inbound::ProgramSide;
use xray_routing::Network;
use xray_transport::{memory_class, MemoryClass};

/// How much of the programs' traffic there is at once.
struct Bounds {
    /// Connections that are being opened. The next ones wait.
    opening: usize,
    /// Flows of datagrams. A new one ends the one that was silent longest.
    flows: usize,
}

impl Bounds {
    fn of(class: MemoryClass) -> Self {
        match class {
            MemoryClass::Constrained => Self {
                opening: 64,
                flows: 512,
            },
            MemoryClass::Standard => Self {
                opening: 512,
                flows: SOCKS_UDP_MAX_FLOWS_GLOBAL,
            },
        }
    }
}

fn target(address: SocketAddr, network: Network) -> Target {
    Target::new(TargetAddr::Ip(address.ip()), address.port(), network)
}

impl ListenerContext {
    /// Where the program of a flow stands, for a rule that goes by it. The
    /// packets of a tunnel say so themselves.
    fn program_at(&self, addr: SocketAddr, far: SocketAddr, udp: bool) -> Option<InboundUser> {
        let asked = self.router.sniffed_routing().process;
        let far = Some(far);
        asked.then(|| InboundUser::nobody().with_program_side(ProgramSide { udp, addr, far }))
    }
}

/// Whom the host is asked about before a flow is carried.
#[derive(Clone)]
struct Asked {
    policy: TunAdmissionPolicy,
    flows: u64,
}

impl Asked {
    /// The question about the next flow.
    fn about(
        &mut self,
        network: Network,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Admission {
        self.flows += 1;
        let flow = TunFlow {
            id: self.flows,
            protocol: if network == Network::Tcp { 6 } else { 17 },
            source,
            destination,
        };
        Box::new((self.policy.clone(), flow))
    }
}

/// Serves the tunnels that are sent, one at a time and the newest, until the
/// shutdown. With a policy the host says of each flow whether it is carried.
pub(crate) async fn serve(
    mut tunnels: mpsc::UnboundedReceiver<(Tunnel, Arrivals)>,
    context: ListenerContext,
    policy: Option<TunAdmissionPolicy>,
    mut shutdown: watch::Receiver<bool>,
) {
    let asked = policy.map(|policy| Asked { policy, flows: 0 });
    let mut newer = None;
    loop {
        let sent = match newer.take() {
            Some(sent) => Some(sent),
            None => tokio::select! {
                _ = shutdown.wait_for(|stop| *stop) => None,
                sent = tunnels.recv() => sent,
            },
        };
        let Some((tunnel, arrivals)) = sent else {
            return;
        };
        tokio::select! {
            () = serve_one(tunnel, arrivals, context.clone(), asked.clone(), shutdown.clone()) => {}
            Some(sent) = tunnels.recv() => newer = Some(sent),
        }
    }
}

/// Serves what comes through the tunnel until the shutdown, or until its
/// interface is gone.
async fn serve_one(
    tunnel: Tunnel,
    mut arrivals: Arrivals,
    context: ListenerContext,
    mut asked: Option<Asked>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut connections = JoinSet::new();
    let mut flows = HashMap::new();
    let mut flow_tasks = JoinSet::new();
    let mut activity_sequence = 0;
    let bounds = Bounds::of(memory_class());
    let opening = Arc::new(Semaphore::new(bounds.opening));
    let budgets = SocksUdpBudgets {
        // One tunnel has the flows of every program.
        flows_per_association: bounds.flows,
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
                    context.logger.info(|| format!("the tunnel's interface is gone: {error}"));
                }
                break;
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            Some(joined) = flow_tasks.join_next_with_id(), if !flow_tasks.is_empty() => match joined {
                Ok((id, key)) => remove_socks_udp_flow_by_task_id(&mut flows, id, Some(&key)),
                Err(error) => remove_socks_udp_flow_by_task_id(&mut flows, error.id(), None),
            },
            Some(stream) = arrivals.streams.recv() => {
                let (from, to) = (stream.peer_addr(), stream.local_addr());
                let user = context.program_at(from, to, false);
                let ctx = context.clone();
                let places = Arc::clone(&opening);
                let carry = move |stream: Stream| {
                    let gone = stream.gone();
                    let opened = async move {
                        // Given back once the connection is open.
                        let _place = places.acquire_owned().await.ok()?;
                        handle_socks_connect::<false>(
                            stream.into(),
                            target(to, Network::Tcp),
                            user,
                            ctx.inbound_tag,
                            ctx.config,
                            ctx.router,
                            ctx.dns,
                            ctx.dialer,
                            ctx.sniffing,
                            ctx.policy,
                            ctx.logger,
                            ctx.registry,
                        )
                        .await
                    };
                    serve_connection(async move {
                        tokio::select! {
                            biased;
                            established = opened => established,
                            // Its program does not wait for it any more.
                            () = gone => None,
                        }
                    })
                };
                match &mut asked {
                    None => connections.spawn(carry(stream)),
                    Some(asked) => {
                        let admission = asked.about(Network::Tcp, from, to);
                        let shutdown = shutdown.clone();
                        connections.spawn(async move {
                            if admission.0.admit(admission.1, shutdown).await {
                                Box::pin(carry(stream)).await;
                            } else {
                                stream.refuse();
                            }
                        })
                    }
                };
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
                        admission: asked.as_mut().map(|asked| {
                            asked.about(Network::Udp, datagram.source, datagram.destination)
                        }),
                        client_addr: datagram.source,
                        local_addr: Some(datagram.destination),
                        user: context.program_at(datagram.source, datagram.destination, true),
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

#[cfg(test)]
mod tests {
    use super::*;
    use ghostlane_tunnel::{device, Options};
    use std::sync::Mutex;

    /// Says of every port but one that a program outside has it.
    #[derive(Debug, Default)]
    struct Owners(Mutex<Vec<(bool, SocketAddr, Option<SocketAddr>)>>);

    impl crate::process_lookup::ProcessFinder for Owners {
        fn find(
            &self,
            udp: bool,
            local: SocketAddr,
            far: Option<SocketAddr>,
        ) -> Option<xray_config::ProcessImage> {
            self.0.lock().unwrap().push((udp, local, far));
            (local.port() != 5000).then(|| xray_config::ProcessImage {
                pid: 1,
                path: "/opt/outside/app".into(),
                packages: Vec::new(),
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_rule_that_goes_by_the_program_knows_it_by_its_address() {
        let config = r#"{"inbounds": [{"tag": "in", "protocol": "tun"}],
            "outbounds": [{"tag": "line", "protocol": "blackhole"}, {"tag": "direct", "protocol": "blackhole"}],
            "routing": {"rules": [{"type": "field", "process": ["/opt/outside/"], "outboundTag": "direct"}]}}"#;
        let core = crate::Core::new(xray_config::parse_xray_json(config).unwrap().config).unwrap();
        let config = Arc::clone(&core.config);
        let owners = Arc::new(Owners::default());
        let router = OutboundRouter::new(Arc::clone(&config)).with_process_finder(owners.clone());
        let registry = Arc::new(ConnectionRegistry::new());
        let context = ListenerContext {
            inbound_tag: Some("in".into()),
            dns: core.runtime_dns_resolvers(&core.config, &core.outbound_router, false),
            config,
            router: Arc::new(router),
            dialer: Arc::new(TransportDialer::system().unwrap()),
            sniffing: None,
            policy: EffectivePolicy::default(),
            logger: RuntimeLogger::disabled(),
            registry: Arc::clone(&registry),
        };
        let (above, below) = device::memory::pair(true);
        let (system, _answers) = Tunnel::new(Box::new(above), &Options::new(1500));
        let running = system.clone();
        tokio::spawn(async move { running.run().await });
        let (tunnels, sent) = mpsc::unbounded_channel();
        assert!(tunnels
            .send(Tunnel::new(Box::new(below), &Options::new(1500)))
            .is_ok());
        let (_stop, shutdown) = watch::channel(false);
        tokio::spawn(serve(sent, context, None, shutdown));

        let program = |port| SocketAddr::from(([10, 0, 0, 2], port));
        let to = SocketAddr::from(([203, 0, 113, 7], 443));
        for port in [5000, 5001] {
            system.send_datagram(program(port), to, b"hello").unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stream = system.connect(program(0).ip(), to).await.unwrap();
        let from = stream.local_addr();
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(stream);
        tokio::time::sleep(Duration::from_secs(5)).await;
        let asked = owners.0.lock().unwrap().clone();
        for (udp, source) in [(true, program(5000)), (true, program(5001)), (false, from)] {
            // The packets say the far end too.
            let one = (udp, source, Some(to));
            assert!(asked.contains(&one), "{one:?} is not in {asked:?}");
        }
        let used = registry.accounting_snapshot().outbounds;
        let of = |tag: &str| {
            let mut used = used
                .iter()
                .filter(|one| one.outbound_tag.as_deref() == Some(tag));
            used.next().map_or(0, |one| one.opened_connections)
        };
        assert_eq!((of("line"), of("direct")), (1, 2), "{used:?}");
    }
}
