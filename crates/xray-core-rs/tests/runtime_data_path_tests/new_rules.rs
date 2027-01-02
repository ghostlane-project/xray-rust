//! New routing rules while connections are open: which of them end, and which
//! way the next ones go.

use serde_json::{json, Value};

use super::*;

/// A port that says `name` to whoever connects, and then repeats what comes.
async fn says(name: &'static [u8; 4]) -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = write.write_all(name).await;
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    port
}

/// What `rules` do not take goes by the first of `ways`, each of which ends at
/// a port of this machine.
fn ruled(inbound: &Value, ways: &[(&str, u16)], rules: &[&Value]) -> CoreConfig {
    let to = |(tag, port): &(&str, u16)| {
        let redirect = format!("127.0.0.1:{port}");
        json!({"tag": tag, "protocol": "freedom", "settings": {"redirect": redirect}})
    };
    let mut outbounds: Vec<_> = ways.iter().map(to).collect();
    outbounds.push(json!({"tag": "names", "protocol": "dns"}));
    let document = json!({
        "inbounds": [inbound],
        "outbounds": outbounds,
        "dns": {"hosts": {
            "site.test": "203.0.113.7",
            "other.test": "203.0.113.8",
            "home.test": "192.168.0.7",
        }},
        "routing": {"domainStrategy": "IPOnDemand", "rules": rules},
    });
    parse_xray_json(&document.to_string()).unwrap().config
}

/// Connects to `name`, and by which way.
async fn connect(core: &Core, name: &str) -> (TcpStream, [u8; 4]) {
    let proxy = core.inbound_addr(Some("in")).unwrap();
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    socks5_connect_domain(&mut stream, name, 443).await;
    let mut way = [0; 4];
    stream.read_exact(&mut way).await.unwrap();
    (stream, way)
}

/// A person had a site go past the line by its name, and takes that back. Its
/// open connection ends with it, although some addresses still go past the
/// line, and nobody knows whether the site's is one of them. What went there
/// by its address stays, and so does the rest.
#[tokio::test]
async fn a_site_that_is_taken_back_leaves_its_old_way() {
    timeout(Duration::from_secs(10), async {
        let ways = [("line", says(b"line").await), ("past", says(b"past").await)];
        let inbound = json!({"tag": "in", "protocol": "socks", "listen": "127.0.0.1", "port": 0});
        let site = json!({"domain": ["full:site.test"], "outboundTag": "past"});
        let more = json!({"domain": ["full:more.test"], "outboundTag": "past"});
        let home = json!({"ip": ["192.168.0.0/16"], "outboundTag": "past"});
        let mut core = Core::new(ruled(&inbound, &ways, &[&site, &home])).unwrap();
        core.start().await.unwrap();
        let hold = |rules: &[&Value]| {
            let routing = ruled(&inbound, &ways, rules).routing;
            core.replace_routing_policy(routing).unwrap();
            core.close_rerouted_connections()
        };
        let (mut by_name, way) = connect(&core, "site.test").await;
        assert_eq!(way, *b"past");
        let (mut by_address, way) = connect(&core, "home.test").await;
        assert_eq!(way, *b"past");
        let (mut by_line, way) = connect(&core, "other.test").await;
        assert_eq!(way, *b"line");

        assert_eq!(hold(&[&more, &site, &home]), 0, "nothing to do with them");
        for stream in [&mut by_name, &mut by_address, &mut by_line] {
            assert_echoes(stream, b"first").await;
        }
        assert_eq!(hold(&[&more, &home]), 1, "the site is taken back");
        assert_eq!(by_name.read(&mut [0; 1]).await.unwrap_or(0), 0);
        for stream in [&mut by_address, &mut by_line] {
            assert_echoes(stream, b"second").await;
        }
        assert_eq!(connect(&core, "site.test").await.1, *b"line");
        assert_eq!(hold(&[&more]), 1, "and the addresses");
        assert_eq!(by_address.read(&mut [0; 1]).await.unwrap_or(0), 0);
        assert_echoes(&mut by_line, b"third").await;
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

/// A port that answers every datagram with `name` and what came.
async fn answers(name: &'static [u8; 4]) -> u16 {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut came = [0; 2048];
        while let Ok((len, peer)) = socket.recv_from(&mut came).await {
            let answer = [name, &came[..len]].concat();
            let _ = socket.send_to(&answer, peer).await;
        }
    });
    port
}

/// A socket of a program that sends to [`SITE`].
enum Socket<'a> {
    Socks {
        _control: TcpStream,
        relay: SocketAddr,
        socket: UdpSocket,
    },
    Packets {
        tun: &'a TunEndpoint,
        port: u16,
    },
}

const SITE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

impl<'a> Socket<'a> {
    /// The one at `port`, where the program's packets come as they are.
    async fn open(core: &'a Core, port: u16) -> Self {
        let Some(proxy) = core.inbound_addr(Some("in")) else {
            let tun = core.tun();
            return Self::Packets { tun, port };
        };
        let mut control = TcpStream::connect(proxy).await.unwrap();
        Self::Socks {
            relay: socks5_udp_associate(&mut control).await,
            _control: control,
            socket: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
        }
    }

    async fn send(&self, payload: &[u8]) {
        match self {
            Self::Socks { relay, socket, .. } => {
                let site =
                    Target::new(RoutingTargetAddr::Ip(SITE.into()), 443, RoutingNetwork::Udp);
                let request = encode_socks5_udp_datagram(&site, payload).unwrap();
                socket.send_to(&request, relay).await.unwrap();
            }
            Self::Packets { tun, port } => {
                let program = Ipv4Addr::new(10, 10, 0, 2);
                let packet = ipv4_udp_packet(program, *port, SITE, 443, payload);
                tun.push_inbound(packet.into()).await.unwrap();
            }
        }
    }

    /// Whatever comes next.
    async fn recv(&self) -> Vec<u8> {
        match self {
            Self::Socks { socket, .. } => {
                let mut answer = [0; 2048];
                let (len, _) = socket.recv_from(&mut answer).await.unwrap();
                let answer = parse_socks5_udp_datagram(&answer[..len]).unwrap();
                answer.payload.to_vec()
            }
            Self::Packets { tun, .. } => loop {
                if let Some(packet) = tun.try_poll_outbound().await.unwrap() {
                    break ipv4_udp_payload(&packet).unwrap().to_vec();
                }
                sleep(Duration::from_millis(1)).await;
            },
        }
    }

    /// The way that `payload` goes. It is sent again until it is answered, as
    /// one that comes while a flow ends is lost.
    async fn way_of(&self, payload: &[u8]) -> String {
        loop {
            self.send(payload).await;
            let wait = Duration::from_millis(200);
            while let Ok(answer) = timeout(wait, self.recv()).await {
                if let Some(way) = answer.strip_suffix(payload) {
                    return String::from_utf8(way.to_vec()).unwrap();
                }
            }
        }
    }
}

/// A program with a DNS of its own goes to an address, and says the name of
/// its site in the first packet of a QUIC connection alone. Nobody tells it
/// that the connection was closed: it sends on, and that goes by the name too.
#[tokio::test]
async fn what_is_left_of_a_closed_flow_goes_by_the_name_it_began_with() {
    let sniffing = json!({"enabled": true, "destOverride": ["quic"], "routeOnly": true});
    let port = json!({"tag": "in", "protocol": "socks", "listen": "127.0.0.1", "port": 0,
        "settings": {"udp": true}, "sniffing": sniffing});
    let packets = json!({"tag": "in", "protocol": "tun", "sniffing": sniffing});
    let site = |way: &str| json!({"domain": ["full:site.test"], "outboundTag": way});
    let other = |way: &str| json!({"domain": ["full:other.test"], "outboundTag": way});
    let asked = json!({"domain": ["full:names.test"], "outboundTag": "names"});
    let http = json!({"port": 80, "outboundTag": "line"});
    // With the last rule, a name may lead any datagram to the DNS outbound.
    for (inbound, more) in [(&port, &http), (&packets, &http), (&packets, &asked)] {
        let case = format!("{}, {more}", inbound["protocol"]);
        let scenario = async {
            let ways = [
                ("past", answers(b"past").await),
                ("line", answers(b"line").await),
                ("next", answers(b"next").await),
            ];
            let rules = |rules: &[&Value]| ruled(inbound, &ways, rules);
            let mut core = Core::new(rules(&[&site("line"), more])).unwrap();
            core.start().await.unwrap();
            let hold = |new: &[&Value]| {
                core.replace_routing_policy(rules(new).routing).unwrap();
                core.close_rerouted_connections()
            };
            // Only the two ends know what a packet with a short header is of.
            let mut count = 0;
            let mut goes_on = || {
                count += 1;
                [0x40, count, 3, 4, 5, 6, 7, 8, 9]
            };
            let socket = Socket::open(&core, 5000).await;
            let begins = quic_initial_packet_with_sni("site.test");
            assert_eq!(socket.way_of(&begins).await, "line", "{case}");
            assert_eq!(socket.way_of(&goes_on()).await, "line", "{case}");
            for way in ["next", "line", "next"] {
                assert_eq!(hold(&[&site(way), more]), 1, "{case}");
                assert_eq!(socket.way_of(&goes_on()).await, way, "{case}");
                assert_eq!(socket.way_of(&goes_on()).await, way, "{case}");
            }
            // Of this one nobody ever said where it goes.
            let silent = Socket::open(&core, 5001).await;
            assert_eq!(silent.way_of(&goes_on()).await, "past", "{case}");

            // The first socket begins another connection, to another site.
            assert_eq!(hold(&[&site("line"), &other("next"), more]), 1, "{case}");
            let begins = quic_initial_packet_with_sni("other.test");
            assert_eq!(socket.way_of(&begins).await, "next", "{case}");
            assert_eq!(hold(&[&site("next"), &other("line"), more]), 1, "{case}");
            assert_eq!(socket.way_of(&goes_on()).await, "line", "{case}");
            drop((socket, silent));
            core.stop().await.unwrap();
        };
        let scenario = timeout(Duration::from_secs(10), scenario).await;
        scenario.unwrap_or_else(|_| panic!("no answer: {case}"));
    }
}
