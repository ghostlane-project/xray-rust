//! What the programs of a system send into its tunnel goes through the core
//! like what comes to a proxy's port. A second tunnel stands for the system.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ghostlane_tunnel::device::memory;
use ghostlane_tunnel::{Arrivals, Options, Tunnel};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use xray_config::parse_xray_json;
use xray_core_rs::{Core, TunAdmissionPolicy, TunFlow};

const PROGRAM: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
const LIMIT: Duration = Duration::from_secs(20);

/// A core behind a tunnel, and the system in front of it.
struct System {
    core: Core,
    tunnels: UnboundedSender<(Tunnel, Arrivals)>,
    tunnel: Tunnel,
    answers: Arrivals,
    packets: JoinHandle<std::io::Result<()>>,
}

impl Drop for System {
    fn drop(&mut self) {
        self.packets.abort();
    }
}

/// An interface: the core's end of it is sent to `tunnels`, the system's is
/// given back.
fn interface(
    segments: bool,
    tunnels: &UnboundedSender<(Tunnel, Arrivals)>,
) -> (Tunnel, Arrivals, JoinHandle<std::io::Result<()>>) {
    let (one, other) = memory::pair(segments);
    let options = Options::new(1500);
    tunnels
        .send(Tunnel::new(Box::new(other), &options))
        .ok()
        .unwrap();
    let (tunnel, answers) = Tunnel::new(Box::new(one), &options);
    let running = tunnel.clone();
    let packets = tokio::spawn(async move { running.run().await });
    (tunnel, answers, packets)
}

async fn system(segments: bool, outbounds: &str) -> System {
    let config =
        format!(r#"{{"inbounds":[{{"tag":"tun-in","protocol":"tun"}}],"outbounds":{outbounds}}}"#);
    system_of(segments, &config).await
}

async fn system_of(segments: bool, config: &str) -> System {
    system_asked(segments, config, None).await
}

async fn system_asked(segments: bool, config: &str, asked: Option<TunAdmissionPolicy>) -> System {
    let mut core = Core::new(parse_xray_json(config).unwrap().config).unwrap();
    core.set_tun_admission(asked).unwrap();
    let tunnels = core.serve_tunnels().expect("a TUN inbound");
    let (tunnel, answers, packets) = interface(segments, &tunnels);
    core.start().await.unwrap();
    assert!(
        core.serve_tunnels().is_none(),
        "the tunnels are served already"
    );
    System {
        core,
        tunnels,
        tunnel,
        answers,
        packets,
    }
}

/// Everything goes to `port` of this machine, whatever address it is for.
fn to_this_machine(port: u16) -> String {
    format!(r#"[{{"protocol":"freedom","settings":{{"redirect":"127.0.0.1:{port}"}}}}]"#)
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| (index.wrapping_mul(31) ^ (index >> 11)) as u8)
        .collect()
}

#[tokio::test]
async fn a_connection_goes_through_the_core_and_back() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut came = Vec::new();
                stream.read_to_end(&mut came).await.unwrap();
                stream.write_all(&came).await.unwrap();
            });
        }
    });
    for segments in [false, true] {
        let system = system(segments, &to_this_machine(port)).await;
        let talk = |size: usize| {
            let tunnel = system.tunnel.clone();
            tokio::spawn(async move {
                let to = "203.0.113.7:443".parse().unwrap();
                let mut stream = tunnel.connect(PROGRAM, to).await.unwrap();
                let data = pattern(size);
                stream.write_all(&data).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut came = Vec::new();
                stream.read_to_end(&mut came).await.unwrap();
                assert!(came == data, "{size} bytes came back as {}", came.len());
            })
        };
        let talks: Vec<_> = [0, 1, 1000, 100_000, 5 << 20].map(talk).into();
        for talk in talks {
            timeout(LIMIT, talk).await.expect("in time").unwrap();
        }
    }
}

#[tokio::test]
async fn datagrams_go_through_the_core_and_back() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((size, peer)) = server.recv_from(&mut buffer).await {
            let _ = server.send_to(&buffer[..size], peer).await;
        }
    });
    let mut system = system(true, &to_this_machine(port)).await;
    let from = SocketAddr::new(PROGRAM, 5000);
    let to: SocketAddr = "203.0.113.7:53".parse().unwrap();
    for size in [1, 100, 1400, 4000] {
        let data = pattern(size);
        system.tunnel.send_datagram(from, to, &data).unwrap();
        let answer = timeout(LIMIT, system.answers.datagrams.recv())
            .await
            .expect("in time")
            .unwrap();
        // From where it was sent to, whatever the way it took.
        assert_eq!((answer.source, answer.destination), (to, from));
        assert!(answer.payload == data, "{size} bytes");
    }
}

/// Both on one port, which another test may hold for one of the two.
async fn one_port() -> (TcpListener, UdpSocket) {
    loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
            return (tcp, udp);
        }
    }
}

/// A port that says `name` to whoever connects or sends to it, and again
/// whenever more comes.
async fn says(name: &'static [u8; 3]) -> u16 {
    let (tcp, udp) = one_port().await;
    let port = tcp.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let mut more = [0; 64];
                while stream.write_all(name).await.is_ok() {
                    if !matches!(stream.read(&mut more).await, Ok(1..)) {
                        break;
                    }
                }
            });
        }
    });
    tokio::spawn(async move {
        while let Ok((_, peer)) = udp.recv_from(&mut [0; 64]).await {
            let _ = udp.send_to(name, peer).await;
        }
    });
    port
}

/// What is open goes on by the old rules until it is held to the new ones.
/// Then a connection of another way ends, and a socket's next datagram takes
/// its new way.
#[tokio::test]
async fn open_connections_are_held_to_new_rules() {
    let (one, two) = (says(b"one").await, says(b"two").await);
    let by = |way: &str| {
        let to = |tag: &str, port: u16| {
            format!(
                r#"{{"tag":"{tag}","protocol":"freedom","settings":{{"redirect":"127.0.0.1:{port}"}}}}"#
            )
        };
        let (one, two) = (to("one", one), to("two", two));
        format!(
            r#"{{"inbounds":[{{"tag":"tun-in","protocol":"tun"}}],"outbounds":[{two},{one}],
                "routing":{{"rules":[{{"port":443,"outboundTag":"{way}"}}]}}}}"#
        )
    };
    let mut system = system_of(true, &by("one")).await;
    let to = |port| SocketAddr::from(([203, 0, 113, 7], port));
    async fn heard(stream: &mut ghostlane_tunnel::Stream) -> std::io::Result<[u8; 3]> {
        let mut said = [0; 3];
        let read = stream.read_exact(&mut said);
        timeout(LIMIT, read).await.expect("in time").map(|_| said)
    }
    let mut moves = system.tunnel.connect(PROGRAM, to(443)).await.unwrap();
    let mut stays = system.tunnel.connect(PROGRAM, to(80)).await.unwrap();
    assert_eq!(heard(&mut moves).await.unwrap(), *b"one");
    assert_eq!(heard(&mut stays).await.unwrap(), *b"two");
    async fn ask(system: &mut System, to: SocketAddr) -> Option<Vec<u8>> {
        let socket = SocketAddr::new(PROGRAM, 5000);
        system.tunnel.send_datagram(socket, to, b"?").unwrap();
        let answer = timeout(Duration::from_millis(500), system.answers.datagrams.recv());
        Some(answer.await.ok()??.payload.to_vec())
    }
    assert_eq!(ask(&mut system, to(443)).await.unwrap(), b"one");

    let routing = parse_xray_json(&by("two")).unwrap().config.routing;
    system.core.replace_routing_policy(routing).unwrap();
    moves.write_all(b"?").await.unwrap();
    assert_eq!(heard(&mut moves).await.unwrap(), *b"one");
    assert_eq!(ask(&mut system, to(443)).await.unwrap(), b"one");

    assert_eq!(system.core.close_rerouted_connections(), 2);
    assert!(heard(&mut moves).await.is_err());
    stays.write_all(b"?").await.unwrap();
    assert_eq!(heard(&mut stays).await.unwrap(), *b"two");
    // As programs do, again: the first may meet the end of the old flow.
    let mut answers = Vec::new();
    while answers
        .last()
        .is_none_or(|answer: &Vec<u8>| answer != b"two")
    {
        assert!(answers.len() < 20, "{answers:?}");
        answers.extend(ask(&mut system, to(443)).await);
    }
    assert_eq!(system.core.close_rerouted_connections(), 0);
    system.core.stop().await.unwrap();
}

/// A port that answers every datagram with `name` and what came.
async fn answers(name: &'static str) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut came = [0; 2048];
        while let Ok((size, peer)) = socket.recv_from(&mut came).await {
            let answer = [name.as_bytes(), &came[..size]].concat();
            let _ = socket.send_to(&answer, peer).await;
        }
    });
    port
}

/// The way that `datagrams` of one socket go to one site. They are sent again
/// until the last is answered, as one that comes while a flow ends is lost.
async fn way_of(system: &mut System, datagrams: &[Vec<u8>]) -> String {
    let site = "203.0.113.7:443".parse().unwrap();
    let socket = SocketAddr::new(PROGRAM, 5000);
    loop {
        for datagram in datagrams {
            system.tunnel.send_datagram(socket, site, datagram).unwrap();
        }
        let wait = Duration::from_millis(200);
        while let Ok(answer) = timeout(wait, system.answers.datagrams.recv()).await {
            let answer = answer.unwrap().payload;
            if let Some(way) = answer.strip_suffix(&datagrams.last().unwrap()[..]) {
                return String::from_utf8(way.to_vec()).unwrap();
            }
        }
    }
}

/// A socket that began a QUIC connection with the name of a site sends on when
/// the host has closed it, and what it sends then does not say the name.
#[tokio::test]
async fn what_is_left_of_a_closed_flow_goes_by_the_name_it_began_with() {
    let ways = [
        ("one", answers("one").await),
        ("two", answers("two").await),
        ("out", answers("out").await),
    ];
    let by = |way: &str| {
        let to = |(tag, port): (&str, u16)| {
            format!(
                r#"{{"tag":"{tag}","protocol":"freedom","settings":{{"redirect":"127.0.0.1:{port}"}}}}"#
            )
        };
        format!(
            r#"{{"inbounds":[{{"tag":"tun-in","protocol":"tun","sniffing":{{
                    "enabled":true,"destOverride":["quic"],"routeOnly":true}}}}],
                "outbounds":[{}],
                "routing":{{"rules":[
                    {{"domain":["full:chrome-parrot.example"],"outboundTag":"{way}"}},
                    {{"network":"udp","outboundTag":"out"}}]}}}}"#,
            ways.map(to).join(",")
        )
    };
    // The name is in two datagrams.
    let begins =
        include_str!("../../../tests/fixtures/quic/xray-chrome-parrot-client-initials.hex");
    let begins = begins.lines().map(|line| {
        let bytes = (0..line.len()).step_by(2);
        let bytes = bytes.map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap());
        bytes.collect::<Vec<_>>()
    });
    let begins: Vec<_> = begins.collect();
    // A short header: whose the packet is, its two ends know.
    let goes_on = |number: u8| [vec![0x40, number, 3, 4, 5, 6, 7, 8]];
    let scenario = async {
        let mut system = system_of(true, &by("one")).await;
        assert_eq!(way_of(&mut system, &begins).await, "one");
        assert_eq!(way_of(&mut system, &goes_on(0)).await, "one");
        for (number, way) in [(1, "two"), (2, "one")] {
            let routing = parse_xray_json(&by(way)).unwrap().config.routing;
            system.core.replace_routing_policy(routing).unwrap();
            assert_eq!(system.core.close_rerouted_connections(), 1);
            assert_eq!(way_of(&mut system, &goes_on(number)).await, way);
        }
    };
    timeout(LIMIT, scenario).await.expect("in time");
}

/// The host is asked about each flow once, before anything of it leaves.
#[tokio::test]
async fn a_flow_that_the_host_refuses_goes_nowhere() {
    let (tcp, udp) = one_port().await;
    let port = tcp.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    let policy = TunAdmissionPolicy::new(
        Arc::new(move |flow: TunFlow| {
            seen.lock()
                .unwrap()
                .push((flow.protocol, flow.source, flow.destination));
            flow.destination.port() == 443
        }),
        Duration::from_secs(5),
        true,
    );
    let config = format!(
        r#"{{"inbounds":[{{"protocol":"tun"}}],"outbounds":{}}}"#,
        to_this_machine(port)
    );
    let mut system = system_asked(true, &config, Some(policy.unwrap())).await;
    let to = |port| SocketAddr::from(([203, 0, 113, 7], port));

    // The refusal may be there before the program has seen its connection open.
    let end = timeout(LIMIT, async {
        let mut refused = system.tunnel.connect(PROGRAM, to(80)).await?;
        refused.read_to_end(&mut Vec::new()).await
    });
    let end = end.await.expect("in time");
    assert!(end.is_err(), "{end:?}");
    let mut carried = system.tunnel.connect(PROGRAM, to(443)).await.unwrap();
    let (mut server, _) = timeout(LIMIT, tcp.accept())
        .await
        .expect("in time")
        .unwrap();
    server.write_all(b"carried").await.unwrap();
    let mut answer = [0; 7];
    timeout(LIMIT, carried.read_exact(&mut answer))
        .await
        .expect("in time")
        .unwrap();
    assert_eq!(&answer, b"carried");
    assert!(timeout(Duration::from_millis(50), tcp.accept())
        .await
        .is_err());

    let program = SocketAddr::new(PROGRAM, 5000);
    for number in 0..5_u8 {
        system
            .tunnel
            .send_datagram(program, to(53), &[number])
            .unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    system
        .tunnel
        .send_datagram(program, to(443), b"carried")
        .unwrap();
    let mut buffer = [0; 64];
    let (size, peer) = timeout(LIMIT, udp.recv_from(&mut buffer))
        .await
        .expect("in time")
        .unwrap();
    assert_eq!(&buffer[..size], b"carried", "a refused datagram got out");
    udp.send_to(b"back", peer).await.unwrap();
    let back = timeout(LIMIT, system.answers.datagrams.recv())
        .await
        .expect("in time")
        .unwrap();
    assert_eq!((back.source, &back.payload[..]), (to(443), &b"back"[..]));

    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 4, "{asked:?}");
    let ways: Vec<_> = asked
        .iter()
        .map(|(protocol, _, to)| (*protocol, to.port()))
        .collect();
    assert_eq!(ways, [(6, 80), (6, 443), (17, 53), (17, 443)]);
    assert_eq!((asked[2].1, asked[2].2), (program, to(53)));
    system.core.stop().await.unwrap();
}

/// A core whose host is asked about each flow of the tunnel, and that sends
/// all that is carried to `port` of this machine.
async fn asked(
    port: u16,
    limit: Duration,
    host: impl Fn(TunFlow) -> bool + Send + Sync + 'static,
) -> System {
    let policy = TunAdmissionPolicy::new(Arc::new(host), limit, false).unwrap();
    let config = format!(
        r#"{{"inbounds":[{{"protocol":"tun"}}],"outbounds":{}}}"#,
        to_this_machine(port)
    );
    system_asked(true, &config, Some(policy)).await
}

#[tokio::test]
async fn many_connections_at_once_all_wait_for_the_host() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move { stream.write_all(b"here").await });
        }
    });
    let slow = |_: TunFlow| {
        std::thread::sleep(Duration::from_millis(2));
        true
    };
    let system = asked(port, Duration::from_secs(5), slow).await;
    let mut programs = tokio::task::JoinSet::new();
    for _ in 0..300 {
        let tunnel = system.tunnel.clone();
        programs.spawn(async move {
            let to = "203.0.113.7:443".parse().unwrap();
            let mut stream = tunnel.connect(PROGRAM, to).await?;
            let mut came = Vec::new();
            stream.read_to_end(&mut came).await?;
            Ok::<_, std::io::Error>(came)
        });
    }
    let all = timeout(LIMIT, programs.join_all()).await.expect("in time");
    let served = all
        .iter()
        .filter(|one| matches!(one, Ok(came) if came == b"here"));
    assert_eq!(
        served.count(),
        300,
        "{:?}",
        all.iter().find(|one| one.is_err())
    );
}

#[tokio::test]
async fn a_host_that_was_silent_is_asked_again() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let times = std::sync::atomic::AtomicUsize::new(0);
    let late = move |_: TunFlow| {
        if times.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
            std::thread::sleep(Duration::from_millis(300));
        }
        true
    };
    let system = asked(port, Duration::from_millis(100), late).await;
    let program = SocketAddr::new(PROGRAM, 5000);
    let to = "203.0.113.7:443".parse().unwrap();
    system.tunnel.send_datagram(program, to, b"first").unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    // As programs do, again and again: other tests ask the same workers.
    let mut buffer = [0; 64];
    let answered = async {
        loop {
            system.tunnel.send_datagram(program, to, b"second").unwrap();
            let came = server.recv_from(&mut buffer);
            if let Ok(came) = timeout(Duration::from_millis(200), came).await {
                break came.unwrap().0;
            }
        }
    };
    let size = timeout(LIMIT, answered).await.expect("in time");
    assert_eq!(&buffer[..size], b"second");
}

#[tokio::test]
async fn connections_are_opened_so_many_at_once_and_not_for_nobody() {
    // A server that takes connections and says nothing.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (dialed, ended) = (Arc::new(Mutex::new(0)), Arc::new(Mutex::new(0)));
    let (count, left) = (Arc::clone(&dialed), Arc::clone(&ended));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            *count.lock().unwrap() += 1;
            let left = Arc::clone(&left);
            tokio::spawn(async move {
                let _ = stream.read_to_end(&mut Vec::new()).await;
                *left.lock().unwrap() += 1;
            });
        }
    });
    let line = format!(
        r#"[{{"protocol":"trojan","settings":{{"servers":[{{"address":"127.0.0.1","port":{port},"password":"synthetic"}}]}},
            "streamSettings":{{"network":"tcp","security":"tls","tlsSettings":{{"serverName":"example.com"}}}}}}]"#
    );
    let system = system(true, &line).await;
    let mut programs = Vec::new();
    for _ in 0..600 {
        let to = "203.0.113.7:443".parse().unwrap();
        programs.push(system.tunnel.connect(PROGRAM, to).await.unwrap());
    }
    let reaches = |count: &Arc<Mutex<usize>>, most: usize| {
        let count = Arc::clone(count);
        async move {
            let all = async {
                while *count.lock().unwrap() < most {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            timeout(Duration::from_secs(4), all).await.is_ok()
        }
    };
    assert!(reaches(&dialed, 512).await, "{}", dialed.lock().unwrap());
    // The programs leave before anything is open, first those that wait.
    for some in [programs.split_off(512), programs] {
        for stream in some {
            stream.refuse();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(reaches(&ended, 512).await, "{}", ended.lock().unwrap());
    assert_eq!(*dialed.lock().unwrap(), 512, "one was opened for nobody");
}

/// A question for the IPv4 addresses of `name`.
fn question(name: &str) -> Vec<u8> {
    let mut question = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        question.push(label.len() as u8);
        question.extend(label.as_bytes());
    }
    question.extend([0, 0, 1, 0, 1]);
    question
}

#[tokio::test(start_paused = true)]
async fn a_name_that_was_asked_for_is_known_again_by_its_address() {
    let config = r#"{
        "dns": {"queryStrategy": "UseIPv4", "fakeIp": {"enabled": true, "ipv4Pool": "198.18.0.0/15"}},
        "inbounds": [{"tag": "in", "protocol": "tun"}],
        "outbounds": [{"tag": "other", "protocol": "blackhole"}, {"tag": "named", "protocol": "blackhole"},
                      {"tag": "names", "protocol": "dns"}],
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["in"], "port": 53, "outboundTag": "names"},
            {"type": "field", "domain": ["full:example.com"], "outboundTag": "named"}]}}"#;
    let mut system = system_of(true, config).await;
    let registry = system.core.connection_registry();
    let from = SocketAddr::new(PROGRAM, 5000);
    let to: SocketAddr = "192.0.2.53:53".parse().unwrap();
    system
        .tunnel
        .send_datagram(from, to, &question("example.com"))
        .unwrap();
    let answer = timeout(LIMIT, system.answers.datagrams.recv())
        .await
        .expect("in time")
        .unwrap();
    assert_eq!((answer.source, answer.destination), (to, from));
    // The address stands at the end of the answer.
    let address: [u8; 4] = answer.payload[answer.payload.len() - 4..]
        .try_into()
        .unwrap();
    assert_eq!((address[0], address[1] & !1), (198, 18), "{address:?}");

    let to = SocketAddr::from((address, 443));
    let mut stream = system.tunnel.connect(PROGRAM, to).await.unwrap();
    let end = timeout(LIMIT, stream.read(&mut [0; 1]))
        .await
        .expect("in time");
    assert!(!matches!(end, Ok(1..)), "{end:?}");
    let used = registry.accounting_snapshot().outbounds;
    assert!(
        used.iter()
            .any(|one| one.outbound_tag.as_deref() == Some("named")),
        "{used:?}"
    );

    // Nobody comes back to the port of a question that is answered.
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(
        registry.snapshot().connections.is_empty(),
        "{:?}",
        registry.snapshot()
    );
}

/// Programs keep an address longer than the engine that gave it out may live.
#[tokio::test]
async fn an_address_nobody_remembers_is_named_by_what_is_said_there() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let config = format!(
        r#"{{
        "dns": {{"queryStrategy": "UseIPv4", "fakeIp": {{"enabled": true, "ipv4Pool": "198.18.0.0/15"}}}},
        "inbounds": [{{"tag": "in", "protocol": "tun", "sniffing": {{
            "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true}}}}],
        "outbounds": [{{"protocol": "socks", "settings": {{"address": "127.0.0.1", "port": {port}}}}}]}}"#
    );
    let system = system_of(true, &config).await;
    let mut stream = system
        .tunnel
        .connect(PROGRAM, "198.18.77.7:80".parse().unwrap())
        .await
        .unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();

    let asked = timeout(LIMIT, async {
        let (mut line, _) = upstream.accept().await.unwrap();
        line.read_exact(&mut [0; 3]).await.unwrap();
        line.write_all(&[5, 0]).await.unwrap();
        let mut asked = [0; 18];
        line.read_exact(&mut asked).await.unwrap();
        asked
    });
    let asked = asked.await.expect("in time");
    assert_eq!(asked[..4], [5, 1, 0, 3], "not a name: {asked:?}");
    assert_eq!(&asked[4..], b"\x0bexample.com\x00\x50");
}

#[tokio::test]
async fn the_next_tunnel_takes_the_place_of_the_first() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let system = system(true, &to_this_machine(port)).await;
    let to = "203.0.113.7:443".parse().unwrap();
    let mut old = None;
    // One that is still there, one that is gone, and one after a while.
    for turn in 0..3 {
        let (tunnel, _answers, packets) = interface(turn != 1, &system.tunnels);
        let mut stream = timeout(LIMIT, tunnel.connect(PROGRAM, to))
            .await
            .expect("in time")
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let (mut server, _) = timeout(LIMIT, listener.accept())
            .await
            .expect("in time")
            .unwrap();
        server.read_exact(&mut [0; 5]).await.unwrap();
        server.write_all(b"there").await.unwrap();
        stream.read_exact(&mut [0; 5]).await.unwrap();
        if let Some((mut before, _)) = old.replace((server, stream)) {
            let end = timeout(LIMIT, before.read(&mut [0; 1]))
                .await
                .expect("in time");
            assert!(!matches!(end, Ok(1..)), "{end:?}");
        }
        if turn == 1 {
            packets.abort();
            tunnel.closed().await;
        }
    }
}

#[tokio::test]
async fn a_core_that_stops_ends_the_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut system = system(true, &to_this_machine(port)).await;
    let to = "203.0.113.7:443".parse().unwrap();
    let mut stream = system.tunnel.connect(PROGRAM, to).await.unwrap();
    stream.write_all(b"hello").await.unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    server.read_exact(&mut [0; 5]).await.unwrap();
    timeout(LIMIT, system.core.stop())
        .await
        .expect("in time")
        .unwrap();
    assert!(system.tunnels.is_closed(), "no tunnel is taken any more");
    let end = timeout(LIMIT, stream.read(&mut [0; 5]))
        .await
        .expect("in time");
    assert!(!matches!(end, Ok(1..)), "{end:?}");
    assert_eq!(server.read(&mut [0; 5]).await.unwrap_or(0), 0);
}
