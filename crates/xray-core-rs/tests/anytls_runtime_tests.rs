//! The AnyTLS outbound through a running core, against a server in the test.

#[path = "hysteria_runtime/support.rs"]
mod hysteria_support;
#[path = "anytls_runtime/server.rs"]
mod server;

use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::atomic::Ordering,
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use hysteria_support::{server as tls, socks, tcp_echo, udp_echo, Protector};
use serde_json::{json, Value};
use server::{Server, PASSWORD};
use smoltcp::{
    phy::ChecksumCapabilities,
    wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};
use xray_core_rs::{Core, DnsBootstrapMode, TunRuntimeOptions};
use xray_proxy::inbound::{encode_socks5_udp_datagram, parse_socks5_udp_datagram};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::TransportDialer;

const DEADLINE: Duration = Duration::from_secs(30);
const APP: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 2);

struct Harness {
    server: Server,
    core: Core,
}

fn profile(port: u16, settings: Value) -> Value {
    let mut full = json!({"address":"bootstrap.example","port":port,"password":PASSWORD});
    for (key, value) in settings.as_object().unwrap() {
        full[key] = value.clone();
    }
    json!({
        "inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":0,"settings":{"udp":true}}],
        "outbounds":[{"tag":"proxy","protocol":"anytls","settings":full,
            "streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":"localhost"}}}]
    })
}

async fn harness_with(settings: Value, change: impl FnOnce(&mut Value)) -> Harness {
    let identity = tls::identity();
    let server = Server::start(identity.acceptor.clone()).await;
    let dialer = Arc::new(
        TransportDialer::with_tls_connector(identity.connector.clone())
            .with_socket_protector(Arc::new(Protector::default())),
    );
    let mut config = profile(server.address.port(), settings);
    config["dns"] = json!({"hosts":{"bootstrap.example":"127.0.0.1"}});
    change(&mut config);
    let config = xray_config::parse_xray_json(&config.to_string())
        .unwrap()
        .config;
    let options = TunRuntimeOptions {
        dns_bootstrap: DnsBootstrapMode::StaticOnly,
        ..Default::default()
    };
    let mut core = Core::with_transport_dialer_and_tun_options(config, dialer, options).unwrap();
    core.start().await.unwrap();
    Harness { server, core }
}

async fn harness(settings: Value) -> Harness {
    harness_with(settings, |_| {}).await
}

impl Harness {
    async fn connect(&self, port: u16) -> TcpStream {
        let proxy = self.core.inbound_addr(Some("socks-in")).unwrap();
        socks(proxy, 1, "localhost", port).await.0
    }
}

async fn echo(stream: &mut TcpStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    let mut received = vec![0; payload.len()];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);
}

/// Waits for `what`, which follows from something the peer does.
async fn until(what: impl Fn() -> bool) {
    timeout(DEADLINE, async {
        loop {
            if what() {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("in time");
}

/// Ends a flow and waits for the core to let its connection go, so that its
/// session is idle again.
async fn finish(harness: &Harness, stream: TcpStream) {
    let before = harness.core.connection_snapshot().connections.len();
    drop(stream);
    until(|| harness.core.connection_snapshot().connections.len() < before).await;
}

#[tokio::test]
async fn flows_one_after_another_share_a_session() {
    timeout(DEADLINE, async {
        let mut harness = harness(json!({})).await;
        let (address, _echo) = tcp_echo().await;
        for round in 0..3 {
            let mut stream = harness.connect(address.port()).await;
            echo(&mut stream, format!("round {round}").as_bytes()).await;
            finish(&harness, stream).await;
        }
        assert_eq!(harness.server.counts.read(), (1, 1, 3));
        harness.core.stop().await.unwrap();
        until(|| harness.server.counts.read().1 == 0).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn flows_at_once_take_a_session_each_and_leave_both() {
    timeout(DEADLINE, async {
        let mut harness = harness(json!({})).await;
        let (address, _echo) = tcp_echo().await;
        let mut first = harness.connect(address.port()).await;
        echo(&mut first, b"first").await;
        let mut second = harness.connect(address.port()).await;
        echo(&mut second, b"second").await;
        echo(&mut first, b"both").await;
        assert_eq!(harness.server.counts.read(), (2, 2, 2));
        finish(&harness, first).await;
        finish(&harness, second).await;
        let mut third = harness.connect(address.port()).await;
        echo(&mut third, b"third").await;
        assert_eq!(harness.server.counts.read(), (2, 2, 3));
        harness.core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_server_that_dies_ends_its_flows_and_the_next_gets_a_new_session() {
    timeout(DEADLINE, async {
        let mut harness = harness(json!({})).await;
        let (address, _echo) = tcp_echo().await;
        let mut idle = harness.connect(address.port()).await;
        let mut active = harness.connect(address.port()).await;
        echo(&mut idle, b"idle").await;
        echo(&mut active, b"active").await;
        finish(&harness, idle).await;
        harness.server.kill_sessions();
        let mut rest = Vec::new();
        let _ = active.read_to_end(&mut rest).await;
        assert!(rest.is_empty());
        until(|| harness.server.counts.read().1 == 0).await;
        // The idle session is found dead, not handed out.
        sleep(Duration::from_millis(100)).await;
        let mut next = harness.connect(address.port()).await;
        echo(&mut next, b"after").await;
        assert_eq!(harness.server.counts.read(), (3, 1, 3));
        harness.core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn idle_sessions_go_after_their_time_but_min_idle() {
    for (min_idle, left) in [(0, 0), (1, 1)] {
        timeout(DEADLINE, async {
            let mut harness = harness(json!({
                "idleSessionCheckInterval":1,"idleSessionTimeout":1,"minIdleSession":min_idle
            }))
            .await;
            let (address, _echo) = tcp_echo().await;
            let mut first = harness.connect(address.port()).await;
            let mut second = harness.connect(address.port()).await;
            echo(&mut first, b"1").await;
            echo(&mut second, b"2").await;
            // Together, so that neither grows old while the other's relay
            // winds down.
            drop((first, second));
            until(|| harness.core.connection_snapshot().connections.is_empty()).await;
            assert_eq!(harness.server.counts.read().1, 2);
            until(|| harness.server.counts.read().1 == left).await;
            sleep(Duration::from_secs(2)).await;
            assert_eq!(harness.server.counts.read().1, left);
            harness.core.stop().await.unwrap();
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn a_new_network_drops_the_idle_sessions() {
    timeout(DEADLINE, async {
        let mut harness = harness(json!({})).await;
        let (address, _echo) = tcp_echo().await;
        let mut first = harness.connect(address.port()).await;
        let mut carrying = harness.connect(address.port()).await;
        echo(&mut first, b"1").await;
        echo(&mut carrying, b"2").await;
        finish(&harness, first).await;
        harness.core.network_changed();
        until(|| harness.server.counts.read().1 == 1).await;
        // The flow under way goes on, and its session is not kept.
        echo(&mut carrying, b"still").await;
        finish(&harness, carrying).await;
        until(|| harness.server.counts.read().1 == 0).await;
        let mut next = harness.connect(address.port()).await;
        echo(&mut next, b"3").await;
        assert_eq!(harness.server.counts.read(), (3, 1, 3));
        harness.core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_client_that_ends_its_upload_still_gets_the_download() {
    timeout(DEADLINE, async {
        let mut harness = harness(json!({})).await;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let destination = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut ask = [0; 3];
            socket.read_exact(&mut ask).await.unwrap();
            for part in 0..4u8 {
                sleep(Duration::from_millis(100)).await;
                socket.write_all(&[part; 1000]).await.unwrap();
            }
        });
        let mut stream = harness.connect(port).await;
        stream.write_all(b"ask").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer.len(), 4000);
        assert_eq!(answer[3999], 3);
        destination.await.unwrap();
        // The destination closed, so the server's FIN ended the stream and
        // the session is idle.
        let (address, _echo) = tcp_echo().await;
        let mut next = harness.connect(address.port()).await;
        echo(&mut next, b"again").await;
        assert_eq!(harness.server.counts.read(), (1, 1, 2));
        harness.core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_large_transfer_goes_both_ways_at_once() {
    timeout(DEADLINE, async {
        let mut harness = harness(json!({})).await;
        let (address, _echo) = tcp_echo().await;
        let stream = harness.connect(address.port()).await;
        let (mut read, mut write) = stream.into_split();
        const LENGTH: usize = 24 << 20;
        let byte = |index: usize| (index % 251) as u8 ^ (index >> 16) as u8;
        let upload = async {
            let mut sent = 0;
            let mut size = 1;
            while sent < LENGTH {
                let length = size.min(LENGTH - sent);
                let chunk: Vec<u8> = (sent..sent + length).map(byte).collect();
                write.write_all(&chunk).await.unwrap();
                sent += length;
                size = (size * 3 + 1) % 300_000 + 1;
            }
        };
        let download = async {
            let mut got = 0;
            let mut buffer = vec![0; 70_000];
            while got < LENGTH {
                let length = read.read(&mut buffer).await.unwrap();
                assert!(length > 0, "ended at {got}");
                for (offset, &value) in buffer[..length].iter().enumerate() {
                    assert_eq!(value, byte(got + offset), "at {}", got + offset);
                }
                got += length;
            }
        };
        tokio::join!(upload, download);
        harness.core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_takes_one_stream_for_each_socks_destination() {
    timeout(DEADLINE, async {
        let mut harness = harness(json!({})).await;
        let (one, _one) = udp_echo().await;
        let (two, _two) = udp_echo().await;
        let proxy = harness.core.inbound_addr(Some("socks-in")).unwrap();
        let (_control, relay) = socks(proxy, 3, "0.0.0.0", 0).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut reply = vec![0; 9000];
        for (address, size) in [(one, 1), (two, 1400), (one, 8000), (two, 3)] {
            let target = Target::new(TargetAddr::Ip(address.ip()), address.port(), Network::Udp);
            let payload = vec![size as u8; size];
            client
                .send_to(
                    &encode_socks5_udp_datagram(&target, &payload).unwrap(),
                    relay,
                )
                .await
                .unwrap();
            let length = client.recv(&mut reply).await.unwrap();
            let packet = parse_socks5_udp_datagram(&reply[..length]).unwrap();
            assert_eq!(packet.target, target);
            assert_eq!(packet.payload.as_ref(), payload);
        }
        // Each destination is a flow of its own here, and keeps its stream.
        let streams = &harness.server.counts.datagram_streams;
        assert_eq!(streams.load(Ordering::SeqCst), 2);
        assert_eq!(harness.server.counts.read().2, 2);
        harness.core.stop().await.unwrap();
        until(|| harness.server.counts.read().1 == 0).await;
    })
    .await
    .unwrap();
}

/// An IPv4 UDP datagram from the app behind the TUN.
fn packet(source_port: u16, target: SocketAddrV4, payload: &[u8]) -> Bytes {
    let checksums = ChecksumCapabilities::default();
    let udp = UdpRepr {
        src_port: source_port,
        dst_port: target.port(),
    };
    let ip = Ipv4Repr {
        src_addr: APP,
        dst_addr: *target.ip(),
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + payload.len(),
        hop_limit: 64,
    };
    let mut buffer = vec![0; ip.buffer_len() + ip.payload_len];
    let mut packet = Ipv4Packet::new_unchecked(&mut buffer[..]);
    ip.emit(&mut packet, &checksums);
    udp.emit(
        &mut UdpPacket::new_unchecked(packet.payload_mut()),
        &IpAddress::Ipv4(ip.src_addr),
        &IpAddress::Ipv4(ip.dst_addr),
        payload.len(),
        |buffer| buffer.copy_from_slice(payload),
        &checksums,
    );
    Bytes::from(buffer)
}

/// Waits for the reply that carries `payload`, and says where it came from.
async fn reply_from(core: &Core, payload: &[u8]) -> SocketAddrV4 {
    loop {
        while let Some(reply) = core.tun().try_poll_outbound().await.unwrap() {
            let ip = Ipv4Packet::new_checked(&reply[..]).unwrap();
            if ip.next_header() != IpProtocol::Udp {
                continue;
            }
            let udp = UdpPacket::new_checked(ip.payload()).unwrap();
            if udp.payload() == payload {
                return SocketAddrV4::new(ip.src_addr(), udp.src_port());
            }
        }
        sleep(Duration::from_millis(2)).await;
    }
}

#[tokio::test]
async fn udp_from_one_port_of_the_tun_shares_one_stream() {
    timeout(DEADLINE, async {
        let mut harness = harness_with(json!({}), |config| {
            config["inbounds"]
                .as_array_mut()
                .unwrap()
                .push(json!({"tag":"tun-in","protocol":"tun"}));
        })
        .await;
        let (one, _one) = udp_echo().await;
        let (two, _two) = udp_echo().await;
        for (address, payload) in [(one, &b"first"[..]), (two, b"second"), (one, b"third")] {
            let SocketAddr::V4(target) = address else {
                panic!("IPv4")
            };
            harness
                .core
                .tun()
                .push_inbound(packet(40_000, target, payload))
                .await
                .unwrap();
            assert_eq!(reply_from(&harness.core, payload).await, target);
        }
        let streams = &harness.server.counts.datagram_streams;
        assert_eq!(streams.load(Ordering::SeqCst), 1);
        harness.core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

/// Answers every A query with 127.0.0.1.
async fn dns_server() -> (u16, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut query = [0; 512];
        loop {
            let (length, peer) = socket.recv_from(&mut query).await.unwrap();
            let question_end = 12 + query[12..length].iter().position(|&b| b == 0).unwrap() + 5;
            let mut reply = query[..question_end].to_vec();
            reply[2..4].copy_from_slice(&[0x81, 0x80]);
            reply[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
            reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            socket.send_to(&reply, peer).await.unwrap();
        }
    });
    (port, task)
}

#[tokio::test]
async fn the_cores_dns_queries_go_through_it() {
    timeout(DEADLINE, async {
        let (dns_port, dns) = dns_server().await;
        let mut harness = harness_with(json!({"address":"127.0.0.1"}), |config| {
            config["dns"] = json!({"queryStrategy":"UseIPv4","servers":[{"address":"127.0.0.1","port":dns_port}]});
            config["outbounds"]
                .as_array_mut()
                .unwrap()
                .push(json!({"tag":"direct","protocol":"freedom"}));
            config["routing"] = json!({"domainStrategy":"IPOnDemand","rules":[
                {"type":"field","network":"tcp","ip":["127.0.0.1"],"outboundTag":"direct"}]});
        })
        .await;
        let (address, _echo) = tcp_echo().await;
        let proxy = harness.core.inbound_addr(Some("socks-in")).unwrap();
        let (mut stream, _) = socks(proxy, 1, "looked-up.example", address.port()).await;
        echo(&mut stream, b"routed by an answer that came through").await;
        assert!(harness.server.counts.datagram_streams.load(Ordering::SeqCst) >= 1);
        harness.core.stop().await.unwrap();
        dns.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_wrong_password_reaches_nothing() {
    timeout(DEADLINE, async {
        let mut harness = harness_with(json!({}), |config| {
            config["outbounds"][0]["settings"]["password"] = json!("synthetic-wrong-password");
        })
        .await;
        let (address, _echo) = tcp_echo().await;
        let mut stream = harness.connect(address.port()).await;
        let _ = stream.write_all(b"never echoed").await;
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
        assert!(rest.is_empty());
        assert_eq!(harness.server.counts.read(), (0, 0, 0));
        assert!(harness.server.counts.refused.load(Ordering::SeqCst) >= 1);
        harness.core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn another_outbound_dials_through_it() {
    timeout(DEADLINE, async {
        let mut harness = harness_with(json!({}), |config| {
            config["outbounds"].as_array_mut().unwrap().insert(
                0,
                json!({"tag":"first","protocol":"freedom",
                    "proxySettings":{"tag":"proxy","transportLayer":true}}),
            );
        })
        .await;
        let (address, _echo) = tcp_echo().await;
        for round in [&b"one"[..], b"two"] {
            let mut stream = harness.connect(address.port()).await;
            echo(&mut stream, round).await;
            finish(&harness, stream).await;
        }
        assert_eq!(harness.server.counts.read(), (1, 1, 2));
        harness.core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn its_sessions_dial_through_another_outbound() {
    timeout(DEADLINE, async {
        let mut harness = harness_with(json!({}), |config| {
            config["outbounds"][0]["proxySettings"] = json!({"tag":"hop","transportLayer":true});
            config["outbounds"]
                .as_array_mut()
                .unwrap()
                .push(json!({"tag":"hop","protocol":"freedom"}));
        })
        .await;
        let (address, _echo) = tcp_echo().await;
        let mut stream = harness.connect(address.port()).await;
        echo(&mut stream, b"through the hop").await;
        assert_eq!(harness.server.counts.read(), (1, 1, 1));
        harness.core.stop().await.unwrap();
    })
    .await
    .unwrap();
}
