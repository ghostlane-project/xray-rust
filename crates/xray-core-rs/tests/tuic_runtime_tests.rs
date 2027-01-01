//! A core with a `tuic` outbound, from its JSON config to a TUIC server.
#[path = "../../xray-transport/tests/tuic/support.rs"]
mod server;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};
use server::{eventually, pattern, tcp_echo, udp_echo, Server, DEADLINE, PASSWORD, TRAILER};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use xray_core_rs::Core;
use xray_proxy::inbound::{encode_socks5_udp_datagram, parse_socks5_udp_datagram};
use xray_transport::{DnsLookup, DnsResolver, TransportDialer, TransportError};

struct NoNames;

#[async_trait]
impl DnsResolver for NoNames {
    async fn resolve(&self, domain: &str, _: u16) -> Result<SocketAddr, TransportError> {
        panic!("no name to resolve here, got {domain}");
    }
}

fn profile(server: SocketAddr, settings: Value) -> Value {
    let mut outbound = json!({"tag": "out", "protocol": "tuic",
        "settings": {"address": server.ip().to_string(), "port": server.port(),
            "uuid": "00010203-0405-0607-0809-0a0b0c0d0e0f", "password": PASSWORD},
        "streamSettings": {"network": "tuic", "security": "tls",
            "tlsSettings": {"serverName": "localhost"}}});
    for (key, value) in settings.as_object().unwrap() {
        outbound["settings"][key] = value.clone();
    }
    json!({"inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
            "port": 0, "settings": {"auth": "noauth", "udp": true}}],
        "outbounds": [outbound]})
}

async fn start(server: &Server, settings: Value) -> (Core, SocketAddr) {
    start_resolving(server, settings, Arc::new(NoNames)).await
}

async fn start_resolving(
    server: &Server,
    settings: Value,
    resolver: Arc<dyn DnsResolver>,
) -> (Core, SocketAddr) {
    let parsed =
        xray_config::parse_xray_json(&profile(server.address, settings).to_string()).unwrap();
    let dialer = Arc::new(TransportDialer::with_tls_connector(
        server.connector.clone(),
    ));
    let mut core = Core::with_runtime_dependencies_and_tun_options(
        parsed.config,
        resolver,
        dialer,
        Default::default(),
    )
    .unwrap();
    core.start().await.unwrap();
    let socks = core.inbound_addr(Some("socks-in")).unwrap();
    (core, socks)
}

/// A SOCKS5 CONNECT (`command` 1) or UDP ASSOCIATE (3) to `target`, and the
/// address of the reply.
async fn socks(proxy: SocketAddr, command: u8, target: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let IpAddr::V4(ip) = target.ip() else {
        panic!("IPv4");
    };
    let mut request = vec![5, command, 0, 1];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    timeout(DEADLINE, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[..2], [5, 0]);
    let bound = SocketAddr::from((
        Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    (stream, bound)
}

async fn echo(stream: &mut TcpStream, data: &[u8]) {
    let mut echoed = vec![0; data.len()];
    let (mut read, mut write) = stream.split();
    let (written, read) = timeout(DEADLINE, async {
        tokio::join!(write.write_all(data), read.read_exact(&mut echoed))
    })
    .await
    .expect("echo in time");
    written.unwrap();
    read.unwrap();
    assert!(echoed == data, "the echo differs");
}

fn socket_address(target: &xray_routing::Target) -> SocketAddr {
    let xray_routing::TargetAddr::Ip(ip) = target.addr else {
        panic!("an address");
    };
    SocketAddr::new(ip, target.port)
}

#[tokio::test]
async fn tcp_and_udp_flows_share_a_connection_that_survives_a_network_change() {
    for mode in ["native", "quic"] {
        let server = Server::start().await;
        let (tcp_target, _tcp) = tcp_echo().await;
        let (udp_target, _udp) = udp_echo().await;
        let (mut core, proxy) = start(&server, json!({"udpRelayMode": mode})).await;

        let (mut first, _) = socks(proxy, 1, socket_address(&tcp_target)).await;
        echo(&mut first, b"first flow").await;
        let (mut second, _) = socks(proxy, 1, socket_address(&tcp_target)).await;
        echo(&mut second, &pattern(4 * 1024 * 1024)).await;

        let (_control, relay) = socks(proxy, 3, SocketAddr::from(([0, 0, 0, 0], 0))).await;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buffer = vec![0; 65536];
        for payload in [b"datagram".to_vec(), pattern(4000)] {
            let request = encode_socks5_udp_datagram(&udp_target, &payload).unwrap();
            udp.send_to(&request, relay).await.unwrap();
            let (count, _) = timeout(DEADLINE, udp.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            let reply = parse_socks5_udp_datagram(&buffer[..count]).unwrap();
            assert_eq!(reply.payload, payload, "{mode}");
        }
        assert_eq!(server.seen.connections.load(Ordering::SeqCst), 1);
        match mode {
            "native" => assert!(server.seen.datagram_packets.load(Ordering::SeqCst) > 0),
            _ => assert!(server.seen.stream_packets.load(Ordering::SeqCst) > 0),
        }

        // A new socket, the same connection, the same flows.
        let connection = server.seen.live.lock().unwrap()[0].clone();
        let before = connection.remote_address();
        core.rebind_quic();
        eventually("the new socket", || {
            // Something to send, so that the server hears from it.
            connection.remote_address() != before
                || connection.send_datagram(vec![5, 4].into()).is_err()
        })
        .await;
        echo(&mut first, b"after the change").await;
        echo(&mut second, b"after the change").await;
        assert_ne!(connection.remote_address(), before);
        assert_eq!(server.seen.connections.load(Ordering::SeqCst), 1);

        // Half-close: what follows the FIN still arrives.
        first.shutdown().await.unwrap();
        let mut rest = Vec::new();
        timeout(DEADLINE, first.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rest, TRAILER);

        core.stop().await.unwrap();
        timeout(DEADLINE, connection.closed()).await.unwrap();
        let mut byte = [0; 1];
        assert!(!matches!(
            timeout(DEADLINE, second.read(&mut byte)).await.unwrap(),
            Ok(1..)
        ));
    }
}

#[tokio::test]
async fn a_lost_connection_is_dialed_again_by_the_next_flow() {
    let server = Server::start().await;
    let (target, _echo) = tcp_echo().await;
    let (mut core, proxy) = start(&server, json!({"zeroRtt": true, "heartbeat": 3})).await;
    let (mut first, _) = socks(proxy, 1, socket_address(&target)).await;
    echo(&mut first, b"before").await;
    server.drop_connections();
    let mut byte = [0; 1];
    assert!(!matches!(
        timeout(DEADLINE, first.read(&mut byte)).await.unwrap(),
        Ok(1..)
    ));
    let (mut next, _) = socks(proxy, 1, socket_address(&target)).await;
    echo(&mut next, b"after").await;
    assert_eq!(server.seen.connections.load(Ordering::SeqCst), 2);
    core.stop().await.unwrap();
}

/// The server's address, behind another one once `dead` is set.
struct Addresses {
    server: SocketAddr,
    silent: SocketAddr,
    dead: AtomicBool,
}

#[async_trait]
impl DnsResolver for Addresses {
    async fn resolve(&self, _: &str, _: u16) -> Result<SocketAddr, TransportError> {
        Ok(self.server)
    }

    async fn resolve_all(&self, _: &str, _: u16) -> Result<DnsLookup, TransportError> {
        let mut addresses = vec![self.server];
        if self.dead.load(Ordering::SeqCst) {
            addresses.insert(0, self.silent);
        }
        Ok(DnsLookup::new(addresses, None))
    }
}

/// Early data makes no connection of an address that does not answer.
#[tokio::test]
async fn early_data_leaves_the_servers_other_addresses_to_be_tried() {
    let server = Server::start().await;
    let (target, _echo) = tcp_echo().await;
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addresses = Arc::new(Addresses {
        server: server.address,
        silent: silent.local_addr().unwrap(),
        dead: AtomicBool::new(false),
    });
    let settings = json!({"zeroRtt": true, "address": "tuic.example"});
    let (mut core, proxy) = start_resolving(&server, settings, addresses.clone()).await;
    let (mut first, _) = socks(proxy, 1, socket_address(&target)).await;
    echo(&mut first, b"leaves a ticket").await;

    addresses.dead.store(true, Ordering::SeqCst);
    server.drop_connections();
    let mut byte = [0; 1];
    assert!(!matches!(
        timeout(DEADLINE, first.read(&mut byte)).await.unwrap(),
        Ok(1..)
    ));
    let (mut next, _) = socks(proxy, 1, socket_address(&target)).await;
    echo(&mut next, b"by the second address").await;
    core.stop().await.unwrap();
}
