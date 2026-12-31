//! What the programs of a system send into its tunnel goes through the core
//! like what comes to a proxy's port. A second tunnel stands for the system.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use ghostlane_tunnel::device::memory;
use ghostlane_tunnel::{Arrivals, Options, Tunnel};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use xray_config::parse_xray_json;
use xray_core_rs::Core;

const PROGRAM: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
const LIMIT: Duration = Duration::from_secs(20);

/// A core behind a tunnel, and the system in front of it.
struct System {
    core: Core,
    tunnel: Tunnel,
    answers: Arrivals,
    packets: JoinHandle<std::io::Result<()>>,
}

impl Drop for System {
    fn drop(&mut self) {
        self.packets.abort();
    }
}

async fn system(segments: bool, outbounds: &str) -> System {
    let config = format!(r#"{{"inbounds":[{{"tag":"tun-in","protocol":"tun"}}],"outbounds":{outbounds}}}"#);
    let mut core = Core::new(parse_xray_json(&config).unwrap().config).unwrap();
    let (one, other) = memory::pair(segments);
    let options = Options::new(1500);
    let (tunnel, arrivals) = Tunnel::new(Box::new(other), &options);
    core.set_tunnel(tunnel, arrivals);
    core.start().await.unwrap();
    let (tunnel, answers) = Tunnel::new(Box::new(one), &options);
    let running = tunnel.clone();
    let packets = tokio::spawn(async move { running.run().await });
    System {
        core,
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
        let answer = timeout(LIMIT, system.answers.datagrams.recv()).await.expect("in time").unwrap();
        // From where it was sent to, whatever the way it took.
        assert_eq!((answer.source, answer.destination), (to, from));
        assert!(answer.payload == data, "{size} bytes");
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
    timeout(LIMIT, system.core.stop()).await.expect("in time").unwrap();
    let end = timeout(LIMIT, stream.read(&mut [0; 5])).await.expect("in time");
    assert!(!matches!(end, Ok(1..)), "{end:?}");
    assert_eq!(server.read(&mut [0; 5]).await.unwrap_or(0), 0);
}
