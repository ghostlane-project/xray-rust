//! The TUIC client against sing-box and mihomo as servers, with our Hysteria
//! against the same program for comparison. Ignored by default: set
//! `SING_BOX_BINARY` and `MIHOMO_BINARY`, and build with `--release` for the
//! speeds to mean anything.
//!
//! `cargo test --release -p xray-transport --test tuic_interop_tests -- --ignored --nocapture --test-threads=1`

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{sleep, timeout};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::hysteria::{HysteriaClient, HysteriaConfig};
use xray_transport::stream::H3Congestion;
use xray_transport::tuic::{TuicClient, TuicConfig, TuicTcpStream, TuicUdpRelayMode};
use xray_transport::{TlsClientConfig, TlsConnector};

const UUID: [u8; 16] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const UUID_TEXT: &str = "00010203-0405-0607-0809-0a0b0c0d0e0f";
const PASSWORD: &str = "synthetic-interop-password";
const DEADLINE: Duration = Duration::from_secs(30);
const GIB: u64 = 1 << 30;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Program {
    SingBox,
    Mihomo,
}

struct Server {
    child: Child,
    directory: PathBuf,
    tuic: SocketAddr,
    hysteria: SocketAddr,
    connector: TlsConnector,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn free_port() -> u16 {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn serve(program: Program, congestion: &str) -> Server {
    let variable = match program {
        Program::SingBox => "SING_BOX_BINARY",
        Program::Mihomo => "MIHOMO_BINARY",
    };
    let binary = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is not set"));
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let (tuic, hysteria) = (free_port(), free_port());
    let directory = std::env::temp_dir().join(format!("tuic-interop-{tuic}"));
    std::fs::create_dir_all(&directory).unwrap();
    let pem = |label: &str, der: &[u8]| {
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<_> = body
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    };
    std::fs::write(
        directory.join("cert.pem"),
        pem("CERTIFICATE", cert.cert.der()),
    )
    .unwrap();
    std::fs::write(
        directory.join("key.pem"),
        pem("PRIVATE KEY", &cert.signing_key.serialize_der()),
    )
    .unwrap();
    let path = |name: &str| directory.join(name).display().to_string();
    let mut command = Command::new(binary);
    match program {
        Program::SingBox => {
            let tls = serde_json::json!({"enabled": true, "server_name": "localhost",
                "alpn": ["h3"], "certificate_path": path("cert.pem"), "key_path": path("key.pem")});
            let config = serde_json::json!({"log": {"level": "warn"},
                "inbounds": [
                    {"type": "tuic", "tag": "tuic", "listen": "127.0.0.1", "listen_port": tuic,
                        "users": [{"uuid": UUID_TEXT, "password": PASSWORD}],
                        "congestion_control": congestion, "zero_rtt_handshake": true, "tls": tls},
                    {"type": "hysteria2", "tag": "hy2", "listen": "127.0.0.1",
                        "listen_port": hysteria, "users": [{"password": PASSWORD}], "tls": tls}],
                "outbounds": [{"type": "direct"}]});
            std::fs::write(directory.join("config.json"), config.to_string()).unwrap();
            command.args(["run", "-c", &path("config.json"), "-D", &path("")]);
        }
        Program::Mihomo => {
            let config = serde_json::json!({"log-level": "warning", "mode": "direct",
                "listeners": [
                    {"name": "tuic", "type": "tuic", "listen": "127.0.0.1", "port": tuic,
                        "users": {UUID_TEXT: PASSWORD}, "congestion-controller": congestion,
                        "alpn": ["h3"], "certificate": path("cert.pem"), "private-key": path("key.pem")},
                    {"name": "hy2", "type": "hysteria2", "listen": "127.0.0.1", "port": hysteria,
                        "users": {"user": PASSWORD}, "alpn": ["h3"],
                        "certificate": path("cert.pem"), "private-key": path("key.pem")}]});
            // JSON is YAML.
            std::fs::write(directory.join("config.yaml"), config.to_string()).unwrap();
            command.args(["-d", &path(""), "-f", &path("config.yaml")]);
        }
    }
    let log = std::fs::File::create(directory.join("server.log")).unwrap();
    let child = command
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    sleep(Duration::from_millis(1500)).await;
    Server {
        child,
        directory,
        tuic: (Ipv4Addr::LOCALHOST, tuic).into(),
        hysteria: (Ipv4Addr::LOCALHOST, hysteria).into(),
        connector: TlsConnector::with_pinned_client_config(Arc::new(client)),
    }
}

impl Server {
    fn log(&self) -> String {
        std::fs::read_to_string(self.directory.join("server.log")).unwrap_or_default()
    }

    async fn tuic_client(&self, change: impl Fn(&mut TuicConfig)) -> TuicClient {
        let mut config = TuicConfig::new(self.tuic, tls(), UUID, PASSWORD.into());
        change(&mut config);
        TuicClient::connect(config, &self.connector)
            .await
            .unwrap_or_else(|error| panic!("{error}: {}", self.log()))
    }
}

fn tls() -> TlsClientConfig {
    TlsClientConfig {
        server_name: "localhost".into(),
        allow_insecure: false,
        pinned_peer_cert_sha256: vec![],
        verify_peer_cert_by_name: vec![],
        alpn: vec![],
        fingerprint: None,
    }
}

fn target(address: SocketAddr, network: Network) -> Target {
    Target::new(TargetAddr::Ip(address.ip()), address.port(), network)
}

/// A destination that reads a direction byte and a length, then sends that
/// much, or reads it and answers one byte.
async fn bulk() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let upload = socket.read_u8().await.unwrap() == 1;
                let mut left = socket.read_u64().await.unwrap();
                let mut chunk = vec![0; 256 * 1024];
                while left > 0 {
                    let size = chunk.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                    let moved = if upload {
                        socket.read(&mut chunk[..size]).await.unwrap()
                    } else {
                        for (at, byte) in chunk[..size].iter_mut().enumerate() {
                            *byte = at as u8;
                        }
                        socket.write_all(&chunk[..size]).await.unwrap();
                        size
                    };
                    assert!(moved > 0, "{left} bytes short");
                    left -= moved as u64;
                }
                if upload {
                    socket.write_u8(1).await.unwrap();
                }
                // Until the client is done.
                let _ = socket.read(&mut chunk).await;
            });
        }
    });
    address
}

/// Moves `length` bytes one way through `stream`, `header` in front, and
/// gives the Gbit/s of it.
async fn transfer(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    header: &[u8],
    upload: bool,
    length: u64,
) -> f64 {
    let mut first = header.to_vec();
    first.push(u8::from(upload));
    first.extend_from_slice(&length.to_be_bytes());
    let started = Instant::now();
    stream.write_all(&first).await.unwrap();
    let mut chunk = vec![0; 64 * 1024];
    let mut left = length;
    while left > 0 {
        let size = chunk.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let moved = if upload {
            stream.write_all(&chunk[..size]).await.unwrap();
            size
        } else {
            let count = timeout(DEADLINE, stream.read(&mut chunk))
                .await
                .expect("the download moves")
                .unwrap();
            assert!(count > 0, "{left} bytes short");
            count
        };
        left -= moved as u64;
    }
    if upload {
        assert_eq!(
            timeout(DEADLINE, stream.read_u8()).await.unwrap().unwrap(),
            1
        );
    }
    length as f64 * 8.0 / started.elapsed().as_secs_f64() / 1e9
}

async fn tuic_transfer(client: &TuicClient, to: SocketAddr, upload: bool, length: u64) -> f64 {
    let (mut stream, request): (TuicTcpStream, _) =
        client.open_tcp(&target(to, Network::Tcp)).await.unwrap();
    transfer(&mut stream, &request, upload, length).await
}

async fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        loop {
            let (count, remote) = socket.recv_from(&mut buffer).await.unwrap();
            let _ = socket.send_to(&buffer[..count], remote).await;
        }
    });
    address
}

async fn interop(program: Program) {
    let tcp = bulk().await;
    let udp = udp_echo().await;
    let other_udp = udp_echo().await;
    for (name, congestion) in [
        ("bbr", H3Congestion::BbrStandard),
        ("cubic", H3Congestion::Cubic),
    ] {
        let server = serve(program, name).await;
        for mode in [TuicUdpRelayMode::Native, TuicUdpRelayMode::Quic] {
            let client = server
                .tuic_client(|config| {
                    config.udp_relay = mode;
                    config.quic.congestion = congestion;
                })
                .await;
            for upload in [false, true] {
                tuic_transfer(&client, tcp, upload, 8 << 20).await;
            }
            let session = client.open_udp().unwrap();
            for length in [1, 1100, 4000] {
                for to in [udp, other_udp] {
                    let payload: Vec<u8> = (0..length).map(|at| (at % 251) as u8).collect();
                    session
                        .send(&target(to, Network::Udp), &payload)
                        .await
                        .unwrap();
                    let reply = timeout(Duration::from_secs(5), session.recv())
                        .await
                        .unwrap_or_else(|_| {
                            panic!(
                                "{program:?} {name} {mode:?}: no {length} byte reply: {}",
                                server.log()
                            )
                        })
                        .unwrap();
                    assert!(reply.payload == payload, "{program:?} {name} {mode:?}");
                    assert_eq!(reply.source, target(to, Network::Udp));
                }
            }
            println!("{program:?} {name} {mode:?}: TCP and UDP ok");
            client.close();
        }
        // Early data on the second connection, over the ticket of the first.
        let first = server.tuic_client(|config| config.zero_rtt = true).await;
        tuic_transfer(&first, tcp, false, 1 << 20).await;
        first.close();
        let second = server.tuic_client(|config| config.zero_rtt = true).await;
        tuic_transfer(&second, tcp, true, 1 << 20).await;
        tuic_transfer(&second, tcp, false, 1 << 20).await;
        println!("{program:?} {name}: resumed with zeroRtt ok");
    }
    // A password the server does not have.
    let server = serve(program, "bbr").await;
    let refused = server
        .tuic_client(|config| config.password = String::from("wrong").into())
        .await;
    timeout(DEADLINE, async {
        while refused.is_live() {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the server closes on a wrong password");
    println!("{program:?}: wrong password closed");
}

async fn speed(program: Program) {
    let tcp = bulk().await;
    let server = serve(program, "bbr").await;
    for round in 0..2 {
        for upload in [false, true] {
            let way = if upload { "upload" } else { "download" };
            let client = server.tuic_client(|_| {}).await;
            let ours = tuic_transfer(&client, tcp, upload, GIB).await;
            client.close();
            println!("{program:?} round {round} TUIC {way}: {ours:.2} Gbit/s");

            let config = HysteriaConfig::new(server.hysteria, tls(), PASSWORD.into());
            let client = HysteriaClient::connect(config, &server.connector)
                .await
                .unwrap_or_else(|error| panic!("{error}: {}", server.log()));
            let mut stream = client.open_tcp(&target(tcp, Network::Tcp)).await.unwrap();
            let theirs = transfer(&mut stream, &[], upload, GIB).await;
            client.close();
            println!("{program:?} round {round} Hysteria {way}: {theirs:.2} Gbit/s");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs SING_BOX_BINARY"]
async fn sing_box_interop() {
    interop(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs MIHOMO_BINARY"]
async fn mihomo_interop() {
    interop(Program::Mihomo).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs SING_BOX_BINARY"]
async fn sing_box_speed() {
    speed(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs MIHOMO_BINARY"]
async fn mihomo_speed() {
    speed(Program::Mihomo).await;
}
