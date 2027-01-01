//! The AnyTLS outbound against sing-box and mihomo as servers, over loopback.
//! `SING_BOX_BINARY` and `MIHOMO_BINARY` name them:
//!
//! ```text
//! cargo test -p xray-core-rs --test anytls_interop_tests -- --ignored
//! cargo test --release -p xray-core-rs --test anytls_interop_tests speed -- --ignored --nocapture
//! ```

#[path = "hysteria_runtime/support.rs"]
mod hysteria_support;

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use hysteria_support::{server as tls, socks, tcp_echo, udp_echo};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};
use xray_core_rs::Core;
use xray_proxy::inbound::{encode_socks5_udp_datagram, parse_socks5_udp_datagram};
use xray_routing::{Network, Target, TargetAddr};

const PASSWORD: &str = "synthetic-local-anytls-interop-password";
const DEADLINE: Duration = Duration::from_secs(40);
const REALITY_PRIVATE_KEY: &str = "aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks";
const REALITY_PUBLIC_KEY: &str = "E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM";
const REALITY_SERVER_NAME: &str = "reality.interop.test";
const REALITY_SHORT_ID: &str = "ab12cd34";

/// A server process and its directory, both gone when dropped.
struct Server {
    child: Child,
    directory: PathBuf,
    address: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn scratch_directory() -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "xray-anytls-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&directory).unwrap();
    directory
}

fn free_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn started(variable: &str, directory: PathBuf, arguments: &[&str], port: u16) -> Server {
    let binary =
        std::env::var_os(variable).unwrap_or_else(|| panic!("{variable} names the binary"));
    let log = std::fs::File::create(directory.join("server.log")).unwrap();
    let child = Command::new(binary)
        .args(arguments)
        .current_dir(&directory)
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut server = Server {
        child,
        directory,
        address,
    };
    for _ in 0..500 {
        if TcpStream::connect(address).await.is_ok() {
            return server;
        }
        if server.child.try_wait().unwrap().is_some() {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "{variable} did not listen: {}",
        std::fs::read_to_string(server.directory.join("server.log")).unwrap_or_default()
    );
}

/// sing-box with one inbound of `protocol`; `tls` is its TLS block.
async fn sing_box(
    protocol: &str,
    tls: Value,
    extra: Value,
    identity: Option<&tls::Identity>,
) -> Server {
    let directory = scratch_directory();
    if let Some(identity) = identity {
        std::fs::write(directory.join("cert.pem"), &identity.cert_pem).unwrap();
        std::fs::write(directory.join("key.pem"), &identity.key_pem).unwrap();
    }
    let port = free_port();
    let mut inbound = json!({
        "type":protocol,"tag":"in","listen":"127.0.0.1","listen_port":port,
        "users":[{"name":"test","password":PASSWORD}],"tls":tls
    });
    for (key, value) in extra.as_object().unwrap() {
        inbound[key] = value.clone();
    }
    let config = json!({"log":{"level":"warn"},"inbounds":[inbound],
        "outbounds":[{"type":"direct","tag":"direct"}]});
    std::fs::write(directory.join("config.json"), config.to_string()).unwrap();
    started(
        "SING_BOX_BINARY",
        directory,
        &["run", "-c", "config.json"],
        port,
    )
    .await
}

fn sing_box_tls() -> Value {
    json!({"enabled":true,"server_name":"localhost",
        "certificate_path":"cert.pem","key_path":"key.pem"})
}

async fn mihomo(identity: &tls::Identity) -> Server {
    let directory = scratch_directory();
    std::fs::write(directory.join("cert.pem"), &identity.cert_pem).unwrap();
    std::fs::write(directory.join("key.pem"), &identity.key_pem).unwrap();
    let port = free_port();
    let config = format!(
        "log-level: warning\nmode: direct\nipv6: false\nlisteners:\n  - name: in\n    \
         type: anytls\n    listen: 127.0.0.1\n    port: {port}\n    users:\n      \
         test: {PASSWORD}\n    certificate: ./cert.pem\n    private-key: ./key.pem\n"
    );
    std::fs::write(directory.join("config.yaml"), config).unwrap();
    started(
        "MIHOMO_BINARY",
        directory,
        &["-d", ".", "-f", "config.yaml"],
        port,
    )
    .await
}

fn pinned(identity: &tls::Identity) -> Value {
    let hash: String = identity
        .certificate_sha256
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    json!({"network":"raw","security":"tls","tlsSettings":{
        "serverName":"localhost","fingerprint":"chrome","pinnedPeerCertSha256":hash}})
}

fn reality() -> Value {
    json!({"network":"raw","security":"reality","realitySettings":{
        "serverName":REALITY_SERVER_NAME,"fingerprint":"chrome",
        "publicKey":REALITY_PUBLIC_KEY,"shortId":REALITY_SHORT_ID}})
}

/// The client's TLS records of one connection, by the length each names.
type Records = Arc<Mutex<Vec<usize>>>;

/// A hop in front of the server that counts the connections, which are the
/// client's sessions, and notes the sizes of the records each one sends.
struct Hop {
    address: SocketAddr,
    connections: Arc<Mutex<Vec<Records>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Hop {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Hop {
    async fn before(server: SocketAddr) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let connections: Arc<Mutex<Vec<Records>>> = Arc::default();
        let task = tokio::spawn({
            let connections = connections.clone();
            async move {
                loop {
                    let (client, _) = listener.accept().await.unwrap();
                    let records = Records::default();
                    connections.lock().unwrap().push(records.clone());
                    tokio::spawn(async move {
                        let server = TcpStream::connect(server).await.unwrap();
                        let (mut from_client, mut to_client) = client.into_split();
                        let (mut from_server, mut to_server) = server.into_split();
                        let up = async move {
                            let mut head = [0; 5];
                            loop {
                                from_client.read_exact(&mut head).await?;
                                let length = usize::from(u16::from_be_bytes([head[3], head[4]]));
                                let mut body = vec![0; length];
                                from_client.read_exact(&mut body).await?;
                                // Application data, which in TLS 1.3 is
                                // everything after the hellos.
                                if head[0] == 0x17 {
                                    records.lock().unwrap().push(length);
                                }
                                to_server.write_all(&head).await?;
                                to_server.write_all(&body).await?;
                            }
                            #[allow(unreachable_code)]
                            std::io::Result::Ok(())
                        };
                        let down = async move {
                            tokio::io::copy(&mut from_server, &mut to_client).await?;
                            to_client.shutdown().await
                        };
                        let _ = tokio::join!(up, down);
                    });
                }
            }
        });
        Self {
            address,
            connections,
            task,
        }
    }

    fn count(&self) -> usize {
        self.connections.lock().unwrap().len()
    }

    /// The length of the `index`th application record of a connection.
    fn record(&self, connection: usize, index: usize) -> usize {
        self.connections.lock().unwrap()[connection].lock().unwrap()[index]
    }
}

async fn core(protocol: &str, server: SocketAddr, stream: Value) -> Core {
    let config = json!({
        "inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":0,"settings":{"udp":true}}],
        "outbounds":[{"tag":"proxy","protocol":protocol,
            "settings":{"address":"127.0.0.1","port":server.port(),"password":PASSWORD},
            "streamSettings":stream}]
    });
    let config = xray_config::parse_xray_json(&config.to_string())
        .unwrap()
        .config;
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    core
}

async fn connect(core: &Core, port: u16) -> TcpStream {
    let proxy = core.inbound_addr(Some("socks-in")).unwrap();
    socks(proxy, 1, "127.0.0.1", port).await.0
}

async fn echo(stream: &mut TcpStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    let mut received = vec![0; payload.len()];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);
}

async fn finish(core: &Core, stream: TcpStream) {
    let before = core.connection_snapshot().connections.len();
    drop(stream);
    timeout(DEADLINE, async {
        while core.connection_snapshot().connections.len() >= before {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
}

/// TCP one after another and at once, on the sessions that should carry it,
/// and a transfer both ways.
async fn tcp(core: &Core, hop: &Hop) {
    let (address, _echo) = tcp_echo().await;
    let before = hop.count();
    for round in 0..3 {
        let mut stream = connect(core, address.port()).await;
        echo(&mut stream, format!("round {round}").as_bytes()).await;
        finish(core, stream).await;
    }
    assert_eq!(hop.count() - before, 1, "one session for flows in turn");

    let mut first = connect(core, address.port()).await;
    echo(&mut first, b"first").await;
    let mut second = connect(core, address.port()).await;
    echo(&mut second, b"second").await;
    assert_eq!(hop.count() - before, 2, "one more for a flow beside it");
    let pattern: Vec<u8> = (0..3 << 20).map(|i: u32| (i % 251) as u8).collect();
    let (mut read, mut write) = first.into_split();
    let mut back = vec![0; pattern.len()];
    let (sent, got) = tokio::join!(write.write_all(&pattern), read.read_exact(&mut back));
    sent.unwrap();
    got.unwrap();
    assert!(back == pattern);
    echo(&mut second, b"beside it").await;
    finish(core, read.reunite(write).unwrap()).await;
    finish(core, second).await;
    let mut third = connect(core, address.port()).await;
    echo(&mut third, b"third").await;
    assert_eq!(hop.count() - before, 2, "both kept");
    finish(core, third).await;
}

async fn udp(core: &Core) {
    let (one, _one) = udp_echo().await;
    let (two, _two) = udp_echo().await;
    let proxy = core.inbound_addr(Some("socks-in")).unwrap();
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
}

#[tokio::test]
#[ignore = "needs SING_BOX_BINARY"]
async fn sing_box_over_tls() {
    timeout(DEADLINE, async {
        let identity = tls::identity();
        let server = sing_box("anytls", sing_box_tls(), json!({}), Some(&identity)).await;
        let hop = Hop::before(server.address).await;
        let mut core = core("anytls", hop.address, pinned(&identity)).await;
        tcp(&core, &hop).await;
        udp(&core).await;
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

/// A server with a padding scheme of its own sends it to a client that has
/// another, and the client's next session is shaped by it.
#[tokio::test]
#[ignore = "needs SING_BOX_BINARY"]
async fn sing_box_hands_the_next_session_its_padding_scheme() {
    timeout(DEADLINE, async {
        let identity = tls::identity();
        let scheme = json!({"padding_scheme":["stop=3","0=100-100","1=200-200","2=300-300"]});
        let server = sing_box("anytls", sing_box_tls(), scheme, Some(&identity)).await;
        let hop = Hop::before(server.address).await;
        let mut core = core("anytls", hop.address, pinned(&identity)).await;
        let (address, _echo) = tcp_echo().await;
        let mut first = connect(&core, address.port()).await;
        echo(&mut first, b"first").await;
        let mut second = connect(&core, address.port()).await;
        echo(&mut second, b"second").await;
        // A record is its plaintext, the content type and the tag; the one
        // before the authentication is the handshake's Finished.
        let sealed = |plaintext: usize| plaintext + 17;
        assert_eq!(hop.record(0, 1), sealed(32 + 2 + 30));
        assert_eq!(hop.record(1, 1), sealed(32 + 2 + 100));
        assert_eq!(hop.record(1, 2), sealed(200));
        assert_eq!(hop.record(1, 3), sealed(300));
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "needs SING_BOX_BINARY and openssl"]
async fn sing_box_over_reality() {
    timeout(DEADLINE, async {
        let site = reality_site().await;
        let server = sing_box(
            "anytls",
            json!({"enabled":true,"server_name":REALITY_SERVER_NAME,"reality":{
                "enabled":true,"private_key":REALITY_PRIVATE_KEY,"short_id":[REALITY_SHORT_ID],
                "handshake":{"server":"127.0.0.1","server_port":site.address.port()}}}),
            json!({}),
            None,
        )
        .await;
        let hop = Hop::before(server.address).await;
        let mut core = core("anytls", hop.address, reality()).await;
        tcp(&core, &hop).await;
        udp(&core).await;
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "needs MIHOMO_BINARY"]
async fn mihomo_over_tls() {
    timeout(DEADLINE, async {
        let identity = tls::identity();
        let server = mihomo(&identity).await;
        let hop = Hop::before(server.address).await;
        let mut core = core("anytls", hop.address, pinned(&identity)).await;
        tcp(&core, &hop).await;
        udp(&core).await;
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}

struct Site {
    address: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Site {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// What a REALITY server borrows its handshake from: TLS 1.3 with an RSA
/// certificate larger than the server's own.
async fn reality_site() -> Site {
    let directory = scratch_directory();
    openssl(
        &directory,
        "req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=reality.interop.test \
         -addext subjectAltName=DNS:reality.interop.test -keyout key.pem -out crt.pem",
    );
    openssl(&directory, "x509 -in crt.pem -outform DER -out crt.der");
    openssl(
        &directory,
        "pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.der",
    );
    let certificate =
        rustls::pki_types::CertificateDer::from(std::fs::read(directory.join("crt.der")).unwrap());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(
        std::fs::read(directory.join("key.der")).unwrap(),
    );
    std::fs::remove_dir_all(&directory).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate], key.into())
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(socket).await else {
                    return;
                };
                let mut buffer = [0; 4096];
                while matches!(tls.read(&mut buffer).await, Ok(read) if read > 0) {}
            });
        }
    });
    Site { address, task }
}

fn openssl(directory: &Path, arguments: &str) {
    let output = Command::new("openssl")
        .args(arguments.split_whitespace())
        .current_dir(directory)
        .output()
        .expect("openssl runs");
    assert!(
        output.status.success(),
        "openssl: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

const TRANSFER: usize = 1 << 30;

/// Reads a length, then sends that many bytes, or takes them and answers one.
async fn bulk_peer() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let download = socket.read_u8().await? == 1;
                let mut buffer = vec![0; 256 * 1024];
                let mut left = TRANSFER;
                while left > 0 {
                    let length = left.min(buffer.len());
                    left -= if download {
                        socket.write_all(&buffer[..length]).await?;
                        length
                    } else {
                        match socket.read(&mut buffer[..length]).await? {
                            0 => return Ok(()),
                            read => read,
                        }
                    };
                }
                socket.write_u8(1).await?;
                // Held until the client has it all.
                let _ = socket.read(&mut buffer).await;
                std::io::Result::Ok(())
            });
        }
    });
    (address, task)
}

/// Gbit/s of one transfer through the core.
async fn transfer(core: &Core, peer: SocketAddr, download: bool) -> f64 {
    let mut stream = connect(core, peer.port()).await;
    let mut buffer = vec![0; 256 * 1024];
    let start = Instant::now();
    stream.write_u8(u8::from(download)).await.unwrap();
    let mut left = TRANSFER;
    while left > 0 {
        let length = left.min(buffer.len());
        left -= if download {
            let read = stream.read(&mut buffer[..length]).await.unwrap();
            assert!(read > 0, "ended early");
            read
        } else {
            stream.write_all(&buffer[..length]).await.unwrap();
            length
        };
    }
    assert_eq!(stream.read_u8().await.unwrap(), 1);
    let seconds = start.elapsed().as_secs_f64();
    TRANSFER as f64 * 8.0 / seconds / 1e9
}

/// The processor seconds a process has used, from Linux's accounting, in
/// ticks of 10 ms; zero elsewhere.
fn processor_seconds(process: u32) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).unwrap_or_default();
    let fields = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
    let ticks: u64 = fields
        .split_whitespace()
        .skip(11)
        .take(2)
        .filter_map(|field| field.parse::<u64>().ok())
        .sum();
    ticks as f64 / 100.0
}

/// Each run of a line, its middle one, and the processor time the client (with
/// the two ends of the transfer) and the server spend on a run.
async fn measure(name: &str, core: &Core, peer: SocketAddr, server: &Server) {
    for (direction, download) in [("download", true), ("upload", false)] {
        let mut runs = Vec::new();
        let (client, served) = (std::process::id(), server.child.id());
        let before = (processor_seconds(client), processor_seconds(served));
        for _ in 0..5 {
            runs.push(transfer(core, peer, download).await);
        }
        let client = (processor_seconds(client) - before.0) / 5.0;
        let served = (processor_seconds(served) - before.1) / 5.0;
        let all: Vec<String> = runs.iter().map(|run| format!("{run:.2}")).collect();
        runs.sort_by(f64::total_cmp);
        println!(
            "speed {name} {direction}: median {:.2} Gbit/s (runs {}); \
             processor s/GiB client {client:.2}, server {served:.2}",
            runs[runs.len() / 2],
            all.join(", ")
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs SING_BOX_BINARY and MIHOMO_BINARY; a release build"]
async fn speed() {
    let identity = tls::identity();
    let (peer, peer_task) = bulk_peer().await;
    let anytls = sing_box("anytls", sing_box_tls(), json!({}), Some(&identity)).await;
    let trojan = sing_box("trojan", sing_box_tls(), json!({}), Some(&identity)).await;
    let other = mihomo(&identity).await;
    for (name, protocol, server) in [
        ("anytls to sing-box", "anytls", &anytls),
        ("trojan to sing-box", "trojan", &trojan),
        ("anytls to mihomo", "anytls", &other),
    ] {
        let mut core = core(protocol, server.address, pinned(&identity)).await;
        measure(name, &core, peer, server).await;
        core.stop().await.unwrap();
    }
    peer_task.abort();
}
