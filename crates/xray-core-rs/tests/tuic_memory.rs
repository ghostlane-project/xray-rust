//! Heap the core keeps for a TUIC outbound: its connection, an idle flow and
//! the most a bulk download holds, beside Hysteria's in the same core. A
//! phone's packet tunnel has about 50 MB for everything.
//!
//! The server is sing-box, a process of its own, and the clients and the
//! destination run on threads the counting allocator leaves out, so a figure
//! is the core's share.
//!
//! ```text
//! SING_BOX_BINARY=... cargo test --release -p xray-core-rs --test tuic_memory -- --ignored --nocapture
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use serde_json::{json, Value};
use xray_core_rs::{Core, TunRuntimeOptions, TunRuntimeProfile};
use xray_transport::{DnsResolver, TlsConnector, TransportDialer, TransportError};

struct NoNames;

#[async_trait]
impl DnsResolver for NoNames {
    async fn resolve(&self, domain: &str, _: u16) -> Result<SocketAddr, TransportError> {
        panic!("no name to resolve here, got {domain}");
    }
}

struct CountingAllocator;

static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

thread_local! {
    static COUNTED: Cell<bool> = const { Cell::new(false) };
}

fn count(change: isize) {
    if COUNTED.try_with(Cell::get).unwrap_or(false) {
        let live = LIVE.fetch_add(change, Ordering::Relaxed) + change;
        PEAK.fetch_max(live, Ordering::Relaxed);
    }
}

// SAFETY: every method forwards to `System` unchanged.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            count(layout.size() as isize);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            count(layout.size() as isize);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        count(-(layout.size() as isize));
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if !new.is_null() {
            count(new_size as isize - layout.size() as isize);
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

const FLOWS: usize = 64;
const BULK: usize = 256 * 1024 * 1024;
const STEP: Duration = Duration::from_secs(30);

const PASSWORD: &str = "synthetic-memory-password";

/// sing-box with a TUIC and a Hysteria inbound.
struct Server {
    child: Child,
    directory: std::path::PathBuf,
    tuic: u16,
    hysteria: u16,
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

fn serve() -> Server {
    let binary = std::env::var("SING_BOX_BINARY").expect("SING_BOX_BINARY");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let (tuic, hysteria) = (free_port(), free_port());
    let directory = std::env::temp_dir().join(format!("tuic-memory-{tuic}"));
    std::fs::create_dir_all(&directory).unwrap();
    let path = |name: &str| directory.join(name).display().to_string();
    for (name, label, der) in [
        ("cert.pem", "CERTIFICATE", cert.cert.der().to_vec()),
        ("key.pem", "PRIVATE KEY", cert.signing_key.serialize_der()),
    ] {
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<_> = body
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        let pem = format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        );
        std::fs::write(path(name), pem).unwrap();
    }
    let tls = json!({"enabled": true, "server_name": "localhost", "alpn": ["h3"],
        "certificate_path": path("cert.pem"), "key_path": path("key.pem")});
    let config = json!({"log": {"level": "warn"},
        "inbounds": [
            {"type": "tuic", "tag": "tuic", "listen": "127.0.0.1", "listen_port": tuic,
                "users": [{"uuid": "00010203-0405-0607-0809-0a0b0c0d0e0f", "password": PASSWORD}],
                "congestion_control": "bbr", "tls": tls},
            {"type": "hysteria2", "tag": "hy2", "listen": "127.0.0.1", "listen_port": hysteria,
                "users": [{"password": PASSWORD}], "tls": tls}],
        "outbounds": [{"type": "direct"}]});
    std::fs::write(path("config.json"), config.to_string()).unwrap();
    let child = Command::new(binary)
        .args(["run", "-c", &path("config.json")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(1500));
    Server {
        child,
        directory,
        tuic,
        hysteria,
        connector: TlsConnector::with_pinned_client_config(Arc::new(client)),
    }
}

impl Server {
    fn profile(&self, protocol: &str) -> Value {
        let tls = json!({"serverName": "localhost", "alpn": ["h3"]});
        let outbound = if protocol == "tuic" {
            json!({"protocol": "tuic",
                "settings": {"address": "127.0.0.1", "port": self.tuic,
                    "uuid": "00010203-0405-0607-0809-0a0b0c0d0e0f", "password": PASSWORD},
                "streamSettings": {"network": "tuic", "security": "tls", "tlsSettings": tls}})
        } else {
            json!({"protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": self.hysteria},
                "streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": tls,
                    "hysteriaSettings": {"version": 2, "auth": PASSWORD}}})
        };
        json!({"inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
                "port": 0, "settings": {"auth": "noauth"}}],
            "outbounds": [outbound]})
    }
}

/// Answers `ping` with `pong` and waits, or sends [`BULK`] bytes for `bulk`.
fn spawn_destination() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            thread::spawn(move || {
                let mut request = [0; 4];
                if stream.read_exact(&mut request).is_err() {
                    return;
                }
                if &request == b"bulk" {
                    let chunk = vec![7; 64 * 1024];
                    for _ in 0..BULK / chunk.len() {
                        if stream.write_all(&chunk).is_err() {
                            return;
                        }
                    }
                } else {
                    let _ = stream.write_all(b"pong");
                }
                let _ = stream.read(&mut request);
            });
        }
    });
    address
}

fn open(proxy: SocketAddr, destination: SocketAddr, request: &[u8; 4]) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).unwrap();
    stream.set_read_timeout(Some(STEP)).unwrap();
    stream.write_all(&[5, 1, 0]).unwrap();
    stream.read_exact(&mut [0; 2]).unwrap();
    let mut connect = vec![5, 1, 0, 1, 127, 0, 0, 1];
    connect.extend_from_slice(&destination.port().to_be_bytes());
    stream.write_all(&connect).unwrap();
    stream.read_exact(&mut [0; 10]).unwrap();
    stream.write_all(request).unwrap();
    stream
}

fn open_idle(proxy: SocketAddr, destination: SocketAddr) -> TcpStream {
    let mut stream = open(proxy, destination, b"ping");
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"pong");
    stream
}

fn settled() -> isize {
    let deadline = Instant::now() + STEP;
    let mut last = LIVE.load(Ordering::Relaxed);
    let mut same = 0;
    while same < 30 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
        let now = LIVE.load(Ordering::Relaxed);
        same = if (now - last).abs() < 512 {
            same + 1
        } else {
            0
        };
        last = now;
    }
    last
}

fn closed(core: &Core) {
    let deadline = Instant::now() + STEP;
    while !core.connection_snapshot().connections.is_empty() {
        assert!(Instant::now() < deadline, "connections stay open");
        thread::sleep(Duration::from_millis(10));
    }
}

struct Figures {
    connection: isize,
    idle_flow: isize,
    download_peak: isize,
}

fn measure(server: &Server, protocol: &'static str) -> Figures {
    let profile = server.profile(protocol);
    let connector = server.connector.clone();
    let destination = spawn_destination();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .on_thread_start(|| COUNTED.set(true))
        .enable_all()
        .build()
        .unwrap();
    let config = xray_config::parse_xray_json(&profile.to_string())
        .unwrap()
        .config;
    let mut core = Core::with_runtime_dependencies_and_tun_options(
        config,
        Arc::new(NoNames),
        Arc::new(TransportDialer::with_tls_connector(connector)),
        TunRuntimeOptions {
            profile: TunRuntimeProfile::Mobile,
            ..Default::default()
        },
    )
    .unwrap();
    runtime.block_on(core.start()).unwrap();
    let proxy = core.inbound_addr(Some("socks-in")).unwrap();

    let started = settled();
    drop(open_idle(proxy, destination));
    closed(&core);
    let connection = settled() - started;

    drop(
        (0..FLOWS)
            .map(|_| open_idle(proxy, destination))
            .collect::<Vec<_>>(),
    );
    closed(&core);
    let before = settled();
    let flows: Vec<_> = (0..FLOWS).map(|_| open_idle(proxy, destination)).collect();
    let idle_flow = (settled() - before) / FLOWS as isize;
    drop(flows);
    closed(&core);

    // The most of three downloads: how much waits in the windows varies.
    let mut download_peak = 0;
    for _ in 0..3 {
        let before = settled();
        PEAK.store(before, Ordering::Relaxed);
        let mut download = open(proxy, destination, b"bulk");
        let mut chunk = vec![0; 64 * 1024];
        let mut left = BULK;
        while left > 0 {
            let count = download.read(&mut chunk).unwrap();
            assert!(count > 0, "{left} bytes short");
            left -= count;
        }
        let peak = PEAK.load(Ordering::Relaxed) - before;
        println!("{protocol}: a download held {peak} B");
        download_peak = download_peak.max(peak);
        drop(download);
        closed(&core);
    }
    runtime.block_on(core.stop()).unwrap();
    println!(
        "{protocol}: connection {connection} B, idle flow {idle_flow} B, \
         download peak {download_peak} B over the connection"
    );
    Figures {
        connection,
        idle_flow,
        download_peak,
    }
}

#[test]
#[ignore = "needs SING_BOX_BINARY and a release build"]
fn a_tuic_outbound_holds_no_more_than_a_hysteria_one() {
    let server = serve();
    let hysteria = measure(&server, "hysteria");
    let tuic = measure(&server, "tuic");
    assert!(tuic.connection <= hysteria.connection + 256 * 1024);
    assert!(tuic.idle_flow <= hysteria.idle_flow + 1024);
    assert!(tuic.download_peak <= hysteria.download_peak + 2 * 1024 * 1024);
}
