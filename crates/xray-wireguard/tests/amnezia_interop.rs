//! The outbound against amneziawg-go as a server (`scripts/interop/awg-peer`,
//! whose path is `AMNEZIAWG_PEER_BINARY`), over loopback: plain WireGuard and
//! AmneziaWG 1.0 to 3.1, with echo over TCP and UDP and bulk data both
//! ways.
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};
use xray_proxy::wireguard::{Amnezia, AmneziaFields, KeyMaterial};
use xray_wireguard::{Client, Config, PeerConfig};

const CLIENT: [u8; 32] = [0x42; 32];
const SERVER: [u8; 32] = [0x53; 32];
const CHUNK: usize = 64 * 1024;

/// One set of parameters, as the client's configuration and as the server's.
#[derive(Clone, Copy, Default)]
struct Version {
    name: &'static str,
    fields: AmneziaFields<'static>,
}

const NONE: AmneziaFields<'static> = AmneziaFields {
    jc: None,
    jmin: None,
    jmax: None,
    s: [None; 4],
    h: [None; 4],
    i: [""; 5],
    header_protection_key: "",
    content_padding_addition: "",
    random_trailers: false,
    disable_cookies: false,
    rekey_after_time: "",
    rekey_timeout: "",
    reject_after_time: "",
    keepalive_timeout: "",
    max_handshake_attempts: "",
};

const PLAIN: Version = Version {
    name: "plain WireGuard",
    fields: NONE,
};
const V1_0: Version = Version {
    name: "AmneziaWG 1.0",
    fields: AmneziaFields {
        jc: Some(4),
        jmin: Some(40),
        jmax: Some(70),
        s: [Some(15), Some(20), None, None],
        h: [
            Some("100000"),
            Some("200000"),
            Some("300000"),
            Some("400000"),
        ],
        i: [""; 5],
        ..NONE
    },
};
const V1_5: Version = Version {
    name: "AmneziaWG 1.5",
    fields: AmneziaFields {
        jc: Some(4),
        jmin: Some(40),
        jmax: Some(70),
        s: [None; 4],
        h: [None; 4],
        i: [
            "<b 0xc700000001><r 16>",
            "<b 0x0102><t><rc 8><rd 8>",
            "<r 1000>",
            "<dz 32><b ff>",
            "<b 0xdeadbeef>",
        ],
        ..NONE
    },
};
const V2_0: Version = Version {
    name: "AmneziaWG 2.0",
    fields: AmneziaFields {
        jc: Some(4),
        jmin: Some(40),
        jmax: Some(70),
        s: [Some(15), Some(20), Some(25), Some(16)],
        h: [
            Some("100000-200000"),
            Some("300000-400000"),
            Some("500000-600000"),
            Some("700000-4294967295"),
        ],
        i: ["<b 0xc700000001><r 16>", "<r 40>", "", "", ""],
        ..NONE
    },
};

const KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
const HEADER_PROTECTION: Version = Version {
    name: "header protection",
    fields: AmneziaFields {
        s: [Some(12), Some(12), Some(12), Some(12)],
        header_protection_key: KEY,
        ..NONE
    },
};
/// What AmneziaVPN gives a new server.
const AMNEZIA_VPN: Version = Version {
    name: "AmneziaVPN's defaults",
    fields: AmneziaFields {
        jc: Some(5),
        jmin: Some(10),
        jmax: Some(50),
        s: [Some(72), Some(72), Some(72), Some(72)],
        header_protection_key: KEY,
        random_trailers: true,
        disable_cookies: true,
        rekey_after_time: "100-120",
        rekey_timeout: "3-7",
        reject_after_time: "150-180",
        keepalive_timeout: "5-15",
        max_handshake_attempts: "15-20",
        ..NONE
    },
};
/// What 3x-ui generates: every field at once.
const X3UI: Version = Version {
    name: "3x-ui's generator",
    fields: AmneziaFields {
        jc: Some(7),
        jmin: Some(50),
        jmax: Some(1000),
        s: [Some(51), Some(77), Some(33), Some(19)],
        h: [
            Some("100000-200000"),
            Some("300000-400000"),
            Some("500000-600000"),
            Some("700000-800000"),
        ],
        i: ["<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>", "", "", "", ""],
        header_protection_key: KEY,
        content_padding_addition: "10-100",
        random_trailers: true,
        disable_cookies: true,
        rekey_after_time: "100-120",
        rekey_timeout: "3-7",
        reject_after_time: "150-180",
        keepalive_timeout: "5-15",
        max_handshake_attempts: "15-20",
    },
};
const WIDE_HEADERS: Version = Version {
    name: "trailers and wide header ranges",
    fields: AmneziaFields {
        s: [Some(12), Some(12), Some(12), Some(12)],
        h: [
            Some("5-1000000000"),
            Some("1000000001-2000000000"),
            Some("2000000001-3000000000"),
            Some("3000000001-4294967295"),
        ],
        random_trailers: true,
        ..NONE
    },
};
/// Keys that are replaced every few seconds.
const SHORT_TIMES: Version = Version {
    name: "short times",
    fields: AmneziaFields {
        s: [Some(20), Some(20), Some(20), Some(20)],
        header_protection_key: KEY,
        content_padding_addition: "1-40",
        random_trailers: true,
        rekey_after_time: "3-4",
        rekey_timeout: "1-2",
        reject_after_time: "20",
        keepalive_timeout: "2-3",
        max_handshake_attempts: "3",
        ..NONE
    },
};

struct Server {
    child: Child,
    endpoint: SocketAddr,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn server(version: Version) -> Server {
    server_with(version, None)
}

fn server_with(version: Version, keepalive: Option<&str>) -> Server {
    let binary = std::env::var_os("AMNEZIAWG_PEER_BINARY")
        .expect("AMNEZIAWG_PEER_BINARY: see scripts/interop/awg-peer");
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let client = PublicKey::from(&StaticSecret::from(CLIENT));
    let mut uapi = format!("private_key={}\nlisten_port=0\n", hex(&SERVER));
    let fields = version.fields;
    let [s1, s2, s3, s4] = fields.s;
    for (key, value) in [
        ("jc", fields.jc),
        ("jmin", fields.jmin),
        ("jmax", fields.jmax),
        ("s1", s1),
        ("s2", s2),
        ("s3", s3),
        ("s4", s4),
    ] {
        if let Some(value) = value {
            uapi += &format!("{key}={value}\n");
        }
    }
    for (number, header) in fields.h.iter().enumerate() {
        if let Some(header) = header {
            uapi += &format!("h{}={header}\n", number + 1);
        }
    }
    for (number, signature) in fields.i.iter().enumerate() {
        if !signature.is_empty() {
            uapi += &format!("i{}={signature}\n", number + 1);
        }
    }
    if !fields.header_protection_key.is_empty() {
        let key = STANDARD.decode(fields.header_protection_key).unwrap();
        uapi += &format!("header_protection_key={}\n", hex(&key));
    }
    for (key, value) in [
        ("content_padding_addition", fields.content_padding_addition),
        ("rekey_after_time", fields.rekey_after_time),
        ("rekey_timeout", fields.rekey_timeout),
        ("reject_after_time", fields.reject_after_time),
        ("keepalive_timeout", fields.keepalive_timeout),
        ("max_handshake_attempts", fields.max_handshake_attempts),
    ] {
        if !value.is_empty() {
            uapi += &format!("{key}={value}\n");
        }
    }
    for (key, value) in [
        ("random_trailers", fields.random_trailers),
        ("disable_cookies", fields.disable_cookies),
    ] {
        if value {
            uapi += &format!("{key}=true\n");
        }
    }
    uapi += &format!(
        "public_key={}\nallowed_ip=10.44.0.2/32\n",
        hex(client.as_bytes())
    );
    if let Some(keepalive) = keepalive {
        uapi += &format!("persistent_keepalive_interval={keepalive}\n");
    }
    uapi += "up\n";
    let stdin = child.stdin.as_mut().unwrap();
    stdin.write_all(uapi.as_bytes()).unwrap();
    stdin.flush().unwrap();
    // With a keepalive the peer complains, before it says where it listens,
    // that it knows no endpoint yet.
    let mut said = BufReader::new(child.stdout.take().unwrap()).lines();
    let port: u16 = said
        .find_map(|line| line.unwrap().strip_prefix("LISTEN ")?.trim().parse().ok())
        .expect("the peer did not say where it listens");
    Server {
        child,
        endpoint: SocketAddr::from(([127, 0, 0, 1], port)),
    }
}

async fn client(server: &Server, version: Version) -> Client {
    client_with(server, version, (0, 0)).await
}

async fn client_with(server: &Server, version: Version, keepalive: (u16, u16)) -> Client {
    let public = PublicKey::from(&StaticSecret::from(SERVER));
    Client::start(
        Config {
            secret_key: KeyMaterial::parse(&STANDARD.encode(CLIENT)).unwrap(),
            peers: vec![PeerConfig {
                public_key: KeyMaterial::parse(&STANDARD.encode(public.as_bytes())).unwrap(),
                preshared_key: None,
                endpoint: server.endpoint,
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                keepalive: keepalive.0,
                keepalive_max: keepalive.1,
            }],
            addresses: vec!["10.44.0.2".parse().unwrap()],
            mtu: 1420,
            reserved: None,
            amnezia: Amnezia::new(version.fields).unwrap(),
        },
        None,
    )
    .await
    .unwrap()
}

fn service(port: u16) -> SocketAddr {
    SocketAddr::from(([10, 77, 0, 1], port))
}

/// `length` patterned bytes to the echo and back, the two directions at once.
async fn tcp_echo(client: &Client, length: usize) {
    let stream = client.connect(service(7)).await.unwrap();
    let (mut read, mut write) = tokio::io::split(stream);
    let sent: Vec<u8> = (0..length).map(|i| (i * 31 + i / 251) as u8).collect();
    let mut received = vec![0; length];
    let (wrote, read) = tokio::join!(write.write_all(&sent), read.read_exact(&mut received));
    wrote.unwrap();
    read.unwrap();
    assert!(received == sent, "the echo differs");
}

async fn udp_echo(client: &Client) {
    let session = client.open_udp(service(7)).await.unwrap();
    for length in [1, 32, 1200, 1392] {
        let sent = vec![length as u8; length];
        // UDP may lose a datagram, above all the first ones of a tunnel.
        let mut answered = false;
        for _ in 0..5 {
            session.send(&sent).await.unwrap();
            if let Ok(received) = timeout(Duration::from_secs(1), session.recv()).await {
                assert_eq!(&received.unwrap()[..], &sent[..]);
                answered = true;
                break;
            }
        }
        assert!(answered, "no answer to {length} bytes");
    }
}

async fn interoperates(version: Version) {
    let server = server(version);
    timeout(Duration::from_secs(60), async {
        let client = client(&server, version).await;
        udp_echo(&client).await;
        tcp_echo(&client, 8 * 1024 * 1024).await;
        client.shutdown().await;
    })
    .await
    .unwrap_or_else(|_| panic!("{}: not done in time", version.name));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AMNEZIAWG_PEER_BINARY (scripts/interop/awg-peer)"]
async fn plain_wireguard_against_amneziawg_go() {
    interoperates(PLAIN).await;
}
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AMNEZIAWG_PEER_BINARY (scripts/interop/awg-peer)"]
async fn amneziawg_1_0_against_amneziawg_go() {
    interoperates(V1_0).await;
}
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AMNEZIAWG_PEER_BINARY (scripts/interop/awg-peer)"]
async fn amneziawg_1_5_against_amneziawg_go() {
    interoperates(V1_5).await;
}
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AMNEZIAWG_PEER_BINARY (scripts/interop/awg-peer)"]
async fn amneziawg_2_0_against_amneziawg_go() {
    interoperates(V2_0).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AMNEZIAWG_PEER_BINARY (scripts/interop/awg-peer)"]
async fn header_protection_against_amneziawg_go() {
    interoperates(HEADER_PROTECTION).await;
}
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AMNEZIAWG_PEER_BINARY (scripts/interop/awg-peer)"]
async fn amneziavpn_defaults_against_amneziawg_go() {
    interoperates(AMNEZIA_VPN).await;
}
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AMNEZIAWG_PEER_BINARY (scripts/interop/awg-peer)"]
async fn everything_3x_ui_generates_against_amneziawg_go() {
    interoperates(X3UI).await;
}
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AMNEZIAWG_PEER_BINARY (scripts/interop/awg-peer)"]
async fn trailers_with_wide_header_ranges_against_amneziawg_go() {
    interoperates(WIDE_HEADERS).await;
}

/// Data flows while both sides replace their keys every few seconds.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AMNEZIAWG_PEER_BINARY (scripts/interop/awg-peer); takes 40 seconds"]
async fn keys_are_replaced_under_load_against_amneziawg_go() {
    let server = server(SHORT_TIMES);
    timeout(Duration::from_secs(90), async {
        let client = client(&server, SHORT_TIMES).await;
        let started = Instant::now();
        let mut rounds = 0;
        // Past the rejection age twice over: a session that was not replaced
        // would carry nothing.
        while started.elapsed() < Duration::from_secs(45) {
            tcp_echo(&client, 1024 * 1024).await;
            udp_echo(&client).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            rounds += 1;
        }
        assert!(rounds > 20, "{rounds} rounds");
        client.shutdown().await;
    })
    .await
    .expect("not done in time");
}

/// An idle tunnel that both sides keep open with keepalives drawn from a
/// range, then data again on the same flow.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires AMNEZIAWG_PEER_BINARY (scripts/interop/awg-peer); takes 40 seconds"]
async fn an_idle_tunnel_lives_on_keepalives_against_amneziawg_go() {
    let server = server_with(SHORT_TIMES, Some("3-5"));
    timeout(Duration::from_secs(90), async {
        let client = client_with(&server, SHORT_TIMES, (2, 4)).await;
        let mut stream = client.connect(service(7)).await.unwrap();
        for round in 0u8..2 {
            let sent = vec![round + 1; 4000];
            let mut received = vec![0; sent.len()];
            stream.write_all(&sent).await.unwrap();
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, sent);
            tokio::time::sleep(Duration::from_secs(35)).await;
        }
        udp_echo(&client).await;
        client.shutdown().await;
    })
    .await
    .expect("not done in time");
}

async fn download(client: &Client, length: Duration) -> f64 {
    let mut stream = client.connect(service(19)).await.unwrap();
    let mut buffer = vec![0; CHUNK];
    let (start, mut total) = (Instant::now(), 0);
    while start.elapsed() < length {
        let n = stream.read(&mut buffer).await.unwrap();
        assert!(n > 0, "the download ended");
        total += n;
    }
    total as f64 * 8.0 / start.elapsed().as_secs_f64() / 1e9
}

/// What the sink says it received, over the time until it said so.
async fn upload(client: &Client, length: Duration) -> f64 {
    let mut stream = client.connect(service(9)).await.unwrap();
    let mut buffer = vec![0; 4 + CHUNK];
    buffer[..4].copy_from_slice(&(CHUNK as u32).to_be_bytes());
    let (start, mut sent) = (Instant::now(), 0u64);
    while start.elapsed() < length {
        stream.write_all(&buffer).await.unwrap();
        sent += CHUNK as u64;
    }
    stream.write_all(&[0; 4]).await.unwrap();
    stream.flush().await.unwrap();
    let total = stream.read_u64().await.unwrap();
    assert_eq!(total, sent);
    total as f64 * 8.0 / start.elapsed().as_secs_f64() / 1e9
}

/// `cargo test --release ... speed -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement; requires AMNEZIAWG_PEER_BINARY"]
async fn speed_of_a_download_and_an_upload() {
    let seconds = std::env::var("AMNEZIAWG_SPEED_SECONDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(5);
    let length = Duration::from_secs(seconds);
    for version in [PLAIN, V2_0, AMNEZIA_VPN, PLAIN, V2_0, AMNEZIA_VPN] {
        let server = server(version);
        timeout(length * 2 + Duration::from_secs(30), async {
            let client = client(&server, version).await;
            let down = download(&client, length).await;
            let up = upload(&client, length).await;
            println!(
                "{}: download {down:.3} Gbit/s, upload {up:.3} Gbit/s",
                version.name
            );
            client.shutdown().await;
        })
        .await
        .unwrap();
    }
}
