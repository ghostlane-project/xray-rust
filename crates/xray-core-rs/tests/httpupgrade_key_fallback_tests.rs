//! The HTTPUpgrade keyless fallback (`xray_transport::httpupgrade_key_fallback`)
//! through a running core: a Trojan line over HTTPUpgrade and TLS to a server
//! that answers as sing-box's HTTPUpgrade server does, 404 to an upgrade that
//! has a `Sec-WebSocket-Key` and 101 to one that has none.
//!
//! The server counts the TLS handshakes it completes, so a retry that were to
//! reuse the first connection's session, or to skip TLS, would show. The
//! memory is the process's and `Core::reset_network` empties it.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::json;
use sha2::{Digest, Sha224};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use xray_config::parse_xray_json;
use xray_core_rs::Core;

const DEADLINE: Duration = Duration::from_secs(10);
const PASSWORD: &str = "a loopback trojan password";
const SWITCHING: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
const NOT_FOUND: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";

struct Task(tokio::task::JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Server {
    addr: SocketAddr,
    /// TLS handshakes completed.
    handshakes: Arc<AtomicUsize>,
    /// The upgrade request of each handshaken connection, in order.
    requests: Arc<Mutex<Vec<String>>>,
    _task: Task,
}

/// A TLS server whose HTTPUpgrade side answers as sing-box does. When the
/// upgrade is accepted it reads Trojan's request and echoes what follows.
async fn server() -> Server {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::ALL_VERSIONS)
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![generated.cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            generated.signing_key.serialize_der(),
        )),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handshakes = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (counted, seen) = (handshakes.clone(), requests.clone());
    let task = Task(tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let (acceptor, counted, seen) = (acceptor.clone(), counted.clone(), seen.clone());
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(socket).await else {
                    return;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => head.extend_from_slice(&chunk[..read]),
                    }
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let keyed = text.to_ascii_lowercase().contains("\r\nsec-websocket-key:");
                seen.lock().unwrap().push(text);
                if keyed {
                    let _ = stream.write_all(NOT_FOUND).await;
                    return;
                }
                if stream.write_all(SWITCHING).await.is_err() {
                    return;
                }
                // Trojan: the password's SHA-224 in hex, CRLF, the command,
                // the address and port, CRLF; then an echo.
                let mut token = [0; 56];
                if stream.read_exact(&mut token).await.is_err() {
                    return;
                }
                let expected: String = Sha224::digest(PASSWORD.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                assert_eq!(token[..], *expected.as_bytes(), "the configured password");
                let mut crlf_command_type = [0; 4];
                if stream.read_exact(&mut crlf_command_type).await.is_err() {
                    return;
                }
                let length = match crlf_command_type[3] {
                    1 => 4,
                    4 => 16,
                    3 => usize::from(stream.read_u8().await.unwrap_or(0)),
                    other => panic!("Trojan address type {other}"),
                };
                if stream.read_exact(&mut vec![0; length + 4]).await.is_err() {
                    return;
                }
                while let Ok(read) = stream.read(&mut chunk).await {
                    if read == 0 || stream.write_all(&chunk[..read]).await.is_err() {
                        return;
                    }
                }
            });
        }
    }));
    Server {
        addr,
        handshakes,
        requests,
        _task: task,
    }
}

/// A SOCKS CONNECT through the core and a line sent: whether it came back.
async fn carried(core: &Core) -> bool {
    let socks = core.inbound_addr(Some("socks-in")).unwrap();
    let attempt = async {
        let mut stream = TcpStream::connect(socks).await.ok()?;
        stream.write_all(&[5, 1, 0]).await.ok()?;
        let mut hello = [0; 2];
        stream.read_exact(&mut hello).await.ok()?;
        stream
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 9])
            .await
            .ok()?;
        let mut reply = [0; 10];
        stream.read_exact(&mut reply).await.ok()?;
        if reply[1] != 0 {
            return None;
        }
        stream.write_all(b"through the core").await.ok()?;
        let mut back = [0; 16];
        stream.read_exact(&mut back).await.ok()?;
        Some(&back == b"through the core")
    };
    timeout(DEADLINE, attempt)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

fn has_key(request: &str) -> bool {
    request
        .to_ascii_lowercase()
        .contains("\r\nsec-websocket-key:")
}

#[tokio::test]
async fn a_trojan_line_over_httpupgrade_and_tls_redials_without_the_key_and_remembers() {
    let server = server().await;
    let config = json!({
        "inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":0,
            "settings":{"auth":"noauth","udp":false}}],
        "outbounds":[{"tag":"proxy","protocol":"trojan",
            "settings":{"address":server.addr.ip().to_string(),"port":server.addr.port(),
                "password":PASSWORD},
            "streamSettings":{"network":"httpupgrade","security":"tls",
                "tlsSettings":{"serverName":"localhost","allowInsecure":true},
                "httpupgradeSettings":{"path":"/line","host":"front.example"}}}]
    });
    let parsed = parse_xray_json(&config.to_string()).expect("the config parses");
    let mut core = Core::new(parsed.config).expect("the core takes the config");
    core.start().await.expect("the core starts");

    // The first flow: a keyed upgrade the server refuses, then a new TCP
    // connection with a TLS handshake of its own, and the keyless upgrade.
    assert!(
        carried(&core).await,
        "the line carries through the fallback"
    );
    assert_eq!(
        server.handshakes.load(Ordering::SeqCst),
        2,
        "the retry makes a fresh TLS handshake"
    );
    {
        let requests = server.requests.lock().unwrap();
        assert!(has_key(&requests[0]) && !has_key(&requests[1]));
        assert!(requests[1].contains("\r\nHost: front.example\r\n"));
    }

    // The next flow starts keyless: one connection.
    assert!(carried(&core).await);
    assert_eq!(server.handshakes.load(Ordering::SeqCst), 3);
    assert!(!has_key(&server.requests.lock().unwrap()[2]));

    // A change of network makes the core forget it.
    core.reset_network();
    assert!(carried(&core).await);
    assert_eq!(server.handshakes.load(Ordering::SeqCst), 5);
    {
        let requests = server.requests.lock().unwrap();
        assert!(has_key(&requests[3]), "keyed first again after the reset");
        assert!(!has_key(&requests[4]));
    }

    core.stop().await.unwrap();
}

#[tokio::test]
async fn a_config_that_sets_the_websocket_key_is_not_retried_through_the_core() {
    let server = server().await;
    let config = json!({
        "inbounds":[{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":0,
            "settings":{"auth":"noauth","udp":false}}],
        "outbounds":[{"tag":"proxy","protocol":"trojan",
            "settings":{"address":server.addr.ip().to_string(),"port":server.addr.port(),
                "password":PASSWORD},
            "streamSettings":{"network":"httpupgrade","security":"tls",
                "tlsSettings":{"serverName":"localhost","allowInsecure":true},
                "httpupgradeSettings":{"path":"/line","host":"front.example",
                    "headers":{"Sec-WebSocket-Key":"dGhlIHNhbXBsZSBub25jZQ=="}}}}]
    });
    let parsed = parse_xray_json(&config.to_string()).expect("the config parses");
    let mut core = Core::new(parsed.config).expect("the core takes the config");
    core.start().await.expect("the core starts");

    assert!(!carried(&core).await, "the user's request is refused");
    assert_eq!(
        server.handshakes.load(Ordering::SeqCst),
        1,
        "once, as written"
    );

    core.stop().await.unwrap();
}
