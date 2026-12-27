//! The HTTPUpgrade keyless fallback (`xray_transport::httpupgrade_key_fallback`),
//! from the dialer to a server and back.
//!
//! The core's HTTPUpgrade request carries `Sec-Websocket-Key` and
//! `Sec-Websocket-Version` when the config set none, as Xray-core's client
//! does today. sing-box's HTTPUpgrade server answers 404 to any request that
//! has a `Sec-WebSocket-Key`, and Xray up to v26.4.25 sent none. When the
//! keyed upgrade is refused (a status other than 101, or a close before any
//! response head), the dial opens one more connection and sends the upgrade
//! without the two headers; where that works the dial remembers it for the
//! server, host and path.
//!
//! The servers here are small listeners on loopback that record each
//! connection's request head and answer by mode. The memory under test is the
//! process's, so the tests take turns; each server has a port of its own, and
//! so a key of its own.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::{
    stream::{HttpUpgradeConfig, TransportLayer},
    BoxedTransportStream, ConnectorConfig, TransportDialer, TransportError,
};

const DEADLINE: Duration = Duration::from_secs(10);

/// The memory under test is the process's, so the tests take turns.
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SWITCHING: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
const NOT_FOUND: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
const FORBIDDEN: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
const BAD_GATEWAY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
const TOO_MANY: &[u8] = b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n";
const FOUND: &[u8] = b"HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 0\r\n\r\n";

/// How a server answers an upgrade.
#[derive(Clone, Copy)]
enum Mode {
    /// sing-box's HTTPUpgrade server: 404 and close when the request has a
    /// `Sec-WebSocket-Key` (any spelling), 101 when it has not.
    SingBox,
    /// As `SingBox`, but the keyed request is closed with no response.
    SingBoxClosing,
    /// 101 only when the request has the key; 404 otherwise.
    NeedsKey,
    /// 404 with the key, 403 without: neither is accepted.
    RefusesBoth,
    /// Reads the request and resets the connection.
    Resets,
    /// Reads the request and never answers.
    Silent,
    /// 101 with a `Connection` header the client's validation refuses.
    BadSwitch,
    /// Answers every upgrade with these bytes and closes: a status that is no
    /// refusal of the upgrade by the server (a gateway's 502, a 429, a
    /// redirect).
    Answers(&'static [u8]),
}

struct Server {
    addr: SocketAddr,
    mode: Arc<Mutex<Mode>>,
    /// Each connection's request head, in the order they came; empty for a
    /// connection that sent none.
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    async fn spawn(mode: Mode) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the server");
        let addr = listener.local_addr().expect("the server's address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let current = Arc::new(Mutex::new(mode));
        let served_by = current.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let index = {
                    let mut seen = seen.lock().expect("the server's log");
                    seen.push(String::new());
                    seen.len() - 1
                };
                let mode = *served_by.lock().expect("the server's mode");
                tokio::spawn(serve(stream, mode, seen.clone(), index));
            }
        });
        Self {
            addr,
            mode: current,
            requests,
        }
    }

    fn set_mode(&self, mode: Mode) {
        *self.mode.lock().expect("the server's mode") = mode;
    }

    fn target(&self) -> Target {
        Target::new(
            TargetAddr::Ip(self.addr.ip()),
            self.addr.port(),
            Network::Tcp,
        )
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().expect("the server's log").clone()
    }
}

async fn serve(mut stream: TcpStream, mode: Mode, log: Arc<Mutex<Vec<String>>>, index: usize) {
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(read) => head.extend_from_slice(&chunk[..read]),
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    log.lock().expect("the server's log")[index] = text.clone();
    let keyed = text.to_ascii_lowercase().contains("\r\nsec-websocket-key:");
    let switch = match mode {
        Mode::SingBox | Mode::SingBoxClosing => {
            if keyed {
                if matches!(mode, Mode::SingBox) {
                    let _ = stream.write_all(NOT_FOUND).await;
                }
                return;
            }
            true
        }
        Mode::NeedsKey => {
            if !keyed {
                let _ = stream.write_all(NOT_FOUND).await;
                return;
            }
            true
        }
        Mode::RefusesBoth => {
            let _ = stream
                .write_all(if keyed { NOT_FOUND } else { FORBIDDEN })
                .await;
            return;
        }
        Mode::Resets => {
            // A zero linger makes the close a reset, which is the point.
            #[allow(deprecated)]
            let _ = stream.set_linger(Some(Duration::ZERO));
            return;
        }
        Mode::Silent => {
            tokio::time::sleep(DEADLINE).await;
            return;
        }
        Mode::Answers(bytes) => {
            let _ = stream.write_all(bytes).await;
            return;
        }
        Mode::BadSwitch => {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive\r\nUpgrade: websocket\r\n\r\n",
                )
                .await;
            return;
        }
    };
    if switch {
        if stream.write_all(SWITCHING).await.is_err() {
            return;
        }
        // After the 101 the connection is raw bytes: echo them.
        while let Ok(read) = stream.read(&mut chunk).await {
            if read == 0 || stream.write_all(&chunk[..read]).await.is_err() {
                return;
            }
        }
    }
}

fn config(headers: &[(&str, &str)]) -> HttpUpgradeConfig {
    HttpUpgradeConfig {
        path: "/line".to_owned(),
        host: "front.example".to_owned(),
        headers: headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
    }
}

async fn dial(
    server: &Server,
    config: &HttpUpgradeConfig,
) -> Result<BoxedTransportStream, TransportError> {
    let dialer = TransportDialer::system().expect("the system dialer");
    timeout(
        DEADLINE,
        dialer.connect_stream(
            &ConnectorConfig::Tcp,
            &TransportLayer::HttpUpgrade(config.clone()),
            &server.target(),
            &[server.addr],
            None,
        ),
    )
    .await
    .expect("the dial ends within the deadline")
}

/// The dialed stream carries bytes: the server echoes them.
async fn assert_carries(mut stream: BoxedTransportStream) {
    stream.write_all(b"through the line").await.expect("write");
    let mut back = [0u8; 16];
    timeout(DEADLINE, stream.read_exact(&mut back))
        .await
        .expect("the echo comes back")
        .expect("read");
    assert_eq!(&back, b"through the line");
}

fn forget_everything() {
    TransportDialer::system()
        .expect("the system dialer")
        .network_changes()
        .retire_pooled();
}

fn has_key(request: &str) -> bool {
    request
        .to_ascii_lowercase()
        .contains("\r\nsec-websocket-key:")
}

fn has_version(request: &str) -> bool {
    request
        .to_ascii_lowercase()
        .contains("\r\nsec-websocket-version:")
}

/// The request with its key and version lines taken out.
fn without_the_two(request: &str) -> String {
    request
        .split_inclusive("\r\n")
        .filter(|line| {
            let line = line.to_ascii_lowercase();
            !line.starts_with("sec-websocket-key:") && !line.starts_with("sec-websocket-version:")
        })
        .collect()
}

fn expect_rejected(
    result: Result<BoxedTransportStream, TransportError>,
    status_line: &str,
) -> String {
    match result {
        Ok(_) => panic!("the dial must fail"),
        Err(TransportError::HttpUpgradeRejected(message)) => {
            assert!(message.contains(status_line), "{message}");
            message
        }
        Err(other) => panic!("expected a rejected upgrade, got: {other}"),
    }
}

#[tokio::test]
async fn a_refused_keyed_upgrade_is_retried_once_on_a_new_connection_without_the_key() {
    let _turn = TURN.lock().await;
    forget_everything();
    let server = Server::spawn(Mode::SingBox).await;

    assert_carries(
        dial(&server, &config(&[]))
            .await
            .expect("the retry gets its 101"),
    )
    .await;

    let requests = server.requests();
    assert_eq!(requests.len(), 2, "one refused attempt and one retry");
    assert!(has_key(&requests[0]) && has_version(&requests[0]));
    assert!(
        requests[0].contains("Sec-Websocket-Key: "),
        "{}",
        requests[0]
    );
    assert!(!has_key(&requests[1]) && !has_version(&requests[1]));
    assert_eq!(
        requests[1],
        without_the_two(&requests[0]),
        "the retry is the first request less the two headers, nothing else changed"
    );
}

#[tokio::test]
async fn a_close_before_any_response_head_is_a_refusal_too() {
    let _turn = TURN.lock().await;
    forget_everything();
    let server = Server::spawn(Mode::SingBoxClosing).await;

    assert_carries(
        dial(&server, &config(&[]))
            .await
            .expect("the retry gets its 101"),
    )
    .await;

    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(has_key(&requests[0]) && !has_key(&requests[1]));
}

#[tokio::test]
async fn where_the_keyless_form_worked_later_dials_start_with_it() {
    let _turn = TURN.lock().await;
    forget_everything();
    let server = Server::spawn(Mode::SingBox).await;

    assert_carries(dial(&server, &config(&[])).await.expect("first dial")).await;
    assert_eq!(server.requests().len(), 2);
    assert_carries(dial(&server, &config(&[])).await.expect("second dial")).await;

    let requests = server.requests();
    assert_eq!(requests.len(), 3, "the second dial costs one connection");
    assert!(!has_key(&requests[2]) && !has_version(&requests[2]));
}

#[tokio::test]
async fn a_network_reset_makes_the_next_dial_start_keyed_again() {
    let _turn = TURN.lock().await;
    forget_everything();
    let server = Server::spawn(Mode::SingBox).await;

    assert_carries(dial(&server, &config(&[])).await.expect("first dial")).await;
    forget_everything();
    assert_carries(dial(&server, &config(&[])).await.expect("after the reset")).await;

    let requests = server.requests();
    assert_eq!(requests.len(), 4, "keyed and keyless again after the reset");
    assert!(
        has_key(&requests[2]),
        "the dial after the reset starts keyed"
    );
    assert!(!has_key(&requests[3]));
}

#[tokio::test]
async fn another_host_or_path_on_the_same_address_is_not_remembered_as_keyless() {
    let _turn = TURN.lock().await;
    forget_everything();
    let server = Server::spawn(Mode::SingBox).await;

    assert_carries(dial(&server, &config(&[])).await.expect("first dial")).await;
    let mut other_path = config(&[]);
    other_path.path = "/other".to_owned();
    assert_carries(dial(&server, &other_path).await.expect("other path")).await;
    let mut other_host = config(&[]);
    other_host.host = "other.example".to_owned();
    assert_carries(dial(&server, &other_host).await.expect("other host")).await;

    let requests = server.requests();
    assert_eq!(requests.len(), 6, "each line learns for itself");
    assert!(has_key(&requests[2]) && has_key(&requests[4]));
}

#[tokio::test]
async fn a_server_that_needs_the_key_costs_one_connection_and_nothing_is_remembered() {
    let _turn = TURN.lock().await;
    forget_everything();
    let server = Server::spawn(Mode::NeedsKey).await;

    assert_carries(dial(&server, &config(&[])).await.expect("keyed 101")).await;
    assert_carries(dial(&server, &config(&[])).await.expect("keyed 101")).await;

    let requests = server.requests();
    assert_eq!(requests.len(), 2, "one connection a dial");
    assert!(requests.iter().all(|request| has_key(request)));
}

#[tokio::test]
async fn a_config_that_sets_the_key_or_the_version_is_sent_as_written_once() {
    let _turn = TURN.lock().await;
    for headers in [
        &[("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")][..],
        &[("sec-websocket-key", "x")][..],
        &[("Sec-Websocket-Key", "")][..],
        &[("Sec-WebSocket-Version", "13")][..],
        &[("SEC-WEBSOCKET-VERSION", "13")][..],
    ] {
        forget_everything();
        let server = Server::spawn(Mode::SingBox).await;
        // A version alone is the user's request too: the core still adds
        // the key, and the server refuses that, once.
        expect_rejected(dial(&server, &config(headers)).await, "404");
        assert_eq!(server.requests().len(), 1, "no retry for {headers:?}");
    }
}

#[tokio::test]
async fn when_both_attempts_are_refused_the_first_ones_error_comes_back_and_nothing_is_remembered()
{
    let _turn = TURN.lock().await;
    forget_everything();
    let server = Server::spawn(Mode::RefusesBoth).await;

    let message = expect_rejected(dial(&server, &config(&[])).await, "404 Not Found");
    assert!(!message.contains("403"), "{message}");
    assert_eq!(server.requests().len(), 2);

    expect_rejected(dial(&server, &config(&[])).await, "404 Not Found");
    let requests = server.requests();
    assert_eq!(requests.len(), 4, "the next dial starts keyed again");
    assert!(has_key(&requests[2]));
}

#[tokio::test]
async fn a_reset_or_a_connect_failure_is_not_a_refusal() {
    let _turn = TURN.lock().await;
    forget_everything();
    let server = Server::spawn(Mode::Resets).await;
    match dial(&server, &config(&[])).await {
        Ok(_) => panic!("a reset connection must fail the dial"),
        Err(error) => assert!(
            !matches!(error, TransportError::HttpUpgradeRejected(_)),
            "{error}"
        ),
    }
    assert_eq!(server.requests().len(), 1, "no second attempt");

    // Nothing listens: the connect fails and is not tried a second time.
    let closed = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        listener.local_addr().unwrap()
    };
    let gone = Server {
        addr: closed,
        mode: Arc::new(Mutex::new(Mode::Silent)),
        requests: Arc::default(),
    };
    assert!(dial(&gone, &config(&[])).await.is_err());
}

#[tokio::test]
async fn a_status_that_is_not_the_servers_no_to_the_request_is_not_a_refusal() {
    // A gateway that cannot reach its origin, a server that asks for fewer
    // requests and a redirect say nothing about the key: a second connection
    // would only double the load on a line that is failing.
    let _turn = TURN.lock().await;
    for (answer, status_line) in [
        (BAD_GATEWAY, "502 Bad Gateway"),
        (TOO_MANY, "429 Too Many Requests"),
        (FOUND, "302 Found"),
    ] {
        forget_everything();
        let server = Server::spawn(Mode::Answers(answer)).await;
        expect_rejected(dial(&server, &config(&[])).await, status_line);
        expect_rejected(dial(&server, &config(&[])).await, status_line);
        let requests = server.requests();
        assert_eq!(requests.len(), 2, "{status_line}: one connection a dial");
        assert!(
            requests.iter().all(|request| has_key(request)),
            "{status_line}: nothing was remembered, both dials start keyed"
        );
    }
}

#[tokio::test]
async fn a_server_that_never_answers_gets_no_second_connection() {
    let _turn = TURN.lock().await;
    forget_everything();
    let server = Server::spawn(Mode::Silent).await;
    let silent = config(&[]);
    let attempt = dial(&server, &silent);
    assert!(
        timeout(Duration::from_millis(800), attempt).await.is_err(),
        "the dial waits for the answer"
    );
    assert_eq!(server.requests().len(), 1, "a silence is not a refusal");
}

#[tokio::test]
async fn a_failure_after_a_101_is_not_retried() {
    let _turn = TURN.lock().await;
    forget_everything();
    let server = Server::spawn(Mode::BadSwitch).await;
    expect_rejected(dial(&server, &config(&[])).await, "Connection header");
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn the_dialer_reports_the_retry_and_what_it_remembered() {
    use xray_transport::{
        httpupgrade_key_fallback::{remembered_lines, HTTPUPGRADE_KEY_MEMORY_TTL},
        HttpUpgradeKeyEvent, Refusal,
    };
    let _turn = TURN.lock().await;
    forget_everything();
    assert_eq!(remembered_lines(), 0);
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let dialer = TransportDialer::system()
        .expect("the system dialer")
        .with_httpupgrade_key_report(Arc::new(move |_, event| {
            sink.lock().expect("the events").push(event);
        }));
    let dial_with = |server: &Server| {
        let layer = TransportLayer::HttpUpgrade(config(&[]));
        let target = server.target();
        let addr = server.addr;
        let dialer = dialer.clone();
        async move {
            dialer
                .connect_stream(&ConnectorConfig::Tcp, &layer, &target, &[addr], None)
                .await
        }
    };

    let works = Server::spawn(Mode::SingBox).await;
    dial_with(&works).await.expect("the retry gets its 101");
    assert_eq!(remembered_lines(), 1);
    dial_with(&works).await.expect("the second dial");
    assert_eq!(
        *events.lock().expect("the events"),
        vec![
            HttpUpgradeKeyEvent::KeylessTried {
                refused: Refusal::Status(404)
            },
            HttpUpgradeKeyEvent::Remembered {
                ttl: HTTPUPGRADE_KEY_MEMORY_TTL
            },
        ],
        "the dial that starts keyless says nothing"
    );

    events.lock().expect("the events").clear();
    let refuses = Server::spawn(Mode::RefusesBoth).await;
    assert!(dial_with(&refuses).await.is_err());
    assert_eq!(
        *events.lock().expect("the events"),
        vec![
            HttpUpgradeKeyEvent::KeylessTried {
                refused: Refusal::Status(404)
            },
            HttpUpgradeKeyEvent::KeylessFailed {
                refused: Some(Refusal::Status(403))
            },
        ]
    );
    assert_eq!(remembered_lines(), 1, "the refused line is not remembered");

    forget_everything();
    assert_eq!(remembered_lines(), 0, "a reset empties the memory");
}

#[tokio::test]
async fn a_keyless_first_dial_that_fails_takes_the_line_out_of_the_memory() {
    let _turn = TURN.lock().await;
    forget_everything();
    // A server that took the keyless form once and then wants the key.
    let server = Server::spawn(Mode::SingBox).await;
    assert_carries(dial(&server, &config(&[])).await.expect("first dial")).await;
    server.set_mode(Mode::RefusesBoth);

    expect_rejected(dial(&server, &config(&[])).await, "403");
    let before = server.requests().len();
    expect_rejected(dial(&server, &config(&[])).await, "404");
    let requests = server.requests();
    assert!(!has_key(&requests[before - 1]), "that dial started keyless");
    assert!(has_key(&requests[before]), "the next one starts keyed");
}
