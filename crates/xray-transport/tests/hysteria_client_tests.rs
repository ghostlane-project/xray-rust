#[path = "hysteria/support.rs"]
mod support;
#[path = "support/turn_server.rs"]
mod turn_server;

use std::future::{pending, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use http::Response;
use support::{AUTH, DEADLINE};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;
use xray_proxy::hysteria::{decode_tcp_request, decode_udp_message};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::hysteria::{HysteriaClient, HysteriaConfig, HysteriaError, HysteriaWindows};
use xray_transport::{MemoryClass, SocketHandle, SocketProtector, TlsConnector};

#[derive(Clone, Copy)]
enum Mode {
    Good,
    Rejected,
    Malformed,
    AuthStall,
    TcpStall,
    EarlyData,
    Prefetch,
    HalfClose,
    TcpRejected,
    TcpMalformed,
    Udp,
    /// Answers every TCP request, then, once the client sends a byte, writes
    /// until the client's flow control stops it and reports how much it wrote.
    Hold,
    /// Answers every TCP request and echoes the stream.
    Echo,
    /// Answers every TCP request, then, once the client sends a byte, writes
    /// until the client stops the stream.
    Stream,
    /// Accepts the TCP stream and never reads it.
    Sink,
    /// Answers every TCP request and keeps its stream until the connection ends.
    Keep,
}

struct Mock {
    endpoint: quinn::Endpoint,
    driver: tokio::task::JoinHandle<()>,
    accepted: mpsc::Receiver<quinn::Connection>,
    tcp_cancelled: Arc<AtomicBool>,
    held: mpsc::UnboundedReceiver<usize>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"");
        self.driver.abort();
    }
}

impl Mock {
    fn start(mode: Mode) -> (Self, TlsConnector) {
        let identity = support::identity();
        let mut server = identity.server;
        // The streams a stock Hysteria server takes at once
        // (`MaxIncomingStreams`); quinn's own default is 100.
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(1024u32.into());
        if matches!(mode, Mode::Sink) {
            // Credit beyond any send window, so the client's own window is
            // what stops its writes.
            transport.stream_receive_window(quinn::VarInt::from_u32(16 << 20));
        }
        if matches!(mode, Mode::Keep) {
            // More than any client limit, so that limit is the one in force.
            transport.max_concurrent_bidi_streams(4096u32.into());
        }
        server.transport_config(Arc::new(transport));
        let endpoint = quinn::Endpoint::server(server, support::localhost()).unwrap();
        let accepting = endpoint.clone();
        let (tx, accepted) = mpsc::channel(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let tcp_cancelled = Arc::clone(&cancelled);
        let (held_tx, held) = mpsc::unbounded_channel();
        let driver = tokio::spawn(async move {
            let Ok(connection) = accepting.accept().await.unwrap().await else {
                return;
            };
            tx.send(connection.clone()).await.unwrap();
            let mut http3: h3::server::Connection<_, Bytes> =
                h3::server::Connection::new(h3_quinn::Connection::new(connection.clone()))
                    .await
                    .unwrap();
            let Ok(Some(request)) = http3.accept().await else {
                return;
            };
            let Ok((request, mut response)) = request.resolve_request().await else {
                return;
            };
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().authority().unwrap().as_str(), "hysteria");
            assert_eq!(request.uri().path(), "/auth");
            assert_eq!(request.headers()["hysteria-auth"], AUTH);
            assert_eq!(request.headers()["hysteria-cc-rx"], "0");
            let padding = request.headers()["hysteria-padding"].as_bytes();
            assert!((256..2048).contains(&padding.len()));
            if matches!(mode, Mode::AuthStall) {
                pending::<()>().await;
            }
            let status = if matches!(mode, Mode::Rejected) {
                404
            } else {
                233
            };
            let udp = match mode {
                Mode::Malformed => "invalid",
                Mode::Udp => "true",
                _ => "false",
            };
            response
                .send_response(
                    Response::builder()
                        .status(status)
                        .header("hysteria-udp", udp)
                        .header("hysteria-cc-rx", "auto")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            response.finish().await.unwrap();
            if matches!(
                mode,
                Mode::TcpStall
                    | Mode::EarlyData
                    | Mode::Prefetch
                    | Mode::HalfClose
                    | Mode::TcpRejected
                    | Mode::TcpMalformed
                    | Mode::Sink
            ) {
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let mut wire = Vec::new();
                while decode_tcp_request(&wire).is_err() {
                    let mut bytes = [0; 1024];
                    let n = recv.read(&mut bytes).await.unwrap().unwrap();
                    wire.extend_from_slice(&bytes[..n]);
                }
                if matches!(mode, Mode::TcpStall) {
                    let _ = send.stopped().await;
                    cancelled.store(true, Ordering::Release);
                } else if matches!(mode, Mode::EarlyData) {
                    let (_, header) = decode_tcp_request(&wire).unwrap();
                    while wire.len() < header + 5 {
                        let mut bytes = [0; 1024];
                        let n = recv.read(&mut bytes).await.unwrap().unwrap();
                        wire.extend_from_slice(&bytes[..n]);
                    }
                    let data = wire.split_off(header);
                    // Byte by byte: the client reassembles a split header.
                    for byte in b"\x00\x02ok\x03pad".iter().chain(&data) {
                        send.write_all(&[*byte]).await.unwrap();
                        tokio::task::yield_now().await;
                    }
                    send.finish().unwrap();
                } else if matches!(mode, Mode::HalfClose) {
                    send.write_all(b"\x00\x00\x00").await.unwrap();
                    // The first bytes may have come with the request.
                    let (_, header) = decode_tcp_request(&wire).unwrap();
                    let mut data = wire.split_off(header);
                    data.extend(recv.read_to_end(4096).await.unwrap());
                    send.write_all(&data).await.unwrap();
                    send.finish().unwrap();
                } else if matches!(mode, Mode::TcpRejected) {
                    send.write_all(b"\x07\x06secret\x00").await.unwrap();
                    send.finish().unwrap();
                    // Dropping it would ask the client to stop sending, which
                    // wakes a blocked write by itself.
                    connection.closed().await;
                    drop(recv);
                } else if matches!(mode, Mode::Sink) {
                    send.write_all(b"\x00\x00\x00").await.unwrap();
                    connection.closed().await;
                    drop(recv);
                } else if matches!(mode, Mode::TcpMalformed) {
                    send.write_all(b"\x00\x7f\xff").await.unwrap();
                    send.finish().unwrap();
                } else {
                    send.write_all(b"\x00\x00\x00prefetched-data")
                        .await
                        .unwrap();
                    send.finish().unwrap();
                }
            } else if matches!(mode, Mode::Hold | Mode::Echo | Mode::Stream) {
                let mut streams = tokio::task::JoinSet::new();
                while let Ok((send, recv)) = connection.accept_bi().await {
                    match mode {
                        Mode::Hold => streams.spawn(hold(send, recv, held_tx.clone())),
                        Mode::Stream => streams.spawn(stream_out(send, recv)),
                        _ => streams.spawn(echo(send, recv)),
                    };
                }
            }
            if matches!(mode, Mode::Keep) {
                let mut kept = Vec::new();
                while let Ok((mut send, recv)) = connection.accept_bi().await {
                    send.write_all(b"\x00\x00\x00").await.unwrap();
                    kept.push((send, recv));
                }
            }
            connection.closed().await;
            drop(http3);
        });
        (
            Self {
                endpoint,
                driver,
                accepted,
                tcp_cancelled,
                held,
            },
            identity.connector,
        )
    }
    fn config(&self) -> HysteriaConfig {
        HysteriaConfig::new(
            self.endpoint.local_addr().unwrap(),
            support::tls_settings(),
            AUTH.into(),
        )
    }
    /// A config with the windows of a host of `class`, whatever this one's.
    fn config_on(&self, class: MemoryClass) -> HysteriaConfig {
        HysteriaConfig::with_windows(
            self.endpoint.local_addr().unwrap(),
            support::tls_settings(),
            AUTH.into(),
            HysteriaWindows::for_class(class),
        )
    }
    async fn connection(&mut self) -> quinn::Connection {
        timeout(DEADLINE, self.accepted.recv())
            .await
            .unwrap()
            .unwrap()
    }
}

#[tokio::test]
async fn authentication_headers_fail_closed_and_do_not_expose_auth() {
    for (mode, expected) in [
        (Mode::Rejected, HysteriaError::Authentication),
        (Mode::Malformed, HysteriaError::AuthenticationHeaders),
    ] {
        let (mut server, tls) = Mock::start(mode);
        let config = server.config();
        assert!(!format!("{config:?}").contains(AUTH));
        assert_eq!(
            HysteriaClient::connect(config, &tls).await.err(),
            Some(expected)
        );
        assert!(!format!("{expected:?} {expected}").contains(AUTH));
        timeout(DEADLINE, server.connection().await.closed())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn auth_deadline_and_caller_cancellation_close_pending_connection() {
    let (mut server, tls) = Mock::start(Mode::AuthStall);
    let mut config = server.config();
    // The handshake comes first, and with 100 ms a busy machine did not get
    // past it: the server had no connection to see closed.
    config.limits.operation_timeout = Duration::from_secs(1);
    assert_eq!(
        HysteriaClient::connect(config, &tls).await.err(),
        Some(HysteriaError::Timeout)
    );
    timeout(DEADLINE, server.connection().await.closed())
        .await
        .unwrap();

    let (mut server, tls) = Mock::start(Mode::AuthStall);
    let config = server.config();
    let task = tokio::spawn(async move { HysteriaClient::connect(config, &tls).await });
    let connection = server.connection().await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    timeout(DEADLINE, connection.closed()).await.unwrap();
}

#[tokio::test]
async fn disabled_udp_last_clone_and_explicit_close_release_connection() {
    let (mut server, tls) = Mock::start(Mode::Good);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    assert!(!client.udp_enabled());
    assert!(matches!(
        client.open_udp(),
        Err(HysteriaError::UdpUnsupported)
    ));
    let connection = server.connection().await;
    let last = client.clone();
    drop(client);
    assert!(last.is_live());
    drop(last);
    timeout(DEADLINE, connection.closed()).await.unwrap();

    let (mut server, tls) = Mock::start(Mode::Good);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let local = client.local_addr().unwrap();
    client.close();
    assert!(client.local_addr().is_err());
    timeout(DEADLINE, server.connection().await.closed())
        .await
        .unwrap();
    timeout(DEADLINE, async {
        loop {
            if std::net::UdpSocket::bind(local).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("closed connection releases socket while client handle remains");
}

/// Reads one TCP request and answers it with success. Returns the
/// application's bytes that came with it: the client does not wait for the
/// answer before it sends them.
async fn answer_tcp(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream) -> Vec<u8> {
    let mut wire = Vec::new();
    while decode_tcp_request(&wire).is_err() {
        let mut bytes = [0; 1024];
        let n = recv.read(&mut bytes).await.unwrap().unwrap();
        wire.extend_from_slice(&bytes[..n]);
    }
    send.write_all(b"\x00\x00\x00").await.unwrap();
    let (_, header) = decode_tcp_request(&wire).unwrap();
    wire.split_off(header)
}

/// Answers one TCP request and waits for the application's first byte.
async fn answer_and_wait(send: &mut quinn::SendStream, recv: &mut quinn::RecvStream) {
    if answer_tcp(send, recv).await.is_empty() {
        recv.read_exact(&mut [0; 1]).await.unwrap();
    }
}

async fn hold(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    held: mpsc::UnboundedSender<usize>,
) {
    answer_and_wait(&mut send, &mut recv).await;
    // A write takes what flow control allows at once, and waits for credit
    // only when there is none.
    let chunk = [0; 64 * 1024];
    let mut written = 0;
    while let Ok(Ok(n)) = timeout(Duration::from_millis(500), send.write(&chunk)).await {
        written += n;
    }
    let _ = held.send(written);
    pending::<()>().await;
}

async fn echo(mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
    let early = answer_tcp(&mut send, &mut recv).await;
    send.write_all(&early).await.unwrap();
    tokio::io::copy(&mut recv, &mut send).await.unwrap();
    send.finish().unwrap();
}

/// Writes for as long as the client reads: unlike [`hold`], a write that
/// waits for credit does not end the stream.
async fn stream_out(mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
    answer_and_wait(&mut send, &mut recv).await;
    let chunk = [0; 64 * 1024];
    while send.write_all(&chunk).await.is_ok() {}
}

fn target() -> Target {
    Target::new(TargetAddr::Domain("example.com".into()), 443, Network::Tcp)
}

#[tokio::test]
async fn empty_udp_datagram_is_skipped_and_the_session_keeps_sending() {
    let (mut server, tls) = Mock::start(Mode::Udp);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let connection = server.connection().await;
    let session = client.open_udp().unwrap();
    let target = Target::new(TargetAddr::Domain("example.com".into()), 53, Network::Udp);

    timeout(DEADLINE, session.send(&target, b""))
        .await
        .unwrap()
        .unwrap();
    timeout(DEADLINE, session.send(&target, b"after"))
        .await
        .unwrap()
        .unwrap();

    let wire = timeout(DEADLINE, connection.read_datagram())
        .await
        .unwrap()
        .unwrap();
    let message = decode_udp_message(&wire).unwrap();
    assert_eq!(message.session_id, session.session_id());
    assert_eq!(message.payload, b"after");
}

#[tokio::test]
async fn tcp_response_deadline_resets_stream_and_releases_slot() {
    let (server, tls) = Mock::start(Mode::TcpStall);
    let mut config = server.config();
    config.limits.operation_timeout = Duration::from_millis(150);
    config.limits.max_tcp_streams = 1;
    let client = HysteriaClient::connect(config, &tls).await.unwrap();
    let mut stream = client.open_tcp(&target()).await.unwrap();
    let error = timeout(DEADLINE, stream.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(hysteria_error(&error), HysteriaError::Timeout);
    drop(stream);
    timeout(DEADLINE, async {
        while !server.tcp_cancelled.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    // A second attempt reaches the peer (then times out), rather than leaking
    // the only local slot from the cancelled request.
    let mut stream = client.open_tcp(&target()).await.unwrap();
    let error = timeout(DEADLINE, stream.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(hysteria_error(&error), HysteriaError::Timeout);
    client.close();
}

/// Behind a phone's tunnel every TCP connection of every app is one stream
/// of the outbound's one QUIC connection. A speed test opened next to the
/// connections the apps already hold must not be refused.
#[tokio::test]
async fn a_new_flow_opens_beside_a_phones_worth_of_idle_ones() {
    let (server, tls) = Mock::start(Mode::Echo);
    let client = HysteriaClient::connect(server.config_on(MemoryClass::Constrained), &tls)
        .await
        .unwrap();
    let mut idle = Vec::new();
    for held in 0..300 {
        match client.open_tcp(&target()).await {
            Ok(stream) => idle.push(stream),
            Err(error) => panic!("flow {} refused: {error:?}", held + 1),
        }
    }
    let mut stream = client.open_tcp(&target()).await.unwrap();
    stream.write_all(b"one more").await.unwrap();
    let mut answer = [0; 8];
    timeout(DEADLINE, stream.read_exact(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&answer, b"one more");
}

#[tokio::test]
async fn largest_tcp_limit_is_admitted_and_one_past_it_is_refused() {
    const LARGEST: usize = 1024;
    let (server, tls) = Mock::start(Mode::Keep);
    let mut config = server.config();
    config.limits.max_tcp_streams = LARGEST + 1;
    assert_eq!(
        HysteriaClient::connect(config, &tls).await.err(),
        Some(HysteriaError::Configuration)
    );
    let mut config = server.config();
    config.limits.max_tcp_streams = LARGEST;
    let client = HysteriaClient::connect(config, &tls).await.unwrap();
    timeout(DEADLINE, async {
        let mut streams = Vec::new();
        for _ in 0..LARGEST {
            streams.push(client.open_tcp(&target()).await.unwrap());
        }
        assert!(matches!(
            client.open_tcp(&target()).await,
            Err(HysteriaError::SessionLimit)
        ));
        drop(streams.pop());
        streams.push(client.open_tcp(&target()).await.unwrap());
    })
    .await
    .unwrap();
    client.close();
}

#[tokio::test]
async fn tcp_response_preserves_prefetched_application_bytes() {
    let (server, tls) = Mock::start(Mode::Prefetch);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let mut stream = client.open_tcp(&target()).await.unwrap();
    let mut output = Vec::new();
    timeout(DEADLINE, stream.read_to_end(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output, b"prefetched-data");
}

/// A refusal ends a write that waits for the peer's credit as well as the read
/// that finds it.
#[tokio::test]
async fn tcp_refusal_wakes_a_blocked_write() {
    let (server, tls) = Mock::start(Mode::TcpRejected);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let stream = client.open_tcp(&target()).await.unwrap();
    let (mut read, mut write) = tokio::io::split(stream);
    // More than the stream's send window, which the peer never reads.
    let upload = tokio::spawn(async move { write.write_all(&vec![0; 16 << 20]).await });
    // The write is waiting by the time anyone looks at the response.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!upload.is_finished());
    let error = timeout(DEADLINE, read.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(hysteria_error(&error), HysteriaError::TcpRejected);
    let error = timeout(DEADLINE, upload)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(hysteria_error(&error), HysteriaError::TcpRejected);
}

/// The server answers only once it has the application's bytes, so a client
/// that held them back until the response would never finish.
#[tokio::test]
async fn tcp_sends_application_bytes_before_the_response() {
    let (server, tls) = Mock::start(Mode::EarlyData);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let mut output = Vec::new();
    timeout(DEADLINE, async {
        let mut stream = client.open_tcp(&target()).await.unwrap();
        stream.write_all(b"early").await.unwrap();
        stream.read_to_end(&mut output).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(output, b"early");
}

fn hysteria_error(error: &io::Error) -> HysteriaError {
    *error
        .get_ref()
        .and_then(|error| error.downcast_ref())
        .expect("a Hysteria error")
}

#[tokio::test]
async fn tcp_half_close_keeps_the_receive_direction_open() {
    let (server, tls) = Mock::start(Mode::HalfClose);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let mut stream = client.open_tcp(&target()).await.unwrap();
    stream.write_all(b"reply after FIN").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut output = Vec::new();
    timeout(DEADLINE, stream.read_to_end(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output, b"reply after FIN");
}

#[tokio::test]
async fn a_constrained_host_holds_less_unread_and_still_moves_more_than_its_windows() {
    const MIB: usize = 1024 * 1024;
    let (mut standard, standard_tls) = Mock::start(Mode::Hold);
    let standard_config = standard.config_on(MemoryClass::Standard);
    let (mut held, held_tls) = Mock::start(Mode::Hold);
    let mut held_config = held.config_on(MemoryClass::Constrained);
    let (echo, echo_tls) = Mock::start(Mode::Echo);
    let echo_config = echo.config_on(MemoryClass::Constrained);
    assert_eq!(
        (
            held_config.quic.initial_stream_receive_window,
            held_config.quic.initial_connection_receive_window,
            held_config.limits.max_send_window,
            held_config.limits.max_tcp_streams,
            held_config.limits.max_udp_sessions,
        ),
        (MIB as u64, 3 * MIB as u64, 4 * MIB as u64, 1024, 128),
        "the stream limits are the same on every host"
    );

    // The server can send a stream the client does not read its window less
    // the 3-byte response: 2 MiB on a standard host, 1 MiB on a constrained
    // one, where three such streams use up the 3 MiB of the connection.
    let client = HysteriaClient::connect(standard_config, &standard_tls)
        .await
        .unwrap();
    // The send window grows to 10 MB on a standard host, 4 MiB on a
    // constrained one: what the connection may hold unacknowledged.
    assert_eq!(client.send_window_ceiling(), 10_000_000);
    let mut stream = client.open_tcp(&target()).await.unwrap();
    stream.write_all(b"g").await.unwrap();
    let written = timeout(DEADLINE, standard.held.recv()).await.unwrap();
    assert_eq!(written, Some(2 * MIB - 3));
    client.close();

    held_config.limits.operation_timeout = Duration::from_secs(2);
    let client = HysteriaClient::connect(held_config, &held_tls)
        .await
        .unwrap();
    assert_eq!(client.send_window_ceiling(), 4 * MIB as u64);
    let mut streams = Vec::new();
    let mut written = Vec::new();
    for _ in 0..3 {
        let mut stream = client.open_tcp(&target()).await.unwrap();
        stream.write_all(b"g").await.unwrap();
        written.push(timeout(DEADLINE, held.held.recv()).await.unwrap().unwrap());
        streams.push(stream);
    }
    // The connection's 3 MiB also carried the authentication's HTTP/3
    // frames, so the third stream gets that much less.
    assert_eq!(written[..2], [MIB - 3; 2]);
    let http3 = 3 * MIB - 3 * 3 - written.iter().sum::<usize>();
    assert!((1..1024).contains(&http3), "{written:?}");
    let mut fourth = client.open_tcp(&target()).await.unwrap();
    let error = timeout(DEADLINE, fourth.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        hysteria_error(&error),
        HysteriaError::Timeout,
        "a fourth response finds no connection credit"
    );
    client.close();

    // Echoed through those windows, four streams of 4 MiB come back whole.
    let client = HysteriaClient::connect(echo_config, &echo_tls)
        .await
        .unwrap();
    assert_eq!(client.send_window_ceiling(), 4 * MIB as u64);
    let mut transfers = tokio::task::JoinSet::new();
    for seed in 0..4u8 {
        let stream = client.open_tcp(&target()).await.unwrap();
        transfers.spawn(async move {
            let data: Vec<u8> = (0..4 * MIB).map(|i| (i % 251) as u8 ^ seed).collect();
            let (mut reader, mut writer) = tokio::io::split(stream);
            let sent = data.clone();
            let writing = async move {
                writer.write_all(&sent).await.unwrap();
                writer.shutdown().await.unwrap();
            };
            let mut echoed = Vec::new();
            let ((), read) = tokio::join!(writing, reader.read_to_end(&mut echoed));
            read.unwrap();
            assert!(
                echoed == data,
                "stream {seed} came back with {} of {} bytes",
                echoed.len(),
                data.len()
            );
        });
    }
    timeout(Duration::from_secs(60), async {
        while let Some(transfer) = transfers.join_next().await {
            transfer.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tcp_failure_status_and_malformed_headers_fail_without_server_text() {
    for (mode, expected, kind) in [
        (
            Mode::TcpRejected,
            HysteriaError::TcpRejected,
            io::ErrorKind::ConnectionRefused,
        ),
        (
            Mode::TcpMalformed,
            HysteriaError::TcpResponse,
            io::ErrorKind::InvalidData,
        ),
    ] {
        let (server, tls) = Mock::start(mode);
        let client = HysteriaClient::connect(server.config(), &tls)
            .await
            .unwrap();
        let mut stream = client.open_tcp(&target()).await.unwrap();
        // The failure stays: later reads and writes do not reach the peer.
        for _ in 0..2 {
            let error = timeout(DEADLINE, stream.read(&mut [0; 16]))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(hysteria_error(&error), expected);
            assert!(!format!("{error} {error:?}").contains("secret"));
        }
        let error = stream.write(b"late").await.unwrap_err();
        assert_eq!(hysteria_error(&error), expected);
        assert!(client.is_live());
    }
}

struct Protector {
    calls: AtomicUsize,
    reject: bool,
}
impl SocketProtector for Protector {
    fn protect(&self, _socket: SocketHandle) -> io::Result<()> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.reject {
            Err(io::Error::other("synthetic rejection"))
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn socket_protection_precedes_handshake_and_tls_remains_verified() {
    let (server, tls) = Mock::start(Mode::Good);
    let protector = Arc::new(Protector {
        calls: AtomicUsize::new(0),
        reject: true,
    });
    let protected = tls.with_socket_protector(protector.clone());
    assert_eq!(
        HysteriaClient::connect(server.config(), &protected)
            .await
            .err(),
        Some(HysteriaError::SocketProtection)
    );
    assert_eq!(protector.calls.load(Ordering::Relaxed), 1);
    assert!(!server.driver.is_finished());
    // System trust must reject the generated local self-signed certificate.
    assert_eq!(
        HysteriaClient::connect(server.config(), &TlsConnector::system().unwrap())
            .await
            .err(),
        Some(HysteriaError::Connect)
    );
    let (server, tls) = Mock::start(Mode::Good);
    let protector = Arc::new(Protector {
        calls: AtomicUsize::new(0),
        reject: false,
    });
    let protected = tls.with_socket_protector(protector.clone());
    let client = HysteriaClient::connect(server.config(), &protected)
        .await
        .unwrap();
    assert_eq!(protector.calls.load(Ordering::Relaxed), 1);
    client.close();
}

#[tokio::test]
async fn config_validation_happens_before_opening_a_socket() {
    let (server, tls) = Mock::start(Mode::Good);
    let mut config = server.config();
    config.limits.udp_queue_bytes = usize::MAX;
    assert_eq!(
        HysteriaClient::connect(config, &tls).await.err(),
        Some(HysteriaError::Configuration)
    );
    let mut config = server.config();
    config.auth = zeroize::Zeroizing::new("bad\r\nheader".into());
    assert_eq!(
        HysteriaClient::connect(config, &tls).await.err(),
        Some(HysteriaError::Configuration)
    );
    let mut config = server.config();
    config.tls.fingerprint = Some("chrome".into());
    assert_eq!(
        HysteriaClient::connect(config, &tls).await.err(),
        Some(HysteriaError::Configuration)
    );
    let mut config = server.config();
    config.tls.alpn = vec!["h2".into()];
    assert_eq!(
        HysteriaClient::connect(config, &tls).await.err(),
        Some(HysteriaError::Configuration)
    );
    assert!(!server.driver.is_finished());
}

#[tokio::test]
async fn dedicated_endpoint_advertises_zero_length_local_cid() {
    let (server, tls) = Mock::start(Mode::Good);
    let capture = tokio::net::UdpSocket::bind(support::localhost())
        .await
        .unwrap();
    let mut config = server.config();
    config.remote_addr = capture.local_addr().unwrap();
    let connecting = tokio::spawn(async move { HysteriaClient::connect(config, &tls).await });
    let mut packet = [0u8; 2048];
    let (len, _) = timeout(DEADLINE, capture.recv_from(&mut packet))
        .await
        .unwrap()
        .unwrap();
    connecting.abort();
    assert!(len >= 1200, "QUIC Initial minimum datagram size");
    assert_eq!(packet[0] & 0xc0, 0xc0, "QUIC long header");
    assert_eq!(&packet[1..5], &1u32.to_be_bytes(), "QUIC v1");
    let destination_len = packet[5] as usize;
    assert!(destination_len >= 8, "initial server CID remains nonempty");
    assert_eq!(packet[6 + destination_len], 0, "empty client source CID");
}

#[tokio::test]
async fn rebind_from_host_thread_preserves_connection_and_protects_each_socket() {
    #[derive(Default)]
    struct Count(AtomicUsize);
    impl SocketProtector for Count {
        fn protect(&self, _: SocketHandle) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }
    let (mut server, tls) = Mock::start(Mode::Good);
    let count = Arc::new(Count::default());
    let tls = tls.with_socket_protector(count.clone());
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let connection = server.connection().await;
    let old = client.local_addr().unwrap();
    // A plain host thread has no Tokio context, as with the Swift/FFI caller.
    let host = client.clone();
    std::thread::spawn(move || {
        for _ in 0..100 {
            assert!(host.rebind());
        }
    })
    .join()
    .unwrap();
    timeout(DEADLINE, async {
        while client.local_addr().unwrap() == old {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(count.0.load(Ordering::SeqCst), 2);
    assert!(client.is_live());
    assert!(connection.close_reason().is_none());
    client.close();
    assert!(!client.rebind());
    timeout(DEADLINE, connection.closed()).await.unwrap();
}

#[tokio::test]
async fn rebind_protection_failure_closes_live_connection() {
    #[derive(Default)]
    struct RejectSecond(AtomicUsize);
    impl SocketProtector for RejectSecond {
        fn protect(&self, _: SocketHandle) -> io::Result<()> {
            if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(())
            } else {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
    }
    let (mut server, tls) = Mock::start(Mode::Good);
    let protector = Arc::new(RejectSecond::default());
    let tls = tls.with_socket_protector(protector.clone());
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let connection = server.connection().await;
    assert!(client.rebind());
    timeout(DEADLINE, connection.closed()).await.unwrap();
    assert!(!client.is_live());
    assert!(client.local_addr().is_err());
    assert!(!client.rebind());
    assert_eq!(protector.0.load(Ordering::SeqCst), 2);
}

/// A UDP relay that holds every datagram `one_way` in each direction: the
/// client sends to its address, and it speaks to `server` from one socket.
async fn delay_relay(
    server: std::net::SocketAddr,
    one_way: Duration,
) -> (std::net::SocketAddr, support::Task) {
    use tokio::net::UdpSocket;
    use tokio::time::{sleep_until, Instant};

    let front = Arc::new(UdpSocket::bind(support::localhost()).await.unwrap());
    let back = Arc::new(UdpSocket::bind(support::localhost()).await.unwrap());
    back.connect(server).await.unwrap();
    let address = front.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (to_server, mut for_server) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        let (to_client, mut for_client) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        let client = Arc::new(std::sync::Mutex::new(None));
        let mut tasks = tokio::task::JoinSet::new();
        let (socket, peer) = (Arc::clone(&front), Arc::clone(&client));
        tasks.spawn(async move {
            let mut buffer = vec![0; 65_536];
            while let Ok((read, from)) = socket.recv_from(&mut buffer).await {
                *peer.lock().unwrap() = Some(from);
                let _ = to_server.send((Instant::now() + one_way, buffer[..read].to_vec()));
            }
        });
        let socket = Arc::clone(&back);
        tasks.spawn(async move {
            let mut buffer = vec![0; 65_536];
            while let Ok(read) = socket.recv(&mut buffer).await {
                let _ = to_client.send((Instant::now() + one_way, buffer[..read].to_vec()));
            }
        });
        let socket = Arc::clone(&back);
        tasks.spawn(async move {
            while let Some((due, datagram)) = for_server.recv().await {
                sleep_until(due).await;
                let _ = socket.send(&datagram).await;
            }
        });
        tasks.spawn(async move {
            while let Some((due, datagram)) = for_client.recv().await {
                sleep_until(due).await;
                let peer = *client.lock().unwrap();
                if let Some(peer) = peer {
                    let _ = front.send_to(&datagram, peer).await;
                }
            }
        });
        while tasks.join_next().await.is_some() {}
    });
    (address, support::Task(task))
}

/// Mbit/s of `flows` downloads of `each` bytes at once, through a 120 ms
/// round trip with a phone's windows; `None` if they did not all finish
/// within 20 s.
async fn download_at_120ms(flows: usize, each: usize) -> Option<f64> {
    let (server, tls) = Mock::start(Mode::Stream);
    let mut config = server.config_on(MemoryClass::Constrained);
    let (relay, _relay) = delay_relay(config.remote_addr, Duration::from_millis(60)).await;
    config.remote_addr = relay;
    let client = HysteriaClient::connect(config, &tls).await.unwrap();
    // Every stream is open before any asks for data: a stream that streams
    // while later ones open would leave their answers no connection credit.
    let mut streams = Vec::new();
    for _ in 0..flows {
        streams.push(client.open_tcp(&target()).await.unwrap());
    }
    let started = std::time::Instant::now();
    for stream in &mut streams {
        stream.write_all(b"g").await.unwrap();
    }
    // A stream goes as soon as it has its bytes: the mock writes for as long
    // as a stream is open, and an open stream nobody reads would hold
    // connection credit the others need.
    let reads = streams.into_iter().map(|mut stream| async move {
        let mut bytes = vec![0; each];
        stream.read_exact(&mut bytes).await.is_ok()
    });
    let all = futures_util::future::join_all(reads);
    let stall = Duration::from_secs(20);
    let finished = timeout(stall, all)
        .await
        .is_ok_and(|reads| reads.into_iter().all(|read| read));
    let elapsed = started.elapsed();
    client.close();
    let mbit = (flows * each) as f64 * 8.0 / elapsed.as_secs_f64() / 1e6;
    finished.then_some(mbit)
}

/// Hysteria2 downloads at a simulated 120 ms round trip with a phone's
/// windows: one stream (held by its stream window), four (held by the
/// connection window) and 32: numbers for the tables, run by hand with
/// `--ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a benchmark: prints Mbit/s at a simulated 120 ms round trip"]
async fn hysteria_downloads_at_a_120ms_round_trip() {
    const MIB: usize = 1024 * 1024;
    for (flows, each) in [(1, 16 * MIB), (4, 4 * MIB), (32, MIB)] {
        let mut runs = Vec::new();
        for _ in 0..3 {
            runs.push(download_at_120ms(flows, each).await);
        }
        let best = runs.iter().flatten().copied().fold(0.0, f64::max);
        let mut shown = Vec::new();
        for run in &runs {
            shown.push(match run {
                Some(mbit) => format!("{mbit:.0}"),
                None => "stalled".to_owned(),
            });
        }
        eprintln!(
            "HYSTERIA-RTT120 flows {flows}: best {best:.0} Mbit/s of [{}]",
            shown.join(", ")
        );
    }
}

/// An upload leaves at most the connection's send window unacknowledged in
/// quinn's send buffer before its writes wait, and that window opens at
/// 1 MiB (2 MiB before 0.12.0). The peer acknowledges nothing while this
/// single-threaded runtime is busy writing, so the figure is quinn's own
/// count of buffered bytes (the TCP request header included), not anything
/// an allocator or the peer holds.
#[tokio::test]
async fn an_upload_buffers_at_most_the_send_window_floor() {
    const KIB: usize = 1024;
    let (server, tls) = Mock::start(Mode::Sink);
    let client = HysteriaClient::connect(server.config(), &tls)
        .await
        .unwrap();
    let mut stream = client.open_tcp(&target()).await.unwrap();
    let chunk = vec![0x5a; 128 * 1024];
    let mut written = 0;
    poll_fn(|cx| loop {
        match Pin::new(&mut stream).poll_write(cx, &chunk) {
            Poll::Ready(Ok(count)) => written += count,
            Poll::Ready(Err(error)) => panic!("upload failed: {error}"),
            Poll::Pending => return Poll::Ready(()),
        }
    })
    .await;
    client.close();
    // The TCP request header may still wait for its acknowledgement.
    assert!(
        (1024 * KIB - 4 * KIB..=1024 * KIB).contains(&written),
        "the upload buffered {written} bytes"
    );
}

/// A Hysteria connection through the `relay` mask, a megabyte both ways.
async fn through_relay(behaviour: turn_server::Behaviour, tcp: bool) -> turn_server::TurnServer {
    let relay = turn_server::TurnServer::start(behaviour).await;
    let (mut server, tls) = Mock::start(Mode::Echo);
    let mut config = server.config();
    let url = if tcp {
        relay.tcp_url()
    } else {
        relay.udp_url()
    };
    config.carrier.relay = Some(Arc::new(xray_transport::relay::RelayConfig {
        source: xray_transport::relay::RelaySource::Static {
            servers: vec![url],
            username: zeroize::Zeroizing::new(turn_server::USERNAME.into()),
            password: zeroize::Zeroizing::new(turn_server::PASSWORD.into()),
        },
        resolvers: Vec::new(),
    }));
    config.relay = Some(xray_transport::relay::RelayEnv {
        resolver: Arc::new(xray_transport::SystemDnsResolver),
        protector: None,
    });
    let client = HysteriaClient::connect(config, &tls).await.unwrap();
    let connection = server.connection().await;
    let stream = client.open_tcp(&target()).await.unwrap();
    let sent: Vec<u8> = (0..1_000_000u32).map(|i| (i % 253) as u8).collect();
    let (mut read, mut write) = tokio::io::split(stream);
    let mut received = vec![0; sent.len()];
    timeout(Duration::from_secs(30), async {
        tokio::join!(async { write.write_all(&sent).await.unwrap() }, async {
            read.read_exact(&mut received).await.unwrap()
        },)
    })
    .await
    .expect("a megabyte both ways through the relay");
    assert!(received == sent);
    client.close();
    // The close reaches the server through the relay, and then the
    // allocation is given back.
    timeout(DEADLINE, connection.closed()).await.unwrap();
    timeout(DEADLINE, async {
        while relay.released() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the allocation is released");
    relay
}

#[tokio::test]
async fn hysteria_runs_through_a_udp_relay() {
    let relay = through_relay(turn_server::Behaviour::default(), false).await;
    assert_eq!(relay.allocations(), 1);
}

#[tokio::test]
async fn hysteria_runs_through_a_tcp_relay() {
    let relay = through_relay(turn_server::Behaviour::default(), true).await;
    assert_eq!(relay.allocations(), 1);
}

#[tokio::test]
async fn a_relay_that_carries_nothing_is_replaced_by_a_new_allocation() {
    let behaviour = turn_server::Behaviour {
        swallow_first: true,
        ..Default::default()
    };
    let relay = through_relay(behaviour, false).await;
    assert_eq!(relay.allocations(), 2);
}

#[tokio::test]
async fn a_refusing_relay_fails_the_dial_with_its_reason() {
    let relay = turn_server::TurnServer::start(turn_server::Behaviour {
        refuse_allocate: Some(508),
        ..Default::default()
    })
    .await;
    let (server, tls) = Mock::start(Mode::Good);
    let mut config = server.config();
    config.carrier.relay = Some(Arc::new(xray_transport::relay::RelayConfig {
        source: xray_transport::relay::RelaySource::Static {
            servers: vec![relay.udp_url()],
            username: zeroize::Zeroizing::new(turn_server::USERNAME.into()),
            password: zeroize::Zeroizing::new(turn_server::PASSWORD.into()),
        },
        resolvers: Vec::new(),
    }));
    config.relay = Some(xray_transport::relay::RelayEnv {
        resolver: Arc::new(xray_transport::SystemDnsResolver),
        protector: None,
    });
    let error = HysteriaClient::connect(config, &tls).await.unwrap_err();
    assert_eq!(
        error,
        HysteriaError::Relay(xray_transport::relay::RelayError::Refused(508))
    );
    assert_eq!(
        error.to_string(),
        "the TURN relay refused the request (error 508)"
    );
}
