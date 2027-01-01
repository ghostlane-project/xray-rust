//! The TUIC client against a small server in the test.
#[path = "tuic/support.rs"]
mod support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use support::{
    echo, eventually, pattern, request_echo, tcp_echo, udp_echo, Server, DEADLINE, TRAILER,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use xray_transport::tuic::{TuicClient, TuicError, TuicUdpRelayMode};

async fn client(server: &Server) -> TuicClient {
    TuicClient::connect(server.config(), &server.connector)
        .await
        .unwrap()
}

async fn read_to_end(stream: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut rest = Vec::new();
    timeout(DEADLINE, stream.read_to_end(&mut rest))
        .await
        .expect("the stream ends")?;
    Ok(rest)
}

#[tokio::test]
async fn tcp_streams_carry_data_both_ways_and_close_one_way_at_a_time() {
    let server = Server::start().await;
    let (target, _echo) = tcp_echo().await;
    let client = client(&server).await;

    let (mut first, request) = client.open_tcp(&target).await.unwrap();
    request_echo(&mut first, &request, b"hello").await;

    // A second flow at the same time, over the same connection, with more
    // than any window holds.
    let (mut second, request) = client.open_tcp(&target).await.unwrap();
    second.write_all(&request).await.unwrap();
    echo(&mut second, &pattern(12 * 1024 * 1024)).await;
    echo(&mut first, b"and the first still works").await;
    assert_eq!(server.seen.connections.load(Ordering::SeqCst), 1);

    // FIN goes out, and what the destination says after it still arrives.
    first.shutdown().await.unwrap();
    assert_eq!(read_to_end(&mut first).await.unwrap(), TRAILER);
}

#[tokio::test]
async fn a_dropped_stream_is_reset_and_the_connection_stays() {
    let server = Server::start().await;
    let (target, _echo) = tcp_echo().await;
    let client = client(&server).await;
    let (mut stream, request) = client.open_tcp(&target).await.unwrap();
    request_echo(&mut stream, &request, b"x").await;
    echo(&mut stream, b"yz").await;
    drop(stream);
    let (mut next, request) = client.open_tcp(&target).await.unwrap();
    next.write_all(&request).await.unwrap();
    echo(&mut next, b"next").await;
}

#[tokio::test]
async fn the_stream_limit_is_enforced() {
    let server = Server::start().await;
    let (target, _echo) = tcp_echo().await;
    let mut config = server.config();
    config.limits.max_tcp_streams = 1;
    let client = TuicClient::connect(config, &server.connector)
        .await
        .unwrap();
    let held = client.open_tcp(&target).await.unwrap();
    assert_eq!(
        client.open_tcp(&target).await.err(),
        Some(TuicError::SessionLimit)
    );
    drop(held);
    assert!(client.open_tcp(&target).await.is_ok());
}

#[tokio::test]
async fn a_wrong_password_closes_the_connection() {
    let server = Server::start().await;
    let (target, _echo) = tcp_echo().await;
    let mut config = server.config();
    config.password = String::from("another-synthetic-password").into();
    let client = TuicClient::connect(config, &server.connector)
        .await
        .unwrap();
    // The flow does not wait for the authentication.
    let (mut stream, request) = client.open_tcp(&target).await.unwrap();
    let _ = stream.write_all(&request).await;
    let mut byte = [0; 1];
    assert!(timeout(DEADLINE, stream.read_exact(&mut byte))
        .await
        .unwrap()
        .is_err());
    eventually("the close", || !client.is_live()).await;
    assert_eq!(server.seen.refused_passwords.load(Ordering::SeqCst), 1);
    assert_eq!(
        client.open_tcp(&target).await.err(),
        Some(TuicError::Closed)
    );
}

#[tokio::test]
async fn a_lost_connection_ends_its_flows_and_the_next_one_dials_again() {
    let server = Server::start().await;
    let (tcp_target, _tcp) = tcp_echo().await;
    let (udp_target, _udp) = udp_echo().await;
    let first = client(&server).await;
    let (mut stream, request) = first.open_tcp(&tcp_target).await.unwrap();
    request_echo(&mut stream, &request, b"one").await;
    echo(&mut stream, b"two").await;
    let udp = first.open_udp().unwrap();
    udp.send(&udp_target, b"packet").await.unwrap();
    timeout(DEADLINE, udp.recv()).await.unwrap().unwrap();

    server.drop_connections();
    eventually("the loss", || !first.is_live()).await;
    let mut rest = [0; 16];
    let read = timeout(DEADLINE, stream.read(&mut rest)).await.unwrap();
    // Everything it echoed was read before the loss.
    assert!(read.is_err());
    assert_eq!(udp.recv().await.err(), Some(TuicError::Closed));
    assert_eq!(
        udp.send(&udp_target, b"lost").await.err(),
        Some(TuicError::Closed)
    );
    assert_eq!(first.open_udp().err(), Some(TuicError::Closed));

    let second = client(&server).await;
    let (mut stream, request) = second.open_tcp(&tcp_target).await.unwrap();
    stream.write_all(&request).await.unwrap();
    echo(&mut stream, b"again").await;
}

#[tokio::test]
async fn close_ends_everything() {
    let server = Server::start().await;
    let (tcp_target, _tcp) = tcp_echo().await;
    let client = client(&server).await;
    let (mut stream, request) = client.open_tcp(&tcp_target).await.unwrap();
    stream.write_all(&request).await.unwrap();
    echo(&mut stream, b"up").await;
    let udp = std::sync::Arc::new(client.open_udp().unwrap());
    let waiting = udp.clone();
    let receive = tokio::spawn(async move { waiting.recv().await.err() });
    tokio::task::yield_now().await;

    client.close();
    assert!(!client.is_live());
    assert_eq!(
        timeout(DEADLINE, receive).await.unwrap().unwrap(),
        Some(TuicError::Closed)
    );
    let mut byte = [0; 1];
    assert!(timeout(DEADLINE, stream.read_exact(&mut byte))
        .await
        .unwrap()
        .is_err());
    assert!(stream.write_all(b"late").await.is_err());
    assert_eq!(
        client.open_tcp(&tcp_target).await.err(),
        Some(TuicError::Closed)
    );
    assert_eq!(client.active_udp_sessions(), 0);
}

#[tokio::test]
async fn udp_associations_in_both_relay_modes_with_fragments() {
    for mode in [TuicUdpRelayMode::Native, TuicUdpRelayMode::Quic] {
        let server = Server::start().await;
        let (one, _one) = udp_echo().await;
        let (other, _other) = udp_echo().await;
        let mut config = server.config();
        config.udp_relay = mode;
        let client = TuicClient::connect(config, &server.connector)
            .await
            .unwrap();
        let session = client.open_udp().unwrap();
        let second = client.open_udp().unwrap();
        assert_ne!(session.association_id(), second.association_id());

        // Larger than a datagram takes, and a small one after it.
        for payload in [pattern(9000), b"small".to_vec(), Vec::new()] {
            // Full cone: each packet names its own address.
            for target in [&one, &other] {
                session.send(target, &payload).await.unwrap();
                let reply = timeout(DEADLINE, session.recv())
                    .await
                    .unwrap_or_else(|_| panic!("no reply: {mode:?} {}", payload.len()))
                    .unwrap();
                assert!(reply.payload == payload, "{mode:?} {}", payload.len());
                assert_eq!(&reply.source, target, "{mode:?}");
            }
        }
        second.send(&one, b"of the second").await.unwrap();
        let reply = timeout(DEADLINE, second.recv()).await.unwrap().unwrap();
        assert_eq!(reply.payload, b"of the second");
        assert!(timeout(Duration::from_millis(50), session.recv())
            .await
            .is_err());

        let streams = server.seen.stream_packets.load(Ordering::SeqCst);
        let datagrams = server.seen.datagram_packets.load(Ordering::SeqCst);
        match mode {
            TuicUdpRelayMode::Native => {
                assert_eq!(streams, 0);
                // 9000 bytes do not fit one datagram.
                assert!(datagrams > 7, "{datagrams}");
            }
            TuicUdpRelayMode::Quic => {
                assert_eq!(datagrams, 0);
                assert_eq!(streams, 7);
            }
        }

        let dissociated = session.association_id();
        drop(session);
        eventually("the Dissociate", || {
            server.seen.dissociated.lock().unwrap().as_slice() == [dissociated]
        })
        .await;
        assert_eq!(client.active_udp_sessions(), 1);
        // A session that never sent is unknown to the server.
        drop(client.open_udp().unwrap());
        second.send(&one, b"still there").await.unwrap();
        timeout(DEADLINE, second.recv()).await.unwrap().unwrap();
        assert_eq!(server.seen.dissociated.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_server_cannot_make_the_client_hold_unfinished_streams() {
    let server = Server::start().await;
    let (target, _echo) = udp_echo().await;
    let mut config = server.config();
    config.udp_relay = TuicUdpRelayMode::Quic;
    let client = TuicClient::connect(config, &server.connector)
        .await
        .unwrap();
    let session = client.open_udp().unwrap();
    session.send(&target, b"before").await.unwrap();
    timeout(DEADLINE, session.recv()).await.unwrap().unwrap();
    let quic = server.seen.live.lock().unwrap()[0].clone();
    let mut streams = Vec::new();
    for _ in 0..40 {
        let mut stream = quic.open_uni().await.unwrap();
        // Stopped before it is all written, or not.
        let _ = stream.write_all(&[0; 60 * 1024]).await;
        streams.push(stream);
    }
    // 2.4 MiB of them, and 1 MiB is held: the others are stopped at once.
    let mut stopped = 0;
    for stream in &mut streams {
        if matches!(
            timeout(Duration::from_millis(200), stream.stopped()).await,
            Ok(Ok(Some(_)))
        ) {
            stopped += 1;
        }
    }
    assert!(stopped >= 20, "{stopped} of 40 stopped");
    drop(streams);
    session.send(&target, b"after").await.unwrap();
    let reply = timeout(DEADLINE, session.recv()).await.unwrap().unwrap();
    assert_eq!(reply.payload, b"after");
}

#[tokio::test]
async fn the_session_limit_closes_the_least_recently_used_association() {
    let server = Server::start().await;
    let (target, _echo) = udp_echo().await;
    let mut config = server.config();
    config.limits.max_udp_sessions = 2;
    let client = TuicClient::connect(config, &server.connector)
        .await
        .unwrap();
    let first = client.open_udp().unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let second = client.open_udp().unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    first.send(&target, b"used").await.unwrap();
    let third = client.open_udp().unwrap();
    assert_eq!(client.evicted_udp_sessions(), 1);
    assert_eq!(second.recv().await.err(), Some(TuicError::Closed));
    assert_eq!(
        second.send(&target, b"gone").await.err(),
        Some(TuicError::Closed)
    );
    for session in [&first, &third] {
        session.send(&target, b"alive").await.unwrap();
    }
    assert_eq!(client.active_udp_sessions(), 2);
}

#[tokio::test]
async fn heartbeats_go_out_only_while_a_flow_is_open() {
    let server = Server::start().await;
    let (target, _echo) = tcp_echo().await;
    let mut config = server.config();
    config.heartbeat = Duration::from_millis(50);
    let client = TuicClient::connect(config, &server.connector)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(server.seen.heartbeats.load(Ordering::SeqCst), 0);
    let stream = client.open_tcp(&target).await.unwrap();
    eventually("heartbeats", || {
        server.seen.heartbeats.load(Ordering::SeqCst) >= 3
    })
    .await;
    drop(stream);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after = server.seen.heartbeats.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(server.seen.heartbeats.load(Ordering::SeqCst), after);
}

/// A client with `zero_rtt` whose connector holds a session ticket.
async fn resuming_client(server: &Server, mode: TuicUdpRelayMode) -> TuicClient {
    let (target, _echo) = tcp_echo().await;
    let mut config = server.config();
    config.zero_rtt = true;
    config.udp_relay = mode;
    let first = TuicClient::connect(config, &server.connector)
        .await
        .unwrap();
    let (mut stream, request) = first.open_tcp(&target).await.unwrap();
    stream.write_all(&request).await.unwrap();
    echo(&mut stream, b"ticket").await;
    first.close();
    let mut config = server.config();
    config.zero_rtt = true;
    config.udp_relay = mode;
    TuicClient::connect(config, &server.connector)
        .await
        .unwrap()
}

#[tokio::test]
async fn early_data_carries_the_first_flow() {
    let server = Server::start().await;
    let (target, _echo) = tcp_echo().await;
    let client = resuming_client(&server, TuicUdpRelayMode::Native).await;
    let (mut stream, request) = client.open_tcp(&target).await.unwrap();
    request_echo(&mut stream, &request, b"early bird").await;
    echo(&mut stream, &pattern(300_000)).await;
    assert_eq!(server.seen.early_streams.load(Ordering::SeqCst), 1);
    assert!(server.seen.early_data_bytes.load(Ordering::SeqCst) > 0);
}

#[tokio::test]
async fn refused_early_data_is_sent_again_and_nothing_is_lost() {
    for mode in [TuicUdpRelayMode::Native, TuicUdpRelayMode::Quic] {
        let server = Server::start().await;
        let (target, _echo) = tcp_echo().await;
        let (udp_target, _udp) = udp_echo().await;
        let client = resuming_client(&server, mode).await;
        server.forget_sessions();
        // More than a stream keeps to send again, so the rest of it waits.
        let data = pattern(200_000);
        let (mut stream, request) = client.open_tcp(&target).await.unwrap();
        let udp = client.open_udp().unwrap();
        // Before the answer can be read: the test's runtime has one thread.
        udp.send(&udp_target, b"early packet").await.unwrap();
        stream.write_all(&request).await.unwrap();
        echo(&mut stream, &data).await;
        let reply = timeout(DEADLINE, udp.recv()).await.unwrap().unwrap();
        assert_eq!(reply.payload, b"early packet", "{mode:?}");
        assert_eq!(server.seen.early_streams.load(Ordering::SeqCst), 0);
        stream.shutdown().await.unwrap();
        assert_eq!(read_to_end(&mut stream).await.unwrap(), TRAILER, "{mode:?}");
    }
}

/// Quinn forgets the wakers under a stream's id when that stream is dropped,
/// and a refusal gives the ids of the early streams out again.
#[tokio::test]
async fn a_flow_reopened_after_a_refusal_is_woken_whatever_the_others_do() {
    let server = Server::start().await;
    let (target, _echo) = tcp_echo().await;
    let client = resuming_client(&server, TuicUdpRelayMode::Native).await;
    server.forget_sessions();
    let mut flows = Vec::new();
    for _ in 0..4 {
        let (mut stream, request) = client.open_tcp(&target).await.unwrap();
        stream.write_all(&request).await.unwrap();
        flows.push(stream);
    }
    // The last flow takes the first id, and waits for its answer alone.
    let mut last = flows.pop().unwrap();
    let mut byte = [0; 1];
    assert!(timeout(Duration::from_millis(500), last.read(&mut byte))
        .await
        .is_err());
    last.write_all(b"x").await.unwrap();
    let reader = tokio::spawn(async move {
        let mut byte = [0; 1];
        last.read_exact(&mut byte).await.unwrap();
        // Its answer to the next byte comes long after the reader sleeps.
        let (mut read, mut write) = tokio::io::split(last);
        let waiting = tokio::spawn(async move {
            let mut byte = [0; 1];
            read.read_exact(&mut byte).await.map(|_| byte[0])
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        write.write_all(b"y").await.unwrap();
        waiting.await.unwrap()
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The others hear of the refusal only now.
    drop(flows);
    let answer = timeout(Duration::from_secs(3), reader)
        .await
        .expect("the reader is woken");
    assert_eq!(answer.unwrap().unwrap(), b'y');
}

/// The server's remembered limit bounds the streams of the early data; the
/// one past it opens as the refusal arrives, and has nothing to repeat.
#[tokio::test]
async fn a_stream_opened_after_the_refusal_is_written_once() {
    for limit in [2, 1] {
        let server = Server::start_with(|transport| {
            transport.max_concurrent_bidi_streams((limit as u32).into());
        })
        .await;
        let (target, _echo) = tcp_echo().await;
        let client = resuming_client(&server, TuicUdpRelayMode::Native).await;
        server.forget_sessions();
        let before = server.seen.tcp_streams.load(Ordering::SeqCst);
        let mut early = Vec::new();
        for _ in 0..limit {
            early.push(client.open_tcp(&target).await.unwrap());
        }
        // As soon as the handshake is over, not when the open gives up.
        let opening = timeout(Duration::from_secs(3), client.open_tcp(&target));
        let (opened, ()) = tokio::join!(opening, async {
            tokio::task::yield_now().await;
            drop(early);
        });
        let (mut late, request) = opened.expect("woken by the handshake").unwrap();
        request_echo(&mut late, &request, b"once").await;
        echo(&mut late, b"and more").await;
        assert_eq!(
            server.seen.tcp_streams.load(Ordering::SeqCst),
            before + 1,
            "{limit}"
        );
    }
}

/// A flow that goes while its early data is sent again is reset: finished, it
/// would pass for a whole request.
#[tokio::test]
async fn a_flow_dropped_while_it_is_sent_again_is_reset() {
    let server = Server::start().await;
    let (target, _echo) = tcp_echo().await;
    let client = resuming_client(&server, TuicUdpRelayMode::Native).await;
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(4096u32.into());
    server.forget_sessions_for(transport.into());
    let before = server.seen.tcp_streams.load(Ordering::SeqCst);
    let (mut stream, request) = client.open_tcp(&target).await.unwrap();
    stream.write_all(&request).await.unwrap();
    stream.write_all(&pattern(60_000)).await.unwrap();
    let mut byte = [0; 1];
    timeout(DEADLINE, async {
        while server.seen.tcp_streams.load(Ordering::SeqCst) == before {
            tokio::select! {
                biased;
                read = stream.read(&mut byte) => panic!("an answer already: {read:?}"),
                () = tokio::task::yield_now() => {}
            }
        }
    })
    .await
    .expect("the server hears of the flow");
    drop(stream);
    eventually("the reset", || {
        server.seen.reset_streams.load(Ordering::SeqCst) == 1
    })
    .await;
}

#[tokio::test]
async fn early_data_nobody_answers_ends_with_the_dials_time() {
    let server = Server::start().await;
    let (target, _echo) = tcp_echo().await;
    drop(resuming_client(&server, TuicUdpRelayMode::Native).await);
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut config = server.config();
    config.zero_rtt = true;
    config.remote_addr = silent.local_addr().unwrap();
    config.limits.operation_timeout = Duration::from_millis(300);
    let client = TuicClient::connect(config, &server.connector)
        .await
        .expect("the ticket of the connection before");
    let (mut stream, request) = client.open_tcp(&target).await.unwrap();
    stream.write_all(&request).await.unwrap();
    let mut byte = [0; 1];
    assert!(timeout(Duration::from_secs(3), stream.read(&mut byte))
        .await
        .expect("the flow ends")
        .is_err());
    assert!(!client.is_live());
}

/// A server may close the whole connection over a command that is cut short.
#[tokio::test]
async fn a_packet_whose_sender_gives_up_still_goes_out_whole() {
    let server = Server::start_with(|transport| {
        transport.stream_receive_window(4096u32.into());
    })
    .await;
    let (target, _echo) = udp_echo().await;
    let mut config = server.config();
    config.udp_relay = TuicUdpRelayMode::Quic;
    let client = TuicClient::connect(config, &server.connector)
        .await
        .unwrap();
    let session = client.open_udp().unwrap();
    let packet = pattern(9000);
    tokio::select! {
        biased;
        sent = session.send(&target, &packet) => panic!("no room for it yet: {sent:?}"),
        () = tokio::task::yield_now() => {}
    }
    drop(session);
    eventually("the packet", || {
        server.seen.stream_packets.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(server.seen.cut_commands.load(Ordering::SeqCst), 0);
    assert!(client.is_live());
}

/// A server's own heartbeats would hold the connection for ever.
#[tokio::test]
async fn a_connection_without_flows_ends_though_the_server_keeps_talking() {
    let server = Server::start().await;
    let (target, _echo) = tcp_echo().await;
    let mut config = server.config();
    config.heartbeat = Duration::from_millis(50);
    config.quic.max_idle_timeout = Duration::from_millis(500);
    let client = TuicClient::connect(config, &server.connector)
        .await
        .unwrap();
    let held = client.open_tcp(&target).await.unwrap();
    eventually("the connection", || {
        !server.seen.live.lock().unwrap().is_empty()
    })
    .await;
    let quic = server.seen.live.lock().unwrap()[0].clone();
    let talking = support::Task(tokio::spawn(async move {
        while quic.send_datagram(vec![5, 4].into()).is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(client.is_live(), "a flow is open");
    drop(held);
    timeout(Duration::from_secs(3), async {
        while client.is_live() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("nothing uses the connection");
    drop(talking);
}

/// A server that names no application protocol, as a panel's does whose TLS
/// settings have no ALPN. The first dial finds that out for the next ones.
/// Lists made for Clash say `h3` of every server, of such a one too.
#[tokio::test]
async fn a_server_that_names_no_protocol_is_reached_unless_another_was_asked_for() {
    let server = Server::start().await;
    let unnamed = Arc::new(AtomicBool::new(false));
    let dial = |alpn: &[&str]| {
        let mut config = server.config();
        config.tls.alpn = alpn.iter().map(ToString::to_string).collect();
        config.unnamed = Arc::clone(&unnamed);
        TuicClient::connect(config, &server.connector)
    };
    let h3 = &["h3"][..];
    for asked in [&[][..], h3] {
        for (taken, found) in [(h3, false), (&[], true), (&[], true), (h3, false)] {
            server.speak(taken);
            dial(asked).await.unwrap();
            let unnamed = unnamed.load(Ordering::Relaxed);
            assert_eq!(unnamed, found, "{asked:?} of a server with {taken:?}");
        }
    }
    server.speak(&[]);
    let more = dial(&["h3", "spdy/3.1"]).await;
    assert_eq!(more.unwrap_err(), TuicError::Connect);
    assert!(!unnamed.load(Ordering::Relaxed));
}

#[tokio::test]
async fn a_server_that_never_answers_times_out() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = Server::start().await;
    let mut config = server.config();
    config.remote_addr = silent.local_addr().unwrap();
    config.limits.operation_timeout = Duration::from_millis(300);
    assert_eq!(
        TuicClient::connect(config, &server.connector).await.err(),
        Some(TuicError::Timeout)
    );
}

#[tokio::test]
async fn unusable_configurations_are_refused() {
    let server = Server::start().await;
    let refuse = |change: fn(&mut xray_transport::tuic::TuicConfig)| {
        let mut config = server.config();
        change(&mut config);
        config
    };
    for config in [
        refuse(|config| config.password = String::new().into()),
        refuse(|config| config.heartbeat = Duration::ZERO),
        refuse(|config| config.tls.alpn = vec![String::new()]),
        refuse(|config| config.tls.fingerprint = Some("chrome".into())),
        refuse(|config| config.limits.max_udp_sessions = 0),
        refuse(|config| config.remote_addr.set_port(0)),
    ] {
        assert_eq!(
            TuicClient::connect(config, &server.connector).await.err(),
            Some(TuicError::Configuration)
        );
    }
}
