//! The `relay` mask's TURN client against a small server: the socket it gives
//! the carrier, its refreshes, its end and its refusals.
#[path = "support/turn_server.rs"]
mod turn_server;

use std::future::poll_fn;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::{udp, AsyncUdpSocket};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Instant};
use turn_server::{
    Behaviour, TurnServer, ALLOCATE, CHANNEL, PASSWORD, PERMISSION, REFRESH, USERNAME,
};
use xray_transport::relay::{connect, RelayConfig, RelayEnv, RelayError, RelaySource};
use xray_transport::{DnsResolver, SystemDnsResolver, TransportError};
use zeroize::Zeroizing;

fn config(servers: Vec<String>, password: &str) -> RelayConfig {
    RelayConfig {
        source: RelaySource::Static {
            servers,
            username: Zeroizing::new(USERNAME.into()),
            password: Zeroizing::new(password.into()),
        },
        resolvers: Vec::new(),
    }
}

fn env() -> RelayEnv {
    RelayEnv {
        resolver: Arc::new(SystemDnsResolver),
        protector: None,
    }
}

/// The server behind the relay: it sends every datagram back.
async fn echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        loop {
            let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
            socket.send_to(&buffer[..length], from).await.unwrap();
        }
    });
    (address, task)
}

async fn send(socket: &Arc<dyn AsyncUdpSocket>, peer: SocketAddr, data: &[u8], segment: usize) {
    let transmit = udp::Transmit {
        destination: peer,
        ecn: None,
        contents: data,
        segment_size: (segment < data.len()).then_some(segment),
        src_ip: None,
    };
    let mut poller = socket.clone().create_io_poller();
    loop {
        match socket.try_send(&transmit) {
            Ok(()) => return,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                poll_fn(|cx| poller.as_mut().poll_writable(cx))
                    .await
                    .unwrap();
            }
            Err(error) => panic!("{error}"),
        }
    }
}

/// The datagrams of one read, as Quinn splits them.
async fn receive(
    socket: &Arc<dyn AsyncUdpSocket>,
    buffers: usize,
) -> io::Result<Vec<(SocketAddr, Vec<u8>)>> {
    let mut storage = vec![vec![0; 65_536]; buffers];
    let mut bufs: Vec<IoSliceMut<'_>> = storage.iter_mut().map(|b| IoSliceMut::new(b)).collect();
    let mut meta = vec![udp::RecvMeta::default(); buffers];
    let count = poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut meta)).await?;
    let mut datagrams = Vec::new();
    for (buffer, meta) in bufs.iter().zip(&meta).take(count) {
        for datagram in buffer[..meta.len].chunks(meta.stride.max(1)) {
            datagrams.push((meta.addr, datagram.to_vec()));
        }
    }
    Ok(datagrams)
}

/// Sends datagrams of several lengths, a segmented batch among them, and
/// reads each back once, from the server's address.
async fn transfer(socket: &Arc<dyn AsyncUdpSocket>, peer: SocketAddr, buffers: usize) {
    let batch: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
    let mut expected: Vec<Vec<u8>> = batch.chunks(1200).map(<[u8]>::to_vec).collect();
    send(socket, peer, &batch, 1200).await;
    for length in [1, 2, 3, 5, 1200, 1350] {
        let datagram = vec![length as u8; length];
        send(socket, peer, &datagram, length).await;
        expected.push(datagram);
    }
    let mut received = Vec::new();
    while received.len() < expected.len() {
        for (from, datagram) in timeout(Duration::from_secs(5), receive(socket, buffers))
            .await
            .expect("a relayed datagram")
            .unwrap()
        {
            assert_eq!(from, peer);
            received.push(datagram);
        }
    }
    expected.sort();
    received.sort();
    assert_eq!(received, expected);
}

#[tokio::test]
async fn datagrams_cross_the_relay_over_udp_and_tcp() {
    let (peer, _echo) = echo().await;
    for tcp in [false, true] {
        for buffers in [1, 8] {
            let server = TurnServer::start(Behaviour::default()).await;
            let url = if tcp {
                server.tcp_url()
            } else {
                server.udp_url()
            };
            let relay = connect(&config(vec![url], PASSWORD), peer, &env())
                .await
                .unwrap();
            transfer(&relay.socket(), peer, buffers).await;
            assert_eq!(server.allocations(), 1);
            assert_eq!(server.count(PERMISSION), 1);
            assert_eq!(server.count(CHANNEL), 1);
            assert!(server.seen().iter().all(|seen| seen.tcp == tcp));
        }
    }
}

/// A fast download through a relay costs a call for many datagrams and not one
/// for each.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn datagrams_that_wait_are_read_in_one_call() {
    let (peer, _echo) = echo().await;
    let server = TurnServer::start(Behaviour::default()).await;
    let relay = connect(&config(vec![server.udp_url()], PASSWORD), peer, &env())
        .await
        .unwrap();
    let socket = relay.socket();
    for length in 1..=16 {
        send(&socket, peer, &vec![length as u8; 100 + length], 1200).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let read = timeout(Duration::from_secs(5), receive(&socket, 32))
        .await
        .expect("relayed datagrams")
        .unwrap();
    assert_eq!(read.len(), 16);
}

#[tokio::test]
async fn tcp_joins_when_udp_stays_silent() {
    let (peer, _echo) = echo().await;
    let server = TurnServer::start(Behaviour {
        udp_silent: true,
        ..Behaviour::default()
    })
    .await;
    let started = Instant::now();
    let urls = vec![server.tcp_url(), server.udp_url()];
    let relay = connect(&config(urls, PASSWORD), peer, &env())
        .await
        .unwrap();
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(1500), "{took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert!(server.seen().iter().all(|seen| seen.tcp));
    transfer(&relay.socket(), peer, 4).await;
}

/// A DNS server that answers every A question with this host, and any other
/// with no record.
async fn name_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut query = [0_u8; 512];
        while let Ok((read, from)) = socket.recv_from(&mut query).await {
            // The question ends after the name's zero byte, its type and class.
            let name = query[12..read].iter().position(|&byte| byte == 0).unwrap();
            let question = &query[12..12 + name + 5];
            let is_a = question[name + 1..name + 3] == [0, 1];
            let mut answer = query[..2].to_vec();
            answer.extend([0x81, 0x80, 0, 1, 0, u8::from(is_a), 0, 0, 0, 0]);
            answer.extend(question);
            if is_a {
                answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            }
            socket.send_to(&answer, from).await.unwrap();
        }
    });
    (address, task)
}

/// Inside a tunnel the platform's resolver may be the tunnel's own, which
/// answers nothing before the relay it waits for is up.
#[tokio::test]
async fn the_given_resolvers_are_asked_and_a_silent_one_is_not_waited_for() {
    let (peer, _echo) = echo().await;
    let server = TurnServer::start(Behaviour::default()).await;
    let (answers, _names) = name_server().await;
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let url = format!("turn:relay.example.com:{}", server.udp.port());
    let mut config = config(vec![url], PASSWORD);
    config.resolvers = vec![silent.local_addr().unwrap(), answers];
    let env = RelayEnv {
        resolver: Arc::new(SlowNames(Duration::from_secs(60))),
        protector: None,
    };
    let started = Instant::now();
    let relay = connect(&config, peer, &env).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    transfer(&relay.socket(), peer, 4).await;
}

/// Names take `.0` to be looked up, and stand for this host.
struct SlowNames(Duration);

#[async_trait::async_trait]
impl DnsResolver for SlowNames {
    async fn resolve(&self, _domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
        tokio::time::sleep(self.0).await;
        Ok(SocketAddr::from(([127, 0, 0, 1], port)))
    }
}

/// UDP by a name that takes `lookup`, TCP by the address: what the race took
/// and how long.
async fn race_with_a_slow_name(lookup: Duration) -> (bool, Duration) {
    let (peer, _echo) = echo().await;
    let server = TurnServer::start(Behaviour::default()).await;
    let udp = format!("turn:relay.example.com:{}", server.udp.port());
    let env = RelayEnv {
        resolver: Arc::new(SlowNames(lookup)),
        protector: None,
    };
    let started = Instant::now();
    let _relay = connect(&config(vec![udp, server.tcp_url()], PASSWORD), peer, &env)
        .await
        .unwrap();
    (server.seen().iter().any(|seen| seen.tcp), started.elapsed())
}

#[tokio::test]
async fn a_slow_name_lookup_does_not_eat_the_head_start_of_udp() {
    let (tcp, took) = race_with_a_slow_name(Duration::from_secs(2)).await;
    assert!(!tcp, "TCP was asked while the UDP server had no address");
    assert!(took < Duration::from_secs(3), "{took:?}");
}

#[tokio::test]
async fn tcp_does_not_wait_for_a_name_without_an_answer() {
    let (tcp, took) = race_with_a_slow_name(Duration::from_secs(60)).await;
    assert!(tcp);
    assert!(took < Duration::from_secs(8), "{took:?}");
}

#[tokio::test]
async fn the_loser_of_the_race_is_released() {
    let (peer, _echo) = echo().await;
    let first = TurnServer::start(Behaviour::default()).await;
    let second = TurnServer::start(Behaviour::default()).await;
    let urls = vec![first.udp_url(), second.udp_url()];
    let relay = connect(&config(urls, PASSWORD), peer, &env())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(first.released() + second.released(), 1);
    transfer(&relay.socket(), peer, 4).await;
}

#[tokio::test]
async fn close_releases_the_allocation() {
    let (peer, _echo) = echo().await;
    for tcp in [false, true] {
        let server = TurnServer::start(Behaviour::default()).await;
        let url = if tcp {
            server.tcp_url()
        } else {
            server.udp_url()
        };
        let relay = connect(&config(vec![url], PASSWORD), peer, &env())
            .await
            .unwrap();
        // What is sent just before the release still goes through.
        let socket = relay.socket();
        relay.release();
        transfer(&socket, peer, 4).await;
        drop(relay);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(server.released(), 1, "tcp={tcp}");
    }
}

#[tokio::test]
async fn refreshes_keep_the_allocation_the_permission_and_the_channel() {
    let (peer, _echo) = echo().await;
    for tcp in [false, true] {
        let server = TurnServer::start(Behaviour {
            stale_once: Some(REFRESH),
            ..Behaviour::default()
        })
        .await;
        let url = if tcp {
            server.tcp_url()
        } else {
            server.udp_url()
        };
        let relay = connect(&config(vec![url], PASSWORD), peer, &env())
            .await
            .unwrap();
        let socket = relay.socket();
        // The carrier reads all the time, which brings the answers in.
        let reading = {
            let socket = socket.clone();
            tokio::spawn(async move { while receive(&socket, 4).await.is_ok() {} })
        };
        tokio::time::pause();
        // Half of 600 s for the allocation, 240 s for the permission and
        // 480 s for the channel.
        tokio::time::sleep(Duration::from_secs(1000)).await;
        assert!(server.count(REFRESH) >= 3, "{:?}", server.seen());
        assert!(server.count(PERMISSION) >= 5, "{:?}", server.seen());
        assert!(server.count(CHANNEL) >= 3, "{:?}", server.seen());
        assert_eq!(server.released(), 0);
        assert!(!reading.is_finished(), "the allocation was lost");
        tokio::time::resume();
        reading.abort();
        let _ = reading.await;
        transfer(&socket, peer, 4).await;
    }
}

#[tokio::test]
async fn an_allocation_that_cannot_be_refreshed_ends_with_an_error() {
    let (peer, _echo) = echo().await;
    let server = TurnServer::start(Behaviour {
        lifetime: Some(2),
        ..Behaviour::default()
    })
    .await;
    let relay = connect(&config(vec![server.udp_url()], PASSWORD), peer, &env())
        .await
        .unwrap();
    server.forget_allocations();
    let socket = relay.socket();
    let error = timeout(Duration::from_secs(5), receive(&socket, 4))
        .await
        .expect("the socket reports the loss")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{error}");
    assert!(socket
        .try_send(&udp::Transmit {
            destination: peer,
            ecn: None,
            contents: b"late",
            segment_size: None,
            src_ip: None,
        })
        .is_err());
}

#[tokio::test]
async fn a_stale_nonce_is_taken_again() {
    let (peer, _echo) = echo().await;
    let server = TurnServer::start(Behaviour {
        stale_once: Some(ALLOCATE),
        ..Behaviour::default()
    })
    .await;
    let relay = connect(&config(vec![server.udp_url()], PASSWORD), peer, &env())
        .await
        .unwrap();
    transfer(&relay.socket(), peer, 4).await;
}

async fn refused(behaviour: Behaviour, password: &str, peer: SocketAddr) -> RelayError {
    let server = TurnServer::start(behaviour).await;
    let urls = vec![server.udp_url(), server.tcp_url()];
    let error = connect(&config(urls, password), peer, &env())
        .await
        .unwrap_err();
    let text = format!("{error} {error:?}");
    for secret in [USERNAME, password] {
        assert!(!text.contains(secret), "{text}");
    }
    error
}

#[tokio::test]
async fn refusals_reach_the_caller() {
    let (peer, _echo) = echo().await;
    assert_eq!(
        refused(Behaviour::default(), "synthetic-wrong-password", peer).await,
        RelayError::Credentials
    );
    let quota = Behaviour {
        refuse_allocate: Some(486),
        ..Behaviour::default()
    };
    let error = refused(quota, PASSWORD, peer).await;
    assert_eq!(error, RelayError::Refused(486));
    assert_eq!(
        error.to_string(),
        "the TURN relay refused the request (error 486)"
    );
    let no_ipv6 = Behaviour {
        no_ipv6: true,
        ..Behaviour::default()
    };
    assert_eq!(
        refused(no_ipv6, PASSWORD, "[2001:db8::1]:443".parse().unwrap()).await,
        RelayError::NoIpv6
    );
}

#[tokio::test]
async fn a_relay_that_never_answers_fails_within_the_budget() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let url = format!("turn:{}", silent.local_addr().unwrap());
    let started = Instant::now();
    let error = connect(
        &config(vec![url], PASSWORD),
        "203.0.113.1:443".parse().unwrap(),
        &env(),
    )
    .await
    .unwrap_err();
    assert_eq!(error, RelayError::Unreachable);
    assert!(started.elapsed() <= Duration::from_secs(13));
}

#[tokio::test]
async fn turns_servers_alone_are_no_server() {
    let error = connect(
        &config(vec!["turns:relay.example.com:443".into()], PASSWORD),
        "203.0.113.1:443".parse().unwrap(),
        &env(),
    )
    .await
    .unwrap_err();
    assert_eq!(error, RelayError::NoServer);
}

#[tokio::test]
async fn a_service_without_a_provider_says_so() {
    let config = RelayConfig {
        source: RelaySource::Service {
            name: "dion".into(),
            room: Zeroizing::new("synthetic-room".into()),
        },
        resolvers: Vec::new(),
    };
    let error = connect(&config, "203.0.113.1:443".parse().unwrap(), &env())
        .await
        .unwrap_err();
    assert_eq!(error, RelayError::NoProvider);
    assert_eq!(error.to_string(), "this build has no relay pass provider");
    assert!(!format!("{config:?}").contains("synthetic-room"));
}

#[test]
fn debug_names_no_credential() {
    let text = format!("{:?}", config(vec!["turn:203.0.113.9".into()], PASSWORD));
    for secret in [USERNAME, PASSWORD, "203.0.113.9"] {
        assert!(!text.contains(secret), "{text}");
    }
}
