//! A line against a server whose every message a test sends and reads by
//! hand, over sockets of this machine.

use super::*;
use crate::{
    client::Stop,
    stack::{Egress, Runner, Stack},
    FlowLimits, PeerConfig,
};
use bytes::BytesMut;
use std::net::Ipv4Addr;
use tokio::{net::UdpSocket, sync::Semaphore, time::timeout};
use xray_proxy::wireguard::{Amnezia, AmneziaFields, KeyMaterial};

const CLIENT: [u8; 32] = [0x42; 32];
const SERVER: [u8; 32] = [0x53; 32];
const WAIT: Duration = Duration::from_secs(5);

fn public(secret: [u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(secret)).to_bytes()
}

fn key(bytes: [u8; 32]) -> KeyMaterial {
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    KeyMaterial::parse(&hex).unwrap()
}

fn config(endpoint: SocketAddr) -> Config {
    Config {
        secret_key: key(CLIENT),
        peers: vec![PeerConfig {
            public_key: key(public(SERVER)),
            preshared_key: None,
            endpoint,
            allowed_ips: vec!["198.51.100.0/24".parse().unwrap()],
            keepalive: 0,
            keepalive_max: 0,
        }],
        addresses: vec!["10.44.0.2".parse().unwrap()],
        mtu: 1420,
        reserved: None,
        amnezia: None,
    }
}

/// A line with sockets and both of its ends.
struct Client {
    line: Arc<Line>,
    out: Out,
    comes: In,
}

impl Client {
    async fn new(config: &Config, limits: FlowLimits) -> Self {
        Self::masked(config, limits, None).await
    }

    async fn masked(
        config: &Config,
        limits: FlowLimits,
        masks: Option<crate::carrier::Masks>,
    ) -> Self {
        config.validate().unwrap();
        let carrier = Carrier {
            ipv4: true,
            ipv6: false,
            protector: None,
            masks,
            stop: Stop::new(),
            current: Mutex::default(),
        };
        let line = Line::new(config, carrier).unwrap();
        line.open().await.unwrap();
        Self {
            out: Out::new(Arc::clone(&line)),
            comes: In::new(Arc::clone(&line), limits.reads()),
            line,
        }
    }

    /// Sends a packet as the stack does, which waits for room first.
    async fn send(&mut self, packet: &[u8]) {
        if self.out.room() == 0 {
            self.flush().await;
        }
        self.out
            .packet(packet.len(), |out| out.copy_from_slice(packet));
    }

    /// Sends what waits, also when the sockets had no room at first.
    async fn flush(&mut self) {
        while !self.out.flush() {
            assert_eq!(self.out.room(), 0);
            timeout(WAIT, self.out.wait()).await.expect("no room");
        }
        assert!(self.out.room() >= 18);
    }

    /// The packets that come next, those of one look at the sockets.
    async fn next(&mut self) -> Vec<Vec<u8>> {
        assert!(timeout(WAIT, self.comes.wait()).await.expect("none came"));
        let mut packets = Vec::new();
        self.comes.each(|packet| packets.push(packet.to_vec()));
        packets
    }

    /// Sees to what comes for a moment: no packet does.
    async fn nothing_comes(&mut self) {
        self.nothing_comes_for(Duration::from_millis(50)).await;
    }

    async fn nothing_comes_for(&mut self, time: Duration) {
        let waited = timeout(time, self.comes.wait()).await;
        assert!(waited.is_err(), "a packet came");
    }
}

/// The other end, one message at a time.
struct Server {
    tunnel: Tunn,
    limiter: Arc<RateLimiter>,
    socket: UdpSocket,
    /// Where the last datagram came from.
    client: Option<SocketAddr>,
    /// AmneziaWG as the client's other side has it.
    wire: Option<Wire>,
}

impl Server {
    async fn new() -> Self {
        Self::with(None).await
    }

    async fn with(amnezia: Option<&Amnezia>) -> Self {
        let secret = StaticSecret::from(SERVER);
        let limiter = Arc::new(RateLimiter::new(&PublicKey::from(&secret), 100));
        Self {
            tunnel: Tunn::new(
                secret,
                PublicKey::from(public(CLIENT)),
                None,
                None,
                IndexTable::from_os_rng(),
                Arc::clone(&limiter),
            ),
            limiter,
            socket: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
            client: None,
            wire: amnezia.map(|it| Wire::new(it.clone(), &public(SERVER), [public(CLIENT)])),
        }
    }

    fn address(&self) -> SocketAddr {
        self.socket.local_addr().unwrap()
    }

    /// The next datagram as it is on the wire.
    async fn datagram(&mut self) -> Vec<u8> {
        let mut bytes = vec![0; 65_536];
        let read = timeout(WAIT, self.socket.recv_from(&mut bytes)).await;
        let (length, from) = read.expect("no datagram came").unwrap();
        self.client = Some(from);
        bytes.truncate(length);
        bytes
    }

    fn take(&mut self, datagram: &[u8]) -> TunnResult {
        let mut datagram = datagram.to_vec();
        if let Some(wire) = &self.wire {
            let Opened { padding, length } = wire.open(&mut datagram).expect("a message");
            datagram = datagram[padding..padding + length].to_vec();
        }
        let message = Packet::from_bytes(BytesMut::from(&datagram[..]));
        let message = self.limiter.verify_packet(self.client.unwrap(), message);
        match message {
            Ok(message) => self.tunnel.handle_incoming_packet(message),
            Err(result) => result,
        }
    }

    /// The packet in the next datagram, which is a transport message.
    async fn packet(&mut self) -> Vec<u8> {
        let datagram = self.datagram().await;
        match self.take(&datagram) {
            TunnResult::WriteToTunnel(packet) => packet.to_vec(),
            other => panic!("{other:?} in place of a packet"),
        }
    }

    /// What a message of this end is on the wire.
    fn as_sent(&self, message: impl Into<Packet>) -> Vec<u8> {
        let message: Packet = message.into();
        let mut message = message.to_vec();
        let Some(wire) = &self.wire else {
            return message;
        };
        let around = wire.seal(&mut message).unwrap();
        let mut datagram = vec![0; around.padding];
        Wire::pad(&mut datagram, around.nonce);
        datagram.extend(message);
        datagram
    }

    async fn say(&self, datagram: &[u8]) {
        let sent = self.socket.send_to(datagram, self.client.unwrap()).await;
        assert_eq!(sent.unwrap(), datagram.len());
    }

    fn sealed(&mut self, packet: &[u8]) -> Vec<u8> {
        let packet = Packet::from_bytes(BytesMut::from(packet));
        let message = self.tunnel.handle_outgoing_packet(packet, None).unwrap();
        assert!(matches!(message, WgKind::Data(_)), "no session");
        self.as_sent(message)
    }

    async fn send(&mut self, packet: &[u8]) {
        let datagram = self.sealed(packet);
        self.say(&datagram).await;
    }
}

/// An IP packet of `size` bytes between the client and `198.51.100.7`, whose
/// bytes `mark` tells apart.
fn packet(to_server: bool, size: usize, mark: u8) -> Vec<u8> {
    let mut packet = vec![mark; size];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(size as u16).to_be_bytes());
    let (client, server) = ([10, 44, 0, 2], [198, 51, 100, 7]);
    let (from, to) = if to_server {
        (client, server)
    } else {
        (server, client)
    };
    packet[12..16].copy_from_slice(&from);
    packet[16..20].copy_from_slice(&to);
    packet
}

/// A client and a server with a session, and nothing on the way.
async fn joined(config: &Config, mut server: Server, limits: FlowLimits) -> (Client, Server) {
    let mut client = Client::new(config, limits).await;
    begin(&mut client, &mut server).await;
    (client, server)
}

async fn begin(client: &mut Client, server: &mut Server) {
    let first = packet(true, 100, 1);
    client.send(&first).await;
    client.flush().await;
    client.nothing_comes().await;
    let initiation = server.datagram().await;
    let TunnResult::WriteToNetwork(response) = server.take(&initiation) else {
        panic!("no initiation");
    };
    let response = server.as_sent(response);
    server.say(&response).await;
    client.nothing_comes().await;
    assert!(server.packet().await.is_empty(), "a keepalive confirms it");
    assert_eq!(
        server.packet().await[..100],
        first,
        "the packet that waited"
    );
}

/// Two ends with a session, WireGuard as it is.
async fn plain() -> (Client, Server) {
    let server = Server::new().await;
    joined(&config(server.address()), server, FlowLimits::DESKTOP).await
}

#[tokio::test]
async fn what_goes_together_arrives_as_it_would_alone() {
    let (mut client, mut server) = plain().await;
    // Lengths that take more than one batch, change in the middle, and are
    // padded to 16 bytes, but not beyond the MTU.
    let mut sizes = vec![1420; 100];
    sizes.extend([40, 52, 64, 1420, 41, 1400, 1419]);
    sizes.extend([52; 90]);
    let sizes: Vec<_> = sizes.into_iter().enumerate().collect();
    // As many at a time as the server's socket surely holds.
    for sizes in sizes.chunks(60) {
        for &(mark, size) in sizes {
            client.send(&packet(true, size, mark as u8)).await;
        }
        client.flush().await;
        for &(mark, size) in sizes {
            let datagram = server.datagram().await;
            assert_eq!(datagram.len(), 32 + size.next_multiple_of(16).min(1420));
            // In the order they were sent in: the keepalive and the packet
            // that waited were the first two.
            assert_eq!(datagram[8..16], (mark as u64 + 2).to_le_bytes());
            let TunnResult::WriteToTunnel(opened) = server.take(&datagram) else {
                panic!("not a packet");
            };
            assert!(opened[..size] == packet(true, size, mark as u8), "{mark}");
            assert!(opened[size..].iter().all(|&byte| byte == 0));
        }
    }
}

#[tokio::test]
async fn what_comes_together_is_taken_together() {
    for limits in [FlowLimits::MOBILE, FlowLimits::DESKTOP] {
        let server = Server::new().await;
        let (mut client, mut server) = joined(&config(server.address()), server, limits).await;
        let mut next = 0;
        for marks in [0..60, 60..120] {
            for mark in marks.clone() {
                let packet = packet(false, 1300 + usize::from(mark), mark);
                server.send(&packet).await;
            }
            while next < marks.end {
                for came in client.next().await {
                    assert!(came == packet(false, 1300 + usize::from(next), next));
                    next += 1;
                }
            }
        }
        client.nothing_comes().await;
    }
}

/// New keys arrive between packets sealed with the old ones, all of it read
/// at once.
#[tokio::test]
async fn a_batch_with_a_handshake_in_it_loses_nothing() {
    let (mut client, mut server) = plain().await;
    // The sessions' ages are told apart by the tick.
    client.nothing_comes_for(2 * TICK).await;
    let first = server.sealed(&packet(false, 500, 1));
    let initiation = server.tunnel.format_handshake_initiation(true).unwrap();
    let second = server.sealed(&packet(false, 500, 2));
    let mut late = server.sealed(&packet(false, 500, 3));
    server.say(&first).await;
    let initiation = server.as_sent(initiation);
    server.say(&initiation).await;
    server.say(&second).await;
    let mut came = client.next().await;
    while came.len() < 2 {
        came.extend(client.next().await);
    }
    assert!(came == [packet(false, 500, 1), packet(false, 500, 2)]);
    // The client has answered, and the new session carries both ways while
    // the old one still opens what was late.
    let response = server.datagram().await;
    assert_eq!(response[0], 2);
    assert!(matches!(
        server.take(&response),
        TunnResult::WriteToNetwork(_)
    ));
    server.send(&packet(false, 500, 4)).await;
    server.say(&late).await;
    let mut came = client.next().await;
    while came.len() < 2 {
        came.extend(client.next().await);
    }
    assert!(came == [packet(false, 500, 4), packet(false, 500, 3)]);
    client.send(&packet(true, 700, 5)).await;
    client.flush().await;
    let datagram = server.datagram().await;
    assert_eq!(datagram[8..16], [0; 8], "the first of a new session");
    // A copy of what came is nothing new, and neither is a damaged one.
    server.say(&late).await;
    let end = late.len() - 1;
    late[end] ^= 1;
    server.say(&late).await;
    client.nothing_comes().await;
}

/// The sockets are replaced while a batch waits, and again while it cannot
/// go: it leaves by the newest, and the ones before are read for a while.
#[tokio::test]
async fn a_change_of_network_in_the_middle_of_a_batch() {
    let (mut client, mut server) = plain().await;
    let before = server.client.unwrap();
    for mark in 0..30 {
        client.send(&packet(true, 1420, mark)).await;
    }
    client.line.open().await.unwrap();
    // Nobody knows yet whether these sockets have room.
    assert!(!client.out.flush());
    assert_eq!(client.out.room(), 0);
    client.line.open().await.unwrap();
    client.flush().await;
    for mark in 0..30 {
        assert!(server.packet().await == packet(true, 1420, mark));
    }
    let after = server.client.unwrap();
    assert_ne!(before, after);
    // An answer to the new sockets, and one that was on its way to the old.
    server.send(&packet(false, 90, 1)).await;
    assert!(client.next().await == [packet(false, 90, 1)]);
    server.client = Some(before);
    server.send(&packet(false, 90, 2)).await;
    assert!(client.next().await == [packet(false, 90, 2)]);
}

/// What finds the sockets without room goes as soon as they have some, though
/// nobody has more to say.
#[tokio::test]
async fn what_found_no_room_goes_when_there_is_some() {
    let (client, mut server) = plain().await;
    let Client { line, out, comes } = client;
    let stop = Stop::new();
    let (near, far) = ("10.44.0.2".parse().unwrap(), "198.51.100.7:53");
    let out = Egress::Line(Box::new(out));
    let stack = Stack::new(&[near], 1420, FlowLimits::MOBILE, out);
    let runner = tokio::spawn(Runner::new(Arc::clone(&stack), comes).run(stop.clone()));
    let place = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let flow = stack.open_udp(near, far.parse().unwrap(), place).unwrap();
    for round in 0..3 {
        // Nobody knows yet whether these sockets have room.
        line.open().await.unwrap();
        flow.send(&[round; 100]).unwrap();
        assert_eq!(server.packet().await[28..128], [round; 100]);
    }
    stop.close();
    runner.await.unwrap();
}

#[tokio::test]
async fn the_sockets_before_are_read_for_three_seconds() {
    let (mut client, mut server) = plain().await;
    let before = server.client.unwrap();
    let old = Arc::downgrade(&client.line.carrier.sockets().unwrap());
    client.line.open().await.unwrap();
    let changed = Instant::now();
    client.nothing_comes().await;
    server.client = Some(before);
    server.send(&packet(false, 90, 1)).await;
    assert!(client.next().await == [packet(false, 90, 1)]);
    assert!(old.upgrade().is_some());
    while old.upgrade().is_some() {
        assert!(changed.elapsed() < DRAIN + 2 * TICK);
        let _ = timeout(Duration::from_millis(20), client.comes.wait()).await;
    }
    assert!(changed.elapsed() >= DRAIN);
}

/// The peer that sends much gets a socket of its own. Nothing is lost by it or
/// comes in another order, and the first socket has what the peer sends from
/// elsewhere, and all of it once the other is let go of.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_peer_that_sends_much_has_a_socket_of_its_own() {
    /// Whether something is there to be read.
    fn has_some(socket: &Socket) -> bool {
        let socket = socket2::SockRef::from(socket.inner());
        socket
            .peek(&mut [std::mem::MaybeUninit::uninit(); 1])
            .is_ok()
    }
    async fn cross(client: &mut Client, server: &mut Server, marks: Range<u8>) {
        for mark in marks.clone() {
            server.send(&packet(false, 1420, mark)).await;
        }
        let mut next = marks.start;
        while next < marks.end {
            for came in client.next().await {
                assert!(came == packet(false, 1420, next), "{next}");
                next += 1;
            }
        }
    }

    let (mut client, mut server) = plain().await;
    let port = server.client.unwrap().port();
    let began = Instant::now();
    cross(&mut client, &mut server, 0..31).await;
    assert!(client.comes.beside.socket.is_none(), "that was little");
    while client.comes.beside.socket.is_none() {
        assert!(began.elapsed() < WAIT, "it never got one");
        cross(&mut client, &mut server, 0..64).await;
    }

    let Some(Sockets::Plain([Some(first), None])) = client.comes.sockets.as_deref() else {
        panic!("other sockets");
    };
    let beside = client.comes.beside.socket.as_ref().unwrap();
    assert_eq!(beside.from(), Some(server.address()));
    assert_eq!(beside.inner().local_addr().unwrap().port(), port);
    server.send(&packet(false, 90, 1)).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(has_some(beside) && !has_some(first));
    assert!(client.next().await == [packet(false, 90, 1)]);
    cross(&mut client, &mut server, 0..120).await;

    // The peer moves, and is answered where it is.
    server.socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    cross(&mut client, &mut server, 0..10).await;
    client.send(&packet(true, 90, 2)).await;
    client.flush().await;
    assert!(server.packet().await[..90] == packet(true, 90, 2));
    assert_eq!(server.client.unwrap().port(), port);

    // It is silent for a while, and goes on.
    client.nothing_comes_for(3 * TICK).await;
    assert!(client.comes.beside.socket.is_none());
    cross(&mut client, &mut server, 0..10).await;
}

/// Xray-core's `bind`: `reserved` over bytes 1..3 of each datagram sent, and
/// those bytes cleared on each one received, `reserved` set or not.
#[tokio::test]
async fn reserved_bytes_are_written_on_the_way_out_and_cleared_on_the_way_in() {
    for reserved in [None, Some([7, 8, 9])] {
        let mut server = Server::new().await;
        let config = Config {
            reserved,
            ..config(server.address())
        };
        let mut client = Client::new(&config, FlowLimits::DESKTOP).await;
        let expected = reserved.unwrap_or_default();
        client.send(&packet(true, 100, 1)).await;
        client.flush().await;
        client.nothing_comes().await;
        let cleared = async |server: &mut Server| {
            let mut datagram = server.datagram().await;
            assert_eq!(datagram[1..4], expected);
            datagram[1..4].fill(0);
            datagram
        };
        let echoed = |mut datagram: Vec<u8>| {
            datagram[1..4].fill(9);
            datagram
        };
        let initiation = cleared(&mut server).await;
        let TunnResult::WriteToNetwork(response) = server.take(&initiation) else {
            panic!("no initiation");
        };
        let response = echoed(server.as_sent(response));
        server.say(&response).await;
        client.nothing_comes().await;
        for size in [0, 112] {
            let datagram = cleared(&mut server).await;
            assert_eq!(datagram.len(), 32 + size);
            assert!(matches!(
                server.take(&datagram),
                TunnResult::WriteToTunnel(_)
            ));
        }
        for mark in 0..3 {
            client.send(&packet(true, 1000, mark)).await;
        }
        client.flush().await;
        for mark in 0..3 {
            let datagram = cleared(&mut server).await;
            let TunnResult::WriteToTunnel(opened) = server.take(&datagram) else {
                panic!("not a packet");
            };
            assert!(opened[..1000] == packet(true, 1000, mark));
        }
        let datagram = echoed(server.sealed(&packet(false, 90, 4)));
        server.say(&datagram).await;
        assert!(client.next().await == [packet(false, 90, 4)]);
    }
}

/// Transport messages with nine bytes before them and a type of their own, by
/// a plain socket and by a masked one; what is no message of the server's is
/// read over.
#[tokio::test]
async fn amnezias_messages_cross_plain_and_masked_sockets() {
    let parameters = Amnezia::new(AmneziaFields {
        s: [None, None, None, Some(9)],
        h: [None, None, None, Some("700")],
        ..Default::default()
    })
    .unwrap()
    .unwrap();
    for masked in [false, true] {
        let mut server = Server::with(Some(&parameters)).await;
        let config = Config {
            amnezia: Some(parameters.clone()),
            ..config(server.address())
        };
        let masks = masked.then(|| crate::carrier::Masks {
            config: Arc::default(),
            peer: server.address(),
        });
        let mut client = Client::masked(&config, FlowLimits::DESKTOP, masks).await;
        begin(&mut client, &mut server).await;
        for mark in 0..50 {
            client.send(&packet(true, 1420, mark)).await;
        }
        client.flush().await;
        for mark in 0..50 {
            let datagram = server.datagram().await;
            assert_eq!(datagram.len(), 9 + 1452, "masked: {masked}");
            assert_eq!(datagram[9..13], 700u32.to_le_bytes());
            let TunnResult::WriteToTunnel(opened) = server.take(&datagram) else {
                panic!("not a packet");
            };
            assert!(opened[..] == packet(true, 1420, mark));
        }
        let message = server.sealed(&packet(false, 90, 1));
        server.say(&[7; 60]).await;
        server.say(&message[9..]).await;
        server.say(&message).await;
        assert!(client.next().await == [packet(false, 90, 1)]);
    }
}

/// Peers that answer nothing keep a few packets each, and the handshakes they
/// are asked for do not pile up.
#[tokio::test]
async fn without_a_session_little_is_kept() {
    let mut server = Server::new().await;
    let mut client = Client::new(&config(server.address()), FlowLimits::DESKTOP).await;
    for mark in 0..200 {
        client.send(&packet(true, 1420, mark)).await;
        client.flush().await;
    }
    client.nothing_comes().await;
    let initiation = server.datagram().await;
    let TunnResult::WriteToNetwork(response) = server.take(&initiation) else {
        panic!("no initiation");
    };
    let response = server.as_sent(response);
    server.say(&response).await;
    client.nothing_comes().await;
    assert!(server.packet().await.is_empty());
    for mark in 0..PENDING as u8 {
        assert!(server.packet().await == packet(true, 1420, mark));
    }
    let more = timeout(Duration::from_millis(50), server.datagram()).await;
    assert!(more.is_err(), "more was kept");
}

/// Whatever strangers send: nothing comes of it, nothing grows, and the
/// session goes on.
#[tokio::test]
async fn what_strangers_send_changes_nothing() {
    let (mut client, mut server) = plain().await;
    let to = server.client.unwrap();
    let stranger = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let data = server.sealed(&packet(false, 90, 1));
    let secret = StaticSecret::from([0x77; 32]);
    let limiter = Arc::new(RateLimiter::new(&PublicKey::from(&secret), 100));
    let mut other = Tunn::new(
        secret,
        PublicKey::from(public(CLIENT)),
        None,
        None,
        IndexTable::from_os_rng(),
        limiter,
    );
    for round in 0..400usize {
        let initiation = other.format_handshake_initiation(true).unwrap();
        let initiation: Packet = initiation.into();
        let mut cut = data.clone();
        cut.truncate(round % data.len());
        // Bytes 1..3 are cleared, whatever they were.
        let mut damaged = data.clone();
        let place = [0].into_iter().chain(4..data.len()).cycle().nth(round);
        damaged[place.unwrap()] ^= 1 << (round % 8);
        let mut kind = vec![round as u8; round % 200];
        if let Some(first) = kind.first_mut() {
            *first = (round % 5) as u8;
        }
        for datagram in [&initiation[..], &cut, &damaged, &kind, &[]] {
            stranger.send_to(datagram, to).await.unwrap();
        }
        if round % 5 == 0 {
            client.nothing_comes_for(Duration::from_millis(1)).await;
        }
    }
    client.nothing_comes().await;
    assert!(lock(&client.line.known).len() <= 2);
    assert!(lock(&client.line.waiting).is_empty());
    // Where it goes is still where the peer is.
    client.send(&packet(true, 90, 2)).await;
    client.flush().await;
    assert_eq!(server.packet().await[..90], packet(true, 90, 2));
    server.say(&data).await;
    assert!(client.next().await == [packet(false, 90, 1)]);
}

/// A peer whose messages are real and whose packets are nonsense, of every
/// length up to a whole one's.
#[tokio::test]
async fn nonsense_from_the_peer_itself_is_read_over() {
    let (mut client, mut server) = plain().await;
    let mut nonsense = packet(false, 1420, 0xff);
    for length in 1..=1420 {
        // Every version, and lengths that are not the packet's.
        nonsense[0] = (length * 7) as u8;
        nonsense[3] = (length * 13) as u8;
        server.send(&nonsense[..length]).await;
        if length % 20 == 0 {
            let _ = timeout(Duration::from_millis(1), client.comes.wait()).await;
            client.comes.each(|packet| assert!(packet.len() <= 1424));
        }
    }
    let _ = timeout(Duration::from_millis(50), client.comes.wait()).await;
    client.comes.each(|_| {});
    server.send(&packet(false, 90, 1)).await;
    assert!(client.next().await == [packet(false, 90, 1)]);
}

#[tokio::test]
async fn a_peer_speaks_for_its_own_addresses_alone() {
    let (mut client, mut server) = plain().await;
    let mut other = packet(false, 90, 1);
    other[12..16].copy_from_slice(&[203, 0, 113, 7]);
    server.send(&other).await;
    server.send(&packet(false, 90, 2)).await;
    assert!(client.next().await == [packet(false, 90, 2)]);
    // Neither does a packet leave for an address nobody has.
    let mut nowhere = packet(true, 90, 3);
    nowhere[16..20].copy_from_slice(&[203, 0, 113, 7]);
    client.send(&nowhere).await;
    client.send(&packet(true, 90, 4)).await;
    client.flush().await;
    assert_eq!(server.packet().await[..90], packet(true, 90, 4));
}

/// A server that restarts: its system refuses what comes meanwhile. Windows
/// reports that to the next read of a socket without a peer.
#[tokio::test]
async fn a_refused_datagram_does_not_end_the_way() {
    let (mut client, mut server) = plain().await;
    // Not of the loopback address the other tests take ports of, where there
    // is another: nobody takes it in the meantime.
    let host = if cfg!(target_vendor = "apple") {
        "127.0.0.1"
    } else {
        "127.0.0.2"
    };
    let closed = UdpSocket::bind((host, 0)).await.unwrap();
    let nobody = closed.local_addr().unwrap();
    drop(closed);
    let Some(Sockets::Plain([Some(socket), None])) = client.comes.sockets.as_deref() else {
        panic!("one socket of IPv4");
    };
    assert_eq!(socket.try_send(b"request", 7, nobody), 7);
    let refused = Instant::now();
    server.send(&packet(false, 90, 1)).await;
    assert!(client.next().await == [packet(false, 90, 1)]);
    assert!(refused.elapsed() < RETRY, "the sockets were left alone");
}

/// Windows reports a datagram that is larger than there is room for, other
/// systems cut it.
#[tokio::test]
async fn a_datagram_larger_than_a_slot_does_not_end_the_way() {
    let (mut client, mut server) = plain().await;
    let to = server.client.unwrap();
    server.socket.send_to(&[1; 9000], to).await.unwrap();
    let sent = Instant::now();
    server.send(&packet(false, 90, 1)).await;
    assert!(client.next().await == [packet(false, 90, 1)]);
    assert!(sent.elapsed() < RETRY, "the sockets were left alone");
}

/// Sockets that fail for good are left alone for a while each time, and read
/// again then.
#[tokio::test]
async fn sockets_that_failed_are_read_again_later() {
    let (mut client, mut server) = plain().await;
    client.comes.failed(&std::io::ErrorKind::NetworkDown.into());
    let failed = Instant::now();
    server.send(&packet(false, 90, 1)).await;
    assert!(client.next().await == [packet(false, 90, 1)]);
    assert!(failed.elapsed() >= RETRY, "it would spin");
    // One datagram was refused, no more: Windows says it with WSAECONNRESET.
    let error = if cfg!(windows) {
        std::io::Error::from_raw_os_error(10_054)
    } else {
        std::io::ErrorKind::ConnectionRefused.into()
    };
    client.comes.failed(&error);
    let refused = Instant::now();
    server.send(&packet(false, 90, 2)).await;
    assert!(client.next().await == [packet(false, 90, 2)]);
    assert!(refused.elapsed() < RETRY);
}

#[tokio::test]
async fn memory_goes_when_nothing_does() {
    let (mut client, mut server) = plain().await;
    client.send(&packet(true, 1420, 1)).await;
    client.flush().await;
    server.packet().await;
    server.send(&packet(false, 1420, 1)).await;
    client.next().await;
    assert!(!client.comes.inbox.bytes().is_empty());
    for _ in 0..QUIET {
        assert!(!client.comes.inbox.bytes().is_empty());
        client.comes.on_tick();
    }
    assert!(client.comes.inbox.bytes().is_empty());
    assert!(client.out.rest(), "something was sent since");
    assert!(!client.out.rest());
    assert!(client.out.memory.is_none());
    // And comes back.
    client.send(&packet(true, 1420, 2)).await;
    client.flush().await;
    assert!(server.packet().await == packet(true, 1420, 2));
    server.send(&packet(false, 1420, 2)).await;
    assert!(client.next().await == [packet(false, 1420, 2)]);
}

/// Sockets whose mask asks `peer` for an answer first, and waits for it.
async fn silent_masks(peer: SocketAddr) -> Arc<Sockets> {
    use xray_transport::{
        header_custom::{CustomItem, HeaderCustomUdpConfig},
        hysteria::{HeaderCustomCarrier, HysteriaCarrierConfig},
    };
    let item = |packet: &[u8]| CustomItem {
        delay: (0, 0),
        rand: 0,
        rand_range: (0, 255),
        packet: packet.to_vec(),
        capture: String::new(),
        reuse: String::new(),
        transform: None,
    };
    let carrier = Carrier {
        ipv4: true,
        ipv6: false,
        protector: None,
        masks: Some(crate::carrier::Masks {
            config: Arc::new(HysteriaCarrierConfig {
                header_custom: Some(HeaderCustomCarrier {
                    config: Arc::new(HeaderCustomUdpConfig {
                        standalone: true,
                        client: vec![item(b"REQ")],
                        server: vec![item(b"ACK")],
                    }),
                    before_salamander: false,
                    before_noise: false,
                }),
                ..Default::default()
            }),
            peer,
        }),
        stop: Stop::new(),
        current: Mutex::default(),
    };
    carrier.open().await.unwrap();
    carrier.sockets().unwrap()
}

/// The network swallows everything, the way out fills, and another network
/// takes its place.
#[tokio::test]
async fn a_wait_for_room_ends_with_its_network() {
    let (client, mut server) = plain().await;
    let Client { line, out, comes } = client;
    let stop = Stop::new();
    let (near, far) = ("10.44.0.2".parse().unwrap(), "198.51.100.7:53");
    let out = Egress::Line(Box::new(out));
    let stack = Stack::new(&[near], 1420, FlowLimits::MOBILE, out);
    let runner = tokio::spawn(Runner::new(Arc::clone(&stack), comes).run(stop.clone()));
    let place = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let flow = stack.open_udp(near, far.parse().unwrap(), place).unwrap();
    *lock(&line.carrier.current) = Some(silent_masks(server.address()).await);
    line.look.notify_one();
    stack.way_changed();
    for _ in 0..80 {
        flow.send(&[1; 100]).unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // As a change of network does it.
    line.open().await.unwrap();
    stack.way_changed();
    let came = timeout(WAIT, async {
        loop {
            let _ = flow.send(&[2; 100]);
            let datagram = server.datagram().await;
            if datagram != b"REQ" {
                return;
            }
        }
    });
    let came = came.await;
    stop.close();
    runner.await.unwrap();
    assert!(came.is_ok(), "nothing leaves by the new network");
}

/// Sockets nobody has any more say nothing.
#[tokio::test]
async fn masked_sockets_that_were_replaced_are_gone() {
    let mut server = Server::new().await;
    let sockets = silent_masks(server.address()).await;
    let to = server.address();
    assert_eq!(sockets.try_send(&[0; 100], 100, to), 100);
    assert_eq!(server.datagram().await, b"REQ");
    drop(sockets);
    let more = timeout(Duration::from_millis(1500), server.datagram()).await;
    assert!(more.is_err(), "a task still sends by the socket");
}

/// A persistent keepalive keeps on after a server that was away for long.
#[tokio::test]
async fn a_persistent_keepalive_begins_anew() {
    let server = Server::new().await;
    let mut client = Client::new(&config(server.address()), FlowLimits::MOBILE).await;
    lock(&client.line.peers[0].session)
        .tunnel
        .dangerously_set_timer_params(gotatun::noise::TimerParams {
            rekey_timeout: Duration::from_millis(300)..=Duration::from_millis(300),
            handshake_attempts: Some(2..=2),
            persistent_keepalive: Some(1..=1),
            ..Default::default()
        });
    client.nothing_comes_for(Duration::from_secs(4)).await;
    let mut before = 0;
    while timeout(Duration::from_millis(20), server.socket.readable())
        .await
        .is_ok()
    {
        let mut bytes = [0; 2048];
        while server.socket.try_recv_from(&mut bytes).is_ok() {
            before += 1;
        }
    }
    assert!(before >= 3, "{before}");
    client.nothing_comes_for(Duration::from_secs(5)).await;
    let mut bytes = [0; 2048];
    assert!(
        timeout(
            Duration::from_millis(50),
            server.socket.recv_from(&mut bytes)
        )
        .await
        .is_ok(),
        "{before} at first, and none in five seconds after"
    );
}
