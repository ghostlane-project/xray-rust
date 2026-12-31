use super::*;
use bytes::BytesMut;
use gotatun::{
    noise::{index_table::IndexTable, rate_limiter::RateLimiter, Tunn, TunnResult},
    packet::Packet,
};
use std::{net::SocketAddr, sync::Arc};
use x25519_dalek::{PublicKey, StaticSecret};
use xray_proxy::wireguard::AmneziaFields;

const CLIENT: [u8; 32] = [0x42; 32];
const SERVER: [u8; 32] = [0x53; 32];

fn public(secret: [u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(secret)).to_bytes()
}
fn parameters(fields: AmneziaFields<'_>) -> Amnezia {
    Amnezia::new(fields).unwrap().unwrap()
}
/// AmneziaWG 2.0: every kind padded, types from ranges.
fn everything() -> Amnezia {
    parameters(AmneziaFields {
        s: [Some(15), Some(20), Some(25), Some(12)],
        h: [
            Some("100000-200000"),
            Some("300000-400000"),
            Some("500000"),
            Some("600000-4294967295"),
        ],
        ..Default::default()
    })
}
/// The padded sizes of an initiation and a response are both 204.
fn equal_sizes() -> Amnezia {
    parameters(AmneziaFields {
        s: [Some(0), Some(56), None, None],
        h: [Some("11"), Some("12"), Some("13"), Some("14")],
        ..Default::default()
    })
}
fn wire(parameters: &Amnezia, own: [u8; 32], peer: [u8; 32]) -> Wire {
    Wire::new(parameters.clone(), &public(own), [public(peer)])
}

/// One end: the engine's tunnel with the wire around it.
struct End {
    wire: Wire,
    tunnel: Tunn,
    limiter: Arc<RateLimiter>,
}
impl End {
    fn new(parameters: &Amnezia, own: [u8; 32], peer: [u8; 32]) -> Self {
        let limiter = Arc::new(RateLimiter::new(
            &PublicKey::from(&StaticSecret::from(own)),
            100,
        ));
        Self {
            wire: wire(parameters, own, peer),
            tunnel: Tunn::new(
                StaticSecret::from(own),
                PublicKey::from(&StaticSecret::from(peer)),
                None,
                None,
                IndexTable::from_os_rng(),
                limiter.clone(),
            ),
            limiter,
        }
    }
    /// A message of the engine's as it leaves: padding, then the message.
    fn send(&self, message: impl Into<Packet>) -> Vec<u8> {
        let message: Packet = message.into();
        let mut message = message.to_vec();
        let sealed = self.wire.seal(&mut message).expect("sealed");
        let mut datagram = self
            .wire
            .with_padding(sealed.padding, sealed.nonce, <[u8]>::to_vec);
        datagram.extend(message);
        datagram.extend(vec![0x7e; sealed.trailer]);
        datagram
    }
    /// A new handshake initiation, as it leaves.
    fn initiation(&mut self) -> Vec<u8> {
        let message = self.tunnel.format_handshake_initiation(true).unwrap();
        self.send(message)
    }
    fn receive(&mut self, mut datagram: Vec<u8>) -> TunnResult {
        let Opened { padding, length } = self.wire.open(&mut datagram).expect("opened");
        let source: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let message = Packet::from_bytes(BytesMut::from(&datagram[padding..padding + length]));
        match self.limiter.verify_packet(source, message) {
            Ok(message) => self.tunnel.handle_incoming_packet(message),
            Err(result) => result,
        }
    }
}
fn network(result: TunnResult) -> Packet {
    match result {
        TunnResult::WriteToNetwork(message) => message.into(),
        other => panic!("{other:?}"),
    }
}
fn tunnel(result: TunnResult) -> Packet {
    match result {
        TunnResult::WriteToTunnel(packet) => packet,
        other => panic!("{other:?}"),
    }
}
fn message_type(datagram: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(datagram[at..at + 4].try_into().unwrap())
}
fn inner(payload: u8) -> Packet {
    let mut bytes = BytesMut::zeroed(64);
    bytes[0] = 0x45;
    bytes[3] = 64;
    bytes[20..].fill(payload);
    Packet::from_bytes(bytes)
}

/// A handshake and data both ways, started by `client`, with what each
/// datagram must look like on the wire.
fn exchange(parameters: &Amnezia) {
    let mut client = End::new(parameters, CLIENT, SERVER);
    let mut server = End::new(parameters, SERVER, CLIENT);
    let on_wire = |datagram: &[u8], kind: MessageKind| {
        let at = parameters.padding(kind);
        let header = parameters.header(kind);
        assert!(header.contains(message_type(datagram, at)), "{kind:?}");
    };

    let initiation = client.initiation();
    assert_eq!(
        initiation.len(),
        148 + parameters.padding(MessageKind::Initiation)
    );
    on_wire(&initiation, MessageKind::Initiation);
    let response = network(server.receive(initiation));
    let response = server.send(response);
    assert_eq!(
        response.len(),
        92 + parameters.padding(MessageKind::Response)
    );
    on_wire(&response, MessageKind::Response);
    let keepalive = network(client.receive(response));
    let keepalive = client.send(keepalive);
    assert_eq!(
        keepalive.len(),
        32 + parameters.padding(MessageKind::Transport)
    );
    on_wire(&keepalive, MessageKind::Transport);
    assert!(tunnel(server.receive(keepalive)).is_empty());

    for payload in [1, 2, 3] {
        let sent = client
            .tunnel
            .handle_outgoing_packet(inner(payload), None)
            .unwrap();
        let sent = client.send(sent);
        on_wire(&sent, MessageKind::Transport);
        assert_eq!(&tunnel(server.receive(sent))[..], &inner(payload)[..]);
        let back = server
            .tunnel
            .handle_outgoing_packet(inner(payload + 100), None)
            .unwrap();
        let back = server.send(back);
        assert_eq!(&tunnel(client.receive(back))[..], &inner(payload + 100)[..]);
    }
}

#[test]
fn padding_and_types_of_their_own_carry_a_session() {
    exchange(&everything());
    exchange(&equal_sizes());
    exchange(&parameters(AmneziaFields {
        h: [Some("1000"), Some("2000"), Some("3000"), Some("4000")],
        ..Default::default()
    }));
    exchange(&parameters(AmneziaFields {
        s: [Some(2048), Some(2048), Some(2048), Some(2048)],
        ..Default::default()
    }));
}

/// The engine's own MACs are WireGuard's: over unchanged types the wire's are
/// the same bytes, so nothing at all changes.
#[test]
fn over_standard_types_a_sealed_handshake_is_the_engines() {
    let junk_only = parameters(AmneziaFields {
        jc: Some(1),
        jmin: Some(8),
        jmax: Some(9),
        ..Default::default()
    });
    let mut client = End::new(&junk_only, CLIENT, SERVER);
    let initiation: Packet = client
        .tunnel
        .format_handshake_initiation(false)
        .unwrap()
        .into();
    let mut sealed = initiation.to_vec();
    assert_eq!(client.wire.seal(&mut sealed), Some(Sealed::default()));
    assert_eq!(sealed, initiation.to_vec());
}

#[test]
fn a_datagram_that_is_no_message_of_the_engines_is_not_sealed() {
    let client = wire(&everything(), CLIENT, SERVER);
    for datagram in [&[][..], &[4, 0, 0][..], &[1; 148], &[9; 64]] {
        assert_eq!(client.seal(&mut datagram.to_vec()), None);
    }
    // A handshake whose MAC1 is for no known peer.
    let mut unknown = vec![0; 148];
    unknown[0] = 1;
    assert_eq!(client.seal(&mut unknown), None);
}

#[test]
fn received_datagrams_are_told_by_size_and_type() {
    let parameters = everything();
    let client = wire(&parameters, CLIENT, SERVER);
    let datagram = |length: usize, at: usize, message_type: u32| {
        // Filler below every range of types.
        let mut bytes = vec![0; length];
        if let Some(header) = bytes.get_mut(at..at + 4) {
            header.copy_from_slice(&message_type.to_le_bytes());
        }
        bytes
    };
    // Transport: padding of 12, then at least 32.
    let mut data = datagram(12 + 32, 12, 600_000);
    assert_eq!(
        client.open(&mut data),
        Some(Opened {
            padding: 12,
            length: 32
        })
    );
    assert_eq!(data[12..16], [4, 0, 0, 0]);
    assert_eq!(client.open(&mut datagram(12 + 31, 12, 600_000)), None);
    assert_eq!(client.open(&mut datagram(12 + 32, 12, 599_999)), None);
    assert_eq!(client.open(&mut datagram(12 + 32, 0, 600_000)), None);
    // Plain WireGuard data is not this server's.
    assert_eq!(client.open(&mut datagram(100, 0, 4)), None);
    // A response of the right size and type with a MAC1 that is not ours.
    assert_eq!(client.open(&mut datagram(20 + 92, 20, 300_000)), None);
    // No length and no content is more than the wire will read.
    for length in 0..300 {
        for byte in [0x00, 0xee, 0xff] {
            client.open(&mut vec![byte; length]);
        }
    }
    for kind in MessageKind::ALL {
        let at = parameters.padding(kind);
        let mut message = datagram(at + kind.length(), at, parameters.header(kind).pick());
        client.open(&mut message);
    }
}

#[test]
fn signature_packets_go_before_junk_and_count_what_went_before() {
    let parameters = parameters(AmneziaFields {
        jc: Some(2),
        jmin: Some(30),
        jmax: Some(31),
        i: ["<b 0xaa><c>", "", "<b 0xbb><c>", "", ""],
        ..Default::default()
    });
    let client = wire(&parameters, CLIENT, SERVER);
    for first in [0u64, 4] {
        let packets: Vec<Vec<u8>> = client.ahead_of_initiation().collect();
        assert_eq!(packets.len(), 4);
        assert_eq!(packets[0][0], 0xaa);
        assert_eq!(packets[0][1..], first.to_be_bytes());
        assert_eq!(packets[1][0], 0xbb);
        assert_eq!(packets[1][1..], (first + 1).to_be_bytes());
        assert_eq!((packets[2].len(), packets[3].len()), (30, 30));
    }
}

/// A server under load: its cookie reply, sealed as AmneziaWG seals it, over
/// the MAC1 that was on the wire.
fn cookie_reply(parameters: &Amnezia, initiation: &[u8], cookie: [u8; 16]) -> Vec<u8> {
    let message = &initiation[parameters.padding(MessageKind::Initiation)..];
    let nonce = [7; 24];
    let key = hash(b"cookie--", &public(SERVER));
    let sealed = XChaCha20Poly1305::new(&key.into())
        .encrypt(
            &nonce.into(),
            Payload {
                msg: &cookie,
                aad: &message[116..132],
            },
        )
        .unwrap();
    let mut reply = vec![0x5c; parameters.padding(MessageKind::CookieReply)];
    reply.extend(
        parameters
            .header(MessageKind::CookieReply)
            .pick()
            .to_le_bytes(),
    );
    reply.extend(&message[4..8]);
    reply.extend(nonce);
    reply.extend(sealed);
    reply
}

#[tokio::test(start_paused = true)]
async fn a_cookie_reply_is_read_and_its_cookie_marks_the_next_handshakes() {
    let parameters = everything();
    let mut client = End::new(&parameters, CLIENT, SERVER);
    let cookie = [0x9d; 16];
    let at = parameters.padding(MessageKind::Initiation);
    let first = client.initiation();
    assert_eq!(first[at + 132..], [0; 16]);
    let second = client.initiation();
    assert_eq!(second[at + 132..], [0; 16]);
    // The reply to an older message, and one that was tampered with.
    let mut stale = cookie_reply(&parameters, &first, cookie);
    let mut forged = cookie_reply(&parameters, &second, cookie);
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(client.wire.open(&mut forged), None);
    // The filler of the older one's padding is a transport message's type: at
    // most the engine is given one, of a session it does not have.
    if let Some(Opened { padding, .. }) = client.wire.open(&mut stale) {
        assert_eq!(message_type(&stale, padding), 4);
    }
    let third = client.initiation();
    assert_eq!(third[at + 132..], [0; 16]);

    let mut reply = cookie_reply(&parameters, &third, cookie);
    assert_eq!(
        client.wire.open(&mut reply),
        None,
        "the engine never sees it"
    );
    let marked = client.initiation();
    assert_eq!(marked[at + 132..], mac(&cookie, &marked[at..at + 132]));
    tokio::time::advance(COOKIE_LIFETIME).await;
    assert_eq!(client.initiation()[at + 132..], [0; 16]);
}

const KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

/// AmneziaWG 3.1 as AmneziaVPN sets a server up: padding of one size, header
/// protection and trailers.
fn protected() -> Amnezia {
    parameters(AmneziaFields {
        s: [Some(64); 4],
        header_protection_key: KEY,
        random_trailers: true,
        ..Default::default()
    })
}

/// The header of a datagram as the protection's key reads it.
fn unprotected(datagram: &[u8], at: usize, length: usize) -> Vec<u8> {
    let key: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
    let mut message = datagram[at..at + length].to_vec();
    cipher(&key, datagram.first_chunk().unwrap()).apply_keystream(&mut message);
    message
}

#[test]
fn a_protected_session_shows_no_type_and_carries_data_both_ways() {
    let parameters = protected();
    let mut client = End::new(&parameters, CLIENT, SERVER);
    let mut server = End::new(&parameters, SERVER, CLIENT);

    let initiation = client.initiation();
    assert!(
        (212..500).contains(&initiation.len()),
        "{}",
        initiation.len()
    );
    assert_ne!(message_type(&initiation, 64), 1);
    assert_eq!(unprotected(&initiation, 64, 148)[..4], 1u32.to_le_bytes());
    let response = network(server.receive(initiation));
    let response = server.send(response);
    assert_eq!(unprotected(&response, 64, 92)[..4], 2u32.to_le_bytes());
    let keepalive = network(client.receive(response));
    let keepalive = client.send(keepalive);
    assert_eq!(unprotected(&keepalive, 64, 16)[..4], 4u32.to_le_bytes());
    assert!(tunnel(server.receive(keepalive)).is_empty());

    for payload in [1, 2, 3] {
        let sent = client
            .tunnel
            .handle_outgoing_packet(inner(payload), None)
            .unwrap();
        let sent = client.send(sent);
        // The counter is protected with the type, the payload is not twice.
        let header = unprotected(&sent, 64, 16);
        assert_eq!(header[..4], 4u32.to_le_bytes());
        assert_eq!(header[8..], u64::from(payload).to_le_bytes());
        assert_eq!(&tunnel(server.receive(sent))[..], &inner(payload)[..]);
    }
}

/// Every handshake of a new tunnel has a trailer of its own length, and all
/// stay under the window.
#[test]
fn handshake_trailers_vary_and_stay_under_the_window() {
    let parameters = protected();
    let mut client = End::new(&parameters, CLIENT, SERVER);
    let lengths: std::collections::BTreeSet<usize> =
        (0..200).map(|_| client.initiation().len()).collect();
    assert!(lengths.len() > 20, "{lengths:?}");
    assert!(lengths.iter().all(|length| (212..500).contains(length)));
}

/// Types wide enough that a transport message's random bytes where an
/// initiation's type would be fall within them (amneziawg-go issue 183).
#[test]
fn a_transport_message_longer_than_a_handshake_is_not_taken_for_one() {
    let parameters = parameters(AmneziaFields {
        s: [Some(12), Some(12), Some(12), Some(40)],
        h: [
            Some("5-1000000000"),
            Some("1000000001-2000000000"),
            Some("2000000001-3000000000"),
            Some("3000000001-4000000000"),
        ],
        random_trailers: true,
        ..Default::default()
    });
    let client = wire(&parameters, CLIENT, SERVER);
    for fill in [7u32, 1_500_000_000, 2_500_000_000] {
        // At 12, where the other kinds have their type, a type of theirs.
        let mut datagram = vec![0; 40 + 200];
        datagram[12..16].copy_from_slice(&fill.to_le_bytes());
        datagram[40..44].copy_from_slice(&3_500_000_000u32.to_le_bytes());
        let before = datagram.clone();
        assert_eq!(
            client.open(&mut datagram),
            Some(Opened {
                padding: 40,
                length: 200
            }),
            "{fill}"
        );
        assert_eq!(datagram[..40], before[..40]);
        assert_eq!(datagram[44..], before[44..]);
    }
}

/// Without trailers too: a transport message as long as a padded cookie reply,
/// whose random bytes where a reply has its type fall within the range.
#[test]
fn a_transport_message_as_long_as_a_cookie_reply_is_not_taken_for_one() {
    let parameters = parameters(AmneziaFields {
        s: [Some(12), Some(12), Some(28), Some(12)],
        h: [
            Some("5-1000000000"),
            Some("1000000001-2000000000"),
            Some("2000000001-3000000000"),
            Some("3000000001-4000000000"),
        ],
        ..Default::default()
    });
    // The message of an inner packet of 40 bytes, padded to 48.
    let mut datagram = vec![0; 28 + 64];
    datagram[12..16].copy_from_slice(&3_500_000_000u32.to_le_bytes());
    datagram[28..32].copy_from_slice(&2_500_000_000u32.to_le_bytes());
    assert_eq!(
        wire(&parameters, CLIENT, SERVER).open(&mut datagram),
        Some(Opened {
            padding: 12,
            length: 80
        })
    );
}

/// The keepalive and retransmission timeouts leave nothing of the age at which
/// keys are rejected.
#[test]
fn a_new_session_is_not_replaced_at_once_whatever_the_timers() {
    let set = parameters(AmneziaFields {
        keepalive_timeout: "200",
        ..Default::default()
    });
    let mut client = End::new(&everything(), CLIENT, SERVER);
    let mut server = End::new(&everything(), SERVER, CLIENT);
    client
        .tunnel
        .dangerously_set_timer_params(timer_params(Some(&set), None).unwrap());
    let initiation = client.initiation();
    let response = network(server.receive(initiation));
    let response = server.send(response);
    let keepalive = network(client.receive(response));
    let keepalive = client.send(keepalive);
    server.receive(keepalive);
    std::thread::sleep(Duration::from_millis(20));
    assert!(client.tunnel.update_timers().unwrap().is_none());
    let data = server.tunnel.handle_outgoing_packet(inner(1), None);
    let data = server.send(data.unwrap());
    assert!(!tunnel(client.receive(data)).is_empty());
    std::thread::sleep(Duration::from_millis(20));
    assert!(client.tunnel.update_timers().unwrap().is_none());
}

#[test]
fn content_padding_and_trailers_stay_under_the_longest_datagram_seen() {
    let shaped = |fields: AmneziaFields<'_>| {
        let wire = wire(&parameters(fields), CLIENT, SERVER);
        let keepalives = Arc::new(AtomicU64::new(0));
        (wire.shape(0, keepalives.clone()).unwrap(), keepalives)
    };
    let (padding, keepalives) = shaped(AmneziaFields {
        content_padding_addition: "30-40",
        ..Default::default()
    });
    for _ in 0..100 {
        assert!((30..=40).contains(&padding.extra(100).unwrap()));
    }
    // 500 - 32 - 450 leaves 18, then nothing.
    assert_eq!(padding.extra(450), Some(18));
    assert_eq!(padding.extra(1000), Some(0));
    assert!((30..=40).contains(&padding.extra(100).unwrap()));
    assert_eq!(keepalives.load(Ordering::Relaxed), 0);
    assert!(padding.extra(0).unwrap() >= 30);
    assert_eq!(keepalives.load(Ordering::Relaxed), 1);

    let (trailers, _) = shaped(AmneziaFields {
        s: [None, None, None, Some(8)],
        random_trailers: true,
        ..Default::default()
    });
    let lengths: std::collections::BTreeSet<usize> =
        (0..300).map(|_| trailers.extra(400).unwrap()).collect();
    assert!(lengths.len() > 10 && lengths.iter().all(|extra| *extra < 60));
    trailers.opened(1400);
    assert!((0..100).any(|_| trailers.extra(400).unwrap() > 500));

    let plain = wire(&everything(), CLIENT, SERVER);
    assert!(plain.shape(0, Arc::new(AtomicU64::new(0))).is_none());
}

#[test]
fn a_padded_keepalive_is_a_keepalive_and_content_padding_is_dropped() {
    let parameters = parameters(AmneziaFields {
        content_padding_addition: "50",
        ..Default::default()
    });
    let mut client = End::new(&parameters, CLIENT, SERVER);
    let mut server = End::new(&parameters, SERVER, CLIENT);
    for end in [&mut client, &mut server] {
        let keepalives = Arc::new(AtomicU64::new(0));
        end.tunnel
            .set_transport_shape(end.wire.shape(0, keepalives).unwrap());
    }
    let initiation: Packet = client
        .tunnel
        .format_handshake_initiation(false)
        .unwrap()
        .into();
    let message = |packet: Packet| Packet::from_bytes(BytesMut::from(&packet[..]));
    let source: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let initiation = server
        .limiter
        .verify_packet(source, message(initiation))
        .unwrap();
    let response = network(server.tunnel.handle_incoming_packet(initiation));
    let response = client
        .limiter
        .verify_packet(source, message(response))
        .unwrap();
    let keepalive = network(client.tunnel.handle_incoming_packet(response));
    assert_eq!(keepalive.len(), 32 + 50);
    let keepalive = server
        .limiter
        .verify_packet(source, message(keepalive))
        .unwrap();
    assert!(tunnel(server.tunnel.handle_incoming_packet(keepalive)).is_empty());
    let sent: Packet = client
        .tunnel
        .handle_outgoing_packet(inner(9), None)
        .unwrap()
        .into();
    assert_eq!(sent.len(), 32 + 64 + 50);
    let sent = server.limiter.verify_packet(source, message(sent)).unwrap();
    let received = tunnel(server.tunnel.handle_incoming_packet(sent));
    assert_eq!(received.len(), 64 + 50);
    assert_eq!(
        &received.try_into_ipvx().unwrap().unwrap_left().into_bytes()[..],
        &inner(9)[..]
    );
}

#[test]
fn a_server_that_reads_no_cookies_is_sent_none() {
    let mut reply = vec![0; 64];
    reply[0] = 3;
    let mut other = vec![0; 148];
    other[0] = 1;
    for disabled in [false, true] {
        let parameters = parameters(AmneziaFields {
            jc: Some(1),
            disable_cookies: disabled,
            ..Default::default()
        });
        let client = wire(&parameters, CLIENT, SERVER);
        assert_eq!(client.withholds(&reply), disabled);
        assert!(!client.withholds(&other));
    }
}

#[test]
fn timers_take_their_ranges_and_wireguards_where_unset() {
    let none = parameters(AmneziaFields {
        jc: Some(1),
        ..Default::default()
    });
    assert_eq!(timer_params(Some(&none), None), None);
    assert_eq!(timer_params(None, None), None);
    let seconds = |from, to| Duration::from_secs(from)..=Duration::from_secs(to);
    let set = parameters(AmneziaFields {
        rekey_after_time: "100-120",
        rekey_timeout: "3-7",
        reject_after_time: "150-180",
        keepalive_timeout: "5-15",
        max_handshake_attempts: "15-20",
        ..Default::default()
    });
    let params = timer_params(Some(&set), Some((22, 30))).unwrap();
    assert_eq!(params.rekey_after_time, seconds(100, 120));
    assert_eq!(params.reject_after_time, seconds(150, 180));
    assert_eq!(params.keepalive_timeout, seconds(5, 15));
    assert_eq!(
        params.rekey_timeout,
        Duration::from_secs(3)..=Duration::from_secs(7) + JITTER
    );
    assert_eq!(
        params.new_handshake_timeout,
        Duration::from_secs(18)..=Duration::from_secs(22) + JITTER
    );
    assert_eq!(params.handshake_attempts, Some(15..=20));
    assert_eq!(params.persistent_keepalive, Some(22..=30));
    let only = timer_params(None, Some((22, 30))).unwrap();
    assert_eq!(only.rekey_after_time, seconds(120, 120));
    assert_eq!(only.handshake_attempts, None);
}

/// `cargo test --release -p xray-wireguard --lib cost_of -- --ignored --nocapture`
#[test]
#[ignore = "a measurement"]
fn cost_of_header_protection_for_one_datagram() {
    let key = [7; 32];
    let mut datagram = [0u8; 1452];
    let rounds = 4_000_000u32;
    let start = std::time::Instant::now();
    for round in 0..rounds {
        datagram[..4].copy_from_slice(&round.to_le_bytes());
        let nonce = *datagram.first_chunk().unwrap();
        cipher(&key, &nonce).apply_keystream(&mut datagram[16..32]);
        std::hint::black_box(&mut datagram);
    }
    println!(
        "{:.1} ns a datagram",
        start.elapsed().as_secs_f64() * 1e9 / f64::from(rounds)
    );
}
