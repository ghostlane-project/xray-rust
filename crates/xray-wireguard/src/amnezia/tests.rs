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
        let padding = self.wire.seal(&mut message).expect("sealed");
        let mut datagram = self.wire.with_padding(padding, <[u8]>::to_vec);
        datagram.extend(message);
        datagram
    }
    /// A new handshake initiation, as it leaves.
    fn initiation(&mut self) -> Vec<u8> {
        let message = self.tunnel.format_handshake_initiation(true).unwrap();
        self.send(message)
    }
    fn receive(&mut self, mut datagram: Vec<u8>) -> TunnResult {
        let padding = self.wire.open(&mut datagram).expect("opened");
        let source: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let message = Packet::from_bytes(BytesMut::from(&datagram[padding..]));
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
    assert_eq!(client.wire.seal(&mut sealed), Some(0));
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
    assert_eq!(client.open(&mut data), Some(12));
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
    let stale = cookie_reply(&parameters, &first, cookie);
    let mut forged = cookie_reply(&parameters, &second, cookie);
    *forged.last_mut().unwrap() ^= 1;
    for mut reply in [stale, forged] {
        assert_eq!(client.wire.open(&mut reply), None);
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
