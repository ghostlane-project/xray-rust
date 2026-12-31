//! AmneziaWG on the wire. A front stands between the client and a WireGuard
//! peer and does what an AmneziaWG server does with each datagram: it tells
//! messages by size and type, checks MAC1 over the type that came, drops what
//! is no message, and writes its own answers the same way. It is under load
//! for the first handshake, which it answers with a cookie reply.
#[path = "multi_peer/raw.rs"]
mod raw;
use blake2::{
    digest::{consts::U16, Digest, KeyInit, Mac},
    Blake2s256, Blake2sMac,
};
use chacha20poly1305::{
    aead::{Aead, Payload},
    XChaCha20Poly1305,
};
use raw::{key, reply, RawPeer};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinHandle, time::timeout};
use x25519_dalek::{PublicKey, StaticSecret};
use xray_proxy::wireguard::{Amnezia, AmneziaFields, MessageKind};
use xray_wireguard::{Client, Config};

const CLIENT: [u8; 32] = [0x42; 32];
const SERVER: u8 = 0x53;
const COOKIE: [u8; 16] = [0x9d; 16];

fn hash(label: &[u8], secret: [u8; 32]) -> [u8; 32] {
    let public = PublicKey::from(&StaticSecret::from(secret));
    Blake2s256::new()
        .chain_update(label)
        .chain_update(public.as_bytes())
        .finalize()
        .into()
}
fn mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(key).unwrap();
    Mac::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}
/// Gives a handshake message `message_type` and the MAC1 a receiver of
/// `secret` expects over it.
fn retype(message: &mut [u8], message_type: u32, secret: [u8; 32]) {
    message[..4].copy_from_slice(&message_type.to_le_bytes());
    let at = message.len() - 32;
    let mac1 = mac(&hash(b"mac1----", secret), &message[..at]);
    message[at..at + 16].copy_from_slice(&mac1);
}
fn mac1_holds(message: &[u8], secret: [u8; 32]) -> bool {
    let at = message.len() - 32;
    mac(&hash(b"mac1----", secret), &message[..at]) == message[at..at + 16]
}

/// What the front saw of the client, in order.
#[derive(Debug, PartialEq)]
enum Seen {
    /// No message: a signature or a junk packet.
    Other(Vec<u8>),
    Initiation {
        marked: bool,
    },
    Transport,
}

struct Front {
    addr: SocketAddr,
    seen: mpsc::UnboundedReceiver<Seen>,
    task: JoinHandle<()>,
}
impl Drop for Front {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn front(parameters: Amnezia, peer: SocketAddr, under_load: bool) -> Front {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    let (record, seen) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let server = [SERVER; 32];
        let mut client = None;
        let mut under_load = under_load;
        let mut bytes = vec![0; 8192];
        let message_type = |datagram: &[u8], kind| {
            let at = parameters.padding(kind);
            datagram
                .get(at..at + 4)
                .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
                .filter(|value| parameters.header(kind).contains(*value))
        };
        let padded = |kind, message: &[u8]| {
            let mut datagram = vec![0x3c; parameters.padding(kind)];
            datagram.extend_from_slice(message);
            datagram
        };
        loop {
            let (n, source) = socket.recv_from(&mut bytes).await.unwrap();
            let datagram = &bytes[..n];
            if source == peer {
                let Some(client) = client else { continue };
                let mut message = datagram.to_vec();
                let kind = MessageKind::of_standard(&message).expect("the peer is WireGuard");
                let wire = parameters.header(kind).pick();
                if kind == MessageKind::Response {
                    retype(&mut message, wire, CLIENT);
                } else {
                    message[..4].copy_from_slice(&wire.to_le_bytes());
                }
                // A server's own junk is no message of its to the client.
                socket.send_to(&[0x11; 37], client).await.unwrap();
                socket
                    .send_to(&padded(kind, &message), client)
                    .await
                    .unwrap();
                continue;
            }
            client = Some(source);
            let kind = MessageKind::ALL.into_iter().find(|&kind| {
                let length = parameters.padding(kind) + kind.length();
                let fits = match kind {
                    MessageKind::Transport => n >= length,
                    _ => n == length,
                };
                fits && message_type(datagram, kind).is_some()
            });
            let Some(kind) = kind else {
                let _ = record.send(Seen::Other(datagram.to_vec()));
                continue;
            };
            let mut message = datagram[parameters.padding(kind)..].to_vec();
            if kind == MessageKind::Initiation {
                assert!(mac1_holds(&message, server), "MAC1 over the wire type");
                let marked = message[132..] == mac(&COOKIE, &message[..132]);
                assert!(marked || message[132..] == [0; 16]);
                let _ = record.send(Seen::Initiation { marked });
                if under_load {
                    under_load = false;
                    let nonce = [5; 24];
                    let sealed = XChaCha20Poly1305::new(&hash(b"cookie--", server).into())
                        .encrypt(
                            &nonce.into(),
                            Payload {
                                msg: &COOKIE,
                                aad: &message[116..132],
                            },
                        )
                        .unwrap();
                    let kind = MessageKind::CookieReply;
                    let mut cookie = parameters.header(kind).pick().to_le_bytes().to_vec();
                    cookie.extend(&message[4..8]);
                    cookie.extend(nonce);
                    cookie.extend(sealed);
                    socket
                        .send_to(&padded(kind, &cookie), source)
                        .await
                        .unwrap();
                    continue;
                }
                retype(&mut message, 1, server);
                // The peer is not under load: it reads MAC1 alone.
            } else {
                assert_eq!(kind, MessageKind::Transport);
                let _ = record.send(Seen::Transport);
                message[..4].copy_from_slice(&4u32.to_le_bytes());
            }
            socket.send_to(&message, peer).await.unwrap();
        }
    });
    Front { addr, seen, task }
}

/// A UDP exchange through the front, and what it saw of the client.
async fn exchange(parameters: Amnezia, reserved: Option<[u8; 3]>, under_load: bool) -> Vec<Seen> {
    let mut peer = RawPeer::start(SERVER, false, &["198.51.100.0/24"]).await;
    let mut front = front(parameters.clone(), peer.config.endpoint, under_load).await;
    let mut settings = peer.config.clone();
    settings.endpoint = front.addr;
    let client = Client::start(
        Config {
            secret_key: key(&CLIENT),
            peers: vec![settings],
            addresses: vec!["10.44.0.2".parse().unwrap()],
            mtu: 1420,
            reserved,
            amnezia: Some(parameters),
        },
        None,
    )
    .await
    .unwrap();
    let session = client
        .open_udp("198.51.100.7:443".parse().unwrap())
        .await
        .unwrap();
    for payload in [b"request!", b"another?"] {
        session.send(payload).await.unwrap();
        let request = peer.received.recv().await.unwrap().into_bytes();
        peer.inject
            .send(reply(&request, b"answer!!"))
            .await
            .unwrap();
        assert_eq!(&session.recv().await.unwrap()[..], b"answer!!");
    }
    client.shutdown().await;
    peer.shutdown().await;
    let mut seen = Vec::new();
    while let Ok(datagram) = front.seen.try_recv() {
        seen.push(datagram);
    }
    seen
}

fn parameters(fields: AmneziaFields<'_>) -> Amnezia {
    Amnezia::new(fields).unwrap().unwrap()
}

/// The second handshake, which carries the cookie's MAC2, comes after
/// WireGuard's five seconds of waiting for a response.
#[tokio::test]
async fn padded_messages_of_their_own_types_cross_a_server_under_load() {
    timeout(Duration::from_secs(30), async {
        let parameters = parameters(AmneziaFields {
            jc: Some(2),
            jmin: Some(20),
            jmax: Some(21),
            s: [Some(33), Some(44), Some(55), Some(17)],
            h: [
                Some("100000-200000"),
                Some("300000-400000"),
                Some("500000-600000"),
                Some("700000-800000"),
            ],
            i: ["<b 0xc0ffee>", "<b 0x0102><c>", "", "", ""],
            ..Default::default()
        });
        let seen = exchange(parameters, None, true).await;
        let ahead = |counter: u8| {
            [
                Seen::Other(vec![0xc0, 0xff, 0xee]),
                Seen::Other(vec![1, 2, 0, 0, 0, 0, 0, 0, 0, counter]),
            ]
        };
        // Signatures, junk, initiation; the retry the same, with the cookie.
        assert_eq!(seen[..2], ahead(1));
        for junk in &seen[2..4] {
            assert!(
                matches!(junk, Seen::Other(bytes) if bytes.len() == 20),
                "{junk:?}"
            );
        }
        assert_eq!(seen[4], Seen::Initiation { marked: false });
        assert_eq!(seen[5..7], ahead(5));
        assert_eq!(seen[9], Seen::Initiation { marked: true });
        assert!(seen[10..].len() >= 2, "{seen:?}");
        assert!(seen[10..]
            .iter()
            .all(|datagram| *datagram == Seen::Transport));
    })
    .await
    .unwrap();
}

/// Timers of its own are the engine's, which must take them.
#[tokio::test]
async fn a_client_with_amneziawg_timers_starts_and_carries_data() {
    timeout(Duration::from_secs(20), async {
        let parameters = parameters(AmneziaFields {
            rekey_after_time: "100-120",
            rekey_timeout: "3-7",
            reject_after_time: "150-180",
            keepalive_timeout: "5-15",
            max_handshake_attempts: "15-20",
            ..Default::default()
        });
        exchange(parameters, None, false).await;
    })
    .await
    .unwrap();
}

/// With no padding and WireGuard's own types only the packets ahead of a
/// handshake are new: they carry no `reserved` bytes, and the messages do.
#[tokio::test]
async fn packets_ahead_of_a_handshake_go_beside_reserved() {
    timeout(Duration::from_secs(20), async {
        let parameters = parameters(AmneziaFields {
            jc: Some(1),
            jmin: Some(12),
            jmax: Some(12),
            i: ["<b 0x0a0b0c0d0e>", "", "", "", ""],
            ..Default::default()
        });
        let mut peer = RawPeer::start(SERVER, false, &["198.51.100.0/24"]).await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut settings = peer.config.clone();
        settings.endpoint = socket.local_addr().unwrap();
        let client = Client::start(
            Config {
                secret_key: key(&CLIENT),
                peers: vec![settings],
                addresses: vec!["10.44.0.2".parse().unwrap()],
                mtu: 1420,
                reserved: Some([7, 8, 9]),
                amnezia: Some(parameters),
            },
            None,
        )
        .await
        .unwrap();
        let session = client
            .open_udp("198.51.100.7:443".parse().unwrap())
            .await
            .unwrap();
        session.send(b"request!").await.unwrap();
        let mut bytes = [0; 2048];
        let n = socket.recv(&mut bytes).await.unwrap();
        assert_eq!(bytes[..n], [0x0a, 0x0b, 0x0c, 0x0d, 0x0e]);
        assert_eq!(socket.recv(&mut bytes).await.unwrap(), 12);
        let n = socket.recv(&mut bytes).await.unwrap();
        assert_eq!((n, &bytes[..4]), (148, &[1, 7, 8, 9][..]));
        client.shutdown().await;
        peer.shutdown().await;
    })
    .await
    .unwrap();
}
