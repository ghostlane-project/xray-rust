//! A small TURN server for tests, over UDP and TCP, with long-term
//! credentials. It has its own message code, so it checks the client's
//! rather than sharing it.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

pub const USERNAME: &str = "synthetic-relay-user";
pub const PASSWORD: &str = "synthetic-relay-password";
const REALM: &str = "relay.example.com";
const MAGIC: u32 = 0x2112_a442;

pub const ALLOCATE: u16 = 0x0003;
pub const REFRESH: u16 = 0x0004;
pub const PERMISSION: u16 = 0x0008;
pub const CHANNEL: u16 = 0x0009;

/// What the server does besides relaying.
#[derive(Clone, Default)]
pub struct Behaviour {
    /// Never answers over UDP.
    pub udp_silent: bool,
    /// The first allocation is made and then carries nothing.
    pub swallow_first: bool,
    /// The first signed request of this method is told its nonce is stale.
    pub stale_once: Option<u16>,
    /// Every Allocate is refused with this code.
    pub refuse_allocate: Option<u16>,
    /// An IPv6 relay is refused (440).
    pub no_ipv6: bool,
    /// The allocation lifetime; 600 without one.
    pub lifetime: Option<u32>,
}

/// A request the server accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub method: u16,
    pub allocation: usize,
    pub tcp: bool,
    pub lifetime: Option<u32>,
}

#[derive(Default)]
struct Shared {
    behaviour: Behaviour,
    seen: Mutex<Vec<Seen>>,
    allocations: AtomicUsize,
    stale_used: AtomicBool,
    /// From now on every Refresh finds no allocation (437).
    forgotten: AtomicBool,
}

pub struct TurnServer {
    pub udp: SocketAddr,
    pub tcp: SocketAddr,
    shared: Arc<Shared>,
    _tasks: JoinSet<()>,
}

impl TurnServer {
    pub async fn start(behaviour: Behaviour) -> Self {
        let shared = Arc::new(Shared {
            behaviour,
            ..Shared::default()
        });
        let mut tasks = JoinSet::new();
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addresses = (udp.local_addr().unwrap(), tcp.local_addr().unwrap());
        tasks.spawn(serve_udp(udp, Arc::clone(&shared)));
        tasks.spawn(serve_tcp(tcp, Arc::clone(&shared)));
        Self {
            udp: addresses.0,
            tcp: addresses.1,
            shared,
            _tasks: tasks,
        }
    }

    pub fn udp_url(&self) -> String {
        format!("turn:{}?transport=udp", self.udp)
    }

    pub fn tcp_url(&self) -> String {
        format!("turn:{}?transport=tcp", self.tcp)
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.shared.seen.lock().unwrap().clone()
    }

    pub fn count(&self, method: u16) -> usize {
        self.seen().iter().filter(|s| s.method == method).count()
    }

    /// Refreshes with lifetime zero.
    pub fn released(&self) -> usize {
        self.seen().iter().filter(|s| s.lifetime == Some(0)).count()
    }

    pub fn allocations(&self) -> usize {
        self.shared.allocations.load(Ordering::SeqCst)
    }

    pub fn forget_allocations(&self) {
        self.shared.forgotten.store(true, Ordering::SeqCst);
    }
}

/// One client's side of the server: its allocation and where to write.
struct Client {
    shared: Arc<Shared>,
    tcp: bool,
    out: mpsc::UnboundedSender<Vec<u8>>,
    allocation: usize,
    relay: Option<Arc<UdpSocket>>,
    channel: Option<(u16, SocketAddr)>,
    nonce: u32,
    _reader: JoinSet<()>,
}

impl Client {
    fn new(shared: Arc<Shared>, tcp: bool, out: mpsc::UnboundedSender<Vec<u8>>) -> Self {
        Self {
            shared,
            tcp,
            out,
            allocation: 0,
            relay: None,
            channel: None,
            nonce: 1,
            _reader: JoinSet::new(),
        }
    }

    fn swallowing(&self) -> bool {
        self.shared.behaviour.swallow_first && self.allocation == 1
    }

    async fn handle(&mut self, message: &[u8]) {
        if message.len() < 4 {
            return;
        }
        if message[0] & 0xc0 != 0 {
            let number = u16::from_be_bytes([message[0], message[1]]);
            let length = usize::from(u16::from_be_bytes([message[2], message[3]]));
            if let (Some((bound, peer)), Some(relay)) = (self.channel, &self.relay) {
                if number == bound && !self.swallowing() {
                    let _ = relay.send_to(&message[4..4 + length], peer).await;
                }
            }
            return;
        }
        let method = u16::from_be_bytes([message[0], message[1]]);
        let id: [u8; 12] = message[8..20].try_into().unwrap();
        let attributes = attributes(message);
        let Some(username) = attributes.get(&0x0006) else {
            return self.error(method, &id, 401);
        };
        let key = key(USERNAME);
        if username != USERNAME.as_bytes() || !signed(message, &key) {
            return self.error(method, &id, 401);
        }
        if self.shared.behaviour.stale_once == Some(method)
            && !self.shared.stale_used.swap(true, Ordering::SeqCst)
        {
            self.nonce += 1;
            return self.error(method, &id, 438);
        }
        if attributes.get(&0x0015) != Some(&self.nonce.to_string().into_bytes()) {
            return self.error(method, &id, 438);
        }
        let mut reply = Vec::new();
        match method {
            ALLOCATE => {
                if let Some(code) = self.shared.behaviour.refuse_allocate {
                    return self.error(method, &id, code);
                }
                assert_eq!(attributes.get(&0x0019).map(|v| v[0]), Some(17));
                if attributes.contains_key(&0x0017) && self.shared.behaviour.no_ipv6 {
                    return self.error(method, &id, 440);
                }
                // A repeated Allocate keeps its relay.
                if self.relay.is_none() {
                    self.allocate().await;
                }
                let relayed = self.relay.as_ref().unwrap().local_addr().unwrap();
                attribute(&mut reply, 0x0016, &xor_address(relayed));
                attribute(
                    &mut reply,
                    0x000d,
                    &self.shared.behaviour.lifetime.unwrap_or(600).to_be_bytes(),
                );
            }
            REFRESH => {
                if self.shared.forgotten.load(Ordering::SeqCst) {
                    return self.error(method, &id, 437);
                }
                let lifetime = attributes.get(&0x000d).map_or_else(
                    || self.shared.behaviour.lifetime.unwrap_or(600),
                    |v| u32::from_be_bytes(v[..4].try_into().unwrap()),
                );
                attribute(&mut reply, 0x000d, &lifetime.to_be_bytes());
            }
            PERMISSION => assert!(attributes.contains_key(&0x0012)),
            CHANNEL => {
                let number = u16::from_be_bytes(attributes[&0x000c][..2].try_into().unwrap());
                let peer = read_address(&attributes[&0x0012], &id);
                self.channel = Some((number, peer));
            }
            _ => return,
        }
        self.shared.seen.lock().unwrap().push(Seen {
            method,
            allocation: self.allocation,
            tcp: self.tcp,
            // A Refresh that names one; the released ones name zero.
            lifetime: attributes
                .get(&0x000d)
                .map(|v| u32::from_be_bytes(v[..4].try_into().unwrap())),
        });
        self.respond(method | 0x0100, &id, reply, Some(&key));
    }

    async fn allocate(&mut self) {
        self.allocation = self.shared.allocations.fetch_add(1, Ordering::SeqCst) + 1;
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        self.relay = Some(Arc::clone(&relay));
        let out = self.out.clone();
        let tcp = self.tcp;
        self._reader.spawn(async move {
            let mut buffer = vec![0; 65_536];
            while let Ok((length, _)) = relay.recv_from(&mut buffer).await {
                let mut data = vec![0x40, 0x00];
                data.extend_from_slice(&(length as u16).to_be_bytes());
                data.extend_from_slice(&buffer[..length]);
                if tcp {
                    data.resize(data.len().next_multiple_of(4), 0);
                }
                if out.send(data).is_err() {
                    break;
                }
            }
        });
    }

    fn error(&self, method: u16, id: &[u8; 12], code: u16) {
        let mut reply = Vec::new();
        attribute(
            &mut reply,
            0x0009,
            &[0, 0, (code / 100) as u8, (code % 100) as u8],
        );
        attribute(&mut reply, 0x0014, REALM.as_bytes());
        attribute(&mut reply, 0x0015, self.nonce.to_string().as_bytes());
        self.respond(method | 0x0110, id, reply, None);
    }

    fn respond(&self, kind: u16, id: &[u8; 12], attributes: Vec<u8>, key: Option<&[u8; 16]>) {
        let mut message = kind.to_be_bytes().to_vec();
        let signature = if key.is_some() { 24 } else { 0 };
        message.extend_from_slice(&((attributes.len() + signature) as u16).to_be_bytes());
        message.extend_from_slice(&MAGIC.to_be_bytes());
        message.extend_from_slice(id);
        message.extend_from_slice(&attributes);
        if let Some(key) = key {
            let tag = mac(key, &message);
            attribute(&mut message, 0x0008, &tag);
        }
        let _ = self.out.send(message);
    }
}

async fn serve_udp(socket: Arc<UdpSocket>, shared: Arc<Shared>) {
    let mut clients: HashMap<SocketAddr, Client> = HashMap::new();
    let mut writers = JoinSet::new();
    let mut buffer = vec![0; 65_536];
    loop {
        let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
            continue;
        };
        if shared.behaviour.udp_silent {
            continue;
        }
        let client = clients.entry(from).or_insert_with(|| {
            let (out, mut queued) = mpsc::unbounded_channel::<Vec<u8>>();
            let socket = Arc::clone(&socket);
            writers.spawn(async move {
                while let Some(message) = queued.recv().await {
                    let _ = socket.send_to(&message, from).await;
                }
            });
            Client::new(Arc::clone(&shared), false, out)
        });
        client.handle(&buffer[..length]).await;
    }
}

async fn serve_tcp(listener: TcpListener, shared: Arc<Shared>) {
    let mut connections = JoinSet::new();
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let shared = Arc::clone(&shared);
        connections.spawn(async move {
            let (mut read, mut write) = stream.into_split();
            let (out, mut queued) = mpsc::unbounded_channel::<Vec<u8>>();
            let writer = async move {
                while let Some(message) = queued.recv().await {
                    if write.write_all(&message).await.is_err() {
                        break;
                    }
                }
            };
            let reader = async move {
                let mut client = Client::new(shared, true, out);
                loop {
                    let mut header = [0; 4];
                    if read.read_exact(&mut header).await.is_err() {
                        break;
                    }
                    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
                    let rest = if header[0] & 0xc0 == 0 {
                        16 + length
                    } else {
                        length.next_multiple_of(4)
                    };
                    let mut message = header.to_vec();
                    message.resize(4 + rest, 0);
                    if read.read_exact(&mut message[4..]).await.is_err() {
                        break;
                    }
                    client.handle(&message).await;
                }
            };
            tokio::join!(writer, reader);
        });
    }
}

fn key(username: &str) -> [u8; 16] {
    Md5::digest(format!("{username}:{REALM}:{PASSWORD}")).into()
}

fn mac(key: &[u8; 16], message: &[u8]) -> [u8; 20] {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).unwrap();
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// The request ends with a MESSAGE-INTEGRITY that `key` made.
fn signed(message: &[u8], key: &[u8; 16]) -> bool {
    let at = message.len().checked_sub(24);
    at.is_some_and(|at| {
        message[at..at + 4] == [0, 8, 0, 20] && mac(key, &message[..at])[..] == message[at + 4..]
    })
}

fn attributes(message: &[u8]) -> HashMap<u16, Vec<u8>> {
    let mut found = HashMap::new();
    let mut at = 20;
    while at + 4 <= message.len() {
        let kind = u16::from_be_bytes([message[at], message[at + 1]]);
        let length = usize::from(u16::from_be_bytes([message[at + 2], message[at + 3]]));
        found.insert(kind, message[at + 4..at + 4 + length].to_vec());
        at += 4 + length.next_multiple_of(4);
    }
    found
}

fn attribute(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
    message.extend_from_slice(&kind.to_be_bytes());
    message.extend_from_slice(&(value.len() as u16).to_be_bytes());
    message.extend_from_slice(value);
    message.resize(message.len().next_multiple_of(4), 0);
}

fn xor_address(address: SocketAddr) -> Vec<u8> {
    let IpAddr::V4(ip) = address.ip() else {
        panic!("the server relays over IPv4");
    };
    let mut value = vec![0, 1];
    value.extend_from_slice(&(address.port() ^ 0x2112).to_be_bytes());
    value.extend_from_slice(&(u32::from(ip) ^ MAGIC).to_be_bytes());
    value
}

fn read_address(value: &[u8], id: &[u8; 12]) -> SocketAddr {
    let port = u16::from_be_bytes([value[2], value[3]]) ^ 0x2112;
    let mask: Vec<u8> = MAGIC.to_be_bytes().iter().chain(id).copied().collect();
    let plain: Vec<u8> = value[4..].iter().zip(mask).map(|(a, b)| a ^ b).collect();
    match value[1] {
        1 => SocketAddr::new(
            Ipv4Addr::from(<[u8; 4]>::try_from(plain).unwrap()).into(),
            port,
        ),
        _ => SocketAddr::new(IpAddr::from(<[u8; 16]>::try_from(plain).unwrap()), port),
    }
}
