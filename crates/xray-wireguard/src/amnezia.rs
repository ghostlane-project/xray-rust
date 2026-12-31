//! AmneziaWG's messages between the engine and the carrier. The engine speaks
//! WireGuard, and each datagram is reshaped here on its way out and back:
//! its type, padding before it, AmneziaWG 3's header protection over it and a
//! random trailer after a handshake message. MAC1 and MAC2 cover the type, so
//! a handshake message gets them again over the type that goes on the wire,
//! and a cookie reply, whose key is bound to that MAC1, is read here too.
//!
//! What goes inside a transport message's encryption, and the timers, are the
//! engine's: [`Wire::shape`] and [`timer_params`] tell it.

use blake2::{
    digest::{consts::U16, Digest, KeyInit, Mac},
    Blake2s256, Blake2sMac,
};
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    ChaCha20,
};
use chacha20poly1305::{
    aead::{Aead, Payload},
    XChaCha20Poly1305, XNonce,
};
use ghostlane_atomic64::AtomicU64;
use gotatun::noise::{TimerParams, TransportShape};
use rand::{Rng, RngCore};
use std::{
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;
use xray_proxy::wireguard::{Amnezia, HeaderRange, MessageKind, HEADER_NONCE, MAX_PADDING};

/// How long a cookie is good for, WireGuard's COOKIE_EXPIRATION_TIME.
const COOKIE_LIFETIME: Duration = Duration::from_secs(120);

/// The longest datagram trailers and content padding make before longer ones
/// have passed, the reference's DefaultUdpWindow.
const DEFAULT_WINDOW: u32 = 500;
/// The bytes of a transport message that header protection covers: its type,
/// receiver index and counter.
const TRANSPORT_HEADER: usize = 16;
const NONCE: usize = HEADER_NONCE as usize;
/// WireGuard's KEEPALIVE_TIMEOUT and REKEY_TIMEOUT in seconds, and the jitter
/// on a handshake's retransmission.
const KEEPALIVE_TIMEOUT: u32 = 10;
const REKEY_TIMEOUT: u32 = 5;
const JITTER: Duration = Duration::from_millis(333);

/// The engine's timers for these parameters and a persistent keepalive drawn
/// from `keepalive`; `None` when they are WireGuard's own.
pub(crate) fn timer_params(
    parameters: Option<&Amnezia>,
    keepalive: Option<(u16, u16)>,
) -> Option<TimerParams> {
    let timers = parameters.map(Amnezia::timers).unwrap_or_default();
    if timers == Default::default() && keepalive.is_none() {
        return None;
    }
    let seconds = |seconds: u32| Duration::from_secs(seconds.into());
    let range = |range: HeaderRange| {
        let (from, to) = range.bounds();
        seconds(from)..=seconds(to)
    };
    let mut params = TimerParams::default();
    if let Some(keepalive) = timers.keepalive_timeout {
        params.keepalive_timeout = range(keepalive);
    }
    if let Some(rekey) = timers.rekey_timeout {
        let (from, to) = rekey.bounds();
        params.rekey_timeout = seconds(from)..=seconds(to) + JITTER;
    }
    if timers.keepalive_timeout.is_some() || timers.rekey_timeout.is_some() {
        let (_, keepalive) = timers
            .keepalive_timeout
            .map_or((0, KEEPALIVE_TIMEOUT), HeaderRange::bounds);
        let (from, to) = timers
            .rekey_timeout
            .map_or((REKEY_TIMEOUT, REKEY_TIMEOUT), HeaderRange::bounds);
        params.new_handshake_timeout = seconds(keepalive + from)..=seconds(keepalive + to) + JITTER;
    }
    if let Some(rekey) = timers.rekey_after {
        params.rekey_after_time = range(rekey);
    }
    if let Some(reject) = timers.reject_after {
        params.reject_after_time = range(reject);
    }
    params.handshake_attempts = timers.handshake_attempts.map(|attempts| {
        let (from, to) = attempts.bounds();
        from..=to
    });
    params.persistent_keepalive = keepalive.map(|(from, to)| from..=to);
    Some(params)
}

/// A number below `bound`, 0 when there is none.
fn below(bound: u32) -> u32 {
    match bound {
        0 => 0,
        bound => rand::thread_rng().gen_range(0..bound),
    }
}

fn cipher(key: &[u8; 32], nonce: &[u8; NONCE]) -> ChaCha20 {
    ChaCha20::new(&(*key).into(), &(*nonce).into())
}

/// The content padding and trailers of one peer's transport messages.
#[derive(Debug)]
struct Shape {
    /// `s4`.
    padding: u32,
    addition: Option<(u32, u32)>,
    trailers: bool,
    /// The longest datagram of the peer's so far, which neither goes over.
    window: Arc<AtomicU32>,
    /// Keepalives that were given bytes.
    keepalives: Arc<AtomicU64>,
}
impl Shape {
    fn grow(&self, length: u32) -> u32 {
        // A load is all a full-sized stream costs.
        let window = self.window.load(Ordering::Relaxed);
        if length <= window {
            return window;
        }
        self.window.fetch_max(length, Ordering::Relaxed);
        length
    }
}
impl TransportShape for Shape {
    fn extra(&self, len: usize) -> Option<usize> {
        if self.addition.is_none() && !self.trailers {
            return None;
        }
        let datagram = self.padding + (MessageKind::Transport.length() + len) as u32;
        let space = self.grow(datagram) - datagram;
        let extra = match self.addition {
            Some((from, to)) => rand::thread_rng().gen_range(from..=to).min(space),
            None => below(space),
        };
        if len == 0 && extra != 0 {
            self.keepalives.fetch_add(1, Ordering::Relaxed);
        }
        Some(extra as usize)
    }
    fn opened(&self, len: usize) {
        self.grow(self.padding + (TRANSPORT_HEADER + len) as u32);
    }
}

/// What goes around a sealed message.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Sealed {
    /// Bytes before it, the first of them the nonce.
    pub(crate) padding: usize,
    pub(crate) nonce: Option<[u8; NONCE]>,
    /// Random bytes after it.
    pub(crate) trailer: usize,
}

/// Where the engine's message is in a received datagram.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Opened {
    pub(crate) padding: usize,
    pub(crate) length: usize,
}

fn hash(label: &[u8; 8], public_key: &[u8; 32]) -> [u8; 32] {
    Blake2s256::new()
        .chain_update(label)
        .chain_update(public_key)
        .finalize()
        .into()
}

fn mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac =
        <Blake2sMac<U16> as KeyInit>::new_from_slice(key).expect("a BLAKE2s key of 16 or 32 bytes");
    Mac::update(&mut mac, data);
    mac.finalize().into_bytes().into()
}

/// Where MAC1 and MAC2 are in a handshake message of `length` bytes.
fn macs(length: usize) -> (usize, usize) {
    (length - 32, length - 16)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a cookie reply from one peer is read with.
#[derive(Default)]
struct Sent {
    /// The last handshake message's sender index and MAC1, as on the wire.
    last: Option<([u8; 4], [u8; 16])>,
    cookie: Option<([u8; 16], Instant)>,
}

struct Peer {
    mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    sent: Mutex<Sent>,
    window: Arc<AtomicU32>,
}

pub(crate) struct Wire {
    parameters: Amnezia,
    mac1_key: [u8; 32],
    peers: Vec<Peer>,
    /// Signature and junk packets so far, which a signature's counter says.
    ahead: AtomicU64,
    padding: Mutex<Vec<u8>>,
}

impl Wire {
    pub(crate) fn new(
        parameters: Amnezia,
        public_key: &[u8; 32],
        peers: impl IntoIterator<Item = [u8; 32]>,
    ) -> Self {
        Self {
            parameters,
            mac1_key: hash(b"mac1----", public_key),
            peers: peers
                .into_iter()
                .map(|key| Peer {
                    mac1_key: hash(b"mac1----", &key),
                    cookie_key: hash(b"cookie--", &key),
                    sent: Mutex::default(),
                    window: Arc::new(AtomicU32::new(DEFAULT_WINDOW)),
                })
                .collect(),
            ahead: AtomicU64::new(0),
            padding: Mutex::default(),
        }
    }

    /// What the engine appends inside the encryption for the peer at
    /// `index`; `None` when it pads as WireGuard does.
    pub(crate) fn shape(
        &self,
        index: usize,
        keepalives: Arc<AtomicU64>,
    ) -> Option<Arc<dyn TransportShape>> {
        let addition = self.parameters.content_padding().map(HeaderRange::bounds);
        let trailers = self.parameters.random_trailers();
        (addition.is_some() || trailers).then(|| {
            Arc::new(Shape {
                padding: self.parameters.padding(MessageKind::Transport) as u32,
                addition,
                trailers,
                window: self.peers[index].window.clone(),
                keepalives,
            }) as Arc<dyn TransportShape>
        })
    }

    /// Whether this is a message of the engine's that does not go out: a
    /// cookie reply to a server that reads none.
    pub(crate) fn withholds(&self, datagram: &[u8]) -> bool {
        self.parameters.cookies_disabled()
            && MessageKind::of_standard(datagram) == Some(MessageKind::CookieReply)
    }

    /// Whether messages themselves differ on the wire. When they do not, only
    /// the packets ahead of a handshake are AmneziaWG's.
    pub(crate) fn changes_messages(&self) -> bool {
        self.parameters.changes_messages()
    }

    /// The signature packets and then the junk packets that go ahead of one
    /// handshake initiation, each made as it is taken.
    pub(crate) fn ahead_of_initiation(&self) -> impl Iterator<Item = Vec<u8>> + '_ {
        let signatures = self.parameters.signatures();
        let junk = self.parameters.junk_count();
        let first = self
            .ahead
            .fetch_add(signatures.len() as u64 + u64::from(junk), Ordering::Relaxed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs() as u32);
        signatures
            .iter()
            .zip(first..)
            .map(move |(signature, counter)| signature.packet(counter, now))
            .chain((0..junk).map(|_| self.parameters.junk_packet()))
    }

    /// Makes the engine's datagram the message that goes on the wire, and
    /// returns what goes around it. `None` for a datagram that is no message
    /// of the engine's, or a handshake to no known peer.
    pub(crate) fn seal(&self, datagram: &mut [u8]) -> Option<Sealed> {
        let kind = MessageKind::of_standard(datagram)?;
        let message_type = self.parameters.header(kind).pick().to_le_bytes();
        let mut window = DEFAULT_WINDOW;
        if matches!(kind, MessageKind::Initiation | MessageKind::Response) {
            let (mac1_at, mac2_at) = macs(datagram.len());
            // The engine's own MAC1 says which peer this goes to, wherever
            // its endpoint has roamed.
            let peer = self.peers.iter().find(|peer| {
                mac(&peer.mac1_key, &datagram[..mac1_at]) == datagram[mac1_at..mac2_at]
            })?;
            datagram[..4].copy_from_slice(&message_type);
            let mac1 = mac(&peer.mac1_key, &datagram[..mac1_at]);
            datagram[mac1_at..mac2_at].copy_from_slice(&mac1);
            let mut sent = lock(&peer.sent);
            let mac2 = match sent.cookie {
                Some((cookie, since)) if since.elapsed() < COOKIE_LIFETIME => {
                    mac(&cookie, &datagram[..mac2_at])
                }
                _ => [0; 16],
            };
            datagram[mac2_at..].copy_from_slice(&mac2);
            sent.last = Some((datagram[4..8].try_into().ok()?, mac1));
            window = peer.window.load(Ordering::Relaxed);
        } else {
            datagram[..4].copy_from_slice(&message_type);
        }
        let padding = self.parameters.padding(kind);
        // A transport message's trailer is inside its encryption.
        let trailer = if self.parameters.random_trailers() && kind != MessageKind::Transport {
            below(window.saturating_sub((padding + datagram.len()) as u32)) as usize
        } else {
            0
        };
        let nonce = self.parameters.header_protection_key().map(|key| {
            let mut nonce = [0; NONCE];
            rand::thread_rng().fill_bytes(&mut nonce);
            let covered = match kind {
                MessageKind::Transport => TRANSPORT_HEADER,
                _ => datagram.len(),
            };
            cipher(key.expose_bytes(), &nonce).apply_keystream(&mut datagram[..covered]);
            nonce
        });
        Some(Sealed {
            padding,
            nonce,
            trailer,
        })
    }

    /// Runs `send` with `length` random bytes that start with `nonce`, the
    /// padding of one message.
    pub(crate) fn with_padding<R>(
        &self,
        length: usize,
        nonce: Option<[u8; NONCE]>,
        send: impl FnOnce(&[u8]) -> R,
    ) -> R {
        let length = length.min(MAX_PADDING.into());
        let mut padding = lock(&self.padding);
        if padding.len() < length {
            padding.resize(length, 0);
        }
        let padding = &mut padding[..length];
        rand::thread_rng().fill_bytes(padding);
        if let Some((front, nonce)) = padding.first_chunk_mut().zip(nonce) {
            *front = nonce;
        }
        send(padding)
    }

    /// Makes a received datagram the engine's: says where in it the WireGuard
    /// message then is. `None` for one the engine is not to see.
    ///
    /// A kind fits by its length and by the type where its padding ends, in
    /// AmneziaWG's order. With trailers lengths say little and a wide range
    /// of types fits a message of another kind by chance, so a handshake
    /// message must also carry our MAC1 and a cookie reply our sender index.
    pub(crate) fn open(&self, datagram: &mut [u8]) -> Option<Opened> {
        let key = self.parameters.header_protection_key();
        // The keystream over a header, one for every kind: each starts with
        // the nonce, the datagram's first bytes.
        let mut mask = [0; TRANSPORT_HEADER];
        if let Some(key) = key {
            cipher(key.expose_bytes(), datagram.first_chunk()?).apply_keystream(&mut mask);
        }
        let unmask = |bytes: &mut [u8]| {
            for (byte, mask) in bytes.iter_mut().zip(&mask) {
                *byte ^= mask;
            }
        };
        let trailers = self.parameters.random_trailers();
        for kind in MessageKind::ALL {
            let padding = self.parameters.padding(kind);
            let end = padding + kind.length();
            let fits = match kind {
                MessageKind::Transport => datagram.len() >= end,
                _ => datagram.len() == end || trailers && datagram.len() > end,
            };
            if !fits {
                continue;
            }
            let mut start = [0; 8];
            start.copy_from_slice(&datagram[padding..padding + 8]);
            unmask(&mut start);
            let [a, b, c, d, index @ ..] = start;
            if !self
                .parameters
                .header(kind)
                .contains(u32::from_le_bytes([a, b, c, d]))
            {
                continue;
            }
            let standard = kind.standard_type().to_le_bytes();
            if kind == MessageKind::Transport {
                let message = &mut datagram[padding..];
                unmask(&mut message[..TRANSPORT_HEADER]);
                message[..4].copy_from_slice(&standard);
                return Some(Opened {
                    padding,
                    length: message.len(),
                });
            }
            if kind == MessageKind::CookieReply
                && !self
                    .peers
                    .iter()
                    .any(|peer| lock(&peer.sent).last.is_some_and(|last| last.0 == index))
            {
                if trailers {
                    continue;
                }
                return None;
            }
            // A copy, so that a datagram that turns out to be of a later kind
            // stays as it came.
            let mut copy = [0; MessageKind::Initiation.length()];
            let message = &mut copy[..kind.length()];
            message.copy_from_slice(&datagram[padding..end]);
            if let Some(key) = key {
                cipher(key.expose_bytes(), datagram.first_chunk()?).apply_keystream(message);
            }
            if kind == MessageKind::CookieReply {
                self.take_cookie(message);
                return None;
            }
            let (mac1_at, mac2_at) = macs(message.len());
            if mac(&self.mac1_key, &message[..mac1_at]) != message[mac1_at..mac2_at] {
                continue;
            }
            message[..4].copy_from_slice(&standard);
            let mac1 = mac(&self.mac1_key, &message[..mac1_at]);
            message[mac1_at..mac2_at].copy_from_slice(&mac1);
            datagram[padding..end].copy_from_slice(message);
            return Some(Opened {
                padding,
                length: kind.length(),
            });
        }
        None
    }

    /// A cookie reply's type, receiver index, nonce and sealed cookie.
    fn take_cookie(&self, message: &[u8]) {
        let Ok(nonce) = XNonce::try_from(&message[8..32]) else {
            return;
        };
        for peer in &self.peers {
            let mut sent = lock(&peer.sent);
            let Some((index, mac1)) = sent.last else {
                continue;
            };
            if index != message[4..8] {
                continue;
            }
            let cipher = XChaCha20Poly1305::new(&peer.cookie_key.into());
            let opened = cipher.decrypt(
                &nonce,
                Payload {
                    msg: &message[32..],
                    aad: &mac1,
                },
            );
            if let Some(cookie) = opened.ok().and_then(|bytes| bytes.try_into().ok()) {
                sent.cookie = Some((cookie, Instant::now()));
            }
        }
    }
}

#[cfg(test)]
mod tests;
