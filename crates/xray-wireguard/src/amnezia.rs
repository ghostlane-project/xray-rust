//! AmneziaWG's messages between the engine and the carrier. The engine speaks
//! WireGuard, and each datagram is reshaped here on its way out and back:
//! its type, and padding before it. MAC1 and MAC2 cover the type, so a
//! handshake message gets them again over the type that goes on the wire, and
//! a cookie reply, whose key is bound to that MAC1, is read here too.

use blake2::{
    digest::{consts::U16, Digest, KeyInit, Mac},
    Blake2s256, Blake2sMac,
};
use chacha20poly1305::{
    aead::{Aead, Payload},
    XChaCha20Poly1305, XNonce,
};
use ghostlane_atomic64::AtomicU64;
use rand::RngCore;
use std::{
    sync::{atomic::Ordering, Mutex, MutexGuard, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::Instant;
use xray_proxy::wireguard::{Amnezia, MessageKind, MAX_PADDING};

/// How long a cookie is good for, WireGuard's COOKIE_EXPIRATION_TIME.
const COOKIE_LIFETIME: Duration = Duration::from_secs(120);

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
                })
                .collect(),
            ahead: AtomicU64::new(0),
            padding: Mutex::default(),
        }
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
    /// returns how much padding goes before it. `None` for a datagram that is
    /// no message of the engine's, or a handshake to no known peer.
    pub(crate) fn seal(&self, datagram: &mut [u8]) -> Option<usize> {
        let kind = MessageKind::of_standard(datagram)?;
        let message_type = self.parameters.header(kind).pick().to_le_bytes();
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
        } else {
            datagram[..4].copy_from_slice(&message_type);
        }
        Some(self.parameters.padding(kind))
    }

    /// Runs `send` with `length` random bytes, the padding of one message.
    pub(crate) fn with_padding<R>(&self, length: usize, send: impl FnOnce(&[u8]) -> R) -> R {
        let length = length.min(MAX_PADDING.into());
        let mut padding = lock(&self.padding);
        if padding.len() < length {
            padding.resize(length, 0);
        }
        rand::thread_rng().fill_bytes(&mut padding[..length]);
        send(&padding[..length])
    }

    /// What a received datagram is, by its length and the type where that
    /// kind's padding ends, in AmneziaWG's order.
    fn classify(&self, datagram: &[u8]) -> Option<MessageKind> {
        MessageKind::ALL.into_iter().find(|&kind| {
            let at = self.parameters.padding(kind);
            let length = at + kind.length();
            let fits = match kind {
                MessageKind::Transport => datagram.len() >= length,
                _ => datagram.len() == length,
            };
            fits && datagram[at..].first_chunk().is_some_and(|bytes| {
                self.parameters
                    .header(kind)
                    .contains(u32::from_le_bytes(*bytes))
            })
        })
    }

    /// Makes a received datagram the engine's: returns how much padding to
    /// drop from its front, after which it is a WireGuard message. `None` for
    /// one the engine is not to see.
    pub(crate) fn open(&self, datagram: &mut [u8]) -> Option<usize> {
        let kind = self.classify(datagram)?;
        let padding = self.parameters.padding(kind);
        let message = &mut datagram[padding..];
        match kind {
            MessageKind::Initiation | MessageKind::Response => {
                let (mac1_at, mac2_at) = macs(message.len());
                if mac(&self.mac1_key, &message[..mac1_at]) != message[mac1_at..mac2_at] {
                    return None;
                }
                message[..4].copy_from_slice(&kind.standard_type().to_le_bytes());
                let mac1 = mac(&self.mac1_key, &message[..mac1_at]);
                message[mac1_at..mac2_at].copy_from_slice(&mac1);
            }
            MessageKind::CookieReply => {
                self.take_cookie(message);
                return None;
            }
            MessageKind::Transport => {
                message[..4].copy_from_slice(&kind.standard_type().to_le_bytes());
            }
        }
        Some(padding)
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
