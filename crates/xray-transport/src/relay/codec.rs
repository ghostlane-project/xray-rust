//! The part of STUN (RFC 8489) and TURN (RFC 8656) a relay client speaks:
//! request and response messages, the long-term credential's
//! MESSAGE-INTEGRITY and ChannelData.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;
use zeroize::Zeroizing;

pub(super) const MAGIC: u32 = 0x2112_a442;
pub(super) const HEADER: usize = 20;
/// ChannelData's channel number and length.
pub(super) const CHANNEL_HEADER: usize = 4;

pub(super) const ALLOCATE: u16 = 0x0003;
pub(super) const REFRESH: u16 = 0x0004;
pub(super) const CREATE_PERMISSION: u16 = 0x0008;
pub(super) const CHANNEL_BIND: u16 = 0x0009;
const CLASS_SUCCESS: u16 = 0x0100;
const CLASS_ERROR: u16 = 0x0110;

pub(super) const ATTR_USERNAME: u16 = 0x0006;
pub(super) const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub(super) const ATTR_ERROR_CODE: u16 = 0x0009;
pub(super) const ATTR_CHANNEL_NUMBER: u16 = 0x000c;
pub(super) const ATTR_LIFETIME: u16 = 0x000d;
pub(super) const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
pub(super) const ATTR_REALM: u16 = 0x0014;
pub(super) const ATTR_NONCE: u16 = 0x0015;
pub(super) const ATTR_REQUESTED_ADDRESS_FAMILY: u16 = 0x0017;
pub(super) const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;

const INTEGRITY_LEN: usize = 20;

pub(super) type TransactionId = [u8; 12];

/// MD5(username ":" realm ":" password), the long-term credential's key.
pub(super) fn long_term_key(username: &str, realm: &[u8], password: &str) -> Zeroizing<[u8; 16]> {
    let mut hasher = Md5::new();
    hasher.update(username.as_bytes());
    hasher.update(b":");
    hasher.update(realm);
    hasher.update(b":");
    hasher.update(password.as_bytes());
    Zeroizing::new(hasher.finalize().into())
}

fn integrity(key: &[u8], message: &[u8]) -> [u8; INTEGRITY_LEN] {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// A message being built.
pub(super) struct Builder(Vec<u8>);

impl Builder {
    pub(super) fn request(method: u16, id: TransactionId) -> Self {
        let mut bytes = Vec::with_capacity(128);
        bytes.extend_from_slice(&method.to_be_bytes());
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&MAGIC.to_be_bytes());
        bytes.extend_from_slice(&id);
        Self(bytes)
    }

    pub(super) fn attribute(&mut self, kind: u16, value: &[u8]) -> &mut Self {
        self.0.extend_from_slice(&kind.to_be_bytes());
        self.0
            .extend_from_slice(&(value.len() as u16).to_be_bytes());
        self.0.extend_from_slice(value);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self.set_length(self.0.len() - HEADER);
        self
    }

    pub(super) fn peer_address(&mut self, peer: SocketAddr) -> &mut Self {
        let mut id = [0; 12];
        id.copy_from_slice(&self.0[8..HEADER]);
        let value = xor_address(peer, &id);
        self.attribute(ATTR_XOR_PEER_ADDRESS, &value)
    }

    fn set_length(&mut self, length: usize) {
        self.0[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    }

    /// The message, signed with `key` when there is one.
    pub(super) fn finish(mut self, key: Option<&[u8; 16]>) -> Vec<u8> {
        if let Some(key) = key {
            // The length the HMAC covers counts the integrity attribute.
            self.set_length(self.0.len() - HEADER + 4 + INTEGRITY_LEN);
            let tag = integrity(key, &self.0);
            self.attribute(ATTR_MESSAGE_INTEGRITY, &tag);
        }
        self.0
    }
}

fn xor_address(address: SocketAddr, id: &TransactionId) -> Vec<u8> {
    let cookie = MAGIC.to_be_bytes();
    let mut value = vec![0, if address.is_ipv4() { 1 } else { 2 }];
    value.extend_from_slice(&(address.port() ^ (MAGIC >> 16) as u16).to_be_bytes());
    match address.ip() {
        IpAddr::V4(ip) => value.extend(ip.octets().iter().zip(cookie).map(|(a, b)| a ^ b)),
        IpAddr::V6(ip) => value.extend(
            ip.octets()
                .iter()
                .zip(cookie.iter().chain(id))
                .map(|(a, b)| a ^ b),
        ),
    }
    value
}

/// Reads an XOR-*-ADDRESS value.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn read_xor_address(value: &[u8], id: &TransactionId) -> Option<SocketAddr> {
    let port = u16::from_be_bytes([*value.get(2)?, *value.get(3)?]) ^ (MAGIC >> 16) as u16;
    let mask: Vec<u8> = MAGIC.to_be_bytes().iter().chain(id).copied().collect();
    let plain: Vec<u8> = value[4..].iter().zip(mask).map(|(a, b)| a ^ b).collect();
    let ip = match (value.get(1)?, plain.len()) {
        (1, 4) => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(plain).ok()?)),
        (2, 16) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(plain).ok()?)),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Whether `bytes` are a STUN message rather than ChannelData: its first two
/// bits are zero, a channel number's are not.
pub(super) fn is_stun(bytes: &[u8]) -> bool {
    bytes.len() >= HEADER && bytes[0] & 0xc0 == 0 && bytes[4..8] == MAGIC.to_be_bytes()
}

/// A response to one of our requests.
pub(super) struct Response<'a> {
    bytes: &'a [u8],
    pub(super) id: TransactionId,
    pub(super) method: u16,
    pub(super) success: bool,
}

impl<'a> Response<'a> {
    pub(super) fn parse(bytes: &'a [u8]) -> Option<Self> {
        if !is_stun(bytes) {
            return None;
        }
        let kind = u16::from_be_bytes([bytes[0], bytes[1]]);
        let length = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        let success = match kind & 0x0110 {
            CLASS_SUCCESS => true,
            CLASS_ERROR => false,
            _ => return None,
        };
        Some(Self {
            bytes: bytes.get(..HEADER + length)?,
            id: bytes[8..HEADER].try_into().ok()?,
            method: kind & !0x0110,
            success,
        })
    }

    /// Every attribute with the offset its header starts at.
    fn attributes(&self) -> impl Iterator<Item = (usize, u16, &'a [u8])> + '_ {
        let bytes = self.bytes;
        let mut at = HEADER;
        std::iter::from_fn(move || {
            let header = bytes.get(at..at + 4)?;
            let kind = u16::from_be_bytes([header[0], header[1]]);
            let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
            let value = bytes.get(at + 4..at + 4 + length)?;
            let start = at;
            at += 4 + length.next_multiple_of(4);
            Some((start, kind, value))
        })
    }

    pub(super) fn attribute(&self, kind: u16) -> Option<&'a [u8]> {
        self.attributes()
            .find(|&(_, k, _)| k == kind)
            .map(|(_, _, value)| value)
    }

    /// The code of an error response.
    pub(super) fn error_code(&self) -> Option<u16> {
        let value = self.attribute(ATTR_ERROR_CODE)?;
        Some(u16::from(*value.get(2)? & 7) * 100 + u16::from(*value.get(3)?))
    }

    pub(super) fn lifetime(&self) -> Option<u32> {
        Some(u32::from_be_bytes(
            self.attribute(ATTR_LIFETIME)?.try_into().ok()?,
        ))
    }

    /// Whether the message carries a MESSAGE-INTEGRITY that `key` did not
    /// make. A message without one passes.
    pub(super) fn forged(&self, key: &[u8; 16]) -> bool {
        let Some((at, _, tag)) = self
            .attributes()
            .find(|&(_, k, _)| k == ATTR_MESSAGE_INTEGRITY)
        else {
            return false;
        };
        let mut signed = self.bytes[..at].to_vec();
        let length = (at - HEADER + 4 + INTEGRITY_LEN) as u16;
        signed[2..4].copy_from_slice(&length.to_be_bytes());
        integrity(key, &signed) != *tag
    }
}

/// The ChannelData header of `payload` bytes on `channel`.
pub(super) fn channel_header(channel: u16, payload: usize) -> [u8; CHANNEL_HEADER] {
    let [a, b] = channel.to_be_bytes();
    let [c, d] = (payload as u16).to_be_bytes();
    [a, b, c, d]
}

/// The payload of `datagram` when it is ChannelData on `channel`.
pub(super) fn channel_payload(datagram: &[u8], channel: u16) -> Option<&[u8]> {
    let header = datagram.get(..CHANNEL_HEADER)?;
    if u16::from_be_bytes([header[0], header[1]]) != channel {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    datagram.get(CHANNEL_HEADER..CHANNEL_HEADER + length)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// RFC 5769 section 2.4: a request with long-term authentication.
    #[test]
    fn rfc5769_long_term_request() {
        let expected = hex("000100602112a44278ad3433c6ad72c029da412e
             00060012e3839ee38388e383aae38383e382afe382b90000
             0015001c662f2f3439396b3935346436 4f4c33346f4c394653547679363473 41
             0014000b6578616d706c652e6f726700
             00080014f67024656dd64a3e02b8e0712e85c9a28ca89666");
        let username = "\u{30de}\u{30c8}\u{30ea}\u{30c3}\u{30af}\u{30b9}";
        let key = long_term_key(username, b"example.org", "TheMatrIX");
        let id = expected[8..20].try_into().unwrap();
        let mut message = Builder::request(0x0001, id);
        message
            .attribute(ATTR_USERNAME, username.as_bytes())
            .attribute(ATTR_NONCE, b"f//499k954d6OL34oL9FSTvy64sA")
            .attribute(ATTR_REALM, b"example.org");
        assert_eq!(message.finish(Some(&key)), expected);
    }

    #[test]
    fn a_response_is_read_and_its_integrity_checked() {
        let key = long_term_key("user", b"realm", "password");
        let mut message = Builder::request(ALLOCATE | CLASS_ERROR, [7; 12]);
        message.attribute(ATTR_ERROR_CODE, &[0, 0, 4, 38]);
        let mut bytes = message.finish(Some(&key));
        let response = Response::parse(&bytes).unwrap();
        assert_eq!(response.method, ALLOCATE);
        assert!(!response.success);
        assert_eq!(response.error_code(), Some(438));
        assert!(!response.forged(&key));
        *bytes.last_mut().unwrap() ^= 1;
        assert!(Response::parse(&bytes).unwrap().forged(&key));
        for short in 0..bytes.len() {
            let _ = Response::parse(&bytes[..short]);
        }
    }

    #[test]
    fn addresses_and_channel_data_round_trip() {
        for address in ["203.0.113.7:443", "[2001:db8::7]:443"] {
            let address: SocketAddr = address.parse().unwrap();
            let id = [9; 12];
            assert_eq!(
                read_xor_address(&xor_address(address, &id), &id),
                Some(address)
            );
        }
        let mut datagram = channel_header(0x4000, 5).to_vec();
        datagram.extend_from_slice(b"hello\0\0\0");
        assert_eq!(channel_payload(&datagram, 0x4000), Some(&b"hello"[..]));
        assert_eq!(channel_payload(&datagram, 0x4001), None);
        assert_eq!(channel_payload(&datagram[..8], 0x4000), None);
    }
}
