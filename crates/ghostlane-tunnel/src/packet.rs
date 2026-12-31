//! The IP packets of a tunnel: what one that came carries, and the headers and
//! checksums of what is sent.
//!
//! After `proxy/tun/packet.go` of Xray-core v26.12.22 (MPL-2.0).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;

pub(crate) const IPV4_HEADER: usize = 20;
pub(crate) const IPV6_HEADER: usize = 40;
pub(crate) const TCP_HEADER: usize = 20;
pub(crate) const UDP_HEADER: usize = 8;

pub(crate) const ICMPV4: u8 = 1;
pub(crate) const TCP: u8 = 6;
pub(crate) const UDP: u8 = 17;
pub(crate) const ICMPV6: u8 = 58;
const FRAGMENT: u8 = 44;

/// The header an IPv6 packet has in front of each of its fragments.
pub(crate) const FRAGMENT_HEADER: usize = 8;

/// An IP packet whose header has been read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Packet {
    pub protocol: u8,
    pub source: IpAddr,
    pub destination: IpAddr,
    /// Where what follows the headers of the network layer starts and ends.
    start: usize,
    end: usize,
    pub fragment: Option<Fragment>,
}

/// The place of a fragment in the packet it is a part of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fragment {
    pub id: u32,
    pub offset: usize,
    /// Whether another follows it.
    pub more: bool,
}

impl Packet {
    /// Reads the header of the packet that `bytes` starts with, or answers
    /// `None` when there is no whole one.
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        match bytes.first()? >> 4 {
            4 => Self::parse_v4(bytes),
            6 => Self::parse_v6(bytes),
            _ => None,
        }
    }

    pub(crate) fn payload(&self) -> Range<usize> {
        self.start..self.end
    }

    fn parse_v4(bytes: &[u8]) -> Option<Self> {
        let header = bytes.get(..IPV4_HEADER)?;
        let start = usize::from(header[0] & 0xf) * 4;
        let end = usize::from(u16_at(header, 2));
        if start < IPV4_HEADER || end < start || end > bytes.len() {
            return None;
        }
        let place = u16_at(header, 6);
        Some(Self {
            protocol: header[9],
            source: IpAddr::V4(Ipv4Addr::from(array(&header[12..16]))),
            destination: IpAddr::V4(Ipv4Addr::from(array(&header[16..20]))),
            start,
            end,
            fragment: (place & 0x3fff != 0).then(|| Fragment {
                id: u32::from(u16_at(header, 4)),
                offset: usize::from(place & 0x1fff) * 8,
                more: place & 0x2000 != 0,
            }),
        })
    }

    fn parse_v6(bytes: &[u8]) -> Option<Self> {
        let header = bytes.get(..IPV6_HEADER)?;
        let end = IPV6_HEADER + usize::from(u16_at(header, 4));
        let bytes = bytes.get(..end)?;
        let (mut protocol, mut start) = (header[6], IPV6_HEADER);
        // Hop-by-hop options, routing, destination options.
        while matches!(protocol, 0 | 43 | 60) {
            let extension = bytes.get(start..start + 8)?;
            let size = usize::from(extension[1]) * 8 + 8;
            protocol = extension[0];
            start += size;
            if start > end {
                return None;
            }
        }
        let mut fragment = None;
        if protocol == FRAGMENT {
            let extension = bytes.get(start..start + FRAGMENT_HEADER)?;
            fragment = Some(Fragment {
                id: u32::from_be_bytes(array(&extension[4..8])),
                offset: usize::from(u16_at(extension, 2) & !7),
                more: extension[3] & 1 != 0,
            });
            protocol = extension[0];
            start += FRAGMENT_HEADER;
        }
        Some(Self {
            protocol,
            source: IpAddr::V6(Ipv6Addr::from(array(&header[8..24]))),
            destination: IpAddr::V6(Ipv6Addr::from(array(&header[24..40]))),
            start,
            end,
            fragment,
        })
    }

    /// Whether the checksum of `payload`, what the packet carries, is right.
    pub(crate) fn verified(&self, payload: &[u8]) -> bool {
        let covered = match self.protocol {
            ICMPV4 => return checksum(sum(payload, 0)) == 0,
            UDP => {
                let Some(header) = payload.get(..UDP_HEADER) else {
                    return false;
                };
                let size = usize::from(u16_at(header, 4));
                if size < UDP_HEADER || size > payload.len() {
                    return false;
                }
                if self.source.is_ipv4() && header[6] | header[7] == 0 {
                    // Zero stands for none.
                    return true;
                }
                &payload[..size]
            }
            TCP | ICMPV6 => payload,
            _ => return true,
        };
        let pseudo = pseudo_sum(self.source, self.destination, self.protocol, covered.len());
        checksum(sum(covered, pseudo)) == 0
    }
}

/// The header of the packets that go from one address to another.
#[derive(Debug, Clone, Copy)]
pub(crate) struct IpHeader {
    bytes: [u8; IPV6_HEADER],
    size: u8,
    /// What the addresses and the protocol add to the checksum of the
    /// segment, all of the pseudo header but the length.
    pseudo: u64,
}

impl IpHeader {
    /// `destination` must be of the family of `source`.
    pub(crate) fn new(protocol: u8, source: IpAddr, destination: IpAddr) -> Self {
        let mut bytes = [0; IPV6_HEADER];
        let size = match (source, destination) {
            (IpAddr::V6(source), IpAddr::V6(destination)) => {
                bytes[0] = 0x60;
                bytes[6] = protocol;
                bytes[7] = 64;
                bytes[8..24].copy_from_slice(&source.octets());
                bytes[24..40].copy_from_slice(&destination.octets());
                IPV6_HEADER
            }
            (source, destination) => {
                bytes[0] = 0x45;
                if protocol == TCP {
                    bytes[6] = 0x40; // Not to be split on its way.
                }
                bytes[8] = 64;
                bytes[9] = protocol;
                bytes[12..16].copy_from_slice(&v4(source).octets());
                bytes[16..20].copy_from_slice(&v4(destination).octets());
                IPV4_HEADER
            }
        };
        Self {
            bytes,
            size: size as u8,
            pseudo: pseudo_sum(source, destination, protocol, 0),
        }
    }

    pub(crate) fn size(&self) -> usize {
        usize::from(self.size)
    }

    pub(crate) fn is_v4(&self) -> bool {
        self.size() == IPV4_HEADER
    }

    /// Writes the header of a packet that carries `payload` bytes to the
    /// start of `out`, and returns how long it is.
    pub(crate) fn write(&self, out: &mut [u8], payload: usize) -> usize {
        let size = self.size();
        out[..size].copy_from_slice(&self.bytes[..size]);
        finish(&mut out[..size], payload);
        size
    }

    /// The sum of the pseudo header of a segment of `size` bytes.
    pub(crate) fn pseudo(&self, size: usize) -> u64 {
        self.pseudo + length_word(size)
    }
}

/// Puts the length of a packet with `payload` bytes behind `header` into it,
/// and the checksum an IPv4 header has of its own.
pub(crate) fn finish(header: &mut [u8], payload: usize) {
    if header[0] >> 4 == 4 {
        let total = (header.len() + payload) as u16;
        header[2..4].copy_from_slice(&total.to_be_bytes());
        header[10..12].fill(0);
        let check = checksum(sum(header, 0));
        header[10..12].copy_from_slice(&check.to_ne_bytes());
    } else {
        header[4..6].copy_from_slice(&(payload as u16).to_be_bytes());
    }
}

fn v4(address: IpAddr) -> Ipv4Addr {
    match address {
        IpAddr::V4(address) => address,
        IpAddr::V6(address) => address.to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED),
    }
}

fn pseudo_sum(source: IpAddr, destination: IpAddr, protocol: u8, size: usize) -> u64 {
    let addresses = match (source, destination) {
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            sum(&destination.octets(), sum(&source.octets(), 0))
        }
        (source, destination) => sum(&v4(destination).octets(), sum(&v4(source).octets(), 0)),
    };
    addresses + u64::from(u16::from(protocol).to_be()) + length_word(size)
}

/// A length as the words of a checksum have it, of up to 32 bits.
fn length_word(size: usize) -> u64 {
    let size = size as u32;
    u64::from(((size >> 16) as u16).to_be()) + u64::from((size as u16).to_be())
}

/// Adds the 16-bit words of `bytes` to `sum`, as they lie in memory: a sum
/// folded with [`checksum`] is written back as it is, whatever the machine's
/// byte order. Good for 4 GiB before it could overflow.
pub(crate) fn sum(bytes: &[u8], mut sum: u64) -> u64 {
    let mut words = bytes.chunks_exact(4);
    for word in &mut words {
        sum += u64::from(u32::from_ne_bytes([word[0], word[1], word[2], word[3]]));
    }
    let rest = words.remainder();
    let mut last = [0; 4];
    last[..rest.len()].copy_from_slice(rest);
    // Two halves, so that three bytes are a word and an odd one.
    sum + u64::from(u16::from_ne_bytes([last[0], last[1]]))
        + u64::from(u16::from_ne_bytes([last[2], last[3]]))
}

/// Folds a sum into the 16 bits a header has for it, in the byte order the
/// sum was made in.
pub(crate) fn checksum(mut sum: u64) -> u16 {
    sum = (sum >> 32) + (sum & 0xffff_ffff);
    sum = (sum >> 32) + (sum & 0xffff_ffff);
    sum = (sum >> 16) + (sum & 0xffff);
    sum = (sum >> 16) + (sum & 0xffff);
    sum = (sum >> 16) + (sum & 0xffff);
    !(sum as u16)
}

pub(crate) fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

pub(crate) fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(bytes);
    out
}
