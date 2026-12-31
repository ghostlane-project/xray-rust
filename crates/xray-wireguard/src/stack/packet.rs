//! The packets of a stack: what one that came carries, and the bytes of one
//! that is sent. IPv4 and IPv6, TCP and UDP, and of ICMP the messages about a
//! packet that got nowhere.
//!
//! What comes is what somebody else wrote: a packet that is not whole, has a
//! wrong checksum or is a piece of a larger one is no packet.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub(super) const FIN: u8 = 1;
pub(super) const SYN: u8 = 1 << 1;
pub(super) const RST: u8 = 1 << 2;
pub(super) const PSH: u8 = 1 << 3;
pub(super) const ACK: u8 = 1 << 4;

const ICMPV4: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
pub(super) const TCP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const ICMP_HEADER: usize = 8;
/// The most options a segment has, and the most ranges of a selective
/// acknowledgment that fit there.
const OPTIONS: usize = 40;
pub(super) const RANGES: usize = 4;
/// The hops a packet sent may take.
const HOPS: u8 = 64;

/// The smallest packets every link has room for (RFC 791, RFC 8200): no
/// message about a packet too large makes one smaller than that.
const SMALLEST_IPV4: u32 = 576;
const SMALLEST_IPV6: u32 = 1280;

/// A packet that came.
#[derive(Debug)]
pub(super) struct Packet<'a> {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub content: Content<'a>,
}

#[derive(Debug)]
pub(super) enum Content<'a> {
    Segment(Segment<'a>),
    Datagram(&'a [u8]),
    /// About a packet from `local` to `remote` that was not delivered.
    Undelivered(Undelivered),
}

/// What an ICMP message says of a TCP segment this end sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Undelivered {
    /// The segment's sequence number: somebody who cannot see the
    /// connection does not know it.
    pub sequence: u32,
    /// The largest packet the way takes, if that was it. Otherwise there is
    /// no way.
    pub largest: Option<u32>,
}

/// A TCP segment that came.
#[derive(Debug, Default)]
pub(super) struct Segment<'a> {
    pub sequence: u32,
    pub acknowledged: u32,
    pub flags: u8,
    pub window: u16,
    pub options: Options,
    pub data: &'a [u8],
}

impl Segment<'_> {
    pub(super) fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// The options of a segment that came.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Options {
    pub largest: Option<u16>,
    pub shift: Option<u8>,
    pub selective: bool,
    /// The sender's clock, and ours as it saw it last.
    pub clocks: Option<(u32, u32)>,
    ranges: [(u32, u32); RANGES],
    count: usize,
}

impl Options {
    /// What came although something before it did not.
    pub(super) fn ranges(&self) -> &[(u32, u32)] {
        &self.ranges[..self.count]
    }

    fn read(mut bytes: &[u8]) -> Self {
        let mut options = Self::default();
        // What most segments have.
        if let [1, 1, 8, 10, clocks @ ..] = bytes {
            if clocks.len() == 8 {
                options.clocks = Some((u32_at(clocks, 0), u32_at(clocks, 4)));
                return options;
            }
        }
        loop {
            match bytes {
                [] | [0, ..] => return options,
                [1, rest @ ..] => bytes = rest,
                [kind, size, ..] => {
                    let size = usize::from(*size);
                    let Some(value) = bytes.get(2..size) else {
                        return options;
                    };
                    match (kind, value.len()) {
                        (2, 2) => options.largest = Some(u16_at(value, 0)),
                        (3, 1) => options.shift = Some(value[0]),
                        (4, 0) => options.selective = true,
                        (5, _) => {
                            for range in value.chunks_exact(8).take(RANGES) {
                                options.ranges[options.count] =
                                    (u32_at(range, 0), u32_at(range, 4));
                                options.count += 1;
                            }
                        }
                        (8, 8) => options.clocks = Some((u32_at(value, 0), u32_at(value, 4))),
                        _ => {}
                    }
                    bytes = &bytes[size..];
                }
                [_] => return options,
            }
            if options.count == RANGES {
                return options;
            }
        }
    }
}

/// Reads the packet that `bytes` starts with.
pub(super) fn read(bytes: &[u8]) -> Option<Packet<'_>> {
    let (source, destination, protocol, payload) = network(bytes, true)?;
    let pseudo = pseudo_sum(source, destination, protocol, payload.len());
    match protocol {
        TCP => {
            if payload.len() < TCP_HEADER || checksum(sum(payload, pseudo)) != 0 {
                return None;
            }
            let start = usize::from(payload[12] >> 4) * 4;
            if start < TCP_HEADER || start > payload.len() {
                return None;
            }
            Some(Packet {
                local: SocketAddr::new(destination, u16_at(payload, 2)),
                remote: SocketAddr::new(source, u16_at(payload, 0)),
                content: Content::Segment(Segment {
                    sequence: u32_at(payload, 4),
                    acknowledged: u32_at(payload, 8),
                    flags: payload[13],
                    window: u16_at(payload, 14),
                    options: Options::read(&payload[TCP_HEADER..start]),
                    data: &payload[start..],
                }),
            })
        }
        UDP => {
            let size = usize::from(u16_at(payload.get(..UDP_HEADER)?, 4));
            let datagram = payload.get(..size)?;
            // Over IPv4 zero stands for no checksum.
            let unchecked = source.is_ipv4() && datagram.get(6..8)? == [0, 0];
            if size < UDP_HEADER
                || (!unchecked
                    && checksum(sum(
                        datagram,
                        pseudo_sum(source, destination, protocol, size),
                    )) != 0)
            {
                return None;
            }
            Some(Packet {
                local: SocketAddr::new(destination, u16_at(datagram, 2)),
                remote: SocketAddr::new(source, u16_at(datagram, 0)),
                content: Content::Datagram(&datagram[UDP_HEADER..]),
            })
        }
        ICMPV4 | ICMPV6 => {
            let header = payload.get(..ICMP_HEADER)?;
            let pseudo = if protocol == ICMPV6 { pseudo } else { 0 };
            if checksum(sum(payload, pseudo)) != 0 || (protocol == ICMPV4) != source.is_ipv4() {
                return None;
            }
            let largest = match (protocol, header[0], header[1]) {
                (ICMPV4, 3, 4) => Some(u32::from(u16_at(header, 6)).max(SMALLEST_IPV4)),
                (ICMPV6, 2, _) => Some(u32_at(header, 4).max(SMALLEST_IPV6)),
                (ICMPV4, 3, _) | (ICMPV6, 1, _) => None,
                _ => return None,
            };
            // The packet it is about, or as much of it as was sent back.
            let (source, destination, protocol, payload) = network(&payload[ICMP_HEADER..], false)?;
            let ports = payload.get(..8).filter(|_| protocol == TCP)?;
            Some(Packet {
                local: SocketAddr::new(source, u16_at(ports, 0)),
                remote: SocketAddr::new(destination, u16_at(ports, 2)),
                content: Content::Undelivered(Undelivered {
                    sequence: u32_at(ports, 4),
                    largest,
                }),
            })
        }
        _ => None,
    }
}

/// The addresses of a packet, its protocol and what it carries, all of which
/// is there if the packet is `whole`.
fn network(bytes: &[u8], whole: bool) -> Option<(IpAddr, IpAddr, u8, &[u8])> {
    match bytes.first()? >> 4 {
        4 => {
            let header = bytes.get(..IPV4_HEADER)?;
            let start = usize::from(header[0] & 0xf) * 4;
            let end = usize::from(u16_at(header, 2));
            if start < IPV4_HEADER || end < start || (whole && end > bytes.len()) {
                return None;
            }
            // Neither a piece of a packet nor a header somebody damaged.
            if u16_at(header, 6) & 0x3fff != 0
                || (whole && checksum(sum(bytes.get(..start)?, 0)) != 0)
            {
                return None;
            }
            Some((
                IpAddr::V4(Ipv4Addr::from(array(&header[12..16]))),
                IpAddr::V4(Ipv4Addr::from(array(&header[16..20]))),
                header[9],
                bytes.get(start..end.min(bytes.len()))?,
            ))
        }
        6 => {
            let header = bytes.get(..IPV6_HEADER)?;
            let end = IPV6_HEADER + usize::from(u16_at(header, 4));
            if whole && end > bytes.len() {
                return None;
            }
            let bytes = &bytes[..end.min(bytes.len())];
            let (mut protocol, mut start) = (header[6], IPV6_HEADER);
            // Hop-by-hop options, routing, destination options.
            while matches!(protocol, 0 | 43 | 60) {
                let extension = bytes.get(start..start + 8)?;
                protocol = extension[0];
                start += usize::from(extension[1]) * 8 + 8;
            }
            Some((
                IpAddr::V6(Ipv6Addr::from(array(&header[8..24]))),
                IpAddr::V6(Ipv6Addr::from(array(&header[24..40]))),
                protocol,
                bytes.get(start..)?,
            ))
        }
        _ => None,
    }
}

/// The two ends of a flow, and what the headers of its packets have in
/// common.
#[derive(Debug, Clone, Copy)]
pub(super) struct Ends {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// The addresses in the sum every checksum covers.
    addresses: u64,
}

/// What a segment to be sent says besides its data.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Header {
    pub sequence: u32,
    pub acknowledged: u32,
    pub flags: u8,
    pub window: u16,
}

impl Ends {
    pub(super) fn new(local: SocketAddr, remote: SocketAddr) -> Self {
        Self {
            local,
            remote,
            addresses: addresses_sum(local.ip(), remote.ip()),
        }
    }

    /// What the network layer's header takes of a packet.
    pub(super) fn network_header(&self) -> usize {
        if self.local.is_ipv4() {
            IPV4_HEADER
        } else {
            IPV6_HEADER
        }
    }

    /// Writes a packet with a TCP segment over `out`, which is as long as the
    /// packet; `data` writes what the segment carries.
    pub(super) fn write_segment(
        &self,
        out: &mut [u8],
        header: Header,
        options: &Written,
        data: impl FnOnce(&mut [u8]),
    ) {
        let segment = self.write_network(out, TCP);
        let size = segment.len();
        segment[0..2].copy_from_slice(&self.local.port().to_be_bytes());
        segment[2..4].copy_from_slice(&self.remote.port().to_be_bytes());
        segment[4..8].copy_from_slice(&header.sequence.to_be_bytes());
        segment[8..12].copy_from_slice(&header.acknowledged.to_be_bytes());
        let start = TCP_HEADER + options.len();
        segment[12] = ((start / 4) as u8) << 4;
        segment[13] = header.flags;
        segment[14..16].copy_from_slice(&header.window.to_be_bytes());
        segment[16..20].fill(0);
        segment[TCP_HEADER..start].copy_from_slice(options.bytes());
        data(&mut segment[start..]);
        let pseudo = self.addresses + protocol_word(TCP) + length_word(size);
        let check = checksum(sum(segment, pseudo));
        segment[16..18].copy_from_slice(&check.to_ne_bytes());
    }

    /// Writes a packet with a UDP datagram over `out`, which is as long as
    /// the packet.
    pub(super) fn write_datagram(&self, out: &mut [u8], payload: &[u8]) {
        let datagram = self.write_network(out, UDP);
        let size = datagram.len();
        datagram[0..2].copy_from_slice(&self.local.port().to_be_bytes());
        datagram[2..4].copy_from_slice(&self.remote.port().to_be_bytes());
        datagram[4..6].copy_from_slice(&(size as u16).to_be_bytes());
        datagram[6..8].fill(0);
        datagram[UDP_HEADER..].copy_from_slice(payload);
        let pseudo = self.addresses + protocol_word(UDP) + length_word(size);
        // Zero would say that there is no checksum.
        let check = match checksum(sum(datagram, pseudo)) {
            0 => u16::MAX,
            check => check,
        };
        datagram[6..8].copy_from_slice(&check.to_ne_bytes());
    }

    /// How long the packet with `payload` bytes in a datagram is.
    pub(super) fn datagram_size(&self, payload: usize) -> usize {
        self.network_header() + UDP_HEADER + payload
    }

    /// Writes the network layer's header at the front of `out` and returns
    /// what follows it.
    fn write_network<'a>(&self, out: &'a mut [u8], protocol: u8) -> &'a mut [u8] {
        let size = out.len();
        match (self.local.ip(), self.remote.ip()) {
            (IpAddr::V4(local), IpAddr::V4(remote)) => {
                let (header, rest) = out.split_at_mut(IPV4_HEADER);
                header[0] = 0x45;
                header[1] = 0;
                header[2..4].copy_from_slice(&(size as u16).to_be_bytes());
                // A packet that may not be cut needs no number of its own.
                header[4..6].fill(0);
                header[6..8].copy_from_slice(&[0x40, 0]);
                header[8] = HOPS;
                header[9] = protocol;
                header[10..12].fill(0);
                header[12..16].copy_from_slice(&local.octets());
                header[16..20].copy_from_slice(&remote.octets());
                let check = checksum(sum(header, 0));
                header[10..12].copy_from_slice(&check.to_ne_bytes());
                rest
            }
            (local, remote) => {
                let (header, rest) = out.split_at_mut(IPV6_HEADER);
                header[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
                header[4..6].copy_from_slice(&(rest.len() as u16).to_be_bytes());
                header[6] = protocol;
                header[7] = HOPS;
                header[8..24].copy_from_slice(&v6(local).octets());
                header[24..40].copy_from_slice(&v6(remote).octets());
                rest
            }
        }
    }
}

/// The options of a segment to be sent.
#[derive(Debug, Clone, Copy)]
pub(super) struct Written {
    bytes: [u8; OPTIONS],
    len: usize,
}

impl Written {
    pub(super) const NONE: Self = Self {
        bytes: [1; OPTIONS],
        len: 0,
    };

    /// What the first segment of a connection says of this end: the largest
    /// segment it takes, and by how much its windows are shifted.
    pub(super) fn opening(largest: u16, shift: u8, clock: u32) -> Self {
        let mut options = Self::NONE;
        options.push(&[2, 4]);
        options.push(&largest.to_be_bytes());
        options.push(&[4, 2, 8, 10]);
        options.push(&clock.to_be_bytes());
        options.push(&[0, 0, 0, 0, 1, 3, 3, shift]);
        options
    }

    /// Whatever a test wants to say.
    #[cfg(test)]
    pub(super) fn raw(bytes: &[u8]) -> Self {
        let mut options = Self::NONE;
        options.push(bytes);
        options
    }

    pub(super) fn clocks(own: u32, theirs: u32) -> Self {
        let mut options = Self::NONE;
        options.push(&[1, 1, 8, 10]);
        options.push(&own.to_be_bytes());
        options.push(&theirs.to_be_bytes());
        options
    }

    /// Adds as many of the `ranges` as there is room for.
    pub(super) fn add_ranges(&mut self, ranges: impl Iterator<Item = (u32, u32)>) {
        let start = self.len;
        for (from, to) in ranges.take((OPTIONS - start).saturating_sub(4) / 8) {
            if self.len == start {
                self.push(&[1, 1, 5, 2]);
            }
            self.push(&from.to_be_bytes());
            self.push(&to.to_be_bytes());
            self.bytes[start + 3] += 8;
        }
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn push(&mut self, bytes: &[u8]) {
        self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }
}

fn v6(address: IpAddr) -> Ipv6Addr {
    match address {
        IpAddr::V4(address) => address.to_ipv6_mapped(),
        IpAddr::V6(address) => address,
    }
}

fn addresses_sum(one: IpAddr, other: IpAddr) -> u64 {
    match (one, other) {
        (IpAddr::V4(one), IpAddr::V4(other)) => sum(&other.octets(), sum(&one.octets(), 0)),
        (one, other) => sum(&v6(other).octets(), sum(&v6(one).octets(), 0)),
    }
}

fn pseudo_sum(source: IpAddr, destination: IpAddr, protocol: u8, size: usize) -> u64 {
    addresses_sum(source, destination) + protocol_word(protocol) + length_word(size)
}

/// The protocol as a word of a checksum.
fn protocol_word(protocol: u8) -> u64 {
    u64::from(u16::from(protocol).to_be())
}

/// A length as the words of a checksum. No packet is longer than one holds.
fn length_word(size: usize) -> u64 {
    u64::from((size as u16).to_be())
}

/// Adds the words of `bytes` to `sum` as they lie in memory: a sum folded
/// with [`checksum`] is written back as it is, whatever the machine's byte
/// order. It overflows after 4 GiB at the earliest.
fn sum(bytes: &[u8], sum: u64) -> u64 {
    // Eight words at a time are what the compiler has vectors for.
    let mut blocks = bytes.chunks_exact(32);
    let mut sums = [0u64; 8];
    for block in &mut blocks {
        for (sum, word) in sums.iter_mut().zip(block.chunks_exact(4)) {
            *sum += u64::from(u32::from_ne_bytes([word[0], word[1], word[2], word[3]]));
        }
    }
    let mut sum = sum + sums.iter().sum::<u64>();
    let mut words = blocks.remainder().chunks_exact(2);
    for word in &mut words {
        sum += u64::from(u16::from_ne_bytes([word[0], word[1]]));
    }
    if let [last] = words.remainder() {
        sum += u64::from(u16::from_ne_bytes([*last, 0]));
    }
    sum
}

/// Folds a sum into the 16 bits a header has for it, in the byte order the
/// sum was made in.
fn checksum(mut sum: u64) -> u16 {
    sum = (sum >> 32) + (sum & 0xffff_ffff);
    sum = (sum >> 32) + (sum & 0xffff_ffff);
    sum = (sum >> 16) + (sum & 0xffff);
    sum = (sum >> 16) + (sum & 0xffff);
    sum = (sum >> 16) + (sum & 0xffff);
    !(sum as u16)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(bytes);
    out
}
