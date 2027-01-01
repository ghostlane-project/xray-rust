//! The packets as others have them: smoltcp reads what is written here and
//! the other way round, and a packet that is damaged, cut, or made up by
//! somebody who means harm is none.

use super::super::packet::{Undelivered, PSH, RANGES};
use super::*;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpAddress, Ipv4Packet, Ipv6Packet, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    TcpTimestampRepr, UdpPacket,
};

/// The ends of a flow, over IPv4 and over IPv6.
fn both() -> [Ends; 2] {
    [
        ("10.44.0.2:40000", "198.51.100.7:443"),
        ("[2001:db8::2]:40000", "[2001:db8::7]:443"),
    ]
    .map(|(near, far)| Ends::new(near.parse().unwrap(), far.parse().unwrap()))
}

/// The same flow as its other end has it.
fn turned(ends: &Ends) -> Ends {
    Ends::new(ends.remote, ends.local)
}

const HEADER: Header = Header {
    sequence: 0xfedc_ba98,
    acknowledged: 0x0123_4567,
    flags: ACK | PSH,
    window: 0x89ab,
};

fn tcp(ends: &Ends, options: &Written, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xaa; ends.network_header() + TCP_HEADER + options.len() + data.len()];
    ends.write_segment(&mut bytes, HEADER, options, |out| out.copy_from_slice(data));
    bytes
}

fn udp(ends: &Ends, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xaa; ends.datagram_size(payload.len())];
    ends.write_datagram(&mut bytes, payload);
    bytes
}

/// The addresses and the payload of a packet, as smoltcp reads them.
fn network(bytes: &[u8]) -> (IpAddress, IpAddress, &[u8]) {
    if bytes[0] >> 4 == 4 {
        let packet = Ipv4Packet::new_checked(bytes).unwrap();
        assert!(packet.verify_checksum() && packet.dont_frag());
        assert_eq!(usize::from(packet.total_len()), bytes.len());
        (
            packet.src_addr().into(),
            packet.dst_addr().into(),
            &bytes[usize::from(packet.header_len())..],
        )
    } else {
        let packet = Ipv6Packet::new_checked(bytes).unwrap();
        assert_eq!(packet.total_len(), bytes.len());
        (
            packet.src_addr().into(),
            packet.dst_addr().into(),
            &bytes[packet.header_len()..],
        )
    }
}

/// The checksum of RFC 1071, a word at a time.
fn rfc1071(parts: &[&[u8]]) -> [u8; 2] {
    let mut sum = 0u32;
    for part in parts {
        for word in part.chunks(2) {
            sum += u32::from(word[0]) << 8 | u32::from(*word.get(1).unwrap_or(&0));
        }
    }
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    (!(sum as u16)).to_be_bytes()
}

/// An ICMP message to this end about `packet`.
fn icmp(ends: &Ends, kind: u8, code: u8, rest: u32, packet: &[u8]) -> Vec<u8> {
    let v4 = ends.local.is_ipv4();
    let mut message = vec![kind, code, 0, 0];
    message.extend(rest.to_be_bytes());
    message.extend(packet);
    let size = message.len();
    let mut bytes = if v4 {
        let mut header = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0, 203, 0, 113, 1];
        header[2..4].copy_from_slice(&(20 + size as u16).to_be_bytes());
        header.extend(match ends.local.ip() {
            std::net::IpAddr::V4(local) => local.octets(),
            std::net::IpAddr::V6(_) => unreachable!(),
        });
        let check = rfc1071(&[&header]);
        header[10..12].copy_from_slice(&check);
        let check = rfc1071(&[&message]);
        message[2..4].copy_from_slice(&check);
        header
    } else {
        let mut header = vec![0x60, 0, 0, 0, 0, 0, 58, 64];
        header[4..6].copy_from_slice(&(size as u16).to_be_bytes());
        header.extend(
            "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        header.extend(match ends.local.ip() {
            std::net::IpAddr::V6(local) => local.octets(),
            std::net::IpAddr::V4(_) => unreachable!(),
        });
        let pseudo = [&(size as u32).to_be_bytes()[..], &[0, 0, 0, 58]].concat();
        let check = rfc1071(&[&header[8..40], &pseudo, &message]);
        message[2..4].copy_from_slice(&check);
        header
    };
    bytes.append(&mut message);
    bytes
}

fn told(bytes: &[u8]) -> Option<String> {
    packet::read(bytes).map(|packet| format!("{packet:?}"))
}

#[test]
fn others_read_what_is_written() {
    let stream = Stream::new();
    let mut options = Written::clocks(7, 9);
    options.add_ranges([(100, 200), (300, 400)].into_iter());
    for ends in both() {
        for size in (0..140).chain([535, 1159, 1368]) {
            let data = stream.at(size as u64, size);
            let bytes = tcp(&ends, &options, data);
            let (source, destination, payload) = network(&bytes);
            assert_eq!(IpAddress::from(ends.local.ip()), source);
            assert_eq!(IpAddress::from(ends.remote.ip()), destination);
            let segment = TcpPacket::new_checked(payload).unwrap();
            assert!(segment.verify_checksum(&source, &destination), "{size}");
            assert_eq!((segment.src_port(), segment.dst_port()), (40000, 443));
            assert_eq!(segment.seq_number(), TcpSeqNumber(HEADER.sequence as i32));
            assert_eq!(
                segment.ack_number(),
                TcpSeqNumber(HEADER.acknowledged as i32)
            );
            assert!(segment.ack() && segment.psh() && !segment.fin() && !segment.syn());
            assert_eq!((segment.window_len(), segment.urgent_at()), (0x89ab, 0));
            assert_eq!(segment.payload(), data);
            let caps = ChecksumCapabilities::default();
            let read = TcpRepr::parse(&segment, &source, &destination, &caps).unwrap();
            assert_eq!(read.timestamp, Some(TcpTimestampRepr::new(7, 9)));
            assert_eq!(read.sack_ranges, [Some((100, 200)), Some((300, 400)), None]);

            let bytes = udp(&ends, data);
            let (source, destination, payload) = network(&bytes);
            let datagram = UdpPacket::new_checked(payload).unwrap();
            assert!(datagram.verify_checksum(&source, &destination), "{size}");
            assert_eq!((datagram.src_port(), datagram.dst_port()), (40000, 443));
            assert_eq!(datagram.payload(), data);
        }
        // Some of these have a sum that is written as zero would be.
        for word in 0..=u16::MAX {
            let bytes = udp(&ends, &word.to_be_bytes());
            let (source, destination, payload) = network(&bytes);
            let datagram = UdpPacket::new_unchecked(payload);
            assert_ne!(datagram.checksum(), 0, "it would say that there is none");
            assert!(datagram.verify_checksum(&source, &destination), "{word}");
        }
    }
}

#[test]
fn what_others_write_is_read() {
    let stream = Stream::new();
    for ends in both() {
        let there = turned(&ends);
        let (source, destination) = (ends.remote.ip().into(), ends.local.ip().into());
        for size in 0..100 {
            let data = stream.at(3, size);
            let repr = TcpRepr {
                src_port: 443,
                dst_port: 40000,
                control: TcpControl::Psh,
                seq_number: TcpSeqNumber(-5),
                ack_number: Some(TcpSeqNumber(77)),
                window_len: 513,
                window_scale: None,
                max_seg_size: None,
                sack_permitted: false,
                sack_ranges: [Some((1, 2)), Some((u32::MAX, 4)), None],
                timestamp: Some(TcpTimestampRepr::new(u32::MAX, 1)),
                payload: data,
            };
            let mut inner = vec![0; repr.buffer_len()];
            repr.emit(
                &mut TcpPacket::new_unchecked(&mut inner),
                &source,
                &destination,
                &ChecksumCapabilities::default(),
            );
            // The network layer's header, with smoltcp's segment behind it.
            let mut bytes = tcp(&there, &Written::NONE, &vec![0; inner.len() - TCP_HEADER]);
            let start = there.network_header();
            bytes[start..].copy_from_slice(&inner);
            let packet = packet::read(&bytes).unwrap();
            assert_eq!((packet.local, packet.remote), (ends.local, ends.remote));
            let segment = segment(&packet).unwrap();
            assert_eq!((segment.sequence, segment.acknowledged), (u32::MAX - 4, 77));
            assert_eq!((segment.flags, segment.window), (ACK | PSH, 513));
            assert_eq!(segment.options.clocks, Some((u32::MAX, 1)));
            assert_eq!(segment.options.ranges(), [(1, 2), (u32::MAX, 4)]);
            assert_eq!(segment.data, data);

            let bytes = udp(&there, data);
            let packet = packet::read(&bytes).unwrap();
            assert_eq!((packet.local, packet.remote), (ends.local, ends.remote));
            assert!(matches!(packet.content, Content::Datagram(read) if read == data));
        }
    }
}

/// Whatever single bit is turned over, the packet is none, but for the bits
/// of an IPv6 header that no sum covers and that say nothing here.
#[test]
fn a_damaged_packet_is_none() {
    for ends in both() {
        let there = turned(&ends);
        for bytes in [
            tcp(&there, &Written::clocks(7, 9), b"what was sent"),
            udp(&there, b"what was sent"),
        ] {
            let whole = told(&bytes).unwrap();
            for bit in 0..8 * bytes.len() {
                let mut damaged = bytes.clone();
                damaged[bit / 8] ^= 1 << (bit % 8);
                let free = ends.local.is_ipv6()
                    && (bit < 4 || (8..32).contains(&bit) || (56..64).contains(&bit));
                assert_eq!(told(&damaged), free.then(|| whole.clone()), "bit {bit}");
            }
        }
    }
}

#[test]
fn a_cut_packet_is_none_and_what_follows_one_does_not_count() {
    for ends in both() {
        let there = turned(&ends);
        for bytes in [
            tcp(&there, &Written::clocks(7, 9), b"what was sent"),
            udp(&there, b"what was sent"),
            icmp(
                &ends,
                if ends.local.is_ipv4() { 3 } else { 1 },
                1,
                0,
                &tcp(&ends, &Written::NONE, b"?"),
            ),
        ] {
            for size in 0..bytes.len() {
                assert_eq!(told(&bytes[..size]), None, "{size}");
            }
            let mut longer = bytes.clone();
            longer.extend([0xff; 9]);
            assert_eq!(told(&longer), told(&bytes));
            assert!(told(&bytes).is_some());
        }
    }
}

#[test]
fn a_piece_of_a_packet_is_none() {
    let there = turned(&both()[0]);
    for (more, offset) in [
        (false, 0),
        (true, 0),
        (false, 8),
        (true, 1480),
        (false, 65528),
    ] {
        let mut bytes = tcp(&there, &Written::NONE, b"a piece");
        let mut packet = Ipv4Packet::new_unchecked(&mut bytes);
        packet.set_more_frags(more);
        packet.set_frag_offset(offset);
        packet.fill_checksum();
        assert_eq!(told(&bytes).is_some(), !more && offset == 0);
    }
}

/// An IPv6 packet with `extensions` before what it carries.
fn extended(packet: &[u8], first: u8, extensions: &[u8]) -> Vec<u8> {
    let mut bytes = packet[..40].to_vec();
    bytes[6] = first;
    let size = (packet.len() - 40 + extensions.len()) as u16;
    bytes[4..6].copy_from_slice(&size.to_be_bytes());
    bytes.extend(extensions);
    bytes.extend(&packet[40..]);
    bytes
}

#[test]
fn headers_that_stand_between_are_passed_over() {
    let there = turned(&both()[1]);
    let plain = tcp(&there, &Written::clocks(1, 2), b"behind them");
    // Hop-by-hop options and, twice as long, options for the destination.
    let mut extensions = vec![60, 0, 1, 4, 0, 0, 0, 0];
    extensions.extend([6, 1, 1, 12]);
    extensions.resize(24, 0);
    assert_eq!(told(&extended(&plain, 0, &extensions)), told(&plain));
    // One that is longer than the packet, and more than anybody needs.
    assert_eq!(
        told(&extended(&plain, 0, &[6, 255, 0, 0, 0, 0, 0, 0])),
        None
    );
    assert_eq!(
        told(&extended(
            &plain,
            60,
            &[60, 0, 1, 4, 0, 0, 0, 0].repeat(8000)
        )),
        None
    );
    // A piece of a packet.
    assert_eq!(told(&extended(&plain, 44, &[6, 0, 0, 1, 0, 0, 0, 9])), None);
}

#[test]
fn what_was_not_delivered_is_read_from_the_message_about_it() {
    for ends in both() {
        let sent = tcp(&ends, &Written::clocks(1, 2), b"too much for the way");
        let v4 = ends.local.is_ipv4();
        // Kind, code, the way's size, and what that comes to.
        let cases: &[(u8, u8, u32, Option<Option<u32>>)] = if v4 {
            &[
                (3, 4, 1300, Some(Some(1300))),
                (3, 4, 0, Some(Some(576))),
                (3, 1, 0, Some(None)),
                (3, 13, 0, Some(None)),
                (11, 0, 0, None),
                (8, 0, 0, None),
                (0, 0, 0, None),
            ]
        } else {
            &[
                (2, 0, 1290, Some(Some(1290))),
                (2, 0, 100, Some(Some(1280))),
                (1, 0, 0, Some(None)),
                (1, 4, 0, Some(None)),
                (3, 0, 0, None),
                (128, 0, 0, None),
                (135, 0, 0, None),
            ]
        };
        for &(kind, code, rest, expected) in cases {
            for size in [ends.network_header() + 8, sent.len()] {
                let bytes = icmp(&ends, kind, code, rest, &sent[..size]);
                let packet = packet::read(&bytes);
                let Some(largest) = expected else {
                    assert!(packet.is_none(), "{kind} {code}");
                    continue;
                };
                let packet = packet.unwrap();
                assert_eq!((packet.local, packet.remote), (ends.local, ends.remote));
                let expected = Undelivered {
                    sequence: HEADER.sequence,
                    largest,
                };
                assert!(matches!(packet.content, Content::Undelivered(it) if it == expected));
            }
            // Not enough to know which segment it was, and not a segment.
            let short = &sent[..ends.network_header() + 7];
            assert!(told(&icmp(&ends, kind, code, rest, short)).is_none());
            let datagram = udp(&ends, b"a question");
            assert!(told(&icmp(&ends, kind, code, rest, &datagram)).is_none());
            // The message itself is damaged.
            let mut bytes = icmp(&ends, kind, code, rest, &sent);
            *bytes.last_mut().unwrap() ^= 1;
            assert!(told(&bytes).is_none());
        }
        // A message of the other family's protocol.
        let mut bytes = icmp(&ends, 3, 1, 0, &sent);
        bytes[if v4 { 9 } else { 6 }] = if v4 { 58 } else { 1 };
        if v4 {
            Ipv4Packet::new_unchecked(&mut bytes).fill_checksum();
        }
        assert!(told(&bytes).is_none());
    }
}

#[test]
fn made_up_options_say_no_more_than_there_is_room_for() {
    let mut numbers = Numbers(0x0b71);
    let there = turned(&both()[0]);
    let mut most = 0;
    for _ in 0..60_000 {
        let size = 4 * (numbers.next() % 11) as usize;
        // Kinds and sizes that mean something, among others.
        let options: Vec<u8> = (0..size)
            .map(|_| match numbers.next() % 3 {
                0 => (numbers.next() % 9) as u8,
                1 => [2, 3, 4, 10, 18, 26, 34, 40][(numbers.next() % 8) as usize],
                _ => numbers.next() as u8,
            })
            .collect();
        let bytes = tcp(&there, &Written::raw(&options), b"data");
        let packet = packet::read(&bytes).unwrap();
        let segment = segment(&packet).unwrap();
        assert_eq!(segment.data, b"data");
        most = most.max(segment.options.ranges().len());
    }
    assert_eq!(most, RANGES);
}

#[test]
fn made_up_packets_are_none_or_whole() {
    let mut numbers = Numbers(0xf0e5);
    let patterns: Vec<Vec<u8>> = both()
        .iter()
        .flat_map(|ends| {
            let there = turned(ends);
            let sent = tcp(ends, &Written::NONE, b"sent");
            [
                tcp(&there, &Written::clocks(7, 9), b"some data"),
                udp(&there, b"some data"),
                icmp(ends, 3, 4, 1300, &sent),
                icmp(ends, 2, 0, 1300, &sent),
            ]
        })
        .collect();
    for _ in 0..200_000 {
        let mut bytes = patterns[(numbers.next() % patterns.len() as u64) as usize].clone();
        for _ in 0..1 + numbers.next() % 4 {
            let at = (numbers.next() % bytes.len() as u64) as usize;
            bytes[at] = numbers.next() as u8;
        }
        if numbers.once_in(4) {
            let size = (numbers.next() % 80) as usize;
            bytes.resize(size, numbers.next() as u8);
        }
        // A sum that is right again lets more of it through.
        if bytes.len() >= 20 && bytes[0] == 0x45 {
            Ipv4Packet::new_unchecked(&mut bytes).fill_checksum();
        }
        if let Some(packet) = packet::read(&bytes) {
            let size = match packet.content {
                Content::Segment(segment) => segment.data.len() + TCP_HEADER,
                Content::Datagram(data) => data.len() + 8,
                Content::Undelivered(_) => 8,
            };
            assert!(size <= bytes.len());
        }
    }
}
