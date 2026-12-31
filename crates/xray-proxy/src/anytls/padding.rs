//! The padding scheme: how the first packets of a session are cut into TLS
//! records and filled. The sizes are what makes the protocol hard to tell, so
//! they follow the protocol document to the byte.

use md5::{Digest, Md5};
use rand::Rng;

use super::frame::{self, CMD_WASTE, HEADER_LEN};

/// The scheme of a client that no server has given another one.
const DEFAULT: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

/// Bounds on a server's scheme: the text one frame carries, the packets it may
/// shape, the pieces of one packet and the bytes those add up to. A session
/// holds its first three packets at once until the carrier takes them.
const MAX_TEXT: usize = u16::MAX as usize;
const MAX_STOP: u32 = 256;
const MAX_SEGMENTS: usize = 64;
const MAX_PACKET: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Segment {
    /// `c`: stop here when the payload is all sent.
    Check,
    /// A record of a size drawn from this range.
    Size { min: u16, max: u16 },
}

#[derive(Debug, PartialEq, Eq)]
pub struct PaddingScheme {
    /// The first packet that is sent as it is.
    stop: u32,
    /// The pieces of each packet below `stop`; none for a packet the scheme
    /// does not name.
    packets: Vec<Vec<Segment>>,
    md5: String,
}

impl Default for PaddingScheme {
    fn default() -> Self {
        Self::parse(DEFAULT.as_bytes()).expect("the default scheme parses")
    }
}

impl PaddingScheme {
    /// A scheme as a server sends it, or `None` where it has no usable
    /// `stop` or goes past a bound. A piece that is no range is left out.
    pub fn parse(text: &[u8]) -> Option<Self> {
        if text.len() > MAX_TEXT {
            return None;
        }
        let lines: Vec<(&str, &str)> = std::str::from_utf8(text)
            .ok()?
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        let value = |key: &str| {
            lines
                .iter()
                .rev()
                .find_map(|(name, value)| (*name == key).then_some(*value))
        };
        let stop: u32 = value("stop")?.parse().ok()?;
        if stop > MAX_STOP {
            return None;
        }
        let mut packets = vec![Vec::new(); stop as usize];
        for (index, segments) in packets.iter_mut().enumerate() {
            let Some(line) = value(&index.to_string()) else {
                continue;
            };
            let mut total = 0;
            for piece in line.split(',') {
                if piece == "c" {
                    segments.push(Segment::Check);
                } else if let Some((min, max)) = range(piece) {
                    total += usize::from(max) + HEADER_LEN;
                    segments.push(Segment::Size { min, max });
                }
                if segments.len() > MAX_SEGMENTS || total > MAX_PACKET {
                    return None;
                }
            }
        }
        let digest = Md5::digest(text);
        let md5 = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        Some(Self { stop, packets, md5 })
    }

    /// What the client's settings name the scheme by.
    pub fn md5(&self) -> &str {
        &self.md5
    }

    /// Whether packet number `packet` is still shaped.
    pub(crate) fn shapes(&self, packet: u32) -> bool {
        packet < self.stop
    }

    /// The zero bytes that follow the password in packet 0.
    pub(crate) fn auth_padding(&self, rng: &mut impl Rng) -> u16 {
        self.packets
            .first()
            .into_iter()
            .flatten()
            .find_map(|segment| match *segment {
                Segment::Size { min, max } => Some(rng.gen_range(min..=max)),
                Segment::Check => None,
            })
            .unwrap_or(0)
    }

    /// Appends packet number `packet`, whose frames are `payload`, to `out`,
    /// and marks in `ends` where each of its records ends: each is to be
    /// written by itself.
    pub(crate) fn shape(
        &self,
        packet: u32,
        payload: &[u8],
        rng: &mut impl Rng,
        out: &mut Vec<u8>,
        ends: &mut std::collections::VecDeque<usize>,
    ) {
        let mut rest = payload;
        let segments = self.packets.get(packet as usize);
        for segment in segments.into_iter().flatten() {
            let size = match *segment {
                Segment::Check if rest.is_empty() => break,
                Segment::Check => continue,
                Segment::Size { min, max } => rng.gen_range(min..=max),
            };
            let length = usize::from(size);
            if rest.len() > length {
                out.extend_from_slice(&rest[..length]);
                rest = &rest[length..];
            } else if !rest.is_empty() {
                out.extend_from_slice(rest);
                // Filled up to the size by a frame the server drops, when
                // there is room for its head and a byte more.
                let room = length - rest.len();
                if room > HEADER_LEN {
                    waste(out, room - HEADER_LEN);
                }
                rest = &[];
            } else {
                waste(out, length);
            }
            ends.push_back(out.len());
        }
        if !rest.is_empty() {
            out.extend_from_slice(rest);
            ends.push_back(out.len());
        }
    }
}

fn waste(out: &mut Vec<u8>, length: usize) {
    out.extend_from_slice(&frame::header(CMD_WASTE, 0, length as u16));
    out.resize(out.len() + length, 0);
}

fn range(piece: &str) -> Option<(u16, u16)> {
    let (first, second) = piece.split_once('-')?;
    let (first, second) = (first.parse::<u16>().ok()?, second.parse::<u16>().ok()?);
    let (min, max) = (first.min(second), first.max(second));
    (min > 0).then_some((min, max))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};
    use std::collections::VecDeque;

    fn records(scheme: &PaddingScheme, packet: u32, payload: &[u8], seed: u64) -> Vec<Vec<u8>> {
        let (mut out, mut ends) = (Vec::new(), VecDeque::new());
        let mut rng = StdRng::seed_from_u64(seed);
        scheme.shape(packet, payload, &mut rng, &mut out, &mut ends);
        let mut start = 0;
        let records = ends
            .into_iter()
            .map(|end| {
                let record = out[start..end].to_vec();
                start = end;
                record
            })
            .collect();
        assert_eq!(start, out.len(), "every byte belongs to a record");
        records
    }

    fn lengths(records: &[Vec<u8>]) -> Vec<usize> {
        records.iter().map(Vec::len).collect()
    }

    /// The payload that the server reads out of `records`, waste frames
    /// (which only ever follow it) checked and dropped.
    fn payload_of(records: &[Vec<u8>], length: usize) -> Vec<u8> {
        let wire = records.concat();
        let mut padding = &wire[length.min(wire.len())..];
        while !padding.is_empty() {
            assert_eq!(padding[0], CMD_WASTE);
            assert_eq!(&padding[1..5], &[0; 4]);
            let size = usize::from(u16::from_be_bytes([padding[5], padding[6]]));
            assert!(padding[7..7 + size].iter().all(|&byte| byte == 0));
            padding = &padding[7 + size..];
        }
        wire[..length].to_vec()
    }

    fn payload(length: usize) -> Vec<u8> {
        (0..length).map(|index| (index % 250) as u8 + 1).collect()
    }

    #[test]
    fn the_default_scheme_is_the_documents() {
        let scheme = PaddingScheme::default();
        assert_eq!(scheme.md5(), "75cff2ad89aadf5e257059ee571ebe11");
        assert_eq!(scheme.stop, 8);
        assert_eq!(scheme.auth_padding(&mut StdRng::seed_from_u64(1)), 30);
        assert_eq!(scheme.packets[2].len(), 9);
        assert_eq!(
            scheme.packets[3],
            vec![
                Segment::Size { min: 9, max: 9 },
                Segment::Size {
                    min: 500,
                    max: 1000
                }
            ]
        );
        assert!(scheme.shapes(7) && !scheme.shapes(8));
    }

    #[test]
    fn a_short_packet_is_filled_to_its_size() {
        let scheme = PaddingScheme::parse(b"stop=2\n1=200-200").unwrap();
        let data = payload(50);
        let sent = records(&scheme, 1, &data, 1);
        assert_eq!(lengths(&sent), [200]);
        assert_eq!(payload_of(&sent, 50), data);
    }

    #[test]
    fn a_gap_too_small_for_a_frame_stays_unfilled() {
        let scheme = PaddingScheme::parse(b"stop=2\n1=200-200").unwrap();
        for (length, record) in [(193, 193), (192, 200), (200, 200)] {
            let sent = records(&scheme, 1, &payload(length), 1);
            assert_eq!(lengths(&sent), [record], "payload of {length}");
        }
    }

    #[test]
    fn a_long_packet_is_split_and_its_rest_goes_as_it_is() {
        let scheme = PaddingScheme::parse(b"stop=2\n1=100-100,300-300").unwrap();
        let data = payload(1000);
        let sent = records(&scheme, 1, &data, 1);
        assert_eq!(lengths(&sent), [100, 300, 600]);
        assert_eq!(sent.concat(), data);
    }

    #[test]
    fn a_check_mark_ends_a_packet_whose_payload_is_sent() {
        let scheme = PaddingScheme::parse(b"stop=2\n1=400-400,c,500-500,c,600-600").unwrap();
        let sent = records(&scheme, 1, &payload(20), 1);
        assert_eq!(lengths(&sent), [400]);
        // The second range is padding alone: its data is the size itself.
        let scheme = PaddingScheme::parse(b"stop=2\n1=400-400,500-500,c,600-600").unwrap();
        let sent = records(&scheme, 1, &payload(20), 1);
        assert_eq!(lengths(&sent), [400, 507]);
        assert_eq!(payload_of(&sent, 20), payload(20));
        // A check mark with payload left is passed over.
        let sent = records(&scheme, 1, &payload(950), 1);
        assert_eq!(lengths(&sent), [400, 500, 50 + 7 + 543]);
    }

    #[test]
    fn a_packet_the_scheme_does_not_name_or_past_stop_goes_as_it_is() {
        let scheme = PaddingScheme::parse(b"stop=3\n2=50-50").unwrap();
        for packet in [1, 3, 100] {
            let sent = records(&scheme, packet, &payload(10), 1);
            assert_eq!(lengths(&sent), [10], "packet {packet}");
        }
    }

    #[test]
    fn sizes_are_drawn_from_their_ranges() {
        let scheme = PaddingScheme::default();
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..500 {
            let sent = records(&scheme, 1, &payload(60), seed);
            assert!(sent.len() == 1 && (100..=400).contains(&sent[0].len()));
            seen.insert(sent[0].len());
            let sent = records(&scheme, 3, &payload(100), seed);
            assert_eq!(sent[0].len(), 9);
            assert!((500..=1000).contains(&sent[1].len()), "{}", sent[1].len());
        }
        assert!(seen.len() > 100, "{} sizes", seen.len());
        // The same source draws the same sizes.
        assert_eq!(
            records(&scheme, 2, &payload(3000), 7),
            records(&scheme, 2, &payload(3000), 7)
        );
    }

    #[test]
    fn a_hostile_scheme_is_refused_or_cut() {
        let many = format!("stop=1\n0={}", "1-1,".repeat(65));
        let large = "stop=1\n0=40000-40000,40000-40000";
        let long = vec![b'a'; MAX_TEXT + 1];
        for text in [
            &b""[..],
            b"stop",
            b"stop=",
            b"stop=-1",
            b"stop=257",
            b"stop=4294967296",
            b"0=30-30",
            b"\xff\xfe",
            many.as_bytes(),
            large.as_bytes(),
            &long,
        ] {
            assert!(
                PaddingScheme::parse(text).is_none(),
                "{:?}",
                &text[..text.len().min(20)]
            );
        }
        let scheme =
            PaddingScheme::parse(b"stop=2\n1=0-5,7,9-x,70000-70001,,c,300-200\nnoise").unwrap();
        assert_eq!(
            scheme.packets[1],
            vec![Segment::Check, Segment::Size { min: 200, max: 300 }]
        );
        // A range that draws nothing leaves the packet as it is.
        let empty = PaddingScheme::parse(b"stop=2\n0=c\n1=x").unwrap();
        assert_eq!(empty.auth_padding(&mut StdRng::seed_from_u64(1)), 0);
        assert_eq!(lengths(&records(&empty, 1, &payload(5), 1)), [5]);
    }
}
