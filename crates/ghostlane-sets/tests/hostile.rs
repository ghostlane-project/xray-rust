//! Files made to hurt: lengths that lie, tries that are no trees, bombs, cut
//! files and lines without end.

mod common;

use std::io::{self, Read};

use common::*;
use ghostlane_sets::{Behavior, Format, Room, Set, SetError, Writer};

const DOMAIN_MRS: &[u8] = include_bytes!("fixtures/domain.mrs");
const IP_MRS: &[u8] = include_bytes!("fixtures/ip.mrs");

fn zip(bytes: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(bytes, 3).unwrap()
}

/// An mrs of `behavior` up to its version byte, with `rest` after it.
fn mrs(behavior: u8, rest: &[u8]) -> Vec<u8> {
    let mut file = b"MRS\x01".to_vec();
    file.push(behavior);
    file.extend(1_i64.to_be_bytes());
    file.extend(0_i64.to_be_bytes());
    file.push(1);
    file.extend_from_slice(rest);
    zip(&file)
}

/// A domain set of these leaves, bitmap and labels.
fn trie(leaves: &[u64], bitmap: &[u64], labels: &[u8]) -> Vec<u8> {
    let mut rest = Vec::new();
    for words in [leaves, bitmap] {
        rest.extend((words.len() as i64).to_be_bytes());
        words.iter().for_each(|w| rest.extend(w.to_be_bytes()));
    }
    rest.extend((labels.len() as i64).to_be_bytes());
    rest.extend_from_slice(labels);
    mrs(0, &rest)
}

fn read(behavior: Behavior, file: &[u8]) -> Result<Dat, SetError> {
    let (result, bytes) = convert_with(AMPLE, behavior, Format::Mrs, file);
    if result.is_err() {
        assert!(bytes.is_empty(), "nothing of a failed set is written");
    }
    result.map(|_| decode(&bytes))
}

#[test]
fn a_length_of_2_to_the_62_allocates_nothing_and_fails() {
    let huge = (1_i64 << 62).to_be_bytes();
    let one = [1_i64.to_be_bytes(), 0_u64.to_be_bytes()].concat();
    // Leaves, bitmap, labels.
    assert!(read(Behavior::Domain, &mrs(0, &huge)).is_err());
    assert!(read(Behavior::Domain, &mrs(0, &[&one[..], &huge].concat())).is_err());
    assert!(read(Behavior::Domain, &mrs(0, &[&one[..], &one, &huge].concat())).is_err());
    assert!(read(Behavior::IpCidr, &mrs(1, &huge)).is_err());
    let negative = (-1_i64).to_be_bytes();
    assert!(read(Behavior::Domain, &mrs(0, &negative)).is_err());
    for extra in [huge, negative] {
        let mut file = b"MRS\x01\x00".to_vec();
        file.extend(1_i64.to_be_bytes());
        file.extend(extra);
        assert!(read(Behavior::Domain, &zip(&file)).is_err());
    }
}

#[test]
fn a_bitmap_that_is_no_tree_is_refused() {
    // One node `a` under the root is `0 1 1`, from the lowest bit.
    let good = read(Behavior::Domain, &trie(&[0b10], &[0b110], b"a")).unwrap();
    assert_eq!(good.names["SET"], [rec(FULL, "a")]);
    for bitmap in [
        // The root has no child, and the node's child is the node itself.
        0b101_u64, // No end: only children.
        0,         // No child for the label.
        0b11,      // Two ends and one node too many.
        0b111,
    ] {
        let result = read(Behavior::Domain, &trie(&[0b10], &[bitmap], b"a"));
        assert!(
            matches!(result, Err(SetError::Mrs("trie"))),
            "{bitmap:b}: {result:?}"
        );
    }
    // A bitmap shorter than the labels ask for.
    assert!(read(Behavior::Domain, &trie(&[0], &[0], &[b'a'; 100])).is_err());
}

#[test]
fn a_chain_far_deeper_than_a_name_is_left_without_recursion() {
    // `n` labels in one line: each node has one child, `0 1`.
    let n = 300_000;
    let mut bitmap = vec![0_u64; (2 * n + 1) / 64 + 1];
    for node in 0..n {
        let one = 2 * node + 1;
        bitmap[one / 64] |= 1 << (one % 64);
    }
    bitmap[(2 * n) / 64] |= 1 << ((2 * n) % 64);
    let leaves = vec![u64::MAX; n / 64 + 1];
    let (result, bytes) = convert_with(
        AMPLE,
        Behavior::Domain,
        Format::Mrs,
        &trie(&leaves, &bitmap, &vec![b'a'; n]),
    );
    let report = result.unwrap();
    assert_eq!(report.names, 253);
    assert!(report.skipped >= 1);
    assert!(decode(&bytes).names["SET"].iter().all(|r| r.1.len() <= 253));
}

#[test]
fn a_bomb_stops_at_the_room() {
    let bomb = zip(&vec![0; 32 << 20]);
    assert!(bomb.len() < 64 * 1024);
    let small = Room {
        unpacked: 1 << 20,
        ..AMPLE
    };
    // As a set of names the zeros are skipped lines of a text, and in an mrs a
    // tail after its end.
    let tail = {
        let mut file = zstd::stream::decode_all(DOMAIN_MRS).unwrap();
        file.resize(8 << 20, 0);
        zip(&file)
    };
    let (result, bytes) = convert_with(small, Behavior::Domain, Format::Mrs, &tail);
    assert!(matches!(result, Err(SetError::Room("unpacked"))));
    assert!(bytes.is_empty());
    assert!(read(Behavior::Domain, &bomb).is_err());
    // A window of 128 MB is more than is ever given to the decoder.
    let mut wide = zstd::stream::Encoder::new(Vec::new(), 1).unwrap();
    wide.window_log(27).unwrap();
    io::copy(&mut io::repeat(0).take(64 << 20), &mut wide).unwrap();
    let wide = wide.finish().unwrap();
    assert!(matches!(
        read(Behavior::Domain, &wide),
        Err(SetError::Read(_))
    ));
}

#[test]
fn a_file_cut_at_any_byte_is_refused() {
    for (behavior, file) in [(Behavior::Domain, DOMAIN_MRS), (Behavior::IpCidr, IP_MRS)] {
        read(behavior, file).unwrap();
        for end in 0..file.len() {
            assert!(read(behavior, &file[..end]).is_err(), "cut at {end}");
        }
    }
}

#[test]
fn a_byte_changed_anywhere_never_panics() {
    for (behavior, file) in [(Behavior::Domain, DOMAIN_MRS), (Behavior::IpCidr, IP_MRS)] {
        let plain = zstd::stream::decode_all(file).unwrap();
        for at in 0..plain.len() {
            for value in [0, 1, b'.', b'+', b'*', 0x7f, 0x80, 0xff] {
                let mut changed = plain.clone();
                changed[at] = value;
                let _ = read(behavior, &zip(&changed));
            }
            let _ = read(behavior, &zip(&plain[..at]));
        }
    }
}

#[test]
fn the_wrong_behavior_or_form_is_refused() {
    assert!(matches!(
        read(Behavior::IpCidr, DOMAIN_MRS),
        Err(SetError::Mrs("behavior"))
    ));
    assert!(matches!(
        read(Behavior::Classical, DOMAIN_MRS),
        Err(SetError::Unsupported)
    ));
    assert!(read(Behavior::Domain, b"payload:\n").is_err());
}

/// A source without end that counts what was taken of it.
struct Endless<'a> {
    taken: &'a mut u64,
}

impl Read for Endless<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        assert!(*self.taken < 100 << 20, "the line was read whole");
        buffer.fill(b'a');
        *self.taken += buffer.len() as u64;
        Ok(buffer.len())
    }
}

#[test]
fn a_line_of_100_mb_is_refused_early() {
    for format in [Format::Text, Format::Yaml] {
        let mut taken = 0;
        let mut writer = Writer::new(Vec::new(), AMPLE, AMPLE);
        let set = Set {
            code: "set",
            behavior: Behavior::Domain,
            format,
        };
        let result = writer.add(&set, Endless { taken: &mut taken });
        assert!(matches!(result, Err(SetError::Line)), "{result:?}");
        assert!(taken < 2 << 20, "{taken}");
    }
}

#[test]
fn ranges_that_are_none_are_skipped() {
    let v4 = |a: [u8; 4]| 0xffff_0000_0000_u128 | u128::from(u32::from_be_bytes(a));
    let pairs: [(u128, u128); 5] = [
        (v4([192, 0, 2, 9]), v4([192, 0, 2, 1])),
        (v4([192, 0, 2, 1]), 1 << 100),
        (v4([192, 0, 2, 1]), v4([192, 0, 2, 4])),
        // Every address there is.
        (0, u128::MAX),
        // IPv6 that runs across the mapped space.
        (0xfffe_ffff_ffff, 0x1_0000_0000_0000),
    ];
    let mut rest = (pairs.len() as i64).to_be_bytes().to_vec();
    for (from, to) in pairs {
        rest.extend(from.to_be_bytes());
        rest.extend(to.to_be_bytes());
    }
    let (result, bytes) = convert_with(AMPLE, Behavior::IpCidr, Format::Mrs, &mrs(1, &rest));
    assert_eq!(result.unwrap().skipped, 3);
    assert_eq!(
        decode(&bytes).ranges["SET-IP"],
        [
            "192.0.2.1/32",
            "192.0.2.2/31",
            "192.0.2.4/32",
            "::/0",
            "::fffe:ffff:ffff/128",
            "::1:0:0:0/128",
        ]
    );
}

#[test]
fn a_small_trie_of_long_names_stops_at_what_the_engine_reads() {
    // A chain of 250 labels and then very many leaves under its end: each leaf
    // is a name of 251 bytes made from one byte of the file.
    let (chain, leaves) = (250_usize, 600_000_usize);
    let nodes = 1 + chain + leaves;
    let mut bitmap = vec![0_u64; (2 * nodes) / 64 + 1];
    let mut position = 0;
    for node in 0..nodes {
        position += match node {
            n if n < chain => 1,
            n if n == chain => leaves,
            _ => 0,
        };
        bitmap[position / 64] |= 1 << (position % 64);
        position += 1;
    }
    let mut marks = vec![u64::MAX; nodes / 64 + 1];
    marks[..=chain / 64].fill(0);
    let file = trie(&marks, &bitmap, &vec![b'a'; chain + leaves]);
    let result = read(Behavior::Domain, &file);
    assert!(
        matches!(result, Err(SetError::Room("file"))),
        "{:?}",
        result.map(|_| ())
    );
}
