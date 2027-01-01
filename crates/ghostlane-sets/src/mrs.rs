//! mihomo's binary sets: one zstd stream holding a succinct trie of reversed
//! names, or a list of address ranges.
//!
//! Every length in it is a stranger's word. Nothing is allocated by one: what
//! is kept grows as its bytes arrive, and all of them are within
//! [`crate::Room::unpacked`].

use std::io::{self, BufReader, Read};

use crate::{
    dat::Entries,
    domain::{self, MAX_NAME},
    ip,
    lines::Bounded,
    SetError,
};

/// mihomo's converter writes windows of 8 MB at most.
const WINDOW_LOG_MAX: u32 = 24;
const STEP: usize = 64 * 1024;

type Stream<R> = Bounded<zstd::stream::read::Decoder<'static, BufReader<Bounded<R>>>>;

/// Reads a whole mrs file of `behavior` through `body`, which gets the stream
/// after its header.
fn open<R: Read>(
    source: R,
    behavior: u8,
    entries: &mut Entries,
    body: impl FnOnce(&mut Stream<R>, &mut Entries) -> Result<(), SetError>,
) -> Result<(), SetError> {
    let room = entries.room.unpacked;
    // The compressed form of a set within the room is little more at worst.
    let mut decoder =
        zstd::stream::read::Decoder::new(Bounded::new(source, room.saturating_add(STEP as u64)))?;
    decoder.window_log_max(WINDOW_LOG_MAX)?;
    let mut stream = Bounded::new(decoder, room);
    let result = (|| {
        if array::<4>(&mut stream)? != *b"MRS\x01" {
            return Err(SetError::Mrs("magic"));
        }
        if array::<1>(&mut stream)? != [behavior] {
            return Err(SetError::Mrs("behavior"));
        }
        // The count of rules, which nothing here needs.
        length(&mut stream)?;
        let extra = length(&mut stream)?;
        if extra > room || io::copy(&mut (&mut stream).take(extra), &mut io::sink())? != extra {
            return Err(SetError::Mrs("extra"));
        }
        if array::<1>(&mut stream)? != [1] {
            return Err(SetError::Mrs("version"));
        }
        body(&mut stream, entries)?;
        // To the end of the zstd stream, or a file cut in its last bytes
        // would pass.
        io::copy(&mut stream, &mut io::sink())?;
        Ok(())
    })();
    entries.unpacked = stream.read;
    if stream.over {
        return Err(SetError::Room("unpacked"));
    }
    result
}

fn array<const N: usize>(stream: &mut impl Read) -> Result<[u8; N], SetError> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// A big-endian `int64` that counts something.
fn length(stream: &mut impl Read) -> Result<u64, SetError> {
    u64::try_from(i64::from_be_bytes(array(stream)?)).map_err(|_| SetError::Mrs("length"))
}

/// `count` bytes, the buffer growing as they come.
fn bytes(stream: &mut impl Read, count: u64, room: u64) -> Result<Vec<u8>, SetError> {
    if count == 0 || count > room || count >= u64::from(u32::MAX) {
        return Err(SetError::Mrs("length"));
    }
    let mut out = Vec::new();
    let mut left = count as usize;
    while left > 0 {
        let step = left.min(STEP);
        let from = out.len();
        out.reserve(step);
        out.resize(from + step, 0);
        stream.read_exact(&mut out[from..])?;
        left -= step;
    }
    Ok(out)
}

/// A counted list of 64-bit words.
fn words(stream: &mut impl Read, room: u64) -> Result<Vec<u64>, SetError> {
    let count = length(stream)?;
    if count > room / 8 {
        return Err(SetError::Mrs("length"));
    }
    let raw = bytes(stream, count * 8, room)?;
    Ok(raw
        .chunks_exact(8)
        .map(|word| u64::from_be_bytes(word.try_into().unwrap_or_default()))
        .collect())
}

pub(crate) fn ranges(source: impl Read, entries: &mut Entries) -> Result<(), SetError> {
    open(source, 1, entries, |stream, entries| {
        let count = length(stream)?;
        if count > entries.room.unpacked / 32 {
            return Err(SetError::Mrs("length"));
        }
        for _ in 0..count {
            let from = u128::from_be_bytes(array(stream)?);
            let to = u128::from_be_bytes(array(stream)?);
            ip::cover(from, to, entries)?;
        }
        Ok(())
    })
}

/// A trie in level order. Node 0 is the root; each node has a 0 bit for each
/// child and then a 1 bit, and the edge to node `n` is labelled `labels[n - 1]`.
struct Trie {
    leaves: Vec<u64>,
    bitmap: Vec<u64>,
    labels: Vec<u8>,
    /// Where every 64th 1 bit stands.
    samples: Vec<u32>,
}

impl Trie {
    /// Checks that the bitmap is a tree of `labels.len() + 1` nodes: every node
    /// is some earlier node's child before its own children are listed. A walk
    /// of such a tree visits each node once and ends.
    fn new(leaves: Vec<u64>, bitmap: Vec<u64>, labels: Vec<u8>) -> Result<Self, SetError> {
        let nodes = labels.len() + 1;
        // Positions are kept in 32 bits, and there are two for each node.
        if nodes > (u32::MAX / 2) as usize {
            return Err(SetError::Mrs("length"));
        }
        let mut samples = Vec::new();
        let (mut zeros, mut ones) = (0_usize, 0_usize);
        for position in 0..2 * nodes - 1 {
            let word = bitmap.get(position / 64).ok_or(SetError::Mrs("trie"))?;
            if word >> (position % 64) & 1 == 0 {
                zeros += 1;
            } else {
                if ones % 64 == 0 {
                    samples.push(position as u32);
                }
                ones += 1;
                // The next node must have been made by now.
                if ones > zeros && ones != nodes {
                    return Err(SetError::Mrs("trie"));
                }
            }
        }
        if ones != nodes || zeros != labels.len() {
            return Err(SetError::Mrs("trie"));
        }
        Ok(Self {
            leaves,
            bitmap,
            labels,
            samples,
        })
    }

    fn leaf(&self, node: usize) -> bool {
        self.leaves
            .get(node / 64)
            .is_some_and(|word| word >> (node % 64) & 1 != 0)
    }

    /// The position of the 1 bit that closes `node`.
    fn close(&self, node: usize) -> usize {
        let mut position = self.samples[node / 64] as usize;
        let mut left = node % 64;
        let mut word = self.bitmap[position / 64] & (u64::MAX << (position % 64));
        loop {
            let ones = word.count_ones() as usize;
            if left < ones {
                for _ in 0..left {
                    word &= word - 1;
                }
                return position / 64 * 64 + word.trailing_zeros() as usize;
            }
            left -= ones;
            position = (position / 64 + 1) * 64;
            word = self.bitmap[position / 64];
        }
    }

    /// The labels of `node`'s children, as indexes; child `i` is node `i + 1`.
    fn children(&self, node: usize) -> std::ops::Range<usize> {
        let start = if node == 0 {
            0
        } else {
            self.close(node - 1) + 1
        };
        // `node` 1 bits stand before its children.
        start - node..self.close(node) - node
    }

    /// The first child of `node` over an edge labelled `label`.
    fn child(&self, node: usize, label: u8) -> Option<usize> {
        self.children(node)
            .find(|&index| self.labels[index] == label)
            .map(|index| index + 1)
    }
}

/// Adds what the node reached by `path`, the reversed name, says.
///
/// mihomo keeps `.x` and the second half of `+.x` as the path of `x` followed by
/// `.+`. It is looked for here from `x`, so that `x` and `.x` make one record.
fn node(
    trie: &Trie,
    node: usize,
    path: &[u8],
    name: &mut String,
    entries: &mut Entries,
) -> Result<(), SetError> {
    if path.ends_with(b"+") {
        // Seen from two nodes above, unless nothing stands there.
        if trie.leaf(node) && (path.len() <= 2 || !path.ends_with(b".+")) {
            entries.skip();
        }
        return Ok(());
    }
    let exact = trie.leaf(node);
    let under = trie
        .child(node, b'.')
        .and_then(|dot| trie.child(dot, b'+'))
        .is_some_and(|plus| trie.leaf(plus));
    if !exact && !under {
        return Ok(());
    }
    let Ok(reversed) = std::str::from_utf8(path) else {
        entries.skip();
        return Ok(());
    };
    name.clear();
    name.push_str(match (exact, under) {
        (true, true) => "+.",
        (false, true) => ".",
        _ => "",
    });
    let front = name.len();
    // mihomo reverses by characters, not bytes.
    name.extend(reversed.chars().rev());
    if name[front..].starts_with('.') || name[front..].starts_with("+.") {
        entries.skip();
        return Ok(());
    }
    domain::pattern(name, entries)
}

pub(crate) fn domains(source: impl Read, entries: &mut Entries) -> Result<(), SetError> {
    open(source, 0, entries, |stream, entries| {
        let room = entries.room.unpacked;
        let leaves = words(stream, room)?;
        let bitmap = words(stream, room)?;
        let count = length(stream)?;
        let labels = bytes(stream, count, room)?;
        walk(&Trie::new(leaves, bitmap, labels)?, entries)
    })
}

/// Goes through the trie depth first, with the way back kept in a list that is
/// no longer than the longest name.
fn walk(trie: &Trie, entries: &mut Entries) -> Result<(), SetError> {
    // A name, and the `.+` of what is under it.
    const DEEPEST: usize = MAX_NAME + 2;
    let mut path = Vec::with_capacity(DEEPEST);
    let mut name = String::new();
    let mut way = vec![trie.children(0)];
    while let Some(next) = way.last_mut() {
        let Some(index) = next.next() else {
            way.pop();
            path.pop();
            continue;
        };
        if path.len() == DEEPEST {
            // A longer name than DNS has: its branch is left.
            entries.skip();
            continue;
        }
        path.push(trie.labels[index]);
        node(trie, index + 1, &path, &mut name, entries)?;
        way.push(trie.children(index + 1));
    }
    Ok(())
}
