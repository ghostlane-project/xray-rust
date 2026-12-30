//! The keyed hash the packed name tables group their names by, and the tables
//! of hashes keep instead of them.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::OnceLock;

/// What a table's hash is keyed with: numbers of its own that nobody is told,
/// so that no list can be written whose names all fall into one bucket.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NameHashKey {
    first: u64,
    second: u64,
}

impl NameHashKey {
    pub(crate) fn random() -> Self {
        let source = RandomState::new();
        Self {
            first: source.hash_one(0_u8),
            second: source.hash_one(1_u8),
        }
    }

    /// One key for the whole process: what is compared by hashes, two tables
    /// of hashes or a set's patterns with another's, is hashed under it.
    pub(crate) fn process() -> Self {
        static KEY: OnceLock<NameHashKey> = OnceLock::new();
        *KEY.get_or_init(Self::random)
    }

    /// Sixteen bytes a step through one widening multiplication, as wyhash and
    /// foldhash do. Every rule of a config looks a name and each of its parents
    /// up, so the hash is most of what a lookup costs.
    #[inline]
    pub(crate) fn hash(self, name: &[u8]) -> u64 {
        self.hash_as(name, |word| word)
    }

    /// [`Self::hash`] of the name with its ASCII capitals made small, eight
    /// bytes at a time and without a copy: a list of millions is hashed at the
    /// start.
    #[inline]
    pub(crate) fn hash_lowercase(self, name: &[u8]) -> u64 {
        self.hash_as(name, lowercase)
    }

    /// The hash of the bytes `name` holds once `each` had every word of them.
    #[inline]
    fn hash_as(self, name: &[u8], each: impl Fn(u64) -> u64) -> u64 {
        let mut state = self.first ^ name.len() as u64;
        let mut rest = name;
        while rest.len() > 16 {
            state = fold(
                each(word(rest)) ^ state,
                each(word(&rest[8..])) ^ self.second,
            );
            rest = &rest[16..];
        }
        // The last bytes from both ends, overlapping where there are fewer than two whole words.
        let (low, high) = match rest.len() {
            0 => (0, 0),
            length @ 1..=3 => (
                u64::from(rest[0]) | u64::from(rest[length / 2]) << 8,
                u64::from(rest[length - 1]),
            ),
            length @ 4..=7 => (half_word(rest), half_word(&rest[length - 4..])),
            length => (word(rest), word(&rest[length - 8..])),
        };
        fold(fold(each(low) ^ state, each(high) ^ self.second), SPREAD)
    }
}

/// The word with each of its eight bytes that is an ASCII capital made small.
fn lowercase(word: u64) -> u64 {
    const EACH: u64 = 0x0101_0101_0101_0101;
    const TOP: u64 = 0x80 * EACH;
    let low = word & !TOP;
    // The top bit of a byte says it is `A` or later, and later than `Z`. No
    // sum passes into the byte above.
    let from_a = low + (0x80 - b'A' as u64) * EACH;
    let past_z = low + (0x7f - b'Z' as u64) * EACH;
    let capital = from_a & !past_z & !word & TOP;
    word | capital >> 2
}

/// An odd number with its bits spread evenly: the golden ratio's fraction.
const SPREAD: u64 = 0x9e37_79b9_7f4a_7c15;

/// Both halves of the product, each bit of which many bits of both numbers decide.
fn fold(left: u64, right: u64) -> u64 {
    let product = u128::from(left) * u128::from(right);
    (product as u64) ^ ((product >> 64) as u64)
}

fn word(bytes: &[u8]) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(word)
}

fn half_word(bytes: &[u8]) -> u64 {
    let mut word = [0; 4];
    word.copy_from_slice(&bytes[..4]);
    u64::from(u32::from_le_bytes(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name hashes as its small letters do, at every length and with every
    /// byte at every place, those around the capitals and above ASCII too.
    #[test]
    fn a_name_is_hashed_as_if_written_small() {
        let key = NameHashKey::random();
        for length in 1..=40 {
            for at in 0..length {
                for byte in 0..=u8::MAX {
                    let mut name = vec![b'M'; length];
                    name[at] = byte;
                    assert_eq!(
                        key.hash_lowercase(&name),
                        key.hash(&name.to_ascii_lowercase()),
                        "{byte:#x} at {at} of {length}"
                    );
                }
            }
        }
        assert_eq!(key.hash_lowercase(b""), key.hash(b""));
    }

    /// Names that differ in one byte, at any place and of any length, spread
    /// over a table whatever its key, by the bits a bucket is chosen with (the
    /// low ones) and by the bits its filter reads (the top five): a hash that
    /// left bytes out would show here.
    #[test]
    fn close_names_spread_over_the_table() {
        let key = NameHashKey::random();
        let slots = 4_096;
        let mut hits = vec![0_u32; slots];
        let mut filters = [0_u32; 32];
        let mut total = 0;
        for length in 1..=40 {
            for at in 0..length {
                for byte in b'a'..=b'z' {
                    let mut name = vec![b'-'; length];
                    name[at] = byte;
                    let hash = key.hash(&name);
                    hits[hash as usize & (slots - 1)] += 1;
                    filters[(hash >> 59) as usize] += 1;
                    total += 1;
                }
            }
        }
        let mean = f64::from(total) / slots as f64;
        let spread = hits
            .iter()
            .map(|&count| (f64::from(count) - mean).powi(2) / mean)
            .sum::<f64>()
            / slots as f64;
        // One is chance itself; names this close keep a trace of their order.
        // With one byte of a word left out it is above 2.
        assert!((0.8..1.5).contains(&spread), "buckets: {spread}");
        let (least, most) = (filters.iter().min().unwrap(), filters.iter().max().unwrap());
        assert!(
            *most < 2 * total / 32 && *least > total / 64,
            "filter bits: {least} to {most} of {total}"
        );
    }
}
