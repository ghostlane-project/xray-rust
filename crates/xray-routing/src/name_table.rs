//! A set of domain names that costs little more than their text.
//!
//! A geosite list holds from a few names to several hundred thousand, and a
//! phone's packet tunnel holds it in a process of 50 MB. As a
//! `HashSet<Box<str>>` a name of twenty bytes costs about 115: an allocation
//! of its own, a pointer and a length, and the free half of the table. Here
//! the names lie one after another in one buffer, each behind its length, and
//! the table holds five bytes a slot at three slots for four names: a name
//! costs its text and about eight bytes.

use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;

use thiserror::Error;

/// A length of this byte is followed by the real one in four bytes.
const LONG_NAME: u8 = u8::MAX;
/// The tag of a slot that holds no name; a used one has its top bit set.
const EMPTY: u8 = 0;

/// The names' text does not fit the four bytes a slot keeps of its place.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("domain names of one list exceed 4 GiB")]
pub struct NameTableTooLarge;

/// Names as they are added, in lowercase, duplicates included.
#[derive(Debug, Default)]
pub(crate) struct NameTableBuilder {
    text: Vec<u8>,
    count: usize,
}

/// A finished set of names. A lookup is exact; the caller lowercases.
#[derive(Default)]
pub(crate) struct NameTable {
    /// Every name once: its length ([`push_length`]), then its bytes.
    text: Box<[u8]>,
    /// Seven bits of the name's hash and the top bit, or [`EMPTY`].
    tags: Box<[u8]>,
    /// Where in `text` the name of the same slot begins.
    places: Box<[u32]>,
    len: usize,
    hasher: RandomState,
}

impl NameTableBuilder {
    pub(crate) fn push(&mut self, name: &str) {
        push_length(&mut self.text, name.len());
        self.text
            .extend(name.bytes().map(|byte| byte.to_ascii_lowercase()));
        self.count += 1;
    }

    /// Moves the names together, leaving out the ones already there, and
    /// indexes them. Works in the builder's own buffer: a large list is never
    /// held twice.
    pub(crate) fn build(self) -> Result<NameTable, NameTableTooLarge> {
        let Self { mut text, count } = self;
        if count == 0 {
            return Ok(NameTable::default());
        }
        if u32::try_from(text.len()).is_err() {
            return Err(NameTableTooLarge);
        }
        // One slot is always free, which is what ends a lookup.
        let slots = count + count / 3 + 1;
        let mut tags = vec![EMPTY; slots].into_boxed_slice();
        let mut places = vec![0_u32; slots].into_boxed_slice();
        let hasher = RandomState::new();
        let (mut read, mut write, mut len) = (0, 0, 0);
        while read < text.len() {
            let (start, end) = name_at(&text, read);
            let next = end;
            let (mut slot, tag) = place_of(&hasher, &text[start..end], slots);
            let known = loop {
                if tags[slot] == EMPTY {
                    break false;
                }
                if tags[slot] == tag {
                    let (from, to) = name_at(&text, places[slot] as usize);
                    if text[from..to] == text[start..end] {
                        break true;
                    }
                }
                slot = next_slot(slot, slots);
            };
            if !known {
                tags[slot] = tag;
                places[slot] = write as u32;
                text.copy_within(read..end, write);
                write += end - read;
                len += 1;
            }
            read = next;
        }
        text.truncate(write);
        Ok(NameTable {
            text: text.into_boxed_slice(),
            tags,
            places,
            len,
            hasher,
        })
    }
}

impl NameTable {
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn contains(&self, name: &str) -> bool {
        if self.len == 0 {
            return false;
        }
        let slots = self.tags.len();
        let (mut slot, tag) = place_of(&self.hasher, name.as_bytes(), slots);
        while self.tags[slot] != EMPTY {
            if self.tags[slot] == tag {
                let (from, to) = name_at(&self.text, self.places[slot] as usize);
                if &self.text[from..to] == name.as_bytes() {
                    return true;
                }
            }
            slot = next_slot(slot, slots);
        }
        false
    }

    /// The names themselves, without their lengths or the table.
    pub(crate) fn name_bytes(&self) -> usize {
        self.names().map(<[u8]>::len).sum()
    }

    /// Everything the set holds on the heap.
    #[cfg(test)]
    pub(crate) fn memory_bytes(&self) -> usize {
        self.text.len() + self.tags.len() + self.places.len() * size_of::<u32>()
    }

    fn names(&self) -> impl Iterator<Item = &[u8]> {
        let mut at = 0;
        std::iter::from_fn(move || {
            (at < self.text.len()).then(|| {
                let (from, to) = name_at(&self.text, at);
                at = to;
                &self.text[from..to]
            })
        })
    }
}

/// The same names, in whatever order they came.
impl PartialEq for NameTable {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len
            && self
                .names()
                .all(|name| std::str::from_utf8(name).is_ok_and(|name| other.contains(name)))
    }
}

impl Eq for NameTable {}

impl fmt::Debug for NameTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NameTable").field("len", &self.len).finish()
    }
}

fn push_length(text: &mut Vec<u8>, length: usize) {
    match u8::try_from(length) {
        Ok(length) if length != LONG_NAME => text.push(length),
        _ => {
            text.push(LONG_NAME);
            // A longer name cannot be: `build` refuses a text past 4 GiB.
            text.extend_from_slice(&(length as u32).to_le_bytes());
        }
    }
}

/// The bounds of the name whose length is at `at`.
fn name_at(text: &[u8], at: usize) -> (usize, usize) {
    match text[at] {
        LONG_NAME => {
            let start = at + 5;
            let mut length = [0; 4];
            length.copy_from_slice(&text[at + 1..start]);
            (start, start + u32::from_le_bytes(length) as usize)
        }
        length => (at + 1, at + 1 + usize::from(length)),
    }
}

/// The first slot to look in and the tag to look for.
fn place_of(hasher: &RandomState, name: &[u8], slots: usize) -> (usize, u8) {
    let hash = hasher.hash_one(name);
    // The high half scaled to the table, so its size need be no power of two.
    let slot = ((u128::from(hash) * slots as u128) >> 64) as usize;
    (slot, (hash as u8) | 0x80)
}

fn next_slot(slot: usize, slots: usize) -> usize {
    if slot + 1 == slots {
        0
    } else {
        slot + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(names: &[&str]) -> NameTable {
        let mut builder = NameTableBuilder::default();
        for name in names {
            builder.push(name);
        }
        builder.build().unwrap()
    }

    #[test]
    fn holds_what_was_added_and_nothing_else() {
        let names = (0..5_000)
            .map(|index| format!("host-{index}.example"))
            .collect::<Vec<_>>();
        let set = table(&names.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(set.len(), 5_000);
        assert!(names.iter().all(|name| set.contains(name)));
        assert!((5_000..10_000).all(|index| !set.contains(&format!("host-{index}.example"))));
        assert!(!set.contains(""));
        assert!(!set.contains("host-1.exampl"));
    }

    #[test]
    fn an_empty_table_holds_nothing() {
        let set = table(&[]);
        assert!(set.is_empty());
        assert!(!set.contains(""));
        assert!(!set.contains("a"));
        assert_eq!(set.name_bytes(), 0);
    }

    #[test]
    fn the_empty_name_is_a_name() {
        let set = table(&[""]);
        assert_eq!(set.len(), 1);
        assert!(set.contains(""));
        assert!(!set.contains("a"));
    }

    #[test]
    fn a_name_added_again_is_kept_once() {
        let set = table(&["a.test", "b.test", "A.TEST", "a.test", "c.test", "b.test"]);
        assert_eq!(set.len(), 3);
        assert_eq!(set.name_bytes(), 18);
        for name in ["a.test", "b.test", "c.test"] {
            assert!(set.contains(name), "{name}");
        }
        assert_eq!(set, table(&["c.test", "a.test", "b.test"]));
    }

    #[test]
    fn a_name_of_any_length_is_read_back() {
        let names =
            [1, 126, 127, 128, 254, 255, 256, 4_096, 70_000].map(|length| "x".repeat(length));
        let set = table(&names.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(set.len(), names.len());
        assert!(names.iter().all(|name| set.contains(name)));
        assert!(!set.contains(&"x".repeat(253)));
        assert_eq!(set.name_bytes(), names.iter().map(String::len).sum());
    }

    #[test]
    fn equality_reads_the_names_and_not_their_order() {
        assert_eq!(table(&["a", "b"]), table(&["b", "a"]));
        assert_ne!(table(&["a", "b"]), table(&["a", "c"]));
        assert_ne!(table(&["a"]), table(&["a", "b"]));
        assert_eq!(table(&[]), table(&[]));
    }

    #[test]
    fn a_name_costs_its_text_and_eight_bytes() {
        let names = (0..100_000)
            .map(|index| format!("site-{index}.example"))
            .collect::<Vec<_>>();
        let set = table(&names.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(
            set.memory_bytes() <= set.name_bytes() + 8 * names.len(),
            "{} bytes for {} of text",
            set.memory_bytes(),
            set.name_bytes()
        );
    }
}
