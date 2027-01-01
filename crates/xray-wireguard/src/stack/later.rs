//! What came on a connection although something before it has not: kept until
//! that has come too, and told to the other side meanwhile (RFC 2018), so that
//! it sends again only what is missing.

use super::memory::{Chain, Holding};
use super::packet::RANGES;
use std::collections::BTreeMap;

/// Parts kept apart from one another. A window of 8 MiB has room for as many
/// segments that arrived with one lost between each two.
const MOST_PARTS: usize = 4096;

#[derive(Debug, Default)]
pub(super) struct Later {
    /// By where they begin, with something missing between each two.
    parts: BTreeMap<u64, Chain>,
    /// A place in each of the parts that changed last, the latest first.
    recent: [Option<u64>; RANGES],
}

impl Later {
    pub(super) fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }

    /// Keeps `data`, which begins at `at`, as far as there is room. Whether
    /// all of it was there already.
    pub(super) fn insert(&mut self, at: u64, data: &[u8], holding: &mut Holding) -> bool {
        let (mut at, mut rest) = (at, data);
        let mut known = true;
        while !rest.is_empty() {
            let next = self.parts.range(at + 1..).next().map(|(&start, _)| start);
            let before = self.parts.range_mut(..=at).next_back();
            let start = match before.filter(|(_, part)| at <= part.end()) {
                Some((&start, part)) => {
                    // It lies within this part, or goes on where that ends.
                    let there = ((part.end() - at) as usize).min(rest.len());
                    (at, rest) = (at + there as u64, &rest[there..]);
                    if rest.is_empty() {
                        break;
                    }
                    let gap = room(at, next).min(rest.len());
                    part.push(&rest[..gap], holding);
                    (at, rest) = (at + gap as u64, &rest[gap..]);
                    start
                }
                None => {
                    if self.parts.len() == MOST_PARTS {
                        return false;
                    }
                    let start = at;
                    let gap = room(at, next).min(rest.len());
                    let mut part = Chain::new(at);
                    part.push(&rest[..gap], holding);
                    self.parts.insert(at, part);
                    (at, rest) = (at + gap as u64, &rest[gap..]);
                    start
                }
            };
            known = false;
            self.changed(start);
            if next == Some(at) {
                // Nothing is missing between this part and the next any more.
                if let Some(next) = self.parts.remove(&at) {
                    if let Some(part) = self.parts.get_mut(&start) {
                        part.join(next, holding);
                    }
                }
            }
        }
        known
    }

    fn changed(&mut self, place: u64) {
        let known = self
            .recent
            .iter()
            .position(|&other| other == Some(place))
            .unwrap_or(RANGES - 1);
        self.recent[..=known].rotate_right(1);
        self.recent[0] = Some(place);
    }

    /// Hands over the part that begins at `next` or before it, now that
    /// everything before that has come.
    pub(super) fn take(&mut self, next: u64) -> Option<Chain> {
        let first = self.parts.first_entry()?;
        if *first.key() > next {
            return None;
        }
        let part = first.remove();
        if self.parts.is_empty() {
            self.recent = [None; RANGES];
        }
        Some(part)
    }

    /// Where the parts begin and end, those that changed last first, each
    /// once.
    pub(super) fn ranges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        let mut told = [None; RANGES];
        let mut count = 0;
        self.recent
            .iter()
            .flatten()
            .filter_map(|&place| self.parts.range(..=place).next_back())
            .chain(self.parts.iter().rev())
            .filter_map(move |(&start, part)| {
                if count == RANGES || told[..count].contains(&Some(start)) {
                    return None;
                }
                told[count] = Some(start);
                count += 1;
                Some((start, part.end()))
            })
            .take(RANGES)
    }

    pub(super) fn clear(&mut self, holding: &mut Holding) {
        for (_, mut part) in std::mem::take(self).parts {
            part.clear(holding);
        }
    }
}

/// How much is missing between `at` and the part that begins at `next`.
fn room(at: u64, next: Option<u64>) -> usize {
    next.map_or(usize::MAX, |next| (next - at) as usize)
}

#[cfg(test)]
impl Later {
    pub(super) fn has_all(&self, from: u64, to: u64) -> bool {
        let part = self.parts.range(..=from).next_back();
        part.is_some_and(|(_, part)| to <= part.end())
    }

    fn all(&self) -> Vec<(u64, u64)> {
        self.parts
            .iter()
            .map(|(&start, part)| (start, part.end()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::memory::Memory;
    use super::*;
    use tokio::io::ReadBuf;

    /// Any pieces in any order make up the stream, and at every moment the
    /// parts are what came of it.
    #[test]
    fn pieces_in_any_order_make_up_the_whole() {
        const BYTES: usize = 3000;
        let data: Vec<u8> = (0..BYTES).map(|n| (n * 7 + n / 256) as u8).collect();
        let mut number = 1u64;
        let mut next = |most: usize| {
            number = number
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (number >> 33) as usize % most
        };
        for _ in 0..50 {
            let memory = Memory::new(1 << 24);
            let mut holding = Holding::of(&memory);
            let mut later = Later::default();
            let mut came = [false; BYTES];
            // The first byte is what everything waits for.
            while came[1..].contains(&false) {
                let from = 1 + next(BYTES - 1);
                let to = (from + 1 + next(200)).min(BYTES);
                let known = later.insert(from as u64, &data[from..to], &mut holding);
                assert_eq!(known, !came[from..to].contains(&false));
                came[from..to].fill(true);
                let mut expected: Vec<(u64, u64)> = Vec::new();
                for (at, _) in came.iter().enumerate().filter(|(_, came)| **came) {
                    match expected.last_mut() {
                        Some((_, end)) if *end == at as u64 => *end += 1,
                        _ => expected.push((at as u64, at as u64 + 1)),
                    }
                }
                assert_eq!(later.all(), expected);
                let told: Vec<_> = later.ranges().collect();
                assert_eq!(told.len(), expected.len().min(RANGES));
                assert!(told.iter().all(|range| expected.contains(range)));
                let this = told[0];
                assert!(known || this.0 <= from as u64 && to as u64 <= this.1);
            }
            assert!(later.take(0).is_none());
            let mut whole = later.take(1).unwrap();
            assert!(later.is_empty());
            let mut space = [0; BYTES];
            let mut out = ReadBuf::new(&mut space);
            whole.read(&mut out, &mut holding);
            assert_eq!(out.filled(), &data[1..]);
            assert_eq!(memory.held(), 0);
        }
    }

    /// Each part is told in as many acknowledgments one after another as there
    /// is room for ranges, so that one of them may get lost.
    #[test]
    fn what_changed_last_is_told_first() {
        let mut holding = Holding::of(&Memory::new(1 << 24));
        let mut later = Later::default();
        for at in [100, 300, 200, 500, 400] {
            later.insert(at, &[0; 10], &mut holding);
        }
        let told = |later: &Later| later.ranges().map(|(from, _)| from).collect::<Vec<_>>();
        assert_eq!(told(&later), [400, 500, 200, 300]);
        // One that grows is the last to have changed, one that is closed up
        // with another is told as that.
        later.insert(310, &[0; 10], &mut holding);
        assert_eq!(told(&later), [300, 400, 500, 200]);
        later.insert(210, &[0; 90], &mut holding);
        assert_eq!(told(&later), [200, 400, 500, 100]);
        assert_eq!(later.ranges().next(), Some((200, 320)));
    }

    /// What there is no room for is not there, and nobody is told that it is.
    #[test]
    fn a_part_too_many_is_turned_away() {
        let mut holding = Holding::of(&Memory::new(1 << 24));
        let mut later = Later::default();
        for n in 0..MOST_PARTS as u64 {
            assert!(!later.insert(2 * n + 1, b"x", &mut holding));
        }
        let more = 2 * MOST_PARTS as u64 + 1;
        assert!(!later.insert(more, b"x", &mut holding));
        assert!(!later.has_all(more, more + 1));
        // What touches a part that is there needs no new one.
        assert!(!later.insert(more - 1, b"xy", &mut holding));
        assert!(later.has_all(more - 2, more + 1));
    }
}
