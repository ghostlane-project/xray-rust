//! Compact, immutable storage for compiled domain patterns.
//!
//! A geosite category can hold tens of thousands of names. Keeping each one
//! in its own heap allocation costs more in allocator headers, hash-table
//! slots and fragmentation than the names themselves, so
//! [`DomainPatternSet`] packs every `full:` and `domain:` name of a set into
//! one byte buffer grouped by a keyed hash, with an end offset and a one-word
//! Bloom filter per bucket of about four names. Keywords share one buffer as
//! well; only regexes keep an allocation each.
//!
//! A list of hundreds of thousands of names or more is too much to keep on a
//! phone even so: from [`DomainPatternSet::HASHED_FROM`] names of one kind on,
//! only each name's 64-bit keyed hash is kept, about eight and a half bytes a
//! name. A name that is in the list always matches. A name that is not matches
//! with a chance of n/2^64 a lookup, about 1 in 10^13 for 1.8 million names.
//! The key is drawn at random and told to nobody, so no list or site can be
//! written against it.
//!
//! The set is immutable once built and is meant to be shared behind an
//! [`std::sync::Arc`], so the geodata cache can hand the same compiled
//! category to every rule, DNS selector and core that references it.

use std::borrow::Cow;
use std::fmt;

use aho_corasick::{AhoCorasick, AhoCorasickKind, StartKind};
use regex::Regex;

use crate::name_hash::NameHashKey;
use crate::{DomainMatcher, DomainMatcherSetError, DomainNameMode, RegexMatcher};

/// Average names per hash bucket, between this value and twice it. Buckets
/// are scanned sequentially in one contiguous run of bytes, so a few names per
/// bucket cost little at lookup and keep the bucket table small; each bucket's
/// filter turns most misses away before the names are read.
const NAMES_PER_BUCKET: usize = 4;

/// Hashes under one slot of the index of a [`NameHashTable`], between half of
/// this and this: a cache line or two of the array.
const HASHES_PER_SLOT: usize = 8;

/// Rough heap cost of one compiled regex, used only for cache accounting; the
/// regex engine does not report its own size.
const REGEX_HEAP_ESTIMATE: usize = 16 * 1024;

/// Immutable `full:`, `domain:`, `keyword:` and `regexp:` patterns compiled
/// into packed tables.
///
/// Matching follows [`crate::DomainMatcherSet`]: names compare per label and
/// ASCII case-insensitively, `full:` and `domain:` patterns are normalized for
/// the [`DomainNameMode`] they were inserted with, and regexes see the
/// ASCII-lowercased name.
pub struct DomainPatternSet {
    full: NameTable,
    suffix: NameTable,
    /// A `domain:` pattern starts with `.`, so a dot in the query can open it.
    suffix_leading_dot: bool,
    keywords: PackedStrings,
    keyword_automaton: Option<AhoCorasick>,
    regex: Box<[Regex]>,
    source_count: usize,
    hashed_source_count: usize,
}

impl DomainPatternSet {
    /// Room reserved for this many `full:` or `domain:` names, or more, keeps
    /// that kind as hashes; fewer are kept as text, and match exactly.
    pub const HASHED_FROM: usize = 65_536;

    pub fn builder() -> DomainPatternSetBuilder {
        DomainPatternSetBuilder::default()
    }

    /// Returns the number of source patterns inserted, duplicates included.
    pub fn source_count(&self) -> usize {
        self.source_count
    }

    /// How many of [`Self::source_count`] are names kept as hashes.
    pub fn hashed_source_count(&self) -> usize {
        self.hashed_source_count
    }

    pub fn is_empty(&self) -> bool {
        self.source_count == 0
    }

    /// Distinct `full:` names.
    pub fn full_count(&self) -> usize {
        self.full.len()
    }

    /// Distinct `domain:` suffixes.
    pub fn suffix_count(&self) -> usize {
        self.suffix.len()
    }

    pub fn keyword_count(&self) -> usize {
        self.keywords.len()
    }

    pub fn regex_count(&self) -> usize {
        self.regex.len()
    }

    /// Returns the retained pattern payload in bytes, excluding table,
    /// automaton and regex-engine overhead. A name kept as a hash is eight.
    pub fn pattern_bytes(&self) -> usize {
        self.full.name_bytes()
            + self.suffix.name_bytes()
            + self.keywords.byte_len()
            + self
                .regex
                .iter()
                .map(|regex| regex.as_str().len())
                .sum::<usize>()
    }

    /// Estimates the heap retained by this set: the packed tables exactly,
    /// the keyword automaton as it reports itself, and a fixed estimate per
    /// regex.
    pub fn heap_size_estimate(&self) -> usize {
        self.full.heap_bytes()
            + self.suffix.heap_bytes()
            + self.keywords.heap_bytes()
            + self
                .keyword_automaton
                .as_ref()
                .map_or(0, AhoCorasick::memory_usage)
            + self
                .regex
                .iter()
                .map(|regex| regex.as_str().len() + REGEX_HEAP_ESTIMATE)
                .sum::<usize>()
    }

    pub fn matches(&self, domain: &str) -> bool {
        self.matches_lowercase(&lowercase_ascii(domain))
    }

    /// Matches a name that is already ASCII-lowercased.
    pub(crate) fn matches_lowercase(&self, domain: &str) -> bool {
        self.full.contains(domain.as_bytes())
            || self.matches_suffix(domain)
            || self
                .keyword_automaton
                .as_ref()
                .is_some_and(|automaton| automaton.is_match(domain))
            || self.regex.iter().any(|regex| regex.is_match(domain))
    }

    fn matches_suffix(&self, domain: &str) -> bool {
        if self.suffix.is_empty() {
            return false;
        }
        let bytes = domain.as_bytes();
        if self.suffix.contains(bytes) {
            return true;
        }
        let leading_dot = self.suffix_leading_dot;
        domain.rmatch_indices('.').any(|(index, _)| {
            self.suffix.contains(&bytes[index + 1..])
                || (leading_dot && self.suffix.contains(&bytes[index..]))
        })
    }

    #[cfg(test)]
    pub(crate) fn name_table_heap_bytes(&self) -> usize {
        self.full.heap_bytes() + self.suffix.heap_bytes()
    }

    #[cfg(test)]
    pub(crate) fn keyword_automaton_bytes(&self) -> usize {
        self.keyword_automaton
            .as_ref()
            .map_or(0, AhoCorasick::memory_usage)
    }

    /// The names of a kind kept as text; none of one kept as hashes.
    #[cfg(test)]
    pub(crate) fn full_names(&self) -> impl Iterator<Item = &[u8]> {
        self.full.names()
    }

    #[cfg(test)]
    pub(crate) fn suffix_names(&self) -> impl Iterator<Item = &[u8]> {
        self.suffix.names()
    }

    /// Appends the hash of every `full:` name under the process's key,
    /// however the names are kept.
    pub(crate) fn extend_full_hashes(&self, hashes: &mut Vec<u64>) {
        self.full.extend_hashes(hashes);
    }

    /// [`Self::extend_full_hashes`] for the `domain:` suffixes.
    pub(crate) fn extend_suffix_hashes(&self, hashes: &mut Vec<u64>) {
        self.suffix.extend_hashes(hashes);
    }

    pub(crate) fn keywords(&self) -> impl Iterator<Item = &[u8]> {
        self.keywords.iter()
    }

    pub(crate) fn regex_patterns(&self) -> impl Iterator<Item = &str> {
        self.regex.iter().map(Regex::as_str)
    }
}

impl fmt::Debug for DomainPatternSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainPatternSet")
            .field("full", &self.full.len())
            .field("suffix", &self.suffix.len())
            .field("keyword", &self.keywords.len())
            .field("regex", &self.regex.len())
            .field("source_count", &self.source_count)
            .finish()
    }
}

/// Collects patterns for a [`DomainPatternSet`].
///
/// Names are copied, ASCII-lowercased, into one growing buffer per kind;
/// [`Self::build`] then deduplicates them into the packed tables. Reserving
/// the expected sizes up front keeps the collection to one allocation per
/// kind, and reserving [`DomainPatternSet::HASHED_FROM`] names or more of a
/// kind takes their hashes only, from the first name on.
#[derive(Debug, Default)]
pub struct DomainPatternSetBuilder {
    full: Names,
    suffix: Names,
    suffix_leading_dot: bool,
    keywords: NameList,
    regex: Vec<Regex>,
    source_count: usize,
    hashed_source_count: usize,
}

impl DomainPatternSetBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserves room for `count` `full:` names of `bytes` bytes in total.
    pub fn reserve_full(&mut self, count: usize, bytes: usize) {
        self.full.reserve(count, bytes);
    }

    /// Reserves room for `count` `domain:` suffixes of `bytes` bytes in total.
    pub fn reserve_suffix(&mut self, count: usize, bytes: usize) {
        self.suffix.reserve(count, bytes);
    }

    /// Reserves room for `count` keywords of `bytes` bytes in total.
    pub fn reserve_keyword(&mut self, count: usize, bytes: usize) {
        self.keywords.reserve(count, bytes);
    }

    pub fn reserve_regex(&mut self, count: usize) {
        self.regex.reserve_exact(count);
    }

    /// Adds one matcher; the already compiled regex of a `regexp:` matcher is
    /// shared, not recompiled.
    pub fn insert(&mut self, matcher: &DomainMatcher, mode: DomainNameMode) {
        match matcher {
            DomainMatcher::Keyword(keyword) => self.insert_keyword(keyword),
            DomainMatcher::Full(name) => self.insert_full(name, mode),
            DomainMatcher::Suffix(name) => self.insert_suffix(name, mode),
            DomainMatcher::Regex(matcher) => self.insert_regex(matcher),
        }
    }

    #[inline]
    pub fn insert_full(&mut self, name: &str, mode: DomainNameMode) {
        self.hashed_source_count += self.full.push(mode.pattern(name));
        self.source_count += 1;
    }

    #[inline]
    pub fn insert_suffix(&mut self, name: &str, mode: DomainNameMode) {
        let name = mode.pattern(name);
        self.suffix_leading_dot |= name.as_bytes().first() == Some(&b'.');
        self.hashed_source_count += self.suffix.push(name);
        self.source_count += 1;
    }

    pub fn insert_keyword(&mut self, keyword: &str) {
        self.keywords.push_lowercase(keyword);
        self.source_count += 1;
    }

    pub fn insert_regex(&mut self, matcher: &RegexMatcher) {
        self.regex.push(matcher.regex().clone());
        self.source_count += 1;
    }

    /// Returns the number of patterns inserted so far, duplicates included.
    pub fn source_count(&self) -> usize {
        self.source_count
    }

    pub fn build(self) -> Result<DomainPatternSet, DomainMatcherSetError> {
        let keywords = PackedStrings::build(self.keywords)?;
        let keyword_automaton = if keywords.len() == 0 {
            None
        } else {
            Some(
                AhoCorasick::builder()
                    .kind(Some(AhoCorasickKind::ContiguousNFA))
                    .start_kind(StartKind::Unanchored)
                    .build(keywords.iter())?,
            )
        };
        Ok(DomainPatternSet {
            full: NameTable::build(self.full)?,
            suffix: NameTable::build(self.suffix)?,
            suffix_leading_dot: self.suffix_leading_dot,
            keywords,
            keyword_automaton,
            regex: self.regex.into_boxed_slice(),
            source_count: self.source_count,
            hashed_source_count: self.hashed_source_count,
        })
    }
}

/// The names of one kind, as they are collected.
#[derive(Debug)]
enum Names {
    Listed(NameList),
    /// Their hashes under the process's key, and that key.
    Hashed(Vec<u64>, NameHashKey),
}

impl Default for Names {
    fn default() -> Self {
        Self::Listed(NameList::default())
    }
}

impl Names {
    /// Which of the two a kind becomes is settled here, before its first name.
    fn reserve(&mut self, count: usize, bytes: usize) {
        match self {
            Self::Listed(list) if list.is_empty() && count >= DomainPatternSet::HASHED_FROM => {
                let mut hashes = Vec::new();
                hashes.reserve_exact(count);
                *self = Self::Hashed(hashes, NameHashKey::process());
            }
            Self::Listed(list) => list.reserve(count, bytes),
            Self::Hashed(hashes, _) => hashes.reserve_exact(count),
        }
    }

    /// Returns how many names were kept as a hash: one or none.
    #[inline]
    fn push(&mut self, name: &str) -> usize {
        match self {
            Self::Listed(list) => {
                list.push_lowercase(name);
                0
            }
            Self::Hashed(hashes, key) => {
                hashes.push(key.hash_lowercase(name.as_bytes()));
                1
            }
        }
    }
}

/// The names of one kind, ready to be looked up.
#[derive(Clone)]
enum NameTable {
    Packed(PackedNameTable),
    Hashed(NameHashTable),
}

impl NameTable {
    fn build(names: Names) -> Result<Self, DomainMatcherSetError> {
        Ok(match names {
            Names::Listed(list) => Self::Packed(PackedNameTable::build(list)?),
            Names::Hashed(hashes, _) => Self::Hashed(NameHashTable::build(hashes)?),
        })
    }

    fn len(&self) -> usize {
        match self {
            Self::Packed(table) => table.len(),
            Self::Hashed(table) => table.hashes.len(),
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn name_bytes(&self) -> usize {
        match self {
            Self::Packed(table) => table.name_bytes(),
            Self::Hashed(table) => size_of_val(table.hashes.as_ref()),
        }
    }

    fn heap_bytes(&self) -> usize {
        match self {
            Self::Packed(table) => table.heap_bytes(),
            Self::Hashed(table) => table.heap_bytes(),
        }
    }

    #[inline]
    fn contains(&self, name: &[u8]) -> bool {
        match self {
            Self::Packed(table) => table.contains(name),
            Self::Hashed(table) => table.contains(name),
        }
    }

    fn extend_hashes(&self, hashes: &mut Vec<u64>) {
        match self {
            Self::Packed(table) => {
                let key = NameHashKey::process();
                hashes.extend(table.iter().map(|name| key.hash(name)));
            }
            Self::Hashed(table) => hashes.extend_from_slice(&table.hashes),
        }
    }

    #[cfg(test)]
    fn names(&self) -> PackedNames<'_> {
        match self {
            Self::Packed(table) => table.iter(),
            Self::Hashed(_) => PackedNames::new(&[]),
        }
    }
}

/// The hashes of the names under the process's key, sorted and without
/// repeats, and an index over them by their top bits: the hashes of slot `s`
/// are `hashes[starts[s]..starts[s + 1]]`, so a lookup reads one place of the
/// index and a line or two of the array.
#[derive(Clone)]
struct NameHashTable {
    hashes: Box<[u64]>,
    starts: Box<[u32]>,
    /// What a hash is shifted right by to give its slot.
    shift: u32,
}

impl NameHashTable {
    fn build(mut hashes: Vec<u64>) -> Result<Self, DomainMatcherSetError> {
        // In place, and the room repeats leave is given back: building takes
        // no more than keeping does, and the index.
        hashes.sort_unstable();
        hashes.dedup();
        let hashes = hashes.into_boxed_slice();
        if u32::try_from(hashes.len()).is_err() {
            return Err(DomainMatcherSetError::TooLarge {
                names: hashes.len(),
                bytes: size_of_val(hashes.as_ref()),
            });
        }
        if hashes.is_empty() {
            return Ok(Self {
                hashes,
                starts: Box::default(),
                shift: 0,
            });
        }
        // Two slots at least, so that the shift stays below 64.
        let slots = (hashes.len() / HASHES_PER_SLOT).next_power_of_two().max(2);
        let shift = u64::BITS - slots.trailing_zeros();
        let mut starts = vec![0_u32; slots + 1].into_boxed_slice();
        for hash in &hashes {
            starts[(hash >> shift) as usize + 1] += 1;
        }
        for slot in 1..starts.len() {
            starts[slot] += starts[slot - 1];
        }
        Ok(Self {
            hashes,
            starts,
            shift,
        })
    }

    fn heap_bytes(&self) -> usize {
        size_of_val(self.hashes.as_ref()) + size_of_val(self.starts.as_ref())
    }

    fn contains(&self, name: &[u8]) -> bool {
        if self.hashes.is_empty() {
            return false;
        }
        let hash = NameHashKey::process().hash(name);
        let slot = (hash >> self.shift) as usize;
        self.hashes[self.starts[slot] as usize..self.starts[slot + 1] as usize].contains(&hash)
    }
}

/// Names appended back to back, before deduplication.
#[derive(Debug, Default)]
struct NameList {
    bytes: Vec<u8>,
    /// Where each name ends. [`Self::check_size`] refuses the list whose
    /// offsets these four bytes do not hold.
    ends: Vec<u32>,
}

impl NameList {
    fn reserve(&mut self, count: usize, bytes: usize) {
        self.ends.reserve_exact(count);
        self.bytes.reserve_exact(bytes);
    }

    fn push_lowercase(&mut self, name: &str) {
        self.bytes
            .extend(name.bytes().map(|byte| byte.to_ascii_lowercase()));
        self.ends.push(self.bytes.len() as u32);
    }

    /// Whether offsets into `bytes` bytes made of this list fit a `u32`.
    fn check_size(&self, bytes: usize) -> Result<(), DomainMatcherSetError> {
        u32::try_from(bytes)
            .map(drop)
            .map_err(|_| DomainMatcherSetError::TooLarge {
                names: self.len(),
                bytes: self.bytes.len(),
            })
    }

    fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    fn len(&self) -> usize {
        self.ends.len()
    }

    fn get(&self, index: usize) -> &[u8] {
        let start = index
            .checked_sub(1)
            .map_or(0, |previous| self.ends[previous] as usize);
        &self.bytes[start..self.ends[index] as usize]
    }

    fn iter(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.len()).map(|index| self.get(index))
    }
}

/// Deduplicated names in one buffer, grouped by a keyed hash: bucket `b`
/// holds the length-prefixed names in
/// `data[buckets[b - 1].end..buckets[b].end]`.
#[derive(Clone)]
struct PackedNameTable {
    data: Box<[u8]>,
    buckets: Box<[Bucket]>,
    len: usize,
    name_bytes: usize,
    key: NameHashKey,
}

/// Where a bucket's names end, and a one-word Bloom filter of their hashes:
/// a name whose filter bit is clear is not in the bucket, so most misses
/// read this word and no name.
#[derive(Debug, Clone, Copy, Default)]
struct Bucket {
    end: u32,
    filter: u32,
}

/// The bucket of a hash is chosen by its low bits, its filter bit by its top
/// five.
fn filter_bit(hash: u64) -> u32 {
    1 << (hash >> 59)
}

impl PackedNameTable {
    fn build(names: NameList) -> Result<Self, DomainMatcherSetError> {
        let key = NameHashKey::random();
        if names.is_empty() {
            return Ok(Self {
                data: Box::default(),
                buckets: Box::default(),
                len: 0,
                name_bytes: 0,
                key,
            });
        }
        names.check_size(names.bytes.len())?;
        // Room for every name, duplicates included; it bounds every offset
        // below.
        let room = names.iter().map(packed_len).sum();
        names.check_size(room)?;
        let bucket_count = (names.len() / NAMES_PER_BUCKET).max(1).next_power_of_two();
        let mask = bucket_count - 1;
        // Where each bucket begins, so that every name goes straight to its
        // place: an index of the names, sorted by bucket, would take eight
        // bytes a name and three times as long.
        let mut starts = vec![0_u32; bucket_count];
        for name in names.iter() {
            starts[key.hash(name) as usize & mask] += packed_len(name) as u32;
        }
        let mut next = 0;
        for start in &mut starts {
            next += std::mem::replace(start, next);
        }
        let mut data = vec![0; room];
        let mut buckets = starts
            .iter()
            .map(|&start| Bucket {
                end: start,
                filter: 0,
            })
            .collect::<Box<[_]>>();
        let (mut len, mut name_bytes) = (0, 0);
        for name in names.iter() {
            let hash = key.hash(name);
            let start = starts[hash as usize & mask] as usize;
            let bucket = &mut buckets[hash as usize & mask];
            let end = bucket.end as usize;
            let known = bucket.filter & filter_bit(hash) != 0
                && PackedNames::new(&data[start..end]).any(|candidate| candidate == name);
            if !known {
                bucket.end = write_packed(&mut data, end, name) as u32;
                bucket.filter |= filter_bit(hash);
                len += 1;
                name_bytes += name.len();
            }
        }
        if len < names.len() {
            // A name that came twice left room behind the last of its bucket.
            let mut packed = 0;
            for (start, bucket) in starts.iter().zip(&mut buckets) {
                let names = *start as usize..bucket.end as usize;
                bucket.end = (packed + names.len()) as u32;
                data.copy_within(names, packed);
                packed = bucket.end as usize;
            }
            data.truncate(packed);
        }
        Ok(Self {
            data: data.into_boxed_slice(),
            buckets,
            len,
            name_bytes,
            key,
        })
    }

    fn len(&self) -> usize {
        self.len
    }

    fn name_bytes(&self) -> usize {
        self.name_bytes
    }

    fn heap_bytes(&self) -> usize {
        self.data.len() + size_of_val(self.buckets.as_ref())
    }

    fn contains(&self, name: &[u8]) -> bool {
        if self.len == 0 {
            return false;
        }
        let hash = self.key.hash(name);
        let bucket = hash as usize & (self.buckets.len() - 1);
        let Bucket { end, filter } = self.buckets[bucket];
        if filter & filter_bit(hash) == 0 {
            return false;
        }
        let start = bucket
            .checked_sub(1)
            .map_or(0, |previous| self.buckets[previous].end as usize);
        PackedNames::new(&self.data[start..end as usize]).any(|candidate| candidate == name)
    }

    fn iter(&self) -> PackedNames<'_> {
        PackedNames::new(&self.data)
    }
}

/// Strings in one buffer with an end offset each, in insertion order.
#[derive(Clone, Default)]
struct PackedStrings {
    bytes: Box<[u8]>,
    ends: Box<[u32]>,
}

impl PackedStrings {
    fn build(list: NameList) -> Result<Self, DomainMatcherSetError> {
        list.check_size(list.bytes.len())?;
        Ok(Self {
            bytes: list.bytes.into_boxed_slice(),
            ends: list.ends.into_boxed_slice(),
        })
    }

    fn len(&self) -> usize {
        self.ends.len()
    }

    fn byte_len(&self) -> usize {
        self.bytes.len()
    }

    fn heap_bytes(&self) -> usize {
        self.bytes.len() + self.ends.len() * size_of::<u32>()
    }

    fn iter(&self) -> impl Iterator<Item = &[u8]> {
        let mut start = 0;
        self.ends.iter().map(move |end| {
            let name = &self.bytes[start..*end as usize];
            start = *end as usize;
            name
        })
    }
}

/// Iterates length-prefixed names written by [`write_packed`].
struct PackedNames<'a> {
    data: &'a [u8],
}

impl<'a> PackedNames<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
}

impl<'a> Iterator for PackedNames<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.data.is_empty() {
            return None;
        }
        let mut len = 0usize;
        let mut shift = 0;
        let mut consumed = 0;
        for byte in self.data {
            consumed += 1;
            len |= usize::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        let (name, rest) = self.data[consumed..].split_at(len);
        self.data = rest;
        Some(name)
    }
}

/// Writes `name` behind its length at `at` and returns where it ends.
fn write_packed(data: &mut [u8], mut at: usize, name: &[u8]) -> usize {
    let mut len = name.len();
    while len >= 0x80 {
        data[at] = len as u8 | 0x80;
        len >>= 7;
        at += 1;
    }
    data[at] = len as u8;
    at += 1;
    data[at..at + name.len()].copy_from_slice(name);
    at + name.len()
}

/// What [`write_packed`] writes for `name`.
fn packed_len(name: &[u8]) -> usize {
    len_prefix_size(name.len()) + name.len()
}

fn len_prefix_size(len: usize) -> usize {
    let bits = usize::BITS - len.leading_zeros();
    bits.div_ceil(7).max(1) as usize
}

pub(crate) fn lowercase_ascii(value: &str) -> Cow<'_, str> {
    if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(value.to_ascii_lowercase())
    } else {
        Cow::Borrowed(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASHED_FROM: usize = DomainPatternSet::HASHED_FROM;

    fn build(full: &[&str], suffix: &[&str], keyword: &[&str], regex: &[&str]) -> DomainPatternSet {
        let mut builder = DomainPatternSet::builder();
        for name in full {
            builder.insert_full(name, DomainNameMode::Routing);
        }
        for name in suffix {
            builder.insert_suffix(name, DomainNameMode::Routing);
        }
        for keyword in keyword {
            builder.insert_keyword(keyword);
        }
        for pattern in regex {
            builder.insert_regex(&RegexMatcher::new(*pattern).unwrap());
        }
        builder.build().unwrap()
    }

    fn packed_data(table: &NameTable) -> &[u8] {
        match table {
            NameTable::Packed(table) => &table.data,
            NameTable::Hashed(_) => panic!("a table of hashes"),
        }
    }

    #[test]
    fn length_prefixes_round_trip_across_varint_widths() {
        for len in [0, 1, 0x7f, 0x80, 0x3fff, 0x4000, 70_000] {
            let long = vec![b'a'; len];
            let mut data = vec![0; packed_len(&long) + packed_len(b"z")];
            let end = write_packed(&mut data, 0, &long);
            assert_eq!(end, len_prefix_size(len) + len, "len {len}");
            assert_eq!(write_packed(&mut data, end, b"z"), data.len());
            let names = PackedNames::new(&data).collect::<Vec<_>>();
            assert_eq!(names.len(), 2);
            assert_eq!(names[0].len(), len);
            assert_eq!(names[1], b"z");
        }
    }

    #[test]
    fn packed_tables_deduplicate_and_find_every_name() {
        let names = (0..5_000)
            .map(|index| format!("Host-{index}.Example"))
            .collect::<Vec<_>>();
        let mut builder = DomainPatternSet::builder();
        for name in names.iter().chain(names.iter().take(100)) {
            builder.insert_full(name, DomainNameMode::Routing);
        }
        builder.insert_full(&"x".repeat(300), DomainNameMode::Routing);
        let set = builder.build().unwrap();

        assert_eq!(set.source_count(), 5_101);
        assert_eq!(set.full_count(), 5_001);
        assert_eq!(
            set.pattern_bytes(),
            names.iter().map(String::len).sum::<usize>() + 300
        );
        for name in &names {
            assert!(set.matches(name), "{name}");
            assert!(set.matches(&name.to_ascii_uppercase()), "{name}");
            assert!(!set.matches(&format!("www.{name}")), "{name}");
        }
        assert!(set.matches(&"X".repeat(300)));
        assert!(!set.matches(&"x".repeat(299)));
        assert!(!set.matches("host-5000.example"));
        assert_eq!(set.full_names().count(), 5_001);
    }

    /// Names that come again are dropped wherever they stand, and the room
    /// they were given is closed: the tables are those of the names once.
    #[test]
    fn repeated_names_leave_no_room_behind() {
        let names = (0..3_000)
            .map(|index| format!("{}host-{index}.example", "x".repeat(index % 140)))
            .collect::<Vec<_>>();
        let list = |names: &mut dyn Iterator<Item = &String>| {
            let mut builder = DomainPatternSet::builder();
            for name in names {
                builder.insert_full(name, DomainNameMode::Routing);
            }
            builder.build().unwrap()
        };
        let once = list(&mut names.iter());
        let thrice = list(&mut names.iter().chain(names.iter().rev()).chain(&names));
        let one = list(&mut std::iter::repeat_n(&names[139], 20_000));

        assert_eq!((once.source_count(), once.full_count()), (3_000, 3_000));
        assert_eq!((thrice.source_count(), thrice.full_count()), (9_000, 3_000));
        assert_eq!(thrice.pattern_bytes(), once.pattern_bytes());
        assert_eq!(
            packed_data(&thrice.full).len(),
            packed_data(&once.full).len()
        );
        assert_eq!((one.source_count(), one.full_count()), (20_000, 1));
        assert_eq!(packed_data(&one.full).len(), names[139].len() + 2);
        for set in [&once, &thrice] {
            let mut held = set.full_names().collect::<Vec<_>>();
            held.sort_unstable();
            let mut wanted = names.iter().map(String::as_bytes).collect::<Vec<_>>();
            wanted.sort_unstable();
            assert_eq!(held, wanted);
            for name in &names {
                assert!(set.matches(name), "{name}");
                assert!(!set.matches(&format!("{name}s")), "{name}");
            }
        }
        assert!(one.matches(&names[139]));
        assert!(!one.matches(&names[138]));
    }

    #[test]
    fn a_list_whose_offsets_do_not_fit_is_refused() {
        let mut list = NameList::default();
        list.push_lowercase("a.example");
        assert!(list.check_size(u32::MAX as usize).is_ok());
        #[cfg(target_pointer_width = "64")]
        assert!(matches!(
            list.check_size(u32::MAX as usize + 1),
            Err(DomainMatcherSetError::TooLarge { names: 1, bytes: 9 })
        ));
    }

    #[test]
    fn suffixes_keywords_and_regexes_follow_the_matcher_semantics() {
        let set = build(
            &["Exact.TEST", "dotted.test."],
            &["Example.com", "corp", ".lead.test", ""],
            &["Kw-X", "zz"],
            &[r"^api\.[a-z]+\.test$"],
        );
        assert_eq!(set.source_count(), 9);
        assert!(set.matches("exact.test"));
        assert!(!set.matches("www.exact.test"));
        assert!(set.matches("dotted.test."));
        assert!(!set.matches("dotted.test"));
        assert!(set.matches("a.b.EXAMPLE.com"));
        assert!(!set.matches("notexample.com"));
        assert!(set.matches("intranet.corp"));
        assert!(set.matches("x..lead.test"));
        assert!(set.matches("www.lead.test"));
        assert!(!set.matches("lead.test"));
        assert!(set.matches("trailing.dot."));
        assert!(set.matches(""));
        assert!(set.matches("a-KW-x-b"));
        assert!(set.matches("buzz.invalid"));
        assert!(set.matches("API.svc.test"));
        assert!(!set.matches("other.invalid"));
        assert_eq!(set.keywords().collect::<Vec<_>>(), [&b"kw-x"[..], b"zz"]);
        assert_eq!(
            set.regex_patterns().collect::<Vec<_>>(),
            [r"^api\.[a-z]+\.test$"]
        );
    }

    #[test]
    fn dns_mode_trims_trailing_dots_from_full_and_suffix_names() {
        let mut builder = DomainPatternSet::builder();
        builder.insert_full("dotted.test.", DomainNameMode::Dns);
        builder.insert_suffix("trailing.example..", DomainNameMode::Dns);
        let set = builder.build().unwrap();
        assert!(set.matches("dotted.test"));
        assert!(!set.matches("dotted.test."));
        assert!(set.matches("a.trailing.example"));
    }

    #[test]
    fn empty_set_matches_nothing() {
        let set = DomainPatternSet::builder().build().unwrap();
        assert!(set.is_empty());
        assert!(!set.matches(""));
        assert!(!set.matches("example.com"));
        assert_eq!(set.pattern_bytes(), 0);
        assert_eq!(set.heap_size_estimate(), 0);
    }

    #[test]
    fn packed_names_cost_less_than_one_allocation_per_name() {
        let mut builder = DomainPatternSet::builder();
        let mut name_bytes = 0;
        for index in 0..73_515 {
            let name = format!("blocked-{index}.example");
            name_bytes += name.len();
            builder.insert_suffix(&name, DomainNameMode::Routing);
        }
        let set = builder.build().unwrap();
        let heap = set.heap_size_estimate();
        eprintln!("73515 suffixes: {name_bytes} name bytes, {heap} heap bytes");
        // One length byte per name plus at most two eight-byte buckets per
        // `NAMES_PER_BUCKET` names.
        assert!(heap <= name_bytes + 73_515 + 73_515 * 2 * 8 / NAMES_PER_BUCKET);
        assert!(set.matches("www.blocked-73514.example"));
        assert!(!set.matches("blocked-73515.example"));
    }

    /// Names no two of which are alike, of real lengths, under labels and
    /// endings that repeat.
    fn random_names(seed: u64, count: usize) -> Vec<String> {
        let mut state = seed;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        (0..count)
            .map(|index| {
                let label = (0..3 + next() % 14)
                    .map(|_| char::from(b'a' + (next() % 26) as u8))
                    .collect::<String>();
                let ending = ["com", "net", "org", "co.example"][(next() % 4) as usize];
                format!("{label}{index}.{ending}")
            })
            .collect()
    }

    /// `full` and `suffix` as the loader builds them: told how many are to
    /// come, so that a long list is kept as hashes.
    fn reserved(full: &[String], suffix: &[String]) -> DomainPatternSet {
        let mut builder = DomainPatternSet::builder();
        let bytes = |names: &[String]| names.iter().map(String::len).sum();
        builder.reserve_full(full.len(), bytes(full));
        builder.reserve_suffix(suffix.len(), bytes(suffix));
        fill(builder, full, suffix)
    }

    /// The same names with nothing said beforehand: always packed.
    fn unreserved(full: &[String], suffix: &[String]) -> DomainPatternSet {
        fill(DomainPatternSet::builder(), full, suffix)
    }

    fn fill(
        mut builder: DomainPatternSetBuilder,
        full: &[String],
        suffix: &[String],
    ) -> DomainPatternSet {
        for name in full {
            builder.insert_full(name, DomainNameMode::Routing);
        }
        for name in suffix {
            builder.insert_suffix(name, DomainNameMode::Routing);
        }
        builder.build().unwrap()
    }

    #[test]
    fn a_table_of_hashes_answers_as_the_packed_table_does() {
        let full = random_names(1, HASHED_FROM + 5_000);
        let suffix = random_names(2, HASHED_FROM + 5_000);
        let hashed = reserved(&full, &suffix);
        let packed = unreserved(&full, &suffix);
        assert_eq!(hashed.hashed_source_count(), full.len() + suffix.len());
        assert_eq!(packed.hashed_source_count(), 0);
        assert_eq!(hashed.full_count(), packed.full_count());
        assert_eq!(hashed.suffix_count(), packed.suffix_count());

        for name in &full {
            for probe in [name.clone(), name.to_ascii_uppercase()] {
                assert!(hashed.matches(&probe), "{probe}");
            }
        }
        for name in &suffix {
            for probe in [
                name.clone(),
                name.to_ascii_uppercase(),
                format!("www.{name}"),
                format!("A.b.{name}"),
            ] {
                assert!(hashed.matches(&probe), "{probe}");
            }
        }
        // Children of a full name, parents and lookalikes of both.
        for name in full.iter().chain(&suffix).step_by(37) {
            for probe in [
                format!("www.{name}"),
                format!("x{name}"),
                format!("{name}."),
                name.split_once('.').unwrap().1.to_owned(),
            ] {
                assert_eq!(hashed.matches(&probe), packed.matches(&probe), "{probe}");
            }
        }
        for name in random_names(3, 200_000) {
            let probe = format!("other-{name}");
            assert!(!hashed.matches(&probe), "{probe}");
        }
    }

    #[test]
    fn hashes_are_taken_from_the_threshold_on() {
        let names = random_names(4, HASHED_FROM);
        let name_bytes = names.iter().map(String::len).sum::<usize>();
        let below = &names[1..];

        for (full, suffix) in [(below, &[][..]), (&[][..], below)] {
            let set = reserved(full, suffix);
            assert_eq!(set.hashed_source_count(), 0);
            assert_eq!(set.pattern_bytes(), name_bytes - names[0].len());
        }
        for (full, suffix) in [(&names[..], &[][..]), (&[][..], &names[..])] {
            let set = reserved(full, suffix);
            assert_eq!(set.hashed_source_count(), HASHED_FROM);
            assert_eq!(set.source_count(), HASHED_FROM);
            assert_eq!(set.pattern_bytes(), HASHED_FROM * 8);
            // Eight bytes a name and the index over them.
            assert!(set.heap_size_estimate() <= HASHED_FROM * 9);
            assert!(set.matches(&names[0]) && set.matches(&names[HASHED_FROM - 1]));
        }
        // The kinds are counted apart.
        let set = reserved(&names, below);
        assert_eq!(set.hashed_source_count(), HASHED_FROM);
        assert!(set.matches(&format!("www.{}", names[9])));
    }

    #[test]
    fn repeats_across_a_long_list_are_dropped() {
        let names = random_names(5, HASHED_FROM);
        let thrice = names
            .iter()
            .chain(names.iter().rev())
            .chain(&names)
            .cloned()
            .collect::<Vec<_>>();
        let once = reserved(&[], &names);
        let repeated = reserved(&[], &thrice);

        assert_eq!(repeated.source_count(), 3 * HASHED_FROM);
        assert_eq!(repeated.hashed_source_count(), 3 * HASHED_FROM);
        assert_eq!(repeated.suffix_count(), HASHED_FROM);
        assert_eq!(repeated.pattern_bytes(), once.pattern_bytes());
        assert_eq!(repeated.heap_size_estimate(), once.heap_size_estimate());
        assert!(names.iter().all(|name| repeated.matches(name)));
    }

    #[test]
    fn a_long_list_stands_beside_keywords_and_regexes() {
        let names = random_names(6, HASHED_FROM);
        let mut builder = DomainPatternSet::builder();
        builder.reserve_suffix(names.len(), 0);
        for name in &names {
            // Upper case in the list is lowered before it is hashed.
            builder.insert_suffix(&name.to_ascii_uppercase(), DomainNameMode::Routing);
        }
        builder.insert_suffix(".Lead.test", DomainNameMode::Routing);
        builder.insert_full("few.test", DomainNameMode::Routing);
        builder.insert_keyword("kw-x");
        builder.insert_regex(&RegexMatcher::new(r"^api\.[a-z]+\.test$").unwrap());
        let set = builder.build().unwrap();

        assert_eq!(set.source_count(), HASHED_FROM + 4);
        assert_eq!(set.hashed_source_count(), HASHED_FROM + 1);
        assert_eq!(set.full_count(), 1);
        for probe in [
            names[7].as_str(),
            "x..lead.test",
            "www.lead.test",
            "few.test",
            "a-kw-x-b",
            "API.svc.test",
        ] {
            assert!(set.matches(probe), "{probe}");
        }
        for probe in ["lead.test", "www.few.test", "other.invalid", ""] {
            assert!(!set.matches(probe), "{probe}");
        }
    }

    #[test]
    fn a_table_reserved_for_many_names_and_given_none_matches_nothing() {
        let mut builder = DomainPatternSet::builder();
        builder.reserve_full(HASHED_FROM, 0);
        let set = builder.build().unwrap();
        assert!(set.is_empty());
        assert!(!set.matches("") && !set.matches("example.com"));
        assert_eq!(set.heap_size_estimate(), 0);
    }

    /// Nanoseconds a lookup, packed against hashes, at 300,000 suffixes:
    /// `cargo test -p xray-routing --release lookup_cost -- --ignored --nocapture`.
    #[test]
    #[ignore = "a measurement, printed"]
    fn lookup_cost_of_packed_and_hashed_tables() {
        let names = random_names(7, 300_000);
        let hits = names
            .iter()
            .step_by(3)
            .map(|name| format!("www.{name}"))
            .collect::<Vec<_>>();
        let misses = random_names(8, hits.len())
            .iter()
            .map(|name| format!("www.other-{name}"))
            .collect::<Vec<_>>();
        for (label, set) in [
            ("packed", unreserved(&[], &names)),
            ("hashed", reserved(&[], &names)),
        ] {
            for (kind, probes, expected) in [("hit", &hits, hits.len()), ("miss", &misses, 0)] {
                let started = std::time::Instant::now();
                let mut matched = 0;
                for _ in 0..10 {
                    matched += probes.iter().filter(|probe| set.matches(probe)).count();
                }
                let each = started.elapsed().as_nanos() / (10 * probes.len() as u128);
                assert_eq!(matched, 10 * expected);
                eprintln!(
                    "{label} {kind}: {each} ns a lookup, {} bytes held",
                    set.heap_size_estimate()
                );
            }
        }
    }
}
