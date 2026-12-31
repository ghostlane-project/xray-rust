//! The bytes a stack holds for its flows: what came and nobody has read, and
//! what was written and has not arrived.
//!
//! They lie in blocks that are there only while bytes lie in them, so a flow
//! that is quiet holds none, and a flow that is not holds little more than its
//! bytes. The blocks of all flows are counted together, and no flow holds more
//! than an equal part of what is free ([`Holding`]): one whose application has
//! stopped reading fills half of the memory at most, and however many there
//! are of those, something is left for the next one.

use crate::pages::Pages;
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
};
use tokio::io::ReadBuf;

/// A block for a flow with much to hold. It is a mapping of its own where
/// there are mappings, so that its pages leave the process with it.
const LARGE: usize = 64 * 1024;
/// The sizes of the others, from the allocator: as large as what a flow holds
/// already, within these, and smaller when little is free.
const SMALLEST: usize = 512;
const SMALL: usize = 8 * 1024;
/// A flow that holds more than this gets large blocks.
const LARGE_FROM: usize = 2 * SMALL;

/// What all flows hold, and what they may.
#[derive(Debug)]
pub(super) struct Memory {
    limit: usize,
    held: AtomicUsize,
    /// How many hold anything, each way for itself.
    holders: AtomicUsize,
    pub(super) spare: Spare,
}

impl Memory {
    pub(super) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            held: AtomicUsize::new(0),
            holders: AtomicUsize::new(0),
            // Enough that a few flows in full swing find a block, and little
            // beside what they hold.
            spare: Spare::new((limit / (64 * LARGE)).max(4)),
        })
    }

    pub(super) fn held(&self) -> usize {
        self.held.load(Ordering::Relaxed)
    }

    fn free(&self) -> usize {
        self.limit.saturating_sub(self.held())
    }
}

/// What one flow holds one way.
#[derive(Debug)]
pub(super) struct Holding {
    memory: Arc<Memory>,
    held: usize,
}

impl Holding {
    pub(super) fn of(memory: &Arc<Memory>) -> Self {
        Self {
            memory: Arc::clone(memory),
            held: 0,
        }
    }

    pub(super) fn held(&self) -> usize {
        self.held
    }

    /// Whether it may be more: not beyond an equal part of what is free.
    pub(super) fn has_room(&self) -> bool {
        self.held < self.memory.free() / self.holders()
    }

    /// How much more that can be if nothing else changes.
    pub(super) fn room(&self) -> usize {
        let holders = self.holders();
        let free = self.memory.free();
        free.saturating_sub(holders * self.held) / (holders + 1)
    }

    /// How many share what is free, this one among them.
    fn holders(&self) -> usize {
        self.memory.holders.load(Ordering::Relaxed) + usize::from(self.held == 0)
    }

    pub(super) fn take(&mut self, bytes: usize) {
        if self.held == 0 && bytes != 0 {
            self.memory.holders.fetch_add(1, Ordering::Relaxed);
        }
        self.held += bytes;
        self.memory.held.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(super) fn give(&mut self, bytes: usize) {
        self.held -= bytes;
        if self.held == 0 && bytes != 0 {
            self.memory.holders.fetch_sub(1, Ordering::Relaxed);
        }
        self.memory.held.fetch_sub(bytes, Ordering::Relaxed);
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        self.give(self.held);
    }
}

/// Large blocks nobody uses, kept for the next one: a flow in full swing goes
/// through one every few microseconds, and a new mapping has every page of it
/// made and cleared by the system.
#[derive(Debug)]
pub(super) struct Spare {
    keep: usize,
    /// How many there are, for who only asks whether there are any.
    count: AtomicUsize,
    blocks: Mutex<SpareBlocks>,
}

#[derive(Debug, Default)]
struct SpareBlocks {
    free: Vec<Pages>,
    /// The fewest there were since the last look: so many are not needed.
    idle: usize,
}

impl Spare {
    fn new(keep: usize) -> Self {
        Self {
            keep,
            count: AtomicUsize::new(0),
            blocks: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, SpareBlocks> {
        self.blocks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(&self) -> Pages {
        let mut blocks = self.lock();
        // The one used last: the others sink to the front, to be let go.
        let block = blocks.free.pop();
        blocks.idle = blocks.idle.min(blocks.free.len());
        self.count.store(blocks.free.len(), Ordering::Relaxed);
        drop(blocks);
        block.unwrap_or_else(|| Pages::new(LARGE))
    }

    fn give(&self, block: Pages) {
        let mut blocks = self.lock();
        if blocks.free.len() < self.keep {
            blocks.free.push(block);
            self.count.store(blocks.free.len(), Ordering::Relaxed);
        }
    }

    /// Lets go of the blocks nobody has used since the last look.
    pub(super) fn review(&self) {
        let mut blocks = self.lock();
        let idle = blocks.idle;
        let unused: Vec<_> = blocks.free.drain(..idle).collect();
        blocks.idle = blocks.free.len();
        self.count.store(blocks.free.len(), Ordering::Relaxed);
        drop(blocks);
        drop(unused);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.count.load(Ordering::Relaxed) == 0
    }
}

/// Bytes `from..to` of what a block of memory can hold.
#[derive(Debug)]
struct Block {
    pages: Pages,
    /// The place in the stream of the first byte it holds or held.
    at: u64,
    from: usize,
    to: usize,
}

impl Block {
    /// One for a flow that has `bytes` with those that are to go into it.
    fn new(holding: &mut Holding, bytes: usize, at: u64) -> Self {
        let free = holding.memory.free() / 2;
        let pages = if bytes > LARGE_FROM && free >= LARGE {
            holding.memory.spare.take()
        } else {
            let size = bytes.min(free).next_power_of_two();
            Pages::new(size.clamp(SMALLEST, SMALL))
        };
        holding.take(pages.len());
        Self {
            pages,
            at,
            from: 0,
            to: 0,
        }
    }

    fn let_go(self, holding: &mut Holding) {
        holding.give(self.pages.len());
        if self.pages.len() == LARGE {
            holding.memory.spare.give(self.pages);
        }
    }

    fn bytes(&self) -> &[u8] {
        &self.pages.as_slice()[self.from..self.to]
    }

    /// Takes as many of `bytes` as fit.
    fn fill(&mut self, bytes: &[u8]) -> usize {
        let room = &mut self.pages.as_mut_slice()[self.to..];
        let count = room.len().min(bytes.len());
        room[..count].copy_from_slice(&bytes[..count]);
        self.to += count;
        count
    }

    /// The place in the stream after its last byte.
    fn end(&self) -> u64 {
        self.at + self.to as u64
    }
}

/// A part of a stream: its bytes from one place to another, in order. The
/// memory for them is counted with the holding every change is told.
#[derive(Debug)]
pub(super) struct Chain {
    blocks: VecDeque<Block>,
    start: u64,
    end: u64,
}

impl Chain {
    /// None yet, and the first will be the one at `at`.
    pub(super) fn new(at: u64) -> Self {
        Self {
            blocks: VecDeque::new(),
            start: at,
            end: at,
        }
    }

    pub(super) fn start(&self) -> u64 {
        self.start
    }

    pub(super) fn end(&self) -> u64 {
        self.end
    }

    pub(super) fn len(&self) -> usize {
        (self.end - self.start) as usize
    }

    pub(super) fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Adds `bytes` at the end.
    pub(super) fn push(&mut self, mut bytes: &[u8], holding: &mut Holding) {
        while !bytes.is_empty() {
            let taken = self.blocks.back_mut().map_or(0, |block| block.fill(bytes));
            if taken == 0 {
                if self.blocks.is_empty() {
                    // Most flows and most pieces never have a second one.
                    self.blocks.reserve_exact(1);
                }
                let block = Block::new(holding, self.len() + bytes.len(), self.end);
                self.blocks.push_back(block);
                continue;
            }
            self.end += taken as u64;
            bytes = &bytes[taken..];
        }
    }

    /// Adds what is in `other`, which begins where this one ends or before
    /// and has the same holding.
    pub(super) fn join(&mut self, mut other: Self, holding: &mut Holding) {
        debug_assert!(other.start <= self.end);
        other.release(self.end, holding);
        if !other.is_empty() {
            self.end = other.end;
            self.blocks.append(&mut other.blocks);
        }
    }

    /// Copies the bytes from `at` on over `out`; all of them are there.
    pub(super) fn copy(&self, at: u64, mut out: &mut [u8]) {
        let first = self.blocks.partition_point(|block| block.end() <= at);
        let mut skip = at;
        for block in self.blocks.range(first..) {
            if out.is_empty() {
                break;
            }
            let bytes = &block.bytes()[(skip - block.at) as usize - block.from..];
            let count = bytes.len().min(out.len());
            out[..count].copy_from_slice(&bytes[..count]);
            out = &mut out[count..];
            skip += count as u64;
        }
        debug_assert!(out.is_empty(), "the bytes asked for are there");
    }

    /// Hands over as many bytes as `out` has room for.
    pub(super) fn read(&mut self, out: &mut ReadBuf<'_>, holding: &mut Holding) {
        let mut read = 0;
        for block in &self.blocks {
            let bytes = block.bytes();
            let count = bytes.len().min(out.remaining());
            out.put_slice(&bytes[..count]);
            read += count;
            if out.remaining() == 0 {
                break;
            }
        }
        self.release(self.start + read as u64, holding);
    }

    /// Lets go of what comes before `to`.
    pub(super) fn release(&mut self, to: u64, holding: &mut Holding) {
        if to <= self.start {
            return;
        }
        self.start = to.min(self.end);
        while let Some(front) = self.blocks.front_mut() {
            if self.start < front.end() {
                front.from = (self.start - front.at) as usize;
                return;
            }
            if let Some(front) = self.blocks.pop_front() {
                front.let_go(holding);
            }
        }
        // What held a list of blocks need not keep the list.
        if self.blocks.capacity() > 1 {
            self.blocks = VecDeque::new();
        }
    }

    /// Lets go of everything; what is added next is the byte at the end.
    pub(super) fn clear(&mut self, holding: &mut Holding) {
        self.release(self.end, holding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    /// Takes as much as it may, a segment at a time.
    fn fill(holding: &mut Holding) -> usize {
        while holding.has_room() {
            holding.take(1024);
        }
        holding.held
    }

    /// Those that never give anything back leave something to the next one,
    /// as many as they are and in whatever order they come.
    #[test]
    fn something_is_always_left_for_the_next_one() {
        let memory = Memory::new(8 * MIB);
        let mut one_by_one = Vec::new();
        for others in 0..50 {
            let mut holding = Holding::of(&memory);
            let room = holding.room();
            let held = fill(&mut holding);
            assert!(held.abs_diff(room) <= 1024, "{room} told, {held} taken");
            let free = memory.free();
            assert!(free >= 8 * MIB / (others + 2) - 64 * 1024, "{free}");
            one_by_one.push(holding);
        }
        drop(one_by_one);
        assert_eq!(
            (memory.held(), memory.holders.load(Ordering::Relaxed)),
            (0, 0)
        );

        let mut together: Vec<_> = (0..50).map(|_| Holding::of(&memory)).collect();
        while together.iter().any(Holding::has_room) {
            for holding in together.iter_mut().filter(|holding| holding.has_room()) {
                holding.take(1024);
            }
        }
        assert!(memory.free() >= 4 * MIB - 64 * 1024);
    }

    /// The bytes that went in come out, whatever the pieces, and the memory
    /// for them goes as they do.
    #[test]
    fn a_chain_is_the_bytes_that_were_added() {
        let memory = Memory::new(8 * MIB);
        let mut holding = Holding::of(&memory);
        let data: Vec<u8> = (0..500_000).map(|n| (n * 13 + n / 251) as u8).collect();
        let mut chain = Chain::new(77);
        let mut added = 0;
        let mut size = 1;
        while added < data.len() {
            let piece = &data[added..data.len().min(added + size)];
            chain.push(piece, &mut holding);
            added += piece.len();
            size = size * 3 % 40_009;
            assert!(holding.held < 2 * added + 2 * LARGE);
        }
        for (at, len) in [
            (0, 1),
            (511, 2),
            (16_000, 70_000),
            (499_999, 1),
            (3, 499_997),
        ] {
            let mut out = vec![0; len];
            chain.copy(77 + at as u64, &mut out);
            assert!(out == data[at..at + len]);
        }
        let mut read = Vec::new();
        for most in [1, 700, 100_000].into_iter().cycle() {
            let mut space = vec![0; most];
            let mut out = ReadBuf::new(&mut space);
            chain.read(&mut out, &mut holding);
            if out.filled().is_empty() {
                break;
            }
            read.extend_from_slice(out.filled());
            assert!(holding.held <= data.len() - read.len() + 2 * LARGE);
        }
        assert!(read == data);
        assert!(chain.is_empty());
        assert_eq!((chain.end(), memory.held()), (500_077, 0));
    }

    /// Few bytes do not take a large block, and none does when little is free.
    #[test]
    fn a_block_is_as_large_as_what_it_is_for() {
        let memory = Memory::new(MIB);
        let mut holding = Holding::of(&memory);
        let mut chain = Chain::new(0);
        chain.push(b"x", &mut holding);
        assert_eq!(holding.held, SMALLEST);
        chain.push(&[0; 1000], &mut holding);
        assert_eq!(holding.held, SMALLEST + 1024);
        chain.push(&[0; 100_000], &mut holding);
        assert!(holding.held < 2 * LARGE + 2 * 1024);
        let mut others = Holding::of(&memory);
        others.take(memory.free() - 10_000);
        let held = holding.held;
        chain.push(&[0; 50_000], &mut holding);
        assert!(holding.held - held < 40_000);
    }

    #[test]
    fn blocks_nobody_uses_are_let_go_after_a_while() {
        let memory = Memory::new(8 * MIB);
        let mut holding = Holding::of(&memory);
        let mut chain = Chain::new(0);
        chain.push(&[0; MIB], &mut holding);
        chain.clear(&mut holding);
        assert_eq!(memory.spare.lock().free.len(), 4, "a few are kept");
        memory.spare.review();
        chain.push(&[0; 2 * LARGE], &mut holding);
        chain.clear(&mut holding);
        // Two of them were used since the last look, two were not.
        memory.spare.review();
        assert_eq!(memory.spare.lock().free.len(), 2);
        assert!(!memory.spare.is_empty());
        memory.spare.review();
        assert!(memory.spare.is_empty());
    }
}
