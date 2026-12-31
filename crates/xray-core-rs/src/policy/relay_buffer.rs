//! What one relay direction reads into.
//!
//! A direction owns no buffer. For each read it borrows one from the
//! process's pool, sized for that read, and gives it back as soon as the
//! read's bytes are written, or at once when the read finds nothing: a quiet
//! flow holds no payload buffer at all, and a busy one only for the moment
//! a read and its write take.
//!
//! A read takes what the stream has ready: after the first read brings bytes
//! and leaves room in the buffer, it reads again into the rest of the same
//! buffer, until the stream has nothing more right now, the buffer is full,
//! or the stream ends or fails. A TLS session may hand over one record's
//! plaintext per socket read however large the buffer is, so without this a
//! busy download left in pieces of one record each, and the size below never
//! grew. A buffer with less than an eighth of it left is full: what comes
//! next in bulk is a record or a chunk of 16 KiB, and a piece of one to fill
//! the last bytes would have its reader keep the rest of it.
//!
//! A read does not wait for more: what is ready is returned at once. The one
//! exception is a direction that moves fast and gets its bytes in small
//! pieces, as the streams of one QUIC connection do when many of them load at
//! once. Each piece written by itself is a segment of its own to the program,
//! which costs more than all else about it, so such a direction gathers
//! [`GATHER`] bytes first, or [`GATHER_KEPT`] where the writer's system puts
//! together what it is given ([`super::pieces`]), and the caller bounds the
//! wait ([`RelayBuffer::time_is_up`]). It holds a buffer meanwhile, and so
//! does each of its kind at the same moment: one of the size it gathers, and
//! the larger one its read began in goes back at once.
//!
//! An end or an error that follows bytes is kept and returned by the next
//! read, after those bytes have been written, so no byte is lost and no error
//! is dropped. Once a reader has given its end or an error, the buffer never
//! polls it again: that holds for the end it keeps after bytes, and a caller
//! that wants the end together with the bytes takes it with
//! [`RelayBuffer::take_end`]. The buffer and its budget are those the first
//! read planned; filling more of it takes nothing more.
//!
//! The size of a read starts small and doubles each time a read fills it,
//! up to the cap, as a direction that grew its own buffer did; a read that
//! brings no more than half of what it could take, counting everything it
//! gathered, sets the next size from what it brought, so a burst's size does
//! not outlive the burst. A read that had to wait for its pieces leaves the
//! size at what it gathers.
//!
//! Bytes beyond the flow's floor come out of the process's byte budget
//! ([`xray_transport::memory_budget`]): a read takes them for its buffer
//! before it borrows it, and so does what the direction wrote that its
//! writer may still hold, until the writer is flushed. When the budget is
//! spent a direction reads less, down to its floor, and when even the floor
//! is taken by unflushed bytes it flushes before it reads again. It never
//! allocates past the budget.
//!
//! Buffer sizes are powers of two from 1 KiB to 1 MiB. The pool keeps a few
//! freed buffers of up to 128 KiB for the next read (`kept_bytes`), each
//! thread one beside the pool's lists. A buffer on a list is not kept for
//! good: one no direction takes for five to ten seconds is given up, and its
//! memory leaves the process. [`relieve`] lets go of all of them at once.

use std::cell::Cell;
use std::io;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, ReadBuf};
use xray_transport::memory_budget::{BudgetPermits, ByteBudget};
use xray_transport::MemoryClass;

/// The largest buffer the pool keeps: one read of the default cap. A larger
/// one (a `bufferSize` above 128 KiB) is freed when it comes back.
pub(super) const LENT_BUFFER_SIZE: usize = super::DEFAULT_COPY_BUFFER_SIZE;

/// The smallest buffer: [`super::MIN_COPY_BUFFER_SIZE`], 1 KiB.
const SMALLEST_CLASS_SHIFT: u32 = 10;
/// Classes from 1 KiB to [`super::MAX_COPY_BUFFER_SIZE`], 1 MiB: 11.
const CLASSES: usize = 11;

/// Free buffer bytes the process keeps for the next read, by memory class:
/// sixty-four 128 KiB buffers (8 MiB), and on a constrained host four
/// (512 KiB). Kept bytes are those in the pool's lists and in the threads'
/// spares together.
const KEPT_BYTES: usize = 64 * LENT_BUFFER_SIZE;
const KEPT_BYTES_CONSTRAINED: usize = 4 * LENT_BUFFER_SIZE;

/// How often the pool looks at its free buffers. Those no direction took
/// between two looks are given up, so a free buffer lasts this long at least
/// and twice this long at most.
const AGEING_PERIOD: Duration = Duration::from_secs(5);

/// The smallest buffer that is a mapping of its own on unix.
#[cfg(unix)]
const MAPPED_FROM: usize = 64 * 1024;

/// Bytes of the buffers that are mappings now, lent and free.
static MAPPED_BYTES: AtomicUsize = AtomicUsize::new(0);

fn kept_bytes(class: MemoryClass) -> usize {
    match class {
        MemoryClass::Standard => KEPT_BYTES,
        MemoryClass::Constrained => KEPT_BYTES_CONSTRAINED,
    }
}

fn process_keeps() -> usize {
    kept_bytes(xray_transport::memory_class())
}

/// Whether `len` bytes fill a read of `size`: less than an eighth is left.
fn fills(len: usize, size: usize) -> bool {
    size - len < size / 8
}

/// The class of the buffer a read of `len` bytes takes.
fn class_of(len: usize) -> usize {
    let len = len.max(1 << SMALLEST_CLASS_SHIFT).next_power_of_two();
    ((len.trailing_zeros() - SMALLEST_CLASS_SHIFT) as usize).min(CLASSES - 1)
}

fn class_len(class: usize) -> usize {
    1 << (SMALLEST_CLASS_SHIFT as usize + class)
}

/// The memory of one buffer: its class's bytes, zero when new.
///
/// On unix a buffer of [`MAPPED_FROM`] or more is a mapping of its own and
/// not a block of the allocator's. An allocator keeps a freed block of that
/// size for whoever asks next: on macOS the pages of 48 freed blocks of
/// 128 KiB were still in the process's footprint half a minute later. The
/// pages of a mapping leave it the moment it is unmapped, whichever allocator
/// the process runs.
struct Buffer {
    start: NonNull<u8>,
    class: u8,
    /// Whether `start` is a mapping. Where none was to be had, and below that
    /// size, it is a boxed slice.
    #[cfg(unix)]
    mapped: bool,
}

// SAFETY: the memory has one owner and belongs to no thread, and a shared
// reference only reads it.
unsafe impl Send for Buffer {}
// SAFETY: as above.
unsafe impl Sync for Buffer {}

impl Buffer {
    fn new(class: usize) -> Self {
        let len = class_len(class);
        #[cfg(unix)]
        if len >= MAPPED_FROM {
            // SAFETY: a private anonymous mapping where the kernel finds room
            // touches nothing the process has.
            let start = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if start != libc::MAP_FAILED {
                if let Some(start) = NonNull::new(start.cast::<u8>()) {
                    MAPPED_BYTES.fetch_add(len, Ordering::Relaxed);
                    return Self {
                        start,
                        class: class as u8,
                        mapped: true,
                    };
                }
            }
        }
        let boxed: Box<[u8]> = vec![0; len].into_boxed_slice();
        Self {
            start: NonNull::from(Box::leak(boxed)).cast(),
            class: class as u8,
            #[cfg(unix)]
            mapped: false,
        }
    }

    fn class(&self) -> usize {
        usize::from(self.class)
    }

    fn len(&self) -> usize {
        class_len(self.class())
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.mapped {
            // SAFETY: the whole of the mapping `new` made, which nothing
            // refers to any more. It cannot fail for such a range.
            unsafe { libc::munmap(self.start.as_ptr().cast(), self.len()) };
            MAPPED_BYTES.fetch_sub(self.len(), Ordering::Relaxed);
            return;
        }
        let boxed = std::ptr::slice_from_raw_parts_mut(self.start.as_ptr(), self.len());
        // SAFETY: the boxed slice `new` leaked, of this length.
        drop(unsafe { Box::from_raw(boxed) });
    }
}

impl Deref for Buffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: `start` is this many initialised bytes, which live as long
        // as `self` and which nothing else writes.
        unsafe { std::slice::from_raw_parts(self.start.as_ptr(), Buffer::len(self)) }
    }
}

impl DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as in `deref`, and `self` is borrowed alone.
        unsafe { std::slice::from_raw_parts_mut(self.start.as_ptr(), Buffer::len(self)) }
    }
}

/// The buffers no direction holds right now.
///
/// A direction takes the one of its class given back last, and a list grows
/// at that end, so the buffers a quiet process no longer needs sink to the
/// other. A task looks at the lists every [`AGEING_PERIOD`] for as long as
/// there are buffers on them, and gives up those no direction took since its
/// last look. It starts with the first buffer and ends with the last, so a
/// process whose relays are quiet has neither the buffers nor the timer. A
/// direction pays nothing for either: it reads no clock, and what it adds to
/// a list's count is done under the lock the list always took.
pub(crate) struct Pool {
    free: Mutex<Free>,
    /// Bytes in `free` and in threads' spares.
    kept: AtomicUsize,
    /// How many bytes to keep.
    keep: fn() -> usize,
    /// Whether each thread keeps the buffer it got back last beside those.
    thread_spare: bool,
    /// Moved on by [`relieve`]: a thread's spare from before is freed the
    /// next time the thread uses the pool.
    generation: AtomicUsize,
}

/// The free buffers, by class.
struct Free {
    lists: [List; CLASSES],
    /// Whether a task is ageing the lists. They hold no buffers without one.
    ageing: bool,
}

struct List {
    /// The newest last.
    buffers: Vec<Buffer>,
    /// The fewest buffers the list held since the ageing task last looked:
    /// that many, the oldest, no direction took in that time.
    untaken: usize,
}

impl Free {
    const fn new() -> Self {
        Self {
            lists: [const { List::new() }; CLASSES],
            ageing: false,
        }
    }
}

impl List {
    const fn new() -> Self {
        Self {
            buffers: Vec::new(),
            untaken: 0,
        }
    }

    fn pop(&mut self) -> Option<Buffer> {
        let buffer = self.buffers.pop()?;
        self.untaken = self.untaken.min(self.buffers.len());
        Some(buffer)
    }
}

/// A thread's spare: the buffer it got back last, and which pool's.
struct Spare {
    pool: &'static Pool,
    generation: usize,
    buffer: Option<Buffer>,
}

impl Spare {
    fn into_buffer(mut self) -> Buffer {
        let buffer = self.buffer.take().expect("a spare holds its buffer");
        self.pool.kept.fetch_sub(buffer.len(), Ordering::Relaxed);
        buffer
    }

    fn is_current(&self) -> bool {
        self.generation == self.pool.generation.load(Ordering::Relaxed)
    }

    fn len(&self) -> usize {
        self.buffer.as_ref().map_or(0, Buffer::len)
    }
}

impl Drop for Spare {
    fn drop(&mut self) {
        if let Some(buffer) = self.buffer.take() {
            self.pool.kept.fetch_sub(buffer.len(), Ordering::Relaxed);
        }
    }
}

thread_local! {
    /// The buffer this thread got back last. A stream that reads in several
    /// steps finds nothing between them many times a second, and its
    /// direction gives its buffer back each time; the direction that takes
    /// one next on this thread is most often the same one, and gets it
    /// without the lock the pool's lists need.
    static THREAD_SPARE: Cell<Option<Spare>> = const { Cell::new(None) };
}

/// The pool every relay in the process shares.
pub(crate) static PROCESS_POOL: Pool = Pool::with_spares(process_keeps);

/// Frees every buffer the process's relays keep for later, and has every
/// thread free its spare the next time it relays: for a host under memory
/// pressure. Returns the bytes freed at once.
pub(crate) fn relieve() -> usize {
    PROCESS_POOL.relieve()
}

/// The bytes of free buffers the process's relays keep now, in the pool's
/// lists and the threads' spares: at most `kept_bytes` of the host's class.
pub(crate) fn kept_now() -> usize {
    PROCESS_POOL.kept.load(Ordering::Relaxed)
}

/// The bytes of the buffers, lent and free, that are mappings now: the
/// process holds them, and its allocator does not count them.
pub(crate) fn mapped_now() -> usize {
    MAPPED_BYTES.load(Ordering::Relaxed)
}

impl Pool {
    const fn with_spares(keep: fn() -> usize) -> Self {
        Self {
            free: Mutex::new(Free::new()),
            kept: AtomicUsize::new(0),
            keep,
            thread_spare: true,
            generation: AtomicUsize::new(0),
        }
    }

    /// A pool of its own, without the threads' spares.
    #[cfg(test)]
    const fn new(keep: fn() -> usize) -> Self {
        Self {
            free: Mutex::new(Free::new()),
            kept: AtomicUsize::new(0),
            keep,
            thread_spare: false,
            generation: AtomicUsize::new(0),
        }
    }

    fn free(&self) -> MutexGuard<'_, Free> {
        self.free.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A buffer of `class`: the thread's spare, the one of that class given
    /// back last, or a new one.
    fn take(&'static self, class: usize) -> Buffer {
        #[cfg(test)]
        tests::HELD.with(|held| held.set(held.get() + class_len(class) as isize));
        if self.thread_spare {
            if let Some(buffer) = self.take_spare(class) {
                return buffer;
            }
        }
        let kept = self.free().lists[class].pop();
        match kept {
            Some(buffer) => {
                self.kept.fetch_sub(buffer.len(), Ordering::Relaxed);
                buffer
            }
            None => Buffer::new(class),
        }
    }

    fn take_spare(&'static self, class: usize) -> Option<Buffer> {
        // No spare is reachable while the thread is ending.
        let spare = THREAD_SPARE.try_with(Cell::take).ok().flatten()?;
        if !spare.is_current() {
            drop(spare);
            return None;
        }
        if std::ptr::eq(spare.pool, self) && spare.len() == class_len(class) {
            return Some(spare.into_buffer());
        }
        // Another size: it stays the thread's spare.
        let _ = THREAD_SPARE.try_with(|slot| slot.set(Some(spare)));
        None
    }

    fn give_back(&'static self, buffer: Buffer) {
        let len = Buffer::len(&buffer);
        #[cfg(test)]
        tests::HELD.with(|held| held.set(held.get() - len as isize));
        if len > LENT_BUFFER_SIZE || !self.reserve(len) {
            return;
        }
        let buffer = if self.thread_spare {
            let spare = Spare {
                pool: self,
                generation: self.generation.load(Ordering::Relaxed),
                buffer: Some(buffer),
            };
            // The thread keeps the newest; the one it kept goes to the list.
            // A thread that is ending keeps none, and the buffer is freed.
            match THREAD_SPARE.try_with(|slot| slot.replace(Some(spare))) {
                Ok(Some(displaced)) if displaced.is_current() => displaced.into_list(),
                Ok(_) | Err(_) => return,
            }
        } else {
            Some((self, buffer))
        };
        if let Some((pool, buffer)) = buffer {
            pool.push(buffer);
        }
    }

    /// Counts `len` more bytes as kept, if the pool may keep them.
    fn reserve(&self, len: usize) -> bool {
        let keep = (self.keep)();
        self.kept
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |kept| {
                (kept + len <= keep).then_some(kept + len)
            })
            .is_ok()
    }

    /// Puts a buffer already counted as kept on its list.
    fn push(&'static self, buffer: Buffer) {
        let unattended = {
            let mut free = self.free();
            free.lists[buffer.class()].buffers.push(buffer);
            !std::mem::replace(&mut free.ageing, true)
        };
        if unattended {
            self.start_ageing();
        }
    }

    /// Starts the task that ages the lists, on the runtime this thread runs.
    /// A thread that runs none has given back a buffer nothing would age, and
    /// the lists do not keep it.
    fn start_ageing(&'static self) {
        let ageing = Ageing(self);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(ageing.run());
        }
    }

    /// Gives up the free buffers no direction took since the last call, the
    /// oldest first. Returns whether any are left; with none, the pool is not
    /// ageing.
    fn age(&self) -> bool {
        let mut stale = Vec::new();
        let left = {
            let mut free = self.free();
            for list in &mut free.lists {
                stale.extend(list.buffers.drain(..list.untaken));
                list.untaken = list.buffers.len();
            }
            let left = free.lists.iter().any(|list| !list.buffers.is_empty());
            if !left {
                *free = Free::new();
            }
            left
        };
        // Freed without the lock a direction may be waiting for.
        self.let_go(stale);
        left
    }

    /// Gives up every free buffer: the task that aged them is gone.
    fn stop_ageing(&self) {
        let abandoned = std::mem::replace(&mut *self.free(), Free::new());
        self.let_go(abandoned.lists.into_iter().flat_map(|list| list.buffers));
    }

    fn relieve(&self) -> usize {
        self.generation.fetch_add(1, Ordering::Relaxed);
        // The task that ages the lists finds them empty and ends.
        let freed = std::mem::replace(&mut self.free().lists, Free::new().lists);
        self.let_go(freed.into_iter().flat_map(|list| list.buffers))
    }

    /// Frees buffers that were counted as kept, and returns their bytes.
    fn let_go(&self, buffers: impl IntoIterator<Item = Buffer>) -> usize {
        let bytes = buffers.into_iter().map(|buffer| Buffer::len(&buffer)).sum();
        self.kept.fetch_sub(bytes, Ordering::Relaxed);
        bytes
    }

    #[cfg(test)]
    fn free_buffers(&self) -> usize {
        let free = self.free();
        free.lists.iter().map(|list| list.buffers.len()).sum()
    }

    #[cfg(test)]
    fn is_ageing(&self) -> bool {
        self.free().ageing
    }
}

/// The task that ages a pool's lists, from the first buffer on them to the
/// last.
struct Ageing(&'static Pool);

impl Ageing {
    async fn run(self) {
        loop {
            tokio::time::sleep(AGEING_PERIOD).await;
            if !self.0.age() {
                // The lists are empty and know they have no task: nothing to
                // clear on the way out.
                std::mem::forget(self);
                return;
            }
        }
    }
}

impl Drop for Ageing {
    /// The task ends with buffers on the lists when its runtime shuts down,
    /// or when there was none to run it. Nothing would age them after that,
    /// so they go now; the next buffer given back starts a task on the
    /// runtime that returns it.
    fn drop(&mut self) {
        self.0.stop_ageing();
    }
}

impl Spare {
    /// The spare's buffer, still counted as kept, for its pool's list.
    fn into_list(mut self) -> Option<(&'static Pool, Buffer)> {
        let buffer = self.buffer.take()?;
        Some((self.pool, buffer))
    }
}

/// What a fast direction gathers before it writes, unless its reads take
/// less: a segment to a program on the same machine.
const GATHER: usize = 64 * 1024;
/// What it gathers where the writer's system makes whole segments of what it
/// is given: enough that a write is worth its call.
const GATHER_KEPT: usize = 32 * 1024;
/// How many times in a row a direction has to move
/// [`super::COPY_FLUSH_THRESHOLD`] within [`super::COPY_FLUSH_INTERVAL`], or to
/// get [`MANY_PIECES`] in that time, to be a fast one. Less is a page or a
/// picture, whose last piece should not wait.
const GATHER_AFTER: u8 = 4;
/// So many pieces a millisecond cost more by themselves than it does to put
/// them together, however small they are. Eight streams of a connection that
/// brings a gigabit a second get a dozen datagrams a millisecond each.
const MANY_PIECES: u8 = 2;
/// The most that is counted of how often in a row pieces were held in vain.
/// From the second time on it takes twice as long each time to be a fast
/// direction.
const IN_VAIN: u8 = 6;
/// The same byte says that pieces were held, and nothing has come since.
const HELD: u8 = 0x80;
/// And that the direction moved [`super::COPY_FLUSH_THRESHOLD`] since the time
/// was up last.
const BURST: u8 = 0x40;

/// A byte that tells one count of bytes from the next.
fn mark(count: u64) -> u8 {
    (count.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8
}

/// Every open connection holds two of these, so the counts are as small as
/// what they count allows: a read is at most [`super::MAX_COPY_BUFFER_SIZE`],
/// and unflushed bytes come out of the budget.
pub(crate) struct RelayBuffer<'p> {
    pool: &'static Pool,
    permits: BudgetPermits<'p>,
    /// The buffer of the last read, held until its bytes are written.
    borrowed: Option<Buffer>,
    /// The most a read takes at all.
    cap: u32,
    /// The most the next read takes, budget permitting.
    limit: u32,
    /// Bytes written since the writer was last flushed, which it may hold.
    unflushed: u32,
    /// Bytes moved since the direction last waited for its reader or gave
    /// way to the others of its thread.
    moved: u32,
    /// Bytes at the front of `borrowed` that a read of a fast direction has
    /// so far, less than [`GATHER`], and goes on after; 0 when no read is
    /// under way.
    gathered: u16,
    /// How many times in a row the direction moved enough to be a fast one.
    fast: u8,
    /// The pieces that came since the writer was last flushed: reads that
    /// brought something and left the reader with nothing.
    pieces: u8,
    /// How often in a row pieces were held in vain, with [`HELD`] and
    /// [`BURST`].
    vain: u8,
    /// The [`mark`] of what the other direction had delivered when the last
    /// held pieces were written.
    other: u8,
    /// Whether the writer's system puts together what it is given now.
    pub(super) writer_keeps: bool,
    /// Whether the stream's end came after bytes and is not yet told: it is
    /// by the next read, once those bytes are written.
    at_end: bool,
    /// The same of an error.
    failed: Option<io::Error>,
}

impl<'p> RelayBuffer<'p> {
    pub(crate) fn new(cap: usize, pool: &'static Pool, budget: &'p ByteBudget) -> Self {
        let cap = cap.min(super::MAX_COPY_BUFFER_SIZE);
        Self {
            pool,
            permits: BudgetPermits::new(budget),
            borrowed: None,
            limit: cap.min(super::INITIAL_COPY_BUFFER_SIZE) as u32,
            cap: cap as u32,
            unflushed: 0,
            moved: 0,
            gathered: 0,
            fast: 0,
            pieces: 0,
            vain: 0,
            other: 0,
            writer_keeps: false,
            at_end: false,
            failed: None,
        }
    }

    /// The largest read, at most the current size, whose buffer and the
    /// unflushed bytes fit in the floor and the bytes the budget gives.
    /// `None` when not even the smallest read fits.
    fn plan(&mut self) -> Option<usize> {
        let floor = self.permits.budget().floor();
        let smallest = class_len(0);
        let mut size = self.limit();
        loop {
            let buffer = class_len(class_of(size));
            let need = (self.unflushed() + buffer).saturating_sub(floor);
            if self.permits.try_hold(need) >= need {
                self.permits.stop_waiting();
                return Some(size);
            }
            if size <= smallest {
                break;
            }
            size = (buffer / 2).clamp(smallest, size);
        }
        self.permits
            .try_hold(self.unflushed().saturating_sub(floor));
        None
    }

    /// What the smallest read needs of the budget, beside the floor.
    fn smallest_need(&self) -> usize {
        let floor = self.permits.budget().floor();
        (self.unflushed() + class_len(0)).saturating_sub(floor)
    }

    /// Whether the writer has to be flushed before the next read: what it
    /// may hold leaves no room for the smallest read.
    pub(super) fn must_flush(&mut self) -> bool {
        self.unflushed > 0 && self.borrowed.is_none() && self.plan().is_none()
    }

    /// Bytes written since the writer was last flushed.
    pub(super) fn unflushed(&self) -> usize {
        self.unflushed as usize
    }

    /// The most the next read takes, budget permitting.
    fn limit(&self) -> usize {
        self.limit as usize
    }

    /// The direction moved [`super::COPY_FLUSH_THRESHOLD`] bytes in the time it
    /// has for them.
    pub(super) fn moved_much(&mut self) {
        self.vain |= BURST;
        self.fast = self.fast.saturating_add(1);
    }

    /// Whether the direction moves fast enough that its small pieces are
    /// worth putting together.
    pub(super) fn is_fast(&self) -> bool {
        let doubts = self.in_vain().saturating_sub(1);
        self.fast >= GATHER_AFTER << doubts
    }

    fn in_vain(&self) -> u8 {
        self.vain & !(HELD | BURST)
    }

    /// More came, and `other` is what the other direction delivered so far. A
    /// download goes on whether the pieces before were held or not. In a
    /// conversation the other side waits for all of an answer, and has its
    /// turn before the next one comes.
    pub(super) fn more_came(&mut self, other: u64) {
        if self.vain & HELD == 0 {
            return;
        }
        let burst = self.vain & BURST;
        if mark(other) == self.other {
            self.vain = burst;
            return;
        }
        self.vain = (self.in_vain() + 1).min(xray_transport::lab_knob!("GL_VAIN", 6) as u8) | burst;
        if self.in_vain() > 1 {
            self.fast = 0;
        }
    }

    /// What a read goes on to gather before it returns, 0 for a direction
    /// that is not fast.
    fn gathers(&self) -> usize {
        match (self.is_fast(), self.writer_keeps) {
            (false, _) => 0,
            (true, false) => GATHER,
            (true, true) => GATHER_KEPT,
        }
    }

    /// The bytes a read has gathered and not returned. Once there are some,
    /// the caller sees to it that they do not wait for long.
    pub(super) fn gathered(&self) -> usize {
        usize::from(self.gathered)
    }

    /// The time that bytes may wait is up. Ends the read that is gathering:
    /// its bytes, [`Self::filled`] until [`Self::written`], are to be written
    /// now. 0 when none is under way. The pace goes by what came in that
    /// time, with what the writer's system was given of it. `other` is what
    /// the other direction delivered so far.
    pub(super) fn time_is_up(&mut self, other: u64) -> usize {
        let len = usize::from(std::mem::take(&mut self.gathered));
        let came = if self.writer_keeps {
            len + self.unflushed()
        } else {
            len
        };
        if came > 0 {
            self.more_came(other);
        }
        // One that is not fast yet has had twice the time.
        let many = if self.is_fast() {
            if came > 0 {
                self.vain |= HELD;
                self.other = mark(other);
            }
            MANY_PIECES
        } else {
            2 * MANY_PIECES
        };
        // What is left when a burst ends is little, and says nothing of the
        // next one.
        let burst = xray_transport::lab_knob!("GL_BURSTS", 1) != 0 && self.vain & BURST != 0;
        self.vain &= !BURST;
        if came >= GATHER.min(self.cap as usize) / 2 || self.pieces >= many {
            self.fast = self.fast.saturating_add(1);
        } else if len + self.unflushed() > 0 && !burst {
            self.fast = 0;
        }
        // What was too little for its buffer is so for the next one too.
        if len > 0 && len <= self.limit() / 2 && !self.is_fast() {
            self.adapt(self.limit(), len);
        }
        len
    }

    /// Reads what the stream has ready, in one buffer. The bytes are
    /// [`Self::filled`] until [`Self::written`].
    pub(crate) fn poll_read<R: AsyncRead + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        reader: Pin<&mut R>,
    ) -> Poll<io::Result<usize>> {
        if self.gathered > 0 {
            let buffer = self.borrowed.take();
            let buffer = buffer.expect("what a read gathered is in its buffer");
            let size = self.limit().min(buffer.len());
            let from = usize::from(std::mem::take(&mut self.gathered));
            return self.fill(cx, reader, buffer, size, from);
        }
        self.give_back();
        // The end or the error that followed the last read's bytes: those
        // are written now, so it is this read's answer.
        if let Some(end) = self.take_end() {
            return Poll::Ready(end.map(|()| 0));
        }
        let size = match self.plan() {
            Some(size) => size,
            None => {
                // Woken once the budget has handed this direction the bytes
                // for its smallest read; the caller's flush makes room too.
                if !self.permits.wake_when_free(cx, self.smallest_need()) {
                    return Poll::Pending;
                }
                match self.plan() {
                    Some(size) => size,
                    None => {
                        // Taken by another holder meanwhile: wait again.
                        if self.permits.wake_when_free(cx, self.smallest_need()) {
                            cx.waker().wake_by_ref();
                        }
                        return Poll::Pending;
                    }
                }
            }
        };
        let buffer = self.pool.take(class_of(size));
        self.fill(cx, reader, buffer, size, 0)
    }

    /// Reads into the first `size` bytes of `buffer`, after the `from` bytes
    /// that are there.
    fn fill<R: AsyncRead + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut buffer: Buffer,
        size: usize,
        from: usize,
    ) -> Poll<io::Result<usize>> {
        let mut read = ReadBuf::new(&mut buffer[..size]);
        read.set_filled(from);
        let result = loop {
            let before = read.filled().len();
            match reader.as_mut().poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) if read.filled().len() == before => {
                    // A read that brings nothing into a buffer with room is
                    // the end.
                    self.at_end = before > 0;
                    break Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(())) => {
                    if fills(read.filled().len(), size) {
                        break Poll::Ready(Ok(()));
                    }
                }
                Poll::Ready(Err(error)) => {
                    if before > 0 {
                        self.failed = Some(error);
                        break Poll::Ready(Ok(()));
                    }
                    break Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    // The reader holds the waker for what comes next.
                    self.moved = 0;
                    if before == 0 {
                        break Poll::Pending;
                    }
                    if before > from {
                        self.pieces = self.pieces.saturating_add(1);
                    }
                    if before < self.gathers() {
                        self.gather(buffer, before);
                        return Poll::Pending;
                    }
                    break Poll::Ready(Ok(()));
                }
            }
        };
        match result {
            Poll::Ready(Ok(())) => {
                let len = read.filled().len();
                self.borrowed = Some(buffer);
                // The size of a read that waited for its pieces grows to what
                // the direction gathers, and no further.
                if from == 0 {
                    self.adapt(size, len);
                } else if fills(len, size) && size < self.gathers() {
                    self.limit = (2 * size).min(self.gathers()).min(self.cap as usize) as u32;
                }
                Poll::Ready(Ok(len))
            }
            Poll::Ready(Err(error)) => {
                self.pool.give_back(buffer);
                self.hold_for_unflushed();
                Poll::Ready(Err(error))
            }
            Poll::Pending => {
                self.pool.give_back(buffer);
                self.hold_for_unflushed();
                Poll::Pending
            }
        }
    }

    /// Keeps the first `len` bytes of `buffer` for the read that goes on
    /// after them, in a buffer of the size it gathers.
    fn gather(&mut self, buffer: Buffer, len: usize) {
        self.gathered = len as u16;
        let size = self.gathers().min(self.limit());
        self.limit = size as u32;
        let class = class_of(size);
        if buffer.class() <= class {
            self.borrowed = Some(buffer);
            return;
        }
        let mut smaller = self.pool.take(class);
        smaller[..len].copy_from_slice(&buffer[..len]);
        self.pool.give_back(buffer);
        self.borrowed = Some(smaller);
        let floor = self.permits.budget().floor();
        self.permits
            .try_hold((self.unflushed() + class_len(class)).saturating_sub(floor));
    }

    /// The next read's size after a read of `size` brought `len` bytes.
    fn adapt(&mut self, size: usize, len: usize) {
        if fills(len, size) && size == self.limit() {
            self.limit = (self.limit * 2).min(self.cap);
        } else if len > 0 && len <= size / 2 {
            // By a half at a time: the end of a burst is a small read, and the
            // next one would begin with four that grow.
            let cap = self.cap as usize;
            let floor = cap.min(super::INITIAL_COPY_BUFFER_SIZE);
            let enough = class_len(class_of(len)).max(if xray_transport::lab_knob!("GL_HALVES", 1) != 0 { size / 2 } else { 0 });
            self.limit = enough.clamp(floor, cap) as u32;
        }
    }

    /// The end or error the stream gave right after the last read's bytes,
    /// if it did: `Ok(())` for an end, `Err` for a failure. It is for a
    /// caller that stops using the buffer while its reader goes on and must
    /// not lose what the reader already said. Taken, it is not told by the
    /// next read; a caller that does not take it gets it from there.
    pub(crate) fn take_end(&mut self) -> Option<io::Result<()>> {
        if std::mem::take(&mut self.at_end) {
            return Some(Ok(()));
        }
        self.failed.take().map(Err)
    }

    /// The first `len` bytes of the last read.
    pub(crate) fn filled(&self, len: usize) -> &[u8] {
        let buffer = self
            .borrowed
            .as_ref()
            .expect("the last read's buffer is held until its bytes are written");
        &buffer[..len]
    }

    /// The last read's `len` bytes were written: its buffer goes back, and
    /// the bytes count as unflushed until [`Self::flushed`].
    pub(crate) fn written(&mut self, len: usize) {
        self.give_back();
        self.moved = self.moved.saturating_add(len as u32);
        self.unflushed = self.unflushed.saturating_add(len as u32);
        self.hold_for_unflushed();
    }

    /// Whether the direction has moved [`super::TURN`] without a wait, and
    /// its task has to let the others of its thread run. A new turn begins.
    ///
    /// One that waits for its reader now and then lets them run each time,
    /// and gives way for nothing else: the runtime brings back a task that
    /// does only once it looks for what the system has, which on a busy
    /// thread is dozens of tasks later. Meanwhile the streams of a QUIC
    /// connection, which another of those tasks fills, held up to a megabyte
    /// that nobody read.
    pub(super) fn turn_is_over(&mut self) -> bool {
        let over = self.moved as usize >= super::TURN;
        if over {
            self.moved = 0;
        }
        over
    }

    /// The writer was flushed: it holds nothing the direction wrote.
    pub(crate) fn flushed(&mut self) {
        self.unflushed = 0;
        self.pieces = 0;
        self.hold_for_unflushed();
    }

    /// Gives the last read's `len` bytes away in the buffer they were read
    /// into. It comes back to the pool, and its bytes to the budget, once
    /// whoever has them drops them. What fills less than half of the buffer is
    /// given in a copy: a few bytes would hold all of it.
    pub(crate) fn lend(&mut self, len: usize) -> Bytes
    where
        'p: 'static,
    {
        let buffer = self
            .borrowed
            .take()
            .expect("the last read's buffer is held until its bytes are written");
        self.moved = self.moved.saturating_add(len as u32);
        let size = Buffer::len(&buffer);
        let bytes = if len < size / 2 {
            let copy = Bytes::copy_from_slice(&buffer[..len]);
            self.pool.give_back(buffer);
            copy
        } else {
            let floor = self.permits.budget().floor();
            Bytes::from_owner(Lent {
                pool: self.pool,
                buffer: Some(buffer),
                len,
                _permits: self.permits.split(size.saturating_sub(floor)),
            })
        };
        self.hold_for_unflushed();
        bytes
    }

    fn hold_for_unflushed(&mut self) {
        let floor = self.permits.budget().floor();
        self.permits
            .try_hold(self.unflushed().saturating_sub(floor));
    }

    fn give_back(&mut self) {
        if let Some(buffer) = self.borrowed.take() {
            self.pool.give_back(buffer);
        }
    }
}

/// A read's bytes, given away in the buffer they are in.
struct Lent {
    pool: &'static Pool,
    buffer: Option<Buffer>,
    len: usize,
    _permits: BudgetPermits<'static>,
}

impl AsRef<[u8]> for Lent {
    fn as_ref(&self) -> &[u8] {
        self.buffer
            .as_ref()
            .map_or(&[], |buffer| &buffer[..self.len])
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        if let Some(buffer) = self.buffer.take() {
            self.pool.give_back(buffer);
        }
    }
}

impl Drop for RelayBuffer<'_> {
    fn drop(&mut self) {
        self.give_back();
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::collections::VecDeque;
    use std::task::Waker;

    use xray_transport::memory_budget::ByteBudgetSettings;

    use super::*;

    thread_local! {
        /// Bytes of the buffers taken on this thread less those given back.
        pub(in crate::policy) static HELD: Cell<isize> = const { Cell::new(0) };
    }

    const SMALL: usize = super::super::INITIAL_COPY_BUFFER_SIZE;
    const KIB: usize = 1024;

    fn keep_two() -> usize {
        2 * LENT_BUFFER_SIZE
    }

    fn pool() -> &'static Pool {
        Box::leak(Box::new(Pool::new(keep_two)))
    }

    fn budget(capacity: usize) -> &'static ByteBudget {
        Box::leak(Box::new(ByteBudget::with_settings(ByteBudgetSettings {
            capacity,
            floor: SMALL,
        })))
    }

    fn plenty() -> &'static ByteBudget {
        budget(64 * 1024 * KIB)
    }

    /// What a reader does at each read: hands over that many bytes, or has
    /// nothing yet.
    enum Step {
        Bytes(usize),
        Nothing,
        /// The stream is at its end (a zero-length read).
        End,
        /// The read fails.
        Fail(io::ErrorKind),
    }

    /// As many bytes as the read takes.
    const FULL: Step = Step::Bytes(usize::MAX);

    struct Scripted {
        steps: VecDeque<Step>,
        /// The value of the next byte, so that order and content are checked.
        next: u8,
        /// Whether bytes are ready again right after a piece, within the
        /// same `poll_read` of the relay buffer. Off, the reader has one
        /// piece per read and is pending after it.
        ready: bool,
        /// Whether this read of the relay buffer was served bytes already.
        served: bool,
        /// How often the reader was polled.
        polls: usize,
    }

    impl Scripted {
        /// One piece per read of the relay buffer, then pending.
        fn new(steps: impl IntoIterator<Item = Step>) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                next: 0,
                ready: false,
                served: false,
                polls: 0,
            }
        }

        /// Every step is ready at once, one after the other.
        fn ready(steps: impl IntoIterator<Item = Step>) -> Self {
            Self {
                ready: true,
                ..Self::new(steps)
            }
        }
    }

    impl AsyncRead for Scripted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.polls += 1;
            if self.served && !self.ready {
                return Poll::Pending;
            }
            match self.steps.pop_front() {
                Some(Step::Bytes(len)) => {
                    let room = buf.remaining();
                    if len != usize::MAX && len > room {
                        // What does not fit stays ready for the next read.
                        self.steps.push_front(Step::Bytes(len - room));
                    }
                    let len = len.min(room);
                    self.served = true;
                    for _ in 0..len {
                        let byte = self.next;
                        buf.put_slice(&[byte]);
                        self.next = byte.wrapping_add(1);
                    }
                    Poll::Ready(Ok(()))
                }
                Some(Step::Nothing) => Poll::Pending,
                Some(Step::Fail(kind)) => Poll::Ready(Err(kind.into())),
                Some(Step::End) | None => Poll::Ready(Ok(())),
            }
        }
    }

    /// One read and its write: its length, or `None` when the reader had
    /// nothing.
    fn read(buffer: &mut RelayBuffer<'_>, reader: &mut Scripted) -> Option<usize> {
        let len = read_held(buffer, reader)?;
        buffer.written(len);
        buffer.flushed();
        Some(len)
    }

    /// One read, its buffer still held.
    fn read_held(buffer: &mut RelayBuffer<'_>, reader: &mut Scripted) -> Option<usize> {
        match poll(buffer, reader) {
            Poll::Ready(result) => Some(result.expect("a scripted read does not fail")),
            Poll::Pending => None,
        }
    }

    fn poll(buffer: &mut RelayBuffer<'_>, reader: &mut Scripted) -> Poll<io::Result<usize>> {
        reader.served = false;
        let mut cx = Context::from_waker(Waker::noop());
        buffer.poll_read(&mut cx, Pin::new(reader))
    }

    /// A direction whose reads reached the cap.
    fn grown(pool: &'static Pool, budget: &'static ByteBudget) -> RelayBuffer<'static> {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool, budget);
        let mut reader = Scripted::new((0..6).map(|_| FULL));
        for _ in 0..6 {
            read(&mut buffer, &mut reader);
        }
        assert_eq!(buffer.limit(), LENT_BUFFER_SIZE);
        buffer
    }

    #[test]
    fn reads_double_while_they_fill_and_follow_a_short_one_down() {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let mut reader = Scripted::new([
            Step::Bytes(100),
            FULL,
            FULL,
            Step::Bytes(10 * KIB),
            FULL,
            FULL,
            FULL,
            FULL,
            FULL,
            FULL,
            Step::Bytes(10 * KIB),
            FULL,
        ]);

        assert_eq!(read(&mut buffer, &mut reader), Some(100));
        assert_eq!(read(&mut buffer, &mut reader), Some(SMALL));
        assert_eq!(read(&mut buffer, &mut reader), Some(8 * KIB));
        // A read that brings more than half keeps the size where it is.
        assert_eq!(read(&mut buffer, &mut reader), Some(10 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(16 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(32 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(64 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(128 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(128 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(128 * KIB));
        // The burst is over: one that brings less than half shrinks it, by a
        // half each time.
        assert_eq!(read(&mut buffer, &mut reader), Some(10 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(64 * KIB));
        assert_eq!(buffer.limit(), 128 * KIB);
        let mut reader = Scripted::new((0..8).map(|_| Step::Bytes(3 * KIB)));
        for limit in [64, 32, 16, 8, 4, 4] {
            assert_eq!(read(&mut buffer, &mut reader), Some(3 * KIB));
            assert_eq!(buffer.limit(), limit * KIB);
        }
    }

    /// A read of `n` KiB pieces, as steps.
    fn pieces(count: usize, kib: usize) -> Vec<Step> {
        (0..count).map(|_| Step::Bytes(kib * KIB)).collect()
    }

    fn checked(buffer: &RelayBuffer<'_>, len: usize, from: u8) {
        for (at, byte) in buffer.filled(len).iter().enumerate() {
            assert_eq!(*byte, from.wrapping_add(at as u8), "byte {at}");
        }
    }

    #[test]
    fn bytes_ready_in_pieces_come_back_as_one_read_up_to_its_size() {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        // Three pieces of 1 KiB are ready, then nothing yet.
        let mut reader = Scripted::ready([
            Step::Bytes(KIB),
            Step::Bytes(KIB),
            Step::Bytes(KIB),
            Step::Nothing,
        ]);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(3 * KIB));
        checked(&buffer, 3 * KIB, 0);
        buffer.written(3 * KIB);
        buffer.flushed();
        assert_eq!(reader.polls, 4);

        // Pieces beyond the size stay with the reader, and it is not polled
        // again once the buffer is full.
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let mut reader = Scripted::ready(pieces(8, 3));
        assert_eq!(read_held(&mut buffer, &mut reader), Some(SMALL));
        checked(&buffer, SMALL, 0);
        assert_eq!(reader.polls, 2, "3 KiB and 1 KiB of the next piece");
        buffer.written(SMALL);
        buffer.flushed();
        assert_eq!(read_held(&mut buffer, &mut reader), Some(8 * KIB));
        checked(&buffer, 8 * KIB, (SMALL % 256) as u8);
    }

    #[test]
    fn a_read_given_away_keeps_its_buffer_until_it_is_dropped() {
        let (pool, budget) = (pool(), plenty());
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool, budget);
        let mut reader = Scripted::new((0..8).map(|_| FULL));
        for _ in 0..5 {
            read(&mut buffer, &mut reader);
        }
        // Two reads of the full size, both with the client at once.
        let mut given = Vec::new();
        for _ in 0..2 {
            let from = reader.next;
            let len = read_held(&mut buffer, &mut reader).unwrap();
            assert_eq!(len, LENT_BUFFER_SIZE);
            given.push((from, buffer.lend(len)));
        }
        for (from, bytes) in &given {
            assert_eq!(bytes.len(), LENT_BUFFER_SIZE);
            let right = |(at, byte): (usize, &u8)| *byte == from.wrapping_add(at as u8);
            assert!(bytes.iter().enumerate().all(right));
        }
        assert_ne!(given[0].1.as_ptr(), given[1].1.as_ptr());
        assert!(
            budget.in_use() >= 2 * (LENT_BUFFER_SIZE - SMALL),
            "{}",
            budget.in_use()
        );
        // The direction ends, what it gave is still there.
        drop(buffer);
        drop(given.remove(0));
        assert!(
            budget.in_use() < 2 * (LENT_BUFFER_SIZE - SMALL),
            "{}",
            budget.in_use()
        );
        let (_, second) = given.remove(0);
        let part = second.slice(SMALL..2 * SMALL);
        drop(second);
        assert_ne!(budget.in_use(), 0, "a part holds all of it");
        drop(part);
        assert_eq!(budget.in_use(), 0);
    }

    #[test]
    fn a_few_bytes_given_away_do_not_hold_a_buffer() {
        let budget = plenty();
        let mut buffer = grown(pool(), budget);
        let mut reader = Scripted::new([Step::Bytes(100)]);
        let len = read_held(&mut buffer, &mut reader).unwrap();
        let bytes = buffer.lend(len);
        assert_eq!(bytes[..], (0..100).collect::<Vec<u8>>());
        assert_eq!(budget.in_use(), 0);
        assert!(buffer.borrowed.is_none());
    }

    #[test]
    fn a_read_with_less_than_an_eighth_left_is_full() {
        const LEFT: usize = SMALL / 8;
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let mut reader = Scripted::ready([
            Step::Bytes(SMALL - LEFT + 1),
            Step::Bytes(2 * SMALL - 2 * LEFT),
            Step::Bytes(1),
            Step::Bytes(5),
        ]);
        // Full with the first piece, so the next read takes twice as much.
        assert_eq!(
            read(&mut buffer, &mut reader),
            Some(SMALL - LEFT + 1),
            "without a piece of the next"
        );
        assert_eq!(reader.polls, 1);
        assert_eq!(buffer.limit(), 2 * SMALL);
        // An eighth is left, so it goes on, for one byte.
        assert_eq!(
            read(&mut buffer, &mut reader),
            Some(2 * SMALL - 2 * LEFT + 1)
        );
        assert_eq!(reader.polls, 3);
        assert_eq!(buffer.limit(), 4 * SMALL);
    }

    #[test]
    fn pending_after_bytes_returns_them_and_the_next_read_goes_on() {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let mut reader = Scripted::ready([
            Step::Bytes(KIB),
            Step::Bytes(KIB),
            Step::Nothing,
            Step::Bytes(2 * KIB),
            Step::Nothing,
        ]);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(2 * KIB));
        buffer.written(2 * KIB);
        buffer.flushed();
        assert_eq!(reader.polls, 3);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(2 * KIB));
        checked(&buffer, 2 * KIB, 0);
        assert_eq!(reader.polls, 5);
    }

    #[test]
    fn the_end_after_bytes_is_told_by_the_next_read_without_polling() {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let mut reader = Scripted::ready([Step::Bytes(2 * KIB), Step::End, Step::Bytes(5)]);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(2 * KIB));
        checked(&buffer, 2 * KIB, 0);
        assert_eq!(reader.polls, 2);
        buffer.written(2 * KIB);
        buffer.flushed();
        assert_eq!(read_held(&mut buffer, &mut reader), Some(0));
        assert_eq!(reader.polls, 2, "the end was known, so no poll");
    }

    #[test]
    fn the_end_with_no_bytes_is_told_at_once() {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let mut reader = Scripted::ready([Step::End]);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(0));
        assert_eq!(reader.polls, 1);
    }

    #[test]
    fn an_error_after_bytes_is_told_by_the_next_read_without_polling() {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let mut reader = Scripted::ready([
            Step::Bytes(2 * KIB),
            Step::Fail(io::ErrorKind::ConnectionReset),
            Step::Bytes(5),
        ]);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(2 * KIB));
        checked(&buffer, 2 * KIB, 0);
        assert_eq!(reader.polls, 2);
        buffer.written(2 * KIB);
        buffer.flushed();
        match poll(&mut buffer, &mut reader) {
            Poll::Ready(Err(error)) => assert_eq!(error.kind(), io::ErrorKind::ConnectionReset),
            _ => panic!("the error comes with the next read"),
        }
        assert_eq!(reader.polls, 2, "the error was known, so no poll");
        // It is told once: the read after it asks the reader again.
        assert_eq!(read_held(&mut buffer, &mut reader), Some(5));
        assert_eq!(reader.polls, 4, "the 5 bytes, then the script's end");
    }

    #[tokio::test(start_paused = true)]
    async fn an_error_with_no_bytes_gives_the_buffer_back_as_before() {
        let pool = pool();
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool, plenty());
        let mut reader = Scripted::ready([Step::Fail(io::ErrorKind::BrokenPipe), Step::Bytes(10)]);
        match poll(&mut buffer, &mut reader) {
            Poll::Ready(Err(error)) => assert_eq!(error.kind(), io::ErrorKind::BrokenPipe),
            _ => panic!("the error comes at once"),
        }
        assert!(buffer.borrowed.is_none());
        assert_eq!(pool.free_buffers(), 1);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(10));
    }

    #[test]
    fn filling_the_buffer_further_takes_no_more_budget() {
        let budget = budget(100 * KIB);
        let mut buffer = grown(pool(), budget);
        // Always ready: 128 KiB does not fit the budget, 64 KiB does, and
        // the read stops there however much the reader has.
        let mut reader = Scripted::ready(pieces(32, 16));
        assert_eq!(read_held(&mut buffer, &mut reader), Some(64 * KIB));
        assert_eq!(reader.polls, 4);
        assert_eq!(budget.in_use(), 60 * KIB);
        buffer.written(64 * KIB);
        assert_eq!(budget.in_use(), 60 * KIB);
        buffer.flushed();
        assert_eq!(budget.in_use(), 0);
    }

    /// A direction whose reads reached the cap and that moves fast.
    fn fast(pool: &'static Pool, budget: &'static ByteBudget) -> RelayBuffer<'static> {
        let mut buffer = grown(pool, budget);
        for _ in 0..GATHER_AFTER {
            buffer.moved_much();
        }
        // A new stretch of time begins.
        assert_eq!(buffer.time_is_up(0), 0);
        buffer
    }

    #[test]
    fn a_fast_direction_gathers_small_pieces_into_one_read() {
        let mut buffer = fast(pool(), plenty());
        let mut reader = Scripted::new((0..16).map(|_| Step::Bytes(8 * KIB)));
        for round in 0..2 {
            for piece in 1..8 {
                assert!(poll(&mut buffer, &mut reader).is_pending());
                assert_eq!(buffer.gathered(), piece * 8 * KIB);
            }
            assert_eq!(read_held(&mut buffer, &mut reader), Some(GATHER));
            assert_eq!(buffer.gathered(), 0);
            checked(&buffer, GATHER, (round * GATHER) as u8);
            buffer.written(GATHER);
            buffer.flushed();
        }
    }

    #[test]
    fn a_direction_that_gathers_holds_no_more_than_it_gathers() {
        let held = || HELD.with(Cell::get) as usize;
        for (writer_keeps, gathers) in [(false, GATHER), (true, GATHER_KEPT)] {
            let budget = budget(1024 * KIB);
            let mut buffer = fast(pool(), budget);
            buffer.writer_keeps = writer_keeps;
            let pieces = gathers / KIB / 8;
            let mut reader = Scripted::new((0..2 * pieces).map(|_| Step::Bytes(8 * KIB)));
            for round in 0..2 {
                // The first read began in a buffer for a whole one.
                for piece in 1..pieces {
                    assert!(poll(&mut buffer, &mut reader).is_pending());
                    assert_eq!(buffer.gathered(), piece * 8 * KIB);
                    assert_eq!(held(), gathers);
                    assert_eq!(budget.in_use(), gathers - budget.floor());
                }
                assert_eq!(read_held(&mut buffer, &mut reader), Some(gathers));
                checked(&buffer, gathers, (round * gathers) as u8);
                buffer.written(gathers);
                buffer.flushed();
                assert_eq!(buffer.limit(), gathers);
                assert_eq!((held(), budget.in_use()), (0, 0));
            }
        }
    }

    #[test]
    fn what_a_fast_direction_gathered_is_taken_when_its_time_is_up() {
        let mut buffer = fast(pool(), plenty());
        let mut reader = Scripted::new([Step::Bytes(40 * KIB), Step::Bytes(3 * KIB)]);
        assert!(poll(&mut buffer, &mut reader).is_pending());
        assert_eq!(buffer.time_is_up(0), 40 * KIB);
        checked(&buffer, 40 * KIB, 0);
        buffer.written(40 * KIB);
        buffer.flushed();
        assert_eq!(buffer.time_is_up(0), 0);

        // That was enough to stay a fast one, and the next piece waits too.
        assert!(poll(&mut buffer, &mut reader).is_pending());
        assert_eq!(buffer.time_is_up(0), 3 * KIB);
        checked(&buffer, 3 * KIB, (40 * KIB) as u8);
        buffer.written(3 * KIB);
        buffer.flushed();

        // This was not: what comes now is returned at once.
        let mut reader = Scripted::new([Step::Bytes(3 * KIB)]);
        assert_eq!(read(&mut buffer, &mut reader), Some(3 * KIB));
    }

    /// A hundred kilobytes at once and then nothing for a while, as each of
    /// several downloads has them that one kernel sends: the little that is
    /// left at the end of a burst says nothing of the next.
    #[test]
    fn a_direction_that_moves_much_in_bursts_is_a_fast_one() {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let burst = |buffer: &mut RelayBuffer<'_>, much: bool| {
            let mut left = if much { 100 * KIB } else { 9 * KIB };
            while left > 0 {
                let mut reader = Scripted::ready([Step::Bytes(left), Step::Nothing]);
                let (len, due) = match poll(buffer, &mut reader) {
                    Poll::Ready(read) => (read.unwrap(), false),
                    Poll::Pending => (buffer.time_is_up(0), true),
                };
                buffer.written(len);
                left -= len;
                let full = buffer.unflushed() >= super::super::COPY_FLUSH_THRESHOLD;
                if full {
                    buffer.moved_much();
                }
                if full || due {
                    buffer.flushed();
                }
            }
            if buffer.unflushed() > 0 {
                assert_eq!(buffer.time_is_up(0), 0);
                buffer.flushed();
            }
        };
        for _ in 0..GATHER_AFTER {
            assert!(!buffer.is_fast());
            burst(&mut buffer, true);
        }
        for _ in 0..8 {
            assert!(buffer.is_fast());
            burst(&mut buffer, true);
            // And its next read is as large.
            assert_eq!(buffer.limit(), GATHER);
        }
        burst(&mut buffer, false);
        assert!(!buffer.is_fast(), "that was no burst");
    }

    #[test]
    fn the_pace_counts_what_the_writers_system_was_given() {
        // KiB written and gathered by the time that is up, and whether the
        // direction is still a fast one.
        for (written, gathered, still) in [(32, 0, true), (29, 3, true), (29, 2, false)] {
            let mut buffer = fast(pool(), plenty());
            buffer.writer_keeps = true;
            let mut reader = Scripted::new([written, gathered].map(|kib| Step::Bytes(kib * KIB)));
            buffer.limit = GATHER_KEPT as u32;
            let read = read_held(&mut buffer, &mut reader);
            assert_eq!(read, Some(written * KIB), "it is as good as full");
            buffer.written(written * KIB);
            if gathered > 0 {
                buffer.limit = GATHER_KEPT as u32;
                assert!(poll(&mut buffer, &mut reader).is_pending());
            }
            assert_eq!(buffer.time_is_up(0), gathered * KIB);
            assert_eq!(buffer.is_fast(), still, "{written} and {gathered}");
        }
    }

    #[test]
    fn the_end_and_an_error_do_not_wait_behind_what_was_gathered() {
        for (last, failed) in [(Step::End, false), (Step::Fail(io::ErrorKind::Other), true)] {
            let mut buffer = fast(pool(), plenty());
            let mut reader = Scripted::new([Step::Bytes(5 * KIB), last]);
            assert!(poll(&mut buffer, &mut reader).is_pending());
            assert_eq!(read_held(&mut buffer, &mut reader), Some(5 * KIB));
            checked(&buffer, 5 * KIB, 0);
            buffer.written(5 * KIB);
            let polls = reader.polls;
            match poll(&mut buffer, &mut reader) {
                Poll::Ready(Ok(0)) => assert!(!failed),
                Poll::Ready(Err(_)) => assert!(failed),
                other => panic!("{other:?}"),
            }
            assert_eq!(reader.polls, polls, "not polled after its end");
        }
    }

    #[test]
    fn a_steady_supply_reaches_the_cap_and_a_quiet_flow_stays_small() {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let mut reader = Scripted::ready(pieces(64, 16));
        let mut reads = 0;
        while buffer.limit() < LENT_BUFFER_SIZE {
            let len = read(&mut buffer, &mut reader).expect("always ready");
            assert!(len > 0);
            reads += 1;
            assert!(reads <= 6, "the size doubles at each read");
        }
        // The reader's pieces are 4 KiB off the buffer's by now, and it goes
        // without the last quarter of one.
        assert_eq!(read(&mut buffer, &mut reader), Some(116 * KIB));
        assert_eq!(read(&mut buffer, &mut reader), Some(LENT_BUFFER_SIZE));

        // One piece of 1 KiB at each wake: the size stays at the floor.
        let mut quiet = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let mut reader = Scripted::ready((0..8).flat_map(|_| [Step::Bytes(KIB), Step::Nothing]));
        for _ in 0..8 {
            assert_eq!(read(&mut quiet, &mut reader), Some(KIB));
            assert_eq!(quiet.limit(), SMALL);
        }
    }

    #[test]
    fn a_reader_is_never_polled_after_its_end_or_its_error() {
        for step in [Step::End, Step::Fail(io::ErrorKind::ConnectionReset)] {
            let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
            let mut reader = Scripted::ready([Step::Bytes(KIB), step]);
            assert_eq!(read_held(&mut buffer, &mut reader), Some(KIB));
            assert_eq!(reader.polls, 2);
            buffer.written(KIB);
            buffer.flushed();
            // Told by this read and by no other poll of the reader.
            let _ = poll(&mut buffer, &mut reader);
            assert_eq!(reader.polls, 2);
        }
    }

    #[test]
    fn the_end_after_bytes_can_be_taken_with_them() {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let mut reader = Scripted::ready([Step::Bytes(KIB), Step::End]);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(KIB));
        assert!(matches!(buffer.take_end(), Some(Ok(()))));
        assert!(buffer.take_end().is_none());
        let mut reader = Scripted::ready([Step::Bytes(KIB), Step::Fail(io::ErrorKind::BrokenPipe)]);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(KIB));
        assert!(matches!(buffer.take_end(), Some(Err(_))));
        assert_eq!(reader.polls, 2);
        buffer.written(KIB);
        // Taken, it is not told again: the next read asks the reader.
        let mut reader = Scripted::ready([Step::Bytes(3)]);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(3));
    }

    #[test]
    fn the_end_after_bytes_can_be_taken_with_its_error() {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let mut reader =
            Scripted::ready([Step::Bytes(KIB), Step::Fail(io::ErrorKind::ConnectionReset)]);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(KIB));
        let error = buffer.take_end().expect("an end was kept").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(buffer.take_end().is_none());
        let mut reader = Scripted::ready([Step::Bytes(KIB), Step::End]);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(KIB));
        assert!(matches!(buffer.take_end(), Some(Ok(()))));
    }

    #[tokio::test(start_paused = true)]
    async fn a_direction_holds_no_buffer_between_reads() {
        let pool = pool();
        let mut buffer = grown(pool, plenty());
        assert!(buffer.borrowed.is_none(), "given back after its write");
        let free = pool.free_buffers();
        let mut reader = Scripted::new([Step::Nothing, Step::Bytes(10)]);
        assert_eq!(read_held(&mut buffer, &mut reader), None);
        assert!(
            buffer.borrowed.is_none(),
            "a read that finds nothing gives it back"
        );
        assert_eq!(pool.free_buffers(), free);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(10));
        assert!(
            buffer.borrowed.is_some(),
            "held until its bytes are written"
        );
        assert_eq!(pool.free_buffers(), free - 1);
        buffer.written(10);
        assert!(buffer.borrowed.is_none());
        assert_eq!(pool.free_buffers(), free);
    }

    #[tokio::test(start_paused = true)]
    async fn the_small_buffer_is_borrowed_too() {
        // R7: an idle direction that never grew holds nothing either.
        let pool = pool();
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool, plenty());
        let mut reader = Scripted::new([Step::Bytes(10), Step::Nothing]);
        assert_eq!(read(&mut buffer, &mut reader), Some(10));
        assert_eq!(read_held(&mut buffer, &mut reader), None);
        assert!(buffer.borrowed.is_none());
        assert_eq!(pool.free_buffers(), 1);
        assert_eq!(pool.kept.load(Ordering::Relaxed), SMALL);
    }

    #[test]
    fn the_last_read_stays_readable_until_it_is_written() {
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), plenty());
        let mut reader = Scripted::new([
            Step::Bytes(7),
            FULL,
            Step::Bytes(6000),
            Step::Nothing,
            Step::Bytes(3),
            FULL,
        ]);
        let mut expected = 0u8;
        let mut total = 0;
        for _ in 0..6 {
            let Some(len) = read_held(&mut buffer, &mut reader) else {
                continue;
            };
            for byte in buffer.filled(len) {
                assert_eq!(*byte, expected);
                expected = expected.wrapping_add(1);
            }
            buffer.written(len);
            buffer.flushed();
            total += len;
        }
        assert_eq!(total, 7 + SMALL + 6000 + 3 + SMALL);
    }

    #[tokio::test(start_paused = true)]
    async fn directions_share_one_buffer_when_they_move_bulk_in_turn() {
        let pool = pool();
        let budget = plenty();
        let mut addresses = Vec::new();
        for _ in 0..8 {
            let mut buffer = grown(pool, budget);
            let mut reader = Scripted::new([FULL]);
            read_held(&mut buffer, &mut reader).expect("a full read");
            addresses.push(buffer.borrowed.as_ref().expect("held").as_ptr());
        }
        assert!(addresses.iter().all(|address| *address == addresses[0]));
    }

    #[tokio::test(start_paused = true)]
    async fn the_pool_keeps_no_more_bytes_than_it_may() {
        let pool = pool();
        let class = class_of(LENT_BUFFER_SIZE);
        let taken: Vec<_> = (0..5).map(|_| pool.take(class)).collect();
        for buffer in taken {
            pool.give_back(buffer);
        }
        assert_eq!(pool.free_buffers(), 2);
        assert_eq!(pool.kept.load(Ordering::Relaxed), keep_two());
        // Nor a small one beside them.
        pool.give_back(pool.take(class_of(SMALL)));
        assert_eq!(pool.free_buffers(), 2);
        assert_eq!(pool.kept.load(Ordering::Relaxed), keep_two());
    }

    #[test]
    fn a_read_takes_no_more_than_the_cap() {
        let pool = pool();
        let budget = plenty();
        // Below the small size the direction reads at its cap.
        let mut tiny = RelayBuffer::new(KIB, pool, budget);
        let mut reader = Scripted::new([FULL, FULL]);
        assert_eq!(read(&mut tiny, &mut reader), Some(KIB));
        assert_eq!(read(&mut tiny, &mut reader), Some(KIB));

        // Between two sizes its reads stop at the cap.
        let mut middle = RelayBuffer::new(12 * KIB, pool, budget);
        let mut reader = Scripted::new([FULL, FULL, FULL, FULL]);
        assert_eq!(read(&mut middle, &mut reader), Some(SMALL));
        assert_eq!(read(&mut middle, &mut reader), Some(8 * KIB));
        assert_eq!(read(&mut middle, &mut reader), Some(12 * KIB));
        assert_eq!(read(&mut middle, &mut reader), Some(12 * KIB));
    }

    #[test]
    fn a_cap_above_the_kept_size_reads_large_and_keeps_nothing() {
        let pool = pool();
        let cap = 4 * LENT_BUFFER_SIZE;
        let mut buffer = RelayBuffer::new(cap, pool, plenty());
        let mut reader = Scripted::new((0..8).map(|_| FULL).chain([Step::Nothing, FULL]));
        let mut sizes = Vec::new();
        for _ in 0..8 {
            sizes.push(read(&mut buffer, &mut reader).expect("a full read"));
        }
        assert_eq!(
            sizes,
            [4, 8, 16, 32, 64, 128, 256, 512].map(|kib| kib * KIB)
        );
        assert_eq!(read(&mut buffer, &mut reader), None);
        assert!(buffer.borrowed.is_none(), "nothing is kept while idle");
        assert_eq!(read(&mut buffer, &mut reader), Some(cap));
        drop(buffer);
        assert!(pool.kept.load(Ordering::Relaxed) <= keep_two());
    }

    #[test]
    fn reads_beyond_the_floor_take_the_budget_and_give_it_back() {
        let budget = budget(100 * KIB);
        let mut buffer = grown(pool(), budget);
        assert_eq!(budget.in_use(), 0, "nothing held between reads");
        let mut reader = Scripted::new([FULL, FULL]);
        // 128 KiB does not fit in the floor and 100 KiB: it reads 64.
        assert_eq!(read_held(&mut buffer, &mut reader), Some(64 * KIB));
        assert_eq!(budget.in_use(), 60 * KIB);
        buffer.written(64 * KIB);
        assert_eq!(budget.in_use(), 60 * KIB, "the writer may hold them");
        buffer.flushed();
        assert_eq!(budget.in_use(), 0);
        // Another holder took the budget: the floor alone.
        let mut other = BudgetPermits::new(budget);
        other.try_hold(100 * KIB);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(SMALL));
        buffer.written(SMALL);
        assert!(buffer.must_flush(), "the floor is written but not flushed");
        buffer.flushed();
        assert!(!buffer.must_flush());
        drop(other);
        assert_eq!(budget.in_use(), 0);
    }

    #[test]
    fn a_direction_waits_for_the_budget_rather_than_allocate() {
        let budget = budget(16 * KIB);
        let mut buffer = RelayBuffer::new(LENT_BUFFER_SIZE, pool(), budget);
        let mut reader = Scripted::new([FULL, FULL]);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(SMALL));
        buffer.written(SMALL);
        let mut other = BudgetPermits::new(budget);
        other.try_hold(16 * KIB);
        // Unflushed bytes fill the floor and B is spent: no read.
        assert_eq!(read_held(&mut buffer, &mut reader), None);
        assert!(buffer.borrowed.is_none());
        drop(other);
        assert_eq!(read_held(&mut buffer, &mut reader), Some(8 * KIB));
    }

    #[tokio::test(start_paused = true)]
    async fn a_thread_keeps_the_buffer_it_got_back_last_without_the_list() {
        let pool: &'static Pool = Box::leak(Box::new(Pool::with_spares(keep_two)));
        let class = class_of(LENT_BUFFER_SIZE);
        let first = pool.take(class);
        let second = pool.take(class);
        let (first_at, second_at) = (first.as_ptr(), second.as_ptr());

        pool.give_back(first);
        assert_eq!(pool.free_buffers(), 0, "the thread holds it");
        let first = pool.take(class);
        assert_eq!(first.as_ptr(), first_at);

        // With one held already, the newer stays and the older goes to the
        // list.
        pool.give_back(first);
        pool.give_back(second);
        assert_eq!(pool.free_buffers(), 1);
        let newer = pool.take(class);
        let older = pool.take(class);
        assert_eq!(newer.as_ptr(), second_at);
        assert_eq!(older.as_ptr(), first_at);
        assert_eq!(pool.free_buffers(), 0);
        assert_eq!(pool.kept.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn relieving_the_pool_frees_its_lists_and_the_threads_spares() {
        let pool: &'static Pool = Box::leak(Box::new(Pool::with_spares(keep_two)));
        let class = class_of(LENT_BUFFER_SIZE);
        let (first, second) = (pool.take(class), pool.take(class));
        pool.give_back(first);
        pool.give_back(second);
        assert_eq!(pool.kept.load(Ordering::Relaxed), 2 * LENT_BUFFER_SIZE);
        assert_eq!(pool.relieve(), LENT_BUFFER_SIZE, "the list's one at once");
        assert_eq!(pool.free_buffers(), 0);
        // The thread's spare is from before: it is freed, not handed out.
        let fresh = pool.take(class);
        assert_eq!(pool.kept.load(Ordering::Relaxed), 0);
        drop(fresh);
    }

    #[test]
    fn a_new_buffer_is_zero_and_writable_to_its_end() {
        for class in 0..CLASSES {
            let mut buffer = Buffer::new(class);
            assert_eq!(buffer.len(), class_len(class));
            assert_eq!(buffer[..].len(), class_len(class));
            #[cfg(unix)]
            assert_eq!(
                buffer.mapped,
                class_len(class) >= MAPPED_FROM,
                "a large one is a mapping of its own, not the allocator's"
            );
            assert!(buffer.iter().all(|byte| *byte == 0));
            buffer.fill(0xa5);
            assert!(buffer.iter().all(|byte| *byte == 0xa5));
        }
    }

    /// A little past one look of the ageing task.
    const ONE_LOOK: Duration = AGEING_PERIOD.saturating_add(Duration::from_millis(1));

    /// Three free buffers of 32 KiB and two of 4 KiB, on a pool that may keep
    /// more.
    fn five_free(pool: &'static Pool) {
        let taken: Vec<_> = [32 * KIB, 32 * KIB, 32 * KIB, SMALL, SMALL]
            .map(|len| pool.take(class_of(len)))
            .into();
        for buffer in taken {
            pool.give_back(buffer);
        }
        assert_eq!(pool.free_buffers(), 5);
        assert_eq!(pool.kept.load(Ordering::Relaxed), 104 * KIB);
    }

    #[tokio::test(start_paused = true)]
    async fn free_buffers_nobody_takes_are_given_up_at_the_second_look() {
        let pool = pool();
        five_free(pool);
        assert!(pool.is_ageing());

        // The first look finds out how many there are.
        tokio::time::sleep(ONE_LOOK).await;
        assert_eq!(pool.free_buffers(), 5);

        // The second finds that nobody took them.
        tokio::time::sleep(AGEING_PERIOD).await;
        assert_eq!(pool.free_buffers(), 0);
        assert_eq!(pool.kept.load(Ordering::Relaxed), 0);
        assert!(!pool.is_ageing(), "the task ends with the last buffer");
    }

    #[tokio::test(start_paused = true)]
    async fn buffers_taken_between_two_looks_stay() {
        let pool = pool();
        let class = class_of(32 * KIB);
        five_free(pool);
        tokio::time::sleep(ONE_LOOK).await;

        // Two directions move data in turn: the two newest of 32 KiB go out
        // and come back, and the one under them and the small ones are never
        // taken.
        let (first, second) = (pool.take(class), pool.take(class));
        let (first_at, second_at) = (first.as_ptr(), second.as_ptr());
        pool.give_back(second);
        pool.give_back(first);
        tokio::time::sleep(AGEING_PERIOD).await;
        assert_eq!(pool.free_buffers(), 2);
        assert_eq!(pool.kept.load(Ordering::Relaxed), 64 * KIB);
        assert!(pool.is_ageing());

        // The same happens until the next look, and the two are still there.
        let (first, second) = (pool.take(class), pool.take(class));
        assert_eq!((first.as_ptr(), second.as_ptr()), (first_at, second_at));
        pool.give_back(second);
        pool.give_back(first);
        tokio::time::sleep(AGEING_PERIOD).await;
        assert_eq!(pool.free_buffers(), 2);

        // Once the directions go quiet too, their buffers follow.
        tokio::time::sleep(AGEING_PERIOD).await;
        assert_eq!(pool.free_buffers(), 0);
        assert_eq!(pool.kept.load(Ordering::Relaxed), 0);
        assert!(!pool.is_ageing());
    }

    #[tokio::test(start_paused = true)]
    async fn ageing_starts_again_with_the_next_buffer_given_back() {
        let pool = pool();
        for _ in 0..3 {
            assert!(!pool.is_ageing());
            pool.give_back(pool.take(class_of(SMALL)));
            assert_eq!(pool.free_buffers(), 1);
            assert!(pool.is_ageing());
            tokio::time::sleep(2 * ONE_LOOK).await;
            assert_eq!(pool.free_buffers(), 0);
        }
        assert!(!pool.is_ageing());

        // Relieved, the lists keep their one task, which ages what comes
        // back after that and ends with it.
        five_free(pool);
        assert_eq!(pool.relieve(), 104 * KIB);
        assert_eq!(pool.free_buffers(), 0);
        assert!(pool.is_ageing());
        five_free(pool);
        tokio::time::sleep(2 * ONE_LOOK).await;
        assert_eq!(pool.free_buffers(), 0);
        assert!(!pool.is_ageing());
    }

    #[test]
    fn a_thread_without_a_runtime_leaves_nothing_on_the_lists() {
        let pool = pool();
        pool.give_back(pool.take(class_of(SMALL)));
        assert_eq!(pool.free_buffers(), 0);
        assert_eq!(pool.kept.load(Ordering::Relaxed), 0);
        assert!(!pool.is_ageing());
    }

    #[test]
    fn a_runtime_that_shuts_down_leaves_nothing_on_the_lists() {
        let pool = pool();
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("a runtime")
        };
        let first = runtime();
        first.block_on(async {
            five_free(pool);
            // The task runs as far as its sleep.
            tokio::task::yield_now().await;
        });
        assert_eq!(pool.free_buffers(), 5);
        assert!(pool.is_ageing());

        drop(first);
        assert_eq!(pool.free_buffers(), 0);
        assert_eq!(pool.kept.load(Ordering::Relaxed), 0);
        assert!(!pool.is_ageing());

        // The next runtime ages what it gives back.
        runtime().block_on(async {
            five_free(pool);
            assert!(pool.is_ageing());
        });
    }

    #[test]
    fn a_constrained_process_keeps_four_buffers() {
        assert_eq!(kept_bytes(MemoryClass::Standard), 64 * LENT_BUFFER_SIZE);
        assert_eq!(kept_bytes(MemoryClass::Constrained), 4 * LENT_BUFFER_SIZE);
    }

    #[test]
    fn buffer_classes_are_powers_of_two_from_one_kib_to_one_mib() {
        assert_eq!(class_len(class_of(1)), KIB);
        assert_eq!(class_len(class_of(KIB + 1)), 2 * KIB);
        assert_eq!(class_len(class_of(12 * KIB)), 16 * KIB);
        assert_eq!(class_len(class_of(128 * KIB)), 128 * KIB);
        assert_eq!(
            class_len(class_of(super::super::MAX_COPY_BUFFER_SIZE)),
            super::super::MAX_COPY_BUFFER_SIZE
        );
    }
}
