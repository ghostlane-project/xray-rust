//! The memory under what a stack holds for its flows.
//!
//! From [`MAPPED_FROM`] bytes up it is, on unix, a private mapping of its own
//! and not a block of the allocator's. A page of it costs nothing until a
//! byte is written there, whichever block the allocator would have handed
//! out, and every page leaves the process the moment the mapping goes. An
//! allocator keeps a freed block of such a size for whoever asks next: on
//! macOS eight freed blocks of 1 MiB were gone from the process's footprint
//! fifteen seconds later in one run and still there after thirty in the
//! next. Less than that is a block of the allocator's, which a mapping would
//! round up to a page.

use std::ptr::NonNull;

/// The smallest memory that is a mapping: a page where pages are largest.
#[cfg(any(unix, test))]
const MAPPED_FROM: usize = 16 * 1024;

/// `len` bytes, zero when new.
#[derive(Debug)]
pub(crate) struct Pages {
    start: NonNull<u8>,
    len: usize,
    /// Whether `start` is a mapping; otherwise it is a boxed slice.
    #[cfg(unix)]
    mapped: bool,
}

// SAFETY: the memory has one owner and belongs to no thread.
unsafe impl Send for Pages {}

impl Pages {
    pub(crate) fn new(len: usize) -> Self {
        assert!(len != 0, "a block has room");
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
                    return Self {
                        start,
                        len,
                        mapped: true,
                    };
                }
            }
        }
        let boxed: Box<[u8]> = vec![0; len].into_boxed_slice();
        Self {
            start: NonNull::from(Box::leak(boxed)).cast(),
            len,
            #[cfg(unix)]
            mapped: false,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: `start` is `len` initialised bytes for as long as `self`
        // lives, and only a borrow of it alone changes them.
        unsafe { std::slice::from_raw_parts(self.start.as_ptr(), self.len) }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as above, and `self` is borrowed alone.
        unsafe { std::slice::from_raw_parts_mut(self.start.as_ptr(), self.len) }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.mapped {
            // SAFETY: the whole of the mapping `new` made, which nothing
            // refers to any more. It cannot fail for such a range.
            unsafe { libc::munmap(self.start.as_ptr().cast(), self.len) };
            return;
        }
        let boxed = std::ptr::slice_from_raw_parts_mut(self.start.as_ptr(), self.len);
        // SAFETY: the boxed slice `new` leaked, of this length.
        drop(unsafe { Box::from_raw(boxed) });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        /// Bytes this thread allocated less those it freed, by the layouts it
        /// named.
        static HELD: Cell<isize> = const { Cell::new(0) };
    }

    /// The bytes this thread holds.
    pub(crate) fn held() -> isize {
        HELD.get()
    }

    struct ByThread;

    fn count(bytes: isize) {
        let _ = HELD.try_with(|held| held.set(held.get() + bytes));
    }

    // SAFETY: every call goes to the system's allocator as it came.
    unsafe impl GlobalAlloc for ByThread {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            count(layout.size() as isize);
            // SAFETY: the caller's contract is this one's.
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            count(layout.size() as isize);
            // SAFETY: as above.
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn dealloc(&self, start: *mut u8, layout: Layout) {
            count(-(layout.size() as isize));
            // SAFETY: as above.
            unsafe { System.dealloc(start, layout) }
        }

        unsafe fn realloc(&self, start: *mut u8, layout: Layout, len: usize) -> *mut u8 {
            count(len as isize - layout.size() as isize);
            // SAFETY: as above.
            unsafe { System.realloc(start, layout, len) }
        }
    }

    #[global_allocator]
    static ALLOCATOR: ByThread = ByThread;

    /// A block that is no mapping takes its own length and gives the same
    /// back. A slice whose element type nothing names is one of `i32`: four
    /// times the length, freed as if it were the length.
    #[test]
    fn a_boxed_block_takes_as_many_bytes_as_it_has() {
        for len in [1, 2048, MAPPED_FROM - 1] {
            let before = HELD.get();
            let memory = Pages::new(len);
            assert_eq!(HELD.get() - before, len as isize);
            drop(memory);
            assert_eq!(HELD.get(), before);
        }
    }

    #[test]
    fn memory_is_zero_when_new_and_keeps_what_is_written() {
        for len in [1, 4096, MAPPED_FROM - 1, MAPPED_FROM, 200_000, 1024 * 1024] {
            let mut memory = Pages::new(len);
            assert_eq!(memory.len(), len);
            #[cfg(unix)]
            assert_eq!(memory.mapped, len >= MAPPED_FROM);
            let bytes = memory.as_mut_slice();
            assert_eq!(bytes.len(), len);
            assert!(bytes.iter().all(|byte| *byte == 0));
            bytes.fill(0x5a);
            assert!(memory.as_slice().iter().all(|byte| *byte == 0x5a));
        }
    }
}
