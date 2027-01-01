//! The system allocator, counted: live bytes, the peak, and allocations.
//!
//! `design.md` D11 keeps the system allocator as it is (on iOS, xzone
//! malloc); this only wraps it with relaxed atomics so the cores can report
//! their heap (`memory_stats`) and the memory tests can hold a ceiling.
//! The one exception is the static Linux engine (64-bit musl targets, with the
//! `mimalloc` feature): there the counted allocator sits over mimalloc. The
//! target's own malloc maps a new group of pages for the records one write
//! seals and unmaps it when they are freed, so every large write costs page
//! faults, zeroing and a TLB flush. mimalloc keeps and reuses those pages and
//! returns idle ones to the kernel on its own schedule.
//! `ghostlane-core` installs it:
//!
//! ```ignore
//! #[global_allocator]
//! static ALLOC: ghostlane_runtime::alloc::CountingAlloc = ghostlane_runtime::alloc::CountingAlloc;
//! ```

use ghostlane_atomic64::AtomicU64;
use std::alloc::{GlobalAlloc, Layout};
use std::sync::atomic::{AtomicUsize, Ordering};

/// What [`CountingAlloc`] counts over: mimalloc on the static Linux engine.
#[cfg(all(
    feature = "mimalloc",
    target_os = "linux",
    target_env = "musl",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
type Under = mimalloc::MiMalloc;
#[cfg(all(
    feature = "mimalloc",
    target_os = "linux",
    target_env = "musl",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const UNDER: Under = mimalloc::MiMalloc;

/// What [`CountingAlloc`] counts over: the system allocator everywhere else.
#[cfg(not(all(
    feature = "mimalloc",
    target_os = "linux",
    target_env = "musl",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
type Under = std::alloc::System;
#[cfg(not(all(
    feature = "mimalloc",
    target_os = "linux",
    target_env = "musl",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
const UNDER: Under = std::alloc::System;

/// A block of zeroes from the allocator underneath.
#[cfg(not(all(
    feature = "mimalloc",
    target_os = "linux",
    target_env = "musl",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
unsafe fn alloc_zeroed(layout: Layout) -> *mut u8 {
    // SAFETY: the caller's contract, passed on.
    unsafe { UNDER.alloc_zeroed(layout) }
}
#[cfg(all(
    feature = "mimalloc",
    target_os = "linux",
    target_env = "musl",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use large_zeroes::alloc_zeroed;

/// The counting allocator over the system allocator, or over mimalloc on the
/// static Linux engine.
#[derive(Debug, Default, Clone, Copy)]
pub struct CountingAlloc;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static ALLOCS: AtomicU64 = AtomicU64::new(0);

fn grew(by: usize) {
    let live = LIVE.fetch_add(by, Ordering::Relaxed) + by;
    PEAK.fetch_max(live, Ordering::Relaxed);
}

fn shrank(by: usize) {
    LIVE.fetch_sub(by, Ordering::Relaxed);
}

// SAFETY: every call goes to the allocator underneath with the caller's arguments; the
// counters never touch the memory.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract, passed on.
        let p = unsafe { UNDER.alloc(layout) };
        if !p.is_null() {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
            grew(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract, passed on.
        let p = unsafe { alloc_zeroed(layout) };
        if !p.is_null() {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
            grew(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract, passed on.
        unsafe { UNDER.dealloc(ptr, layout) };
        shrank(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's contract, passed on.
        let p = unsafe { UNDER.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            if new_size >= layout.size() {
                grew(new_size - layout.size());
            } else {
                shrank(layout.size() - new_size);
            }
        }
        p
    }
}

/// Two of mimalloc's defaults that cost a program of a few megabytes more than
/// they give it.
///
/// It commits the whole arena it reserves at start (its default for
/// `arena_eager_commit` is 2, "on systems that overcommit"): a 1 GiB mapping
/// that the kernel backs with 2 MiB pages as the first allocations touch it,
/// so the engine holds about 10 MiB at idle. With 0 the arena is committed
/// slice by slice as it is used.
///
/// And it lets the kernel back what it commits with huge pages (`allow_thp` is
/// 1), which a system set to `always` does, as Debian's and Red Hat's are. The
/// buffers of a load lie among blocks that stay, so most of the huge pages
/// outlive it: after eight downloads over XHTTP the engine held 34 MiB, and 13
/// with pages of 4 KiB. With 0 mimalloc asks the kernel for none in this
/// process (`PR_SET_THP_DISABLE`).
///
/// The defaults are set, not the options: the environment variables
/// `MIMALLOC_ARENA_EAGER_COMMIT` and `MIMALLOC_ALLOW_THP` still override them.
/// mimalloc reads every option once, in its own process-start constructor
/// (`mi_process_init`, from `_mi_options_init`), and `mi_option_set_default` is
/// ignored for an option read by then, so this runs from an `.init_array`
/// entry of priority 100, which sorts before mimalloc's constructor (101 under
/// clang, the default priority under gcc). `mi_option_set_default` only stores
/// into the static option table and allocates nothing, so it is safe before
/// mimalloc has started.
#[cfg(all(
    feature = "mimalloc",
    target_os = "linux",
    target_env = "musl",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod defaults {
    use std::os::raw::{c_int, c_long};

    extern "C" {
        // include/mimalloc.h:507 of libmimalloc-sys 0.1.49 (mimalloc 3.3.2).
        fn mi_option_set_default(option: c_int, value: c_long);
        #[cfg(test)]
        fn mi_option_get(option: c_int) -> c_long;
    }

    /// `mi_option_arena_eager_commit` in the header's `mi_option_e`
    /// (include/mimalloc.h:444): the fifth entry after show_errors, show_stats, verbose and
    /// deprecated_eager_commit. The crate's own binding has no constant for
    /// it, and its other constants use the numbering of mimalloc 2.
    const ARENA_EAGER_COMMIT: c_int = 4;
    /// `mi_option_allow_thp` (include/mimalloc.h:483), the entry after
    /// page_cross_thread_max_reclaim.
    const ALLOW_THP: c_int = 43;

    extern "C" fn set() {
        // SAFETY: stores into mimalloc's static option table, which need no
        // initialisation and allocate nothing.
        unsafe {
            mi_option_set_default(ARENA_EAGER_COMMIT, 0);
            mi_option_set_default(ALLOW_THP, 0);
        }
    }

    #[used]
    #[link_section = ".init_array.00100"]
    static INIT: extern "C" fn() = set;

    #[cfg(test)]
    #[test]
    fn the_arena_is_committed_on_demand_unless_the_environment_says_otherwise() {
        // SAFETY: reads one option.
        let value = unsafe { mi_option_get(ARENA_EAGER_COMMIT) };
        let from_environment = std::env::var_os("MIMALLOC_ARENA_EAGER_COMMIT").is_some();
        assert!(
            from_environment || value == 0,
            "arena_eager_commit is {value}"
        );
    }

    #[cfg(test)]
    #[test]
    fn the_process_has_no_huge_pages_unless_the_environment_says_otherwise() {
        if std::env::var_os("MIMALLOC_ALLOW_THP").is_some() {
            return;
        }
        // SAFETY: it reads a flag of this process.
        let off = unsafe { libc::prctl(libc::PR_GET_THP_DISABLE, 0, 0, 0, 0) };
        assert_eq!(off, 1, "the kernel may give this process huge pages");
    }
}

/// Large blocks of zeroes that take no memory until they are written to.
///
/// mimalloc zeroes a block whose pages have been in use before by writing to
/// all of it. A QUIC endpoint receives into 3 MiB, of which datagrams ever
/// reach a tenth: whether the rest was the process's memory from the start
/// was up to which pages the endpoint got. So the pages of such a block are
/// given back to the kernel, which has a page of zeroes for each when it is
/// first touched.
#[cfg(all(
    feature = "mimalloc",
    target_os = "linux",
    target_env = "musl",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod large_zeroes {
    use super::{Layout, UNDER};
    use std::alloc::GlobalAlloc;

    /// The smallest such block. A smaller one is written to in full soon
    /// enough, and costs less to zero than the call.
    const LARGE: usize = 256 * 1024;

    pub(super) unsafe fn alloc_zeroed(layout: Layout) -> *mut u8 {
        if layout.size() < LARGE {
            // SAFETY: the caller's contract, passed on.
            return unsafe { UNDER.alloc_zeroed(layout) };
        }
        // SAFETY: the caller's contract, passed on.
        let block = unsafe { UNDER.alloc(layout) };
        if !block.is_null() {
            // SAFETY: the block is this long and nobody else's.
            unsafe { zero(block, layout.size()) };
        }
        block
    }

    /// Makes `size` bytes at `block` zero, its whole pages without a write.
    unsafe fn zero(block: *mut u8, size: usize) {
        // SAFETY: it reads a constant of the system.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let before = block.align_offset(page).min(size);
        let pages = (size - before) / page * page;
        // SAFETY: whole pages of the block, private to the process and with
        // nothing in them that is of use to anyone.
        let given_back = pages > 0
            && unsafe {
                let first = block.add(before);
                libc::madvise(first.cast(), pages, libc::MADV_DONTNEED) == 0
            };
        let (before, after) = if given_back {
            (before, before + pages)
        } else {
            (size, size)
        };
        // SAFETY: both ranges are within the block.
        unsafe {
            block.write_bytes(0, before);
            block.add(after).write_bytes(0, size - after);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{alloc_zeroed, Layout, LARGE, UNDER};
        use std::alloc::GlobalAlloc;

        /// How many of the block's whole pages the process holds.
        fn pages_held(block: *mut u8, size: usize) -> usize {
            // SAFETY: it reads a constant of the system.
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
            let before = block.align_offset(page);
            let mut held = vec![0u8; (size - before) / page];
            // SAFETY: whole pages of a block that is allocated, and a byte
            // for each.
            let told = unsafe {
                let first = block.add(before);
                libc::mincore(first.cast(), held.len() * page, held.as_mut_ptr())
            };
            assert_eq!(told, 0);
            held.iter().filter(|page| **page & 1 != 0).count()
        }

        #[test]
        fn a_large_block_of_zeroes_is_no_memory_until_it_is_written_to() {
            let layout = Layout::from_size_align(8 * LARGE + 100, 16).unwrap();
            for _ in 0..4 {
                // SAFETY: each block is used within its layout and freed once.
                unsafe {
                    // Its pages are used and free when the next one comes.
                    let used = UNDER.alloc(layout);
                    used.write_bytes(7, layout.size());
                    UNDER.dealloc(used, layout);

                    let block = alloc_zeroed(layout);
                    assert!(pages_held(block, layout.size()) <= 1);
                    let bytes = std::slice::from_raw_parts(block, layout.size());
                    assert!(bytes.iter().all(|byte| *byte == 0));
                    block.write_bytes(1, layout.size());
                    UNDER.dealloc(block, layout);
                }
            }
        }

        #[test]
        fn blocks_of_any_size_and_alignment_are_zero() {
            for size in [1, 100, LARGE - 1, LARGE, LARGE + 1, 3 * LARGE + 5000] {
                for align in [1, 64, 4096, 65536] {
                    let layout = Layout::from_size_align(size, align).unwrap();
                    // SAFETY: each block is used within its layout and freed
                    // once.
                    unsafe {
                        let used = UNDER.alloc(layout);
                        used.write_bytes(7, size);
                        UNDER.dealloc(used, layout);
                        let block = alloc_zeroed(layout);
                        assert_eq!(block.align_offset(align), 0);
                        let bytes = std::slice::from_raw_parts(block, size);
                        assert!(bytes.iter().all(|byte| *byte == 0), "{layout:?}");
                        UNDER.dealloc(block, layout);
                    }
                }
            }
        }
    }
}

/// The heap as the allocator counts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heap {
    /// Bytes allocated and not freed.
    pub live: usize,
    /// The most `live` was since the start or [`reset_peak`].
    pub peak: usize,
    /// Allocations made (not reallocations).
    pub allocs: u64,
}

/// The heap; `None` when [`CountingAlloc`] is not the global allocator
/// (nothing was ever counted).
#[must_use]
pub fn heap() -> Option<Heap> {
    let peak = PEAK.load(Ordering::Relaxed);
    (peak > 0).then(|| Heap {
        live: LIVE.load(Ordering::Relaxed),
        peak,
        allocs: ALLOCS.load(Ordering::Relaxed),
    })
}

/// Starts the peak again from the live bytes (a memory test's window).
pub fn reset_peak() {
    PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[global_allocator]
    static ALLOC: CountingAlloc = CountingAlloc;

    /// The counters are the process's, and the other tests of this binary
    /// allocate and free while this one runs (one of them moves 8 MiB at a
    /// time). The block is 64 MiB and every bound leaves half of it for what
    /// they move between two readings.
    #[test]
    fn live_bytes_follow_allocations_and_the_peak_holds_the_most() {
        const BLOCK: usize = 64 << 20;
        let before = heap().expect("installed here");
        reset_peak();
        let block = vec![1u8; BLOCK];
        let during = heap().unwrap();
        assert!(
            during.live >= before.live + BLOCK / 2,
            "{before:?} {during:?}"
        );
        assert!(during.allocs > before.allocs);
        drop(block);
        let after = heap().unwrap();
        assert!(
            after.live + BLOCK / 2 <= during.live,
            "{during:?} {after:?}"
        );
        assert!(after.peak + BLOCK / 2 >= during.live, "{after:?}");
        reset_peak();
        let reset = heap().unwrap();
        assert!(
            reset.peak + BLOCK / 2 <= during.live,
            "{during:?} {reset:?}"
        );
    }
}
