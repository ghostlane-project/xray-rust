//! The one place the workspace takes its 64-bit atomics from.
//!
//! 32-bit MIPS (`mipsel-unknown-linux-musl`, most cheap routers) has no
//! 64-bit atomic instructions: `std::sync::atomic::AtomicU64` and `AtomicI64`
//! do not exist there (`max-atomic-width` is 32). Every crate of the
//! workspace, and the vendored GotaTun, imports the two types from here:
//!
//! ```
//! use ghostlane_atomic64::AtomicU64;
//! use std::sync::atomic::Ordering;
//!
//! static COUNT: AtomicU64 = AtomicU64::new(0);
//! COUNT.fetch_add(1, Ordering::Relaxed);
//! assert_eq!(COUNT.load(Ordering::Relaxed), 1);
//! ```
//!
//! - Where the target has 64-bit atomics (`target_has_atomic = "64"`: amd64,
//!   arm64, armv7, x86, every Apple and Android target), these ARE std's
//!   types, re-exported: no cost, no other crate compiled.
//! - Elsewhere they are portable-atomic's, whose `fallback` feature emulates
//!   them with a small table of spin locks: correct, slower under contention,
//!   and it never allocates, so the counting global allocator can use it.
//!
//! The API used here is the common one of both (`new` is `const`, `load`,
//! `store`, `swap`, `fetch_*`, `compare_exchange*`, `fetch_update`,
//! `get_mut`, `into_inner`), with `std::sync::atomic::Ordering`.
//!
//! `scripts/ghostlane/check-atomic64.sh` (a drop-in of `p6-ci.sh`) fails on
//! any other source of `AtomicU64` or `AtomicI64` in the shipped code.

#![no_std]
#![warn(missing_docs)]

#[cfg(target_has_atomic = "64")]
pub use core::sync::atomic::{AtomicI64, AtomicU64};

#[cfg(not(target_has_atomic = "64"))]
pub use portable_atomic::{AtomicI64, AtomicU64};

#[cfg(test)]
mod tests {
    use super::{AtomicI64, AtomicU64};
    use core::sync::atomic::Ordering;

    #[test]
    fn the_types_count_past_32_bits() {
        let unsigned = AtomicU64::new(u64::from(u32::MAX));
        assert_eq!(
            unsigned.fetch_add(2, Ordering::Relaxed),
            u64::from(u32::MAX)
        );
        assert_eq!(unsigned.load(Ordering::Relaxed), u64::from(u32::MAX) + 2);
        let signed = AtomicI64::new(i64::from(i32::MIN));
        signed.fetch_sub(1, Ordering::SeqCst);
        assert_eq!(signed.load(Ordering::SeqCst), i64::from(i32::MIN) - 1);
        assert_eq!(
            signed.compare_exchange(
                i64::from(i32::MIN) - 1,
                7,
                Ordering::AcqRel,
                Ordering::Acquire
            ),
            Ok(i64::from(i32::MIN) - 1)
        );
        assert_eq!(signed.into_inner(), 7);
    }

    #[cfg(target_has_atomic = "64")]
    #[test]
    fn with_64_bit_atomics_they_are_std_s_own_types() {
        // a std function taking std's type accepts ours: they are one type
        fn takes_std(atomic: &core::sync::atomic::AtomicU64) -> u64 {
            atomic.load(Ordering::Relaxed)
        }
        assert_eq!(takes_std(&AtomicU64::new(5)), 5);
        let _: &core::sync::atomic::AtomicI64 = &AtomicI64::new(0);
    }
}
