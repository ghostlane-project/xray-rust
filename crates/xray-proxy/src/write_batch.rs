//! The room a stream seals a bulk write in. It is held between the write and
//! its flush only: a thread keeps the last one given back for the next stream
//! that needs one, since blocks of this size stay in the footprint once freed.
use std::cell::Cell;

/// What the records one write seals may come to, 32 KiB. Eight records of
/// 8 KiB (64 KiB) cut 4 more points of instructions from 8 uploading flows and
/// cost three times the peak memory.
pub(crate) const MAX_BATCH: usize = 32 * 1024;
/// The room a quiet stream may keep: one record of 8 KiB.
pub(crate) const MAX_KEPT: usize = 8 * 1024;

thread_local! {
    static SPARE: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

/// Makes room for `bytes` in `pending`, which is empty. Either buffer held
/// ciphertext alone, so neither is wiped.
pub(crate) fn reserve(pending: &mut Vec<u8>, bytes: usize) {
    debug_assert!(pending.is_empty());
    if bytes > pending.capacity() && bytes > MAX_KEPT {
        *pending = SPARE.try_with(Cell::take).unwrap_or_default();
    }
    pending.reserve_exact(bytes);
}

/// Gives a batch's room back once `pending`, ciphertext alone, is written out:
/// a stream that went quiet holds no more than one record's.
pub(crate) fn release(pending: &mut Vec<u8>) {
    if pending.is_empty() && pending.capacity() > MAX_KEPT {
        let batch = std::mem::take(pending);
        let _ = SPARE.try_with(|spare| spare.set(batch));
    }
}
