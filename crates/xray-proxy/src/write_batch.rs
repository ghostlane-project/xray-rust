//! The room a stream seals a write in. It is held between the write and its
//! flush only, so a stream that went quiet holds none: a thread keeps what was
//! given back last for the next stream that writes, a room of one record and
//! one of a batch. Were it freed, every request would ask the allocator for
//! another, and blocks of a batch's size stay in the footprint once freed.
use std::cell::Cell;

/// What the records one write seals may come to, 32 KiB. Eight records of
/// 8 KiB (64 KiB) cut 4 more points of instructions from 8 uploading flows and
/// cost three times the peak memory.
pub(crate) const MAX_BATCH: usize = 32 * 1024;
/// The largest room of one record, 8 KiB. A write that needs no more does not
/// take the room of a batch.
pub(crate) const MAX_SINGLE: usize = 8 * 1024;

thread_local! {
    /// For a record, and for a batch.
    static SPARES: [Cell<Vec<u8>>; 2] = const { [const { Cell::new(Vec::new()) }; 2] };
}

/// Which spare a room of `bytes` is.
fn kind(bytes: usize) -> usize {
    usize::from(bytes > MAX_SINGLE)
}

/// Makes room for `bytes` in `pending`, which is empty. Either buffer held
/// ciphertext alone, so neither is wiped.
pub(crate) fn reserve(pending: &mut Vec<u8>, bytes: usize) {
    debug_assert!(pending.is_empty());
    if bytes > pending.capacity() {
        *pending = SPARES
            .try_with(|spares| spares[kind(bytes)].take())
            .unwrap_or_default();
    }
    pending.reserve_exact(bytes);
}

/// Gives the room back once `pending`, ciphertext alone, is written out. The
/// thread keeps the larger of two.
pub(crate) fn release(pending: &mut Vec<u8>) {
    if !pending.is_empty() || pending.capacity() == 0 {
        return;
    }
    let room = std::mem::take(pending);
    let _ = SPARES.try_with(|spares| {
        let spare = &spares[kind(room.capacity())];
        let kept = spare.take();
        spare.set(if kept.capacity() > room.capacity() {
            kept
        } else {
            room
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `test` on a thread that keeps no room yet.
    fn on_a_new_thread(test: impl FnOnce() + Send + 'static) {
        std::thread::spawn(test).join().expect("the test's thread");
    }

    #[test]
    fn a_written_out_stream_holds_no_room_and_the_next_write_gets_it() {
        on_a_new_thread(|| {
            for bytes in [100, MAX_SINGLE, MAX_SINGLE + 1, MAX_BATCH] {
                let (mut one, mut another) = (Vec::new(), Vec::new());
                reserve(&mut one, bytes);
                assert_eq!(one.capacity(), bytes);
                let room = one.as_ptr();
                // What waits for the carrier stays where it is.
                one.push(7);
                release(&mut one);
                assert_eq!((one.as_ptr(), one.len()), (room, 1));

                one.clear();
                release(&mut one);
                assert_eq!(one.capacity(), 0);
                reserve(&mut another, bytes);
                assert_eq!((another.as_ptr(), another.capacity()), (room, bytes));
            }
        });
    }

    #[test]
    fn a_small_write_leaves_the_room_of_a_batch_to_the_next_batch() {
        on_a_new_thread(|| {
            let mut batch = Vec::with_capacity(MAX_BATCH);
            let room = batch.as_ptr();
            release(&mut batch);
            let mut small = Vec::new();
            reserve(&mut small, 40);
            assert_eq!(small.capacity(), 40);
            release(&mut small);
            reserve(&mut batch, MAX_BATCH);
            assert_eq!(batch.as_ptr(), room);
        });
    }

    #[test]
    fn a_thread_keeps_the_larger_of_two_rooms() {
        on_a_new_thread(|| {
            let (mut large, mut small) = (Vec::with_capacity(4096), Vec::with_capacity(64));
            let room = large.as_ptr();
            release(&mut large);
            release(&mut small);
            reserve(&mut small, 64);
            assert_eq!((small.as_ptr(), small.capacity()), (room, 4096));
        });
    }
}
