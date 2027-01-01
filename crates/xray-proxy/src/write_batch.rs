//! The room a stream seals a write in. It is held between the write and its
//! flush only, so a stream that went quiet holds none: a thread keeps what was
//! given back last for the next stream that writes, a room of one record and
//! one of a batch. Were it freed, every request would ask the allocator for
//! another, and blocks of a batch's size stay in the footprint once freed.
//!
//! A write of some length whose bytes the caller has no more use for is sealed
//! where they are, and only what goes around them is put together here.
use std::cell::Cell;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::AsyncWrite;

/// What the records one write seals may come to, 32 KiB. Eight records of
/// 8 KiB (64 KiB) cut 4 more points of instructions from 8 uploading flows and
/// cost three times the peak memory.
pub(crate) const MAX_BATCH: usize = 32 * 1024;
/// The largest room of one record, 8 KiB. A write that needs no more does not
/// take the room of a batch.
pub(crate) const MAX_SINGLE: usize = 8 * 1024;

/// A write shorter than this is copied: it goes out in one piece then.
pub(crate) const LEAST_IN_PLACE: usize = 4 * 1024;
/// The most payloads one write seals where they are: a relay's 64 KiB in the
/// shortest records there are.
pub(crate) const MOST_IN_PLACE: usize = 9;
/// The most that stands between two of them: VMess's tag and padding, and a
/// length with a tag of its own.
const BETWEEN: usize = 16 + 63 + 18;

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

/// What the records of one write have besides their payloads: lengths, tags
/// and padding. All of it goes out with the payloads in one call.
pub(crate) struct Around {
    bytes: [u8; (MOST_IN_PLACE + 1) * BETWEEN],
    len: usize,
    /// Where what stands before each payload ends.
    before: [usize; MOST_IN_PLACE],
    payloads: usize,
}

impl Around {
    pub(crate) fn new() -> Self {
        Self {
            bytes: [0; (MOST_IN_PLACE + 1) * BETWEEN],
            len: 0,
            before: [0; MOST_IN_PLACE],
            payloads: 0,
        }
    }

    /// The next `len` bytes, to be written.
    pub(crate) fn room(&mut self, len: usize) -> &mut [u8] {
        let start = self.len;
        self.len += len;
        &mut self.bytes[start..self.len]
    }

    pub(crate) fn put(&mut self, bytes: &[u8]) {
        self.room(bytes.len()).copy_from_slice(bytes);
    }

    /// The next payload stands here.
    pub(crate) fn payload(&mut self) {
        self.before[self.payloads] = self.len;
        self.payloads += 1;
    }

    /// Sends it with `payloads`, each but the last of `each` bytes. What the
    /// carrier does not take is left in `pending`, which is empty: the
    /// payloads are the caller's again.
    pub(crate) fn send<S: AsyncWrite + Unpin>(
        &self,
        carrier: &mut S,
        cx: &mut Context<'_>,
        payloads: &[u8],
        each: usize,
        pending: &mut Vec<u8>,
    ) -> io::Result<()> {
        debug_assert_eq!(payloads.chunks(each).len(), self.payloads);
        let mut parts = [IoSlice::new(&[]); 2 * MOST_IN_PLACE + 1];
        let (mut count, mut from) = (0, 0);
        for (payload, &to) in payloads.chunks(each).zip(&self.before[..self.payloads]) {
            parts[count] = IoSlice::new(&self.bytes[from..to]);
            parts[count + 1] = IoSlice::new(payload);
            count += 2;
            from = to;
        }
        parts[count] = IoSlice::new(&self.bytes[from..self.len]);
        let mut left = &mut parts[..=count];
        while !left.is_empty() {
            match Pin::new(&mut *carrier).poll_write_vectored(cx, left) {
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(taken)) => IoSlice::advance_slices(&mut left, taken),
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Pending => {
                    reserve(pending, left.iter().map(|part| part.len()).sum());
                    for part in left.iter() {
                        pending.extend_from_slice(part);
                    }
                    break;
                }
            }
        }
        Ok(())
    }
}

/// A stream that seals a write where its bytes are.
pub trait SealInPlace: AsyncWrite {
    /// [`poll_write`](AsyncWrite::poll_write) of `buffer[..len]` for a writer
    /// that has no more use for it: so many of the bytes as were written, the
    /// answer, may be anything from then on.
    fn poll_write_in_place(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
        len: usize,
    ) -> Poll<io::Result<usize>> {
        self.poll_write(cx, &buffer[..len])
    }
}

/// A pipe has nothing to seal.
impl SealInPlace for tokio::io::DuplexStream {}

#[cfg(test)]
pub(crate) mod wire {
    //! A carrier that takes a write in parts, and as much as it is told to.
    use super::*;
    use std::collections::VecDeque;
    use tokio::io::{AsyncRead, ReadBuf};

    #[derive(Default)]
    pub(crate) struct Wire {
        pub(crate) taken: Vec<u8>,
        /// How long each write it took was.
        pub(crate) writes: Vec<usize>,
        /// How much it takes of the next writes; nothing of one that is 0,
        /// and everything once there are no more.
        pub(crate) takes: VecDeque<usize>,
    }

    impl AsyncRead for Wire {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Wire {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[IoSlice::new(bytes)])
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            parts: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let all: Vec<u8> = parts.iter().flat_map(|part| part.iter().copied()).collect();
            let takes = self.takes.pop_front().unwrap_or(usize::MAX).min(all.len());
            if takes == 0 {
                return Poll::Pending;
            }
            self.taken.extend_from_slice(&all[..takes]);
            self.writes.push(takes);
            Poll::Ready(Ok(takes))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
}

#[cfg(test)]
pub(crate) fn write_in_place<S: SealInPlace + Unpin>(stream: &mut S, data: &[u8], read: usize) {
    //! Writes `data` as a relay does that reads `read` bytes at a time: into a
    //! buffer that is overwritten as soon as a write took from it.
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for data in data.chunks(read) {
        let mut buffer = data.to_vec();
        buffer.extend_from_slice(b"what is behind it");
        let mut at = 0;
        while at < data.len() {
            let left = data.len() - at;
            match Pin::new(&mut *stream).poll_write_in_place(&mut cx, &mut buffer[at..], left) {
                Poll::Ready(taken) => {
                    let taken = taken.expect("the write");
                    assert!((1..=left).contains(&taken));
                    buffer[at..at + taken].fill(0xEE);
                    at += taken;
                    assert_eq!(buffer[at..data.len()], data[at..], "not written yet");
                }
                // The carrier takes what waits when it is asked again.
                Poll::Pending => {}
            }
        }
        assert_eq!(buffer[data.len()..], *b"what is behind it");
    }
    while Pin::new(&mut *stream).poll_flush(&mut cx).is_pending() {}
}

#[cfg(test)]
mod tests {
    use super::wire::Wire;
    use super::*;

    /// Three payloads of 10, 10 and 4 bytes, a letter before each and two
    /// behind the last one.
    fn around() -> (Around, Vec<u8>, &'static [u8]) {
        let mut around = Around::new();
        for letter in [b"a", b"b", b"c"] {
            around.put(letter);
            around.payload();
        }
        around.room(2).copy_from_slice(b"yz");
        let payloads = (0..24).map(|at| b'0' + at % 10).collect();
        (around, payloads, b"a0123456789b0123456789c0123yz")
    }

    #[test]
    fn what_goes_around_the_payloads_leaves_with_them_in_one_write() {
        let (around, payloads, wanted) = around();
        let (mut wire, mut pending) = (Wire::default(), Vec::new());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        around
            .send(&mut wire, &mut cx, &payloads, 10, &mut pending)
            .unwrap();
        assert_eq!(wire.taken, wanted);
        assert_eq!(wire.writes, [wanted.len()]);
        assert!(pending.is_empty());
    }

    #[test]
    fn what_the_carrier_does_not_take_waits_in_a_copy() {
        for first in 1..29 {
            for second in [None, Some(3)] {
                let (around, payloads, wanted) = around();
                let mut wire = Wire::default();
                wire.takes.push_back(first);
                wire.takes.extend(second);
                wire.takes.push_back(0);
                let mut pending = Vec::new();
                let mut cx = Context::from_waker(std::task::Waker::noop());
                around
                    .send(&mut wire, &mut cx, &payloads, 10, &mut pending)
                    .unwrap();
                let taken = wire.taken.len();
                assert_eq!(taken, (first + second.unwrap_or(0)).min(wanted.len()));
                assert_eq!(wire.taken, wanted[..taken]);
                assert_eq!(pending, wanted[taken..], "{first} {second:?}");
            }
        }
    }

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
