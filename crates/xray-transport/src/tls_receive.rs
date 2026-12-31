//! What a TLS client session receives into.
//!
//! A record is opened where it was received and copied once, to where the
//! reader wants it. The buffer that takes it belongs to no session. Each
//! thread has one, and a session borrows it to read (`ClientTlsStream`'s
//! `poll_read`, in `tls_stream`) and gives it back when the poll is over. So
//! it can hold four full records (two on a phone), and one read of the
//! carrier brings as many, while a session that waits holds only what it has
//! of a record that is still coming, in as many bytes as that is, and
//! nothing between two records.
//!
//! On its own rustls allocates and zeroes a buffer of a record's size when
//! data comes and frees it once the records in it are processed, which is
//! once a record or two; it reads 4 KiB first and then the rest; and it
//! copies each record's plaintext into a buffer of its own, from which the
//! reader copies it again.
//!
//! What a read of the carrier brings depends on the reader's room. With room
//! for a full record it asks for those that fill it and not for what follows
//! them (`read_len_for`), so that nothing but the beginning of a record is
//! left when the buffer goes back, which has to be copied out, and back in
//! at the next read.
//!
//! With less room than that something is left in any case. This is how
//! frames are read, an HTTP/2 frame's 9 bytes of header first and its
//! payload then. Such a reader comes back at once, so its session has the
//! buffer until then, with all that a read of the carrier can bring. What
//! waits in it costs nothing: the rest of a record that was taken in part
//! stays where it was opened, and the records behind it stay sealed. The
//! session gives the buffer back as soon as it is through with them, or has
//! to wait for the carrier.
//!
//! A reader can also stop for as long as it likes, when nobody takes what it
//! has read. For this reason only so many sessions of the process have a
//! buffer at a time between their polls ([`Hold`]). The others read what the
//! reader has room for, one record at least, and copy out what it leaves.

use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustls::PlaintextSink;
use tokio::io::ReadBuf;

use crate::{memory_class, MemoryClass};

/// The plaintext of a full record.
pub(crate) const RECORD_PLAINTEXT: usize = 16 * 1024;

/// The most a full record adds to its plaintext: its header, and in TLS 1.2
/// with AES-GCM the part of the nonce that goes with it and the tag. A
/// TLS 1.3 record adds 22 bytes.
const RECORD_OVERHEAD: usize = 5 + 8 + 16;

/// Buffers a thread keeps: one for its sessions, and one for those whose
/// carrier is a session too, which reads while they have theirs.
const KEPT: usize = 2;

/// What a session must have received and not passed on to have the buffer for
/// it until the next poll. Less is copied out sooner than it is held.
pub(crate) const WORTH_HOLDING: usize = 1024;

/// How many sessions have a buffer between their polls.
#[cfg(not(test))]
fn holders() -> &'static AtomicUsize {
    static HOLDERS: AtomicUsize = AtomicUsize::new(0);
    &HOLDERS
}

/// Each test counts its own, on a thread of its own.
#[cfg(test)]
pub(crate) fn holders() -> &'static AtomicUsize {
    thread_local! {
        static HOLDERS: &'static AtomicUsize = Box::leak(Box::default());
    }
    HOLDERS.with(|holders| *holders)
}

fn holders_at_most(class: MemoryClass) -> usize {
    match class {
        MemoryClass::Standard => 16,
        MemoryClass::Constrained => 4,
    }
}

thread_local! {
    static KEEP: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

fn buffer_len(class: MemoryClass) -> usize {
    let records = match class {
        MemoryClass::Standard => crate::lab_knob!("GL_TLSREAD", 4),
        MemoryClass::Constrained => 2,
    };
    records * (RECORD_PLAINTEXT + RECORD_OVERHEAD)
}

/// A buffer for a session to receive into, until [`give_back`].
pub(crate) fn borrow() -> Vec<u8> {
    KEEP.try_with(|keep| keep.borrow_mut().pop())
        .ok()
        .flatten()
        .unwrap_or_else(|| vec![0; buffer_len(memory_class())])
}

/// Keeps a buffer that [`borrow`] gave for the next session of this thread.
pub(crate) fn give_back(buffer: Vec<u8>) {
    // One that a long handshake message has made larger is not kept, nor
    // is one that finds no place, which `with` only drops.
    if buffer.len() > buffer_len(memory_class()) {
        return;
    }
    let _ = KEEP.try_with(|keep| {
        let mut keep = keep.borrow_mut();
        if keep.len() < KEPT {
            keep.push(buffer);
        }
    });
}

/// A session's right to have its buffer until the next poll.
pub(crate) struct Hold {
    holders: &'static AtomicUsize,
}

impl Hold {
    /// `None` while as many sessions have it as may.
    pub(crate) fn take() -> Option<Self> {
        let holders = holders();
        let most = holders_at_most(memory_class());
        holders
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                (held < most).then_some(held + 1)
            })
            .ok()
            .map(|_| Self { holders })
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.holders.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The room of one read, as its session fills it.
pub(crate) struct Room<'a, 'b> {
    output: &'a mut ReadBuf<'b>,
    /// What `output` may be filled to.
    stop: usize,
}

impl<'a, 'b> Room<'a, 'b> {
    pub(crate) fn new(output: &'a mut ReadBuf<'b>, stop: usize) -> Self {
        Self { output, stop }
    }
}

impl PlaintextSink for Room<'_, '_> {
    fn room(&self) -> usize {
        self.stop - self.output.filled().len()
    }

    fn put(&mut self, plaintext: &[u8]) {
        self.output.put_slice(plaintext);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `test` on a thread that keeps no buffer yet.
    fn on_a_new_thread(test: impl FnOnce() + Send + 'static) {
        std::thread::spawn(test).join().expect("the test's thread");
    }

    fn kept() -> usize {
        KEEP.with(|keep| keep.borrow().len())
    }

    #[test]
    fn a_thread_lends_the_buffer_it_got_back() {
        on_a_new_thread(|| {
            let first = borrow();
            // The carrier of a session that reads is a session too.
            let second = borrow();
            let (outer, inner) = (first.as_ptr(), second.as_ptr());
            assert_eq!(first.len(), buffer_len(memory_class()));
            give_back(second);
            give_back(first);
            assert_eq!(kept(), KEPT);
            let (first, second) = (borrow(), borrow());
            assert_eq!((first.as_ptr(), second.as_ptr()), (outer, inner));
            assert_eq!(kept(), 0);
        });
    }

    #[test]
    fn a_thread_keeps_two_buffers_and_none_that_grew() {
        on_a_new_thread(|| {
            let mut grown = borrow();
            grown.push(0);
            give_back(grown);
            assert_eq!(kept(), 0);

            let buffers: Vec<_> = (0..3).map(|_| borrow()).collect();
            buffers.into_iter().for_each(give_back);
            assert_eq!(kept(), KEPT);
        });
    }

    #[test]
    fn so_many_sessions_hold_a_buffer_and_no_more() {
        let most = holders_at_most(memory_class());
        let mut holds: Vec<_> = (0..most).map(|_| Hold::take().expect("a place")).collect();
        assert!(Hold::take().is_none());
        assert!(Hold::take().is_none());
        holds.pop();
        holds.push(Hold::take().expect("the place of the one that ended"));
        assert!(Hold::take().is_none());
        drop(holds);
        assert_eq!(holders().load(Ordering::Relaxed), 0);
    }

    /// Full records of either version, four and two, and the longest there
    /// can be: rustls takes no buffer that has no room for that.
    #[test]
    fn a_buffer_holds_what_a_read_asks_for() {
        let longest = RECORD_PLAINTEXT + 2_048 + 5;
        assert!(buffer_len(MemoryClass::Constrained) >= longest);
        assert_eq!(buffer_len(MemoryClass::Constrained), 2 * 16_413);
        assert_eq!(buffer_len(MemoryClass::Standard), 4 * 16_413);
    }
}
