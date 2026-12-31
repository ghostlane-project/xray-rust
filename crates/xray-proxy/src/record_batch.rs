//! Sealed records read straight into the reader's room and opened there.
//!
//! [`RecordBuffer`] serves a quiet stream: it holds little more than one
//! record, which is opened in it, copied out of it and erased. A busy
//! download pays for that with a read of the carrier for every record or two
//! and with two more passes over every byte. Once records are long and the
//! reader brings room for them, [`RecordBatch::poll_read`] asks the carrier
//! for as many whole ones as fit, opens them where they lie and moves each
//! payload down over what the records before it added. Only a record the read
//! ended inside is copied, to the record buffer, and comes first in the next
//! read.

use crate::record_buffer::RecordBuffer;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, ReadBuf};

/// The most one read takes of the carrier: 64 KiB of payload with what its
/// records add. Room past it is not touched, so that a relay's large buffer
/// is not dirtied to its end by every read.
const MAX_READ: usize = 66 * 1024;

/// Shorter records are left to the record buffer. A stream of them waits for
/// its peer more than for its reads.
const MIN_RECORD: usize = 1024;

/// What opens a stream's records, each once and in their order.
pub(crate) trait OpenRecords {
    /// How long a sealed length is.
    fn length_len(&self) -> usize;

    /// Opens a sealed length: how long the sealed payload after it is, or
    /// `None` where the stream ends.
    fn open_length(&mut self, sealed: &mut [u8]) -> io::Result<Option<usize>>;

    /// Opens the payload of the length opened last. The plaintext takes the
    /// place of its first bytes; how many is told, none where the stream ends.
    fn open_payload(&mut self, sealed: &mut [u8]) -> io::Result<usize>;
}

/// Where a read left its stream.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// Before a sealed length, of which the record buffer may hold a part.
    Length,
    /// Before the end of a payload whose length was opened. The record buffer
    /// holds what there is of it and waits for the rest.
    Payload,
    /// At its end. Never told with a failure, which must not pass for one.
    End,
}

/// How long a stream's records are, which tells how much to read at once.
#[derive(Default)]
pub(crate) struct RecordBatch {
    /// The longest record of the last read, with its sealed length.
    record: usize,
}

impl RecordBatch {
    /// Counts a record that the record buffer brought.
    pub(crate) fn count(&mut self, record: usize) {
        self.record = record;
    }

    /// How much of `room` the next read may fill, counting the `unread`
    /// bytes that the record buffer holds and that come first. It is whole
    /// records if they stay as long as they were, so that the read ends where
    /// one does. `None` leaves the read to the record buffer.
    pub(crate) fn share(&self, room: usize, unread: usize) -> Option<usize> {
        if self.record < MIN_RECORD {
            return None;
        }
        static KNOB: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let knob = *KNOB.get_or_init(|| {
            std::env::var("GL_BATCH").ok().and_then(|v| v.parse().ok()).unwrap_or(MAX_READ / 1024)
        });
        let most = room.min(knob * 1024);
        let whole = most - most % self.record;
        (whole > unread).then_some(whole)
    }

    /// Reads the carrier once, up to `share` bytes with those that `buffer`
    /// held, and fills `out` with the plaintext of every whole record.
    ///
    /// Where the stream stands is told also with a `Pending`: a length that
    /// the buffer held may have been opened. `Pending` comes only with no
    /// plaintext, a failure beside what came before it, which the caller has
    /// to deliver first.
    pub(crate) fn poll_read<S: AsyncRead + Unpin>(
        &mut self,
        share: usize,
        carrier: &mut S,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
        buffer: &mut RecordBuffer,
        records: &mut impl OpenRecords,
    ) -> (Next, Poll<io::Result<()>>) {
        let room = out.initialize_unfilled_to(share);
        let unread = buffer.take_unread();
        let held = unread.len();
        room[..held].copy_from_slice(unread);
        let mut read = ReadBuf::new(&mut room[held..]);
        // The carrier's outcome is kept apart: records that the buffer gave
        // back come first in the stream, so they are opened and delivered
        // before the carrier's error or end counts.
        let (pending, carrier) = match Pin::new(carrier).poll_read(cx, &mut read) {
            Poll::Pending => (true, Ok(())),
            Poll::Ready(result) => (false, result),
        };
        let end = held + read.filled().len();
        let closed = !pending && carrier.is_ok() && end == held;

        let opened = open(&mut room[..end], records);
        if opened.longest != 0 {
            self.record = opened.longest;
        }
        // A record that fails comes before what the carrier said, and so
        // does the stream's own end, behind which nothing is read.
        let (next, result) = match opened.next {
            Err(error) => (Next::Length, Err(error)),
            Ok(Next::End) => (Next::End, Ok(())),
            Ok(next) => {
                let partial = opened.taken < end || next == Next::Payload;
                match carrier {
                    Ok(()) if closed && partial => (next, Err(io::ErrorKind::UnexpectedEof.into())),
                    Ok(()) if closed => (Next::End, Ok(())),
                    Ok(()) => {
                        if partial {
                            buffer.load(&room[opened.taken..end], opened.needed);
                        }
                        (next, Ok(()))
                    }
                    Err(error) => (next, Err(error)),
                }
            }
        };
        // What it held was taken into the reader's room.
        buffer.rest();
        crate::erase::erase(&mut room[opened.plain..end]);
        out.advance(opened.plain);
        if pending && opened.plain == 0 && result.is_ok() && next != Next::End {
            return (next, Poll::Pending);
        }
        (next, Poll::Ready(result))
    }
}

/// What [`open`] made of the bytes of a read.
struct Opened {
    /// The plaintext, at the beginning.
    plain: usize,
    /// The bytes of the records that were opened whole, and of the length of
    /// one that was not.
    taken: usize,
    /// How long the piece is that begins there.
    needed: usize,
    /// The longest record that was opened whole.
    longest: usize,
    next: io::Result<Next>,
}

/// Opens every whole record in `bytes` and brings their plaintext together at
/// its beginning.
fn open(bytes: &mut [u8], records: &mut impl OpenRecords) -> Opened {
    let length_len = records.length_len();
    let mut opened = Opened {
        plain: 0,
        taken: 0,
        needed: length_len,
        longest: 0,
        next: Ok(Next::Length),
    };
    while bytes.len() - opened.taken >= length_len {
        let start = opened.taken + length_len;
        let sealed = match records.open_length(&mut bytes[opened.taken..start]) {
            Ok(Some(sealed)) => sealed,
            end => {
                opened.next = end.map(|_| Next::End);
                break;
            }
        };
        opened.taken = start;
        if bytes.len() - start < sealed {
            opened.needed = sealed;
            opened.next = Ok(Next::Payload);
            break;
        }
        let plain = match records.open_payload(&mut bytes[start..start + sealed]) {
            Ok(plain) if plain != 0 => plain,
            end => {
                opened.next = end.map(|_| Next::End);
                break;
            }
        };
        bytes.copy_within(start..start + plain, opened.plain);
        opened.plain += plain;
        opened.taken = start + sealed;
        opened.longest = opened.longest.max(length_len + sealed);
    }
    opened
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::VecDeque, task::Waker};

    /// Records of a length in two bytes and a payload with a mark after it.
    /// Every byte is told once, so that a record opened twice or out of its
    /// order does not come out as it went in.
    #[derive(Default)]
    struct Marked {
        opened: u8,
    }

    const MARK: usize = 3;

    impl Marked {
        fn next(&mut self) -> u8 {
            self.opened = self.opened.wrapping_add(1);
            self.opened
        }

        fn seal(&mut self, payload: &[u8]) -> Vec<u8> {
            let mask = self.next();
            let mut wire: Vec<u8> = (payload.len() as u16)
                .to_be_bytes()
                .map(|byte| byte ^ mask)
                .to_vec();
            let mask = self.next();
            wire.extend(payload.iter().map(|byte| byte ^ mask));
            wire.extend([mask; MARK]);
            wire
        }
    }

    impl OpenRecords for Marked {
        fn length_len(&self) -> usize {
            2
        }

        fn open_length(&mut self, sealed: &mut [u8]) -> io::Result<Option<usize>> {
            assert_eq!(sealed.len(), 2);
            let mask = self.next();
            sealed.iter_mut().for_each(|byte| *byte ^= mask);
            let length = usize::from(u16::from_be_bytes([sealed[0], sealed[1]]));
            Ok((length != 0xffff).then_some(length + MARK))
        }

        fn open_payload(&mut self, sealed: &mut [u8]) -> io::Result<usize> {
            let mask = self.next();
            let (payload, mark) = sealed.split_at_mut(sealed.len() - MARK);
            if mark != [mask; MARK] {
                return Err(io::ErrorKind::InvalidData.into());
            }
            payload.iter_mut().for_each(|byte| *byte ^= mask);
            Ok(payload.len())
        }
    }

    enum Step {
        Bytes(Vec<u8>),
        Nothing,
        Fail,
    }

    /// A carrier that gives a script's steps, then its end.
    struct Carrier {
        steps: VecDeque<Step>,
        /// How much each read asked for.
        reads: Vec<usize>,
    }

    impl Carrier {
        fn new(steps: impl IntoIterator<Item = Step>) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                reads: Vec::new(),
            }
        }
    }

    impl AsyncRead for Carrier {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.reads.push(out.remaining());
            match self.steps.pop_front() {
                None => Poll::Ready(Ok(())),
                Some(Step::Nothing) => Poll::Pending,
                Some(Step::Fail) => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                Some(Step::Bytes(mut bytes)) => {
                    let rest = bytes.split_off(bytes.len().min(out.remaining()));
                    out.put_slice(&bytes);
                    if !rest.is_empty() {
                        self.steps.push_front(Step::Bytes(rest));
                    }
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    struct Stream {
        carrier: Carrier,
        batch: RecordBatch,
        buffer: RecordBuffer,
        records: Marked,
    }

    impl Stream {
        /// A stream whose last record took `record` bytes, and whose record
        /// buffer holds `unread`.
        fn new(record: usize, unread: &[u8], steps: impl IntoIterator<Item = Step>) -> Self {
            let mut stream = Self {
                carrier: Carrier::new(steps),
                batch: RecordBatch::default(),
                buffer: RecordBuffer::new(2, 2),
                records: Marked::default(),
            };
            stream.batch.count(record);
            if !unread.is_empty() {
                stream.buffer.load(unread, unread.len() + 1);
            }
            stream
        }

        /// How much plaintext a read brought, and what came of it. `None` is
        /// a read that has to wait.
        fn read(&mut self, room: &mut [u8]) -> (usize, Next, Option<io::Result<()>>) {
            let share = self
                .batch
                .share(room.len(), self.buffer.unread_len())
                .expect("room for a record");
            let mut out = ReadBuf::new(room);
            let (next, polled) = self.batch.poll_read(
                share,
                &mut self.carrier,
                &mut Context::from_waker(Waker::noop()),
                &mut out,
                &mut self.buffer,
                &mut self.records,
            );
            let result = match polled {
                Poll::Ready(result) => Some(result),
                Poll::Pending => None,
            };
            (out.filled().len(), next, result)
        }

        /// The plaintext of a read that brought some, and where it ended.
        fn bytes(&mut self, room: &mut [u8]) -> (usize, Next) {
            let (read, next, result) = self.read(room);
            result.expect("something to read").expect("no failure");
            (read, next)
        }
    }

    fn payloads(lengths: &[usize]) -> Vec<Vec<u8>> {
        let payload = |(index, length): (usize, &usize)| vec![index as u8 + 1; *length];
        lengths.iter().enumerate().map(payload).collect()
    }

    fn sealed(payloads: &[Vec<u8>]) -> Vec<u8> {
        let mut records = Marked::default();
        let seal = |payload: &Vec<u8>| records.seal(payload);
        payloads.iter().flat_map(seal).collect()
    }

    #[test]
    fn a_read_is_whole_records_and_none_for_short_ones_or_a_small_room() {
        let mut batch = RecordBatch::default();
        assert_eq!(batch.share(1 << 17, 0), None, "no record yet");
        batch.count(MIN_RECORD - 1);
        assert_eq!(batch.share(1 << 17, 0), None);
        // What Go's servers send: 8, 16 and 32 KiB with an AEAD's 34 bytes.
        for (record, records) in [(8_226, 8), (16_417, 4), (32_802, 2)] {
            batch.count(record);
            assert_eq!(batch.share(1 << 17, 0), Some(records * record));
            assert_eq!(batch.share(2 * record - 1, 0), Some(record));
            assert_eq!(batch.share(2 * record - 1, record - 1), Some(record));
            assert_eq!(batch.share(2 * record - 1, record), None);
            assert_eq!(batch.share(record - 1, 0), None);
        }
        // The longest record there is.
        batch.count(65_535 + 34);
        assert_eq!(batch.share(1 << 17, 0), Some(65_535 + 34));
    }

    #[test]
    fn whole_records_are_opened_in_the_room_by_one_read() {
        let payloads = payloads(&[2_000; 5]);
        let wire = sealed(&payloads);
        let mut stream = Stream::new(2_005, &[], [Step::Bytes(wire), Step::Nothing]);
        let mut room = vec![0xee; 9_000];
        let (read, next) = stream.bytes(&mut room);
        assert_eq!(next, Next::Length);
        assert_eq!(stream.carrier.reads, [4 * 2_005]);
        assert!(room[..read] == payloads[..4].concat());
        // Nothing sealed or moved is left behind, nothing more was touched.
        assert!(room[read..4 * 2_005].iter().all(|&byte| byte == 0));
        assert!(room[4 * 2_005..].iter().all(|&byte| byte == 0xee));
        assert_eq!(stream.buffer.unread_len(), 0);

        let (read, next) = stream.bytes(&mut room);
        assert_eq!(next, Next::Length);
        assert!(room[..read] == payloads[4]);
        assert!(matches!(stream.read(&mut room), (0, Next::Length, None)));
    }

    #[test]
    fn a_read_that_ends_inside_a_record_leaves_it_for_the_record_buffer() {
        let payloads = payloads(&[1_500, 3_000, 1]);
        let wire = sealed(&payloads);
        for cut in 1..wire.len() {
            let mut stream = Stream::new(
                2_000,
                &[],
                [Step::Bytes(wire[..cut].to_vec()), Step::Nothing],
            );
            let mut room = vec![0; 1 << 14];
            let (whole, mut left) = match cut {
                0..=1_504 => (0, cut),
                1_505..=4_509 => (1_500, cut - 1_505),
                _ => (4_500, cut - 4_510),
            };
            let (read, next) = stream.bytes(&mut room);
            assert_eq!(read, whole, "cut at {cut}");
            assert!(room[..read] == payloads.concat()[..read]);
            // An opened length is not kept: only what is still sealed is.
            let expected = if left >= 2 {
                left -= 2;
                Next::Payload
            } else {
                Next::Length
            };
            assert_eq!(next, expected, "cut at {cut}");
            assert_eq!(stream.buffer.unread_len(), left, "cut at {cut}");
        }
    }

    #[test]
    fn what_the_buffer_held_is_opened_before_the_carriers_outcome_counts() {
        let payloads = payloads(&[1_200, 1_300]);
        let wire = sealed(&payloads);
        let whole = payloads.concat();
        let outcomes = [
            (vec![Step::Nothing], Ok(Next::Length)),
            (vec![Step::Fail], Err(io::ErrorKind::ConnectionReset)),
            (vec![], Ok(Next::End)),
        ];
        for (steps, expected) in outcomes {
            let mut stream = Stream::new(4_000, &wire, steps);
            let mut room = vec![0; 1 << 13];
            let (read, next, result) = stream.read(&mut room);
            assert!(room[..read] == whole);
            let result = result.expect("two records").map_err(|error| error.kind());
            assert_eq!(result.map(|()| next), expected);
        }
        // With nothing to deliver, the carrier's "nothing yet" is the answer,
        // and what the buffer held is there again, less the opened length.
        let mut stream = Stream::new(4_000, &wire[..1_000], [Step::Nothing]);
        let read = stream.read(&mut vec![0; 1 << 13]);
        assert!(matches!(read, (0, Next::Payload, None)));
        assert_eq!(stream.buffer.unread_len(), 998);
    }

    #[test]
    fn a_failure_or_an_end_comes_after_the_plaintext_before_it() {
        let payloads = payloads(&[1_200, 1_300]);
        let wire = sealed(&payloads);
        let mut forged = wire.clone();
        *forged.last_mut().unwrap() ^= 1;
        // A record of no payload, and a length that ends the stream, each with
        // something behind it that nobody may open.
        let mut records = Marked::default();
        let mut empty: Vec<u8> = payloads
            .iter()
            .flat_map(|payload| records.seal(payload))
            .collect();
        let mut ended = empty.clone();
        empty.extend(records.seal(&[]));
        empty.extend([9; 100]);
        ended.extend([0xff ^ 5; 2]);
        ended.extend([9; 100]);
        let cases = [
            (forged, 1_200, Err(io::ErrorKind::InvalidData)),
            (empty, 2_500, Ok(Next::End)),
            (ended, 2_500, Ok(Next::End)),
        ];
        for (wire, plain, expected) in cases {
            let mut stream = Stream::new(4_000, &[], [Step::Bytes(wire)]);
            let mut room = vec![0; 1 << 13];
            let (read, next, result) = stream.read(&mut room);
            assert_eq!(read, plain);
            assert!(room[..read] == payloads.concat()[..read]);
            assert!(room[read..].iter().all(|&byte| byte == 0));
            let result = result.expect("no wait").map_err(|error| error.kind());
            assert_eq!(next == Next::End, expected.is_ok());
            assert_eq!(result.map(|()| next), expected);
            assert_eq!(stream.carrier.reads.len(), 1);
        }
        // The carrier ends inside a record: a length, or a payload.
        for left in [1, 2, 700] {
            let held = &wire[..1_205 + left];
            let mut stream = Stream::new(4_000, held, []);
            let (read, next, result) = stream.read(&mut vec![0; 1 << 13]);
            assert_eq!(read, 1_200);
            assert_ne!(next, Next::End);
            let error = result.expect("no wait").expect_err("a truncated record");
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    #[test]
    fn the_next_read_goes_by_the_longest_record_of_the_last() {
        let wire = sealed(&payloads(&[4_000, 1_100, 1_000]));
        let mut stream = Stream::new(2_000, &[], [Step::Bytes(wire)]);
        stream.bytes(&mut vec![0; 1 << 13]);
        assert_eq!(stream.batch.record, 4_005);
        // One that brought no whole record changes nothing.
        assert_eq!(stream.bytes(&mut vec![0; 1 << 13]), (0, Next::End));
        assert_eq!(stream.batch.record, 4_005);
    }
}
