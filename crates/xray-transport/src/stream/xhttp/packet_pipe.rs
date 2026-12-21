//! The uplink of a packet-up flow: the bytes written to it that no POST has
//! taken yet.
//!
//! Xray's packet-up writer puts every write into pooled 8 KiB buffers
//! (`pipe.New(pipe.WithSizeLimit(maxUploadSize - buf.Size))` in
//! `splithttp/dialer.go`), and its uploader takes all of them as one POST. A
//! flow there holds memory for the bytes waiting to be sent and nothing more.
//!
//! This pipe keeps the same bound, `scMaxEachPostBytes`, and the same POSTs: a
//! reader takes everything waiting, which is at most one POST. Its bytes lie
//! in chunks of one size, [`CHUNK_BYTES`] (16 KiB), whatever the size of the
//! writes: a write fills the last chunk's spare room and the rest goes into
//! new chunks of that size. The unit is the HTTP/2 upload's DATA frame bound,
//! so a full frame is exactly one full chunk. Its memory is the bytes waiting
//! plus at most one partly filled chunk, and a take hands those bytes over and
//! leaves the pipe holding nothing. tokio's duplex,
//! which this replaces, kept its buffer at its high-water mark (up to the
//! bound) for the flow's lifetime, and the worker read it into a scratch
//! buffer of the bound that every flow held, idle or not.
//!
//! A take hands over the chunks themselves ([`PacketPayload`]), as Xray hands
//! its `MultiBuffer` to the POST: the HTTP/2 and HTTP/3 uploads send from
//! them, and each chunk is freed once its last byte is sent. Joining them
//! into one allocation held every byte twice while the copy was made, and
//! the copy whole until the POST's last DATA frame was written.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::mem;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::{Buf, Bytes};
use tokio::io::AsyncWrite;

/// The size of every chunk, and of the largest DATA frame an upload sends
/// (`h2::MAX_UPLOAD_DATA_BYTES` is this constant). A write that is no multiple
/// of it leaves one partly filled chunk, the last.
pub(super) const CHUNK_BYTES: usize = 16 * 1024;

/// A pipe that holds at most `capacity` bytes; a write past that waits for a
/// take.
pub(super) fn packet_pipe(capacity: usize) -> (PacketPipeWriter, PacketPipeReader) {
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            chunks: VecDeque::new(),
            buffered: 0,
            capacity: capacity.max(1),
            writer_closed: false,
            reader_closed: false,
            read_waker: None,
            write_waker: None,
        }),
    });
    (
        PacketPipeWriter {
            shared: Arc::clone(&shared),
        },
        PacketPipeReader { shared },
    )
}

struct Shared {
    state: Mutex<State>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // No code holding this lock can panic between two consistent states.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct State {
    /// Each chunk has the capacity [`CHUNK_BYTES`]. Every chunk but the last
    /// is full; only the last may have room.
    chunks: VecDeque<Vec<u8>>,
    buffered: usize,
    capacity: usize,
    writer_closed: bool,
    reader_closed: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl State {
    /// Copies as much of `input` as the pipe has room for. Writes fill the
    /// last chunk's spare room; what does not fit goes into new chunks of
    /// [`CHUNK_BYTES`] each, whatever the write's size. The bytes buffered
    /// never exceed `capacity`; the room allocated may exceed them by less
    /// than one chunk, the spare room of the last.
    fn push(&mut self, input: &[u8]) -> usize {
        let accepted = input.len().min(self.capacity - self.buffered);
        let mut rest = &input[..accepted];
        if let Some(last) = self.chunks.back_mut() {
            let fill = (last.capacity() - last.len()).min(rest.len());
            last.extend_from_slice(&rest[..fill]);
            rest = &rest[fill..];
        }
        while !rest.is_empty() {
            let (part, after) = rest.split_at(rest.len().min(CHUNK_BYTES));
            let mut chunk = Vec::with_capacity(CHUNK_BYTES);
            chunk.extend_from_slice(part);
            self.chunks.push_back(chunk);
            rest = after;
        }
        self.buffered += accepted;
        accepted
    }

    fn register(slot: &mut Option<Waker>, waker: &Waker) {
        match slot {
            Some(registered) if registered.will_wake(waker) => {}
            _ => *slot = Some(waker.clone()),
        }
    }
}

/// The flow's side: an [`AsyncWrite`] that accepts up to the pipe's room.
pub(super) struct PacketPipeWriter {
    shared: Arc<Shared>,
}

impl PacketPipeWriter {
    fn close(&self) {
        let reader = {
            let mut state = self.shared.lock();
            state.writer_closed = true;
            state.read_waker.take()
        };
        if let Some(reader) = reader {
            reader.wake();
        }
    }

    /// Heap the pipe holds now: its chunks and their queue.
    #[cfg(test)]
    pub(super) fn retained_bytes(&self) -> usize {
        let state = self.shared.lock();
        state.chunks.iter().map(Vec::capacity).sum::<usize>()
            + state.chunks.capacity() * mem::size_of::<Vec<u8>>()
    }
}

impl AsyncWrite for PacketPipeWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let (accepted, reader) = {
            let mut state = self.shared.lock();
            if state.reader_closed || state.writer_closed {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if input.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if state.buffered == state.capacity {
                State::register(&mut state.write_waker, cx.waker());
                return Poll::Pending;
            }
            let accepted = state.push(input);
            (accepted, state.read_waker.take())
        };
        if let Some(reader) = reader {
            reader.wake();
        }
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close();
        Poll::Ready(Ok(()))
    }
}

impl Drop for PacketPipeWriter {
    fn drop(&mut self) {
        self.close();
    }
}

/// The packet worker's side.
pub(super) struct PacketPipeReader {
    shared: Arc<Shared>,
}

impl PacketPipeReader {
    /// Takes everything waiting as one payload, or `None` once the writer is
    /// closed and nothing is left. Waits while the pipe is empty. Cancel-safe:
    /// bytes leave the pipe only in the poll that returns them.
    pub(super) async fn take_payload(&mut self) -> Option<PacketPayload> {
        poll_fn(|cx| self.poll_take(cx)).await
    }

    /// [`Self::take_payload`], joined into one exactly sized payload.
    #[cfg(test)]
    async fn take(&mut self) -> Option<Vec<u8>> {
        self.take_payload().await.map(PacketPayload::into_vec)
    }

    fn poll_take(&mut self, cx: &mut Context<'_>) -> Poll<Option<PacketPayload>> {
        let (chunks, buffered, writer) = {
            let mut state = self.shared.lock();
            if state.buffered == 0 {
                if state.writer_closed {
                    return Poll::Ready(None);
                }
                State::register(&mut state.read_waker, cx.waker());
                return Poll::Pending;
            }
            let chunks = mem::take(&mut state.chunks);
            let buffered = mem::replace(&mut state.buffered, 0);
            (chunks, buffered, state.write_waker.take())
        };
        if let Some(writer) = writer {
            writer.wake();
        }
        Poll::Ready(Some(PacketPayload {
            front: Bytes::new(),
            chunks,
            len: buffered,
        }))
    }
}

impl Drop for PacketPipeReader {
    fn drop(&mut self) {
        let (chunks, writer) = {
            let mut state = self.shared.lock();
            state.reader_closed = true;
            state.buffered = 0;
            (mem::take(&mut state.chunks), state.write_waker.take())
        };
        drop(chunks);
        if let Some(writer) = writer {
            writer.wake();
        }
    }
}

/// The bytes one take handed over, in the chunks they were written into.
///
/// As a [`Buf`], [`Buf::copy_to_bytes`] hands out the next bytes as a share
/// of their chunk when they lie in one, and copies exactly them when they
/// span two or more. An upload that takes no more than [`Buf::chunk`] at a
/// time never crosses a chunk's end, so it copies nothing. A chunk is freed
/// once every byte of it is handed out and the shares of it are dropped.
#[derive(Default)]
pub(super) struct PacketPayload {
    /// The chunk being handed out, once a part of it has been; empty
    /// otherwise. As `Bytes`, a part of it can be shared rather than copied.
    front: Bytes,
    /// The chunks after `front`, untouched.
    chunks: VecDeque<Vec<u8>>,
    /// Bytes not yet handed out, in `front` and `chunks`.
    len: usize,
}

impl PacketPayload {
    /// One exactly sized payload, for the uploads that send one slice (the
    /// HTTP/1 POST) and the placements that encode it into headers.
    pub(super) fn into_vec(self) -> Vec<u8> {
        if self.front.is_empty() {
            return join_chunks(self.chunks, self.len);
        }
        if self.chunks.is_empty() {
            return Vec::from(self.front);
        }
        let mut payload = Vec::with_capacity(self.len);
        payload.extend_from_slice(&self.front);
        for chunk in self.chunks {
            payload.extend_from_slice(&chunk);
        }
        payload
    }

    /// Moves the next chunk into `front` once `front` is used up. The last
    /// chunk can have spare room; it is kept as it is, with no reallocation,
    /// and is at most one chunk's room.
    fn load_front(&mut self) {
        if self.front.is_empty() {
            if let Some(chunk) = self.chunks.pop_front() {
                self.front = Bytes::from(chunk);
            }
        }
    }

    /// Lets go of `front`'s chunk once every byte of it is handed out.
    fn release_front(&mut self) {
        if self.front.is_empty() {
            self.front = Bytes::new();
        }
    }
}

impl From<Vec<u8>> for PacketPayload {
    fn from(payload: Vec<u8>) -> Self {
        Self {
            len: payload.len(),
            front: Bytes::from(payload),
            chunks: VecDeque::new(),
        }
    }
}

impl std::fmt::Debug for PacketPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PacketPayload")
            .field("len", &self.len)
            .field(
                "chunks",
                &(usize::from(!self.front.is_empty()) + self.chunks.len()),
            )
            .finish()
    }
}

impl Buf for PacketPayload {
    fn remaining(&self) -> usize {
        self.len
    }

    fn chunk(&self) -> &[u8] {
        if self.front.is_empty() {
            self.chunks.front().map_or(&[], Vec::as_slice)
        } else {
            &self.front
        }
    }

    fn advance(&mut self, mut count: usize) {
        assert!(
            count <= self.len,
            "advanced {count} bytes past a payload of {}",
            self.len
        );
        self.len -= count;
        while count > 0 {
            self.load_front();
            let step = count.min(self.front.len());
            self.front.advance(step);
            self.release_front();
            count -= step;
        }
    }

    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        assert!(
            len <= self.len,
            "asked for {len} bytes of a payload of {}",
            self.len
        );
        self.load_front();
        if len <= self.front.len() {
            self.len -= len;
            let shared = self.front.split_to(len);
            self.release_front();
            return shared;
        }
        let mut copy = Vec::with_capacity(len);
        while copy.len() < len {
            self.load_front();
            let step = (len - copy.len()).min(self.front.len());
            copy.extend_from_slice(&self.front[..step]);
            self.advance(step);
        }
        Bytes::from(copy)
    }
}

/// One exactly sized payload. A lone chunk moves (trimmed of its spare
/// room); several are copied once, each freed as soon as it is copied.
fn join_chunks(chunks: VecDeque<Vec<u8>>, buffered: usize) -> Vec<u8> {
    let mut chunks = chunks.into_iter();
    if chunks.len() == 1 {
        if let Some(mut only) = chunks.next() {
            only.shrink_to_fit();
            return only;
        }
    }
    let mut payload = Vec::with_capacity(buffered);
    for chunk in chunks {
        payload.extend_from_slice(&chunk);
    }
    payload
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use tokio::io::AsyncWriteExt;

    use super::*;

    const POST: usize = 200_000;

    struct CountingWaker(AtomicUsize);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counting_waker() -> (Arc<CountingWaker>, Waker) {
        let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        (Arc::clone(&counter), Waker::from(counter))
    }

    #[tokio::test]
    async fn an_idle_pipe_holds_nothing_and_a_header_holds_one_chunk() {
        let (mut writer, mut reader) = packet_pipe(POST);
        assert_eq!(writer.retained_bytes(), 0);

        writer.write_all(&[0x42; 64]).await.unwrap();
        assert!(
            writer.retained_bytes() <= CHUNK_BYTES + 4 * mem::size_of::<Vec<u8>>(),
            "a 64-byte header holds {} bytes",
            writer.retained_bytes()
        );

        let payload = reader.take().await.unwrap();
        assert_eq!(payload, [0x42; 64]);
        assert_eq!(payload.capacity(), payload.len());
        assert_eq!(writer.retained_bytes(), 0);
    }

    #[tokio::test]
    async fn a_take_returns_everything_waiting_in_order_and_releases_it() {
        let (mut writer, mut reader) = packet_pipe(POST);
        let input: Vec<u8> = (0..150_000_usize).map(|index| index as u8).collect();
        for piece in input.chunks(1_000) {
            writer.write_all(piece).await.unwrap();
        }
        // Small writes are gathered: no chunk per write.
        let retained = writer.retained_bytes();
        assert!(
            retained <= input.len() + CHUNK_BYTES + 64 * mem::size_of::<Vec<u8>>(),
            "150 000 bytes in 1 000-byte writes hold {retained} bytes"
        );

        let payload = reader.take().await.unwrap();
        assert!(payload == input, "the payload lost or reordered bytes");
        assert_eq!(payload.capacity(), payload.len());
        assert_eq!(writer.retained_bytes(), 0);
    }

    /// The capacity of each chunk the pipe holds.
    fn chunk_capacities(writer: &PacketPipeWriter) -> Vec<usize> {
        writer
            .shared
            .lock()
            .chunks
            .iter()
            .map(Vec::capacity)
            .collect()
    }

    /// The address range of each chunk the pipe holds.
    fn chunk_ranges(writer: &PacketPipeWriter) -> Vec<std::ops::Range<usize>> {
        let state = writer.shared.lock();
        state
            .chunks
            .iter()
            .map(|chunk| {
                let start = chunk.as_ptr() as usize;
                start..start + chunk.len()
            })
            .collect()
    }

    #[tokio::test]
    async fn a_large_write_goes_into_chunks_of_one_size_in_order() {
        for len in [128 * 1024, 100_000, CHUNK_BYTES, CHUNK_BYTES + 1, 1] {
            let (mut writer, mut reader) = packet_pipe(1 << 20);
            let input: Vec<u8> = (0..len).map(|index| (index * 31 % 251) as u8).collect();
            assert_eq!(writer.write(&input).await.unwrap(), len);
            let capacities = chunk_capacities(&writer);
            assert_eq!(capacities.len(), len.div_ceil(CHUNK_BYTES), "{len} bytes");
            assert!(
                capacities.iter().all(|&capacity| capacity == CHUNK_BYTES),
                "{len} bytes made chunks of {capacities:?}"
            );
            assert!(reader.take().await.unwrap() == input, "{len} bytes");
        }
    }

    #[tokio::test]
    async fn small_writes_gather_in_the_last_chunks_room() {
        let (mut writer, _reader) = packet_pipe(POST);
        for _ in 0..40 {
            writer.write_all(&[7; 1_000]).await.unwrap();
        }
        assert_eq!(chunk_capacities(&writer), [CHUNK_BYTES; 3]);
        writer.write_all(&[7; 100]).await.unwrap();
        assert_eq!(chunk_capacities(&writer).len(), 3);
    }

    #[tokio::test]
    async fn the_pipe_holds_at_most_its_capacity_and_a_take_makes_room() {
        let (mut writer, mut reader) = packet_pipe(POST);
        let input = vec![0x11; POST + 10];
        assert_eq!(writer.write(&input).await.unwrap(), POST);
        // The room allocated exceeds the bytes by less than one chunk.
        assert!(writer.retained_bytes() < POST + CHUNK_BYTES + 32 * mem::size_of::<Vec<u8>>());

        let (wakes, waker) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut writer)
            .poll_write(&mut cx, &input[POST..])
            .is_pending());

        assert_eq!(reader.take().await.unwrap().len(), POST);
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, &input[POST..]),
            Poll::Ready(Ok(10))
        ));
        assert_eq!(reader.take().await.unwrap(), [0x11; 10]);
    }

    #[tokio::test]
    async fn the_bound_is_exact_for_any_capacity() {
        for capacity in [
            1,
            100,
            CHUNK_BYTES - 1,
            CHUNK_BYTES,
            CHUNK_BYTES + 1,
            2 * CHUNK_BYTES,
            50_001,
        ] {
            let (mut writer, mut reader) = packet_pipe(capacity);
            let input = vec![0x33; capacity + 10];
            assert_eq!(writer.write(&input).await.unwrap(), capacity);
            assert_eq!(writer.shared.lock().buffered, capacity);
            assert_eq!(
                chunk_capacities(&writer).len(),
                capacity.div_ceil(CHUNK_BYTES)
            );
            let (_wakes, waker) = counting_waker();
            let mut cx = Context::from_waker(&waker);
            assert!(Pin::new(&mut writer)
                .poll_write(&mut cx, &input)
                .is_pending());
            assert_eq!(reader.take().await.unwrap().len(), capacity);
        }
        // Small writes stop at the bound too.
        let (mut writer, _reader) = packet_pipe(CHUNK_BYTES + 5);
        let mut accepted = 0;
        for _ in 0..40 {
            let (_wakes, waker) = counting_waker();
            let mut cx = Context::from_waker(&waker);
            if let Poll::Ready(Ok(count)) = Pin::new(&mut writer).poll_write(&mut cx, &[1; 1_000]) {
                accepted += count;
            }
        }
        assert_eq!(accepted, CHUNK_BYTES + 5);
    }

    #[tokio::test]
    async fn a_reader_waits_for_bytes_and_ends_after_the_last_ones() {
        let (mut writer, mut reader) = packet_pipe(POST);
        let (wakes, waker) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(reader.poll_take(&mut cx).is_pending());

        writer.write_all(b"last").await.unwrap();
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        writer.shutdown().await.unwrap();

        assert_eq!(reader.take().await.unwrap(), b"last");
        assert_eq!(reader.take().await, None);
        assert_eq!(
            writer.write(b"late").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn dropping_the_writer_ends_the_reader() {
        let (writer, mut reader) = packet_pipe(POST);
        drop(writer);
        assert_eq!(reader.take().await, None);
    }

    #[tokio::test]
    async fn dropping_the_reader_frees_its_bytes_and_breaks_a_waiting_writer() {
        let (mut writer, reader) = packet_pipe(POST);
        let input = vec![0x22; POST + 1];
        assert_eq!(writer.write(&input).await.unwrap(), POST);
        let (wakes, waker) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut writer)
            .poll_write(&mut cx, &input[POST..])
            .is_pending());

        drop(reader);
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        assert_eq!(writer.retained_bytes(), 0);
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, &input[POST..]),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe
        ));
    }

    /// The DATA frames `H2Upload::send_owned` cuts from `payload`: each as
    /// large as the next grant allows, at most 16 KiB.
    fn frames(payload: &mut impl Buf, grants: &[usize]) -> Vec<Bytes> {
        let mut frames = Vec::new();
        for grant in grants.iter().cycle() {
            if !payload.has_remaining() {
                break;
            }
            let wanted = payload.remaining().min(CHUNK_BYTES);
            frames.push(payload.copy_to_bytes(wanted.min(*grant)));
        }
        frames
    }

    /// Whether `frame` lies inside one of the chunks at `ranges`.
    fn inside_a_chunk(frame: &Bytes, ranges: &[std::ops::Range<usize>]) -> bool {
        let start = frame.as_ptr() as usize;
        ranges
            .iter()
            .any(|range| range.start <= start && start + frame.len() <= range.end)
    }

    #[tokio::test]
    async fn a_frame_inside_a_chunk_shares_it_and_one_across_chunks_is_a_copy() {
        let writes = [64, 1_000, 128 * 1024, 7, 16 * 1024, 20_000, 1, 8 * 1024];
        let grants = [16 * 1024, 4_096, 16 * 1024, 1, 16 * 1024, 9_000];
        let (mut writer, mut reader) = packet_pipe(1 << 20);
        let mut input = Vec::new();
        for (index, len) in writes.into_iter().enumerate() {
            let bytes: Vec<u8> = (0..len).map(|byte| (byte * 7 + index) as u8).collect();
            writer.write_all(&bytes).await.unwrap();
            input.extend_from_slice(&bytes);
        }
        let ranges = chunk_ranges(&writer);
        let ends: Vec<usize> = ranges
            .iter()
            .scan(0, |end, range| {
                *end += range.len();
                Some(*end)
            })
            .collect();
        let mut payload = reader.take_payload().await.unwrap();
        let frames = frames(&mut payload, &grants);
        let mut start = 0;
        let mut copies = 0;
        for frame in &frames {
            assert!(frame.len() <= CHUNK_BYTES);
            let end = start + frame.len();
            let crosses = ends
                .iter()
                .any(|&boundary| start < boundary && boundary < end);
            if crosses {
                copies += 1;
            } else {
                assert!(inside_a_chunk(frame, &ranges), "a frame was copied");
            }
            start = end;
        }
        assert!(copies > 0, "the grants never crossed a chunk");
        assert!(
            frames.concat() == input,
            "the frames lost or reordered bytes"
        );
        assert!(!payload.has_remaining());
        assert!(payload.chunks.is_empty() && payload.front.is_empty());
    }

    #[tokio::test]
    async fn a_full_frame_is_one_full_chunk_without_a_copy() {
        let (mut writer, mut reader) = packet_pipe(1 << 20);
        writer.write_all(&vec![9; 128 * 1024]).await.unwrap();
        let ranges = chunk_ranges(&writer);
        let mut payload = reader.take_payload().await.unwrap();
        let frames = frames(&mut payload, &[CHUNK_BYTES]);
        assert_eq!(frames.len(), 8);
        for (frame, range) in frames.iter().zip(&ranges) {
            assert_eq!(frame.len(), CHUNK_BYTES);
            assert_eq!(frame.as_ptr() as usize, range.start);
        }
    }

    #[tokio::test]
    async fn a_frame_after_a_short_grant_crosses_the_chunks_end_as_a_copy() {
        let (mut writer, mut reader) = packet_pipe(1 << 20);
        let input: Vec<u8> = (0..3 * CHUNK_BYTES)
            .map(|index| (index % 253) as u8)
            .collect();
        writer.write_all(&input).await.unwrap();
        let ranges = chunk_ranges(&writer);
        let mut payload = reader.take_payload().await.unwrap();
        let frames = frames(&mut payload, &[4_096, CHUNK_BYTES]);
        assert_eq!(frames[0].len(), 4_096);
        assert!(inside_a_chunk(&frames[0], &ranges[..1]));
        // The next frame is full size, ends inside the next chunk, and is a
        // copy of exactly its bytes: it lies in neither chunk it spans.
        assert_eq!(frames[1].len(), CHUNK_BYTES);
        assert!(frames[1][..] == input[4_096..4_096 + CHUNK_BYTES]);
        assert!(!inside_a_chunk(&frames[1], &ranges[..2]));
        assert!(frames.concat() == input);
    }

    #[tokio::test]
    async fn a_payload_read_as_a_buf_frees_each_chunk_once_it_is_read() {
        let (mut writer, mut reader) = packet_pipe(POST);
        let input: Vec<u8> = (0..150_000_usize)
            .map(|index| (index % 251) as u8)
            .collect();
        for piece in input.chunks(1_000) {
            writer.write_all(piece).await.unwrap();
        }
        let mut payload = reader.take_payload().await.unwrap();
        let chunks = payload.chunks.len();
        assert_eq!(chunks, 150_000_usize.div_ceil(CHUNK_BYTES));

        let ends: Vec<usize> = (1..=chunks)
            .map(|chunk| (chunk * CHUNK_BYTES).min(input.len()))
            .collect();
        let mut output = Vec::new();
        while payload.has_remaining() {
            let step = payload.chunk().len().min(3_000);
            output.extend_from_slice(&payload.chunk()[..step]);
            payload.advance(step);
            let read = output.len();
            let held = usize::from(!payload.front.is_empty()) + payload.chunks.len();
            let unread = ends.iter().filter(|&&end| end > read).count();
            assert_eq!(
                held, unread,
                "after {read} bytes the payload holds {held} chunks"
            );
        }
        assert!(output == input, "the payload lost or reordered bytes");
    }

    #[tokio::test]
    async fn a_cancelled_take_leaves_the_bytes_in_the_pipe() {
        let (mut writer, mut reader) = packet_pipe(POST);
        {
            let take = reader.take();
            tokio::pin!(take);
            let (_wakes, waker) = counting_waker();
            let mut cx = Context::from_waker(&waker);
            assert!(take.as_mut().poll(&mut cx).is_pending());
        }
        writer.write_all(b"kept").await.unwrap();
        assert_eq!(reader.take().await.unwrap(), b"kept");
    }
}
