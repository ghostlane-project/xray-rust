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
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use bytes::{Buf, Bytes};
use tokio::io::AsyncWrite;

use ghostlane_runtime::memory_budget::ByteBudget;

use super::h3::TransferActivity;
use crate::{memory_class, MemoryClass};

/// The size of every chunk, and of the largest DATA frame an upload sends
/// (`h2::MAX_UPLOAD_DATA_BYTES` is this constant). A write that is no multiple
/// of it leaves one partly filled chunk, the last.
pub(super) const CHUNK_BYTES: usize = 16 * 1024;

/// No uplink's share of the upload memory falls below this, so an uplink
/// always moves at a useful rate however many upload.
pub(super) const MIN_UPLINK_SHARE: usize = 64 * 1024;

/// The bytes the pipes of all uploading uplinks share: half the process
/// budget `B`, so the pipes and the POSTs being sent stay near `B` together.
pub(super) fn uplink_part(budget_capacity: usize) -> usize {
    budget_capacity / 2
}

/// The part the uplinks share under `class`, or `None` where each pipe keeps
/// its bound.
///
/// The share is for the constrained class, where the process's memory has a
/// hard limit and an uplink's two POSTs of bytes are a large part of it. On
/// the standard class a pipe holds its bound whatever the others do: half
/// that class's budget is less than eight full pipes, and a share there took
/// upload speed from parallel uploads for memory nothing was short of.
pub(super) fn class_part(class: MemoryClass, budget_capacity: usize) -> Option<usize> {
    match class {
        MemoryClass::Constrained => Some(uplink_part(budget_capacity)),
        MemoryClass::Standard => None,
    }
}

/// How many bytes one uplink's pipe holds while `uploading` uplinks carry
/// bytes: its `bound` (the POST bound drawn for it), or an equal part of
/// `part` when that is less, and never below [`MIN_UPLINK_SHARE`]. A lone
/// uplink keeps the whole bound.
pub(super) fn uplink_share(bound: usize, part: usize, uploading: u64) -> usize {
    let uploading = usize::try_from(uploading.max(1)).unwrap_or(usize::MAX);
    bound.min((part / uploading).max(MIN_UPLINK_SHARE))
}

/// Packet-up uplinks that carried bytes in the current or the previous
/// activity period.
static PACKET_UPLINKS: TransferActivity = TransferActivity::new();

/// What makes a pipe hold less than its bound while others upload.
struct Share {
    activity: &'static TransferActivity,
    /// The activity period in which this uplink last counted.
    period: AtomicU64,
    part: PartSource,
}

/// Where a write reads the bytes the uplinks share.
enum PartSource {
    /// A part that never changes; `None` is a pipe that keeps its bound.
    #[cfg(test)]
    Fixed(Option<usize>),
    /// Half this budget's capacity, whatever the process's memory class.
    #[cfg(test)]
    Budget(&'static ByteBudget),
    /// The process's memory class and budget, read at each write that needs
    /// them, so a change of either reaches the uplinks that live through it.
    Process,
}

impl PartSource {
    /// The part, or `None` when the pipe keeps its bound.
    fn get(&self) -> Option<usize> {
        match self {
            #[cfg(test)]
            Self::Fixed(part) => *part,
            #[cfg(test)]
            Self::Budget(budget) => Some(uplink_part(budget.capacity())),
            Self::Process => class_part(memory_class(), ByteBudget::process().capacity()),
        }
    }
}

/// A pipe that holds at most `capacity` bytes; a write past that waits for a
/// take.
#[cfg(test)]
pub(super) fn packet_pipe(capacity: usize) -> (PacketPipeWriter, PacketPipeReader) {
    new_pipe(capacity, None)
}

/// A pipe that holds at most `bound` bytes, or, on the constrained memory
/// class (see [`class_part`]), its share of the process budget's
/// [`uplink_part`] while other uplinks write:
/// `min(bound, max(MIN_UPLINK_SHARE, part / uploading))`, judged at each
/// write. On the standard class it holds its bound.
///
/// An uplink counts as uploading only through a write that takes its pipe
/// past [`MIN_UPLINK_SHARE`], that is, while its writer outpaces its POSTs;
/// it keeps counting until the end of the next activity period after such a
/// write, so a quiet one stops counting against the others. A write that
/// leaves the pipe at or under the minimum is accepted without marking and
/// without reading the count (its cap is at least the minimum anyway), so
/// the small requests of interactive uplinks never shrink anyone's share.
///
/// A share that falls below what the pipe holds revokes nothing: the writer
/// waits for the next take, as it does when the pipe is full, and a take
/// still hands over everything waiting, at most one POST. Together the pipes
/// hold at most `part` (or the minimum share each, when that is more) once
/// every uplink has counted; an uplink that filled its pipe before others
/// began to upload holds up to its bound until its next take. Each pipe may
/// also hold the spare room of one chunk. No uplink waits on another.
pub(super) fn shared_packet_pipe(bound: usize) -> (PacketPipeWriter, PacketPipeReader) {
    new_pipe(
        bound,
        Some(Share::new(&PACKET_UPLINKS, PartSource::Process)),
    )
}

impl Share {
    fn new(activity: &'static TransferActivity, part: PartSource) -> Self {
        Self {
            activity,
            period: AtomicU64::new(0),
            part,
        }
    }
}

fn new_pipe(capacity: usize, share: Option<Share>) -> (PacketPipeWriter, PacketPipeReader) {
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            chunks: VecDeque::new(),
            buffered: 0,
            capacity: capacity.max(1),
            share,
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
    /// The pipe's bound.
    capacity: usize,
    share: Option<Share>,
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
    fn push(&mut self, input: &[u8], room: usize) -> usize {
        let accepted = input.len().min(room);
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

    /// How many more bytes a write of `len` bytes may add at `now`. A write
    /// that takes the pipe past [`MIN_UPLINK_SHARE`] counts the uplink as
    /// uploading; a smaller one does not.
    fn room(&self, len: usize, now: Instant) -> usize {
        let cap = match &self.share {
            Some(share) if self.buffered.saturating_add(len) > MIN_UPLINK_SHARE => {
                match share.part.get() {
                    Some(part) => {
                        uplink_share(self.capacity, part, share.activity.mark(&share.period, now))
                    }
                    None => self.capacity,
                }
            }
            Some(_) => self.capacity.min(MIN_UPLINK_SHARE),
            None => self.capacity,
        };
        cap.saturating_sub(self.buffered)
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

impl PacketPipeWriter {
    /// One write at `now`: accepts up to the room the uplink's cap leaves.
    fn write_at(
        &self,
        cx: &mut Context<'_>,
        input: &[u8],
        now: Instant,
    ) -> Poll<io::Result<usize>> {
        let (accepted, reader) = {
            let mut state = self.shared.lock();
            if state.reader_closed || state.writer_closed {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if input.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let room = state.room(input.len(), now);
            if room == 0 {
                State::register(&mut state.write_waker, cx.waker());
                return Poll::Pending;
            }
            let accepted = state.push(input, room);
            (accepted, state.read_waker.take())
        };
        if let Some(reader) = reader {
            reader.wake();
        }
        Poll::Ready(Ok(accepted))
    }
}

impl AsyncWrite for PacketPipeWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_at(cx, input, Instant::now())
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
/// span two or more. The HTTP/2 upload takes what the peer's window grants, at
/// most [`CHUNK_BYTES`], so a frame that lies in one chunk is a share of it
/// and a frame that crosses a chunk's end is copied once. A chunk is freed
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
    use std::time::Duration;

    use ghostlane_runtime::memory_budget::ByteBudgetSettings;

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

    const CONSTRAINED_PART: usize = 1_500_000;
    const STANDARD_PART: usize = 7_500_000;
    const BOUND: usize = 1_000_000;

    fn uplinks() -> &'static TransferActivity {
        Box::leak(Box::new(TransferActivity::new()))
    }

    fn pipe_on(
        activity: &'static TransferActivity,
        bound: usize,
        part: usize,
    ) -> (PacketPipeWriter, PacketPipeReader) {
        new_pipe(
            bound,
            Some(Share::new(activity, PartSource::Fixed(Some(part)))),
        )
    }

    /// Makes `count` other uplinks count as uploading at `now`.
    fn others_upload(activity: &TransferActivity, count: usize, now: Instant) {
        for _ in 0..count {
            activity.mark(&AtomicU64::new(0), now);
        }
    }

    fn write_now(writer: &PacketPipeWriter, input: &[u8], now: Instant) -> Poll<usize> {
        let (_wakes, waker) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        writer
            .write_at(&mut cx, input, now)
            .map(|written| written.unwrap())
    }

    fn buffered(writer: &PacketPipeWriter) -> usize {
        writer.shared.lock().buffered
    }

    #[test]
    fn a_lone_uplink_keeps_the_whole_bound_and_twenty_share_the_part() {
        assert_eq!(uplink_share(BOUND, CONSTRAINED_PART, 0), BOUND);
        assert_eq!(uplink_share(BOUND, CONSTRAINED_PART, 1), BOUND);
        assert_eq!(uplink_share(BOUND, CONSTRAINED_PART, 20), 75_000);
        assert_eq!(uplink_share(BOUND, STANDARD_PART, 1), BOUND);
        assert_eq!(uplink_share(BOUND, STANDARD_PART, 20), 375_000);
        assert_eq!(uplink_share(BOUND, STANDARD_PART, 7), 1_071_428.min(BOUND));
        // Never below the minimum, however many upload.
        assert_eq!(uplink_share(BOUND, CONSTRAINED_PART, 100), MIN_UPLINK_SHARE);
        assert_eq!(
            uplink_share(BOUND, CONSTRAINED_PART, u64::MAX),
            MIN_UPLINK_SHARE
        );
        // A bound smaller than the share wins, even below the minimum.
        assert_eq!(uplink_share(30_000, CONSTRAINED_PART, 2), 30_000);
        assert_eq!(uplink_share(30_000, CONSTRAINED_PART, 100), 30_000);
        assert_eq!(uplink_part(3_000_000), CONSTRAINED_PART);
        assert_eq!(uplink_part(15_000_000), STANDARD_PART);
    }

    #[test]
    fn only_the_constrained_class_shares() {
        assert_eq!(
            class_part(MemoryClass::Constrained, 3_000_000),
            Some(CONSTRAINED_PART)
        );
        assert_eq!(class_part(MemoryClass::Standard, 15_000_000), None);
        assert_eq!(class_part(MemoryClass::Standard, 3_000_000), None);
    }

    /// A pipe whose source gives no part: what the standard class makes.
    #[test]
    fn a_pipe_with_no_part_keeps_its_bound_and_counts_nobody() {
        let activity = uplinks();
        let (writer, _reader) =
            new_pipe(BOUND, Some(Share::new(activity, PartSource::Fixed(None))));
        let now = Instant::now();
        others_upload(activity, 50, now);
        let input = vec![3_u8; BOUND + 10_000];
        assert_eq!(write_now(&writer, &input, now), Poll::Ready(BOUND));
        assert_eq!(buffered(&writer), BOUND);
        // It did not count itself among the uploading uplinks.
        assert_eq!(activity.mark(&AtomicU64::new(0), now), 51);
    }

    #[test]
    fn a_lone_pipe_fills_to_the_post_bound() {
        let (writer, _reader) = pipe_on(uplinks(), BOUND, CONSTRAINED_PART);
        let now = Instant::now();
        let input = vec![7_u8; BOUND + 5];
        assert_eq!(write_now(&writer, &input, now), Poll::Ready(BOUND));
        assert_eq!(write_now(&writer, &input, now), Poll::Pending);
    }

    #[test]
    fn a_pipe_accepts_up_to_its_share_and_no_further() {
        let activity = uplinks();
        let (writer, _reader) = pipe_on(activity, BOUND, CONSTRAINED_PART);
        let now = Instant::now();
        others_upload(activity, 19, now);
        let input = vec![1_u8; 200_000];
        assert_eq!(write_now(&writer, &input, now), Poll::Ready(75_000));
        assert_eq!(write_now(&writer, &input, now), Poll::Pending);
        assert_eq!(buffered(&writer), 75_000);
    }

    #[tokio::test]
    async fn a_share_that_falls_below_what_is_buffered_holds_the_writer_until_a_take() {
        let activity = uplinks();
        let (writer, mut reader) = pipe_on(activity, BOUND, CONSTRAINED_PART);
        let now = Instant::now();
        let input = vec![3_u8; 400_000];
        assert_eq!(write_now(&writer, &input, now), Poll::Ready(400_000));

        others_upload(activity, 19, now);
        let (wakes, waker) = counting_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(writer.write_at(&mut cx, b"more", now).is_pending());
        // Nothing buffered is dropped, and nothing more is accepted.
        assert_eq!(buffered(&writer), 400_000);
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);

        let payload = reader.take_payload().await.unwrap();
        assert_eq!(payload.remaining(), 400_000);
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        assert_eq!(write_now(&writer, &input, now), Poll::Ready(75_000));
    }

    #[tokio::test]
    async fn twenty_writers_that_never_stop_hold_no_more_than_the_part_together() {
        let activity = uplinks();
        let now = Instant::now();
        let mut pipes: Vec<_> = (0..20)
            .map(|_| pipe_on(activity, BOUND, CONSTRAINED_PART))
            .collect();
        // Every uplink counts once before the measure begins.
        for (writer, reader) in &mut pipes {
            let past_the_minimum = vec![0_u8; MIN_UPLINK_SHARE + 1];
            assert!(write_now(writer, &past_the_minimum, now).is_ready());
            reader.take_payload().await.unwrap();
        }
        let input = vec![9_u8; CHUNK_BYTES * 3];
        let mut most = 0;
        for round in 0..200 {
            for (writer, _) in &pipes {
                while write_now(writer, &input, now).is_ready() {}
            }
            let total: usize = pipes.iter().map(|(writer, _)| buffered(writer)).sum();
            most = most.max(total);
            assert!(
                total <= CONSTRAINED_PART,
                "round {round}: {total} bytes held"
            );
            // The takes proceed, a few uplinks each round.
            for (_, reader) in pipes.iter_mut().skip(round % 20).step_by(7) {
                reader.take_payload().await;
            }
        }
        assert_eq!(most, CONSTRAINED_PART);
    }

    #[test]
    fn an_uplink_that_goes_quiet_stops_counting_after_the_activity_period() {
        let activity = uplinks();
        let (writer, _reader) = pipe_on(activity, BOUND, CONSTRAINED_PART);
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        others_upload(activity, 19, at(0));
        let input = vec![0_u8; 200_000];
        assert_eq!(write_now(&writer, &input, at(10)), Poll::Ready(75_000));
        // The others still count for the period after their last bytes.
        assert_eq!(write_now(&writer, &input, at(1_100)), Poll::Pending);
        // Two periods on, only this uplink counts: it has its whole bound.
        assert_eq!(write_now(&writer, &input, at(2_500)), Poll::Ready(200_000));
    }

    #[test]
    fn small_writes_never_count_an_uplink_and_never_shrink_a_bulk_uplinks_share() {
        let activity = uplinks();
        let now = Instant::now();
        let small: Vec<_> = (0..50)
            .map(|_| pipe_on(activity, BOUND, CONSTRAINED_PART))
            .collect();
        for (writer, _) in &small {
            assert_eq!(write_now(writer, &[1_u8; 10_000], now), Poll::Ready(10_000));
            assert_eq!(write_now(writer, &[1_u8; 10_000], now), Poll::Ready(10_000));
        }
        let (bulk, _reader) = pipe_on(activity, BOUND, CONSTRAINED_PART);
        let input = vec![5_u8; BOUND + 1];
        assert_eq!(write_now(&bulk, &input, now), Poll::Ready(BOUND));
    }

    #[test]
    fn a_write_that_stays_under_the_minimum_does_not_mark_the_uplink() {
        let activity = uplinks();
        let now = Instant::now();
        let (writer, _reader) = pipe_on(activity, BOUND, CONSTRAINED_PART);
        assert_eq!(
            write_now(&writer, &[1_u8; 40_000], now),
            Poll::Ready(40_000)
        );
        assert_eq!(activity.mark(&AtomicU64::new(0), now), 1);
        // A write that takes the pipe past the minimum marks it.
        assert_eq!(
            write_now(&writer, &[1_u8; 30_000], now),
            Poll::Ready(30_000)
        );
        assert_eq!(activity.mark(&AtomicU64::new(0), now), 3);
    }

    #[test]
    fn a_pipe_follows_a_change_of_the_budget_it_was_made_under() {
        let budget: &'static ByteBudget =
            Box::leak(Box::new(ByteBudget::with_settings(ByteBudgetSettings {
                capacity: 3_000_000,
                floor: 4_096,
            })));
        let activity = uplinks();
        let (writer, _reader) = new_pipe(
            BOUND,
            Some(Share::new(activity, PartSource::Budget(budget))),
        );
        let now = Instant::now();
        others_upload(activity, 19, now);
        let input = vec![2_u8; 400_000];
        assert_eq!(write_now(&writer, &input, now), Poll::Ready(75_000));
        budget.set(Some(ByteBudgetSettings {
            capacity: 6_000_000,
            floor: 4_096,
        }));
        assert_eq!(write_now(&writer, &input, now), Poll::Ready(75_000));
        assert_eq!(write_now(&writer, &input, now), Poll::Pending);
    }
}
