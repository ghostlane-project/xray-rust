use crate::codec::UserError;
use crate::codec::UserError::*;
use crate::frame::{self, Frame, FrameSize};
use crate::hpack;

use bytes::{Buf, BufMut, BytesMut};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_write_buf;

use std::io::{self, Cursor};

// A macro to get around a method needing to borrow &mut self
macro_rules! limited_write_buf {
    ($self:expr) => {{
        let limit = $self.max_frame_size() + frame::HEADER_LEN;
        $self.buf.get_mut().limit(limit)
    }};
}

#[derive(Debug)]
pub struct FramedWrite<T, B> {
    /// Upstream `AsyncWrite`
    inner: T,
    final_flush_done: bool,

    encoder: Encoder<B>,
}

#[derive(Debug)]
struct Encoder<B> {
    /// HPACK encoder
    hpack: hpack::Encoder,

    /// Write buffer
    ///
    /// TODO: Should this be a ring buffer?
    buf: Cursor<BytesMut>,

    /// Next frame to encode
    next: Option<Next<B>>,

    /// Last data frame
    last_data_frame: Option<frame::Data<B>>,

    /// Max frame size, this is specified by the peer
    max_frame_size: FrameSize,

    /// Chain payloads bigger than this.
    chain_threshold: usize,

    /// Min buffer required to attempt to write a frame
    min_buffer_capacity: usize,

    /// xray-rust: DATA frames gathered into one write, or upstream's one a
    /// write.
    gather: Option<Gather>,
}

/// xray-rust: how many DATA frames go out in one write.
///
/// It starts at one and doubles with every full write the carrier takes at
/// once. A carrier that makes a write wait has a queue of its own already, and
/// what is gathered behind it would only be further ahead of the next stream's
/// frame: that halves it. So do [`SMALL_WRITES`] in a row, for the buffer's
/// sake.
#[derive(Debug)]
struct Gather {
    /// The most full frames a write may take.
    most: usize,
    /// How many the next one may take.
    now: usize,
    /// The write under way took in all it might.
    full: bool,
    /// The carrier made the write under way wait.
    waited: bool,
    /// The writes of a frame or less since the last larger one.
    small: u8,
}

#[derive(Debug)]
enum Next<B> {
    Data(frame::Data<B>),
    Continuation(frame::Continuation),
}

/// Initialize the connection with this amount of write buffer.
///
/// The minimum MAX_FRAME_SIZE is 16kb, so always be able to send a HEADERS
/// frame that big.
const DEFAULT_BUFFER_CAPACITY: usize = 16 * 1_024;

/// Chain payloads bigger than this when vectored I/O is enabled. The remote
/// will never advertise a max frame size less than this (well, the spec says
/// the max frame size can't be less than 16kb, so not even close).
const CHAIN_THRESHOLD: usize = 256;

/// Chain payloads bigger than this when vectored I/O is **not** enabled.
/// A larger value in this scenario will reduce the number of small and
/// fragmented data being sent, and hereby improve the throughput.
const CHAIN_THRESHOLD_WITHOUT_VECTORED_IO: usize = 1024;

/// xray-rust: a DATA frame of the default maximum size, with its head.
const FULL_FRAME: usize = frame::HEADER_LEN + frame::DEFAULT_MAX_FRAME_SIZE as usize;

/// xray-rust: room beside the gathered DATA frames for the others that go out
/// with them: a request's head, window updates, pings.
const OTHER_FRAMES: usize = 4 * 1_024;

/// xray-rust: after this many writes of a frame or less, the next ones may
/// gather half of what they might.
const SMALL_WRITES: u8 = 4;

// TODO: Make generic
impl<T, B> FramedWrite<T, B>
where
    T: AsyncWrite + Unpin,
    B: Buf,
{
    pub fn new(inner: T) -> FramedWrite<T, B> {
        let chain_threshold = if inner.is_write_vectored() {
            CHAIN_THRESHOLD
        } else {
            CHAIN_THRESHOLD_WITHOUT_VECTORED_IO
        };
        FramedWrite {
            inner,
            final_flush_done: false,
            encoder: Encoder {
                hpack: hpack::Encoder::default(),
                buf: Cursor::new(BytesMut::with_capacity(DEFAULT_BUFFER_CAPACITY)),
                next: None,
                last_data_frame: None,
                max_frame_size: frame::DEFAULT_MAX_FRAME_SIZE,
                chain_threshold,
                min_buffer_capacity: chain_threshold + frame::HEADER_LEN,
                gather: None,
            },
        }
    }

    /// Returns `Ready` when `send` is able to accept a frame
    ///
    /// Calling this function may result in the current contents of the buffer
    /// to be flushed to `T`.
    pub fn poll_ready(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.encoder.has_capacity() {
            if let Some(gather) = &mut self.encoder.gather {
                gather.full = true;
            }
            // Try flushing
            ready!(self.flush(cx))?;

            if !self.encoder.has_capacity() {
                return Poll::Pending;
            }
        }

        Poll::Ready(Ok(()))
    }

    /// Returns whether a frame can be buffered without first flushing the
    /// underlying I/O object.
    pub(crate) fn has_capacity(&self) -> bool {
        self.encoder.has_capacity()
    }

    /// Buffer a frame.
    ///
    /// `poll_ready` must be called first to ensure that a frame may be
    /// accepted.
    pub fn buffer(&mut self, item: Frame<B>) -> Result<(), UserError> {
        self.encoder.buffer(item)
    }

    /// Flush buffered data to the wire
    pub fn flush(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        let due = self.encoder.buf.get_ref().len();
        let flushed = self.flush_buffered(cx);
        match flushed {
            Poll::Pending => {
                if let Some(gather) = &mut self.encoder.gather {
                    gather.waited = true;
                }
            }
            Poll::Ready(Ok(())) => self.encoder.gathered(due),
            // What was not written is still in the buffer.
            Poll::Ready(Err(_)) => {}
        }
        flushed
    }

    fn flush_buffered(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        let span = tracing::trace_span!("FramedWrite::flush");
        let _e = span.enter();

        loop {
            while !self.encoder.is_empty() {
                let n = match self.encoder.next {
                    Some(Next::Data(ref mut frame)) => {
                        tracing::trace!(queued_data_frame = true);
                        let mut buf = (&mut self.encoder.buf).chain(frame.payload_mut());
                        ready!(poll_write_buf(Pin::new(&mut self.inner), cx, &mut buf))?
                    }
                    _ => {
                        tracing::trace!(queued_data_frame = false);
                        ready!(poll_write_buf(
                            Pin::new(&mut self.inner),
                            cx,
                            &mut self.encoder.buf
                        ))?
                    }
                };
                if n == 0 {
                    // No progress is possible; retrying would busy-loop.
                    tracing::trace!("write returned zero, but non-zero bytes remaining");
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
            }

            match self.encoder.unset_frame() {
                ControlFlow::Continue => (),
                ControlFlow::Break => break,
            }
        }

        tracing::trace!("flushing buffer");
        // Flush the upstream
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;

        Poll::Ready(Ok(()))
    }

    /// Close the codec
    pub fn shutdown(&mut self, cx: &mut Context) -> Poll<io::Result<()>> {
        if !self.final_flush_done {
            ready!(self.flush(cx))?;
            self.final_flush_done = true;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[must_use]
enum ControlFlow {
    Continue,
    Break,
}

impl<B> Encoder<B>
where
    B: Buf,
{
    fn unset_frame(&mut self) -> ControlFlow {
        // Clear internal buffer
        self.buf.set_position(0);
        self.buf.get_mut().clear();

        // The data frame has been written, so unset it
        match self.next.take() {
            Some(Next::Data(frame)) => {
                self.last_data_frame = Some(frame);
                debug_assert!(self.is_empty());
                ControlFlow::Break
            }
            Some(Next::Continuation(frame)) => {
                // Buffer the continuation frame, then try to write again
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = frame.encode(&mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
                ControlFlow::Continue
            }
            None => ControlFlow::Break,
        }
    }

    fn buffer(&mut self, item: Frame<B>) -> Result<(), UserError> {
        // Ensure that we have enough capacity to accept the write.
        assert!(self.has_capacity());
        let span = tracing::trace_span!("FramedWrite::buffer", frame = ?item);
        let _e = span.enter();

        tracing::debug!(frame = ?item, "send");

        match item {
            Frame::Data(mut v) => {
                // Ensure that the payload is not greater than the max frame.
                let len = v.payload().remaining();

                if len > self.max_frame_size() {
                    return Err(PayloadTooBig);
                }

                // xray-rust: a frame of no more than the default size is
                // gathered whole.
                let gathered = self.gather.is_some() && len + frame::HEADER_LEN <= FULL_FRAME;

                if len >= self.chain_threshold && !gathered {
                    let head = v.head();

                    // Encode the frame head to the buffer
                    head.encode(len, self.buf.get_mut());

                    if self.buf.get_ref().remaining() < self.chain_threshold {
                        let extra_bytes = self.chain_threshold - self.buf.remaining();
                        self.buf.get_mut().put(v.payload_mut().take(extra_bytes));
                    }

                    // Save the data frame
                    self.next = Some(Next::Data(v));
                } else {
                    v.encode_chunk(self.buf.get_mut());

                    // The chunk has been fully encoded, so there is no need to
                    // keep it around
                    assert_eq!(v.payload().remaining(), 0, "chunk not fully encoded");

                    // Save off the last frame...
                    self.last_data_frame = Some(v);
                }
            }
            Frame::Headers(v) => {
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = v.encode(&mut self.hpack, &mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
            }
            Frame::PushPromise(v) => {
                let mut buf = limited_write_buf!(self);
                if let Some(continuation) = v.encode(&mut self.hpack, &mut buf) {
                    self.next = Some(Next::Continuation(continuation));
                }
            }
            Frame::Settings(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded settings");
            }
            Frame::GoAway(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded go_away");
            }
            Frame::Ping(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded ping");
            }
            Frame::WindowUpdate(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded window_update");
            }

            Frame::Priority(_) => {
                /*
                v.encode(self.buf.get_mut());
                tracing::trace!("encoded priority; rem={:?}", self.buf.remaining());
                */
                unimplemented!();
            }
            Frame::Reset(v) => {
                v.encode(self.buf.get_mut());
                tracing::trace!(rem = self.buf.remaining(), "encoded reset");
            }
        }

        Ok(())
    }

    fn has_capacity(&self) -> bool {
        let buf = self.buf.get_ref();
        self.next.is_none()
            && buf.capacity() - buf.len() >= self.min_buffer_capacity
            && match &self.gather {
                Some(gather) => buf.len() < gather.now * frame::DEFAULT_MAX_FRAME_SIZE as usize,
                None => true,
            }
    }

    fn is_empty(&self) -> bool {
        match self.next {
            Some(Next::Data(ref frame)) => !frame.payload().has_remaining(),
            _ => !self.buf.has_remaining(),
        }
    }
}

impl<B> Encoder<B> {
    fn max_frame_size(&self) -> usize {
        self.max_frame_size as usize
    }

    /// xray-rust: settles what the next write may take, from how the last one
    /// went: `due` bytes were buffered for it.
    fn gathered(&mut self, due: usize) {
        let Some(gather) = &mut self.gather else {
            return;
        };
        match due {
            0 => {}
            1..=FULL_FRAME => gather.small += 1,
            _ => gather.small = 0,
        }
        let was = gather.now;
        if gather.waited || gather.small >= SMALL_WRITES {
            gather.now = (was / 2).max(1);
            gather.small = 0;
        } else if gather.full {
            gather.now = (was * 2).min(gather.most);
        }
        gather.waited = false;
        gather.full = false;

        // The buffer is empty here, so it is replaced and not grown.
        let room = gather.now * FULL_FRAME + OTHER_FRAMES;
        let kept = self.buf.get_ref().capacity();
        if kept < room || (gather.now == 1 && was > 1) {
            debug_assert!(self.buf.get_ref().is_empty());
            self.buf = Cursor::new(BytesMut::with_capacity(room));
        }
    }
}

impl<T, B> FramedWrite<T, B> {
    /// Returns the max frame size that can be sent
    pub fn max_frame_size(&self) -> usize {
        self.encoder.max_frame_size()
    }

    /// Set the peer's max frame size.
    pub fn set_max_frame_size(&mut self, val: usize) {
        assert!(val <= frame::MAX_MAX_FRAME_SIZE as usize);
        self.encoder.max_frame_size = val as FrameSize;
    }

    /// Set the peer's header table size.
    pub fn set_header_table_size(&mut self, val: usize) {
        self.encoder.hpack.update_max_size(val);
    }

    /// xray-rust: lets one write take up to `most` DATA frames of the default
    /// maximum size, with whatever other frames are due.
    ///
    /// Before the first frame: it replaces the buffer.
    pub fn gather_data_frames(&mut self, most: usize) {
        if most <= 1 {
            return;
        }
        self.encoder.gather = Some(Gather {
            most,
            now: 1,
            full: false,
            waited: false,
            small: 0,
        });
        self.encoder.min_buffer_capacity = FULL_FRAME;
        self.encoder.gathered(0);
    }

    /// xray-rust: caps the HPACK encoder's dynamic table at `val` bytes.
    pub fn set_header_table_size_limit(&mut self, val: usize) {
        self.encoder.hpack.set_max_allowed_size(val);
    }

    /// xray-rust: puts `:authority` right after `:method`.
    pub fn set_authority_first(&mut self, enabled: bool) {
        self.encoder.hpack.set_authority_first(enabled);
    }

    /// xray-rust: picks HPACK representations as Go's encoder does.
    pub fn set_go_hpack_choices(&mut self, enabled: bool) {
        self.encoder.hpack.set_go_choices(enabled);
    }

    /// xray-rust: request pseudo-headers in the order of Go's client.
    pub fn set_go_pseudo_order(&mut self, enabled: bool) {
        self.encoder.hpack.set_go_pseudo_order(enabled);
    }

    /// Retrieve the last data frame that has been sent
    pub fn take_last_data_frame(&mut self) -> Option<frame::Data<B>> {
        self.encoder.last_data_frame.take()
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: AsyncRead + Unpin, B> AsyncRead for FramedWrite<T, B> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

// We never project the Pin to `B`.
impl<T: Unpin, B> Unpin for FramedWrite<T, B> {}

#[cfg(feature = "unstable")]
mod unstable {
    use super::*;

    impl<T, B> FramedWrite<T, B> {
        pub fn get_ref(&self) -> &T {
            &self.inner
        }
    }
}

// xray-rust: DATA frames gathered into one write.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{Data, StreamId, WindowUpdate};
    use bytes::Bytes;
    use std::io::IoSlice;
    use std::task::Waker;

    const FRAME: usize = frame::DEFAULT_MAX_FRAME_SIZE as usize;

    /// Takes every write whole and keeps it, or makes it wait, or is gone.
    #[derive(Debug, Default)]
    struct Carrier {
        writes: Vec<Vec<u8>>,
        waits: bool,
        gone: bool,
    }

    impl AsyncWrite for Carrier {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[IoSlice::new(input)])
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            inputs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            if self.gone {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if self.waits {
                return Poll::Pending;
            }
            let taken: Vec<u8> = inputs.iter().flat_map(|input| input.to_vec()).collect();
            let len = taken.len();
            self.writes.push(taken);
            Poll::Ready(Ok(len))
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

    fn writer(gathers: usize) -> FramedWrite<Carrier, Bytes> {
        let mut writer = FramedWrite::new(Carrier::default());
        writer.gather_data_frames(gathers);
        writer
    }

    /// Sends `frames` as a connection does: as many as there is room for, then
    /// a flush, and one more flush at the end.
    fn send(writer: &mut FramedWrite<Carrier, Bytes>, frames: Vec<Frame<Bytes>>) {
        let cx = &mut Context::from_waker(Waker::noop());
        for frame in frames {
            assert!(writer.poll_ready(cx).is_ready());
            writer.buffer(frame).unwrap();
            writer.take_last_data_frame();
        }
        assert!(writer.flush(cx).is_ready());
    }

    fn data(len: usize, count: usize) -> Vec<Frame<Bytes>> {
        (0..count)
            .map(|n| Data::new(StreamId::from(1), Bytes::from(vec![n as u8; len])).into())
            .collect()
    }

    /// The full frames each write took.
    fn frames_a_write(writer: &FramedWrite<Carrier, Bytes>) -> Vec<usize> {
        let writes = &writer.inner.writes;
        writes.iter().map(|w| w.len() / FULL_FRAME).collect()
    }

    #[test]
    fn a_data_frame_is_a_write_of_its_own_unless_told_otherwise() {
        let mut writer = writer(1);
        send(&mut writer, data(FRAME, 5));
        assert_eq!(frames_a_write(&writer), [1; 5]);
        assert_eq!(writer.encoder.buf.get_ref().capacity(), DEFAULT_BUFFER_CAPACITY);
    }

    #[test]
    fn the_frames_a_write_takes_double_while_the_carrier_takes_them_at_once() {
        let mut whole = writer(8);
        send(&mut whole, data(FRAME, 40));
        assert_eq!(frames_a_write(&whole), [1, 2, 4, 8, 8, 8, 8, 1]);
        // Frames that are a TLS record each with their heads.
        let mut records = writer(8);
        send(&mut records, data(FRAME - frame::HEADER_LEN, 31));
        let lens: Vec<_> = records.inner.writes.iter().map(Vec::len).collect();
        assert_eq!(lens, [1, 2, 4, 8, 8, 8].map(|frames| frames * FRAME));
    }

    #[test]
    fn what_is_gathered_is_what_goes_out_frame_by_frame() {
        let frames = || {
            let mut frames = data(FRAME, 9);
            frames.insert(4, WindowUpdate::new(StreamId::from(0), 77).into());
            frames.extend(data(100, 3));
            frames
        };
        let (mut one, mut gathered) = (writer(1), writer(8));
        send(&mut one, frames());
        send(&mut gathered, frames());
        assert!(gathered.inner.writes.len() < one.inner.writes.len());
        assert!(gathered.inner.writes.concat() == one.inner.writes.concat());
    }

    #[test]
    fn a_small_frame_goes_with_the_data_behind_it() {
        let mut writer = writer(8);
        let mut frames = vec![WindowUpdate::new(StreamId::from(0), 77).into()];
        frames.extend(data(FRAME, 1));
        send(&mut writer, frames);
        assert_eq!(writer.inner.writes.len(), 1);
    }

    #[test]
    fn a_carrier_that_makes_writes_wait_gets_a_frame_a_write_and_the_buffer_back() {
        let mut writer = writer(8);
        send(&mut writer, data(FRAME, 15));
        assert!(writer.encoder.buf.get_ref().capacity() >= 8 * FULL_FRAME);

        let cx = &mut Context::from_waker(Waker::noop());
        for left in [4, 2, 1, 1] {
            writer.buffer(data(FRAME, 1).remove(0)).unwrap();
            writer.take_last_data_frame();
            writer.inner.waits = true;
            assert!(writer.flush(cx).is_pending());
            assert!(writer.flush(cx).is_pending());
            writer.inner.waits = false;
            assert!(writer.flush(cx).is_ready());
            assert_eq!(writer.encoder.gather.as_ref().unwrap().now, left);
        }
        assert_eq!(
            writer.encoder.buf.get_ref().capacity(),
            FULL_FRAME + OTHER_FRAMES
        );
    }

    #[test]
    fn a_carrier_that_is_gone_is_an_error_and_what_it_did_not_take_stays() {
        let mut writer = writer(8);
        let cx = &mut Context::from_waker(Waker::noop());
        writer.buffer(data(FRAME, 1).remove(0)).unwrap();
        writer.inner.gone = true;
        for _ in 0..2 {
            let Poll::Ready(Err(error)) = writer.poll_ready(cx) else {
                panic!("the carrier is gone");
            };
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(writer.encoder.buf.get_ref().len(), FULL_FRAME);
        }
    }

    #[test]
    fn small_writes_in_a_row_give_the_buffer_back_and_one_between_large_ones_does_not() {
        let mut writer = writer(8);
        send(&mut writer, data(FRAME, 15));
        for _ in 0..8 {
            send(&mut writer, data(FRAME, 8));
            send(&mut writer, data(10, 1));
        }
        assert_eq!(writer.encoder.gather.as_ref().unwrap().now, 8);

        for _ in 0..3 * SMALL_WRITES {
            send(&mut writer, data(10, 1));
        }
        assert_eq!(writer.encoder.gather.as_ref().unwrap().now, 1);
        assert_eq!(
            writer.encoder.buf.get_ref().capacity(),
            FULL_FRAME + OTHER_FRAMES
        );
    }

    #[test]
    fn a_frame_larger_than_the_default_is_not_copied() {
        let mut writer = writer(8);
        writer.set_max_frame_size(1 << 20);
        send(&mut writer, data(1 << 20, 2));
        let lens: Vec<_> = writer.inner.writes.iter().map(Vec::len).collect();
        assert_eq!(lens, [frame::HEADER_LEN + (1 << 20); 2]);
        assert!(writer.encoder.buf.get_ref().capacity() < FRAME * 3);
    }
}
