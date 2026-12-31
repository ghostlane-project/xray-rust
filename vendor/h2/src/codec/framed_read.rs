use crate::frame::{self, Frame, Kind, Reason};
use crate::frame::{
    DEFAULT_MAX_FRAME_SIZE, DEFAULT_SETTINGS_HEADER_TABLE_SIZE, MAX_MAX_FRAME_SIZE,
};
use crate::proto::Error;

use crate::hpack;

use futures_core::Stream;

use bytes::{Buf, BufMut, Bytes, BytesMut};

use std::io;

use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, ReadBuf};
use tokio_util::io::poll_read_buf;

// 16 MB "sane default" taken from golang http2
const DEFAULT_SETTINGS_MAX_HEADER_LIST_SIZE: usize = 16 << 20;

/// xray-rust: bytes of a frame's header that carry its payload length.
const LENGTH_FIELD_LEN: usize = 3;

/// xray-rust: the first allocation for a frame's payload, the protocol's
/// default maximum of 16,384 B; any frame but DATA has its 9-byte header in
/// front of it. A frame no larger than that is read into one allocation of
/// exactly its size. A larger one starts here and doubles each time it is
/// full of bytes that have arrived, ending at exactly its size: while it is
/// read it holds at most max(this, 2 × the bytes arrived), and never more
/// than `max_frame_size`.
const FRAME_FIRST_ALLOCATION: usize = DEFAULT_MAX_FRAME_SIZE as usize;

/// xray-rust: reads each frame into an allocation of its own size, its
/// header first. Upstream read through tokio-util's `FramedRead` and
/// `LengthDelimitedCodec`: one buffer that grew to the largest frame read and
/// was never shrunk, and whose frames, split off it, each kept a share of a
/// larger allocation alive. Here a frame's bytes are exactly its bytes, and
/// between frames the reader holds no heap. A DATA frame, whose payload may
/// wait long for its stream's reader, is read without its header: 16,384 B
/// is a size allocators have, and 9 more is a quarter of it wasted.
///
/// The cost is reads: the reader never reads past the frame it is reading
/// (at most the 9-byte header, then at most the rest of the frame), so a
/// frame with a payload takes at least two reads of `inner`, where upstream's
/// one read into its buffer's spare room could take the end of one frame and
/// the start of the next. Over TLS (XHTTP, and gRPC over TLS or REALITY)
/// those reads are copies out of rustls's decrypted record; rustls reads the
/// socket itself, so the recv(2) calls are the same as upstream's. Over
/// cleartext HTTP/2 (gRPC with `security: none`) each read is a recv(2):
/// about two a 16 KiB DATA frame where upstream made about one, and two a
/// frame where one 8 KiB read used to take a run of small frames. A small
/// inline read-ahead would help only the small frames: a bulk frame would
/// still need its second read, since `AsyncRead` cannot read into the frame
/// and a read-ahead at once. Ghostlane's lines do not use cleartext HTTP/2,
/// so that cost is taken for the bound.
#[derive(Debug)]
pub struct FramedRead<T> {
    inner: T,

    /// Largest payload accepted (SETTINGS_MAX_FRAME_SIZE).
    max_frame_size: usize,

    /// The header of the frame being read.
    head: [u8; frame::HEADER_LEN],

    /// Bytes of `head` read so far.
    head_len: usize,

    /// The frame being read, once its header is in: sized from the length the
    /// header gives and handed to the decoder whole. A DATA frame's payload
    /// alone, any other frame with its header.
    frame: Vec<u8>,

    /// The size `frame` ends at.
    frame_len: usize,

    /// A read failed: the next poll ends the stream, as tokio-util's did.
    errored: bool,

    decoder: FrameDecoder,
}

#[derive(Debug)]
struct FrameDecoder {
    // hpack decoder state
    hpack: hpack::Decoder,

    max_header_list_size: usize,

    max_continuation_frames: usize,

    partial: Option<Partial>,
}

/// Partially loaded headers frame
#[derive(Debug)]
struct Partial {
    /// Empty frame
    frame: Continuable,

    /// Partial header payload
    buf: BytesMut,

    continuation_frames_count: usize,
}

#[derive(Debug)]
enum Continuable {
    Headers(frame::Headers),
    PushPromise(frame::PushPromise),
}

impl<T> FramedRead<T> {
    pub fn new(inner: T) -> FramedRead<T> {
        let max_frame_size = DEFAULT_MAX_FRAME_SIZE as usize;
        FramedRead {
            inner,
            max_frame_size,
            head: [0; frame::HEADER_LEN],
            head_len: 0,
            frame: Vec::new(),
            frame_len: 0,
            errored: false,
            decoder: FrameDecoder::new(max_frame_size),
        }
    }

    pub fn get_ref(&self) -> &T {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    /// Returns the current max frame size setting
    #[inline]
    pub fn max_frame_size(&self) -> usize {
        self.max_frame_size
    }

    /// Updates the max frame size setting.
    ///
    /// Must be within 16,384 and 16,777,215.
    #[inline]
    pub fn set_max_frame_size(&mut self, val: usize) {
        assert!(DEFAULT_MAX_FRAME_SIZE as usize <= val && val <= MAX_MAX_FRAME_SIZE as usize);
        self.max_frame_size = val;
        // Update max CONTINUATION frames too, since its based on this
        self.decoder.set_max_frame_size(val);
    }

    /// Update the max header list size setting.
    #[inline]
    pub fn set_max_header_list_size(&mut self, val: usize) {
        self.decoder
            .set_max_header_list_size(val, self.max_frame_size());
    }

    /// Update the header table size setting.
    #[inline]
    pub fn set_header_table_size(&mut self, val: usize) {
        self.decoder.set_header_table_size(val);
    }
}

impl<T: AsyncRead + Unpin> FramedRead<T> {
    /// xray-rust: reads one whole frame, a DATA frame's payload and any other
    /// with its header; `None` at EOF between frames. `self.head` is its
    /// header until the next one is read.
    fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<BytesMut>, Error>> {
        while self.head_len < frame::HEADER_LEN {
            let mut buf = ReadBuf::new(&mut self.head[self.head_len..]);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut buf))?;
            let read = buf.filled().len();
            if read == 0 {
                if self.head_len == 0 {
                    return Poll::Ready(Ok(None));
                }
                return Poll::Ready(Err(bytes_remaining()));
            }
            self.head_len += read;
            if self.head_len < LENGTH_FIELD_LEN {
                continue;
            }
            // Checked as soon as the length is in, as tokio-util did.
            let payload_len = usize::from(self.head[0]) << 16
                | usize::from(self.head[1]) << 8
                | usize::from(self.head[2]);
            if payload_len > self.max_frame_size {
                return Poll::Ready(Err(Error::library_go_away(Reason::FRAME_SIZE_ERROR)));
            }
            if self.head_len == frame::HEADER_LEN {
                let head: &[u8] = match frame::Head::parse(&self.head).kind() {
                    Kind::Data => &[],
                    _ => &self.head,
                };
                self.frame_len = head.len() + payload_len;
                self.frame =
                    Vec::with_capacity(head.len() + payload_len.min(FRAME_FIRST_ALLOCATION));
                self.frame.extend_from_slice(head);
            }
        }

        while self.frame.len() < self.frame_len {
            let left = self.frame_len - self.frame.len();
            if self.frame.len() == self.frame.capacity() {
                // Doubles, and ends at exactly the frame's size.
                let more = self.frame.capacity().min(left);
                self.frame.reserve_exact(more);
            }
            let read = ready!(poll_read_buf(
                Pin::new(&mut self.inner),
                cx,
                &mut (&mut self.frame).limit(left),
            ))?;
            if read == 0 {
                return Poll::Ready(Err(bytes_remaining()));
            }
        }

        self.head_len = 0;
        self.frame_len = 0;
        let frame = std::mem::take(&mut self.frame);
        // A `Vec` whose length is its capacity becomes `Bytes` and then
        // `BytesMut` without a copy or another allocation.
        Poll::Ready(Ok(Some(BytesMut::from(Bytes::from(frame)))))
    }
}

/// The error tokio-util's reader gave for EOF inside a frame.
fn bytes_remaining() -> Error {
    io::Error::new(io::ErrorKind::Other, "bytes remaining on stream").into()
}

fn calc_max_continuation_frames(header_max: usize, frame_max: usize) -> usize {
    // At least this many frames needed to use max header list size
    let min_frames_for_list = (header_max / frame_max).max(1);
    // Some padding for imperfectly packed frames
    // 25% without floats
    let padding = min_frames_for_list >> 2;
    min_frames_for_list.saturating_add(padding).max(5)
}

impl FrameDecoder {
    fn new(max_frame_size: usize) -> Self {
        let max_header_list_size = DEFAULT_SETTINGS_MAX_HEADER_LIST_SIZE;
        FrameDecoder {
            hpack: hpack::Decoder::new(DEFAULT_SETTINGS_HEADER_TABLE_SIZE),
            max_header_list_size,
            max_continuation_frames: calc_max_continuation_frames(
                max_header_list_size,
                max_frame_size,
            ),
            partial: None,
        }
    }

    fn set_max_frame_size(&mut self, val: usize) {
        self.max_continuation_frames = calc_max_continuation_frames(self.max_header_list_size, val);
    }

    fn set_max_header_list_size(&mut self, val: usize, max_frame_size: usize) {
        self.max_header_list_size = val;
        // Update max CONTINUATION frames too, since its based on this
        self.max_continuation_frames = calc_max_continuation_frames(val, max_frame_size);
    }

    fn set_header_table_size(&mut self, val: usize) {
        self.hpack.queue_size_update(val);
    }

    fn decode(&mut self, head: frame::Head, bytes: BytesMut) -> Result<Option<Frame>, Error> {
        decode_frame(self, head, bytes)
    }
}

/// Decodes a frame.
///
/// This function is intentionally de-generified and outlined because it is very large.
fn decode_frame(
    decoder: &mut FrameDecoder,
    head: frame::Head,
    mut bytes: BytesMut,
) -> Result<Option<Frame>, Error> {
    let span = tracing::trace_span!("FramedRead::decode_frame", offset = bytes.len());
    let _e = span.enter();

    tracing::trace!("decoding frame from {}B", bytes.len());

    if decoder.partial.is_some() && head.kind() != Kind::Continuation {
        proto_err!(conn: "expected CONTINUATION, got {:?}", head.kind());
        return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
    }

    let kind = head.kind();

    tracing::trace!(frame.kind = ?kind);

    macro_rules! header_block {
        ($frame:ident, $head:ident, $bytes:ident) => ({
            // Drop the frame header
            $bytes.advance(frame::HEADER_LEN);

            // Parse the header frame w/o parsing the payload
            let (mut frame, mut payload) = match frame::$frame::load($head, $bytes) {
                Ok(res) => res,
                Err(frame::Error::InvalidDependencyId) => {
                    proto_err!(stream: "invalid HEADERS dependency ID");
                    // A stream cannot depend on itself. An endpoint MUST
                    // treat this as a stream error (Section 5.4.2) of type
                    // `PROTOCOL_ERROR`.
                    return Err(Error::library_reset($head.stream_id(), Reason::PROTOCOL_ERROR));
                },
                Err(e) => {
                    proto_err!(conn: "failed to load frame; err={:?}", e);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            };

            let is_end_headers = frame.is_end_headers();

            // Load the HPACK encoded headers
            match frame.load_hpack(&mut payload, decoder.max_header_list_size, &mut decoder.hpack) {
                Ok(_) => {},
                Err(frame::Error::Hpack(hpack::DecoderError::NeedMore(_))) if !is_end_headers => {},
                Err(frame::Error::MalformedMessage) => {
                    let id = $head.stream_id();
                    proto_err!(stream: "malformed header block; stream={:?}", id);
                    return Err(Error::library_reset(id, Reason::PROTOCOL_ERROR));
                },
                Err(frame::Error::HeaderListWayTooLarge) => {
                    proto_err!(conn: "decoded header list size over abuse limit");
                    return Err(Error::library_go_away_data(
                        Reason::ENHANCE_YOUR_CALM,
                        "header_list_way_too_large",
                    ));
                },
                Err(e) => {
                    proto_err!(conn: "failed HPACK decoding; err={:?}", e);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            }

            if is_end_headers {
                frame.into()
            } else {
                tracing::trace!("loaded partial header block");
                // Defer returning the frame
                decoder.partial = Some(Partial {
                    frame: Continuable::$frame(frame),
                    buf: payload,
                    continuation_frames_count: 0,
                });

                return Ok(None);
            }
        });
    }

    let frame = match kind {
        Kind::Settings => {
            let res = frame::Settings::load(head, &bytes[frame::HEADER_LEN..]);

            res.map_err(|e| {
                proto_err!(conn: "failed to load SETTINGS frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::Ping => {
            let res = frame::Ping::load(head, &bytes[frame::HEADER_LEN..]);

            res.map_err(|e| {
                proto_err!(conn: "failed to load PING frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::WindowUpdate => {
            let res = frame::WindowUpdate::load(head, &bytes[frame::HEADER_LEN..]);

            res.map_err(|e| {
                proto_err!(conn: "failed to load WINDOW_UPDATE frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::Data => {
            // xray-rust: it was read without its header.
            let res = frame::Data::load(head, bytes.freeze());

            // TODO: Should this always be connection level? Probably not...
            res.map_err(|e| {
                proto_err!(conn: "failed to load DATA frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::Headers => header_block!(Headers, head, bytes),
        Kind::Reset => {
            let res = frame::Reset::load(head, &bytes[frame::HEADER_LEN..]);
            res.map_err(|e| {
                proto_err!(conn: "failed to load RESET frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::GoAway => {
            let res = frame::GoAway::load(head, &bytes[frame::HEADER_LEN..]);
            res.map_err(|e| {
                proto_err!(conn: "failed to load GO_AWAY frame; err={:?}", e);
                Error::library_go_away(Reason::PROTOCOL_ERROR)
            })?
            .into()
        }
        Kind::PushPromise => header_block!(PushPromise, head, bytes),
        Kind::Priority => {
            if head.stream_id() == 0 {
                // Invalid stream identifier
                proto_err!(conn: "invalid stream ID 0");
                return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
            }

            match frame::Priority::load(head, &bytes[frame::HEADER_LEN..]) {
                Ok(frame) => frame.into(),
                Err(frame::Error::InvalidDependencyId) => {
                    // A stream cannot depend on itself. An endpoint MUST
                    // treat this as a stream error (Section 5.4.2) of type
                    // `PROTOCOL_ERROR`.
                    let id = head.stream_id();
                    proto_err!(stream: "PRIORITY invalid dependency ID; stream={:?}", id);
                    return Err(Error::library_reset(id, Reason::PROTOCOL_ERROR));
                }
                Err(e) => {
                    proto_err!(conn: "failed to load PRIORITY frame; err={:?};", e);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            }
        }
        Kind::Continuation => {
            let is_end_headers = (head.flag() & 0x4) == 0x4;

            let mut partial = match decoder.partial.take() {
                Some(partial) => partial,
                None => {
                    proto_err!(conn: "received unexpected CONTINUATION frame");
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            };

            // The stream identifiers must match
            if partial.frame.stream_id() != head.stream_id() {
                proto_err!(conn: "CONTINUATION frame stream ID does not match previous frame stream ID");
                return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
            }

            // Check for CONTINUATION flood
            if is_end_headers {
                partial.continuation_frames_count = 0;
            } else {
                let cnt = partial.continuation_frames_count + 1;
                if cnt > decoder.max_continuation_frames {
                    tracing::debug!(
                        "too_many_continuations, max = {}",
                        decoder.max_continuation_frames
                    );
                    return Err(Error::library_go_away_data(
                        Reason::ENHANCE_YOUR_CALM,
                        "too_many_continuations",
                    ));
                } else {
                    partial.continuation_frames_count = cnt;
                }
            }

            // Extend the buf
            if partial.buf.is_empty() {
                partial.buf = bytes.split_off(frame::HEADER_LEN);
            } else {
                if partial.frame.is_over_size() {
                    // If there was left over bytes previously, they may be
                    // needed to continue decoding, even though we will
                    // be ignoring this frame. This is done to keep the HPACK
                    // decoder state up-to-date.
                    //
                    // Still, we need to be careful, because if a malicious
                    // attacker were to try to send a gigantic string, such
                    // that it fits over multiple header blocks, we could
                    // grow memory uncontrollably again, and that'd be a shame.
                    //
                    // Instead, we use a simple heuristic to determine if
                    // we should continue to ignore decoding, or to tell
                    // the attacker to go away.
                    if partial.buf.len() + bytes.len() > decoder.max_header_list_size {
                        proto_err!(conn: "CONTINUATION frame header block size over ignorable limit");
                        return Err(Error::library_go_away(Reason::COMPRESSION_ERROR));
                    }
                }
                partial.buf.extend_from_slice(&bytes[frame::HEADER_LEN..]);
            }

            match partial.frame.load_hpack(
                &mut partial.buf,
                decoder.max_header_list_size,
                &mut decoder.hpack,
            ) {
                Ok(_) => {}
                Err(frame::Error::Hpack(hpack::DecoderError::NeedMore(_))) if !is_end_headers => {}
                Err(frame::Error::MalformedMessage) => {
                    let id = head.stream_id();
                    proto_err!(stream: "malformed CONTINUATION frame; stream={:?}", id);
                    return Err(Error::library_reset(id, Reason::PROTOCOL_ERROR));
                }
                Err(frame::Error::HeaderListWayTooLarge) => {
                    proto_err!(conn: "decoded CONTINUATION header list size over abuse limit");
                    return Err(Error::library_go_away_data(
                        Reason::ENHANCE_YOUR_CALM,
                        "header_list_way_too_large",
                    ));
                }
                Err(e) => {
                    proto_err!(conn: "failed HPACK decoding; err={:?}", e);
                    return Err(Error::library_go_away(Reason::PROTOCOL_ERROR));
                }
            }

            if is_end_headers {
                partial.frame.into()
            } else {
                decoder.partial = Some(partial);
                return Ok(None);
            }
        }
        Kind::Unknown => {
            // Unknown frames are ignored
            return Ok(None);
        }
    };

    Ok(Some(frame))
}

impl<T> Stream for FramedRead<T>
where
    T: AsyncRead + Unpin,
{
    type Item = Result<Frame, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let span = tracing::trace_span!("FramedRead::poll_next");
        let _e = span.enter();
        if self.errored {
            self.errored = false;
            return Poll::Ready(None);
        }
        loop {
            tracing::trace!("poll");
            let bytes = match ready!(self.poll_frame(cx)) {
                Ok(Some(bytes)) => bytes,
                Err(e) => {
                    self.errored = true;
                    return Poll::Ready(Some(Err(e)));
                }
                Ok(None) => return Poll::Ready(None),
            };

            tracing::trace!(read.bytes = bytes.len());
            let head = frame::Head::parse(&self.head);
            if let Some(frame) = self.decoder.decode(head, bytes)? {
                tracing::debug!(?frame, "received");
                return Poll::Ready(Some(Ok(frame)));
            }
        }
    }
}

// ===== impl Continuable =====

impl Continuable {
    fn stream_id(&self) -> frame::StreamId {
        match *self {
            Continuable::Headers(ref h) => h.stream_id(),
            Continuable::PushPromise(ref p) => p.stream_id(),
        }
    }

    fn is_over_size(&self) -> bool {
        match *self {
            Continuable::Headers(ref h) => h.is_over_size(),
            Continuable::PushPromise(ref p) => p.is_over_size(),
        }
    }

    fn load_hpack(
        &mut self,
        src: &mut BytesMut,
        max_header_list_size: usize,
        decoder: &mut hpack::Decoder,
    ) -> Result<(), frame::Error> {
        match *self {
            Continuable::Headers(ref mut h) => h.load_hpack(src, max_header_list_size, decoder),
            Continuable::PushPromise(ref mut p) => p.load_hpack(src, max_header_list_size, decoder),
        }
    }
}

impl<T> From<Continuable> for Frame<T> {
    fn from(cont: Continuable) -> Self {
        match cont {
            Continuable::Headers(mut headers) => {
                headers.set_end_headers();
                headers.into()
            }
            Continuable::PushPromise(mut push) => {
                push.set_end_headers();
                push.into()
            }
        }
    }
}

/// xray-rust: frames as the reader hands them on, however the bytes arrive.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Codec;
    use crate::proto::Initiator;

    use bytes::Bytes;
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::task::{Wake, Waker};
    use tokio::io::{AsyncWrite, ReadBuf};

    /// What the peer's side of the connection does at each read.
    #[derive(Debug)]
    enum Step {
        Bytes(Vec<u8>),
        Pending,
        Eof,
        Error(io::ErrorKind),
    }

    /// A connection that plays `steps`; once they are over, it is at EOF.
    #[derive(Debug)]
    struct Script(VecDeque<Step>);

    impl AsyncRead for Script {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.0.pop_front() {
                None | Some(Step::Eof) => Poll::Ready(Ok(())),
                Some(Step::Pending) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Some(Step::Error(kind)) => Poll::Ready(Err(kind.into())),
                Some(Step::Bytes(mut bytes)) => {
                    let n = bytes.len().min(buf.remaining());
                    buf.put_slice(&bytes[..n]);
                    if n < bytes.len() {
                        bytes.drain(..n);
                        self.0.push_front(Step::Bytes(bytes));
                    }
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    impl AsyncWrite for Script {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct NoWake;

    impl Wake for NoWake {
        fn wake(self: Arc<Self>) {}
    }

    fn codec_for(steps: Vec<Step>) -> Codec<Script, Bytes> {
        Codec::new(Script(steps.into()))
    }

    /// Polls until the codec is ready: a `Pending` step wakes at once.
    fn next(codec: &mut Codec<Script, Bytes>) -> Option<Result<Frame, Error>> {
        let waker = Waker::from(Arc::new(NoWake));
        let mut cx = Context::from_waker(&waker);
        for _ in 0..1_000_000 {
            if let Poll::Ready(item) = Pin::new(&mut *codec).poll_next(&mut cx) {
                return item;
            }
        }
        panic!("the codec never became ready");
    }

    fn raw_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u32;
        let mut frame = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
        frame.extend_from_slice(&stream.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn data(stream: u32, payload: &[u8]) -> Vec<u8> {
        raw_frame(0x0, 0, stream, payload)
    }

    fn ping(payload: [u8; 8]) -> Vec<u8> {
        raw_frame(0x6, 0, 0, &payload)
    }

    fn data_payload(item: Option<Result<Frame, Error>>) -> Bytes {
        match item {
            Some(Ok(Frame::Data(data))) => data.into_payload(),
            other => panic!("expected a DATA frame, got {:?}", other),
        }
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(31) ^ seed).collect()
    }

    /// Two DATA frames that arrive in one read: each frame's payload is an
    /// allocation of its own from the moment it is decoded, not a share of a
    /// read buffer that the next frame's bytes keep alive while the payload
    /// waits in a stream's queue.
    #[test]
    fn a_data_frame_owns_its_bytes() {
        let first = pattern(8 * 1024, 1);
        let second = pattern(8 * 1024, 2);
        let mut wire = data(1, &first);
        wire.extend(data(1, &second));
        let mut codec = codec_for(vec![Step::Bytes(wire)]);

        let first_payload = data_payload(next(&mut codec));
        assert_eq!(first_payload, first);
        assert!(
            first_payload.is_unique(),
            "the first frame's payload shares its allocation with the read buffer"
        );
        let second_payload = data_payload(next(&mut codec));
        assert_eq!(second_payload, second);
        assert!(
            second_payload.is_unique(),
            "the second frame's payload shares its allocation with the read buffer"
        );
    }

    /// The same frames, cut at every size and with the peer pausing between
    /// pieces, decode to the same frames; a frame larger than the default
    /// maximum is read whole once the maximum allows it.
    #[test]
    fn frames_arrive_whole_however_the_bytes_are_cut() {
        let small = pattern(1, 3);
        let empty = Vec::new();
        let large = pattern(300 * 1024 + 7, 4);
        let mut wire = ping(*b"xray-h2r");
        wire.extend(data(1, &small));
        wire.extend(data(3, &empty));
        wire.extend(data(1, &large));
        wire.extend(raw_frame(0x8, 0, 0, &1000_u32.to_be_bytes()));

        for cut in [1, 7, 9, 10, 4096, 16_393, wire.len()] {
            let mut steps = Vec::new();
            for piece in wire.chunks(cut) {
                steps.push(Step::Bytes(piece.to_vec()));
                steps.push(Step::Pending);
            }
            let mut codec = codec_for(steps);
            codec.set_max_recv_frame_size(1 << 20);

            match next(&mut codec) {
                Some(Ok(Frame::Ping(ping))) => assert_eq!(ping.payload(), b"xray-h2r"),
                other => panic!("cut {}: expected PING, got {:?}", cut, other),
            }
            assert_eq!(data_payload(next(&mut codec)), small, "cut {}", cut);
            assert_eq!(data_payload(next(&mut codec)), empty, "cut {}", cut);
            assert_eq!(data_payload(next(&mut codec)), large, "cut {}", cut);
            match next(&mut codec) {
                Some(Ok(Frame::WindowUpdate(update))) => {
                    assert_eq!(update.size_increment(), 1000)
                }
                other => panic!("cut {}: expected WINDOW_UPDATE, got {:?}", cut, other),
            }
            assert!(next(&mut codec).is_none(), "cut {}: EOF ends the stream", cut);
        }
    }

    /// A frame larger than SETTINGS_MAX_FRAME_SIZE is a connection error of
    /// type FRAME_SIZE_ERROR, read from its header alone; then the stream ends.
    #[test]
    fn a_frame_above_the_maximum_is_a_frame_size_error() {
        let oversize = data(1, &vec![0; DEFAULT_MAX_FRAME_SIZE as usize + 1]);
        let header = oversize[..frame::HEADER_LEN].to_vec();
        let mut codec = codec_for(vec![Step::Bytes(header), Step::Pending]);
        match next(&mut codec) {
            Some(Err(Error::GoAway(_, Reason::FRAME_SIZE_ERROR, Initiator::Library))) => {}
            other => panic!("expected FRAME_SIZE_ERROR, got {:?}", other),
        }
        assert!(next(&mut codec).is_none(), "the stream ends after the error");

        // The largest frame the maximum allows is read.
        let largest = pattern(DEFAULT_MAX_FRAME_SIZE as usize, 5);
        let mut codec = codec_for(vec![Step::Bytes(data(1, &largest))]);
        assert_eq!(data_payload(next(&mut codec)), largest);
    }

    /// EOF between frames ends the stream; EOF inside a frame's header or
    /// payload is the error tokio-util's reader gave, and then the stream ends.
    #[test]
    fn eof_inside_a_frame_is_an_error() {
        let whole = data(1, &pattern(100, 6));
        let mut codec = codec_for(vec![Step::Bytes(whole.clone()), Step::Eof]);
        assert_eq!(data_payload(next(&mut codec)).len(), 100);
        assert!(next(&mut codec).is_none(), "EOF between frames");

        for cut in [1, frame::HEADER_LEN - 1, frame::HEADER_LEN, whole.len() - 1] {
            let mut codec = codec_for(vec![Step::Bytes(whole[..cut].to_vec()), Step::Eof]);
            match next(&mut codec) {
                Some(Err(Error::Io(io::ErrorKind::Other, Some(message)))) => {
                    assert_eq!(message, "bytes remaining on stream", "cut {}", cut)
                }
                other => panic!("cut {}: expected an I/O error, got {:?}", cut, other),
            }
            assert!(next(&mut codec).is_none(), "cut {}: the stream ends", cut);
        }
    }

    /// A padded DATA frame, then a header block split between a HEADERS
    /// frame and a CONTINUATION, cut at every byte and fed a byte at a time:
    /// the padding is stripped and the block decoded as when the frames
    /// arrive in one read.
    #[test]
    fn padded_data_and_continued_headers_arrive_whole_cut_at_every_byte() {
        let body = pattern(40, 9);
        let mut padded = vec![7_u8];
        padded.extend_from_slice(&body);
        padded.extend_from_slice(&[0; 7]);
        // PADDED.
        let mut wire = raw_frame(0x0, 0x8, 1, &padded);
        // `:status: 200` (static index 8), then `content-length: 0` as a
        // literal with incremental indexing (static name 28); the block is
        // split inside its second field.
        let block = [0x88_u8, 0x5c, 0x01, b'0'];
        // HEADERS with END_STREAM and without END_HEADERS, then CONTINUATION
        // with END_HEADERS.
        wire.extend(raw_frame(0x1, 0x1, 3, &block[..2]));
        wire.extend(raw_frame(0x9, 0x4, 3, &block[2..]));

        let mut cases: Vec<Vec<Step>> = (1..wire.len())
            .map(|at| {
                vec![
                    Step::Bytes(wire[..at].to_vec()),
                    Step::Pending,
                    Step::Bytes(wire[at..].to_vec()),
                ]
            })
            .collect();
        cases.push(in_pieces(&wire, 1));
        for (case, steps) in cases.into_iter().enumerate() {
            let mut codec = codec_for(steps);
            assert_eq!(data_payload(next(&mut codec)), body, "case {}", case);
            match next(&mut codec) {
                Some(Ok(Frame::Headers(headers))) => {
                    assert_eq!(u32::from(headers.stream_id()), 3, "case {}", case);
                    assert!(headers.is_end_stream(), "case {}", case);
                    let (pseudo, fields) = headers.into_parts();
                    assert_eq!(pseudo.status, Some(http::StatusCode::OK), "case {}", case);
                    assert_eq!(fields["content-length"], "0", "case {}", case);
                }
                other => panic!("case {}: expected HEADERS, got {:?}", case, other),
            }
            assert!(next(&mut codec).is_none(), "case {}: EOF ends the stream", case);
        }
    }

    /// The largest frame the protocol allows, 16,777,215 B of payload with
    /// SETTINGS_MAX_FRAME_SIZE at its maximum, is read whole into an
    /// allocation that ends at exactly its size and never holds more than
    /// max(16,384 B, twice what has arrived).
    #[test]
    fn the_largest_frame_the_protocol_allows_is_read_whole() {
        let payload = pattern(MAX_MAX_FRAME_SIZE as usize, 10);
        let steps = in_pieces(&data(1, &payload), 1 << 20);
        let mut reader = FramedRead::new(Script(steps.into()));
        reader.set_max_frame_size(MAX_MAX_FRAME_SIZE as usize);
        let mut largest = 0;
        let delivered = loop {
            match poll_once(&mut reader) {
                Poll::Pending => {
                    let (len, capacity) = (reader.frame.len(), reader.frame.capacity());
                    assert!(
                        capacity <= payload.len(),
                        "capacity {} past the frame",
                        capacity
                    );
                    assert!(
                        capacity <= FRAME_FIRST_ALLOCATION.max(2 * len),
                        "capacity {} for {} B arrived",
                        capacity,
                        len
                    );
                    largest = largest.max(capacity);
                }
                Poll::Ready(Some(Ok(Frame::Data(data)))) => break data.into_payload(),
                Poll::Ready(other) => panic!("expected DATA, got {:?}", other.map(|_| ())),
            }
        };
        assert_eq!(largest, payload.len(), "ends at exactly the frame's size");
        assert_eq!(delivered.len(), payload.len());
        assert!(delivered == payload[..], "the payload arrived changed");
        assert_eq!(reader.frame.capacity(), 0, "nothing kept after it");
    }

    /// A read error between frames or inside a frame's header or payload is
    /// that error, and then the stream ends.
    #[test]
    fn a_read_error_inside_a_frame_is_that_error() {
        let whole = data(1, &pattern(100, 11));
        for cut in [0, 1, frame::HEADER_LEN - 1, frame::HEADER_LEN, whole.len() - 1] {
            let mut steps = vec![];
            if cut > 0 {
                steps.push(Step::Bytes(whole[..cut].to_vec()));
                steps.push(Step::Pending);
            }
            steps.push(Step::Error(io::ErrorKind::ConnectionReset));
            steps.push(Step::Bytes(whole.clone()));
            let mut codec = codec_for(steps);
            match next(&mut codec) {
                Some(Err(Error::Io(io::ErrorKind::ConnectionReset, None))) => {}
                other => panic!("cut {}: expected the read error, got {:?}", cut, other),
            }
            assert!(next(&mut codec).is_none(), "cut {}: the stream ends", cut);
        }
    }

    /// SETTINGS_MAX_FRAME_SIZE changed between two frames applies from the
    /// next frame: a frame above the old maximum is read once the maximum is
    /// raised, and is a FRAME_SIZE_ERROR once it is lowered again.
    #[test]
    fn a_max_frame_size_change_applies_from_the_next_frame() {
        let at_default = pattern(DEFAULT_MAX_FRAME_SIZE as usize, 12);
        let above = pattern(DEFAULT_MAX_FRAME_SIZE as usize + 1000, 13);
        let mut wire = data(1, &at_default);
        wire.extend(data(1, &above));
        wire.extend(data(1, &above));
        let mut codec = codec_for(in_pieces(&wire, 4096));

        assert_eq!(data_payload(next(&mut codec)), at_default);
        codec.set_max_recv_frame_size(1 << 20);
        assert_eq!(data_payload(next(&mut codec)), above);
        codec.set_max_recv_frame_size(DEFAULT_MAX_FRAME_SIZE as usize);
        match next(&mut codec) {
            Some(Err(Error::GoAway(_, Reason::FRAME_SIZE_ERROR, Initiator::Library))) => {}
            other => panic!("expected FRAME_SIZE_ERROR, got {:?}", other),
        }
        assert!(next(&mut codec).is_none(), "the stream ends after the error");
    }

    fn poll_once(reader: &mut FramedRead<Script>) -> Poll<Option<Result<Frame, Error>>> {
        let waker = Waker::from(Arc::new(NoWake));
        let mut cx = Context::from_waker(&waker);
        Pin::new(reader).poll_next(&mut cx)
    }

    /// Steps that deliver `wire` `piece` bytes at a time, pausing after each.
    fn in_pieces(wire: &[u8], piece: usize) -> Vec<Step> {
        let mut steps = Vec::new();
        for bytes in wire.chunks(piece) {
            steps.push(Step::Bytes(bytes.to_vec()));
            steps.push(Step::Pending);
        }
        steps
    }

    /// Once a frame is handed on, nothing of it stays with the reader, the
    /// largest frame the connection allows included.
    #[test]
    fn between_frames_the_reader_holds_no_heap() {
        let large = pattern(1 << 20, 7);
        let mut wire = data(1, &large);
        wire.extend(ping(*b"between!"));
        let mut reader = FramedRead::new(Script(vec![Step::Bytes(wire)].into()));
        reader.set_max_frame_size(1 << 20);
        assert_eq!(reader.frame.capacity(), 0, "a new reader");

        match poll_once(&mut reader) {
            Poll::Ready(Some(Ok(Frame::Data(data)))) => assert_eq!(data.payload(), &large[..]),
            other => panic!("expected the 1 MiB DATA frame, got {:?}", other),
        }
        assert_eq!(reader.frame.capacity(), 0, "after a 1 MiB frame");
        match poll_once(&mut reader) {
            Poll::Ready(Some(Ok(Frame::Ping(_)))) => {}
            other => panic!("expected PING, got {:?}", other),
        }
        assert_eq!(reader.frame.capacity(), 0, "after a PING");
    }

    /// A frame up to the default maximum is read into one allocation of
    /// exactly its payload; a larger one doubles from there to exactly its
    /// size, never holding more than max(16,384 B, twice what has arrived).
    #[test]
    fn a_frame_is_read_into_an_allocation_of_its_size() {
        for (payload_len, piece) in [(8 * 1024, 1000), (16 * 1024, 4096), (1 << 20, 4096)] {
            let payload = pattern(payload_len, 8);
            let steps = in_pieces(&data(1, &payload), piece);
            let mut reader = FramedRead::new(Script(steps.into()));
            reader.set_max_frame_size(1 << 20);
            let mut allocations = vec![];
            let delivered = loop {
                match poll_once(&mut reader) {
                    Poll::Pending => {
                        let (len, capacity) = (reader.frame.len(), reader.frame.capacity());
                        if allocations.last() != Some(&capacity) && capacity > 0 {
                            allocations.push(capacity);
                        }
                        assert!(
                            capacity <= payload_len,
                            "{}: capacity {} past the frame",
                            payload_len,
                            capacity
                        );
                        assert!(
                            capacity <= FRAME_FIRST_ALLOCATION.max(2 * len),
                            "{}: capacity {} for {} B arrived",
                            payload_len,
                            capacity,
                            len
                        );
                    }
                    Poll::Ready(Some(Ok(Frame::Data(data)))) => break data.into_payload(),
                    Poll::Ready(other) => panic!("expected DATA, got {:?}", other),
                }
            };
            assert_eq!(delivered, payload);
            assert_eq!(
                allocations.last(),
                Some(&payload_len),
                "{}: ends at exactly the frame's size",
                payload_len
            );
            if payload_len <= FRAME_FIRST_ALLOCATION {
                assert_eq!(allocations, [payload_len], "{}: one allocation", payload_len);
            } else {
                assert_eq!(
                    allocations[0], FRAME_FIRST_ALLOCATION,
                    "{}: the first allocation",
                    payload_len
                );
            }
        }
    }
}
