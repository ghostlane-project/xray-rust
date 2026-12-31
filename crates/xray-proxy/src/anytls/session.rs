//! One session over its carrier: the records it writes, the frames it reads
//! and the stream it carries. A client's session carries one stream at a
//! time, so the stream reads and writes the carrier itself and there is no
//! task, channel or queue between them.

use std::{
    collections::VecDeque,
    future::Future,
    io::{self, IoSlice},
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{ready, Context, Poll, Wake, Waker},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};
use zeroize::Zeroizing;

use super::{frame::*, padding::PaddingScheme};

/// The plaintext of one TLS record.
const RECORD: usize = 16 * 1024;
/// The records one frame written after the padded packets fills.
const FRAME_RECORDS: usize = 4;
/// The data of such a frame: with its head it ends where a record does.
const WRITE_FRAME: usize = FRAME_RECORDS * RECORD - HEADER_LEN;
/// The frames one write hands the carrier.
const WRITE_FRAMES: usize = 4;
/// How long a server of protocol version 2 has to say that a stream on a
/// session used before is open, before the session is taken for dead. Data of
/// the stream before, which comes ahead of the answer, starts it anew.
pub const SYNACK_WAIT: Duration = Duration::from_secs(5);
/// The most of an alert or of a refused stream's reason that is kept.
const MAX_MESSAGE: usize = 256;
/// A server that asks for answers faster than they leave gets no more until
/// those queued are written.
const MAX_ANSWERS: usize = 1024;
/// What a stream the server has closed still takes of an upload, and drops, as
/// a socket does whose peer has closed: a write that failed at once would end
/// a relay that has the last of the download still to hand on.
const LATE_UPLOAD: usize = 64 * 1024;
/// The room for output a session keeps between writes.
const KEPT_OUTPUT: usize = 4 * 1024;
/// Reads that bring no data before a poll gives the thread back.
const READS_PER_POLL: usize = 32;

const CLIENT: &str = concat!("xray-rust/", env!("CARGO_PKG_VERSION"));

/// The longest write of at most `most` bytes that fills whole records, `most`
/// itself being what the carrier sends in whole records.
pub fn whole_write(most: usize) -> usize {
    let records = most / RECORD;
    if records == 0 {
        return most;
    }
    records * RECORD - records.div_ceil(FRAME_RECORDS) * HEADER_LEN
}

/// The scheme the server last gave, which the sessions opened from then on
/// use.
pub(crate) type SchemeSlot = Mutex<Arc<PaddingScheme>>;

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Both halves of a stream may write the carrier: the reading one answers the
/// server. Whichever write is pending wakes both.
#[derive(Default)]
struct Wakers {
    read: Mutex<Option<Waker>>,
    write: Mutex<Option<Waker>>,
}

impl Wake for Wakers {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        for slot in [&self.read, &self.write] {
            let waker = lock(slot).take();
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
}

fn remember(slot: &Mutex<Option<Waker>>, waker: &Waker) {
    let mut slot = lock(slot);
    match slot.as_mut() {
        Some(kept) => kept.clone_from(waker),
        None => *slot = Some(waker.clone()),
    }
}

/// The frame whose data is being read.
struct Frame {
    command: u8,
    stream: u32,
    left: usize,
}

pub(crate) struct Session<S> {
    carrier: S,
    wakers: Arc<Wakers>,
    /// What the carrier is given for a write: it wakes both halves.
    write_waker: Waker,

    scheme: Arc<PaddingScheme>,
    learned: Arc<SchemeSlot>,
    /// The number of the next packet, the authentication being number 0.
    packet: u32,
    /// The password's hash, until the authentication is written.
    greeting: Option<Zeroizing<[u8; 32]>>,

    /// Records waiting for the carrier, where each ends, and how far they
    /// are written.
    output: Vec<u8>,
    ends: VecDeque<usize>,
    written: usize,

    head: [u8; HEADER_LEN],
    head_length: usize,
    frame: Option<Frame>,
    /// The data of a frame that is read whole before it is acted on.
    body: Vec<u8>,

    /// The number of the last stream, and whether it is still wanted.
    stream: u32,
    attached: bool,
    /// The stream's target, held back until its first write or flush.
    opening: Option<Vec<u8>>,
    /// The server closed the stream.
    ended: bool,
    /// What was written since.
    late: usize,
    upload_closed: bool,
    /// Why the server did not open the stream.
    refused: Option<String>,
    /// Why the session is of no more use.
    broken: Option<(io::ErrorKind, String)>,
    server_version: u32,
    synack: Option<Pin<Box<Sleep>>>,

    /// The order in which the outbound opened its sessions, and the network
    /// this one was opened on.
    pub(crate) sequence: u64,
    pub(crate) generation: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Session<S> {
    pub(crate) fn new(carrier: S, hash: Zeroizing<[u8; 32]>, learned: Arc<SchemeSlot>) -> Self {
        let wakers = Arc::new(Wakers::default());
        let scheme = lock(&learned).clone();
        Self {
            carrier,
            write_waker: Waker::from(wakers.clone()),
            wakers,
            scheme,
            learned,
            packet: 0,
            greeting: Some(hash),
            output: Vec::new(),
            ends: VecDeque::new(),
            written: 0,
            head: [0; HEADER_LEN],
            head_length: 0,
            frame: None,
            body: Vec::new(),
            stream: 0,
            attached: false,
            opening: None,
            ended: false,
            late: 0,
            upload_closed: false,
            refused: None,
            broken: None,
            server_version: 1,
            synack: None,
            sequence: 0,
            generation: 0,
        }
    }

    pub(crate) fn carrier(&self) -> &S {
        &self.carrier
    }

    /// Opens the next stream for `target`, the SOCKS address the server is
    /// to connect to. Nothing is sent before the stream's first write or
    /// flush.
    pub(crate) fn attach(&mut self, target: Vec<u8>) {
        self.stream += 1;
        self.attached = true;
        self.opening = Some(target);
        self.ended = false;
        self.late = 0;
        self.upload_closed = false;
        self.refused = None;
        self.synack = None;
    }

    /// Lets the stream go. `false` where the session cannot carry another.
    pub(crate) fn detach(&mut self) -> bool {
        self.attached = false;
        self.synack = None;
        if self.broken.is_some() {
            return false;
        }
        if self.opening.take().is_some() {
            // A session that has sent nothing is not worth keeping.
            return self.greeting.is_none();
        }
        if !self.ended {
            let head = header(CMD_FIN, self.stream, 0);
            self.queue_packet(&head);
        }
        true
    }

    /// Queues `frames` as the next packet.
    fn queue_packet(&mut self, frames: &[u8]) {
        let packet = self.packet;
        self.packet = packet.saturating_add(1);
        if self.scheme.shapes(packet) {
            self.scheme.shape(
                packet,
                frames,
                &mut rand::thread_rng(),
                &mut self.output,
                &mut self.ends,
            );
        } else {
            self.output.extend_from_slice(frames);
            self.ends.push_back(self.output.len());
        }
    }

    /// Queues the stream's start, with `data` behind it where there is some.
    /// A new session says who it is first: the authentication is packet 0,
    /// the settings and the stream's start packet 1 and the first data
    /// packet 2.
    fn queue_opening(&mut self, data: Option<&[u8]>) {
        let Some(target) = self.opening.take() else {
            return;
        };
        let stream = self.stream;
        let mut frames = Vec::with_capacity(128 + target.len());
        let new = match self.greeting.take() {
            Some(hash) => {
                let padding = self.scheme.auth_padding(&mut rand::thread_rng());
                self.output.extend_from_slice(&*hash);
                self.output.extend_from_slice(&padding.to_be_bytes());
                self.output
                    .resize(self.output.len() + usize::from(padding), 0);
                self.ends.push_back(self.output.len());
                self.packet = 1;
                let settings = format!("v=2\nclient={CLIENT}\npadding-md5={}", self.scheme.md5());
                push(&mut frames, CMD_SETTINGS, 0, settings.as_bytes());
                true
            }
            None => false,
        };
        push(&mut frames, CMD_SYN, stream, &[]);
        push(&mut frames, CMD_PSH, stream, &target);
        if new {
            self.queue_packet(&frames);
            frames.clear();
        }
        if let Some(data) = data {
            push(&mut frames, CMD_PSH, stream, data);
        }
        if !frames.is_empty() {
            self.queue_packet(&frames);
        }
        if !new && self.server_version >= 2 {
            self.synack = Some(Box::pin(tokio::time::sleep(SYNACK_WAIT)));
            // Only a read asks the wait, and one may be pending already.
            let reader = lock(&self.wakers.read).take();
            if let Some(reader) = reader {
                reader.wake();
            }
        }
    }

    fn fail(&mut self, kind: io::ErrorKind, reason: impl Into<String>) -> io::Error {
        let (kind, reason) = self
            .broken
            .get_or_insert_with(|| (kind, reason.into()))
            .clone();
        io::Error::new(kind, reason)
    }

    fn failure(&self) -> Option<io::Error> {
        if let Some((kind, reason)) = &self.broken {
            return Some(io::Error::new(*kind, reason.clone()));
        }
        self.refused.as_ref().map(|reason| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("AnyTLS server refused the stream: {reason}"),
            )
        })
    }

    fn carrier_failed(&mut self, error: io::Error) -> io::Error {
        let kind = error.kind();
        self.fail(kind, format!("AnyTLS carrier: {error}"))
    }

    /// Writes the queued records, each by itself.
    fn poll_drain(&mut self) -> Poll<io::Result<()>> {
        let mut cx = Context::from_waker(&self.write_waker);
        while self.written < self.output.len() {
            let end = self.ends.front().copied().unwrap_or(self.output.len());
            let record = &self.output[self.written..end];
            match ready!(Pin::new(&mut self.carrier).poll_write(&mut cx, record)) {
                Ok(0) => {
                    return Poll::Ready(Err(
                        self.fail(io::ErrorKind::WriteZero, "AnyTLS carrier takes nothing")
                    ))
                }
                Ok(taken) => {
                    self.written += taken;
                    if self.written >= end {
                        self.ends.pop_front();
                    }
                }
                Err(error) => return Poll::Ready(Err(self.carrier_failed(error))),
            }
        }
        if self.output.capacity() > KEPT_OUTPUT {
            self.output = Vec::new();
            self.ends = VecDeque::new();
        }
        self.output.clear();
        self.ends.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }

    /// [`poll_drain`](Self::poll_drain), and the carrier's flush.
    fn poll_send(&mut self) -> Poll<io::Result<()>> {
        ready!(self.poll_drain())?;
        let mut cx = Context::from_waker(&self.write_waker);
        match ready!(Pin::new(&mut self.carrier).poll_flush(&mut cx)) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(error) => Poll::Ready(Err(self.carrier_failed(error))),
        }
    }

    pub(crate) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        remember(&self.wakers.write, cx.waker());
        if self.ended && !self.upload_closed && self.late < LATE_UPLOAD {
            let taken = data.len().min(LATE_UPLOAD - self.late);
            self.late += taken;
            return Poll::Ready(Ok(taken));
        }
        if let Some(error) = self.failure() {
            return Poll::Ready(Err(error));
        }
        if self.ended || self.upload_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS stream closed",
            )));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let first = data.len().min(WRITE_FRAME);
        if self.opening.is_some() {
            self.queue_opening(Some(&data[..first]));
            return self.sent(first);
        }
        ready!(self.poll_drain())?;
        if self.scheme.shapes(self.packet) {
            let mut frame = Vec::with_capacity(HEADER_LEN + first);
            push(&mut frame, CMD_PSH, self.stream, &data[..first]);
            self.queue_packet(&frame);
            return self.sent(first);
        }
        if !self.carrier.is_write_vectored() {
            push(&mut self.output, CMD_PSH, self.stream, &data[..first]);
            return self.sent(first);
        }
        // The heads and the caller's bytes go to the carrier as they lie, so
        // TLS seals them without a copy in between.
        let mut heads = [[0; HEADER_LEN]; WRITE_FRAMES];
        let mut frames = 0;
        for (head, chunk) in heads.iter_mut().zip(data.chunks(WRITE_FRAME)) {
            *head = header(CMD_PSH, self.stream, chunk.len() as u16);
            frames += 1;
        }
        let mut slices = [IoSlice::new(&[]); 2 * WRITE_FRAMES];
        let (mut total, mut taken) = (0, 0);
        for (index, (head, chunk)) in heads.iter().zip(data.chunks(WRITE_FRAME)).enumerate() {
            slices[2 * index] = IoSlice::new(head);
            slices[2 * index + 1] = IoSlice::new(chunk);
            total += HEADER_LEN + chunk.len();
            taken += chunk.len();
        }
        let mut write_cx = Context::from_waker(&self.write_waker);
        let written =
            match ready!(Pin::new(&mut self.carrier)
                .poll_write_vectored(&mut write_cx, &slices[..2 * frames]))
            {
                Ok(0) => {
                    return Poll::Ready(Err(
                        self.fail(io::ErrorKind::WriteZero, "AnyTLS carrier takes nothing")
                    ))
                }
                Ok(written) => written,
                Err(error) => return Poll::Ready(Err(self.carrier_failed(error))),
            };
        if written < total {
            // The frames are begun, so what is left of them is kept.
            let mut skip = written;
            for slice in &slices[..2 * frames] {
                let from = skip.min(slice.len());
                self.output.extend_from_slice(&slice[from..]);
                skip -= from;
            }
            self.ends.push_back(self.output.len());
        }
        Poll::Ready(Ok(taken))
    }

    /// Reports `taken` bytes as written, which are queued, after giving the
    /// carrier what it takes of the queue now.
    fn sent(&mut self, taken: usize) -> Poll<io::Result<usize>> {
        match self.poll_drain() {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            _ => Poll::Ready(Ok(taken)),
        }
    }

    pub(crate) fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        remember(&self.wakers.write, cx.waker());
        if self.ended {
            // The stream is over, whatever becomes of its session.
            let _ = self.poll_send();
            return Poll::Ready(Ok(()));
        }
        if let Some((kind, reason)) = &self.broken {
            return Poll::Ready(Err(io::Error::new(*kind, reason.clone())));
        }
        self.queue_opening(None);
        self.poll_send()
    }

    /// The end of the upload. A FIN would close the stream both ways, so
    /// none goes before the stream is let go.
    pub(crate) fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_flush(cx))?;
        self.upload_closed = true;
        Poll::Ready(Ok(()))
    }

    pub(crate) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.ended {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.failure() {
            return Poll::Ready(Err(error));
        }
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        remember(&self.wakers.read, cx.waker());
        if !self.output.is_empty() {
            if let Poll::Ready(Err(error)) = self.poll_send() {
                return Poll::Ready(Err(error));
            }
        }
        let start = output.filled().len();
        let mut reads = 0;
        loop {
            let read = self.poll_frame(cx, output);
            if !self.output.is_empty() {
                // A failure is kept, and told once the data is delivered.
                let _ = self.poll_send();
            }
            let delivered = output.filled().len() > start;
            match read {
                Poll::Ready(Ok(())) => {}
                _ if delivered => return Poll::Ready(Ok(())),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {
                    if let Some(deadline) = &mut self.synack {
                        if deadline.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Err(self.fail(
                                io::ErrorKind::TimedOut,
                                "AnyTLS server did not answer the stream",
                            )));
                        }
                    }
                    return Poll::Pending;
                }
            }
            reads += 1;
            let over = self.ended || self.failure().is_some();
            if delivered && (over || output.remaining() == 0 || reads >= READS_PER_POLL) {
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = self.failure() {
                return Poll::Ready(Err(error));
            }
            if self.ended {
                return Poll::Ready(Ok(()));
            }
            if reads >= READS_PER_POLL {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    }

    /// Reads the carrier once: a frame's head into its own place, or as much
    /// of its data as `room` takes, read straight into it. Only the current
    /// stream's data is left filled there.
    fn poll_frame(&mut self, cx: &mut Context<'_>, room: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let Some(frame) = &mut self.frame else {
            let mut read = ReadBuf::new(&mut self.head[self.head_length..]);
            let result = ready!(Pin::new(&mut self.carrier).poll_read(cx, &mut read));
            let length = read.filled().len();
            self.received(result, length)?;
            self.head_length += length;
            if self.head_length == HEADER_LEN {
                self.head_length = 0;
                let [command, a, b, c, d, high, low] = self.head;
                let left = usize::from(u16::from_be_bytes([high, low]));
                self.frame = Some(Frame {
                    command,
                    stream: u32::from_be_bytes([a, b, c, d]),
                    left,
                });
                if left == 0 {
                    self.finish_frame();
                }
            }
            return Poll::Ready(Ok(()));
        };
        let wanted = frame.command == CMD_PSH
            && frame.stream == self.stream
            && self.attached
            && !self.ended
            && self.refused.is_none();
        let length = frame.left.min(room.remaining());
        let mut read = ReadBuf::new(room.initialize_unfilled_to(length));
        let result = ready!(Pin::new(&mut self.carrier).poll_read(cx, &mut read));
        let data = read.filled();
        let length = data.len();
        match frame.command {
            CMD_ALERT | CMD_SYNACK | CMD_SERVER_SETTINGS => {
                let room = MAX_MESSAGE.saturating_sub(self.body.len());
                self.body.extend_from_slice(&data[..length.min(room)]);
            }
            CMD_UPDATE_PADDING_SCHEME => self.body.extend_from_slice(data),
            _ => {}
        }
        frame.left -= length;
        let done = frame.left == 0;
        let left_over = frame.command == CMD_PSH && !wanted;
        self.received(result, length)?;
        if wanted {
            room.advance(length);
            self.synack = None;
        } else if let Some(deadline) = self.synack.as_mut().filter(|_| left_over) {
            deadline.as_mut().reset(Instant::now() + SYNACK_WAIT);
        }
        if done {
            self.finish_frame();
        }
        Poll::Ready(Ok(()))
    }

    /// What a read of the carrier that brought `length` bytes means.
    fn received(&mut self, result: io::Result<()>, length: usize) -> io::Result<()> {
        match result {
            Err(error) => Err(self.carrier_failed(error)),
            Ok(()) if length == 0 => Err(self.fail(
                io::ErrorKind::UnexpectedEof,
                "AnyTLS server closed the session",
            )),
            Ok(()) => Ok(()),
        }
    }

    /// Reads what an idle session was sent and answers it. `false` once the
    /// session is of no more use.
    pub(crate) fn poll_idle(&mut self, cx: &mut Context<'_>, scratch: &mut [u8]) -> bool {
        remember(&self.wakers.read, cx.waker());
        remember(&self.wakers.write, cx.waker());
        for _ in 0..READS_PER_POLL {
            if let Poll::Ready(Err(_)) = self.poll_send() {
                return false;
            }
            match self.poll_frame(cx, &mut ReadBuf::new(scratch)) {
                Poll::Pending => return true,
                Poll::Ready(Err(_)) => return false,
                Poll::Ready(Ok(())) => {}
            }
            if self.broken.is_some() {
                return false;
            }
        }
        cx.waker().wake_by_ref();
        true
    }

    fn finish_frame(&mut self) {
        let Some(Frame {
            command, stream, ..
        }) = self.frame.take()
        else {
            return;
        };
        let body = std::mem::take(&mut self.body);
        let current = stream == self.stream && self.attached;
        match command {
            CMD_FIN if current => {
                self.ended = true;
                self.synack = None;
            }
            CMD_SYNACK if current => {
                self.synack = None;
                if !body.is_empty() {
                    self.refused = Some(printable(&body));
                }
            }
            CMD_ALERT => {
                let reason = format!("AnyTLS server alert: {}", printable(&body));
                let _ = self.fail(io::ErrorKind::ConnectionAborted, reason);
            }
            CMD_UPDATE_PADDING_SCHEME => {
                if let Some(scheme) = PaddingScheme::parse(&body) {
                    *lock(&self.learned) = Arc::new(scheme);
                }
            }
            CMD_HEART_REQUEST => {
                if self.output.len() - self.written < MAX_ANSWERS {
                    self.queue_packet(&header(CMD_HEART_RESPONSE, stream, 0));
                }
            }
            CMD_SERVER_SETTINGS => {
                if let Some(version) = String::from_utf8_lossy(&body)
                    .lines()
                    .find_map(|line| line.strip_prefix("v=")?.parse().ok())
                {
                    self.server_version = version;
                }
            }
            _ => {}
        }
    }
}

/// A server's words, fit for a log line.
fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
