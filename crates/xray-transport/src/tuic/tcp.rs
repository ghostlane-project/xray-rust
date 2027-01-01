use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, MutexGuard};
use std::task::{ready, Context, Poll, Wake, Waker};

use futures_util::task::AtomicWaker;
use quinn::VarInt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, TryAcquireError};
use tokio::time::timeout;
use xray_proxy::tuic::put_connect;
use xray_routing::{Network, Target};

use super::client::{EarlySlot, Shared, Streams, Verdict};
use super::window::{Epoch, SAMPLE};
use super::{TuicClient, TuicError};
use crate::stream::QUIC_SEND_WINDOW_SAMPLE_BYTES;
use crate::{quic_pieces, TransportStream};

/// The most a stream holds of what it wrote in early data, to write again if
/// the server refuses that. A write past it waits for the server's answer.
const EARLY_STREAM_BYTES: usize = 64 * 1024;

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Wakes the reader and the writer: either may be the one polling what both
/// wait for.
#[derive(Default)]
struct Sides {
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl Wake for Sides {
    fn wake(self: Arc<Self>) {
        self.reader.wake();
        self.writer.wake();
    }
}

#[derive(Clone, Copy)]
enum Side {
    Reader,
    Writer,
}

/// A stream opened in early data.
struct Early {
    slot: EarlySlot,
    written: Vec<u8>,
    /// Whether the server took the early data.
    answer: BoxFuture<bool>,
    /// The stream that takes its place if not.
    again: Option<BoxFuture<Result<Streams, TuicError>>>,
    sides: Arc<Sides>,
}

impl Early {
    fn streams(&self) -> MutexGuard<'_, Option<Streams>> {
        self.slot.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Resets streams that are dropped before they are a flow's: quinn finishes
/// them, and a request cut short would be taken for a whole one.
struct Reopened(Option<Streams>);

impl Drop for Reopened {
    fn drop(&mut self) {
        if let Some(streams) = &mut self.0 {
            abandon(streams, false);
        }
    }
}

enum Link {
    Open(Streams),
    Early(Box<Early>),
    Failed,
}

/// A TCP stream through the server, which answers nothing of its own: what
/// comes back is the destination's. Shutting it down sends FIN, and dropping
/// it unfinished resets it.
pub struct TuicTcpStream {
    link: Link,
    send_finished: bool,
    bytes_since_window_sample: usize,
    /// Read since the receive windows were told, and since they were looked at.
    untold: u64,
    epoch: Epoch,
    shared: Arc<Shared>,
    _slot: OwnedSemaphorePermit,
}

impl TuicClient {
    /// Opens a stream for `target`. The caller writes the returned `Connect`
    /// command first, with the first payload behind it in the same write
    /// when it has one.
    pub async fn open_tcp(&self, target: &Target) -> Result<(TuicTcpStream, Vec<u8>), TuicError> {
        let mut ascii = String::new();
        let address = super::address(target, Network::Tcp, &mut ascii)?;
        let mut request = Vec::new();
        put_connect(&mut request, &address).map_err(|_| TuicError::Target)?;
        let shared = &self.shared;
        if !shared.is_live() {
            return Err(TuicError::Closed);
        }
        let slot =
            Arc::clone(&shared.tcp_slots)
                .try_acquire_owned()
                .map_err(|error| match error {
                    TryAcquireError::Closed => TuicError::Closed,
                    TryAcquireError::NoPermits => TuicError::SessionLimit,
                })?;
        let streams = timeout(shared.limits.operation_timeout, async {
            let streams = shared.open_stream(|| shared.connection.open_bi()).await?;
            if !streams.1.is_0rtt() {
                // One opened just as a refusal came waits until the early
                // ones are gone, whose ids it may have.
                shared.answered().await;
            }
            Ok::<_, TuicError>(streams)
        })
        .await
        .map_err(|_| TuicError::Timeout)??;
        let link = if streams.1.is_0rtt() {
            let mut verdict = shared.verdict.clone();
            Link::Early(Box::new(Early {
                slot: shared.early_streams.keep(streams),
                written: Vec::new(),
                answer: Box::pin(async move {
                    matches!(
                        verdict
                            .wait_for(|verdict| *verdict != Verdict::Unknown)
                            .await
                            .map(|verdict| *verdict),
                        Ok(Verdict::Taken)
                    )
                }),
                again: None,
                sides: Arc::default(),
            }))
        } else {
            Link::Open(streams)
        };
        Ok((
            TuicTcpStream {
                link,
                send_finished: false,
                bytes_since_window_sample: 0,
                untold: 0,
                epoch: Epoch::new(std::time::Instant::now()),
                shared: Arc::clone(shared),
                _slot: slot,
            },
            request,
        ))
    }
}

impl TuicTcpStream {
    /// The stream is what it will stay: the server took the early data, or
    /// what was written has gone out again on a new stream.
    fn poll_settled(&mut self, cx: &mut Context<'_>, side: Side) -> Poll<io::Result<()>> {
        let early = match &mut self.link {
            Link::Open(_) => return Poll::Ready(Ok(())),
            Link::Failed => return Poll::Ready(Err(failed(io::ErrorKind::ConnectionReset))),
            Link::Early(early) => early,
        };
        match side {
            Side::Reader => early.sides.reader.register(cx.waker()),
            Side::Writer => early.sides.writer.register(cx.waker()),
        }
        let waker = Waker::from(Arc::clone(&early.sides));
        let cx = &mut Context::from_waker(&waker);
        let again = match &mut early.again {
            Some(again) => again,
            None => {
                if ready!(early.answer.as_mut().poll(cx)) {
                    let streams = early.streams().take();
                    let Some(streams) = streams else {
                        self.link = Link::Failed;
                        return Poll::Ready(Err(failed(io::ErrorKind::ConnectionReset)));
                    };
                    self.link = Link::Open(streams);
                    return Poll::Ready(Ok(()));
                }
                let connection = self.shared.connection.clone();
                let written = std::mem::take(&mut early.written);
                let limit = self.shared.limits.operation_timeout;
                early.again.insert(Box::pin(async move {
                    timeout(limit, async {
                        let streams = connection.open_bi().await.map_err(|_| TuicError::Closed)?;
                        let mut reopened = Reopened(Some(streams));
                        if let Some((send, _)) = &mut reopened.0 {
                            send.write_all(&written)
                                .await
                                .map_err(|_| TuicError::Stream)?;
                        }
                        reopened.0.take().ok_or(TuicError::Stream)
                    })
                    .await
                    .map_err(|_| TuicError::Timeout)?
                }))
            }
        };
        match ready!(again.as_mut().poll(cx)) {
            Ok(streams) => {
                self.link = Link::Open(streams);
                Poll::Ready(Ok(()))
            }
            Err(error) => {
                self.link = Link::Failed;
                Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, error)))
            }
        }
    }

    /// The streams of a settled link.
    fn streams(&mut self) -> io::Result<&mut Streams> {
        match &mut self.link {
            Link::Open(streams) => Ok(streams),
            Link::Early(_) | Link::Failed => Err(failed(io::ErrorKind::ConnectionReset)),
        }
    }

    fn written(&mut self, count: usize) {
        self.bytes_since_window_sample += count;
        if self.bytes_since_window_sample >= QUIC_SEND_WINDOW_SAMPLE_BYTES {
            self.bytes_since_window_sample = 0;
            self.shared.track_send_window();
        }
    }
}

impl AsyncRead for TuicTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_settled(cx, Side::Reader))?;
        let (_, recv) = this.streams()?;
        let before = output.filled().len();
        let result = redact_io(AsyncRead::poll_read(Pin::new(recv), cx, output));
        this.untold += (output.filled().len() - before) as u64;
        if this.untold >= SAMPLE {
            let bytes = std::mem::take(&mut this.untold);
            let shared = &this.shared;
            shared
                .receive_windows
                .read(&mut this.epoch, bytes, &shared.connection);
        }
        result
    }
}

impl AsyncWrite for TuicTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_settled(cx, Side::Writer) {
            Poll::Ready(settled) => {
                settled?;
                let (send, _) = this.streams()?;
                let result = redact_io(quic_pieces::poll_write(send, cx, input));
                if let Poll::Ready(Ok(count)) = result {
                    this.written(count);
                }
                result
            }
            // Early data goes out without waiting, kept to be sent again.
            Poll::Pending => {
                let Link::Early(early) = &mut this.link else {
                    return Poll::Pending;
                };
                let room = EARLY_STREAM_BYTES.saturating_sub(early.written.len());
                if early.again.is_some() || room == 0 {
                    return Poll::Pending;
                }
                let input = &input[..input.len().min(room)];
                let written = match &mut *early.streams() {
                    Some((send, _)) => AsyncWrite::poll_write(Pin::new(send), cx, input),
                    None => Poll::Pending,
                };
                match written {
                    Poll::Ready(Ok(count)) => {
                        early.written.extend_from_slice(&input[..count]);
                        Poll::Ready(Ok(count))
                    }
                    // Refused, or lost: the answer says which and wakes this.
                    _ => Poll::Pending,
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A QUIC stream holds nothing back.
        Poll::Ready(match self.link {
            Link::Failed => Err(failed(io::ErrorKind::ConnectionReset)),
            Link::Open(_) | Link::Early(_) => Ok(()),
        })
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_settled(cx, Side::Writer))?;
        let (send, _) = this.streams()?;
        let result = redact_io(AsyncWrite::poll_shutdown(Pin::new(send), cx));
        if matches!(result, Poll::Ready(Ok(()))) {
            this.send_finished = true;
        }
        result
    }
}

impl TransportStream for TuicTcpStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }
    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

impl Drop for TuicTcpStream {
    fn drop(&mut self) {
        match &mut self.link {
            Link::Open(streams) => abandon(streams, self.send_finished),
            Link::Early(early) => {
                if let Some(mut streams) = early.streams().take() {
                    abandon(&mut streams, false);
                }
            }
            Link::Failed => {}
        }
    }
}

fn abandon((send, recv): &mut Streams, finished: bool) {
    if !finished {
        let _ = send.reset(VarInt::from_u32(0));
    }
    let _ = recv.stop(VarInt::from_u32(0));
}

fn failed(kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, "TUIC stream failed")
}

fn redact_io<T>(result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
    match result {
        Poll::Ready(Err(error)) => Poll::Ready(Err(failed(error.kind()))),
        other => other,
    }
}
