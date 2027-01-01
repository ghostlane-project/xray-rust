//! A connection as what uses it sees it.

use std::collections::VecDeque;
use std::future::{poll_fn, Future};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::tcp::Connection;

/// A TCP connection through the tunnel. Dropping it closes it.
pub struct Stream(pub(crate) Arc<Connection>);

impl Stream {
    /// The end behind the tunnel.
    #[must_use]
    pub fn peer_addr(&self) -> SocketAddr {
        self.0.flow.theirs
    }

    /// Ends the connection at once, which its program sees as a refusal.
    pub fn refuse(self) {
        self.0.cut();
    }

    /// The end here: what the program behind the tunnel wants to reach.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.0.flow.ours
    }

    /// What the connection takes before it is read, at most
    /// ([`Options::window`](crate::Options::window)).
    #[must_use]
    pub fn window(&self) -> usize {
        self.0.window as usize
    }

    /// Waits until something has come, and says how much there is to take:
    /// none is the end.
    ///
    /// # Errors
    /// When the connection is gone and all that had come is taken.
    pub fn poll_arrived(&self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        self.0.poll_arrived(cx)
    }

    /// Takes what has come in the pieces it is held in, until these are
    /// `most` bytes or more. Answers how many bytes they are: none is the end.
    ///
    /// # Errors
    /// When the connection is gone and all that had come is taken.
    pub fn poll_take(
        &self,
        cx: &mut Context<'_>,
        most: usize,
        pieces: &mut VecDeque<Bytes>,
    ) -> Poll<io::Result<usize>> {
        self.0.poll_take(cx, most, pieces)
    }

    /// Waits until the other side takes more than what was sent.
    ///
    /// # Errors
    /// When the connection is gone, or its sending has ended.
    pub fn poll_room(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_room(cx)
    }

    /// Sends `bytes` where they are: they are held until the other side has
    /// them. What it does not take yet leaves later by itself, so that who
    /// sends without end waits for [`Self::poll_room`] before each.
    ///
    /// # Errors
    /// When the connection is gone, or its sending has ended.
    pub fn send(&self, bytes: Bytes) -> io::Result<()> {
        self.0.send_bytes(bytes)
    }

    /// Waits until the connection is gone: its program has reset it, or does
    /// not answer. The end of what its program sends is none. It is for
    /// someone who does not have the stream.
    pub fn gone(&self) -> impl Future<Output = ()> + Send + 'static {
        let connection = Arc::clone(&self.0);
        poll_fn(move |cx| connection.poll_gone(cx))
    }

    /// Ends what is sent, after all that was.
    pub fn finish(&self) {
        self.0.finish();
    }

    /// The most of `size` bytes that leaves in whole segments, as large as
    /// the system takes them: sent as many at a time, no segment is a rest.
    #[must_use]
    pub fn whole(&self, size: usize) -> usize {
        self.0.whole(size)
    }
}

/// The half of a [`Stream`] that is read.
pub struct ReadHalf(Arc<Stream>);

/// The half of a [`Stream`] that is written. Dropping it ends what is sent.
pub struct WriteHalf(Arc<Stream>);

impl Stream {
    /// Two halves for two tasks. The connection closes when both are gone.
    #[must_use]
    pub fn into_split(self) -> (ReadHalf, WriteHalf) {
        let both = Arc::new(self);
        (ReadHalf(Arc::clone(&both)), WriteHalf(both))
    }
}

impl AsyncRead for ReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0 .0.poll_read(cx, out)
    }
}

impl AsyncWrite for WriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0 .0.poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0 .0.finish();
        Poll::Ready(Ok(()))
    }
}

impl Drop for WriteHalf {
    fn drop(&mut self) {
        self.0 .0.finish();
    }
}

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Stream").finish_non_exhaustive()
    }
}

/// Who reads it and who writes it can be two.
impl AsyncRead for &Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.poll_read(cx, out)
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.poll_read(cx, out)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_write(cx, input)
    }

    /// What is written is on its way as soon as the window takes it.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.finish();
        Poll::Ready(Ok(()))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.0.close();
    }
}
