//! A connection as what uses it sees it.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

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

    /// The end here: what the program behind the tunnel wants to reach.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.0.flow.ours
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
