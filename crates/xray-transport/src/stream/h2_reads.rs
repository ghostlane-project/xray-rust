//! How much an HTTP/2 connection reads before its streams are read.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll};

use crate::MemoryClass;

/// What a connection reads in one turn of its task, about. Whoever reads its
/// streams moves as much in a turn of its own. A connection that read for as
/// long as its socket has something brought more in its turn than they took in
/// theirs, and what waited between them grew up to the windows of all the
/// streams: more than 100 MiB for eight fast downloads.
const fn turn(class: MemoryClass) -> usize {
    match class {
        MemoryClass::Standard => 512 * 1024,
        MemoryClass::Constrained => 128 * 1024,
    }
}

/// Ends a connection's turn at its socket once it has read [`turn`].
pub(super) struct ReadTurn {
    turn: usize,
    left: usize,
}

impl ReadTurn {
    pub(super) fn new(class: MemoryClass) -> Self {
        let turn = turn(class);
        Self { turn, left: turn }
    }

    /// Whether the socket is read now. When the turn is over the task is woken
    /// after the others of its thread, and the sockets, had theirs.
    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.left > 0 {
            return Poll::Ready(());
        }
        self.left = self.turn;
        let _ = pin!(tokio::task::yield_now()).poll(cx);
        Poll::Pending
    }

    /// Takes what a read of the socket gave. One that gave nothing for now
    /// ends the turn by itself.
    pub(super) fn took(&mut self, read: &Poll<std::io::Result<()>>, bytes: usize) {
        self.left = match read {
            Poll::Ready(_) => self.left.saturating_sub(bytes),
            Poll::Pending => self.turn,
        };
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

    use super::*;
    use crate::{BoxedTransportStream, TransportStream};

    /// A socket that always has more, and counts what it gave.
    struct Endless(Arc<AtomicUsize>);

    impl AsyncRead for Endless {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let room = output.remaining();
            output.initialize_unfilled().fill(0);
            output.advance(room);
            self.0.fetch_add(room, Ordering::Relaxed);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Endless {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(input.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl TransportStream for Endless {
        fn poll_read_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.poll_read(cx, output)
        }

        fn poll_write_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write(cx, input)
        }
    }

    /// What `watch` makes of a socket reads it a turn at a time, with the
    /// other tasks of the thread in between.
    pub(in crate::stream) async fn reads_in_turns<S: AsyncRead + Unpin + Send + 'static>(
        watch: impl FnOnce(BoxedTransportStream) -> S,
    ) {
        const READ: usize = 64 * 1024;
        let given = Arc::new(AtomicUsize::new(0));
        let mut watched = watch(Box::new(Endless(Arc::clone(&given))));
        let reading = tokio::spawn(async move {
            let mut buffer = vec![0; READ];
            loop {
                watched.read_exact(&mut buffer).await.unwrap();
            }
        });
        let mut before = 0;
        for _ in 0..8 {
            tokio::task::yield_now().await;
            let now = given.load(Ordering::Relaxed);
            let taken = now - before;
            assert!(taken > 0, "it goes on by itself");
            let most = turn(MemoryClass::Standard) + READ;
            assert!(taken <= most, "{taken} bytes in one turn");
            before = now;
        }
        reading.abort();
    }
}
