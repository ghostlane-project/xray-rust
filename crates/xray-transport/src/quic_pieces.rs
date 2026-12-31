//! What is written to a QUIC stream, in pieces.
//!
//! Quinn copies each write into a block of its own and keeps the block until
//! the peer has acknowledged the last byte of it. A relay hands an upload
//! over 128 KiB at a time, of which the send window takes what it has room
//! for: blocks of every size up to that came to lie beside one another, and
//! an allocator, which keeps each size apart, held up to four times the bytes
//! that were under way. In pieces nearly all of them are of one size, and
//! each goes as soon as its own few kilobytes are acknowledged.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::AsyncWrite;

/// The most that one block holds. Smaller ones are more to look through for
/// each packet.
const PIECE: usize = 32 * 1024;

/// Writes `input` to `stream`, as much as it takes now.
pub(crate) fn poll_write(
    mut stream: impl AsyncWrite + Unpin,
    cx: &mut Context<'_>,
    input: &[u8],
) -> Poll<io::Result<usize>> {
    let mut written = 0;
    for piece in input.chunks(PIECE) {
        match Pin::new(&mut stream).poll_write(cx, piece) {
            Poll::Ready(Ok(count)) => {
                written += count;
                if count < piece.len() {
                    break;
                }
            }
            // The next write is told why this one ended early.
            _ if written > 0 => break,
            refused => return refused,
        }
    }
    Poll::Ready(Ok(written))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Takes `room` bytes, then what `then` says.
    struct Window {
        room: usize,
        then: fn() -> Poll<io::Result<usize>>,
        pieces: Vec<usize>,
    }

    impl AsyncWrite for Window {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.room == 0 {
                return (self.then)();
            }
            let count = input.len().min(self.room);
            self.room -= count;
            self.pieces.push(count);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn a_large_write_becomes_blocks_of_one_size() {
        let input = vec![7; 128 * 1024];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let lost = || Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        for (room, pieces) in [
            (usize::MAX, vec![PIECE; 4]),
            (2 * PIECE + 100, vec![PIECE, PIECE, 100]),
            (3 * PIECE, vec![PIECE; 3]),
            (100, vec![100]),
        ] {
            for then in [|| Poll::Pending, lost] {
                let mut window = Window {
                    room,
                    then,
                    pieces: Vec::new(),
                };
                let Poll::Ready(Ok(count)) = poll_write(&mut window, &mut cx, &input) else {
                    panic!("what was taken is told first");
                };
                assert_eq!(count, room.min(input.len()));
                assert_eq!(window.pieces, pieces);
                // Then why it took no more.
                window.room = 0;
                match (then(), poll_write(&mut window, &mut cx, &input)) {
                    (Poll::Pending, Poll::Pending) => {}
                    (Poll::Ready(Err(_)), Poll::Ready(Err(error))) => {
                        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
                    }
                    (_, other) => panic!("{other:?}"),
                }
            }
        }
    }
}
