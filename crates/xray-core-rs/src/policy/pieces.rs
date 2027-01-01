//! The small pieces of a fast download, put together by the system.
//!
//! What is written to a program's connection leaves at once
//! ([`super::accepted`]). A download that moves fast and comes in small
//! pieces, as the streams of one QUIC connection do when several of them load
//! at once, would have each write sent as a segment of its own, and a segment
//! costs more than all else about it. A system that can puts them together
//! for such a download: it sends a segment when it is full, 64 KiB to a
//! program on the same machine, and what there is of the last one when it is
//! told to. The relay then holds only as much as makes a write worth its
//! call.
//!
//! A direction whose writer cannot do that gathers whole segments itself
//! ([`super::relay_buffer`]).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;

use super::shared::WriteSide;

/// What a direction writes to.
pub(crate) trait KeepPieces {
    /// Whether the system keeps what does not fill a segment from now on. If
    /// it is not to, or cannot, all that was written leaves now, and what
    /// follows at once.
    fn keep_pieces(&self, _keep: bool) -> bool {
        false
    }

    /// `poll_write` of `buffer[..len]`, for which the relay has no more use:
    /// see [`xray_transport::TransportStream::poll_write_in_place`].
    fn poll_write_in_place(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
        len: usize,
    ) -> Poll<io::Result<usize>>
    where
        Self: AsyncWrite,
    {
        self.poll_write(cx, &buffer[..len])
    }
}

/// Half of any stream.
impl<T> KeepPieces for tokio::io::WriteHalf<T> {}
/// The outbound's stream, which seals what it is given.
impl KeepPieces for WriteSide<'_, '_> {
    fn poll_write_in_place(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
        len: usize,
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut ***self.0.lock()).poll_write_in_place(cx, buffer, len)
    }
}
/// The same, by itself.
impl KeepPieces for xray_transport::ParallelWrite {}
/// A program behind the system's tunnel, which takes any length.
impl KeepPieces for ghostlane_tunnel::WriteHalf {}

impl KeepPieces for tokio::net::tcp::WriteHalf<'_> {
    fn keep_pieces(&self, keep: bool) -> bool {
        socket_keeps(self.as_ref(), keep)
    }
}

impl KeepPieces for tokio::net::tcp::OwnedWriteHalf {
    fn keep_pieces(&self, keep: bool) -> bool {
        socket_keeps(self.as_ref(), keep)
    }
}

#[cfg(target_os = "linux")]
fn socket_keeps(socket: &tokio::net::TcpStream, keep: bool) -> bool {
    // Refused when the program has gone already, which the next write says.
    let set = socket2::SockRef::from(socket).set_tcp_cork(keep);
    keep && set.is_ok()
}

#[cfg(not(target_os = "linux"))]
fn socket_keeps(_: &tokio::net::TcpStream, _: bool) -> bool {
    false
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;

    use super::KeepPieces;

    #[tokio::test]
    async fn a_socket_keeps_a_piece_until_it_is_told_to_send_it() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut program = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut socket, _) = listener.accept().await.unwrap();
        crate::policy::accepted(&socket);
        let (_, mut writer) = socket.split();
        let mut got = [0; 5000];

        // It sends each piece at once, and does again afterwards.
        for kept in [false, true, false] {
            assert_eq!(writer.keep_pieces(kept), kept);
            writer.write_all(&[7; 5000]).await.unwrap();
            if kept {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let early = program.try_read(&mut got).unwrap_err();
                assert_eq!(early.kind(), std::io::ErrorKind::WouldBlock);
                assert!(!writer.keep_pieces(false));
            }
            timeout(Duration::from_secs(5), program.read_exact(&mut got))
                .await
                .expect("the piece has left")
                .unwrap();
        }
    }
}
