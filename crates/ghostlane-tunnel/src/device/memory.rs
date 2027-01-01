//! Two interfaces joined in memory, for the tests of who uses a tunnel: a
//! second tunnel on the other end stands for the system.

use std::io::{self, IoSlice};
use std::ops::Range;
use std::sync::{Mutex, PoisonError};
use std::task::{ready, Context, Poll};

use bytes::{BufMut, BytesMut};
use tokio::sync::mpsc;

use super::{Device, Offload};

/// An interface whose packets the other one of its [`pair`] reads.
pub struct Memory {
    segments: bool,
    out: mpsc::UnboundedSender<Vec<u8>>,
    back: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

/// Two interfaces, each of which reads what the other one writes. They take
/// segments of TCP that are larger than their MTU if `segments`.
#[must_use]
pub fn pair(segments: bool) -> (Memory, Memory) {
    let ((up, below), (down, above)) = (mpsc::unbounded_channel(), mpsc::unbounded_channel());
    let one = |out, back| Memory {
        segments,
        out,
        back: Mutex::new(back),
    };
    (one(up, above), one(down, below))
}

impl Device for Memory {
    fn segments(&self) -> bool {
        self.segments
    }

    fn room(&self) -> usize {
        usize::from(u16::MAX)
    }

    fn poll_read(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut BytesMut,
    ) -> Poll<io::Result<Range<usize>>> {
        let mut back = self.back.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(packet) = ready!(back.poll_recv(cx)) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let start = buffer.len();
        buffer.put_slice(&packet);
        Poll::Ready(Ok(start..buffer.len()))
    }

    fn read_now(&self, buffer: &mut BytesMut) -> Option<Range<usize>> {
        let packet = self.back.try_lock().ok()?.try_recv().ok()?;
        let start = buffer.len();
        buffer.put_slice(&packet);
        Some(start..buffer.len())
    }

    fn write(&self, headers: &[u8], payload: &[IoSlice<'_>], _: Option<Offload>) -> io::Result<()> {
        let mut packet = headers.to_vec();
        for bytes in payload {
            packet.extend_from_slice(bytes);
        }
        self.out
            .send(packet)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}
