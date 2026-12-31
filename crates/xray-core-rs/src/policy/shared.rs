//! What the relays that keep both directions in one task have in common.

use ghostlane_atomic64::AtomicU64;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xray_transport::BoxedTransportStream;
#[cfg(target_os = "linux")]
use xray_transport::{RawRead, RawWrite};

use super::{CopyActivity, RelayActivity};

/// The outbound stream, which both directions of the one relay task use.
/// Unlike a `tokio::io::split` half it can be asked for its socket.
pub(super) struct SharedStream<'a>(Mutex<&'a mut BoxedTransportStream>);

impl<'a> SharedStream<'a> {
    pub(super) fn new(stream: &'a mut BoxedTransportStream) -> Self {
        Self(Mutex::new(stream))
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, &'a mut BoxedTransportStream> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Where the rest of the download comes from.
    #[cfg(target_os = "linux")]
    pub(super) fn source(&self) -> Rest {
        match self.lock().raw_read() {
            RawRead::Never => Rest::Coded,
            RawRead::NotYet => Rest::Undecided,
            RawRead::Socket(_) => Rest::Socket,
        }
    }

    /// Where the rest of the upload goes.
    #[cfg(target_os = "linux")]
    pub(super) fn sink(&self) -> Rest {
        match self.lock().raw_write() {
            RawWrite::Never => Rest::Coded,
            RawWrite::NotYet => Rest::Undecided,
            RawWrite::Socket(_) => Rest::Socket,
        }
    }
}

/// What carries the rest of a direction on the outbound's side.
#[cfg(target_os = "linux")]
pub(super) enum Rest {
    /// The stream's own reads or writes, to the end.
    Coded,
    /// The stream's reads or writes for now.
    Undecided,
    /// The socket under the stream.
    Socket,
}

pub(super) struct ReadSide<'s, 'a>(pub(super) &'s SharedStream<'a>);

impl AsyncRead for ReadSide<'_, '_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut ***self.0.lock()).poll_read(cx, output)
    }
}

pub(super) struct WriteSide<'s, 'a>(pub(super) &'s SharedStream<'a>);

impl AsyncWrite for WriteSide<'_, '_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut ***self.0.lock()).poll_write(cx, input)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        inputs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut ***self.0.lock()).poll_write_vectored(cx, inputs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.lock().is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut ***self.0.lock()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut ***self.0.lock()).poll_shutdown(cx)
    }
}

/// What a direction delivered so far, told to the connection's counter and
/// to the relay's idle timer as it lands.
pub(super) struct Delivered<'c, A = &'c RelayActivity> {
    pub(super) total: u64,
    pub(super) counter: &'c AtomicU64,
    /// The counter of the other direction.
    pub(super) other: Option<&'c AtomicU64>,
    pub(super) activity: A,
}

impl<'c, A: CopyActivity> Delivered<'c, A> {
    pub(super) fn new(counter: &'c AtomicU64, activity: A) -> Self {
        Self {
            total: 0,
            counter,
            other: None,
            activity,
        }
    }

    /// The same beside a direction the other way, with its counter.
    pub(super) fn beside(self, other: &'c AtomicU64) -> Self {
        Self {
            other: Some(other),
            ..self
        }
    }

    /// What the other direction delivered so far.
    pub(super) fn by_the_other(&self) -> u64 {
        self.other
            .map_or(0, |counter| counter.load(Ordering::Relaxed))
    }

    pub(super) fn add(&mut self, bytes: usize) {
        self.total = self.total.saturating_add(bytes as u64);
        self.counter.fetch_add(bytes as u64, Ordering::Relaxed);
        self.activity.record(bytes);
    }
}
