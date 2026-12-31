//! A TCP relay whose client is behind the system's tunnel.
//!
//! The client's end is not a socket but memory of this process, so what comes
//! and goes is not copied into it and out of it. A download is read into a
//! buffer that is sent from where it is, and that comes back once the client
//! has the bytes. An upload is written to the server's socket in the pieces
//! the client's packets left, once nothing is between the two; before that,
//! and with a carrier that has records or frames of its own, it is copied
//! into writes of a size that suits the carrier.

use std::future::poll_fn;
use std::io;
use std::pin::{pin, Pin};

use ghostlane_tunnel::Stream;
use tokio::io::AsyncWriteExt;
use xray_transport::memory_budget::ByteBudget;
use xray_transport::BoxedTransportStream;

use super::relay_buffer::{RelayBuffer, PROCESS_POOL};
use super::shared::{Delivered, ReadSide, SharedStream, WriteSide};
use super::{
    copy_direction_with_counter, relay_until_done_or_idle, RelayActivity, RelayTimeouts, TURN,
};
use crate::connection::ConnectionTraffic;

/// [`copy_bidirectional_with_idle_timeout_and_traffic`] for a client behind
/// the tunnel.
///
/// [`copy_bidirectional_with_idle_timeout_and_traffic`]: super::copy_bidirectional_with_idle_timeout_and_traffic
pub(crate) async fn copy_bidirectional_with_tunnel(
    client: &mut Stream,
    outbound: &mut BoxedTransportStream,
    timeouts: RelayTimeouts,
    buffer_size: usize,
    traffic: &ConnectionTraffic,
) -> io::Result<(u64, u64)> {
    let client = &*client;
    let upload_size = outbound.whole_write(buffer_size);
    let download_size = client.whole(buffer_size);
    let outbound = SharedStream::new(outbound);
    let activity = RelayActivity::default();
    let upload = pin!(copy_upload(
        client,
        &outbound,
        upload_size,
        Delivered::new(&traffic.uplink_bytes, &activity),
    ));
    let download = pin!(copy_download(
        &outbound,
        client,
        download_size,
        Delivered::new(&traffic.downlink_bytes, &activity),
    ));
    relay_until_done_or_idle(upload, download, &activity, timeouts).await
}

/// The download, each read of it sent from where it was read to. Nothing is
/// read before the client takes more, so a client that waits holds no buffer.
async fn copy_download(
    outbound: &SharedStream<'_>,
    client: &Stream,
    size: usize,
    mut delivered: Delivered<'_>,
) -> io::Result<u64> {
    let mut reader = ReadSide(outbound);
    let mut buffer = RelayBuffer::new(size, &PROCESS_POOL, ByteBudget::process());
    loop {
        poll_fn(|cx| client.poll_room(cx)).await?;
        let len = poll_fn(|cx| buffer.poll_read(cx, Pin::new(&mut reader))).await?;
        if len == 0 {
            client.finish();
            return Ok(delivered.total);
        }
        client.send(buffer.lend(len))?;
        delivered.add(len);
        if delivered.total % (TURN as u64) < len as u64 {
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn copy_upload(
    mut client: &Stream,
    outbound: &SharedStream<'_>,
    size: usize,
    delivered: Delivered<'_>,
) -> io::Result<u64> {
    copy_direction_with_counter(
        &mut client,
        &mut WriteSide(outbound),
        delivered.activity,
        size,
        Some(delivered.counter),
        super::to_the_end,
    )
    .await
}

/// The upload: copied until the stream settles on its socket, and written to
/// that from there on.
#[cfg(target_os = "linux")]
async fn copy_upload(
    mut client: &Stream,
    outbound: &SharedStream<'_>,
    size: usize,
    mut delivered: Delivered<'_>,
) -> io::Result<u64> {
    use super::shared::Rest;

    let mut writer = WriteSide(outbound);
    let mut sink = Rest::Undecided;
    let copied = copy_direction_with_counter(
        &mut client,
        &mut writer,
        delivered.activity,
        size,
        Some(delivered.counter),
        || {
            if matches!(sink, Rest::Undecided) {
                sink = outbound.sink();
            }
            matches!(sink, Rest::Socket)
        },
    );
    delivered.total = copied.await?;
    if !matches!(sink, Rest::Socket) {
        return Ok(delivered.total);
    }
    let mut pieces = std::collections::VecDeque::new();
    loop {
        let len = poll_fn(|cx| client.poll_take(cx, size, &mut pieces)).await?;
        if len == 0 {
            writer.shutdown().await?;
            return Ok(delivered.total);
        }
        while !pieces.is_empty() {
            let written = poll_fn(|cx| socket::poll_write(cx, outbound, &pieces)).await?;
            socket::advance(&mut pieces, written);
            delivered.add(written);
        }
        if delivered.total % (TURN as u64) < len as u64 {
            tokio::task::yield_now().await;
        }
    }
}

/// What came in pieces, written to the socket under the outbound's stream.
#[cfg(target_os = "linux")]
mod socket {
    use std::collections::VecDeque;
    use std::io::{self, IoSlice};
    use std::task::{ready, Context, Poll};

    use bytes::{Buf, Bytes};
    use xray_transport::RawWrite;

    use super::SharedStream;

    /// How many pieces one write takes.
    const PIECES: usize = 16;

    pub(super) fn poll_write(
        cx: &mut Context<'_>,
        outbound: &SharedStream<'_>,
        pieces: &VecDeque<Bytes>,
    ) -> Poll<io::Result<usize>> {
        let mut stream = outbound.lock();
        let RawWrite::Socket(socket) = stream.raw_write() else {
            // A stream settles for good.
            return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
        };
        let mut slices = [IoSlice::new(&[]); PIECES];
        for (slice, piece) in slices.iter_mut().zip(pieces) {
            *slice = IoSlice::new(piece);
        }
        let slices = &slices[..pieces.len().min(PIECES)];
        loop {
            ready!(socket.poll_write_ready(cx))?;
            match socket.try_write_vectored(slices) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                written => return Poll::Ready(written),
            }
        }
    }

    /// Lets go of the first `written` bytes.
    pub(super) fn advance(pieces: &mut VecDeque<Bytes>, mut written: usize) {
        while let Some(first) = pieces.front_mut() {
            if written < first.len() {
                first.advance(written);
                return;
            }
            written -= first.len();
            pieces.pop_front();
        }
    }
}
