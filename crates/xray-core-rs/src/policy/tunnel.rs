//! A TCP relay whose client is behind the system's tunnel.
//!
//! The client's end is not a socket but memory of this process, so what comes
//! and goes is not copied into it and out of it. A download is read into a
//! buffer that is sent from where it is, and that comes back once the client
//! has the bytes. An upload is written to the server's socket in the pieces
//! the client's packets left, once nothing is between the two; before that,
//! and with a carrier that has records or frames of its own, it is copied
//! into writes of a size that suits the carrier.

use std::future::{poll_fn, Future};
use std::io;
use std::pin::{pin, Pin};

use ghostlane_tunnel::{Options, Stream};
use xray_transport::memory_budget::ByteBudget;
use xray_transport::{memory_class, BoxedTransportStream, MemoryClass};

use super::relay_buffer::{RelayBuffer, PROCESS_POOL};
use super::shared::{Delivered, ReadSide, SharedStream, WriteSide};
use super::{
    copy_direction_with_counter, relay_until_done_or_idle, RelayActivity, RelayTimeouts, Turns,
};
use crate::connection::ConnectionTraffic;

/// What a tunnel of this process is held to, for an interface of this MTU:
/// to less where the system ends a program that holds much memory
/// ([`MemoryClass`]).
#[must_use]
pub fn tunnel_options(mtu: usize) -> Options {
    options_of(memory_class(), mtu)
}

fn options_of(class: MemoryClass, mtu: usize) -> Options {
    match class {
        MemoryClass::Constrained => Options::phone(mtu),
        MemoryClass::Standard => Options::new(mtu),
    }
}

/// [`copy_bidirectional_with_idle_timeout_and_traffic`] for a client behind
/// the tunnel.
///
/// [`copy_bidirectional_with_idle_timeout_and_traffic`]: super::copy_bidirectional_with_idle_timeout_and_traffic
pub(crate) fn copy_bidirectional_with_tunnel<'a>(
    client: &'a mut Stream,
    outbound: &'a mut BoxedTransportStream,
    timeouts: &'a RelayTimeouts,
    buffer_size: usize,
    traffic: &'a ConnectionTraffic,
) -> impl Future<Output = io::Result<(u64, u64)>> + 'a {
    let client = &*client;
    let upload_size = outbound.whole_write(buffer_size);
    let download_size = client.whole(buffer_size);
    let outbound = SharedStream::new(outbound);
    async move {
        let activity = RelayActivity::default();
        let (up, down) = (&traffic.uplink_bytes, &traffic.downlink_bytes);
        let upload = pin!(copy_upload(
            client,
            &outbound,
            upload_size,
            Delivered::new(up, &activity).beside(down),
        ));
        let download = pin!(copy_download(
            &outbound,
            client,
            download_size,
            Delivered::new(down, &activity).beside(up),
        ));
        let idle = pin!(tokio::time::sleep(timeouts.conn_idle));
        relay_until_done_or_idle(upload, download, idle, &activity, timeouts).await
    }
}

/// The download, each read of it sent from where it was read to. Nothing is
/// read before the client takes more, so a client that waits holds no buffer.
fn copy_download<'a, 's>(
    outbound: &'a SharedStream<'s>,
    client: &'a Stream,
    size: usize,
    mut delivered: Delivered<'a>,
) -> impl Future<Output = io::Result<u64>> + use<'a, 's> {
    let mut reader = ReadSide(outbound);
    let mut buffer = RelayBuffer::new(size, &PROCESS_POOL, ByteBudget::process());
    async move {
        loop {
            poll_fn(|cx| {
                let room = client.poll_room(cx);
                delivered.activity.wait_for_client(room.is_pending());
                room
            })
            .await?;
            let len = poll_fn(|cx| buffer.poll_read(cx, Pin::new(&mut reader))).await?;
            if len == 0 {
                client.finish();
                return Ok(delivered.total);
            }
            client.send(buffer.lend(len))?;
            delivered.add(len);
            // Short turns win nothing here: a client whose window is full is
            // waited for, and that is a turn's end already.
            if buffer.turn_is_over(Turns::Long) {
                tokio::task::yield_now().await;
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn copy_upload<'a, 's>(
    mut client: &'a Stream,
    outbound: &'a SharedStream<'s>,
    size: usize,
    mut delivered: Delivered<'a>,
) -> impl Future<Output = io::Result<u64>> + use<'a, 's> {
    let mut writer = WriteSide(outbound);
    async move {
        copy_direction_with_counter(
            &mut client,
            &mut writer,
            &mut delivered,
            size,
            Turns::Long,
            super::to_the_end,
        )
        .await
    }
}

/// How often all else has a turn first while there is more to come of a part
/// of an upload.
#[cfg(target_os = "linux")]
const UPLOAD_TURNS: u32 = 3;

/// Less than this is a request or the end of a page, and is taken at once.
#[cfg(target_os = "linux")]
const UPLOAD_LEAST: usize = 16 * 1024;

/// The upload: copied until the stream settles on its socket, and written to
/// that from there on.
#[cfg(target_os = "linux")]
fn copy_upload<'a, 's>(
    mut client: &'a Stream,
    outbound: &'a SharedStream<'s>,
    size: usize,
    mut delivered: Delivered<'a>,
) -> impl Future<Output = io::Result<u64>> + use<'a, 's> {
    use tokio::io::AsyncWriteExt;

    use super::shared::Rest;
    use super::TURN;

    let mut writer = WriteSide(outbound);
    let mut sink = Rest::Undecided;
    async move {
        let copied = copy_direction_with_counter(
            &mut client,
            &mut writer,
            &mut delivered,
            size,
            Turns::Long,
            || {
                if matches!(sink, Rest::Undecided) {
                    sink = outbound.sink();
                }
                matches!(sink, Rest::Socket)
            },
        );
        copied.await?;
        if !matches!(sink, Rest::Socket) {
            return Ok(delivered.total);
        }
        // To take is to acknowledge, and then the program's system sends its
        // next data in this thread. A fast upload is taken in few and large
        // parts, and the program fills the rest of its window meanwhile. Of a
        // slow one the tunnel takes little.
        let most = size.max(client.window() / 8 * 3);
        let mut pieces = std::collections::VecDeque::new();
        loop {
            for _ in 0..UPLOAD_TURNS {
                let arrived = poll_fn(|cx| client.poll_arrived(cx)).await?;
                if !(UPLOAD_LEAST..most).contains(&arrived) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let len = poll_fn(|cx| client.poll_take(cx, most, &mut pieces)).await?;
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::Duration;

    use ghostlane_tunnel::device::memory;
    use ghostlane_tunnel::{Traffic, Tunnel};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinSet;

    use super::*;

    #[test]
    fn a_tunnel_is_held_to_less_where_memory_is_short() {
        let host = options_of(MemoryClass::Standard, 9000);
        let phone = options_of(MemoryClass::Constrained, 9000);
        assert_eq!((host.mtu, phone.mtu), (9000, 9000));
        assert!(phone.unread * 4 <= host.unread, "{phone:?}");
        assert!(phone.window < host.window, "{phone:?}");
        assert!(phone.connections < host.connections, "{phone:?}");
    }

    /// A connection of a program, from its end to the one here, and what the
    /// program's system is sent.
    async fn connection(segments: bool) -> (Stream, Stream, Arc<Traffic>, JoinSet<io::Result<()>>) {
        let (one, other) = memory::pair(segments);
        let options = Options::new(1500);
        let (system, _) = Tunnel::new(Box::new(one), &options);
        let (ours, mut arrivals) = Tunnel::new(Box::new(other), &options);
        let mut tunnels = JoinSet::new();
        for tunnel in [&system, &ours] {
            let tunnel = tunnel.clone();
            tunnels.spawn(async move { tunnel.run().await });
        }
        let (from, to) = ("10.0.0.2".parse().unwrap(), "10.0.0.1:80".parse().unwrap());
        let (program, here) = tokio::join!(system.connect(from, to), arrivals.streams.recv());
        let sent = system.traffic();
        (program.unwrap(), here.unwrap(), sent, tunnels)
    }

    /// Bytes whose value depends on where they sit, so a reordering shows.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| (index.wrapping_mul(31) ^ (index >> 11)) as u8)
            .collect()
    }

    /// Reads all that `from` has and then sends all of `answer`.
    async fn serve(mut from: impl AsyncRead + AsyncWrite + Unpin, answer: Vec<u8>) -> Vec<u8> {
        let mut came = Vec::new();
        from.read_to_end(&mut came).await.unwrap();
        from.write_all(&answer).await.unwrap();
        from.shutdown().await.unwrap();
        came
    }

    /// A program sends `up` and ends, the server has it and sends `down`.
    /// Answers how many packets the program's system was sent.
    async fn exchange(
        segments: bool,
        mut outbound: BoxedTransportStream,
        server: impl AsyncRead + AsyncWrite + Unpin,
        up: Vec<u8>,
        down: Vec<u8>,
    ) -> u64 {
        let (mut program, mut here, sent, _tunnels) = connection(segments).await;
        let traffic = Arc::new(ConnectionTraffic::default());
        let counted = Arc::clone(&traffic);
        let relay = tokio::spawn(async move {
            let timeouts = RelayTimeouts::uniform(Duration::from_secs(20));
            copy_bidirectional_with_tunnel(
                &mut here,
                &mut outbound,
                &timeouts,
                128 * 1024,
                &counted,
            )
            .await
        });
        let talk = async {
            program.write_all(&up).await.unwrap();
            program.shutdown().await.unwrap();
            let mut came = Vec::new();
            program.read_to_end(&mut came).await.unwrap();
            came
        };
        let (came, went) = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(talk, serve(server, down.clone()))
        })
        .await
        .expect("the ends of both directions arrive");
        assert!(went == up, "the upload differs");
        assert!(came == down, "the download differs");
        let both = (up.len() as u64, down.len() as u64);
        assert_eq!(relay.await.unwrap().unwrap(), both);
        let counted = [&traffic.uplink_bytes, &traffic.downlink_bytes];
        let counted = counted.map(|bytes| bytes.load(Ordering::Relaxed));
        assert_eq!((counted[0], counted[1]), both);
        sent.packets()
    }

    async fn over_a_socket(segments: bool, up: usize, down: usize) -> u64 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dialed = TcpStream::connect(listener.local_addr().unwrap());
        let (outbound, server) = tokio::join!(dialed, listener.accept());
        let (outbound, (server, _)) = (outbound.unwrap(), server.unwrap());
        exchange(
            segments,
            Box::new(outbound),
            server,
            pattern(up),
            pattern(down),
        )
        .await
    }

    async fn over_a_codec(segments: bool, up: usize, down: usize) {
        // It is never a socket, as a stream with records of its own.
        let (outbound, server) = tokio::io::duplex(64 * 1024);
        exchange(
            segments,
            Box::new(outbound),
            server,
            pattern(up),
            pattern(down),
        )
        .await;
    }

    #[tokio::test]
    async fn both_directions_and_their_ends_get_through() {
        for segments in [false, true] {
            for (up, down) in [
                (0, 0),
                (7, 9),
                (5 << 20, 6),
                (6, 5 << 20),
                (3_000_001, 4_000_003),
            ] {
                over_a_socket(segments, up, down).await;
                over_a_codec(segments, up, down).await;
            }
        }
    }

    /// What the server does not take at once waits here, in the relay and in
    /// the tunnel.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn little_is_held_of_an_upload_to_a_slow_server() {
        const KERNEL: u32 = 16 * 1024;
        let listening = tokio::net::TcpSocket::new_v4().unwrap();
        listening.set_recv_buffer_size(KERNEL).unwrap();
        listening.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = listening.listen(1).unwrap();
        let dialing = tokio::net::TcpSocket::new_v4().unwrap();
        dialing.set_send_buffer_size(KERNEL).unwrap();
        let dialed = dialing.connect(listener.local_addr().unwrap());
        let (outbound, server) = tokio::join!(dialed, listener.accept());
        let mut outbound: BoxedTransportStream = Box::new(outbound.unwrap());
        let mut server = server.unwrap().0;
        let (mut program, mut here, _, _tunnels) = connection(true).await;
        let traffic = Arc::new(ConnectionTraffic::default());
        let delivered = Arc::clone(&traffic);
        let relay = tokio::spawn(async move {
            let timeouts = RelayTimeouts::uniform(Duration::from_secs(20));
            copy_bidirectional_with_tunnel(
                &mut here,
                &mut outbound,
                &timeouts,
                128 * 1024,
                &traffic,
            )
            .await
        });
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&sent);
        let sending = tokio::spawn(async move {
            let data = vec![1; 64 * 1024];
            while let Ok(more) = program.write(&data).await {
                counted.fetch_add(more, Ordering::Relaxed);
            }
        });
        let (mut came, mut held) = (0, 0);
        let mut part = vec![0; 16 * 1024];
        while came < 8 << 20 {
            tokio::time::sleep(Duration::from_millis(1)).await;
            let gone = delivered.uplink_bytes.load(Ordering::Relaxed) as usize;
            let now = sent.load(Ordering::Relaxed) - gone;
            held = held.max(now);
            came += server.read(&mut part).await.unwrap();
        }
        // What the program's own system holds of it, and the tunnel and the
        // relay.
        let most = (512 + 768) * 1024;
        assert!(held <= most, "{held} bytes are not delivered yet");
        sending.abort();
        relay.abort();
    }

    /// An acknowledgment has the program's system send its next data in the
    /// thread that writes it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_fast_upload_is_seldom_acknowledged() {
        let size = 64 << 20;
        let packets = over_a_socket(true, size, 0).await;
        let most = size as u64 / (256 * 1024);
        assert!(packets <= most, "{packets} packets for 64 MiB");
    }

    #[tokio::test]
    async fn a_program_that_does_not_read_holds_the_server_back() {
        let (outbound, mut server) = tokio::io::duplex(64 * 1024);
        let mut outbound: BoxedTransportStream = Box::new(outbound);
        let (mut program, mut here, _, _tunnels) = connection(true).await;
        let relay = tokio::spawn(async move {
            let timeouts = RelayTimeouts::uniform(Duration::from_secs(20));
            let traffic = ConnectionTraffic::default();
            copy_bidirectional_with_tunnel(
                &mut here,
                &mut outbound,
                &timeouts,
                128 * 1024,
                &traffic,
            )
            .await
        });
        let data = pattern(8 << 20);
        let mut sent = 0;
        while let Ok(more) =
            tokio::time::timeout(Duration::from_millis(200), server.write(&data[sent..])).await
        {
            sent += more.unwrap();
        }
        // Two windows, what the stream itself holds, and one read.
        assert!(
            sent <= 2 * 512 * 1024 + 64 * 1024 + 128 * 1024,
            "{sent} bytes were taken"
        );
        let mut came = vec![0; sent];
        program.read_exact(&mut came).await.unwrap();
        assert!(came == data[..sent]);
        drop((program, server));
        let _ = relay.await.unwrap();
    }

    /// A program says that it sends no more, and reads the answer later.
    #[tokio::test(start_paused = true)]
    async fn an_answer_waits_for_a_program_that_reads_it_late() {
        for size in [400_000, 3 << 20] {
            // It never ends the stream, and sends no more than the answer.
            let (outbound, mut server) = tokio::io::duplex(64 * 1024);
            let mut outbound: BoxedTransportStream = Box::new(outbound);
            let (mut program, mut here, _, _tunnels) = connection(true).await;
            let relay = tokio::spawn(async move {
                let timeouts = RelayTimeouts {
                    conn_idle: Duration::from_secs(300),
                    uplink_only: Duration::from_secs(1),
                    downlink_only: Duration::from_secs(1),
                };
                let traffic = ConnectionTraffic::default();
                copy_bidirectional_with_tunnel(
                    &mut here,
                    &mut outbound,
                    &timeouts,
                    128 * 1024,
                    &traffic,
                )
                .await
            });
            program.shutdown().await.unwrap();
            let answer = pattern(size);
            let data = answer.clone();
            let serving = tokio::spawn(async move {
                server.read_to_end(&mut Vec::new()).await.unwrap();
                server.write_all(&data).await.unwrap();
                server
            });
            let mut came = vec![0; size];
            for part in came.chunks_mut(size / 4) {
                tokio::time::sleep(Duration::from_secs(45)).await;
                program.read_exact(part).await.unwrap();
            }
            assert!(came == answer);
            // Once it waits for the server again, that has a second.
            let _server = serving.await.unwrap();
            let waited = tokio::time::Instant::now();
            assert!(relay.await.unwrap().is_err());
            assert!(waited.elapsed() < Duration::from_secs(5));
        }
    }

    #[tokio::test]
    async fn a_program_that_is_gone_ends_the_relay() {
        let (outbound, mut server) = tokio::io::duplex(64 * 1024);
        let mut outbound: BoxedTransportStream = Box::new(outbound);
        let (program, mut here, _, _tunnels) = connection(false).await;
        let relay = tokio::spawn(async move {
            let timeouts = RelayTimeouts::uniform(Duration::from_secs(20));
            let traffic = ConnectionTraffic::default();
            copy_bidirectional_with_tunnel(
                &mut here,
                &mut outbound,
                &timeouts,
                128 * 1024,
                &traffic,
            )
            .await
        });
        server.write_all(&[1; 5000]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        // It has not read what came, so its end is a reset.
        drop(program);
        let ended = tokio::time::timeout(Duration::from_secs(5), relay).await;
        assert!(ended.expect("at once").unwrap().is_err());
    }
}
