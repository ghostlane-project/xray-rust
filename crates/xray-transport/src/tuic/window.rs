//! Receive windows that grow with the distance, as quic-go's do.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use quinn::{Connection, VarInt};

use crate::stream::H3QuicConfig;
use crate::MemoryClass;

/// How much a stream reads before its windows are looked at.
pub(super) const SAMPLE: u64 = 64 * 1024;

/// What the windows of a stream and of a connection grow to where the
/// configuration does not say: quic-go's and Chrome's bounds, and on a
/// constrained host as much as 300 Mbit/s take at 100 ms.
const LARGEST: (u64, u64) = (6 << 20, 15 << 20);
const CONSTRAINED_LARGEST: (u64, u64) = (4 << 20, 8 << 20);

/// What was read since a window was looked at.
pub(super) struct Epoch {
    bytes: u64,
    since: Instant,
}

impl Epoch {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            bytes: 0,
            since: now,
        }
    }

    /// Whether `window` holds its sender back: more than half of it is read
    /// sooner than it crosses the line there and back twice.
    fn outgrows(
        &mut self,
        bytes: u64,
        window: u64,
        now: Instant,
        rtt: impl Fn() -> Duration,
    ) -> bool {
        self.bytes += bytes;
        if self.bytes <= window / 2 {
            return false;
        }
        let windows = self.bytes as f64 / window as f64;
        let soon = now.saturating_duration_since(self.since) < rtt().mul_f64(4.0 * windows);
        *self = Self::new(now);
        soon
    }
}

/// The windows a connection offers, which start as the handshake gave them.
/// One that stays at 2 MiB lets a stream have 170 of the 300 Mbit/s of a line
/// that is 40 ms there and back and loses one packet of two hundred: what came
/// behind a lost packet is in the window until that one is there.
struct Offered {
    stream: u64,
    connection: u64,
    read: Epoch,
}

pub(super) struct ReceiveWindows {
    largest_stream: u64,
    largest_connection: u64,
    offered: Mutex<Offered>,
    grown: AtomicBool,
}

impl ReceiveWindows {
    pub(super) fn new(quic: &H3QuicConfig, class: MemoryClass, now: Instant) -> Self {
        let (stream, connection) = (
            quic.initial_stream_receive_window,
            quic.initial_connection_receive_window,
        );
        let largest = match class {
            MemoryClass::Standard => LARGEST,
            MemoryClass::Constrained => CONSTRAINED_LARGEST,
        };
        let largest_stream = quic.max_stream_receive_window.unwrap_or(largest.0);
        let largest_connection = quic.max_connection_receive_window.unwrap_or(largest.1);
        Self {
            largest_stream: largest_stream.max(stream),
            largest_connection: largest_connection.max(connection),
            offered: Mutex::new(Offered {
                stream,
                connection,
                read: Epoch::new(now),
            }),
            grown: AtomicBool::new(largest_stream <= stream && largest_connection <= connection),
        }
    }

    /// Takes what a stream read, [`SAMPLE`] bytes or more, and offers larger
    /// windows where one holds the server back.
    pub(super) fn read(&self, stream: &mut Epoch, bytes: u64, connection: &Connection) {
        if self.grown.load(Ordering::Relaxed) {
            return;
        }
        let (stream, whole) = self.grow(stream, bytes, Instant::now(), || connection.rtt());
        if let Some(window) = whole {
            connection.set_receive_window(varint(window));
        }
        if let Some(window) = stream {
            connection.set_stream_receive_window(varint(window));
        }
    }

    /// The larger windows of a stream and of the connection, if there are to
    /// be any.
    fn grow(
        &self,
        stream: &mut Epoch,
        bytes: u64,
        now: Instant,
        rtt: impl Fn() -> Duration,
    ) -> (Option<u64>, Option<u64>) {
        let mut offered = self.offered.lock().unwrap_or_else(PoisonError::into_inner);
        let (window, whole) = (offered.stream, offered.connection);
        if window < self.largest_stream && stream.outgrows(bytes, window, now, &rtt) {
            offered.stream = (window * 2).min(self.largest_stream);
            // One stream alone does not fill the connection's.
            offered.connection = whole.max(offered.stream / 2 * 3);
        }
        if whole < self.largest_connection && offered.read.outgrows(bytes, whole, now, &rtt) {
            offered.connection = offered.connection.max(whole * 2);
        }
        offered.connection = offered.connection.min(self.largest_connection);
        if offered.stream == self.largest_stream && offered.connection == self.largest_connection {
            self.grown.store(true, Ordering::Relaxed);
        }
        (
            (offered.stream > window).then_some(offered.stream),
            (offered.connection > whole).then_some(offered.connection),
        )
    }
}

fn varint(window: u64) -> VarInt {
    VarInt::from_u64(window).unwrap_or(VarInt::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const RTT: Duration = Duration::from_millis(40);

    fn windows(class: MemoryClass, now: Instant) -> ReceiveWindows {
        let quic = H3QuicConfig {
            initial_stream_receive_window: 2 * MIB,
            initial_connection_receive_window: 3 * MIB,
            ..H3QuicConfig::default()
        };
        ReceiveWindows::new(&quic, class, now)
    }

    /// Reads `bytes` at `per_second`, and says what was offered on the way.
    fn read(
        windows: &ReceiveWindows,
        now: &mut Instant,
        bytes: u64,
        per_second: u64,
    ) -> Vec<(Option<u64>, Option<u64>)> {
        let mut stream = Epoch::new(*now);
        let mut offers = Vec::new();
        for _ in 0..bytes / SAMPLE {
            *now += Duration::from_secs_f64(SAMPLE as f64 / per_second as f64);
            let offer = windows.grow(&mut stream, SAMPLE, *now, || RTT);
            if offer != (None, None) {
                offers.push(offer);
            }
        }
        offers
    }

    #[test]
    fn a_window_grows_while_it_holds_the_server_back() {
        let mut now = Instant::now();
        let windows = windows(MemoryClass::Standard, now);
        // 30 MB/s at 40 ms: half of 2 MiB is there in less than 80 ms.
        let offers = read(&windows, &mut now, 64 * MIB, 30_000_000);
        assert_eq!(
            offers.first(),
            Some(&(Some(4 * MIB), Some(6 * MIB))),
            "{offers:?}"
        );
        assert!(offers.iter().any(|offer| offer.0 == Some(6 * MIB)));
        // And then it is enough: a window is taken in no less than twice the
        // way there and back.
        let offered = windows.offered.lock().unwrap();
        assert_eq!(offered.stream, 6 * MIB);
        assert!(offered.connection < 15 * MIB, "{}", offered.connection);
    }

    #[test]
    fn a_window_that_is_enough_stays() {
        let mut now = Instant::now();
        let windows = windows(MemoryClass::Standard, now);
        assert!(read(&windows, &mut now, 64 * MIB, 5_000_000).is_empty());
    }

    #[test]
    fn many_streams_grow_what_they_share() {
        let now = Instant::now();
        let windows = windows(MemoryClass::Standard, now);
        let mut streams: Vec<_> = (0..16).map(|_| Epoch::new(now)).collect();
        let (mut at, mut largest) = (now, 0);
        for _ in 0..40 {
            for stream in &mut streams {
                at += Duration::from_millis(1);
                let (one, all) = windows.grow(stream, SAMPLE, at, || RTT);
                assert_eq!(one, None, "no stream of them fills its own");
                largest = largest.max(all.unwrap_or(0));
            }
        }
        assert_eq!(largest, 12 * MIB);
    }

    #[test]
    fn a_small_host_and_a_configuration_bound_them() {
        let mut now = Instant::now();
        let small = windows(MemoryClass::Constrained, now);
        read(&small, &mut now, 256 * MIB, 400_000_000);
        let offered = small.offered.lock().unwrap();
        assert_eq!((offered.stream, offered.connection), (4 * MIB, 8 * MIB));
        assert!(small.grown.load(Ordering::Relaxed));

        let fixed = H3QuicConfig {
            max_stream_receive_window: Some(H3QuicConfig::default().initial_stream_receive_window),
            max_connection_receive_window: Some(
                H3QuicConfig::default().initial_connection_receive_window,
            ),
            ..H3QuicConfig::default()
        };
        let fixed = ReceiveWindows::new(&fixed, MemoryClass::Standard, now);
        assert!(fixed.grown.load(Ordering::Relaxed));
        assert!(read(&fixed, &mut now, 64 * MIB, 400_000_000).is_empty());
    }
}
