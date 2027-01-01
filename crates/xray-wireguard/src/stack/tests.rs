//! The stack against peers of other hands: smoltcp's TCP across a line that
//! delays, loses, doubles and turns around ([`line`]), one that says exactly
//! what a test has it say ([`peer`]), thousands at once ([`many`]), and the
//! bytes of the packets ([`wire`]).

mod line;
mod many;
mod peer;
mod wire;

use super::memory::Memory;
use super::packet::{self, Content, Ends, Header, Packet, Written, ACK, SYN, TCP_HEADER};
use super::tcp::{Common, Nearby, Outlet};
use crate::FlowLimits;
use ghostlane_atomic64::AtomicU64;
use std::sync::atomic::AtomicBool;

const MIB: usize = 1024 * 1024;

const WINDOWS: Nearby = Nearby {
    least: 32 * 1024,
    beside_small: 4 * 1024,
};

/// What the connections of a stack with these limits share.
fn common(limits: FlowLimits, mtu: usize) -> Common {
    Common {
        mtu,
        window: limits.window() as u64,
        memory: Memory::new(limits.memory()),
        behind: AtomicBool::new(false),
        nearby: AtomicBool::new(false),
        windows: WINDOWS,
        small_until: AtomicU64::new(0),
    }
}

/// Keeps what is sent.
struct Kept {
    room: usize,
    packets: Vec<Vec<u8>>,
}

impl Kept {
    fn new() -> Self {
        Self {
            room: 1 << 20,
            packets: Vec::new(),
        }
    }
}

impl Outlet for Kept {
    fn room(&self) -> usize {
        self.room
    }

    fn packet(&mut self, size: usize, write: impl FnOnce(&mut [u8])) {
        self.room -= 1;
        let mut bytes = vec![0xaa; size];
        write(&mut bytes);
        self.packets.push(bytes);
    }
}

/// Numbers that look random and are the same every time.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }

    /// True once in `times`.
    fn once_in(&mut self, times: u64) -> bool {
        self.next().is_multiple_of(times)
    }
}

/// The bytes of a stream: any of them out of place is seen.
#[derive(Clone, Copy)]
struct Stream(&'static [u8]);

impl Stream {
    /// A prime, so that no block of memory has the same bytes as the next.
    const PERIOD: usize = 65_521;

    fn new() -> Self {
        static BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        Self(BYTES.get_or_init(|| {
            let mut numbers = Numbers(0x57ea);
            (0..Self::PERIOD).map(|_| numbers.next() as u8).collect()
        }))
    }

    /// The bytes from `place` on, up to `most` of them.
    fn at(&self, place: u64, most: usize) -> &[u8] {
        let start = (place % Self::PERIOD as u64) as usize;
        &self.0[start..Self::PERIOD.min(start + most)]
    }

    /// Checks that `bytes` are those from `place` on.
    fn check(&self, mut place: u64, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let expected = self.at(place, bytes.len());
            let (these, rest) = bytes.split_at(expected.len());
            assert!(these == expected, "wrong bytes after byte {place}");
            place += these.len() as u64;
            bytes = rest;
        }
    }
}

/// Makes the first segment `greeting` of a connection the answer to `other`,
/// that of its other end: so two ends that both open it come to one.
fn answer(greeting: &[u8], other: &[u8]) -> Vec<u8> {
    let packet = packet::read(greeting).unwrap();
    let first = segment(&packet).unwrap();
    let other = packet::read(other).unwrap();
    let other = segment(&other).unwrap();
    let (clock, _) = first.options.clocks.unwrap();
    let (echo, _) = other.options.clocks.unwrap();
    let mut options = vec![2, 4];
    options.extend(first.options.largest.unwrap().to_be_bytes());
    options.extend([4, 2, 8, 10]);
    options.extend(clock.to_be_bytes());
    options.extend(echo.to_be_bytes());
    options.extend([1, 3, 3, first.options.shift.unwrap()]);
    let header = Header {
        sequence: first.sequence,
        acknowledged: other.sequence.wrapping_add(1),
        flags: SYN | ACK,
        window: first.window,
    };
    // As the one that sent it has its ends.
    let ends = Ends::new(packet.remote, packet.local);
    let mut bytes = vec![0; ends.network_header() + TCP_HEADER + options.len()];
    ends.write_segment(&mut bytes, header, &Written::raw(&options), |_| {});
    bytes
}

fn segment<'a>(packet: &'a Packet<'a>) -> Option<&'a packet::Segment<'a>> {
    match &packet.content {
        Content::Segment(segment) => Some(segment),
        _ => None,
    }
}
