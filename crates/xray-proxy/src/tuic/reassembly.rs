//! Fragmented packets being put together, for every association of one
//! connection.

use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::{Address, Packet, MAX_PAYLOAD};

/// A packet's fragments are counted in a byte.
pub const MAX_FRAGMENTS: usize = 255;

/// A whole packet's address, owned.
#[derive(Clone, PartialEq, Eq)]
pub enum OwnedAddress {
    Domain(String, u16),
    Ip(SocketAddr),
}

impl OwnedAddress {
    fn new(address: &Address<'_>) -> Option<Self> {
        match *address {
            Address::None => None,
            Address::Domain(domain, port) => Some(Self::Domain(domain.to_owned(), port)),
            Address::Ip(socket) => Some(Self::Ip(socket)),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Reassembled {
    pub association: u16,
    pub address: OwnedAddress,
    pub payload: Vec<u8>,
}

impl fmt::Debug for Reassembled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reassembled")
            .field("association", &self.association)
            .field("payload_length", &self.payload.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReassemblyError {
    #[error("TUIC packet without an address")]
    Address,
    #[error("inconsistent TUIC fragments")]
    Conflict,
    #[error("TUIC reassembly budget exceeded")]
    Budget,
}

/// What unfinished packets may hold. Over a limit the oldest one goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReassemblyLimits {
    /// The longest whole packet.
    pub payload: usize,
    pub packets_per_association: usize,
    pub bytes_per_association: usize,
    pub packets: usize,
    pub bytes: usize,
    pub timeout: Duration,
}

impl Default for ReassemblyLimits {
    fn default() -> Self {
        Self {
            payload: MAX_PAYLOAD,
            packets_per_association: 4,
            bytes_per_association: 128 * 1024,
            packets: 64,
            bytes: 1024 * 1024,
            timeout: Duration::from_secs(5),
        }
    }
}

struct Partial {
    association: u16,
    packet_id: u16,
    first_seen: Instant,
    address: Option<OwnedAddress>,
    fragments: Vec<Option<Vec<u8>>>,
    received: usize,
    size: usize,
}

/// Unfinished packets, oldest first.
pub struct Reassembler {
    limits: ReassemblyLimits,
    partial: Vec<Partial>,
    size: usize,
}

impl Reassembler {
    pub fn new(limits: ReassemblyLimits) -> Self {
        Self {
            limits,
            partial: Vec::new(),
            size: 0,
        }
    }

    /// The payload bytes of unfinished packets.
    pub fn buffered_bytes(&self) -> usize {
        self.size
    }

    pub fn buffered_packets(&self) -> usize {
        self.partial.len()
    }

    pub fn expire(&mut self, now: Instant) {
        let timeout = self.limits.timeout;
        let size = &mut self.size;
        self.partial.retain(|partial| {
            let live = now.saturating_duration_since(partial.first_seen) < timeout;
            if !live {
                *size -= partial.size;
            }
            live
        });
        if self.partial.is_empty() {
            // An idle connection holds nothing.
            self.partial = Vec::new();
        }
    }

    pub fn remove_association(&mut self, association: u16) {
        let size = &mut self.size;
        self.partial.retain(|partial| {
            let keep = partial.association != association;
            if !keep {
                *size -= partial.size;
            }
            keep
        });
    }

    fn remove(&mut self, at: usize) -> Partial {
        let partial = self.partial.remove(at);
        self.size -= partial.size;
        partial
    }

    /// Takes one `Packet` command, and returns the packet it completes.
    pub fn feed(
        &mut self,
        packet: &Packet<'_>,
        now: Instant,
    ) -> Result<Option<Reassembled>, ReassemblyError> {
        self.expire(now);
        if packet.payload.len() > self.limits.payload {
            return Err(ReassemblyError::Budget);
        }
        if packet.fragment_total == 1 {
            // Passes by the unfinished packets without disturbing them.
            return Ok(Some(Reassembled {
                association: packet.association,
                address: OwnedAddress::new(&packet.address).ok_or(ReassemblyError::Address)?,
                payload: packet.payload.to_vec(),
            }));
        }
        if packet.fragment_id >= packet.fragment_total {
            return Err(ReassemblyError::Conflict);
        }
        let address = if packet.fragment_id == 0 {
            Some(OwnedAddress::new(&packet.address).ok_or(ReassemblyError::Address)?)
        } else {
            None
        };
        let total = usize::from(packet.fragment_total);
        let mut at = self.partial.iter().position(|partial| {
            partial.association == packet.association && partial.packet_id == packet.packet_id
        });
        // A packet id comes round again with another packet behind it.
        if let Some(index) = at.filter(|&index| self.partial[index].fragments.len() != total) {
            self.remove(index);
            at = None;
        }
        let at = match at {
            Some(at) => at,
            None => {
                self.make_room(packet.association);
                self.partial.push(Partial {
                    association: packet.association,
                    packet_id: packet.packet_id,
                    first_seen: now,
                    address: None,
                    fragments: vec![None; total],
                    received: 0,
                    size: 0,
                });
                self.partial.len() - 1
            }
        };
        let id = usize::from(packet.fragment_id);
        if let Some(existing) = &self.partial[at].fragments[id] {
            if existing.as_slice() == packet.payload {
                return Ok(None);
            }
            self.remove(at);
            return Err(ReassemblyError::Conflict);
        }
        if self.partial[at].size + packet.payload.len() > self.limits.payload {
            self.remove(at);
            return Err(ReassemblyError::Budget);
        }
        let at = self.fit(at, packet.payload.len())?;
        let partial = &mut self.partial[at];
        if address.is_some() {
            partial.address = address;
        }
        partial.fragments[id] = Some(packet.payload.to_vec());
        partial.size += packet.payload.len();
        partial.received += 1;
        self.size += packet.payload.len();
        if partial.received != total {
            return Ok(None);
        }
        let partial = self.remove(at);
        let mut payload = Vec::with_capacity(partial.size);
        for fragment in partial.fragments.into_iter().flatten() {
            payload.extend_from_slice(&fragment);
        }
        Ok(Some(Reassembled {
            association: partial.association,
            address: partial.address.ok_or(ReassemblyError::Address)?,
            payload,
        }))
    }

    /// Before a new unfinished packet: its association's oldest goes when
    /// that has its share, and the oldest of all when the table is full.
    fn make_room(&mut self, association: u16) {
        let of_association = |partial: &Partial| partial.association == association;
        if self.partial.iter().filter(|p| of_association(p)).count()
            >= self.limits.packets_per_association.max(1)
        {
            if let Some(oldest) = self.partial.iter().position(of_association) {
                self.remove(oldest);
            }
        }
        if self.partial.len() >= self.limits.packets.max(1) {
            self.remove(0);
        }
    }

    /// Drops older packets until `bytes` more fit beside the one at `at`,
    /// and returns where that one is then.
    fn fit(&mut self, mut at: usize, bytes: usize) -> Result<usize, ReassemblyError> {
        let association = self.partial[at].association;
        loop {
            let own: usize = self
                .partial
                .iter()
                .filter(|p| p.association == association)
                .map(|p| p.size)
                .sum();
            let over_own = own + bytes > self.limits.bytes_per_association;
            if !over_own && self.size + bytes <= self.limits.bytes {
                return Ok(at);
            }
            let victim = self.partial.iter().enumerate().position(|(index, p)| {
                index != at && p.size > 0 && (!over_own || p.association == association)
            });
            let Some(victim) = victim else {
                self.remove(at);
                return Err(ReassemblyError::Budget);
            };
            self.remove(victim);
            if victim < at {
                at -= 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address() -> Address<'static> {
        Address::Ip("192.0.2.1:53".parse().unwrap())
    }

    fn fragment<'a>(
        association: u16,
        packet_id: u16,
        id: u8,
        total: u8,
        payload: &'a [u8],
    ) -> Packet<'a> {
        Packet {
            association,
            packet_id,
            fragment_total: total,
            fragment_id: id,
            address: if id == 0 { address() } else { Address::None },
            payload,
        }
    }

    fn payload(done: Option<Reassembled>) -> Vec<u8> {
        done.expect("a whole packet").payload
    }

    #[test]
    fn fragments_in_any_order_make_the_packet_with_the_first_ones_address() {
        let mut reassembler = Reassembler::new(ReassemblyLimits::default());
        let now = Instant::now();
        assert_eq!(
            reassembler.feed(&fragment(1, 5, 2, 3, b"ef"), now),
            Ok(None)
        );
        assert_eq!(
            reassembler.feed(&fragment(1, 5, 0, 3, b"ab"), now),
            Ok(None)
        );
        // A repeat neither counts twice nor spoils it.
        assert_eq!(
            reassembler.feed(&fragment(1, 5, 0, 3, b"ab"), now),
            Ok(None)
        );
        // Another association's same packet id is another packet.
        assert_eq!(
            reassembler.feed(&fragment(2, 5, 0, 2, b"zz"), now),
            Ok(None)
        );
        let done = reassembler
            .feed(&fragment(1, 5, 1, 3, b"cd"), now)
            .unwrap()
            .expect("three of three");
        assert_eq!(done.payload, b"abcdef");
        assert_eq!(done.association, 1);
        assert!(done.address == OwnedAddress::Ip("192.0.2.1:53".parse().unwrap()));
        assert_eq!(reassembler.buffered_bytes(), 2);
        assert_eq!(
            payload(reassembler.feed(&fragment(2, 5, 1, 2, b"yy"), now).unwrap()),
            b"zzyy"
        );
        assert_eq!(reassembler.buffered_bytes(), 0);
        assert_eq!(reassembler.buffered_packets(), 0);
    }

    #[test]
    fn a_whole_packet_passes_between_fragments() {
        let mut reassembler = Reassembler::new(ReassemblyLimits::default());
        let now = Instant::now();
        assert_eq!(reassembler.feed(&fragment(1, 1, 0, 2, b"a"), now), Ok(None));
        assert_eq!(
            payload(
                reassembler
                    .feed(&fragment(1, 2, 0, 1, b"whole"), now)
                    .unwrap()
            ),
            b"whole"
        );
        assert_eq!(
            payload(reassembler.feed(&fragment(1, 1, 1, 2, b"b"), now).unwrap()),
            b"ab"
        );
        let unaddressed = Packet {
            address: Address::None,
            ..fragment(1, 3, 0, 1, b"x")
        };
        assert_eq!(
            reassembler.feed(&unaddressed, now),
            Err(ReassemblyError::Address)
        );
    }

    #[test]
    fn conflicting_fragments_drop_the_packet() {
        let mut reassembler = Reassembler::new(ReassemblyLimits::default());
        let now = Instant::now();
        assert_eq!(reassembler.feed(&fragment(1, 1, 0, 2, b"a"), now), Ok(None));
        assert_eq!(
            reassembler.feed(&fragment(1, 1, 0, 2, b"A"), now),
            Err(ReassemblyError::Conflict)
        );
        assert_eq!(
            (reassembler.buffered_packets(), reassembler.buffered_bytes()),
            (0, 0)
        );
        // A packet id reused with another fragment count starts over.
        assert_eq!(reassembler.feed(&fragment(1, 1, 0, 3, b"a"), now), Ok(None));
        assert_eq!(reassembler.feed(&fragment(1, 1, 0, 2, b"b"), now), Ok(None));
        assert_eq!(
            payload(reassembler.feed(&fragment(1, 1, 1, 2, b"c"), now).unwrap()),
            b"bc"
        );
    }

    #[test]
    fn unfinished_packets_age_out() {
        let mut reassembler = Reassembler::new(ReassemblyLimits::default());
        let start = Instant::now();
        assert_eq!(
            reassembler.feed(&fragment(1, 1, 0, 2, b"a"), start),
            Ok(None)
        );
        reassembler.expire(start + Duration::from_millis(4999));
        assert_eq!(reassembler.buffered_packets(), 1);
        reassembler.expire(start + Duration::from_secs(5));
        assert_eq!(
            (reassembler.buffered_packets(), reassembler.buffered_bytes()),
            (0, 0)
        );
        // Its other half starts a new one, which never completes.
        assert_eq!(
            reassembler.feed(&fragment(1, 1, 1, 2, b"b"), start + Duration::from_secs(6)),
            Ok(None)
        );
    }

    #[test]
    fn each_association_and_the_connection_keep_their_bounds() {
        let limits = ReassemblyLimits {
            payload: 8,
            packets_per_association: 2,
            bytes_per_association: 10,
            packets: 4,
            bytes: 14,
            timeout: Duration::from_secs(5),
        };
        let mut reassembler = Reassembler::new(limits);
        let now = Instant::now();
        // The third packet of an association drops its oldest.
        for packet_id in 0..3 {
            assert_eq!(
                reassembler.feed(&fragment(1, packet_id, 0, 2, b"ab"), now),
                Ok(None)
            );
        }
        assert_eq!(reassembler.buffered_packets(), 2);
        assert_eq!(
            reassembler.feed(&fragment(1, 0, 1, 2, b"cd"), now),
            Ok(None),
            "packet 0 was dropped, so this is a new one"
        );
        reassembler.remove_association(1);
        assert_eq!(
            (reassembler.buffered_packets(), reassembler.buffered_bytes()),
            (0, 0)
        );

        // Bytes of one association: the older packet makes room.
        assert_eq!(
            reassembler.feed(&fragment(1, 1, 0, 2, b"123456"), now),
            Ok(None)
        );
        assert_eq!(
            reassembler.feed(&fragment(1, 2, 0, 2, b"123456"), now),
            Ok(None)
        );
        assert_eq!(
            (reassembler.buffered_packets(), reassembler.buffered_bytes()),
            (1, 6)
        );
        // Bytes of all: another association's oldest goes.
        assert_eq!(
            reassembler.feed(&fragment(2, 1, 0, 2, b"123456"), now),
            Ok(None)
        );
        assert_eq!(
            reassembler.feed(&fragment(3, 1, 0, 2, b"123456"), now),
            Ok(None)
        );
        assert_eq!(reassembler.buffered_bytes(), 12);
        // The table of all holds four.
        for association in 10..20 {
            assert_eq!(
                reassembler.feed(&fragment(association, 1, 0, 2, b""), now),
                Ok(None)
            );
        }
        assert_eq!(reassembler.buffered_packets(), 4);

        // One packet past the longest payload, whole or in pieces.
        assert_eq!(
            reassembler.feed(&fragment(4, 1, 0, 1, b"123456789"), now),
            Err(ReassemblyError::Budget)
        );
        assert_eq!(
            reassembler.feed(&fragment(4, 2, 0, 2, b"12345"), now),
            Ok(None)
        );
        assert_eq!(
            reassembler.feed(&fragment(4, 2, 1, 2, b"1234"), now),
            Err(ReassemblyError::Budget)
        );
    }

    #[test]
    fn hostile_streams_of_fragments_stay_bounded() {
        let limits = ReassemblyLimits::default();
        let mut reassembler = Reassembler::new(limits);
        let now = Instant::now();
        let chunk = vec![7; 1200];
        for round in 0..20_000_u32 {
            let association = (round % 500) as u16;
            let id = (round % 254) as u8;
            let _ = reassembler.feed(
                &fragment(association, (round / 3) as u16, id, 255, &chunk),
                now,
            );
            assert!(reassembler.buffered_bytes() <= limits.bytes);
            assert!(reassembler.buffered_packets() <= limits.packets);
        }
    }
}
