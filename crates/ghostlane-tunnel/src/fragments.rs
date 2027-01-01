//! Packets that come, and leave, in fragments.
//!
//! After `proxy/tun/packet.go` of Xray-core v26.12.22 (MPL-2.0).

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use bytes::BytesMut;

use crate::packet::{finish, Fragment, Packet, FRAGMENT_HEADER, IPV4_HEADER, IPV6_HEADER};

/// How many packets wait for the rest of their fragments, and how long.
const MOST: usize = 64;
pub(crate) const WAIT: Duration = Duration::from_secs(30);

/// What the fragments of a packet have in common.
type Key = (IpAddr, IpAddr, u8, u32);

/// Puts the packets that come in fragments together.
pub(crate) struct Reassembly {
    packets: HashMap<Key, Parts>,
    /// How many bytes these take, and may take at most.
    bytes: usize,
    most: usize,
}

/// A packet of which not every fragment has come yet.
struct Parts {
    data: BytesMut,
    /// What of `data` has come, in order and apart.
    have: Vec<(usize, usize)>,
    /// How long it is, known from the last fragment.
    size: Option<usize>,
    since: Duration,
}

impl Reassembly {
    pub(crate) fn new(most: usize) -> Self {
        Self {
            packets: HashMap::new(),
            bytes: 0,
            most,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        let bytes = self.packets.values().map(|parts| parts.data.len()).sum();
        assert_eq!(bytes, self.bytes);
        bytes
    }

    /// Lets go of what is left of the packets whose other fragments were
    /// lost. Answers whether others still wait.
    pub(crate) fn expire(&mut self, now: Duration) -> bool {
        let bytes = &mut self.bytes;
        self.packets.retain(|_, parts| {
            let waits = now.saturating_sub(parts.since) <= WAIT;
            if !waits {
                *bytes -= parts.data.len();
            }
            waits
        });
        !self.is_empty()
    }

    fn remove(&mut self, key: &Key) -> Option<BytesMut> {
        let parts = self.packets.remove(key)?;
        self.bytes -= parts.data.len();
        Some(parts.data)
    }

    /// Takes a fragment, and answers what the packet carries with the last
    /// one that was missing. A packet whose fragments do not fit each other is
    /// given up.
    pub(crate) fn add(
        &mut self,
        packet: &Packet,
        fragment: Fragment,
        bytes: &[u8],
        now: Duration,
    ) -> Option<BytesMut> {
        let (mut start, mut end) = (fragment.offset, fragment.offset + bytes.len());
        let most = usize::from(u16::MAX)
            - if packet.source.is_ipv4() {
                IPV4_HEADER
            } else {
                0
            };
        if bytes.is_empty() || end > most || fragment.more && !bytes.len().is_multiple_of(8) {
            return None;
        }
        let key = (
            packet.source,
            packet.destination,
            packet.protocol,
            fragment.id,
        );
        self.expire(now);
        let known = self.packets.get(&key).map(|parts| parts.data.len());
        let more = end.saturating_sub(known.unwrap_or(0));
        while known.is_none() && self.packets.len() >= MOST || self.bytes + more > self.most {
            // The one that is waited for the longest makes room.
            let others = self.packets.iter().filter(|(one, _)| **one != key);
            let longest = others.min_by_key(|(_, parts)| parts.since);
            let Some(longest) = longest.map(|(key, _)| *key) else {
                break;
            };
            self.remove(&longest);
        }
        let parts = self.packets.entry(key).or_insert_with(|| Parts {
            data: BytesMut::new(),
            have: Vec::new(),
            size: None,
            since: now,
        });
        if parts
            .have
            .iter()
            .any(|&(from, to)| start >= from && end <= to)
        {
            return None; // Came already.
        }
        // Fragments of one packet do not overlap, nor lie past its end.
        let odd = parts
            .have
            .iter()
            .any(|&(from, to)| start < to && from < end)
            || parts.size.is_some_and(|size| end > size)
            || !fragment.more && parts.data.len() > end;
        if odd {
            self.remove(&key);
            return None;
        }
        if !fragment.more {
            parts.size = Some(end);
        }
        if parts.data.len() < end {
            self.bytes += end - parts.data.len();
            parts.data.resize(end, 0);
        }
        parts.data[start..end].copy_from_slice(bytes);
        let first = parts.have.partition_point(|&(_, to)| to < start);
        let mut last = first;
        while let Some(&(from, to)) = parts.have.get(last).filter(|(from, _)| *from <= end) {
            (start, end) = (start.min(from), end.max(to));
            last += 1;
        }
        parts.have.splice(first..last, [(start, end)]);
        if parts.size.is_none_or(|size| parts.have[0] != (0, size)) {
            return None;
        }
        self.remove(&key)
    }
}

/// Hands the packet with the IP header `ip`, then `first` and `payload`, to
/// `write` in fragments of at most `mtu` bytes. `id` is its number.
pub(crate) fn split(
    ip: &[u8],
    first: &[u8],
    payload: &[u8],
    id: u32,
    mtu: usize,
    mut write: impl FnMut(&[u8], &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let v6 = ip.len() == IPV6_HEADER;
    let mut head = [0; IPV6_HEADER + FRAGMENT_HEADER + 8];
    head[..ip.len()].copy_from_slice(ip);
    let mut size = ip.len();
    if v6 {
        // The number goes into a header of its own. That of IPv4 has it.
        head[6] = 44;
        head[size] = ip[6];
        head[size + 4..size + 8].copy_from_slice(&id.to_be_bytes());
        size += FRAGMENT_HEADER;
    }
    // Every fragment but the last is a number of eight bytes.
    let room = mtu.saturating_sub(size) & !7;
    let total = first.len() + payload.len();
    if room < 8 || first.len() > 8 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut offset = 0;
    while offset < total {
        let part = room.min(total - offset);
        let more = offset + part < total;
        if v6 {
            let place = offset as u16 | u16::from(more);
            head[ip.len() + 2..ip.len() + 4].copy_from_slice(&place.to_be_bytes());
        } else {
            let place = (offset / 8) as u16 | if more { 0x2000 } else { 0 };
            head[6..8].copy_from_slice(&place.to_be_bytes());
        }
        finish(&mut head[..ip.len()], size - ip.len() + part);
        let mut headers = size;
        if offset == 0 {
            head[size..size + first.len()].copy_from_slice(first);
            headers += first.len();
        }
        let from = offset.saturating_sub(first.len());
        let to = (offset + part).saturating_sub(first.len());
        write(&head[..headers], &payload[from..to])?;
        offset += part;
    }
    Ok(())
}
