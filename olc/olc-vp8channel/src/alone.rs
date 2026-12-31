// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! RTP packets that are read alone (`vp8channel/alone.go`).
//!
//! A frame goes out in some fifty RTP packets, and to its receiver it was all
//! of them or nothing: with one packet in a hundred lost, four frames in ten
//! were broken, and with three in a hundred four in five. But what a frame
//! carries are whole KCP packets, each with a checksum of its own, and none of
//! them needs the others. So a batch is cut between its entries, and every RTP
//! packet after the first opens with the frame's address, which the first has
//! in the epoch header: each can be read whatever became of the rest, and a
//! lost one costs the KCP packet that was in it.
//!
//! A receiver that knows only whole frames notices nothing. The packets put
//! together are the same batch with the address in it once per cut: an entry
//! too short for a KCP segment, and no datagram either, which KCP and the
//! datagram lane pass over.

use std::ops::Range;

use olc_kcp::link;

use crate::wire::{
    BATCH_LEN_LEN, DATAGRAM_BATCH_MAGIC, DATAGRAM_MAGIC, EPOCH_HDR_LEN, KCP_BATCH_MAGIC, TOKEN_OFF,
    VP8_KEEPALIVE, WIRE_CRC_LEN,
};

/// `addressLen`: token, src and dst with their CRC, as the epoch header has
/// them.
pub const ADDRESS_LEN: usize = EPOCH_HDR_LEN - TOKEN_OFF;
/// `addressEntryLen`: the address as an entry of a batch: its length in front
/// and, behind it, the CRC-32C that ends every packet of KCP's.
pub const ADDRESS_ENTRY_LEN: usize = BATCH_LEN_LEN + ADDRESS_LEN + WIRE_CRC_LEN;

/// `appendAddressEntry`.
pub(crate) fn append_address_entry(dst: &mut Vec<u8>, address: &[u8]) {
    #[allow(clippy::cast_possible_truncation)]
    let len = (ADDRESS_LEN + WIRE_CRC_LEN) as u16;
    dst.extend_from_slice(&len.to_be_bytes());
    dst.extend_from_slice(address);
    dst.extend_from_slice(&link::crc32c(address).to_be_bytes());
}

/// `batchEntries`: what follows the magic of a batch, of KCP packets or of
/// datagrams.
fn batch_entries(payload: &[u8]) -> Option<&[u8]> {
    payload
        .strip_prefix(&KCP_BATCH_MAGIC)
        .or_else(|| payload.strip_prefix(&DATAGRAM_BATCH_MAGIC))
}

/// `entryLen`: the length of the first entry with the prefix that says it, or
/// `None` where no whole entry is.
fn entry_len(entries: &[u8]) -> Option<usize> {
    let said = entries.first_chunk::<BATCH_LEN_LEN>()?;
    let size = BATCH_LEN_LEN + usize::from(u16::from_be_bytes(*said));
    (size > BATCH_LEN_LEN && size <= entries.len()).then_some(size)
}

/// `shares`: where each RTP packet's share of a sample ends, with `first`
/// bytes of it at most in the first packet and `rest` in the others, and
/// whether they are cut so that each can be read alone. `batch` says where the
/// batch in the sample is; what is behind it goes with its last entry. A
/// sample that is no batch, or has an entry no packet holds, is cut where a
/// packet is full, and is read whole.
pub(crate) fn shares(
    sample: &[u8],
    batch: Range<usize>,
    first: usize,
    rest: usize,
) -> (Vec<usize>, bool) {
    if let Some(ends) = shares_of_batch(sample, batch, first, rest) {
        return (ends, true);
    }
    let mut ends = Vec::with_capacity(sample.len() / rest + 1);
    let mut at = first.min(sample.len());
    while at < sample.len() {
        ends.push(at);
        at = (at + rest).min(sample.len());
    }
    ends.push(at);
    (ends, false)
}

fn shares_of_batch(
    sample: &[u8],
    batch: Range<usize>,
    first: usize,
    rest: usize,
) -> Option<Vec<usize>> {
    let end = batch.end;
    let mut at = end - batch_entries(&sample[batch])?.len();
    let behind = sample.len() - end;
    let first = first.checked_sub(behind)?;
    let rest = rest.checked_sub(behind + ADDRESS_ENTRY_LEN)?;
    if at > first {
        return None; // a keyframe is padded in front of its batch
    }
    let mut ends = Vec::with_capacity(sample.len() / rest.max(1) + 2);
    let (mut start, mut room) = (0, first);
    while at < end {
        let size = entry_len(&sample[at..end])?;
        if at + size - start > room {
            ends.push(at);
            (start, room) = (at, rest);
        }
        if size > room {
            return None;
        }
        at += size;
    }
    ends.push(sample.len());
    Some(ends)
}

/// `readAlone`: the parts of the frame that an RTP packet's share of one is by
/// itself, when it opens with the frame's address, or `None` for a share of a
/// frame that has to be put together.
pub(crate) fn read_alone(share: &[u8]) -> Option<[&[u8]; 4]> {
    if !reads_alone(share) {
        return None;
    }
    let (address, entries) = share.split_at(ADDRESS_ENTRY_LEN);
    let datagrams = entries
        .get(BATCH_LEN_LEN..)
        .is_some_and(|first| first.starts_with(&DATAGRAM_MAGIC));
    let magic = if datagrams {
        &DATAGRAM_BATCH_MAGIC
    } else {
        &KCP_BATCH_MAGIC
    };
    let address = &address[BATCH_LEN_LEN..BATCH_LEN_LEN + ADDRESS_LEN];
    Some([&VP8_KEEPALIVE, address, magic, entries])
}

/// `readsAlone`: whether a share opens with the frame's address and holds whole
/// entries behind it and nothing else. The address alone does not say so: a
/// relay may put frames together and cut them anew, as VK Teams' does, and
/// where one of its cuts falls on one of ours a packet opens with the address
/// and ends inside an entry.
pub(crate) fn reads_alone(share: &[u8]) -> bool {
    opens_with_address(share) && whole_entries(&share[ADDRESS_ENTRY_LEN..])
}

/// `opensWithAddress`.
fn opens_with_address(share: &[u8]) -> bool {
    let Some((said, address)) = share.split_first_chunk::<BATCH_LEN_LEN>() else {
        return false;
    };
    if usize::from(u16::from_be_bytes(*said)) != ADDRESS_LEN + WIRE_CRC_LEN {
        return false;
    }
    let Some(address) = address.first_chunk::<{ ADDRESS_LEN + WIRE_CRC_LEN }>() else {
        return false;
    };
    const FIELDS: usize = ADDRESS_LEN - 4;
    crc32fast::hash(&address[..FIELDS]).to_be_bytes() == address[FIELDS..ADDRESS_LEN]
}

/// `readFirst`: of the first share of a frame, in the transport's layout: the
/// share itself where it holds whole entries and nothing else, and whether the
/// frame has to be put together. With whole entries it is handed on before the
/// rest. A sender that cuts where a packet is full gets there once in a while
/// too, and those entries come again with the frame: KCP drops a segment it
/// has, and a datagram may come twice. A share that ends where the entries
/// begin has none: the first of them found no room in it.
pub(crate) fn read_first(share: Option<&[u8]>) -> (Option<&[u8]>, bool) {
    let entries = share
        .and_then(|share| share.get(EPOCH_HDR_LEN..))
        .and_then(batch_entries);
    match entries {
        Some(entries) if whole_entries(entries) => (share, false),
        Some(entries) => (None, !entries.is_empty()),
        None => (None, true),
    }
}

/// `wholeEntries`: whether `entries` are one or more of a batch's and nothing
/// else.
fn whole_entries(mut entries: &[u8]) -> bool {
    if entries.is_empty() {
        return false;
    }
    while !entries.is_empty() {
        let Some(size) = entry_len(entries) else {
            return false;
        };
        entries = &entries[size..];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtp::{Packetizer, Payloader, RtpPacket, Vp8Payloader, PAYLOAD_MTU};
    use crate::rtp_reader::{vp8_descriptor, TrackReader, MAX_PASSED_ON, MIME_VP8, MIME_VP9};
    use crate::vp9;
    use crate::wire::{
        append_batch_packet, epoch_header, parse_epoch_header, split_datagram_batch_payload,
        split_datagram_payload, split_kcp_payload, KCP_MTU,
    };
    use crate::Carrier;
    use std::time::Instant;

    const CARRIERS: [Carrier; 2] = [Carrier::Vp8, Carrier::Vp9];

    /// `frame` on the wire: dressed for the carrier, cut, numbered from `seq`.
    fn send(carrier: Carrier, seq: u16, frame: &[u8], keyframe: bool) -> Vec<RtpPacket> {
        let mut sample = frame.to_vec();
        let payloader = match carrier {
            Carrier::Vp8 | Carrier::Vp8Sparing => {
                Payloader::Vp8(Vp8Payloader::with_picture_id(0x1234))
            }
            Carrier::Vp9 => {
                vp9::dress(&mut sample, frame, keyframe);
                Payloader::Vp9(vp9::Payloader::new())
            }
        };
        let packets = Packetizer::new(payloader, seq, 0).packetize(&sample, 16_666_666);
        for (i, p) in packets.iter().enumerate() {
            let len = p.payload.len();
            assert!(
                len <= PAYLOAD_MTU,
                "{carrier:?}: packet {i} has {len} bytes"
            );
        }
        packets
    }

    fn reader(carrier: Carrier) -> TrackReader {
        let mime = match carrier {
            Carrier::Vp8 | Carrier::Vp8Sparing => MIME_VP8,
            Carrier::Vp9 => MIME_VP9,
        };
        TrackReader::new(carrier, mime).unwrap()
    }

    /// A reader of what comes from `seq` on; with a `gap` it has a packet from
    /// before that and misses the one between.
    fn reader_from(carrier: Carrier, seq: u16, gap: bool) -> TrackReader {
        let mut r = reader(carrier);
        let at = seq.wrapping_sub(1 + u16::from(gap));
        let beat = send(carrier, at, &epoch_header(9, 8, 7), false);
        assert_eq!(beat.len(), 1);
        received(&mut r, &beat);
        r
    }

    /// Numbers of no order, the same ones each time.
    fn random(state: &mut u64, below: usize) -> usize {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (*state >> 33) as usize % below
    }

    /// The entries of the frames that `r` makes of `packets`.
    fn received(r: &mut TrackReader, packets: &[RtpPacket]) -> Vec<Vec<u8>> {
        let now = Instant::now();
        let mut out = Vec::new();
        for p in packets {
            r.push(p.seq, p.marker, 96, &p.payload, now, &mut |frame| {
                out.extend(entries_of(frame));
            });
        }
        out
    }

    /// What a packet carries of its frame.
    fn share(carrier: Carrier, p: &RtpPacket) -> &[u8] {
        let descriptor = match carrier {
            Carrier::Vp8 | Carrier::Vp8Sparing => vp8_descriptor(&p.payload).unwrap().1,
            Carrier::Vp9 if p.payload[0] & 0x02 != 0 => vp9::DESCRIPTOR_LEN + vp9::STRUCTURE_LEN,
            Carrier::Vp9 => vp9::DESCRIPTOR_LEN,
        };
        &p.payload[descriptor..]
    }

    /// The frame that the packets carry, as it was cut.
    fn whole(carrier: Carrier, packets: &[RtpPacket]) -> Vec<u8> {
        packets
            .iter()
            .flat_map(|p| share(carrier, p))
            .copied()
            .collect()
    }

    fn entries_of(frame: &[u8]) -> Vec<Vec<u8>> {
        let h = parse_epoch_header(frame).expect("the frame's address");
        assert_eq!((h.token, h.src, h.dst), (9, 8, 7));
        let payload = &frame[EPOCH_HDR_LEN..];
        if let Some(datagrams) = split_datagram_batch_payload(payload) {
            return datagrams.into_iter().map(<[u8]>::to_vec).collect();
        }
        let mut out = Vec::new();
        split_kcp_payload(payload, |p| out.push(p.to_vec()));
        out
    }

    /// A KCP packet of `size` bytes with `n` in it, and its checksum.
    fn kcp_entry(n: usize, size: usize) -> Vec<u8> {
        let mut entry = vec![n as u8; size];
        entry[4] = 81;
        entry[20..24].copy_from_slice(&(size as u32 - 24).to_le_bytes());
        let crc = link::crc32c(&entry);
        entry.extend_from_slice(&crc.to_be_bytes());
        entry
    }

    fn batch_frame(magic: [u8; 4], entries: &[Vec<u8>]) -> Vec<u8> {
        let mut frame = epoch_header(9, 8, 7).to_vec();
        frame.extend_from_slice(&magic);
        for entry in entries {
            append_batch_packet(&mut frame, entry);
        }
        frame
    }

    /// The entries of a full frame; what only answers the peer is short.
    fn full_kcp_frame() -> Vec<Vec<u8>> {
        (0..53)
            .map(|n| kcp_entry(n, if n % 9 == 0 { 48 } else { KCP_MTU }))
            .collect()
    }

    /// Each packet of a full frame is lost in turn. The ones in front of it are
    /// read the moment they arrive and the ones behind it when the next frame
    /// begins, and what was in the lost one is all that is missing. With a gap
    /// in front of the frame it is the same.
    #[test]
    fn a_lost_packet_costs_what_was_in_it() {
        let datagrams: Vec<_> = (0..40)
            .map(|n| [&DATAGRAM_MAGIC[..], &vec![n as u8; 1100 - n * 7]].concat())
            .collect();
        for (magic, entries) in [
            (KCP_BATCH_MAGIC, full_kcp_frame()),
            (DATAGRAM_BATCH_MAGIC, datagrams),
        ] {
            for carrier in CARRIERS {
                let packets = send(carrier, 65_500, &batch_frame(magic, &entries), false);
                assert!(packets.len() >= 30, "{carrier:?}: {}", packets.len());
                assert!(received(&mut reader(carrier), &packets) == entries);
                let of = |i: usize| received(&mut reader(carrier), &packets[i..=i]);
                let next = [kcp_entry(200, 40)];
                let behind = 65_500u16.wrapping_add(packets.len() as u16);
                let after = send(carrier, behind, &batch_frame(KCP_BATCH_MAGIC, &next), false);
                for (lost, gap) in (0..packets.len()).flat_map(|i| [(i, false), (i, true)]) {
                    let what = format!("{carrier:?}: packet {lost} lost, a gap in front {gap}");
                    let gone = of(lost);
                    assert!(gone.len() <= 3, "{what}: {} at once", gone.len());
                    let (mut r, mut got) = (reader_from(carrier, 65_500, gap), Vec::new());
                    for i in (0..packets.len()).filter(|i| *i != lost) {
                        let read = received(&mut r, &packets[i..=i]);
                        let want = if i < lost { of(i) } else { Vec::new() };
                        assert!(read == want, "{what}: packet {i}");
                        got.extend(read);
                    }
                    got.extend(received(&mut r, &after[..1]));
                    let left = entries.iter().filter(|e| !gone.contains(e));
                    assert!(got.iter().eq(left.chain(&next)), "{what}");
                }
            }
        }
    }

    /// What reorders the packets of a frame is the way, and none of them is
    /// lost. Read as they came they would be answered so, and KCP takes a
    /// packet for lost when later ones are answered first: a fifth of a full
    /// lane went out twice in a laboratory room that shuffles every frame, and
    /// it carried 15 Mbit/s of its 28.
    #[test]
    fn a_shuffled_frame_is_read_in_its_order() {
        let mut state = 2;
        for (carrier, gap) in CARRIERS.into_iter().flat_map(|c| [(c, false), (c, true)]) {
            let mut seq = 65_300u16;
            let mut r = reader_from(carrier, seq, gap);
            let (mut got, mut want) = (Vec::new(), Vec::new());
            for f in 0..6 {
                let entries: Vec<_> = full_kcp_frame()
                    .iter()
                    .enumerate()
                    .map(|(i, e)| kcp_entry(f * 53 + i, e.len() - 4))
                    .collect();
                let mut sent = send(carrier, seq, &batch_frame(KCP_BATCH_MAGIC, &entries), false);
                seq = seq.wrapping_add(sent.len() as u16);
                want.extend(entries);
                for i in (1..sent.len()).rev() {
                    sent.swap(i, random(&mut state, i + 1));
                }
                got.extend(received(&mut r, &sent));
                assert_eq!(got.len(), want.len(), "{carrier:?}, {gap}: frame {f}");
            }
            assert!(got == want, "{carrier:?}, {gap}: not in their order");
        }
    }

    /// The packets of four frames in no order at all, two of them twice: every
    /// entry comes, once.
    #[test]
    fn packets_are_read_alone_in_any_order() {
        let mut state = 1;
        let mut random = |below: usize| random(&mut state, below);
        for carrier in CARRIERS {
            let (mut packets, mut want) = (Vec::new(), Vec::new());
            let mut seq = 65_400u16;
            for _ in 0..4 {
                let entries: Vec<_> = (0..20)
                    .map(|i| kcp_entry(want.len() + i, 40 + random(KCP_MTU - 40)))
                    .collect();
                let sent = send(carrier, seq, &batch_frame(KCP_BATCH_MAGIC, &entries), false);
                seq = seq.wrapping_add(sent.len() as u16);
                packets.extend(sent);
                want.extend(entries);
            }
            packets.extend([packets[7].clone(), packets[21].clone()]);
            // The first stays: the reader starts with it.
            for i in (2..packets.len()).rev() {
                packets.swap(i, 1 + random(i));
            }
            let mut got = received(&mut reader(carrier), &packets);
            got.sort();
            want.sort();
            assert!(got == want, "{carrier:?}: {} of {}", got.len(), want.len());
        }
    }

    /// A reader that knows nothing of packets read alone puts a frame's
    /// together. The batch it finds has the frame's address between its
    /// entries, and what takes KCP packets and what takes datagrams both pass
    /// over that.
    #[test]
    fn whole_frame_readers_find_the_same_batch() {
        for carrier in CARRIERS {
            let entries = full_kcp_frame();
            let packets = send(carrier, 1, &batch_frame(KCP_BATCH_MAGIC, &entries), false);
            let mut whole = whole(carrier, &packets);
            assert!(whole.len() <= MAX_PASSED_ON, "{} bytes", whole.len());
            if carrier == Carrier::Vp9 {
                whole = vp9::undress(&whole).unwrap().to_vec();
            }
            let (addresses, got): (Vec<_>, Vec<_>) = entries_of(&whole)
                .into_iter()
                .partition(|e| e.len() == ADDRESS_LEN + WIRE_CRC_LEN);
            assert!(got == entries, "{carrier:?}: {} entries", got.len());
            assert_eq!(addresses.len(), packets.len() - 1, "one a cut");
            for address in addresses {
                let (body, crc) = address.split_at(ADDRESS_LEN);
                assert_eq!(crc, link::crc32c(body).to_be_bytes(), "its checksum");
                assert!(split_datagram_payload(&address).is_none());
                let now = Instant::now();
                let mut kcp = olc_kcp::Session::new(olc_kcp::Config::vp8channel_constrained(), now);
                kcp.input(body, now);
                assert_eq!(kcp.stats().input_errors, 1, "KCP takes it for no segment");
            }
        }
    }

    /// A sender whose KCP packets are longer than an RTP packet holds, as they
    /// were before a batch was cut between them: its frame comes in one piece,
    /// with the last packet. When the first packet is full just where an entry
    /// ends, that entry is read early and comes again with the frame.
    #[test]
    fn a_frame_cut_where_a_packet_is_full_is_read_whole() {
        for carrier in CARRIERS {
            let entries: Vec<_> = (0..40).map(|n| kcp_entry(n, 1400)).collect();
            let packets = send(carrier, 1, &batch_frame(KCP_BATCH_MAGIC, &entries), false);
            let (last, before) = packets.split_last().unwrap();
            let mut r = reader(carrier);
            assert!(received(&mut r, before).is_empty(), "{carrier:?}");
            assert!(received(&mut r, std::slice::from_ref(last)) == entries);

            let around = match carrier {
                Carrier::Vp8 | Carrier::Vp8Sparing => 4 + EPOCH_HDR_LEN,
                Carrier::Vp9 => {
                    vp9::DESCRIPTOR_LEN + vp9::STRUCTURE_LEN + vp9::VP9_HEAD.len() + ADDRESS_LEN
                }
            };
            let first = PAYLOAD_MTU - around - KCP_BATCH_MAGIC.len() - BATCH_LEN_LEN - WIRE_CRC_LEN;
            let entries = vec![kcp_entry(1, first), kcp_entry(2, 1400)];
            let packets = send(carrier, 1, &batch_frame(KCP_BATCH_MAGIC, &entries), false);
            let got = received(&mut reader(carrier), &packets);
            assert_eq!(got.len(), 3, "{carrier:?}");
            assert!(got[0] == entries[0] && got[1..] == entries[..]);
        }
    }

    /// A frame as a relay forwards it that puts frames together and cuts them
    /// into packets of its own `size`.
    fn recut(carrier: Carrier, packets: &[RtpPacket], size: usize) -> Vec<RtpPacket> {
        let whole = whole(carrier, packets);
        let last = whole.len().div_ceil(size) - 1;
        let shares = whole.chunks(size).enumerate();
        shares
            .map(|(i, share)| {
                let mut payload = match carrier {
                    Carrier::Vp8 | Carrier::Vp8Sparing => vec![0x80, 0x80, 0x85, 0xcd],
                    Carrier::Vp9 => vec![0x91, 0x85, 0xcd],
                };
                payload[0] |= match carrier {
                    Carrier::Vp8 | Carrier::Vp8Sparing => u8::from(i == 0) << 4,
                    Carrier::Vp9 => u8::from(i == 0) << 3 | u8::from(i == last) << 2,
                };
                payload.extend_from_slice(share);
                RtpPacket {
                    seq: packets[0].seq.wrapping_add(i as u16),
                    timestamp: packets[0].timestamp,
                    marker: i == last,
                    payload,
                }
            })
            .collect()
    }

    /// The first of `entries` that a reader does not get from the packets; some
    /// may come twice. With a `gap`, a packet from before them is missing.
    fn missing(
        carrier: Carrier,
        packets: &[RtpPacket],
        gap: bool,
        entries: &[Vec<u8>],
    ) -> Option<usize> {
        let mut got = received(&mut reader_from(carrier, packets[0].seq, gap), packets);
        got.retain(|e| e.len() != ADDRESS_LEN + WIRE_CRC_LEN);
        assert!(got.iter().all(|e| entries.contains(e)), "none was sent so");
        entries.iter().position(|e| !got.contains(e))
    }

    /// VK Teams' relay forwards whole frames in packets of its own size. Where
    /// one of its cuts falls on one of ours, a packet opens with the frame's
    /// address and is still only a part of it. Read alone it took the rest of
    /// its frame along, and so did every repeat of that frame, which is cut in
    /// the same places: a download in a room there stood still for up to ten
    /// seconds. Whatever the relay's size, every entry comes.
    #[test]
    fn a_relay_that_cuts_frames_anew() {
        let mut entries = full_kcp_frame();
        entries.splice(20..20, [kcp_entry(90, 60), kcp_entry(91, 60)]);
        for carrier in CARRIERS {
            let sent = send(carrier, 100, &batch_frame(KCP_BATCH_MAGIC, &entries), false);
            let mut on_ours = 0;
            for size in 300..=PAYLOAD_MTU {
                let packets = recut(carrier, &sent, size);
                let mut behind = packets[1..].iter().map(|p| share(carrier, p));
                on_ours += usize::from(behind.any(opens_with_address));
                for gap in [false, true] {
                    let lost = missing(carrier, &packets, gap, &entries);
                    assert_eq!(lost, None, "{carrier:?}: every {size} bytes, {gap}");
                }
            }
            assert!(on_ours >= 20, "{carrier:?}: {on_ours} show little");
        }
    }

    /// The same relay when two of its cuts fall on ours, one after the other.
    /// That packet can be read alone and the others of its frame cannot: they
    /// need it.
    #[test]
    fn a_relay_that_cuts_out_one_of_our_packets() {
        const SIZE: usize = 690;
        const AROUND: usize = ADDRESS_ENTRY_LEN + BATCH_LEN_LEN + WIRE_CRC_LEN;
        for carrier in CARRIERS {
            // Our first packet, the second to twice the relay's size, the third
            // as long as the relay's, and two more.
            let first = kcp_entry(1, 700);
            let probe = [first.clone(), kcp_entry(2, 1100)];
            let probe = send(carrier, 1, &batch_frame(KCP_BATCH_MAGIC, &probe), false);
            let begin = share(carrier, &probe[0]).len();
            let entries = [
                first,
                kcp_entry(2, 2 * SIZE - begin - AROUND),
                kcp_entry(3, SIZE - AROUND),
                kcp_entry(4, 1000),
                kcp_entry(5, 1000),
            ];
            let sent = send(carrier, 1, &batch_frame(KCP_BATCH_MAGIC, &entries), false);
            let packets = recut(carrier, &sent, SIZE);
            for (i, p) in packets.iter().enumerate() {
                let alone = reads_alone(share(carrier, p));
                assert_eq!(alone, i == 2, "{carrier:?}: packet {i}");
            }
            for gap in [false, true] {
                let lost = missing(carrier, &packets, gap, &entries);
                assert_eq!(lost, None, "{carrier:?}: a gap in front {gap}");
            }
        }
    }

    /// A VP9 keyframe is padded in front of its batch, so a short one's entries
    /// start behind the first packet. Whatever its length, no packet is longer
    /// than one may be ([`send`]) and every entry comes.
    #[test]
    fn a_keyframe_is_cut_within_its_packets() {
        for size in (30..=KCP_MTU).step_by(7) {
            for count in 1..=3 {
                let entries: Vec<_> = (0..count).map(|n| kcp_entry(n, size)).collect();
                let frame = batch_frame(KCP_BATCH_MAGIC, &entries);
                let packets = send(Carrier::Vp9, 1, &frame, true);
                let got = received(&mut reader(Carrier::Vp9), &packets);
                assert!(got == entries, "{count} of {size} bytes: {}", got.len());
            }
        }
    }

    /// The longest KCP packet goes out in one RTP packet, alone in its frame
    /// or first of a batch.
    #[test]
    fn a_kcp_packet_goes_out_in_one_rtp_packet() {
        let entry = kcp_entry(1, KCP_MTU);
        let mut frame = epoch_header(9, 8, 7).to_vec();
        frame.extend_from_slice(&entry);
        let packets = send(Carrier::Vp8, 1, &frame, false);
        assert_eq!(packets.len(), 1);
        assert!(received(&mut reader(Carrier::Vp8), &packets) == [entry.clone()]);
        let frame = batch_frame(KCP_BATCH_MAGIC, &[entry.clone(), entry]);
        assert_eq!(send(Carrier::Vp8, 1, &frame, false).len(), 2);
    }
}
