// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The room's video, one reader per remote track, as pion raises a track per
//! SSRC and the Go transport reads each with a reorder buffer and an
//! assembler of its own: every publisher numbers its packets by itself.
//!
//! # Memory
//!
//! At most [`MAX_READERS`] readers, the slots asked for. One more SSRC takes
//! the place of the one fed longest ago. A payload longer than
//! [`MAX_RETAINED_PAYLOAD`] is dropped before a reader copies it, which is
//! what makes [`READER_HELD`] a bound.

use std::time::Instant;

use olc_vp8channel::channel::Carrier;
pub use olc_vp8channel::rtp_reader::READER_HELD;
use olc_vp8channel::rtp_reader::{TrackReader, MAX_RETAINED_PAYLOAD, MIME_VP8};

/// The readers alive at once, at most.
pub const MAX_READERS: usize = crate::wire::SLOTS;
/// The most a generation's readers hold.
pub const READERS_HELD: usize = MAX_READERS * READER_HELD;

#[derive(Debug)]
struct Live {
    ssrc: u32,
    /// The count of the packet that fed it last.
    fed: u64,
    reader: TrackReader,
}

/// A generation's track readers.
#[derive(Debug, Default)]
pub struct Readers {
    live: Vec<Live>,
    count: u64,
}

impl Readers {
    /// The readers alive.
    #[must_use]
    pub fn len(&self) -> usize {
        self.live.len()
    }

    /// No reader is alive.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// The bytes the readers hold, in capacities.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.live.iter().map(|l| l.reader.held_bytes()).sum()
    }

    /// One RTP packet of the room's video; `on_frame` takes each frame its
    /// track completes.
    #[allow(clippy::too_many_arguments)]
    pub fn push(
        &mut self,
        ssrc: u32,
        seq: u16,
        marker: bool,
        payload_type: u8,
        payload: &[u8],
        now: Instant,
        on_frame: &mut dyn FnMut(&[u8]),
    ) {
        if payload.len() > MAX_RETAINED_PAYLOAD {
            return;
        }
        self.count += 1;
        let at = match self.live.iter().position(|l| l.ssrc == ssrc) {
            Some(at) => at,
            None => {
                if self.live.len() >= MAX_READERS {
                    let oldest = self
                        .live
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, l)| l.fed)
                        .map_or(0, |(at, _)| at);
                    self.live.swap_remove(oldest);
                }
                let Some(reader) = TrackReader::new(Carrier::Vp8, MIME_VP8) else {
                    return;
                };
                self.live.push(Live {
                    ssrc,
                    fed: 0,
                    reader,
                });
                self.live.len() - 1
            }
        };
        let live = &mut self.live[at];
        live.fed = self.count;
        live.reader
            .push(seq, marker, payload_type, payload, now, on_frame);
    }
}

#[cfg(test)]
mod tests {
    use olc_vp8channel::rtp::{Packetizer, Payloader, Vp8Payloader};
    use olc_vp8channel::wire::epoch_header;

    use super::*;

    /// A frame that says it is no keyframe, as this carrier's are.
    fn frame(n: u8) -> Vec<u8> {
        let mut f = epoch_header(1, 2, 3).to_vec();
        f[0] |= olc_vp8channel::wire::VP8_INTERFRAME;
        f.resize(f.len() + 2000, n);
        f
    }

    #[test]
    fn each_track_is_read_by_itself_and_a_frame_that_is_no_keyframe_passes() {
        let mut readers = Readers::default();
        let mut got = Vec::new();
        let tracks: Vec<_> = (0..2u32)
            .map(|ssrc| {
                let mut p = Packetizer::new(
                    Payloader::Vp8(Vp8Payloader::with_picture_id(0)),
                    1000 * u16::try_from(ssrc).unwrap(),
                    7,
                );
                (ssrc, p.frame(&frame(u8::try_from(ssrc).unwrap())))
            })
            .collect();
        for i in 0..tracks[0].1.len() {
            for (ssrc, packets) in &tracks {
                let p = &packets[i];
                readers.push(
                    *ssrc,
                    p.seq,
                    p.marker,
                    96,
                    &p.payload,
                    Instant::now(),
                    &mut |f| {
                        got.push(f.to_vec());
                    },
                );
            }
        }
        assert_eq!(got, [frame(0), frame(1)]);
    }

    #[test]
    fn one_more_track_than_slots_takes_the_oldest_place() {
        let mut readers = Readers::default();
        for ssrc in 0..20u32 {
            readers.push(ssrc, 1, false, 96, &[0x10, 0], Instant::now(), &mut |_| {});
        }
        assert_eq!(readers.len(), MAX_READERS);
        let long = vec![0; MAX_RETAINED_PAYLOAD + 1];
        readers.push(99, 1, false, 96, &long, Instant::now(), &mut |_| {});
        assert!(readers.live.iter().all(|l| l.ssrc != 99));
        assert!(readers.held_bytes() <= READERS_HELD);
    }
}
