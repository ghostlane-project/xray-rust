// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

//! What the client hears of the call: the RTP of the line the screen share
//! arrives on (mid 14) as the transport's frames.
//!
//! The call also sends the camera slots, padding and probing, which say
//! nothing the client reads: the Go engine's `OnTrack` hands only the track
//! of mid 14 to the transport and drains the rest (`roles.go` `watch`).
//! Here the RTP sink gets every packet, so a packet is told apart by its
//! SSRC: the stream str0m holds for mid 14 names the one that counts
//! ([`ScreenFeed`]'s `resolve`). Each SSRC is judged once, on its first
//! packet; the SSRCs that are not the screen's are remembered, at most
//! [`OTHERS_HELD`] of them.
//!
//! # Memory
//!
//! One [`TrackReader`] at a time (olc-vp8channel's own bound,
//! [`READER_HELD`] bytes), made again when mid 14's SSRC changes. A packet
//! whose payload is longer than [`MAX_RETAINED_PAYLOAD`] is dropped before
//! the reader copies it.

use std::time::Instant;

use olc_vp8channel::channel::Carrier;
use olc_vp8channel::rtp_reader::TrackReader;
pub use olc_vp8channel::rtp_reader::READER_HELD;
use olc_vp8channel::rtp_reader::{MAX_RETAINED_PAYLOAD, MIME_VP8};

/// The SSRCs known not to be the screen share's that are remembered, at
/// most; past it the list starts again (each is judged once more).
pub const OTHERS_HELD: usize = 32;

/// Which SSRC mid 14's stream has now.
pub(crate) type Resolve = Box<dyn Fn() -> Option<u32> + Send>;

/// What became of one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Routed {
    /// It is the screen share's: it counts for the stall rule.
    Screen,
    /// It is any other stream's, or another codec's: drained.
    Other,
}

/// The screen share's packets into frames.
pub(crate) struct ScreenFeed {
    vp8: u8,
    resolve: Resolve,
    screen: Option<u32>,
    others: Vec<u32>,
    reader: Option<(u32, TrackReader)>,
    /// Frames assembled so far.
    pub(crate) frames: u64,
}

impl ScreenFeed {
    /// A feed for the video payload type `vp8`; `resolve` names mid 14's
    /// SSRC.
    pub(crate) fn new(vp8: u8, resolve: Resolve) -> Self {
        Self {
            vp8,
            resolve,
            screen: None,
            others: Vec::new(),
            reader: None,
            frames: 0,
        }
    }

    /// The bytes the reader holds, in capacity.
    pub(crate) fn held_bytes(&self) -> usize {
        self.reader.as_ref().map_or(0, |(_, r)| r.held_bytes())
    }

    /// One RTP packet; `on_frame` takes each frame the screen share's
    /// packets complete.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push(
        &mut self,
        ssrc: u32,
        seq: u16,
        marker: bool,
        payload_type: u8,
        payload: &[u8],
        now: Instant,
        on_frame: &mut dyn FnMut(&[u8]),
    ) -> Routed {
        if payload_type != self.vp8 {
            return Routed::Other;
        }
        if self.screen != Some(ssrc) {
            if self.others.contains(&ssrc) {
                return Routed::Other;
            }
            // First packet of this SSRC: is it the one on mid 14?
            if (self.resolve)() == Some(ssrc) {
                self.screen = Some(ssrc);
                self.reader = None;
            } else {
                if self.others.len() >= OTHERS_HELD {
                    self.others.clear();
                }
                self.others.push(ssrc);
                return Routed::Other;
            }
        }
        if payload.len() > MAX_RETAINED_PAYLOAD {
            return Routed::Screen;
        }
        let reader = match &mut self.reader {
            Some((_, reader)) => reader,
            None => {
                let Some(made) = TrackReader::new(Carrier::Vp8, MIME_VP8) else {
                    return Routed::Screen;
                };
                &mut self.reader.insert((ssrc, made)).1
            }
        };
        let frames = &mut self.frames;
        reader.push(seq, marker, payload_type, payload, now, &mut |frame| {
            *frames += 1;
            on_frame(frame);
        });
        Routed::Screen
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    use olc_vp8channel::rtp::{Packetizer, Payloader, Vp8Payloader};
    use olc_vp8channel::wire::epoch_header;

    use super::*;

    const PT: u8 = 96;

    fn frame(tag: u8, n: usize) -> Vec<u8> {
        let mut frame = epoch_header(1, 2, 3).to_vec();
        frame.extend((0..n).map(|i| tag ^ (i as u8)));
        frame
    }

    fn packets(frame: &[u8], seq: u16) -> Vec<olc_vp8channel::rtp::RtpPacket> {
        Packetizer::new(Payloader::Vp8(Vp8Payloader::with_picture_id(0)), seq, 7)
            .packetize(frame, 16_666_666)
    }

    /// A feed whose mid 14 stream has the SSRC `screen` holds, counting
    /// the lookups.
    fn feed(screen: &Arc<AtomicU32>) -> (ScreenFeed, Arc<AtomicU32>) {
        let asked = Arc::new(AtomicU32::new(0));
        let (theirs, counted) = (screen.clone(), asked.clone());
        let resolve: Resolve = Box::new(move || {
            counted.fetch_add(1, Ordering::Relaxed);
            Some(theirs.load(Ordering::Relaxed)).filter(|&s| s != 0)
        });
        (ScreenFeed::new(PT, resolve), asked)
    }

    fn push_all(
        f: &mut ScreenFeed,
        ssrc: u32,
        frame: &[u8],
        seq: u16,
        got: &mut Vec<Vec<u8>>,
    ) -> Vec<Routed> {
        packets(frame, seq)
            .iter()
            .map(|p| {
                f.push(
                    ssrc,
                    p.seq,
                    p.marker,
                    PT,
                    &p.payload,
                    Instant::now(),
                    &mut |f| {
                        got.push(f.to_vec());
                    },
                )
            })
            .collect()
    }

    #[test]
    fn only_the_stream_of_mid_14_becomes_frames() {
        let screen = Arc::new(AtomicU32::new(7));
        let (mut f, asked) = feed(&screen);
        let (mut got, whole) = (Vec::new(), frame(0x11, 2600));
        // Another stream's packets are drained, and judged once.
        let other = push_all(&mut f, 9, &frame(0x22, 2600), 100, &mut got);
        assert!(other.iter().all(|r| *r == Routed::Other));
        push_all(&mut f, 9, &frame(0x22, 2600), 200, &mut got);
        assert!(got.is_empty());
        assert_eq!(asked.load(Ordering::Relaxed), 1);
        // The screen's own arrive whole.
        let mine = push_all(&mut f, 7, &whole, 300, &mut got);
        assert!(mine.iter().all(|r| *r == Routed::Screen));
        assert_eq!(got, vec![whole]);
        assert_eq!(f.frames, 1);
        assert_eq!(asked.load(Ordering::Relaxed), 2);
        // Another codec's packet is no screen packet.
        assert_eq!(
            f.push(7, 1, true, 111, &[0], Instant::now(), &mut |_| {}),
            Routed::Other
        );
    }

    #[test]
    fn a_new_stream_on_mid_14_gets_a_reader_of_its_own() {
        let screen = Arc::new(AtomicU32::new(7));
        let (mut f, _) = feed(&screen);
        let mut got = Vec::new();
        push_all(&mut f, 7, &frame(0x11, 100), 10, &mut got);
        // The exit restarted: mid 14 has another SSRC, numbering from its
        // own place.
        screen.store(8, Ordering::Relaxed);
        push_all(&mut f, 8, &frame(0x22, 100), 40_000, &mut got);
        assert_eq!(got, vec![frame(0x11, 100), frame(0x22, 100)]);
    }

    #[test]
    fn what_is_remembered_is_bounded() {
        let screen = Arc::new(AtomicU32::new(7));
        let (mut f, asked) = feed(&screen);
        let tried = OTHERS_HELD as u32 + 1;
        for ssrc in 100..100 + tried {
            f.push(ssrc, 1, true, PT, &[0x10, 1], Instant::now(), &mut |_| {});
        }
        assert_eq!(f.others.len(), 1, "the list starts again once it is full");
        assert_eq!(asked.load(Ordering::Relaxed), tried);
        // A payload past the bound is dropped before the reader.
        let long = vec![0x10; MAX_RETAINED_PAYLOAD + 1];
        assert_eq!(
            f.push(7, 1, true, PT, &long, Instant::now(), &mut |_| panic!(
                "a frame"
            )),
            Routed::Screen
        );
        assert_eq!(f.held_bytes(), 0);
    }
}
