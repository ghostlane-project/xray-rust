// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The data lane: `vp8channel/lane.go` at 2d4266af (issue #12).
//!
//! It carries the reliable data queue to the track, a sample a tick, and
//! watches the pushes it writes against the acknowledgements its conn
//! receives. While the peer acknowledges nothing for [`DEFAULT_BLACKOUT_AFTER`]
//! it has the conn hold pushes back (a probe every [`DEFAULT_PROBE_EVERY`]),
//! so an SFU that stopped forwarding an over-budget stream can take it
//! back; once the peer answers again it writes at most half of what it was
//! writing ([`Pace`]) and grows back. On a lossy path it shrinks its frames
//! ([`FrameCap`]).

use crate::conn::{Packet, Plane, UNNAMED_WINDOW};
use crate::frames::{stamps_of, FrameCap};
use crate::line::LineWindow;
use crate::log::info;
use crate::pace::{Pace, DEFAULT_GROW_EVERY};
use crate::segment::answers;
use crate::wire::{
    append_batch_packet, split_kcp_payload, BATCH_LEN_LEN, EPOCH_HDR_LEN, KCP_BATCH_MAGIC, KCP_MTU,
    MAX_PAYLOAD_SIZE, WIRE_CRC_LEN,
};

/// `defaultBlackoutAfter`: pushes unanswered this long make the path dark.
pub const DEFAULT_BLACKOUT_AFTER: i64 = 3_000_000_000;
/// `defaultProbeEvery`: a dark lane lets one resent push through this often.
pub const DEFAULT_PROBE_EVERY: i64 = 250_000_000;
/// `capQueue`: how long KCP's window takes to go out at a capped pace.
pub const CAP_QUEUE: i64 = 300_000_000;
/// `minCapWindow`: the fewest segments a capped lane keeps in flight.
pub const MIN_CAP_WINDOW: usize = 32;
/// `unsentTicks`: how many of its own ticks of data a lane keeps queued: the
/// one it writes next and one more, so a sender woken after a tick has a whole
/// interval to refill the queue before the writer could miss it. Anything
/// beyond that is only delay in front of what comes after it.
pub const UNSENT_TICKS: usize = 2;

/// What the lane reads off its transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneParams {
    /// `blackoutAfter`, ns.
    pub blackout_after: i64,
    /// `probeEvery`, ns.
    pub probe_every: i64,
    /// `growEvery`, ns.
    pub grow_every: i64,
    /// `sendWindow`: the transport's KCP send window, the ceiling.
    pub send_window: usize,
    /// `frameInterval`, ns.
    pub frame_interval: i64,
    /// `batchSize`.
    pub batch_size: usize,
}

impl LaneParams {
    /// The defaults for a transport at `fps` with `batch` packets a sample.
    #[must_use]
    pub fn new(frame_interval: i64, batch_size: usize, send_window: usize) -> Self {
        Self {
            blackout_after: DEFAULT_BLACKOUT_AFTER,
            probe_every: DEFAULT_PROBE_EVERY,
            grow_every: DEFAULT_GROW_EVERY,
            send_window,
            frame_interval,
            batch_size,
        }
    }

    /// `fullRate`: a full sample every frame, bytes per second.
    #[must_use]
    pub fn full_rate(&self) -> f64 {
        let sample =
            (self.batch_size * (EPOCH_HDR_LEN + KCP_MTU + WIRE_CRC_LEN)).min(MAX_PAYLOAD_SIZE);
        #[allow(clippy::cast_precision_loss)]
        let r = sample as f64 * 1e9 / self.frame_interval as f64;
        r
    }

    /// `fullPackets`: KCP packets an uncapped sample carries.
    #[must_use]
    pub fn full_packets(&self) -> usize {
        let room = (MAX_PAYLOAD_SIZE - EPOCH_HDR_LEN - KCP_BATCH_MAGIC.len())
            / (BATCH_LEN_LEN + KCP_MTU + WIRE_CRC_LEN);
        self.batch_size.min(room).max(1)
    }

    /// `canBatch`.
    #[must_use]
    pub fn can_batch(&self, frame: &[u8]) -> bool {
        frame.len() > EPOCH_HDR_LEN && self.batch_size > 1
    }
}

/// Go's `time.Duration.Round(time.Millisecond).String()` for a span of
/// nanoseconds.
#[must_use]
pub fn go_millis(ns: i64) -> String {
    let ms = (ns + 500_000) / 1_000_000;
    if ms == 0 {
        return "0s".into();
    }
    if ms < 1000 {
        return format!("{ms}ms");
    }
    let (m, rest) = (ms / 60_000, ms % 60_000);
    let secs = if rest % 1000 == 0 {
        format!("{}", rest / 1000)
    } else {
        let s = format!("{}.{:03}", rest / 1000, rest % 1000);
        s.trim_end_matches('0').to_owned()
    };
    if m == 0 {
        format!("{secs}s")
    } else {
        format!("{m}m{secs}s")
    }
}

/// `dataLane`.
#[derive(Debug, Default)]
pub struct DataLane {
    /// The packet carried over from the last batch (`pending`).
    pub pending: Option<Packet>,
    batch_buf: Vec<u8>,
    ack_pending: Option<Packet>,
    ack_buf: Vec<u8>,
    seen: Option<u64>,
    push_since: i64,
    dark_since: i64,
    dark_rate: f64,
    /// The cap after a dark spell.
    pub pace: Pace,
    /// The cap on a lossy path.
    pub frames: FrameCap,
    /// What the lane may have under way for the line of its peer.
    line: LineWindow,
    /// The last flush had a frame and held it (`heldBack`).
    pub held_back: bool,
    /// The peer's receive window as [`Self::resize`] last heard of it.
    peer_window: usize,
    name: &'static str,
}

/// What a lane writes samples with: `true` when the sample went out.
pub type Write<'a> = dyn FnMut(&[u8]) -> bool + 'a;

impl DataLane {
    /// A lane named `name` in the log.
    #[must_use]
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            ..Self::default()
        }
    }

    /// Whether the lane counts its path dark.
    #[must_use]
    pub fn dark(&self) -> bool {
        self.dark_since != 0
    }

    /// `flush`: this tick's data; whether a sample went out.
    pub fn flush(
        &mut self,
        plane: &mut Plane,
        p: &LaneParams,
        now: i64,
        write: &mut Write<'_>,
    ) -> bool {
        if self.watch(plane, p, now) {
            plane.probe(now);
        } else if self.pace.grow(now, p.grow_every, p.full_rate()) {
            self.resize(plane, p);
        }
        let acked = self.send_acks(plane, p, write);
        let sent = self.send(plane, p, now, write);
        if self.seen.is_some() {
            if let Some(rt) = plane.rt.as_mut() {
                let (share, changed) = self.frames.judge(&mut rt.delivery, p.full_packets());
                if changed {
                    self.resize(plane, p);
                    #[allow(clippy::cast_possible_truncation)]
                    let pct = (share * 100.0) as i64;
                    info!(
                        "vp8channel: {}: {}% of pushed packets answered, {}",
                        self.name,
                        pct,
                        self.frame_note()
                    );
                }
            }
            let named = plane.rt.as_ref().map_or(0, |rt| rt.peer_window);
            if named != self.peer_window {
                self.peer_window = named;
                self.resize(plane, p);
            }
            if self.follow_line(plane, p, now) {
                self.resize(plane, p);
            }
            if let Some(rt) = plane.rt.as_mut() {
                rt.max_unsent = UNSENT_TICKS * self.tick_packets(p);
            }
        }
        sent || acked
    }

    /// `tickPackets`: how many packets the lane writes a tick at the lower of
    /// its caps, at least one.
    fn tick_packets(&self, p: &LaneParams) -> usize {
        let mut packets = if self.frames.limit == 0 {
            p.full_packets()
        } else {
            self.frames.limit
        };
        if self.pace.rate > 0.0 {
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                clippy::cast_precision_loss
            )]
            let paced = (self.pace.rate * p.frame_interval as f64 / 1e9) as usize / KCP_MTU;
            packets = packets.min(paced);
        }
        packets.max(1)
    }

    fn frame_note(&self) -> String {
        if self.frames.limit == 0 {
            "full frames again".into()
        } else {
            format!("at most {} packets a frame from now", self.frames.limit)
        }
    }

    /// `sendAcks`: what only acknowledges the peer, one sample, uncapped.
    fn send_acks(&mut self, plane: &mut Plane, p: &LaneParams, write: &mut Write<'_>) -> bool {
        let first = match self.ack_pending.take() {
            Some(f) => f,
            None => match plane
                .acks
                .as_mut()
                .and_then(std::collections::VecDeque::pop_front)
            {
                Some(f) => f,
                None => return false,
            },
        };
        if !p.can_batch(&first.data) {
            let _ = write(&first.data);
            plane.release(first.data);
            return true;
        }
        let buf = std::mem::take(&mut self.ack_buf);
        let Some(acks) = plane.acks.as_mut() else {
            return false;
        };
        let (sample, pending, freed) = batch_sample_up_to(acks, first, buf, p, p.batch_size);
        for b in freed {
            plane.release(b);
        }
        self.ack_pending = pending;
        let _ = write(&sample);
        self.ack_buf = sample;
        true
    }

    /// The delay the line's window takes for the relay's own, ns.
    pub(crate) fn set_line_slack(&mut self, slack: i64) {
        self.line.slack = slack;
    }

    /// `watch`: whether pushes have gone unanswered for the blackout.
    fn watch(&mut self, plane: &mut Plane, p: &LaneParams, now: i64) -> bool {
        let id = plane.rt.as_ref().map(|c| c.id);
        if id != self.seen {
            self.seen = id;
            self.push_since = 0;
            self.dark_since = 0;
            self.pace = Pace::default();
            self.frames = FrameCap::default();
            self.line = self.line.anew();
            // A session starts at KCP's own until its peer has named one.
            self.peer_window = 0;
        }
        let Some(rt) = plane.rt.as_mut() else {
            return false;
        };
        if self.push_since != 0 && rt.last_ack >= self.push_since {
            self.push_since = 0;
        }
        let dark = self.push_since != 0 && now - self.push_since >= p.blackout_after;
        if dark && self.dark_since == 0 {
            self.dark_since = now;
            self.dark_rate = self.pace.sent_rate(now);
            rt.hold(p.probe_every);
            self.sift(plane);
            let mut frames = String::new();
            if self.frames.halve(p.full_packets()) {
                self.resize(plane, p);
                frames = format!(", {}", self.frame_note());
            }
            info!(
                "vp8channel: {}: nothing acknowledged for {}, holding pushes back until the peer answers{}",
                self.name,
                go_millis(now - self.push_since),
                frames
            );
        } else if !dark && self.dark_since != 0 {
            rt.hold(0);
            self.settle(plane, p, now);
            self.dark_since = 0;
            self.frames.forget();
        }
        dark
    }

    /// `settle`: a spell of half the blackout or longer was an SFU that
    /// stopped forwarding: the lane goes on at half of what it wrote.
    fn settle(&mut self, plane: &mut Plane, p: &LaneParams, now: i64) {
        let held = now - self.dark_since;
        let mut after = String::new();
        if held >= p.blackout_after / 2 && self.pace.slow(now, self.dark_rate, p.full_rate()) {
            self.resize(plane, p);
            after = format!(", at most {} KiB/s from now", kib(self.pace.rate));
        }
        info!(
            "vp8channel: {}: the peer answers again after {} dark{}",
            self.name,
            go_millis(held),
            after
        );
    }

    /// `resize`: the send window to what the lane writes in [`CAP_QUEUE`] at
    /// the lower of its caps, never over the transport's own nor over the
    /// peer's: KCP puts no more in flight than the peer has room for, and what
    /// it takes beyond that stands in it in one line.
    fn resize(&self, plane: &mut Plane, p: &LaneParams) {
        let mut segments = self.line.window(self.room_for(p));
        let mut rate = self.pace.rate;
        if self.frames.limit > 0 {
            #[allow(clippy::cast_precision_loss)]
            let frame_rate = (self.frames.limit * KCP_MTU) as f64 * 1e9 / p.frame_interval as f64;
            if rate == 0.0 || frame_rate < rate {
                rate = frame_rate;
            }
        }
        if rate > 0.0 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let w = ((rate * 0.3) as i64).max(0) as usize / KCP_MTU;
            segments = w.max(MIN_CAP_WINDOW).min(segments);
        }
        plane.set_window(segments);
    }

    /// `followLine`: has the line's window look at the round trip; whether the
    /// window changed. In a dark spell there is none to look at: KCP goes on
    /// naming the last one it measured, and the window grew by it all the while.
    fn follow_line(&mut self, plane: &Plane, p: &LaneParams, now: i64) -> bool {
        let Some(rt) = plane.rt.as_ref() else {
            return false;
        };
        if self.dark() {
            self.line.rest();
            return false;
        }
        let (kcp, room) = (rt.sess.kcp(), self.room_for(p));
        let trip = i64::from(kcp.srtt()) * 1_000_000;
        self.line.judge(now, trip, kcp.underway(), room)
    }

    /// `roomFor`: how many segments the transport and the peer let the lane
    /// keep in flight.
    fn room_for(&self, p: &LaneParams) -> usize {
        p.send_window.min(match self.peer_window {
            0 => UNNAMED_WINDOW,
            named => named,
        })
    }

    /// `send`: the next queued packet, batched as far as the transport and
    /// the cap allow.
    fn send(&mut self, plane: &mut Plane, p: &LaneParams, now: i64, write: &mut Write<'_>) -> bool {
        let mut limit = if self.frames.limit == 0 {
            p.full_packets()
        } else {
            self.frames.limit
        };
        let allow = self.pace.allow(now);
        if allow >= 0 {
            if allow == 0 {
                let queued = self.pending.is_some() || !plane.out.is_empty();
                self.pace.held = self.pace.held || queued;
                self.held_back = queued;
                return false;
            }
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let by_credit = (allow as usize / KCP_MTU).max(1);
            limit = by_credit.min(limit);
        }
        let Some(frame) = self.take_fresh(plane, now) else {
            self.held_back = false;
            return false;
        };
        // No publish limiter on the carriers this client rides (only the
        // generic LiveKit engine polices one, olcrtc#26): readyToSend holds.
        let sent_len;
        let wrote_pushes;
        if p.can_batch(&frame.data) {
            let buf = std::mem::take(&mut self.batch_buf);
            let (sample, pending, freed) = batch_sample_up_to(&mut plane.out, frame, buf, p, limit);
            for b in freed {
                plane.release(b);
            }
            self.pending = pending;
            wrote_pushes = write(&sample) && self.note_pushes(plane, &sample);
            sent_len = sample.len();
            self.batch_buf = sample;
        } else {
            wrote_pushes = write(&frame.data) && self.note_pushes(plane, &frame.data);
            sent_len = frame.data.len();
            plane.release(frame.data);
        }
        if wrote_pushes && self.push_since == 0 {
            self.push_since = now;
        }
        self.held_back = false;
        self.pace.wrote(now, sent_len);
        let queued = self.pending.is_some() || !plane.out.is_empty();
        self.pace.held = self.pace.held || (self.pace.rate > 0.0 && queued);
        self.frames.held = self.frames.held || (limit == self.frames.limit && queued);
        true
    }

    /// `sift`: as the lane goes dark, drops the queued pushes and keeps what
    /// answers the peer; the last push dropped is the conn's first probe.
    fn sift(&mut self, plane: &mut Plane) {
        let mut keep = Vec::new();
        for _ in 0..=plane.out_cap {
            let Some(frame) = self.take(plane) else {
                break;
            };
            let n = frame.data.len();
            if n > EPOCH_HDR_LEN + WIRE_CRC_LEN && answers(&frame.data[EPOCH_HDR_LEN..]) {
                keep.push(frame);
                continue;
            }
            if n > EPOCH_HDR_LEN + WIRE_CRC_LEN {
                if let Some(rt) = plane.rt.as_mut() {
                    rt.keep_probe(&frame.data[EPOCH_HDR_LEN..n - WIRE_CRC_LEN]);
                }
            }
            plane.release(frame.data);
        }
        for frame in keep {
            if plane.out.len() < plane.out_cap {
                plane.out.push_back(frame);
            } else {
                plane.release(frame.data);
            }
        }
    }

    /// `takeFresh`: [`DataLane::take`] for a capped lane, dropping pushes
    /// that waited over twice [`CAP_QUEUE`].
    fn take_fresh(&mut self, plane: &mut Plane, now: i64) -> Option<Packet> {
        for _ in 0..=plane.out_cap {
            let frame = self.take(plane)?;
            if (self.pace.rate == 0.0 && self.frames.limit == 0)
                || now - frame.queued <= 2 * CAP_QUEUE
                || (frame.data.len() > EPOCH_HDR_LEN && answers(&frame.data[EPOCH_HDR_LEN..]))
            {
                return Some(frame);
            }
            plane.release(frame.data);
        }
        None
    }

    /// `take`: the carried-over packet or the next queued one.
    fn take(&mut self, plane: &mut Plane) -> Option<Packet> {
        self.pending.take().or_else(|| plane.out.pop_front())
    }

    /// `release`: the carried-over packets back to the pool.
    pub fn release(&mut self, plane: &mut Plane) {
        for p in [self.pending.take(), self.ack_pending.take()]
            .into_iter()
            .flatten()
        {
            plane.release(p.data);
        }
    }

    /// `notePushes`: counts the packets of a written sample that hold a
    /// push, for the frame cap; whether any did.
    fn note_pushes(&mut self, plane: &mut Plane, sample: &[u8]) -> bool {
        if sample.len() <= EPOCH_HDR_LEN {
            return false;
        }
        let (mut found, mut last) = (0i64, 0u32);
        let seen = self.seen.is_some();
        let mut rt = plane.rt.as_mut().filter(|_| seen);
        let frames = &mut self.frames;
        split_kcp_payload(&sample[EPOCH_HDR_LEN..], |packet| {
            if packet.len() < WIRE_CRC_LEN {
                return;
            }
            let st = stamps_of(&packet[..packet.len() - WIRE_CRC_LEN]);
            if !st.pushed {
                return;
            }
            found += 1;
            last = st.push;
            if let Some(rt) = rt.as_mut() {
                frames.pushed(&mut rt.delivery, st.push);
            }
        });
        if found > 0 {
            if let Some(rt) = rt {
                FrameCap::wrote(&mut rt.delivery, last, found);
            }
        }
        found > 0
    }
}

#[allow(clippy::cast_possible_truncation)]
fn kib(rate: f64) -> i64 {
    (rate as i64) >> 10
}

/// `batchSampleUpTo`: `first` and the packets queued behind it in one OLKB
/// sample of at most `limit` packets and [`MAX_PAYLOAD_SIZE`] bytes, into
/// `dst`'s buffer. Returns the sample, the packet that did not fit, and the
/// buffers it emptied (for the plane's free list).
pub fn batch_sample_up_to(
    src: &mut std::collections::VecDeque<Packet>,
    first: Packet,
    dst: Vec<u8>,
    p: &LaneParams,
    limit: usize,
) -> (Vec<u8>, Option<Packet>, Vec<Vec<u8>>) {
    if !p.can_batch(&first.data) {
        return (first.data, None, Vec::new());
    }
    let mut sample = prepare_batch_buffer(dst, src.len(), first.data.len(), limit);
    let mut freed = Vec::new();
    sample.extend_from_slice(&first.data[..EPOCH_HDR_LEN]);
    sample.extend_from_slice(&KCP_BATCH_MAGIC);
    append_batch_packet(&mut sample, &first.data[EPOCH_HDR_LEN..]);
    freed.push(first.data);
    for _ in 1..limit {
        let Some(frame) = src.pop_front() else {
            return (sample, None, freed);
        };
        if frame.data.len() <= EPOCH_HDR_LEN {
            freed.push(frame.data);
            continue;
        }
        let payload = &frame.data[EPOCH_HDR_LEN..];
        if sample.len() + BATCH_LEN_LEN + payload.len() > MAX_PAYLOAD_SIZE {
            return (sample, Some(frame), freed);
        }
        append_batch_packet(&mut sample, payload);
        freed.push(frame.data);
    }
    (sample, None, freed)
}

/// `prepareBatchBuffer`.
fn prepare_batch_buffer(
    mut dst: Vec<u8>,
    queued: usize,
    first_len: usize,
    limit: usize,
) -> Vec<u8> {
    let packet = first_len - EPOCH_HDR_LEN;
    let count = limit.min(queued + 1).max(1);
    let want = (EPOCH_HDR_LEN + KCP_BATCH_MAGIC.len() + count * (BATCH_LEN_LEN + packet))
        .min(MAX_PAYLOAD_SIZE);
    if dst.capacity() < want {
        return Vec::with_capacity(want);
    }
    dst.clear();
    dst
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::line::LINE_START;
    use crate::wire::{epoch_header, split_kcp_payload};
    use olc_kcp::Config;
    use std::collections::VecDeque;
    use std::time::{Duration, Instant};

    fn params() -> LaneParams {
        LaneParams::new(1_000_000_000 / 60, 64, 512)
    }

    fn pk(n: usize, queued: i64) -> Packet {
        let mut data = epoch_header(1, 2, 3).to_vec();
        data.extend(std::iter::repeat_n(0x5a, n));
        Packet { data, queued }
    }

    #[test]
    fn full_packets_and_rate_follow_the_sample_size() {
        let p = params();
        assert_eq!(p.full_packets(), 53, "a sample holds 53 packets, not 64");
        assert!((p.full_rate() - 61440.0 * 60.0).abs() < 1.0);
        assert_eq!(LaneParams::new(1, 1, 512).full_packets(), 1);
    }

    #[test]
    fn a_batch_carries_packets_up_to_the_limit_and_keeps_the_overflow() {
        // transport_test.go:114, :189
        let p = params();
        let full = KCP_MTU + WIRE_CRC_LEN;
        let mut q: VecDeque<Packet> = (0..3).map(|_| pk(full, 0)).collect();
        let (s, pending, freed) = batch_sample_up_to(&mut q, pk(full, 0), Vec::new(), &p, 64);
        assert!(pending.is_none() && q.is_empty() && freed.len() == 4);
        assert_eq!(&s[EPOCH_HDR_LEN..EPOCH_HDR_LEN + 4], b"OLKB");
        let mut n = 0;
        split_kcp_payload(&s[EPOCH_HDR_LEN..], |pkt| {
            assert_eq!(pkt.len(), full);
            n += 1;
        });
        assert_eq!(n, 4);

        let mut q: VecDeque<Packet> = (0..60).map(|_| pk(full, 0)).collect();
        let (s, pending, _) = batch_sample_up_to(&mut q, pk(full, 0), Vec::new(), &p, 64);
        assert!(s.len() <= MAX_PAYLOAD_SIZE);
        assert!(
            pending.is_some(),
            "the packet that did not fit is carried over"
        );
        assert_eq!(q.len(), 60 - p.full_packets());

        let mut q: VecDeque<Packet> = (0..10).map(|_| pk(100, 0)).collect();
        let (_, _, freed) = batch_sample_up_to(&mut q, pk(100, 0), Vec::new(), &p, 4);
        assert_eq!(
            (freed.len(), q.len()),
            (4, 7),
            "a capped lane asks for fewer"
        );

        // A header alone is no batch; one packet with a body is an OLKB of one.
        let (s, ..) = batch_sample_up_to(&mut VecDeque::new(), pk(0, 0), Vec::new(), &p, 64);
        assert_eq!(s.len(), EPOCH_HDR_LEN);
        let (s, ..) = batch_sample_up_to(&mut VecDeque::new(), pk(5, 0), Vec::new(), &p, 64);
        assert_eq!(&s[EPOCH_HDR_LEN..EPOCH_HDR_LEN + 4], b"OLKB");
    }

    #[test]
    fn go_durations() {
        assert_eq!(go_millis(250_000_000), "250ms");
        assert_eq!(go_millis(3_012_400_000), "3.012s");
        assert_eq!(go_millis(3_000_000_000), "3s");
        assert_eq!(go_millis(3_100_000_000), "3.1s");
        assert_eq!(go_millis(61_500_000_000), "1m1.5s");
        assert_eq!(go_millis(0), "0s");
    }

    fn data_plane(now: Instant) -> Plane {
        let mut pl = Plane::new(1024, true, Config::vp8channel_constrained(), now);
        pl.start(epoch_header(1, 2, 3), now);
        pl
    }

    /// A wrapped packet of one push stamped `ts` (the CRC is not read).
    fn push_packet(ts: u32) -> Packet {
        let mut data = epoch_header(1, 2, 3).to_vec();
        data.extend(crate::segment::tests::seg(
            crate::segment::CMD_PUSH,
            ts,
            KCP_MTU as u32 - 24,
        ));
        data.extend([0; 4]);
        Packet { data, queued: 0 }
    }

    #[test]
    fn going_dark_holds_pushes_and_keeps_probing_then_halves_the_pace() {
        // lane_test.go:301
        let now = Instant::now();
        let mut pl = data_plane(now);
        let p = params();
        let mut lane = DataLane::new("data");
        let written = std::cell::RefCell::new(Vec::new());
        let mut write = |s: &[u8]| {
            written.borrow_mut().push(s.len());
            true
        };
        let s = 1_000_000_000i64;
        let tick = s / 60;
        let mut t = 10 * s;
        // A loud lane: a full sample every tick for a second and a half.
        let mut ts = 0u32;
        while t < 10 * s + 3 * s / 2 {
            for _ in 0..p.full_packets() {
                let mut pk = push_packet(ts);
                pk.queued = t;
                pl.out.push_back(pk);
            }
            ts += 16;
            lane.flush(&mut pl, &p, t, &mut write);
            t += tick;
        }
        assert!(!lane.dark());
        // Nothing comes back, KCP resends: three seconds after the first
        // push the lane counts its path dark.
        while !lane.dark() && t < 14 * s {
            for _ in 0..p.full_packets() {
                pl.out.push_back(push_packet(ts));
            }
            lane.flush(&mut pl, &p, t, &mut write);
            t += tick;
        }
        assert!(t >= 13 * s, "dark before the blackout");
        assert!(lane.dark(), "dark after the blackout");
        assert!(pl.rt.as_ref().unwrap().holding());
        let half = p.full_packets() / 2;
        assert_eq!(lane.frames.limit, half, "the frames halve as it goes dark");
        // While dark, a probe goes out each probe interval and no other push.
        let before = written.borrow().len();
        let end = t + 2 * s;
        while t < end {
            lane.flush(&mut pl, &p, t, &mut write);
            t += tick;
        }
        let probes = written.borrow().len() - before;
        assert!(
            (7..=9).contains(&probes),
            "{probes} samples in two dark seconds"
        );
        // An answer brings it back, at half of what it wrote.
        pl.rt.as_mut().unwrap().last_ack = t;
        lane.flush(&mut pl, &p, t, &mut write);
        assert!(!lane.dark());
        assert!(!pl.rt.as_ref().unwrap().holding());
        assert!(lane.pace.rate > 0.0, "a long spell halves the pace");
    }

    #[test]
    fn a_capped_lane_drops_stale_pushes_but_not_answers() {
        // lane_test.go:437
        let now = Instant::now();
        let mut pl = data_plane(now);
        let mut lane = DataLane::new("data");
        lane.pace.rate = 1e9;
        let mut ack = epoch_header(1, 2, 3).to_vec();
        let mut seg = crate::segment::tests::seg(crate::segment::CMD_ACK, 1, 0);
        seg.extend([0; 4]);
        ack.extend(seg);
        pl.out.push_back(pk(100, 0));
        pl.out.push_back(Packet {
            data: ack.clone(),
            queued: 0,
        });
        pl.out.push_back(pk(100, 10 * CAP_QUEUE));
        let t = 10 * CAP_QUEUE + 1;
        assert_eq!(
            lane.take_fresh(&mut pl, t).unwrap().data,
            ack,
            "a stale push is dropped"
        );
        assert_eq!(lane.take_fresh(&mut pl, t).unwrap().queued, 10 * CAP_QUEUE);
        assert!(lane.take_fresh(&mut pl, t).is_none());
    }

    /// Sends 16 KiB messages until the plane takes no more; how many it took.
    fn fill(pl: &mut Plane, now: Instant, ns: i64) -> usize {
        let msg = [7u8; 16 << 10];
        (0..1000)
            .take_while(|_| pl.send(&msg, now, ns).is_ok())
            .count()
    }

    /// A tick of `lane` over a path that loses nothing and takes no time:
    /// what it writes reaches `peer`, whose answers come back. The bytes it
    /// wrote.
    fn tick(
        lane: &mut DataLane,
        (pl, peer): (&mut Plane, &mut Plane),
        p: &LaneParams,
        (now, ns): (Instant, i64),
    ) -> usize {
        let mut samples = Vec::new();
        lane.flush(pl, p, ns, &mut |s| {
            samples.push(s.to_vec());
            true
        });
        for s in &samples {
            split_kcp_payload(&s[EPOCH_HDR_LEN..], |pkt| peer.deliver(pkt, now, ns));
        }
        while peer.read().is_some() {}
        while let Some(answer) = peer.acks.as_mut().and_then(VecDeque::pop_front) {
            pl.deliver(&answer.data[EPOCH_HDR_LEN..], now, ns);
        }
        samples.iter().map(Vec::len).sum()
    }

    #[test]
    fn a_full_lane_keeps_two_ticks_in_front_of_what_is_sent_next() {
        let start = Instant::now();
        let plane = |snd_wnd| {
            let mut pl = Plane::new(1536, true, Config::vp8channel(snd_wnd, 4096), start);
            pl.start(epoch_header(1, 2, 3), start);
            pl
        };
        let (mut pl, mut peer) = (plane(512), plane(4096));
        let p = params();
        let mut lane = DataLane::new("data");
        let at = |i: i64| {
            let ns = i * p.frame_interval;
            (start + Duration::from_nanos(ns as u64), ns)
        };
        let message = (16 << 10) / KCP_MTU + 1;
        // One message until the lane has said how much may wait for it, and
        // no more than KCP puts in flight until the peer has named its
        // window.
        assert_eq!(fill(&mut pl, start, 1), 1);
        let window = |pl: &Plane| pl.rt.as_ref().unwrap().sess.kcp().snd_wnd() as usize;
        assert_eq!(window(&pl), UNNAMED_WINDOW);
        tick(&mut lane, (&mut pl, &mut peer), &p, at(1));
        tick(&mut lane, (&mut pl, &mut peer), &p, at(2));
        assert_eq!(window(&pl), LINE_START, "all that a new line is given");
        // Two ticks of a second's sixty, and the message that crossed the line.
        assert!(fill(&mut pl, at(2).0, at(2).1) > 0);
        assert!(!pl.writable(), "the lane is full and says it is not");
        let bound = UNSENT_TICKS * p.full_packets() + message;
        assert!(
            pl.out.len() <= bound,
            "{} packets in front of the next message, want {bound} at most",
            pl.out.len()
        );
        // A tick takes a sample, and a sender refills what it took: the lane
        // writes full samples for as long as it is asked to.
        let mut written = 0;
        for i in 3..31 {
            written += tick(&mut lane, (&mut pl, &mut peer), &p, at(i));
            assert!(pl.writable(), "tick {i}: the lane took a sample");
            assert!(fill(&mut pl, at(i).0, at(i).1) > 0);
            assert!(pl.out.len() <= bound);
        }
        // Each message's last segment is a short one.
        assert!(
            written >= 28 * p.full_packets() * KCP_MTU * 19 / 20,
            "{written} bytes in 28 ticks: the lane ran short of data"
        );
        // A cap makes the line shorter with it.
        lane.pace.rate = p.full_rate() / 8.0;
        tick(&mut lane, (&mut pl, &mut peer), &p, at(31));
        assert_eq!(
            pl.rt.as_ref().unwrap().max_unsent,
            UNSENT_TICKS * lane.tick_packets(&p)
        );
        assert!(lane.tick_packets(&p) <= p.full_packets() / 8 + 1);
        // A session in place of this one starts as this one did.
        pl.restart(epoch_header(1, 2, 3), at(31).0);
        assert_eq!(window(&pl), UNNAMED_WINDOW);
        assert_eq!(pl.rt.as_ref().unwrap().max_unsent, 1);
        lane.flush(&mut pl, &p, at(32).1, &mut |_| true);
        assert_eq!(window(&pl), UNNAMED_WINDOW, "the last one's peer's is not");
        // It asks for a new line's again once its peer names a window, the one
        // the last peer had too, and before its first tick too.
        for i in 33..35 {
            pl.restart(epoch_header(1, 2, 3), at(i).0);
            pl.rt.as_mut().unwrap().peer_window = 4096;
            lane.flush(&mut pl, &p, at(i).1, &mut |_| true);
            assert_eq!(window(&pl), LINE_START, "session {i}");
        }
    }

    /// A full lane and its peer in virtual time, sixty ticks a second. The
    /// line between them carries 5 Mbit/s, 25 ms each way, and has a queue for
    /// whatever it is given.
    struct OverALine {
        start: Instant,
        p: LaneParams,
        pl: Plane,
        peer: Plane,
        lane: DataLane,
        ticks: i64,
        /// When the line has sent all it holds.
        free: i64,
        /// Samples and answers under way, and when they arrive.
        down: VecDeque<(i64, Vec<u8>)>,
        up: VecDeque<(i64, Vec<u8>)>,
        /// The answers get through.
        answered: bool,
        /// Bytes of messages the peer has read.
        came: usize,
    }

    impl OverALine {
        const RATE: i64 = 5_000_000 / 8;
        const DELAY: i64 = 25_000_000;

        fn new() -> Self {
            let start = Instant::now();
            let plane = || {
                let mut pl = Plane::new(4096, true, Config::vp8channel(4096, 4096), start);
                pl.start(epoch_header(1, 2, 3), start);
                pl
            };
            Self {
                start,
                p: LaneParams::new(1_000_000_000 / 60, 64, 4096),
                pl: plane(),
                peer: plane(),
                lane: DataLane::new("data"),
                ticks: 0,
                free: 0,
                down: VecDeque::new(),
                up: VecDeque::new(),
                answered: true,
                came: 0,
            }
        }

        /// So many ticks of it; the longest the line took for what it held.
        fn run(&mut self, ticks: i64) -> i64 {
            let mut longest = 0;
            for _ in 0..ticks {
                self.ticks += 1;
                let ns = self.ticks * self.p.frame_interval;
                let now = self.start + Duration::from_nanos(ns as u64);
                while let Some((_, s)) = self.down.pop_front_if(|d| d.0 <= ns) {
                    split_kcp_payload(&s[EPOCH_HDR_LEN..], |pkt| self.peer.deliver(pkt, now, ns));
                }
                while let Some(m) = self.peer.read() {
                    self.came += m.len();
                }
                self.peer.update(now, ns);
                for a in self.peer.acks.iter_mut().flat_map(|q| q.drain(..)) {
                    if self.answered {
                        self.up.push_back((ns + Self::DELAY, a.data));
                    }
                }
                while let Some((_, a)) = self.up.pop_front_if(|u| u.0 <= ns) {
                    self.pl.deliver(&a[EPOCH_HDR_LEN..], now, ns);
                }
                fill(&mut self.pl, now, ns);
                self.pl.update(now, ns);
                let (free, down) = (&mut self.free, &mut self.down);
                self.lane.flush(&mut self.pl, &self.p, ns, &mut |s| {
                    *free = (*free).max(ns) + s.len() as i64 * 1_000_000_000 / Self::RATE;
                    down.push_back((*free + Self::DELAY, s.to_vec()));
                    true
                });
                longest = longest.max(self.free - ns);
            }
            longest
        }
    }

    /// The lane asks its session for the round trip and keeps no more under way
    /// than the line takes. By its peer's window alone it has four megabytes
    /// there, seven seconds of the line.
    #[test]
    fn a_lane_keeps_little_in_the_queue_of_a_slow_line() {
        let mut l = OverALine::new();
        l.run(5 * 60);
        let before = l.came;
        let longest = l.run(10 * 60);
        let carried = (l.came - before) as f64 / (10 * OverALine::RATE) as f64;
        assert!(carried >= 0.9, "{carried} of what the line carries");
        assert!(longest <= 250_000_000, "{longest} ns in the line's queue");
    }

    /// While nothing is answered KCP goes on naming the round trip it measured
    /// last, with the window full. That is no line with room in it.
    #[test]
    fn a_dark_lanes_window_stands() {
        let mut l = OverALine::new();
        l.run(5 * 60);
        l.answered = false;
        l.run(4 * 60);
        assert!(l.lane.dark());
        let window = l.lane.line.window(4096);
        l.run(10 * 60);
        assert!(l.lane.dark());
        assert_eq!(l.lane.line.window(4096), window);
        // And after it only by the round trips of its own.
        l.answered = true;
        while l.lane.dark() {
            l.run(1);
        }
        l.run(9);
        assert_eq!(l.lane.line.window(4096), window);
        l.run(60);
        assert_ne!(l.lane.line.window(4096), window);
    }

    /// The frames are raised once their cap has left data waiting, and not
    /// because the pace has.
    #[test]
    fn the_frame_cap_is_held_by_what_it_kept_back_itself() {
        let now = 3_600_000_000_000;
        for (name, limit, queued, rate, held) in [
            ("more than a frame", 8, 20, 0, true),
            ("all of it went", 8, 8, 0, false),
            ("there is no cap", 0, 60, 0, false),
            ("the pace let three out", 8, 20, 70, false),
            ("the pace would have let three out", 2, 20, 70, true),
        ] {
            let mut pl = data_plane(Instant::now());
            let mut lane = DataLane::new("data");
            lane.seen = pl.rt.as_ref().map(|rt| rt.id);
            lane.frames.limit = limit;
            lane.pace.rate = (rate * KCP_MTU) as f64;
            pl.out.extend((0..queued).map(|ts| Packet {
                queued: now,
                ..push_packet(ts)
            }));
            assert!(lane.send(&mut pl, &params(), now, &mut |_| true));
            assert_eq!(lane.frames.held, held, "{name}");
        }
    }

    /// The control plane has no lane to say how much may wait: its window
    /// alone bounds it, from the start.
    #[test]
    fn a_plane_without_a_lane_is_bound_by_its_window_alone() {
        let start = Instant::now();
        let mut pl = Plane::new(2048, false, Config::vp8channel(512, 512), start);
        pl.start(epoch_header(1, 2, 3), start);
        fill(&mut pl, start, 1);
        assert!(pl.rt.as_ref().unwrap().sess.kcp().wait_snd() >= 512);
    }

    #[test]
    fn the_lane_never_asks_for_more_window_than_the_transport_runs_with() {
        // lane_test.go:414
        let now = Instant::now();
        let mut pl = data_plane(now);
        let p = params();
        let mut lane = DataLane::new("data");
        lane.peer_window = 4096;
        lane.line.limit = 4096;
        lane.pace.rate = 1e12;
        lane.resize(&mut pl, &p);
        assert_eq!(pl.rt.as_ref().unwrap().sess.kcp().snd_wnd(), 512);
        lane.pace.rate = 1.0;
        lane.resize(&mut pl, &p);
        assert_eq!(
            pl.rt.as_ref().unwrap().sess.kcp().snd_wnd(),
            MIN_CAP_WINDOW as u32
        );
        lane.pace.rate = 0.0;
        lane.frames.limit = 10;
        lane.resize(&mut pl, &p);
        // 10 packets a frame at 60 fps: 840 KB/s, 252 KB in 300 ms: 180.
        assert_eq!(pl.rt.as_ref().unwrap().sess.kcp().snd_wnd(), 180);
    }
}
