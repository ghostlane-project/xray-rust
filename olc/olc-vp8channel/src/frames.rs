// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The frame size a data lane keeps on a path that loses packets:
//! `vp8channel/frames.go` (issue #12).
//!
//! A peer that puts every frame together and reads them in order holds what
//! follows a lost packet until its repair is in, and only so much of it. It
//! keeps up with so many packets a frame and no more, as a policer lets so
//! many through: over that number the answered share falls as the frames grow
//! and what comes back of a frame stays what it was. The lane counts the
//! packets with a push it writes and the acknowledgements that come back for
//! them ([`DeliveryTrack`]), and [`FrameCap`] keeps its frames at what comes
//! back of them. Every change of the cap is on trial: a cut that does not help
//! is taken back, and so is a raise that hurts.

use crate::segment::{read_u32_le, CMD_ACK, CMD_OFF, CMD_PUSH, LEN_OFF, OVERHEAD, TS_OFF};

/// `deliveryBucketMs`: milliseconds of KCP timestamps per bucket.
pub const DELIVERY_BUCKET_MS: i64 = 250;
/// `minJudgedPushes`: the fewest pushed packets a judgement rests on.
pub const MIN_JUDGED_PUSHES: i64 = 64;
/// `minJudgedFrames`: the fewest frames they came in.
pub const MIN_JUDGED_FRAMES: i64 = 24;
/// `minFramePackets`: the fewest KCP packets a dark spell or a cut leaves a
/// frame.
pub const MIN_FRAME_PACKETS: usize = 4;
/// `lossyShare`: two judgements under it in a row cut full frames to what came
/// back of them.
pub const LOSSY_SHARE: f64 = 0.75;
/// `cappedShare`: the same for a capped lane, which is held tighter: past the
/// edge a packet more costs more than it carries.
pub const CAPPED_SHARE: f64 = 0.9;
/// `firstCut`: how much of what came back of full frames the first cut keeps;
/// more of them comes back than the peer keeps up with, half of it twice.
pub const FIRST_CUT: f64 = 0.8;
/// `cutGain`: the part of what was missing a cut has to bring back, else it is
/// taken back. Where next to nothing got through, twice as much is enough.
pub const CUT_GAIN: f64 = 1.0 / 3.0;
/// `flatBuckets`: for how long what the smaller frames of such a cut read is
/// what the shares are measured by.
pub const FLAT_BUCKETS: i64 = 120;
/// `raiseBuckets`: buckets a cap that holds data back waits for a raise.
pub const RAISE_BUCKETS: i64 = 4;
/// `maxRaiseBuckets`: the longest that wait grows as raises are taken back.
pub const MAX_RAISE_BUCKETS: i64 = 64;
/// `cleanShare`: frames of a size that read it until the losses came go back
/// to it with the first judgement that reads so again.
pub const CLEAN_SHARE: f64 = 0.95;

const BUCKETS: usize = 32;

/// `stampClock`: kcp-go's u32 millisecond stamps as a count that keeps
/// rising, each read as the signed difference from the newest one pushed.
/// Only what this end pushed moves it: the stamps that come back are what
/// their sender wrote there.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StampClock {
    newest: i64,
    seen: bool,
}

impl StampClock {
    /// `at`: `ts` on the rising count.
    #[must_use]
    pub fn at(&self, ts: u32) -> i64 {
        if !self.seen {
            return i64::from(ts);
        }
        // Go: uint32(c.newest) truncates, int32(...) is the signed difference.
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        let diff = ts.wrapping_sub(self.newest as u32) as i32;
        self.newest + i64::from(diff)
    }

    /// `pushed`: moves the count on to `ts`, the stamp of a push.
    pub fn pushed(&mut self, ts: u32) {
        self.newest = self.newest.max(self.at(ts));
        self.seen = true;
    }
}

/// `delivery`: what became of the packets of some frames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Delivery {
    /// The packets with a push that went out.
    pub pushes: i64,
    /// The packets of acknowledgements that came back for them.
    pub acks: i64,
    /// The frames they went out in.
    pub frames: i64,
    /// The sum of every push's own frame size: over `pushes` it is the frame
    /// the average packet went out in, for the many small frames between the
    /// pages of a browser say nothing of how the big ones fare.
    pub sizes: i64,
}

impl Delivery {
    /// A packet with a push.
    pub const PUSH: Self = Self::of(1, 0);
    /// A packet that acknowledges one.
    pub const ACK: Self = Self::of(0, 1);

    const fn of(pushes: i64, acks: i64) -> Self {
        Self {
            pushes,
            acks,
            frames: 0,
            sizes: 0,
        }
    }

    fn add(&mut self, o: Self) {
        self.pushes += o.pushes;
        self.acks += o.acks;
        self.frames += o.frames;
        self.sizes += o.sizes;
    }

    /// `share`: the share of the pushed packets that got through and back.
    #[allow(clippy::cast_precision_loss)]
    fn share(&self) -> f64 {
        self.acks as f64 / self.pushes as f64
    }

    /// `fills`: whether it is enough for so many judgements.
    fn fills(&self, judgements: i64) -> bool {
        self.pushes >= judgements * MIN_JUDGED_PUSHES
            && self.frames >= judgements * MIN_JUDGED_FRAMES
    }

    /// `frame`: how many packets the frame of the average packet held.
    #[allow(clippy::cast_precision_loss)]
    fn frame(&self) -> f64 {
        self.sizes as f64 / self.pushes as f64
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct DeliveryBucket {
    id: i64,
    delivery: Delivery,
}

/// `deliveryTrack`: pushes sent and acknowledgements back, both under the
/// timestamp of the packet's last push (an acknowledgement echoes it).
///
/// Pushes go out in timestamp order and acknowledgements come back nearly so:
/// a frame that waits for the repair of a packet is answered after the ones
/// that passed it ([`crate::rtp_reader`]), by as much as a gap is held open.
/// So once an acknowledgement is back for the bucket after the next, a bucket
/// has all it is going to get, whatever the round trip.
#[derive(Debug, Clone, Default)]
pub struct DeliveryTrack {
    clock: StampClock,
    buckets: [DeliveryBucket; BUCKETS],
    newest_ack: i64,
}

impl DeliveryTrack {
    /// `count`: adds `d` under the push timestamp `ts`, returns its bucket. An
    /// acknowledgement for a time nothing was pushed at yet, or for a bucket
    /// already judged or reused, is dropped.
    pub fn count(&mut self, ts: u32, d: Delivery) -> i64 {
        if d.pushes > 0 {
            self.clock.pushed(ts);
        }
        let at = self.clock.at(ts);
        let id = at / DELIVERY_BUCKET_MS + 1;
        if !self.clock.seen || at < 0 || at > self.clock.newest {
            return id;
        }
        if d.acks > 0 {
            self.newest_ack = self.newest_ack.max(id);
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let b = &mut self.buckets[(id % BUCKETS as i64) as usize];
        if b.id != id {
            if d.pushes == 0 || id < b.id {
                return id;
            }
            *b = DeliveryBucket {
                id,
                ..DeliveryBucket::default()
            };
        }
        b.delivery.add(d);
        id
    }

    /// `take`: clears the buckets that have all they are going to get, those
    /// from before the one in front of the newest acknowledged, and returns
    /// what those from `from` on hold.
    pub fn take(&mut self, from: i64) -> Delivery {
        let mut d = Delivery::default();
        if self.newest_ack == 0 {
            return d;
        }
        let before = self.newest_ack - 1;
        for b in &mut self.buckets {
            if b.id == 0 || b.id >= before {
                continue;
            }
            if b.id >= from {
                d.add(b.delivery);
            }
            *b = DeliveryBucket::default();
        }
        d
    }
}

/// `frameCap`: the most KCP packets a data lane puts in one frame, what the
/// path and the peer keep up with where that is less than a full frame.
#[derive(Debug, Clone, Copy, Default)]
pub struct FrameCap {
    /// The cap, 0 for none, in force since the bucket `changed_at`.
    pub limit: usize,
    /// The newest bucket a push went out in.
    newest: i64,
    /// The first bucket whose pushes all went out under the current limit.
    since: i64,
    changed_at: i64,
    /// The evidence gathered from there.
    seen: Delivery,
    /// The cap left data queued since it last changed: one that did not is not
    /// raised, so a lane that went quiet does not start its next transfer over
    /// the edge.
    pub held: bool,
    /// What the last judgement of this size saw if it read as lossy: one such
    /// reading is a run of bad luck as often as it is a lossy path.
    lossy: Option<Delivery>,
    /// A judgement of this size has read clean.
    clean: bool,
    /// The size a change on trial was made from, more than the cap for a cut
    /// and less for a raise, 0 with none on trial.
    tried_from: usize,
    /// The share a cut was made at.
    cut_share: f64,
    /// What the next raise waits, 0 for [`RAISE_BUCKETS`].
    wait: i64,
    /// The size that read clean until the losses came, 0 for none.
    home: usize,
    /// The share smaller frames read when they did not help: what the path
    /// answers whatever their size, taken for that until `flat_until`.
    flat: f64,
    flat_until: i64,
}

fn or(a: usize, b: usize) -> usize {
    if a == 0 {
        b
    } else {
        a
    }
}

impl FrameCap {
    /// `pushed`: a packet with a push went out under `ts`.
    pub fn pushed(&mut self, track: &mut DeliveryTrack, ts: u32) {
        self.newest = self.newest.max(track.count(ts, Delivery::PUSH));
    }

    /// `wrote`: the frame `packets` pushes went out in, under its last stamp.
    pub fn wrote(track: &mut DeliveryTrack, ts: u32, packets: i64) {
        track.count(
            ts,
            Delivery {
                frames: 1,
                sizes: packets * packets,
                ..Delivery::default()
            },
        );
    }

    /// `forget`: drops the evidence gathered so far and what was pushed before
    /// now: the lane came back from a dark spell, which says nothing of how
    /// lossy the path is.
    pub fn forget(&mut self) {
        self.seen = Delivery::default();
        self.lossy = None;
        self.since = self.newest + 1;
        self.tried_from = 0;
    }

    /// `halve`: as the lane goes dark, down to [`MIN_FRAME_PACKETS`]; reports
    /// whether the cap changed. It grows back from there, a quarter at a time:
    /// what read clean before the spell says nothing after it.
    pub fn halve(&mut self, full: usize) -> bool {
        let before = self.limit;
        self.set((or(before, full) / 2).max(MIN_FRAME_PACKETS), full);
        self.home = 0;
        self.wait = 0;
        self.forget();
        self.limit != before
    }

    /// `set`: puts a cap in force, none at `full` or over it.
    fn set(&mut self, limit: usize, full: usize) {
        self.limit = if limit >= full { 0 } else { limit };
        self.since = self.newest + 1;
        self.changed_at = self.newest;
        self.held = false;
        self.lossy = None;
        self.clean = false;
        self.tried_from = 0;
    }

    /// `judge`: weighs what came back of the packets whose answers are all in
    /// and changes the cap when there is enough of it. `full` is how many
    /// packets a sample holds. The share judged, and whether the cap changed.
    pub fn judge(&mut self, track: &mut DeliveryTrack, full: usize) -> (f64, bool) {
        self.seen.add(track.take(self.since));
        let size = or(self.limit, full);
        let on_trial = self.tried_from > size;
        let need = if on_trial { 2 } else { 1 };
        if !self.seen.fills(need) {
            return (0.0, false);
        }
        if on_trial && !self.helps(self.seen.share()) && !self.seen.fills(2 * need) {
            // Taken back, a cut is not made again for the next half a minute.
            return (0.0, false);
        }
        let (d, before) = (std::mem::take(&mut self.seen), self.limit);
        if d.acks == 0 {
            // A relay that stopped forwarding for a while, and no loss: the
            // lane's dark spells deal with that.
            self.lossy = None;
            return (0.0, false);
        }
        let share = self.weigh(d, size, full);
        (share, self.limit != before)
    }

    /// `weigh`: decides over the cap by what became of frames of up to `size`
    /// packets, and returns the share it decided by.
    fn weigh(&mut self, mut d: Delivery, size: usize, full: usize) -> f64 {
        let share = d.share();
        // The best the path can be expected to do.
        let best = if self.newest < self.flat_until {
            self.flat
        } else {
            1.0
        };
        let (clean, from) = (share >= CLEAN_SHARE * best, self.tried_from);
        let line = if self.limit == 0 {
            LOSSY_SHARE
        } else {
            CAPPED_SHARE
        };
        // A cap is for the big frames: the losses of small ones it would leave
        // as they are.
        #[allow(clippy::cast_precision_loss)]
        let big = 2.0 * d.frame() >= size as f64;
        self.tried_from = 0;
        let before = self.lossy.take();
        let (lossy, raised) = (big && share < line * best, from > 0 && from < size);
        if from > size && !self.helps(share) {
            self.set(from, full);
            self.home = 0;
            self.flat = share;
            self.flat_until = self.newest + FLAT_BUCKETS;
        } else if lossy && raised {
            self.set(from, full);
            self.wait = (2 * self.wait.max(RAISE_BUCKETS)).min(MAX_RAISE_BUCKETS);
        } else if lossy {
            self.lossy = Some(d);
            if let Some(before) = before {
                d.add(before);
                if size > MIN_FRAME_PACKETS {
                    self.cut(&d, size, full);
                } else {
                    // What the path answers of the smallest frames it answers
                    // of any: the raises are measured by that.
                    self.lossy = None;
                    self.flat = d.share();
                    self.flat_until = self.newest + FLAT_BUCKETS;
                }
            }
        } else if share >= CLEAN_SHARE && self.home > size {
            self.set(self.home, full);
            self.home = 0;
        } else {
            self.clean = self.clean || big && clean;
            self.raise(size, full, raised);
        }
        d.share()
    }

    /// `helps`: whether a share is worth the cut on trial.
    fn helps(&self, share: f64) -> bool {
        let gain = self.cut_share + (1.0 - self.cut_share) * CUT_GAIN;
        share >= gain.min(2.0 * self.cut_share)
    }

    /// `raise`: lets the frames, of up to `size` packets now, grow by a
    /// quarter if the cap has held data back for long enough. `worked` says
    /// that the raise before has just come through its trial.
    fn raise(&mut self, size: usize, full: usize, worked: bool) {
        if worked {
            self.wait = 0;
        }
        if self.held && self.newest - self.changed_at >= self.wait.max(RAISE_BUCKETS) {
            self.set(size + (size / 4).max(1), full);
            self.tried_from = size;
        }
    }

    /// `cut`: caps the frames, of up to `size` packets now, at what came back
    /// of them.
    fn cut(&mut self, d: &Delivery, size: usize, full: usize) {
        let mut back = d.share() * d.frame();
        if self.limit == 0 {
            back *= FIRST_CUT;
        }
        if self.clean {
            self.home = size;
        }
        // Go's int(back): truncation.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        self.set((back as usize).max(MIN_FRAME_PACKETS).min(size - 1), full);
        self.tried_from = size;
        self.cut_share = d.share();
        self.wait = 0;
    }
}

/// `packetStamp`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PacketStamp {
    /// The last push's ts.
    pub push: u32,
    /// The last acknowledgement's ts.
    pub ack: u32,
    /// A push was there.
    pub pushed: bool,
    /// An acknowledgement was there.
    pub acked: bool,
}

/// `stampsOf`: walks a KCP packet; a length longer than what is left ends
/// the walk.
#[must_use]
pub fn stamps_of(mut segs: &[u8]) -> PacketStamp {
    let mut st = PacketStamp::default();
    while segs.len() >= OVERHEAD {
        let ts = read_u32_le(segs, TS_OFF);
        match segs[CMD_OFF] {
            CMD_PUSH => {
                st.push = ts;
                st.pushed = true;
            }
            CMD_ACK => {
                st.ack = ts;
                st.acked = true;
            }
            _ => {}
        }
        let size = read_u32_le(segs, LEN_OFF) as usize;
        let rest = &segs[OVERHEAD..];
        if size > rest.len() {
            break;
        }
        segs = &rest[size..];
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::segment::tests::seg;

    fn delivery(pushes: i64, acks: i64) -> Delivery {
        Delivery {
            pushes,
            acks,
            ..Delivery::default()
        }
    }

    /// A frame that waits for the repair of a packet is answered after the
    /// ones that passed it, so an answer for the next bucket does not close
    /// this one.
    #[test]
    fn delivery_track_judges_a_bucket_once_one_after_the_next_is_answered() {
        let mut track = DeliveryTrack::default();
        let at: u32 = 10_000;
        let bucket = i64::from(at) / DELIVERY_BUCKET_MS + 1;
        for i in 0..8u32 {
            assert_eq!(track.count(at + i, Delivery::PUSH), bucket);
        }
        track.count(at, delivery(0, 2));
        track.count(at + 250, Delivery::PUSH);
        track.count(at + 250, Delivery::ACK);
        assert_eq!(
            track.take(0),
            Delivery::default(),
            "judged with only the next bucket answered"
        );
        // The repaired frame's.
        track.count(at, Delivery::ACK);
        track.count(at + 500, Delivery::PUSH);
        track.count(at + 500, Delivery::ACK);
        assert_eq!(track.take(0), delivery(8, 3));
        assert_eq!(
            track.take(0),
            Delivery::default(),
            "a bucket is judged once"
        );
        // From before `from` they are cleared, not counted.
        track.count(at + 750, delivery(5, 5));
        track.count(at + 1250, Delivery::PUSH);
        track.count(at + 1250, Delivery::ACK);
        assert_eq!(track.take(bucket + 4), Delivery::default());
        assert_eq!(track.take(0), Delivery::default());
    }

    /// What stands in an acknowledgement is its sender's to say, and anyone in
    /// the room can send one.
    #[test]
    fn delivery_track_takes_only_the_stamps_of_its_pushes() {
        const AT: u32 = 1_000_000;
        for (name, pushed, acked) in [
            ("nothing went out yet", None, [0, 0x8000_0001]),
            (
                "older than the session",
                Some(AT),
                [0xFFFF_0000, 0x8000_0001 + AT],
            ),
            ("not sent yet", Some(AT), [AT + 250, AT + i32::MAX as u32]),
        ] {
            let mut track = DeliveryTrack::default();
            if let Some(ts) = pushed {
                track.count(ts, Delivery::PUSH);
            }
            let clock = track.clock;
            for ts in acked {
                track.count(ts, Delivery::ACK);
            }
            assert_eq!((track.newest_ack, track.clock), (0, clock), "{name}");
        }
    }

    #[test]
    fn stamp_clock_unwraps_across_the_wrap() {
        let mut c = StampClock::default();
        c.pushed(u32::MAX - 10);
        assert_eq!(c.newest, i64::from(u32::MAX - 10));
        c.pushed(5);
        assert_eq!(c.newest, i64::from(u32::MAX) + 6);
        // An older stamp reads as before the newest, not 49 days ahead.
        c.pushed(u32::MAX - 20);
        assert_eq!(c.newest, i64::from(u32::MAX) + 6);
        assert_eq!(c.at(u32::MAX - 20), i64::from(u32::MAX - 20));
    }

    #[test]
    fn delivery_track_judges_the_wrapped_buckets_in_order() {
        let mut track = DeliveryTrack::default();
        let before = u32::MAX - 100;
        track.count(before, delivery(10, 0));
        track.count(before.wrapping_add(400), Delivery::PUSH);
        track.count(before, delivery(0, 10));
        track.count(before.wrapping_add(400), Delivery::ACK);
        assert_eq!(track.take(0), delivery(10, 10));
    }

    /// A full frame in the tests of the cap, in KCP packets.
    const FULL: usize = 53;

    /// `capDrive`: writes frames under a cap to a path, as a lane with more to
    /// send than the cap lets out.
    #[derive(Default)]
    struct CapDrive {
        cap: FrameCap,
        track: DeliveryTrack,
        ts: u32,
    }

    impl CapDrive {
        /// Fifteen frames a bucket, sixty a second, for so many buckets.
        /// `path` is the share it answers of frames of a size. The size of
        /// every bucket's frames.
        fn over(&mut self, buckets: usize, path: impl Fn(usize) -> f64) -> Vec<usize> {
            let mut sizes = Vec::with_capacity(buckets);
            for _ in 0..buckets {
                self.ts += 250;
                let size = or(self.cap.limit, FULL);
                sizes.push(size);
                for _ in 0..15 {
                    for _ in 0..size {
                        self.cap.pushed(&mut self.track, self.ts);
                    }
                    FrameCap::wrote(&mut self.track, self.ts, size as i64);
                }
                self.cap.held = self.cap.limit > 0;
                let back = (path(size) * (15 * size) as f64 + 0.5) as i64;
                self.track.count(self.ts, delivery(0, back));
                self.cap.judge(&mut self.track, FULL);
            }
            sizes
        }
    }

    /// Answers the same share whatever the size of the frames.
    fn flat(share: f64) -> impl Fn(usize) -> f64 {
        move |_| share
    }

    /// Answers up to `edge` packets a frame and nothing of what is over it: a
    /// policer, or a peer that keeps up with so many.
    fn edge(edge: usize) -> impl Fn(usize) -> f64 {
        move |size| (edge as f64 / size as f64).min(1.0)
    }

    fn smallest(sizes: &[usize]) -> usize {
        *sizes.iter().min().unwrap()
    }

    fn mean(sizes: &[usize]) -> f64 {
        sizes.iter().sum::<usize>() as f64 / sizes.len() as f64
    }

    /// Once a stamp from the future had moved the clock, every bucket was
    /// judged before its answers were in and no cap was ever put on again.
    #[test]
    fn frame_cap_goes_on_after_a_stamp_from_the_future() {
        let mut d = CapDrive::default();
        d.over(4, flat(1.0));
        d.track.count(d.ts + 3_600_000, Delivery::ACK);
        let sizes = d.over(40, edge(16));
        assert_ne!(d.cap.limit, 0, "{sizes:?}");
        assert!(mean(&sizes[20..]) <= 24.0, "{sizes:?}");
    }

    /// A line of half a megabit answers one packet in a hundred of full frames,
    /// thirty times what it carries. That is still an answer, and frames of
    /// which it answers ten times the share stay, though four fifths of those
    /// are lost as well.
    #[test]
    fn frame_cap_holds_on_a_path_that_carries_next_to_nothing() {
        for carried in [0.3, 0.6, 1.1] {
            let path = |size: usize| carried / size as f64; // packets a frame
            let mut d = CapDrive::default();
            d.over(24, path);
            let sizes = d.over(240, path);
            let most = *sizes.iter().max().unwrap();
            assert!(
                mean(&sizes) <= 1.5 * MIN_FRAME_PACKETS as f64 && most <= 2 * MIN_FRAME_PACKETS,
                "{carried} packets of a frame get through: {sizes:?}"
            );
        }
    }

    /// Over the edge what comes back of a frame stays the same, so that is
    /// where the cap goes, and it stays about there, however far under a full
    /// frame it is.
    #[test]
    fn frame_cap_follows_what_the_path_keeps_up_with() {
        for at in [36, 26, 16, 8] {
            let mut d = CapDrive::default();
            d.over(40, edge(at));
            let sizes = d.over(240, edge(at));
            let (mean, want) = (mean(&sizes), at as f64);
            assert!(
                (0.8 * want..=1.15 * want).contains(&mean),
                "edge {at}: frames of {mean:.1} packets on average over a minute: {sizes:?}"
            );
            let over = sizes
                .iter()
                .filter(|s| **s as f64 > 1.15 * want + 1.0)
                .count();
            assert!(
                over <= sizes.len() / 10,
                "edge {at}: over it for {over} buckets: {sizes:?}"
            );
        }
    }

    /// Answers a frame if each of its packets arrives, and what came of it if
    /// the answer does: a peer that reads whole frames only, on a relay that
    /// repairs nothing.
    fn whole(arrives: f64) -> impl Fn(usize) -> f64 {
        move |size| arrives.powi(size as i32 + 1)
    }

    /// What comes back of full frames there says one packet a frame or two,
    /// and one is answered no better than `CAPPED_SHARE`, so frames that small
    /// were never raised again.
    #[test]
    fn frame_cap_comes_off_the_smallest_frames() {
        for arrives in [0.96, 0.95, 0.94] {
            for clean in [0, 20] {
                let mut d = CapDrive::default();
                d.over(clean, flat(1.0)); // before the losses came
                let sizes = d.over(280, whole(arrives));
                assert_eq!(smallest(&sizes), MIN_FRAME_PACKETS, "{arrives}: {sizes:?}");
                let low = sizes.iter().position(|s| *s == MIN_FRAME_PACKETS).unwrap();
                let after = &sizes[low..];
                let mean = mean(after);
                assert!(
                    mean >= 1.25 * MIN_FRAME_PACKETS as f64 && after.iter().all(|s| *s <= 24),
                    "{arrives}: frames of {mean:.1} packets on average: {after:?}"
                );
            }
        }
    }

    /// The cap goes up a quarter at a time and then lifts.
    #[test]
    fn frame_cap_lets_go_once_the_path_is_clean() {
        let mut d = CapDrive::default();
        d.over(40, edge(16));
        assert_ne!(d.cap.limit, 0);
        let sizes = d.over(100, flat(1.0));
        assert_eq!(d.cap.limit, 0, "still capped after 25 s: {sizes:?}");
        for w in sizes.windows(2) {
            assert!(
                w[1] >= w[0] && (w[1] <= w[0] + (w[0] / 4).max(1) || w[1] == FULL),
                "from {} to {}",
                w[0],
                w[1]
            );
        }
    }

    /// Frames that came back whole until a burst of losses do so after it, and
    /// the lane is not left to raise them a quarter at a time.
    #[test]
    fn frame_cap_goes_back_once_a_burst_is_over() {
        let mut d = CapDrive::default();
        d.over(20, flat(1.0));
        d.over(6, edge(16));
        assert_ne!(d.cap.limit, 0, "no cap a second and a half into the losses");
        let sizes = d.over(20, flat(1.0));
        let back = sizes.iter().position(|s| *s == FULL);
        assert!(back.is_some_and(|at| at <= 10), "late: {sizes:?}");
    }

    /// Where the losses have come to stay the size that read clean before them
    /// is tried once.
    #[test]
    fn frame_cap_goes_back_only_once() {
        let mut d = CapDrive::default();
        d.over(20, flat(1.0));
        d.over(40, edge(16));
        let sizes = d.over(240, edge(16));
        assert!(sizes.iter().all(|s| *s <= 24), "{sizes:?}");
    }

    /// A path that loses the same share of small frames as of big ones gets
    /// its big ones back, and is asked again half a minute later, not sooner.
    #[test]
    fn frame_cap_takes_back_a_cut_that_does_not_help() {
        for share in [0.7, 0.5, 0.2] {
            let mut d = CapDrive::default();
            d.over(16, flat(share)); // the cut and its trial
            let sizes = d.over(FLAT_BUCKETS as usize - 20, flat(share));
            assert_eq!(smallest(&sizes), FULL, "share {share}: {sizes:?}");
            let sizes = d.over(40, flat(share));
            assert_ne!(smallest(&sizes), FULL, "share {share}: not asked again");
        }
    }

    /// A peer that reads every packet by itself answers 0.83 of what goes out
    /// at five packets lost in a hundred with nothing repaired, and there is
    /// nothing for smaller frames to help.
    #[test]
    fn frame_cap_stays_off_a_path_that_loses_a_little() {
        for share in [1.0, 0.96, 0.89, 0.83, 0.77] {
            let sizes = CapDrive::default().over(240, flat(share));
            assert_eq!(smallest(&sizes), FULL, "share {share}");
        }
    }

    /// A dark spell halves the frames, and a path that never answers more than
    /// it does now still gets its full ones back.
    #[test]
    fn frame_cap_comes_back_from_a_dark_spell_on_a_lossy_path() {
        for share in [1.0, 0.9, 0.8, 0.6] {
            let mut d = CapDrive::default();
            d.over(4, flat(share));
            assert!(d.cap.halve(FULL));
            assert_eq!(d.cap.limit, FULL / 2);
            let sizes = d.over(200, flat(share));
            assert_eq!(sizes.last(), Some(&FULL), "share {share}: {sizes:?}");
        }
    }

    /// One bad reading is bad luck.
    #[test]
    fn frame_cap_waits_for_a_second_lossy_reading() {
        let mut d = CapDrive::default();
        for _ in 0..20 {
            d.over(2, flat(0.3)); // one judgement's worth
            assert_eq!(smallest(&d.over(8, flat(1.0))), FULL);
        }
    }

    /// A peer that reads whole frames only answers 0.3 of one run of full
    /// frames and 0.7 of the next. The cut goes by both, and one bad run after
    /// it does not say that smaller frames are no help.
    #[test]
    fn frame_cap_decides_by_more_than_one_run() {
        let mut d = CapDrive::default();
        d.over(2, flat(0.3));
        d.over(4, flat(0.7));
        assert_eq!(d.cap.limit, 21, "half of a full frame came back");
        d.over(4, flat(0.5));
        let sizes = d.over(10, flat(0.95));
        assert!(sizes.iter().all(|&s| s < FULL), "taken back: {sizes:?}");
    }

    /// A lane that has gone quiet writes a packet now and then and gets all of
    /// them back, which says nothing of how a full frame would fare.
    #[test]
    fn frame_cap_stays_while_it_holds_nothing_back() {
        let mut d = CapDrive::default();
        d.over(40, edge(16));
        let limit = d.cap.limit;
        assert_ne!(limit, 0);
        d.cap.held = false;
        for _ in 0..400 {
            d.ts += 250;
            for _ in 0..5 {
                d.cap.pushed(&mut d.track, d.ts);
                FrameCap::wrote(&mut d.track, d.ts, 1);
            }
            d.track.count(d.ts, delivery(0, 5));
            d.cap.judge(&mut d.track, FULL);
        }
        assert_eq!(d.cap.limit, limit);
    }

    /// The pages of a browser are a few full frames among many small ones that
    /// come back whole, and the cap goes by the full ones; a lane that writes
    /// nothing but small frames has nothing to cut.
    #[test]
    fn frame_cap_is_for_the_big_frames() {
        let drive = |big: usize| {
            let (mut f, mut track, mut ts) = (FrameCap::default(), DeliveryTrack::default(), 0);
            for _ in 0..12 {
                ts += 250;
                for size in [big, 1, 1, 1, 1, 1, 1, big, 1, 1, 1, 1, 1] {
                    for _ in 0..size {
                        f.pushed(&mut track, ts);
                    }
                    FrameCap::wrote(&mut track, ts, size as i64);
                }
                let back = 11 + 2 * big.min(big / 4 + 4);
                track.count(ts, delivery(0, back as i64));
                f.judge(&mut track, FULL);
                if f.limit > 0 {
                    break;
                }
            }
            f.limit
        };
        let limit = drive(48);
        assert!(
            (8..=16).contains(&limit),
            "{limit} where 16 came back of 48"
        );
        assert_eq!(drive(10), 0, "frames of 10 that lose a third");
    }

    #[test]
    fn halving_as_the_lane_goes_dark_and_forgetting() {
        let mut f = FrameCap::default();
        let mut track = DeliveryTrack::default();
        f.pushed(&mut track, 10_000);
        let newest = f.newest;
        // A probe goes out with the stamp it was held back with.
        f.pushed(&mut track, 9_000);
        assert_eq!(f.newest, newest);
        f.seen = delivery(50, 1);
        f.lossy = Some(delivery(64, 20));
        (f.home, f.wait) = (48, 8);
        assert!(f.halve(64));
        assert_eq!((f.limit, f.seen, f.lossy), (32, Delivery::default(), None));
        assert_eq!((f.home, f.wait), (0, 0), "it goes up from here by itself");
        assert_eq!(f.since, f.newest + 1);
        while f.limit > MIN_FRAME_PACKETS {
            f.halve(64);
        }
        assert!(!f.halve(64), "at the floor nothing changes");
        assert_eq!(f.limit, MIN_FRAME_PACKETS);
        let mut single = FrameCap::default();
        assert!(!single.halve(1), "a lane that writes one packet a frame");
        assert_eq!(single.limit, 0);
    }

    /// A lossless path over the instant kcp-go's millisecond clock wraps, 49.7
    /// days into a process: no bucket is judged before its answers are in.
    #[test]
    fn frame_cap_keeps_full_frames_across_the_clock_wrap() {
        for start in [1_000_000, u32::MAX - 5000] {
            let (mut f, mut track) = (FrameCap::default(), DeliveryTrack::default());
            for step in 0..600u32 {
                let ts = start.wrapping_add(step * 50);
                for _ in 0..20 {
                    f.pushed(&mut track, ts);
                }
                FrameCap::wrote(&mut track, ts, 20);
                if step >= 3 {
                    track.count(ts.wrapping_sub(150), delivery(0, 20));
                }
                f.judge(&mut track, 64);
            }
            assert_eq!(f.limit, 0, "from {start}");
        }
    }

    #[test]
    fn stamps_of_reads_the_last_push_and_ack() {
        let mut p = seg(CMD_ACK, 7, 0);
        p.extend(seg(CMD_ACK, 9, 0));
        p.extend(seg(CMD_PUSH, 11, 3));
        p.extend(seg(CMD_PUSH, 12, 0));
        let st = stamps_of(&p);
        assert_eq!(
            st,
            PacketStamp {
                push: 12,
                ack: 9,
                pushed: true,
                acked: true
            }
        );
        // A hostile length ends the walk where it stands.
        let mut bad = seg(CMD_ACK, 1, 0);
        bad.extend(seg(CMD_PUSH, 2, 0));
        bad[OVERHEAD + LEN_OFF] = 0xff;
        bad.extend(seg(CMD_PUSH, 3, 0));
        assert_eq!(stamps_of(&bad).push, 2);
    }
}
