// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! How much a data lane may have under way for the line in front of its peer:
//! `vp8channel/line.go`.
//!
//! A lane whose peer is on a slower line, a phone's mobile network as often as
//! not, has what it keeps under way stand in that line's queue. 1024 segments
//! are a second of a line of 10 Mbit/s: a second in front of every page opened
//! next to a transfer, and long enough for KCP's timers to take what stands
//! there for lost and send it again, a third of all that went out in a
//! laboratory room. A window that fits such a line, on the other hand, is a
//! third of what a path of 300 ms has under way.
//!
//! So the window follows the round trip, and only while it is what holds the
//! lane back. A round trip that stays `LINE_QUEUED` over the shortest one seen
//! is a queue, and the window becomes what brings it to `LINE_AIM`. Up to
//! there it grows: it doubles while the round trip stays within `LINE_CLEAR`
//! and has never met a queue, and goes on by a quarter once it has, by an
//! eighth beyond `LINE_CLEAR` and while it is under twice `MIN_CAP_WINDOW`.
//! More than that at a time would put a slow line's round trip past KCP's
//! timers in one step.
//!
//! A round trip that is still that long after cuts that took half of the
//! window, and did not get shorter by half of what they should have brought,
//! is no queue of the lane's: the path is longer than it was, a phone in
//! another cell. It becomes the shortest one, and the window is what it was
//! before the cuts. Smaller cuts say little: a line that drops what its queue
//! has no room for keeps the round trip of a full queue until the window fits.
//! And no cut goes under `MIN_CAP_WINDOW`, so there the round trip is taken for
//! the path's as it is: a phone that comes from a line of 1 Mbit/s to a fast one
//! 150 ms longer would stay at that window for the rest of the session.

use crate::lane::MIN_CAP_WINDOW;

const MILLISECOND: i64 = 1_000_000;

/// `lineQueued`.
const LINE_QUEUED: i64 = 120 * MILLISECOND;
/// `lineAim`.
const LINE_AIM: i64 = 80 * MILLISECOND;
/// `lineClear`.
const LINE_CLEAR: i64 = 60 * MILLISECOND;
/// `lineStart`: the window of a session that knows nothing of its line.
pub(crate) const LINE_START: usize = 256;
/// `lineSettle`: a window is judged once it has held the lane back for a round
/// trip as long as the one measured just then, and this long after that: until
/// then the round trip is that of the window before it. A peer that reads its
/// packets strictly in order answers nothing behind a lost one for half a
/// second, and then everything at once: the round trip jumps, it is the wait's
/// and not the line's, and the wait here begins again.
const LINE_SETTLE: i64 = 100 * MILLISECOND;
/// `lineLook`: how long the round trip must not once come near the shortest
/// one to be a queue: one that waits for the repair of lost packets does.
const LINE_LOOK: i64 = 250 * MILLISECOND;

/// `lineWindow`: how many segments a data lane may have under way for the line
/// in front of its peer. Times are nanoseconds.
#[derive(Debug, Clone, Copy, Default)]
pub struct LineWindow {
    /// How much longer a round trip gets in the relay itself under load: a
    /// queue is what comes on top of it.
    pub(crate) slack: i64,
    /// The window, 0 before the first change, and whether it has met a queue.
    pub(crate) limit: usize,
    queued: bool,
    /// Since when the window is what holds the lane back, None while it is
    /// not, and since when that has lasted for a round trip.
    held_at: Option<i64>,
    since: i64,
    /// The shortest round trip seen, and the shortest since the window
    /// settled, 0 until it has.
    least: i64,
    low: i64,
    /// The window in front of the last cuts in a row, 0 without one, and the
    /// round trip they began at.
    before: usize,
    cut_at: i64,
}

/// The smaller of a time not known yet, 0, and one that is.
fn shorter(known: i64, trip: i64) -> i64 {
    if known == 0 {
        trip
    } else {
        known.min(trip)
    }
}

impl LineWindow {
    /// `window`: the window where the peer takes `most`.
    #[must_use]
    pub fn window(&self, most: usize) -> usize {
        match self.limit {
            0 => LINE_START.min(most),
            limit => limit.min(most),
        }
    }

    /// A window that knows nothing but the path's slack.
    pub(crate) fn anew(&self) -> Self {
        Self {
            slack: self.slack,
            ..Self::default()
        }
    }

    /// What holds the lane back is not the window.
    pub(crate) fn rest(&mut self) {
        self.held_at = None;
    }

    /// `judge`: weighs the round trip KCP measures against the shortest one,
    /// with `underway` segments not answered yet; whether the window changed.
    pub fn judge(&mut self, now: i64, trip: i64, underway: usize, most: usize) -> bool {
        if trip <= 0 {
            return false;
        }
        self.least = shorter(self.least, trip);
        let limit = self.window(most);
        if 4 * underway < 3 * limit || underway > limit {
            // What holds the lane back is not the window, or still the one
            // before a cut.
            self.rest();
            return false;
        }
        if now - *self.held_at.get_or_insert(now) < trip {
            (self.since, self.low) = (now, 0);
            return false;
        }
        let settled = now - self.since - LINE_SETTLE;
        if settled < 0 {
            return false;
        }
        self.low = shorter(self.low, trip);
        if self.low >= self.least + self.slack + LINE_CLEAR && settled < LINE_LOOK {
            return false;
        }
        self.held_at = None;
        self.limit = self.next(limit, underway).min(most);
        self.limit != limit
    }

    /// `next`: the window after one of `limit` segments with `underway` not
    /// answered.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss
    )]
    fn next(&mut self, limit: usize, underway: usize) -> usize {
        let over = self.low - self.least - self.slack;
        let aim = self.least + self.slack + LINE_AIM;
        if over <= LINE_QUEUED {
            self.before = 0;
            if over >= LINE_CLEAR || (self.queued && limit < 2 * MIN_CAP_WINDOW) {
                self.queued = true;
                return limit + limit / 8;
            }
            return if self.queued {
                limit + limit / 4
            } else {
                2 * limit
            };
        }
        self.queued = true;
        if self.before == 0 {
            (self.before, self.cut_at) = (limit, self.low);
        } else if self.path_is_longer(limit, aim) {
            self.least = self.low;
            return std::mem::take(&mut self.before);
        }
        if limit <= MIN_CAP_WINDOW {
            (self.least, self.before) = (self.low, 0);
            return limit + limit / 8;
        }
        let fits = underway as i64 * aim / self.low;
        (fits as usize).max(MIN_CAP_WINDOW)
    }

    /// `pathIsLonger`: whether the last cuts, down to `limit`, say that what
    /// keeps the round trip over `aim` is not the lane's own queue.
    #[allow(clippy::cast_possible_wrap)]
    fn path_is_longer(&self, limit: usize, aim: i64) -> bool {
        let made = (self.cut_at * limit as i64 / self.before as i64).max(aim);
        limit <= (self.before / 2).max(MIN_CAP_WINDOW) && self.low > (self.cut_at + made) / 2
    }
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]
mod tests {
    use super::*;
    use crate::wire::KCP_MTU;
    use std::collections::VecDeque;

    const TICK: i64 = 1_000_000_000 / 60;
    const NEAR: i64 = 113 * MILLISECOND;
    const FAR: i64 = 330 * MILLISECOND;
    const MOST: usize = 1024;

    /// A session over lines of one rate after another, with a lane that writes
    /// 28 Mbit/s for as long as its window lets it and a line that keeps
    /// whatever it is given.
    #[derive(Default)]
    struct Run {
        w: LineWindow,
        now: i64,
        /// When the line has sent all it holds.
        free: i64,
        trip: i64,
        answered: usize,
        /// What is under way: when it went out and when it is answered.
        pushes: VecDeque<(i64, i64)>,
        /// What the window went through.
        windows: Vec<usize>,
    }

    impl Run {
        /// The lane writes for a while, sixty ticks a second, over a path of a
        /// base round trip whose last part carries `rate` Mbit/s: how many
        /// Mbit/s came through, and the longest round trip.
        fn drive(&mut self, base: i64, rate: i64, secs: i64) -> (f64, i64) {
            self.drive_ticks(base, rate, secs * 60)
        }

        fn drive_ticks(&mut self, base: i64, rate: i64, ticks: i64) -> (f64, i64) {
            let each = KCP_MTU as i64 * 8 * 1000 / rate;
            let (before, mut longest) = (self.answered, 0);
            for _ in 0..ticks {
                self.now += TICK;
                while let Some((sent, _)) = self.pushes.pop_front_if(|p| p.1 <= self.now) {
                    let rtt = self.now - sent;
                    self.trip = if self.trip == 0 { rtt } else { self.trip };
                    self.trip += (rtt - self.trip) / 8;
                    self.answered += 1;
                }
                for _ in 0..(self.w.window(MOST).saturating_sub(self.pushes.len())).min(53) {
                    self.free = self.free.max(self.now) + each;
                    self.pushes.push_back((self.now, self.free + base));
                }
                if self.w.judge(self.now, self.trip, self.pushes.len(), MOST) {
                    self.windows.push(self.w.window(MOST));
                }
                longest = longest.max(self.trip);
            }
            let came = (self.answered - before) as f64 * KCP_MTU as f64 * 8.0;
            (came / (ticks as f64 / 60.0) / 1e6, longest)
        }
    }

    #[test]
    fn a_lane_keeps_no_queue_in_a_slow_line() {
        for (rate, base, want) in [
            (2, NEAR, &[46, 51, 57, 47][..]),
            (5, NEAR, &[108, 121, 136, 109, 122]),
            (10, NEAR, &[288, 220, 247, 277, 217]),
            (15, NEAR, &[512, 369, 415, 326, 366]),
            (20, NEAR, &[512, 576, 446, 501, 563]),
            (100, NEAR, &[512, 1024]),
            (5, FAR, &[228, 256, 228, 256, 228]),
            (10, FAR, &[512, 457, 514, 455, 511]),
            (100, FAR, &[512, 1024]),
        ] {
            let line = format!("{rate} Mbit/s, {} ms away", base / MILLISECOND);
            let mut r = Run::default();
            r.drive(base, rate, 5);
            assert_eq!(r.windows[..r.windows.len().min(5)], *want, "{line}");
            let (came, longest) = r.drive(base, rate, 25);
            let carries = (rate as f64).min(28.0);
            assert!(came >= carries * 0.97, "{line}: {came} came through");
            // At LINE_QUEUED over the shortest one it may grow by an eighth.
            let allowed = (base + LINE_QUEUED) * 9 / 8 + TICK;
            assert!(longest <= allowed, "{line}: {longest} ns of {allowed}");
        }
    }

    /// A relay that holds what it forwards under load, now and then for a
    /// moment not, looks like a line with a queue. A window that knows of the
    /// delay grows all the same, and takes for a queue what comes on top of
    /// it.
    #[test]
    fn a_relays_delay_under_load_is_no_queue() {
        const RELAY: i64 = 350 * MILLISECOND;
        const SLACK: i64 = 600 * MILLISECOND;
        let sparing = |slack| Run {
            w: LineWindow {
                slack,
                ..LineWindow::default()
            },
            ..Run::default()
        };
        // The rate of the tenth of ten rounds: 1.5 s held, 0.5 s not.
        let fast = |slack| {
            let mut r = sparing(slack);
            let mut came = 0.0;
            for _ in 0..10 {
                let (held, _) = r.drive_ticks(NEAR + RELAY, 100, 90);
                let (free, _) = r.drive_ticks(NEAR, 100, 30);
                came = (3.0 * held + free) / 4.0;
            }
            came
        };
        let came = fast(0);
        assert!(
            came <= 5.0,
            "{came} Mbit/s with the delay taken for a queue"
        );
        let came = fast(SLACK);
        assert!(came >= 18.0, "{came} Mbit/s over a fast path");

        let mut r = sparing(SLACK);
        r.drive(NEAR + RELAY, 5, 8);
        let (came, longest) = r.drive(NEAR + RELAY, 5, 16);
        let allowed = (NEAR + RELAY + SLACK + LINE_QUEUED) * 9 / 8 + TICK;
        assert!(
            came >= 4.8 && longest <= allowed,
            "{came} Mbit/s, {longest} ns"
        );
    }

    #[test]
    fn the_window_follows_its_path() {
        // A phone comes from a slow network to a fast one, and from a near
        // cell to a far one. The first is a round trip that gets shorter, and
        // the window grows by no more than a quarter at a time. The second is
        // one no cut makes shorter: it is not a queue.
        let ms = MILLISECOND;
        for (from, to, want) in [
            (
                (113, 5),
                (113, 100),
                &[136, 170, 212, 265, 331, 413, 516][..],
            ),
            ((40, 100), (200, 100), &[512, 307, 184, 512, 640, 800, 1000]),
            (
                (113, 2),
                (273, 100),
                &[
                    52, 39, 32, 52, 58, 65, 81, 101, 126, 157, 196, 245, 306, 382, 477, 596, 745,
                    931, 1024,
                ],
            ),
            (
                (113, 5),
                (273, 100),
                &[
                    122, 84, 58, 122, 152, 190, 237, 296, 370, 462, 577, 721, 901, 1024,
                ],
            ),
            // The window was cut to MIN_CAP_WINDOW for the first line, and
            // nothing of the second one's round trip is a queue.
            (
                (113, 1),
                (313, 100),
                &[
                    36, 40, 45, 50, 56, 63, 70, 87, 108, 135, 168, 210, 262, 327, 408, 510, 637,
                    796, 995, 1024,
                ],
            ),
        ] {
            let mut r = Run::default();
            r.drive(from.0 * ms, from.1, 5);
            r.windows.clear();
            r.drive(to.0 * ms, to.1, 15);
            assert_eq!(r.windows, want, "from {from:?} to {to:?}");
        }
    }

    /// A window of `LINE_START` segments on a path of 113 ms, judged for two
    /// seconds: when it first changes, and to what.
    fn first_change(underway: usize, trip: impl Fn(i64) -> i64) -> (i64, usize) {
        let mut w = LineWindow {
            queued: true,
            least: NEAR,
            ..LineWindow::default()
        };
        (0..2 * 60)
            .map(|tick| tick * TICK)
            .find(|&at| w.judge(at, trip(at / MILLISECOND) * MILLISECOND, underway, MOST))
            .map_or((0, LINE_START), |at| (at / MILLISECOND, w.limit))
    }

    #[test]
    fn a_window_waits_for_its_answers() {
        // Until what it has put under way is answered the round trip is that
        // of the window before it.
        let (at, limit) = first_change(200, |_| 600);
        assert_eq!(limit, 64, "what 193 ms of the 600 had room for");
        assert!((at - 950).abs() <= 34, "judged after {at} ms");
    }

    #[test]
    fn a_window_waits_out_a_stall() {
        // A peer that reads its packets strictly in order answers nothing
        // behind a lost one, and once that has come it answers everything at
        // once. The round trip says how long that took. It says what the line
        // does again only with the answers after those.
        let (at, limit) = first_change(LINE_START, |at| match at {
            ..500 => 300,
            500..700 => 900,
            _ => 130,
        });
        assert_eq!(limit, LINE_START + LINE_START / 4, "after {at} ms");
        assert!(at >= 780, "judged {} ms after the stall", at - 700);
    }

    #[test]
    fn a_cut_is_judged_by_what_went_out_under_it() {
        // A lane that has more under way than its window lets out is still
        // emptying the line's queue: the round trips it measures are of pushes
        // from before the cut.
        let mut w = LineWindow {
            limit: 64,
            queued: true,
            least: NEAR,
            ..LineWindow::default()
        };
        for tick in 1..=5 * 60 {
            let underway = 512usize.saturating_sub(tick as usize).max(65);
            assert!(!w.judge(tick * TICK, 1000 * MILLISECOND, underway, MOST));
        }
    }

    #[test]
    fn half_the_window_tells_a_queue_from_a_longer_path() {
        // It makes the round trip of a queue half as long. One that lost less
        // than half of that is the path's.
        for (limit, low, longer) in [
            (256, 440, false),
            (256, 460, true),
            (257, 600, false),
            (100, 390, false), // no cut is asked for less than the aim
            (100, 400, true),
        ] {
            let w = LineWindow {
                before: 512,
                cut_at: 600 * MILLISECOND,
                low: low * MILLISECOND,
                ..LineWindow::default()
            };
            let got = w.path_is_longer(limit, 193 * MILLISECOND);
            assert_eq!(got, longer, "{low} ms at {limit} segments");
        }
    }

    #[test]
    fn a_repair_is_not_taken_for_a_queue() {
        // On a path that loses packets the round trip is long every now and
        // then, for as long as a lost packet takes to come again.
        let mut w = LineWindow::default();
        for tick in 0..60 * 60 {
            let trip = if tick % 15 > 2 { 400 } else { 110 } * MILLISECOND;
            let before = w.window(MOST);
            w.judge((tick + 1) * TICK, trip, before, MOST);
            assert!(
                w.window(MOST) >= before,
                "nothing stands in the line's queue"
            );
        }
        assert_eq!(w.window(MOST), MOST);
    }

    #[test]
    fn an_idle_lane_learns_nothing() {
        // KCP goes on naming the last round trip it measured, the one at the
        // end of a transfer.
        let mut r = Run::default();
        r.drive(NEAR, 15, 10);
        let before = r.w.window(MOST);
        for _ in 0..60 * 60 {
            r.now += TICK;
            assert!(!r.w.judge(r.now, 1000 * MILLISECOND, before / 2, MOST));
        }
    }
}
