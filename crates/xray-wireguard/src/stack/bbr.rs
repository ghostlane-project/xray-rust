//! How much a connection has on the way and how fast it sends.
//!
//! A line through a tunnel often loses packets for reasons that are not its
//! rate, and a sender that takes every loss for a full queue crawls there. So
//! the rate comes from what arrives: BBR, after the first version's
//! description (draft-cardwell-iccrg-bbr-congestion-control-00), with the
//! second version's milder way to look for the shortest round trip and the
//! allowance for acknowledgments that come in lumps, as they do over Wi-Fi.

use super::sent::{Rate, Time};

/// Gains are parts of this.
const ONE: u64 = 256;
/// Fills the line within a few round trips: 2 / ln 2.
const HIGH: u64 = 739;
/// Empties the queue that left behind, in one.
const LOW: u64 = 88;
/// Twice what the line holds, so that late acknowledgments do not stop it.
const CRUISE: u64 = 2 * ONE;
/// A round trip faster to see whether there is more, one slower to let go of
/// the queue that made, and six in between.
const CYCLE: [u64; 8] = [320, 192, ONE, ONE, ONE, ONE, ONE, ONE];

/// Round trips a rate is remembered for.
const RATE_ROUNDS: usize = 10;
/// How long the shortest round trip is believed.
const TRIP_LIFE: Time = 10_000_000;
/// How long little is on the way to find it again.
const TRIP_PROBE: Time = 200_000;
/// Segments sent before anything is known (RFC 6928), and the fewest that are
/// ever allowed.
const FIRST: u64 = 10;
const FEWEST: u64 = 4;
/// What is handed over at a time: what goes out in this time, two segments at
/// least, and at most what the system takes in one piece, with the headers.
const LUMP: Time = 1_000;
const LARGEST_LUMP: u64 = 45;
/// How far ahead of its time something may be sent. The timers are no finer.
const EARLY: Time = 1_000;
/// Loss that no line has by itself: a fifth of a round trip's bytes.
const FLOOD: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Sends more every round trip until no more arrives.
    Startup,
    Drain,
    /// Keeps the rate, and tries for more now and then.
    Cruise,
    /// Has little on the way for a moment, to see how short the way is.
    Probe,
}

/// What an acknowledgment meant for the sender.
#[derive(Debug, Clone, Copy)]
pub(super) struct Told {
    pub now: Time,
    /// Bytes that arrived, and bytes found lost.
    pub arrived: u64,
    pub lost: u64,
    /// Bytes on the way before it and after it.
    pub before: u64,
    pub flying: u64,
    /// Bytes that have arrived since the beginning.
    pub delivered: u64,
    pub rate: Option<Rate>,
    pub trip: Option<Time>,
    /// Lost bytes are being sent again.
    pub repairing: bool,
}

#[derive(Debug)]
pub(super) struct Bbr {
    segment: u64,
    mode: Mode,
    /// Bytes that may be on the way.
    window: u64,
    /// What that was before bytes were lost, or before a probe.
    window_before: u64,
    /// Bytes a second.
    pace: u64,
    /// When the next bytes are due.
    due: Time,

    rate: Highest,
    /// The round trip ends when more than this has arrived.
    round_end: u64,
    round_lost: u64,
    round_from: u64,

    /// The shortest round trip of late, and when it was that short.
    trip: Option<Time>,
    trip_at: Time,
    probe_until: Option<Time>,
    probe_round: bool,
    /// Nothing was on the way before this.
    after_idle: bool,

    full_rate: u64,
    full_rounds: u8,
    full: bool,
    cycle: usize,
    cycle_at: Time,

    repairing: bool,
    /// One byte out for each that arrives, for a round trip after a loss.
    conserving: bool,

    /// More than the rate explains arrived at once: the most in the last ten
    /// round trips or so, in two halves.
    lumps: [u64; 2],
    lump_rounds: u8,
    lump_at: Time,
    lump_bytes: u64,
}

impl Bbr {
    pub(super) fn new(segment: u64) -> Self {
        Self {
            segment,
            mode: Mode::Startup,
            window: FIRST * segment,
            window_before: 0,
            pace: 0,
            due: 0,
            rate: Highest::default(),
            round_end: 0,
            round_lost: 0,
            round_from: 0,
            trip: None,
            trip_at: 0,
            probe_until: None,
            probe_round: false,
            after_idle: false,
            full_rate: 0,
            full_rounds: 0,
            full: false,
            cycle: 2,
            cycle_at: 0,
            repairing: false,
            conserving: false,
            lumps: [0; 2],
            lump_rounds: 0,
            lump_at: 0,
            lump_bytes: 0,
        }
    }

    /// The connection is open after a first round trip of `trip`.
    pub(super) fn open(&mut self, segment: u64, trip: Option<Time>, now: Time) {
        self.segment = segment;
        self.window = FIRST * segment;
        self.trip = trip;
        self.trip_at = now;
        self.lump_at = now;
        self.pace = gained(per_second(self.window, trip.unwrap_or(1_000)), HIGH);
    }

    /// Segments are smaller from now on.
    pub(super) fn shorten(&mut self, segment: u64) {
        self.segment = segment;
    }

    /// The shortest round trip of late.
    pub(super) fn shortest(&self) -> Time {
        self.trip.unwrap_or(0)
    }

    pub(super) fn window(&self) -> u64 {
        self.window
    }

    /// How much may be sent at once now with `flying` bytes on the way, or
    /// when to ask again if only the time has not come.
    pub(super) fn allowance(&self, now: Time, flying: u64) -> Result<u64, Option<Time>> {
        let room = self.window.saturating_sub(flying);
        if room == 0 {
            return Err(None);
        }
        if self.due > now + EARLY {
            return Err(Some(self.due));
        }
        Ok(room.min(self.lump()))
    }

    fn lump(&self) -> u64 {
        (self.pace / (1_000_000 / LUMP)).clamp(2 * self.segment, LARGEST_LUMP * self.segment)
    }

    /// `bytes` were sent.
    pub(super) fn sent(&mut self, bytes: u64, now: Time) {
        if self.pace == 0 {
            return;
        }
        // A sender that is late makes up for it, within reason.
        let late = (self.shortest() / 8).clamp(EARLY, 10 * EARLY);
        let took = u128::from(bytes) * 1_000_000 / u128::from(self.pace);
        self.due = self.due.max(now.saturating_sub(late)) + took as Time;
    }

    /// Bytes are sent after a time in which there was nothing to send.
    pub(super) fn wake(&mut self, now: Time) {
        self.after_idle = true;
        self.lump_at = now;
        self.lump_bytes = 0;
        if self.mode == Mode::Cruise {
            // What arrived before says how fast to go on, without a burst.
            self.pace = gained(self.rate.highest(), ONE).max(1);
        }
    }

    /// Nothing was heard for so long that everything sent is taken for lost.
    pub(super) fn silence(&mut self, flying: u64) {
        self.remember_window();
        self.window = flying + self.segment;
        self.full_rate = 0;
        self.full_rounds = 0;
        self.repairing = true;
        self.conserving = false;
    }

    /// The silence was a delay.
    pub(super) fn heard_after_all(&mut self) {
        self.window = self.window.max(self.window_before);
        self.repairing = false;
    }

    fn remember_window(&mut self) {
        if !self.repairing && self.mode != Mode::Probe {
            self.window_before = self.window;
        } else {
            self.window_before = self.window_before.max(self.window);
        }
    }

    /// What the line holds, `gain` times, and what has to be on the way for
    /// lumps to be handed over one after another.
    fn holds(&self, gain: u64) -> u64 {
        let Some(trip) = self.trip else {
            return FIRST * self.segment;
        };
        let bytes = u128::from(self.rate.highest()) * u128::from(trip) / 1_000_000;
        gained(bytes as u64, gain) + 3 * self.lump()
    }

    pub(super) fn acknowledged(&mut self, told: Told) {
        let began = self.measure(&told);
        self.gather(&told, began);
        if self.mode == Mode::Cruise {
            self.turn(&told);
        }
        self.see_whether_full(&told, began);
        self.see_the_way(&told, began);
        self.set_pace();
        self.set_window(&told);
    }

    /// Takes the rate of what arrived. Whether a round trip began.
    fn measure(&mut self, told: &Told) -> bool {
        self.round_lost += told.lost;
        let Some(rate) = told.rate else {
            return false;
        };
        let began = rate.before >= self.round_end;
        if began {
            self.round_end = told.delivered;
            // Rounds that had little to send say nothing of the line, and take
            // nothing away from what is known of it.
            if !rate.limited {
                self.rate.next_round();
            }
            self.conserving = false;
        }
        let measured = per_second(rate.bytes, rate.interval);
        if !rate.limited || measured >= self.rate.highest() {
            self.rate.add(measured);
        }
        began
    }

    /// Sees how much more arrives at once than the rate explains.
    fn gather(&mut self, told: &Told, began: bool) {
        if told.arrived == 0 {
            return;
        }
        if began {
            self.lump_rounds += 1;
            if self.lump_rounds == 5 {
                self.lump_rounds = 0;
                self.lumps = [0, self.lumps[0]];
            }
        }
        let time = told.now.saturating_sub(self.lump_at);
        let mut expected = u128::from(self.rate.highest()) * u128::from(time) / 1_000_000;
        if u128::from(self.lump_bytes) <= expected {
            self.lump_bytes = 0;
            self.lump_at = told.now;
            expected = 0;
        }
        self.lump_bytes += told.arrived;
        let more = (u128::from(self.lump_bytes) - expected.min(u128::from(self.lump_bytes))) as u64;
        self.lumps[0] = self.lumps[0].max(more.min(self.window));
    }

    /// Goes on in the cycle of gains.
    fn turn(&mut self, told: &Told) {
        let past = told.now.saturating_sub(self.cycle_at) > self.shortest();
        let gain = CYCLE[self.cycle];
        let next = match gain {
            ONE => past,
            // Until that much is on the way, or some of it was lost.
            320 => past && (told.lost != 0 || told.before >= self.holds(gain)),
            _ => past || told.before <= self.holds(ONE),
        };
        if next {
            self.cycle = (self.cycle + 1) % CYCLE.len();
            self.cycle_at = told.now;
        }
    }

    /// The line is full when three round trips brought no more than a quarter
    /// more, or when a good part of one was lost.
    fn see_whether_full(&mut self, told: &Told, began: bool) {
        if began {
            let arrived = told.delivered - self.round_from;
            let flood = self.round_lost >= 8 * self.segment
                && self.round_lost >= (arrived + self.round_lost) / FLOOD;
            self.round_from = told.delivered;
            self.round_lost = 0;
            if !self.full && flood {
                self.full = true;
            } else if !self.full && told.rate.is_some_and(|rate| !rate.limited) {
                let highest = self.rate.highest();
                if highest >= self.full_rate + self.full_rate / 4 {
                    self.full_rate = highest;
                    self.full_rounds = 0;
                } else {
                    self.full_rounds += 1;
                    self.full = self.full_rounds >= 3;
                }
            }
        }
        if self.mode == Mode::Startup && self.full {
            self.mode = Mode::Drain;
        }
        if self.mode == Mode::Drain && told.flying <= self.holds(ONE) {
            self.cruise(told.now);
        }
    }

    fn cruise(&mut self, now: Time) {
        self.mode = Mode::Cruise;
        // Anywhere but where it would slow down, so that connections that
        // began together do not all try for more at once.
        self.cycle = match rand::random::<usize>() % (CYCLE.len() - 1) {
            0 => 0,
            other => other + 1,
        };
        self.cycle_at = now;
    }

    /// Keeps the shortest round trip, and looks for it when it is old.
    fn see_the_way(&mut self, told: &Told, began: bool) {
        let old = told.now > self.trip_at + TRIP_LIFE;
        if let Some(trip) = told.trip {
            if old || self.trip.is_none_or(|shortest| trip <= shortest) {
                self.trip = Some(trip);
                self.trip_at = told.now;
            }
        }
        if old && !self.after_idle && self.mode != Mode::Probe {
            self.remember_window();
            self.mode = Mode::Probe;
            self.probe_until = None;
        }
        if self.mode == Mode::Probe {
            match self.probe_until {
                None if told.flying <= self.little() => {
                    self.probe_until = Some(told.now + TRIP_PROBE);
                    self.probe_round = false;
                    self.round_end = told.delivered;
                }
                None => {}
                Some(until) => {
                    self.probe_round |= began;
                    if self.probe_round && told.now >= until {
                        self.trip_at = told.now;
                        self.window = self.window.max(self.window_before);
                        if self.full {
                            self.cruise(told.now);
                        } else {
                            self.mode = Mode::Startup;
                        }
                    }
                }
            }
        }
        if told.arrived != 0 {
            self.after_idle = false;
        }
    }

    /// What is on the way while the shortest round trip is looked for: half
    /// of what the line holds.
    fn little(&self) -> u64 {
        let trip = self.shortest();
        let bytes = u128::from(self.rate.highest()) * u128::from(trip) / 2_000_000;
        (bytes as u64).max(FEWEST * self.segment)
    }

    /// Whether what arrives says nothing about the rate, because little is
    /// sent on purpose.
    pub(super) fn holds_back(&self) -> bool {
        self.mode == Mode::Probe
    }

    fn set_pace(&mut self) {
        let gain = match self.mode {
            Mode::Startup => HIGH,
            Mode::Drain => LOW,
            Mode::Cruise => CYCLE[self.cycle],
            Mode::Probe => ONE,
        };
        let highest = self.rate.highest();
        // A hundredth less, so that a queue that is there goes away.
        let pace = gained(highest - highest / 100, gain);
        if pace != 0 && (self.full || pace > self.pace) {
            self.pace = pace;
        }
    }

    fn set_window(&mut self, told: &Told) {
        if told.arrived != 0 || told.lost != 0 {
            self.move_window(told);
        }
        if self.mode == Mode::Probe {
            self.window = self.window.min(self.little());
        }
    }

    fn move_window(&mut self, told: &Told) {
        let mut window = self.window.saturating_sub(told.lost).max(self.segment);
        if told.repairing && !self.repairing {
            self.remember_window();
            self.conserving = true;
            self.round_end = told.delivered;
            window = told.flying + told.arrived;
        } else if !told.repairing && self.repairing {
            window = window.max(self.window_before);
            self.conserving = false;
        }
        self.repairing = told.repairing;
        if self.conserving {
            self.window = window
                .max(told.flying + told.arrived)
                .max(FEWEST * self.segment);
            return;
        }
        let gain = if self.mode == Mode::Startup || self.mode == Mode::Drain {
            HIGH
        } else {
            CRUISE
        };
        let mut most = self.holds(gain);
        if self.full {
            let lump = self.lumps[0].max(self.lumps[1]);
            most += lump.min(self.rate.highest() / 10);
            window = (window + told.arrived).min(most);
        } else if window < most || told.delivered < FIRST * self.segment {
            window += told.arrived;
        }
        self.window = window.max(FEWEST * self.segment);
    }
}

fn per_second(bytes: u64, interval: Time) -> u64 {
    (u128::from(bytes) * 1_000_000 / u128::from(interval.max(1))) as u64
}

fn gained(value: u64, gain: u64) -> u64 {
    (u128::from(value) * u128::from(gain) / u128::from(ONE)) as u64
}

/// The highest of the values of the last [`RATE_ROUNDS`] round trips.
#[derive(Debug, Default)]
struct Highest {
    /// The highest of each.
    rounds: [u64; RATE_ROUNDS],
    now: usize,
    highest: u64,
}

impl Highest {
    fn highest(&self) -> u64 {
        self.highest
    }

    fn add(&mut self, value: u64) {
        let round = &mut self.rounds[self.now];
        *round = value.max(*round);
        self.highest = self.highest.max(value);
    }

    fn next_round(&mut self) {
        self.now = (self.now + 1) % RATE_ROUNDS;
        if std::mem::take(&mut self.rounds[self.now]) == self.highest {
            self.highest = self.rounds.iter().copied().max().unwrap_or(0);
        }
    }
}
