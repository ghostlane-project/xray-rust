//! What a connection has sent and the other side has not acknowledged: which
//! of it arrived all the same (RFC 2018), which was lost on the way (RACK,
//! RFC 8985), and at what rate it arrives.
//!
//! Bytes are counted from the connection's first one, and kept as runs of
//! those that were sent at one moment. A run nothing after which has arrived
//! is in `flight`, whole. Where something after it did arrive, what did not is
//! in `missing`. So an acknowledgment looks at what it changes and at the
//! gaps, however much is on the way.

use std::collections::VecDeque;

/// Microseconds since the stack began.
pub(super) type Time = u64;

/// As many gaps as are kept. What arrives behind another one is taken for
/// missing until everything before it has come.
const MOST_GAPS: usize = 4096;

/// How far the delivery was when a run was sent.
#[derive(Debug, Clone, Copy, Default)]
struct Mark {
    delivered: u64,
    at: Time,
    /// When the first run was sent of those whose delivery this one's rate is
    /// taken with.
    first_sent: Time,
    limited: bool,
}

/// Bytes sent at one moment.
#[derive(Debug, Clone, Copy)]
struct Run {
    start: u64,
    end: u64,
    sent: Time,
    mark: Mark,
    lost: bool,
    /// How often it was sent after the first time.
    again: u8,
}

impl Run {
    fn len(&self) -> u64 {
        self.end - self.start
    }

    /// The order things were sent in.
    fn order(&self) -> (Time, u64) {
        (self.sent, self.end)
    }
}

/// How long what was sent `again` times more may take, where the first of
/// those may take `late`.
pub(super) fn doubled(late: Time, again: u8) -> Time {
    late << again.saturating_sub(1).min(8)
}

/// What one acknowledgment told.
#[derive(Debug, Default)]
pub(super) struct Delivery {
    /// What it answers was sent before this, if it says so: of what was sent
    /// later once more, the first copy has arrived.
    pub sent_before: Option<Time>,
    /// Bytes nobody had said to have arrived.
    pub bytes: u64,
    /// How long the last of them took that were sent once.
    pub trip: Option<Time>,
    newest: Option<Run>,
}

/// How fast bytes arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Rate {
    pub bytes: u64,
    pub interval: Time,
    /// The bytes that had arrived when the last of these was sent.
    pub before: u64,
    /// There was not enough to send to find out how fast they can.
    pub limited: bool,
}

#[derive(Debug, Default)]
pub(super) struct Sent {
    flight: VecDeque<Run>,
    missing: Vec<Run>,
    /// Where `flight` begins: what lies before it has arrived or is in
    /// `missing`.
    reached: u64,
    flying: u64,
    lost: u64,

    delivered: u64,
    delivered_at: Time,
    first_sent: Time,
    /// Runs sent until this much was delivered are marked as limited.
    limited_until: u64,

    /// The run sent last of those that arrived, and how long it took.
    newest: Option<(Time, u64)>,
    trip: Time,
    /// Something arrived later than what was sent after it.
    reordering: bool,
    /// Quarters of a round trip to wait for what may only be late.
    patience: u32,
}

impl Sent {
    /// Bytes on the way, as far as is known.
    pub(super) fn flying(&self) -> u64 {
        self.flying
    }

    /// Bytes found lost and not sent again.
    pub(super) fn lost(&self) -> u64 {
        self.lost
    }

    /// Bytes that have arrived.
    pub(super) fn delivered(&self) -> u64 {
        self.delivered
    }

    /// Whether anything is known to be missing before something that arrived.
    pub(super) fn has_gaps(&self) -> bool {
        !self.missing.is_empty()
    }

    /// Bytes `start..end` are sent for the first time.
    pub(super) fn send(&mut self, start: u64, end: u64, now: Time) {
        if self.flying == 0 && self.lost == 0 {
            self.first_sent = now;
            self.delivered_at = now;
        }
        self.flying += end - start;
        let mark = self.mark();
        if let Some(last) = self.flight.back_mut() {
            if last.sent == now && last.end == start && last.again == 0 && last.mark.at == mark.at {
                last.end = end;
                return;
            }
        }
        self.flight.push_back(Run {
            start,
            end,
            sent: now,
            mark,
            lost: false,
            again: 0,
        });
    }

    fn mark(&self) -> Mark {
        Mark {
            delivered: self.delivered,
            at: self.delivered_at,
            first_sent: self.first_sent,
            limited: self.limited_until != 0,
        }
    }

    /// The first bytes that are lost.
    pub(super) fn first_lost(&self) -> Option<(u64, u64)> {
        if self.lost == 0 {
            return None;
        }
        let run = self.missing.iter().find(|run| run.lost)?;
        Some((run.start, run.end))
    }

    /// The first `count` bytes that are lost are sent again; no more than
    /// [`Self::first_lost`] has said. How often they now were.
    pub(super) fn resend(&mut self, count: u64, now: Time) -> u8 {
        let mark = self.mark();
        let Some(index) = self.missing.iter().position(|run| run.lost) else {
            return 0;
        };
        let run = &mut self.missing[index];
        let count = count.min(run.len());
        let sent = Run {
            start: run.start,
            end: run.start + count,
            sent: now,
            mark,
            lost: false,
            again: run.again.saturating_add(1),
        };
        if count == run.len() {
            *run = sent;
        } else {
            run.start += count;
            self.missing.insert(index, sent);
        }
        self.lost -= count;
        self.flying += count;
        sent.again
    }

    /// The last `count` bytes on the way, or as many as were sent at once,
    /// are sent again although nothing says that they are lost. Which ones.
    pub(super) fn resend_last(&mut self, count: u64, now: Time) -> Option<(u64, u64)> {
        let mark = self.mark();
        let last = self.flight.back_mut()?;
        let start = last.end - count.min(last.len());
        let sent = Run {
            start,
            sent: now,
            mark,
            again: last.again.saturating_add(1),
            ..*last
        };
        if start == last.start {
            *last = sent;
        } else {
            last.end = start;
            self.flight.push_back(sent);
        }
        Some((sent.start, sent.end))
    }

    /// Bytes `from..to` have arrived. An acknowledgment tells of what is
    /// first in the stream first.
    pub(super) fn arrived(&mut self, from: u64, to: u64, now: Time, told: &mut Delivery) {
        if from < self.reached {
            self.fill(from, to.min(self.reached), now, told);
        } else if from > self.reached && self.missing.len() >= MOST_GAPS {
            return;
        }
        while let Some(run) = self.flight.front_mut() {
            if run.start >= to {
                break;
            }
            let mut part = *run;
            if run.end > to {
                part.end = to;
                run.start = to;
            } else {
                self.flight.pop_front();
            }
            self.reached = part.end;
            if part.start < from {
                let gap = Run {
                    end: part.end.min(from),
                    ..part
                };
                part.start = gap.end;
                self.missing.push(gap);
            }
            if part.start < part.end {
                self.deliver(part, now, told);
            }
        }
    }

    /// Bytes `from..to`, where something after them has arrived already.
    fn fill(&mut self, from: u64, to: u64, now: Time, told: &mut Delivery) {
        let first = self.missing.partition_point(|run| run.end <= from);
        let mut index = first;
        // Those that are gone whole lie side by side.
        let mut gone = first..first;
        while let Some(&run) = self.missing.get(index).filter(|run| run.start < to) {
            let part = Run {
                start: run.start.max(from),
                end: run.end.min(to),
                ..run
            };
            match (run.start < part.start, part.end < run.end) {
                (true, true) if self.missing.len() >= MOST_GAPS => return,
                (true, true) => {
                    self.missing[index].end = part.start;
                    self.missing.insert(
                        index + 1,
                        Run {
                            start: part.end,
                            ..run
                        },
                    );
                }
                (true, false) => {
                    self.missing[index].end = part.start;
                    gone = index + 1..index + 1;
                }
                (false, true) => self.missing[index].start = part.end,
                (false, false) => gone.end = index + 1,
            }
            if part.again == 0 {
                self.reordering = true;
            }
            self.deliver(part, now, told);
            index += 1;
        }
        self.missing.drain(gone);
    }

    fn deliver(&mut self, part: Run, now: Time, told: &mut Delivery) {
        if part.lost {
            self.lost -= part.len();
        } else {
            self.flying -= part.len();
        }
        self.delivered += part.len();
        self.delivered_at = now;
        told.bytes += part.len();
        let first_copy = part.again != 0 && told.sent_before.is_some_and(|then| part.sent >= then);
        if !first_copy
            && told
                .newest
                .is_none_or(|newest| part.order() > newest.order())
        {
            told.newest = Some(part);
        }
        if part.again == 0 {
            let trip = now.saturating_sub(part.sent);
            told.trip = Some(told.trip.map_or(trip, |other| other.min(trip)));
        }
    }

    /// Takes the rate at which what `told` tells of arrived. `shortest` is the
    /// shortest round trip there was: what arrives faster was sent before.
    pub(super) fn rate(&mut self, told: &Delivery, shortest: Time) -> Option<Rate> {
        let run = told.newest?;
        let trip = self.delivered_at.saturating_sub(run.sent);
        if run.again == 0 || trip >= shortest {
            self.trip = trip;
            if self.newest.is_none_or(|newest| run.order() > newest) {
                self.newest = Some(run.order());
            }
        }
        self.first_sent = run.sent;
        if self.delivered > self.limited_until {
            self.limited_until = 0;
        }
        let interval = (run.sent.saturating_sub(run.mark.first_sent))
            .max(self.delivered_at.saturating_sub(run.mark.at));
        (interval != 0 && interval >= shortest).then(|| Rate {
            bytes: self.delivered - run.mark.delivered,
            interval,
            before: run.mark.delivered,
            limited: run.mark.limited,
        })
    }

    /// There is less to send than could be on the way: how fast that arrives
    /// says little.
    pub(super) fn limit(&mut self) {
        self.limited_until = (self.delivered + self.flying).max(1);
    }

    /// The other side has had something twice, so it was only late.
    pub(super) fn be_patient(&mut self) {
        self.reordering = true;
        self.patience = (self.patience + 1).min(16);
    }

    /// How long after a round trip what was sent before something that has
    /// arrived is lost. Without a sign that things overtake one another, it is
    /// lost at once when three segments arrived before it, or when others are
    /// already being sent again.
    fn grace(&self, shortest: Time, smoothed: Time, repairing: bool, segment: u64) -> Time {
        let first = self.missing.first().map_or(self.reached, |run| run.start);
        let last = self.flight.back().map_or(self.reached, |run| run.end);
        let arrived = (last - first).saturating_sub(self.flying + self.lost);
        if !self.reordering && (repairing || arrived >= 3 * segment) {
            return 0;
        }
        (shortest / 4 * Time::from(self.patience.max(1))).min(smoothed)
    }

    /// Finds what is lost: what was sent a round trip and some before
    /// something that has arrived. How many bytes are, and when to look again
    /// at what may only be late.
    ///
    /// What was sent again is also lost once `late` has passed, twice that the
    /// next time, and so on: their window may be closed until it is there, and
    /// then nothing sent after it will tell.
    pub(super) fn judge(
        &mut self,
        now: Time,
        shortest: Time,
        smoothed: Time,
        late: Option<Time>,
        repairing: bool,
        segment: u64,
    ) -> (u64, Option<Time>) {
        let Some(newest) = self.newest else {
            return (0, None);
        };
        if self.missing.is_empty() && self.flight.front().is_none_or(|run| run.order() >= newest) {
            return (0, None);
        }
        let wait = self.trip + self.grace(shortest, smoothed, repairing, segment);
        let (mut found, mut look) = (0, None::<Time>);
        for run in self.missing.iter_mut().filter(|run| !run.lost) {
            let due = match late {
                _ if run.order() < newest => run.sent + wait,
                Some(late) if run.again != 0 => run.sent + doubled(late, run.again),
                _ => continue,
            };
            if due <= now {
                run.lost = true;
                found += run.len();
            } else {
                look = Some(look.map_or(due, |other| other.min(due)));
            }
        }
        while let Some(run) = self.flight.front().filter(|run| run.order() < newest) {
            let due = run.sent + wait;
            if due > now {
                look = Some(look.map_or(due, |other| other.min(due)));
                break;
            }
            found += self.lose_front();
        }
        self.flying -= found;
        self.lost += found;
        (found, look)
    }

    /// Moves the first run in flight to what is missing, as lost. The caller
    /// counts its bytes.
    fn lose_front(&mut self) -> u64 {
        let Some(run) = self.flight.pop_front() else {
            return 0;
        };
        self.reached = run.end;
        match self.missing.last_mut() {
            // Nothing tells two lost runs apart but where they are.
            Some(last) if last.lost && last.end == run.start => last.end = run.end,
            _ => self.missing.push(Run { lost: true, ..run }),
        }
        run.len()
    }

    /// Nothing has been heard of what was sent from `unacknowledged` on: the
    /// first of it is lost, and with it all that has been on the way for
    /// longer than `trip`.
    pub(super) fn give_up(&mut self, unacknowledged: u64, now: Time, trip: Time) {
        let first = self.missing.first().map_or(self.reached, |run| run.start);
        if unacknowledged < first {
            // The other side said that it has this and has let go of it.
            self.missing.clear();
            self.missing.push(Run {
                start: unacknowledged,
                end: self.reached,
                sent: 0,
                mark: Mark::default(),
                lost: true,
                again: 1,
            });
            self.lost = self.reached - unacknowledged;
            self.flying = self.flight.iter().map(Run::len).sum();
        }
        let mut found = 0;
        for run in self.missing.iter_mut().filter(|run| !run.lost) {
            if run.start == unacknowledged || run.sent + trip <= now {
                run.lost = true;
                found += run.len();
            }
        }
        while let Some(run) = self.flight.front() {
            if run.start != unacknowledged && run.sent + trip > now {
                break;
            }
            found += self.lose_front();
        }
        self.flying -= found;
        self.lost += found;
    }

    /// What was taken for lost and not sent again was only late.
    pub(super) fn take_back(&mut self) {
        for run in self
            .missing
            .iter_mut()
            .filter(|run| run.lost && run.again == 0)
        {
            run.lost = false;
            self.lost -= run.end - run.start;
            self.flying += run.end - run.start;
        }
    }

    /// Lets go of the room for what was on the way.
    pub(super) fn rest(&mut self) {
        if self.flight.is_empty() {
            self.flight = VecDeque::new();
        }
        if self.missing.is_empty() {
            self.missing = Vec::new();
        }
    }
}

#[cfg(test)]
impl Sent {
    /// What is on the way or lost, in order, and nothing at `next`.
    pub(super) fn open_ranges(&self, next: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        let runs = self.missing.iter().chain(&self.flight);
        runs.map(|run| (run.start, run.end)).chain([(next, next)])
    }
}
