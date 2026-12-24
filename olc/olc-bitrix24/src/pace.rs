// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The spacing of failed rejoins (`pace.go`): a second, doubling to a
//! minute.

use std::time::Duration;

use tokio::time::Instant;

/// `paceFirst`.
const FIRST: Duration = Duration::from_secs(1);
/// `paceMax`.
const MAX: Duration = Duration::from_secs(60);
/// How long a join has to hold for the pace to start over (`heldFor`).
pub(crate) const HELD_FOR: Duration = Duration::from_secs(5 * 60);
/// How long a join has to hold not to count as a failure (`shortJoin`).
pub(crate) const SHORT_JOIN: Duration = Duration::from_secs(10);

/// The pace of one session.
#[derive(Debug, Default)]
pub(crate) struct Pace {
    failures: u32,
    joined_at: Option<Instant>,
}

impl Pace {
    /// The start of a rejoin: after a join that held, the count starts over.
    /// Whether the join just lost had held next to no time.
    pub(crate) fn begin(&mut self, now: Instant) -> bool {
        let Some(at) = self.joined_at.take() else {
            return false;
        };
        let held = now.saturating_duration_since(at);
        if held >= HELD_FOR {
            self.failures = 0;
        }
        held < SHORT_JOIN
    }

    pub(crate) fn joined(&mut self, now: Instant) {
        self.joined_at = Some(now);
    }

    /// Counts one failure and says how long to wait after it.
    pub(crate) fn wait(&mut self) -> Duration {
        self.failures = self.failures.saturating_add(1);
        // 2^6 s is past the maximum.
        MAX.min(FIRST * (1 << (self.failures - 1).min(6)))
    }

    pub(crate) fn count(&self) -> u32 {
        self.failures
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `TestBackoffDoublesToSixtyAndResetsAfterFiveMinutesJoined`.
    #[test]
    fn backoff_doubles_to_sixty_and_resets_after_five_minutes_joined() {
        let mut now = Instant::now();
        let mut p = Pace::default();
        let got: Vec<u64> = (0..8).map(|_| p.wait().as_secs()).collect();
        assert_eq!(got, [1, 2, 4, 8, 16, 32, 60, 60]);
        p.joined(now);
        now += HELD_FOR - Duration::from_secs(1);
        assert!(!p.begin(now));
        assert_eq!(p.wait(), MAX, "after 4m59s joined");
        p.joined(now);
        now += HELD_FOR;
        p.begin(now);
        assert_eq!(p.wait(), FIRST, "after 5m joined");
        p.joined(now);
        assert!(p.begin(now + SHORT_JOIN - Duration::from_millis(1)));
        p.joined(now);
        assert!(!p.begin(now + SHORT_JOIN));
        assert!(!p.begin(now), "no join since");
    }
}
