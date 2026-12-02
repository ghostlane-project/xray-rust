// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0
// Portions adapted from kulikov0/whitelist-bypass (MIT), relay/dion, through the olcRTC engine (internal/auth/dion, internal/engine/dion).

//! What ends a join, and what the client does about a sharer that goes
//! quiet (`roles.go` `watchStall`, `rxClock`; `dion.go` `reconnect`).
//!
//! # The end of a join
//!
//! DION ends a call for everybody about every 90 minutes, mostly by closing
//! the media on both ends and leaving the socket up, sometimes with
//! `server:you_kicked`, sometimes by closing the socket. Each is a trigger
//! ([`crate::session::Session::supervise`]): the peer connection that
//! failed or closed after it was up, `you_kicked`, and the socket's close.
//! A trigger asks the supervisor ([`olc_net::reconnect::Reconnector`]) for
//! a rejoin as a fresh guest; only failed attempts count towards the limit,
//! never the successful rejoins ([`crate::MAX_RECONNECTS`]).
//!
//! # The sharer that goes quiet
//!
//! After a server's rejoin DION keeps the old session listed, and nothing
//! else says it is gone. The client marks a sharer whose screen share was
//! confirmed and then sent no RTP for [`crate::Waits::stall_after`] as stale
//! ([`StaleMarks`]): an answer that names a stale sharer counts as no
//! sharer, until the mark expires ([`crate::Waits::stale_expiry`]) or the
//! sharer's video arrives after it. Only the screen share's own stream
//! counts ([`RxClock`]): the call also sends padding and probing streams
//! that say nothing about the sharer.
//!
//! The rules themselves are in [`crate::session::client::SharerChoice`],
//! which calls the pieces here; every duration is in [`crate::Waits`].

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use olc_net::reconnect::Rejoin;

use crate::session::Session;
use crate::Error;

/// The stale marks kept, at most: a call that lists more sharers than this
/// over a mark's life drops the oldest mark.
pub const MAX_MARKS: usize = 64;

/// The time of the last RTP packet of the screen share's stream
/// (`rxClock`).
#[derive(Debug, Default)]
pub struct RxClock {
    at: Mutex<Option<Instant>>,
}

impl RxClock {
    /// A packet of the screen share's stream came: called for mid 14's
    /// SSRC only.
    pub fn stamp(&self) {
        *self.at.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
    }

    /// When the last one came, none if none has.
    #[must_use]
    pub fn last(&self) -> Option<Instant> {
        *self.at.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The sharers that sent nothing for the stall time, and when each was
/// marked (`stale`).
#[derive(Debug)]
pub struct StaleMarks {
    marks: HashMap<String, Instant>,
    expiry: Duration,
}

impl StaleMarks {
    /// No mark; a mark lasts `expiry`.
    #[must_use]
    pub fn new(expiry: Duration) -> Self {
        Self {
            marks: HashMap::new(),
            expiry,
        }
    }

    /// Marks `session_id` stale as of `at`.
    pub fn mark(&mut self, session_id: &str, at: Instant) {
        if !self.marks.contains_key(session_id) && self.marks.len() >= MAX_MARKS {
            if let Some(oldest) = self
                .marks
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(id, _)| id.clone())
            {
                self.marks.remove(&oldest);
            }
        }
        self.marks.insert(session_id.to_owned(), at);
    }

    /// Whether `session_id` is marked and the mark has not expired: false
    /// once more than the expiry has passed since it.
    #[must_use]
    pub fn is_stale(&self, session_id: &str, now: Instant) -> bool {
        self.marks
            .get(session_id)
            .is_some_and(|at| now.saturating_duration_since(*at) <= self.expiry)
    }

    /// Takes the mark off `session_id`.
    pub fn clear(&mut self, session_id: &str) {
        self.marks.remove(session_id);
    }

    /// How many marks are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.marks.len()
    }

    /// No mark is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.marks.is_empty()
    }

    /// What a speakers answer does to the marks: a mark whose session the
    /// call no longer lists, or that has expired, is gone.
    pub fn retain_listed(&mut self, listed: impl Fn(&str) -> bool, now: Instant) {
        let expiry = self.expiry;
        self.marks
            .retain(|id, at| listed(id) && now.saturating_duration_since(*at) <= expiry);
    }

    /// A marked sharer whose video arrived after its mark was only paused:
    /// a ghost sends none. Those marks go, and their sessions are returned.
    pub fn restore(&mut self, last_rx: Option<Instant>) -> Vec<String> {
        let Some(last) = last_rx else {
            return Vec::new();
        };
        let back: Vec<String> = self
            .marks
            .iter()
            .filter(|(_, at)| last > **at)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &back {
            self.marks.remove(id);
        }
        back
    }
}

/// Whether a confirmed sharer went quiet: no packet of its stream for more
/// than `stall_after` since the later of its confirmation (`ok_at`) and the
/// last packet (`last_rx`).
#[must_use]
pub fn stalled(
    ok_at: Instant,
    last_rx: Option<Instant>,
    now: Instant,
    stall_after: Duration,
) -> bool {
    let since = last_rx.filter(|last| *last > ok_at).unwrap_or(ok_at);
    now.saturating_duration_since(since) > stall_after
}

/// The session as its supervisor holds it: not kept alive between two
/// rejoins.
pub(crate) struct Rejoiner(pub(crate) Weak<Session>);

impl Rejoin for Rejoiner {
    type Error = Error;

    async fn rejoin(&self) -> Result<(), Error> {
        match self.0.upgrade() {
            Some(session) => session.rejoin().await,
            None => Err(Error::SessionClosed),
        }
    }

    /// `OnError`.
    fn failed(&self, err: &Error) {
        olc_net::debug!("dion: reconnect failed: {err}");
    }

    /// `OnLimit`.
    fn limit_reached(&self, reason: &str) {
        if let Some(session) = self.0.upgrade() {
            session.end(reason);
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod unit {
    use super::*;

    fn at(ms: u64, base: Instant) -> Instant {
        base + Duration::from_millis(ms)
    }

    #[test]
    fn a_mark_lasts_its_expiry_and_no_longer() {
        let (t0, expiry) = (Instant::now(), Duration::from_secs(60));
        let mut marks = StaleMarks::new(expiry);
        assert!(!marks.is_stale("a", t0));
        marks.mark("a", t0);
        assert!(marks.is_stale("a", t0));
        assert!(marks.is_stale("a", t0 + expiry));
        assert!(!marks.is_stale("a", t0 + expiry + Duration::from_millis(1)));
        assert!(!marks.is_stale("b", t0));
        marks.clear("a");
        assert!(marks.is_empty());
    }

    #[test]
    fn an_answer_drops_the_marks_it_no_longer_lists_or_that_expired() {
        let (t0, expiry) = (Instant::now(), Duration::from_secs(60));
        let mut marks = StaleMarks::new(expiry);
        marks.mark("listed", t0);
        marks.mark("gone", t0);
        marks.mark("old", t0 - Duration::from_secs(120));
        marks.retain_listed(|id| id != "gone", t0);
        assert!(marks.is_stale("listed", t0));
        assert_eq!(marks.len(), 1);
    }

    #[test]
    fn video_after_a_mark_takes_it_off() {
        let t0 = Instant::now();
        let mut marks = StaleMarks::new(Duration::from_secs(60));
        marks.mark("a", at(100, t0));
        // Nothing heard, or only before the mark: still marked.
        assert!(marks.restore(None).is_empty());
        assert!(marks.restore(Some(at(100, t0))).is_empty());
        assert!(marks.restore(Some(at(50, t0))).is_empty());
        assert_eq!(marks.restore(Some(at(101, t0))), vec!["a".to_owned()]);
        assert!(marks.is_empty());
    }

    #[test]
    fn marks_are_bounded_and_the_oldest_goes() {
        let t0 = Instant::now();
        let mut marks = StaleMarks::new(Duration::from_secs(60));
        for n in 0..MAX_MARKS + 3 {
            marks.mark(&format!("s-{n}"), at(n as u64, t0));
        }
        assert_eq!(marks.len(), MAX_MARKS);
        assert!(!marks.is_stale("s-0", t0));
        assert!(marks.is_stale(&format!("s-{}", MAX_MARKS + 2), t0));
        // A mark again of one held does not move another out.
        marks.mark(&format!("s-{}", MAX_MARKS + 2), at(999, t0));
        assert_eq!(marks.len(), MAX_MARKS);
    }

    #[test]
    fn stalled_runs_from_the_later_of_the_confirmation_and_the_last_packet() {
        let (t0, after) = (Instant::now(), Duration::from_secs(4));
        // Nothing ever came: from the confirmation.
        assert!(!stalled(t0, None, at(4000, t0), after));
        assert!(stalled(t0, None, at(4001, t0), after));
        // A packet before the confirmation counts for nothing.
        assert!(stalled(at(1000, t0), Some(t0), at(5001, t0), after));
        // A packet after it moves the start.
        assert!(!stalled(t0, Some(at(3000, t0)), at(7000, t0), after));
        assert!(stalled(t0, Some(at(3000, t0)), at(7001, t0), after));
    }

    #[test]
    fn the_clock_keeps_the_last_stamp() {
        let clock = RxClock::default();
        assert_eq!(clock.last(), None);
        clock.stamp();
        let first = clock.last().unwrap();
        clock.stamp();
        assert!(clock.last().unwrap() >= first);
    }
}
