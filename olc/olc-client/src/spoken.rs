// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! Which lines about single connections the ordinary log gets.
//!
//! A computer opens a connection every second, and an app keeps the last few
//! hundred lines: with a line for each, as Go writes them, the room's own
//! story (how it was joined, why it was lost) was gone within minutes. The
//! ordinary log gets the first connections of a session, which show that the
//! way works, and failures at a bounded rate, with how many were held back.
//! The detailed log gets every line.

use std::fmt::Arguments;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The connections of a session that the ordinary log names, of each kind.
const OPENED: u32 = 5;
/// The failures it names within [`FAILED_WINDOW`].
const FAILED: u32 = 5;
const FAILED_WINDOW: Duration = Duration::from_secs(60);

/// What has been said of a run's connections.
#[derive(Debug, Default)]
pub(crate) struct Spoken {
    tunneled: AtomicU32,
    direct: AtomicU32,
    failures: Mutex<Failures>,
}

#[derive(Debug, Default)]
struct Failures {
    /// When the present window began.
    since: Option<Instant>,
    written: u32,
    /// Failures no line was written for, since the last one that was.
    held_back: u32,
}

/// Which way a connection leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Way {
    /// Through the room.
    Room,
    /// From this device, past the room.
    Direct,
}

impl Spoken {
    /// A session has begun: its first connections are named again.
    pub(crate) fn session_began(&self) {
        self.tunneled.store(0, Ordering::Relaxed);
    }

    /// A connection was opened.
    pub(crate) fn opened(&self, way: Way, line: Arguments<'_>) {
        if self.names_opened(way) || crate::log::verbose() {
            crate::log::write(line);
        }
    }

    /// A connection could not be opened.
    pub(crate) fn failed(&self, line: Arguments<'_>) {
        match self.names_failed(Instant::now()) {
            Some(0) => crate::info!("{line}"),
            Some(more) => crate::info!("{line} ({more} more failed since the last such line)"),
            None => crate::debug!("{line}"),
        }
    }

    fn names_opened(&self, way: Way) -> bool {
        let count = match way {
            Way::Room => &self.tunneled,
            Way::Direct => &self.direct,
        };
        count
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < OPENED).then_some(n + 1)
            })
            .is_ok()
    }

    /// Whether this failure gets a line, and how many before it got none.
    fn names_failed(&self, now: Instant) -> Option<u32> {
        let mut f = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        let over = |since: Instant| now.saturating_duration_since(since) >= FAILED_WINDOW;
        if f.since.is_none_or(over) {
            f.since = Some(now);
            f.written = 0;
        }
        if f.written == FAILED {
            f.held_back = f.held_back.saturating_add(1);
            return None;
        }
        f.written += 1;
        Some(std::mem::take(&mut f.held_back))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_connections_of_a_session_are_named_and_no_more() {
        let spoken = Spoken::default();
        let named = |way| (0..100).filter(|_| spoken.names_opened(way)).count();
        assert_eq!(named(Way::Room), 5);
        assert_eq!(named(Way::Direct), 5, "each way has its own count");
        assert_eq!(named(Way::Room), 0);
        spoken.session_began();
        assert_eq!(named(Way::Room), 5, "a new session shows that it works");
        assert_eq!(named(Way::Direct), 0);
    }

    #[test]
    fn failures_are_named_at_a_bounded_rate_and_the_others_are_counted() {
        let spoken = Spoken::default();
        let begin = Instant::now();
        let at = |s: u64| spoken.names_failed(begin + Duration::from_secs(s));
        // A page asks for an address nobody reaches, over and over.
        let first: Vec<_> = (0..12).map(|_| at(0)).collect();
        assert_eq!(first[..5], [Some(0); 5]);
        assert!(first[5..].iter().all(Option::is_none), "{first:?}");
        assert_eq!(at(59), None);
        assert_eq!(at(60), Some(8), "how many got no line");
        assert_eq!(at(61), Some(0), "told once");
    }
}
