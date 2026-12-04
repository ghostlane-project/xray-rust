// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The presence watch (`internal/engine/jitsi/presence.go`): a client
//! rejoins as soon as the latched server has left the room, instead of
//! waiting for a liveness timeout; a server that restarts comes back as a new
//! participant. It acts for a client only and puts nothing on the wire.
//!
//! [`PresenceWatch`] is the rule; the session reads the room once a
//! [`PRESENCE_POLL`] and hands it what it read. The latch is cleared when the
//! leave is taken, so one leave asks once.
//!
//! "Seen" is tied to the generation of the latch ([`crate::epoch::Epochs::
//! latch_generation`]): a new latch, even of the same endpoint name after a
//! reconnect, starts unseen. The library keeps an occupant only when its
//! address starts with the room's name and a server answers with the name
//! lower-cased, so for some rooms the list never names anybody: an absence
//! therefore counts only for a latch the list has named.
//!
//! Memory: two integers.

use std::time::Duration;

/// How often a client looks for its server in the room (`presencePoll`).
pub const PRESENCE_POLL: Duration = Duration::from_secs(1);

/// How many polls in a row the server must be missing before the client
/// takes it for gone (`presenceGoneAfter`).
pub const PRESENCE_GONE_AFTER: u32 = 2;

/// The reason of the reconnect a leave asks for.
pub const PEER_LEFT: &str = "the peer left the room";

/// The endpoint name of an occupant's address (`endpointName`): what follows
/// its last `/`.
#[must_use]
pub fn endpoint_name(owner: &str) -> &str {
    owner.rsplit_once('/').map_or(owner, |(_, n)| n)
}

/// What a poll concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// The latched server is in the room.
    Here,
    /// The poll cannot tell, or the absence does not count (yet).
    Unknown,
    /// The server, once seen, has been missing for
    /// [`PRESENCE_GONE_AFTER`] polls in a row.
    Gone,
}

/// The count of absent polls, and the generation of the latch the list has
/// named since it was latched.
#[derive(Debug, Default)]
pub struct PresenceWatch {
    absent: u32,
    seen: Option<u64>,
}

impl PresenceWatch {
    /// A watch that has seen nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// One poll: whether the bridge is open, the latched endpoint with the
    /// generation of its latch, and the room's occupants (`None` when there
    /// is no live session to ask). A poll that cannot tell (no bridge, no
    /// latch, no live session, a latch the list has not named yet) is
    /// [`Presence::Unknown`] and starts the count over. After a
    /// [`Presence::Gone`] the count restarts, and the caller clears the
    /// latch.
    pub fn poll(
        &mut self,
        bridge_open: bool,
        latch: Option<(u64, &str)>,
        occupants: Option<&[String]>,
    ) -> Presence {
        let (true, Some((generation, latched)), Some(occupants)) = (bridge_open, latch, occupants)
        else {
            self.absent = 0;
            return Presence::Unknown;
        };
        if occupants.iter().any(|o| endpoint_name(o) == latched) {
            self.seen = Some(generation);
            self.absent = 0;
            return Presence::Here;
        }
        if self.seen != Some(generation) {
            self.absent = 0;
            return Presence::Unknown;
        }
        self.absent += 1;
        if self.absent < PRESENCE_GONE_AFTER {
            return Presence::Unknown;
        }
        self.absent = 0;
        Presence::Gone
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epoch::Epochs;
    use std::time::Instant;

    const SERVER: &str = "srv00001";
    const CLIENT: &str = "cli00002";

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| (*s).to_owned()).collect()
    }

    /// A client's session as the watch sees it: its latch, a room and a
    /// count of the polls answered without the server.
    struct Room {
        epochs: Epochs,
        list: Vec<String>,
        bridge: bool,
        watch: PresenceWatch,
        missing: u32,
        asked: u32,
    }

    impl Room {
        fn new(latched: Option<&str>, list: &[&str]) -> Self {
            let mut epochs = Epochs::new(0x4444, true);
            if let Some(l) = latched {
                epochs.latch_endpoint(l, Instant::now());
            }
            Self {
                epochs,
                list: names(list),
                bridge: true,
                watch: PresenceWatch::new(),
                missing: 0,
                asked: 0,
            }
        }

        /// One poll; a `Gone` is acted on as the session does: the latch
        /// is cleared and one reconnect is asked.
        fn poll(&mut self) -> Presence {
            if !self.list.iter().any(|o| o == SERVER) {
                self.missing += 1;
            }
            let p = self.watch.poll(
                self.bridge,
                self.epochs.latched(),
                Some(self.list.as_slice()),
            );
            if p == Presence::Gone {
                self.epochs.clear_latch();
                self.asked += 1;
            }
            p
        }

        fn polls(&mut self, n: usize) {
            for _ in 0..n {
                self.poll();
            }
        }
    }

    #[test]
    fn a_client_rejoins_when_its_server_leaves_the_room() {
        let mut r = Room::new(Some(SERVER), &[SERVER, CLIENT]);
        r.polls(5);
        assert_eq!(r.asked, 0, "no reconnect while the server is in the room");
        r.list = names(&[CLIENT]);
        assert_eq!(r.poll(), Presence::Unknown, "one absent poll");
        assert_eq!(r.poll(), Presence::Gone, "two in a row");
        assert_eq!(r.asked, 1);
    }

    #[test]
    fn a_presence_flap_is_not_a_leave() {
        let mut r = Room::new(Some(SERVER), &[SERVER, CLIENT]);
        r.polls(2);
        r.list = names(&[CLIENT]);
        r.poll();
        r.list = names(&[SERVER, CLIENT]);
        r.polls(5);
        r.list = names(&[CLIENT]);
        r.poll();
        r.list = names(&[SERVER, CLIENT]);
        r.polls(5);
        assert_eq!(r.missing, 2);
        assert_eq!(r.asked, 0, "single absent polls are no leave");
        assert!(r.epochs.latched().is_some());
    }

    #[test]
    fn another_occupant_leaving_is_not_the_server() {
        let mut r = Room::new(Some(SERVER), &[SERVER, CLIENT]);
        r.polls(2);
        r.list = names(&[SERVER]);
        r.polls(5);
        assert_eq!(r.missing, 0);
        assert_eq!(r.asked, 0);
    }

    #[test]
    fn no_latched_peer_no_rejoin() {
        let mut r = Room::new(None, &[CLIENT]);
        r.polls(10);
        assert_eq!(r.asked, 0);
        // The watch is alive: latch the server, name it, lose it.
        r.list = names(&[SERVER, CLIENT]);
        r.epochs.latch_endpoint(SERVER, Instant::now());
        r.polls(2);
        r.list = names(&[CLIENT]);
        r.polls(2);
        assert_eq!(r.asked, 1);
    }

    #[test]
    fn the_watch_fires_once_per_leave() {
        let mut r = Room::new(Some(SERVER), &[SERVER, CLIENT]);
        r.polls(2);
        r.list = names(&[CLIENT]);
        r.polls(2);
        assert_eq!(r.asked, 1);
        assert!(
            r.epochs.latched().is_none(),
            "the latch is cleared at the leave"
        );
        assert_eq!(r.missing, PRESENCE_GONE_AFTER);

        // The next latch: one absent poll, then present, is no fire.
        r.list = names(&[SERVER, CLIENT]);
        r.epochs.latch_endpoint(SERVER, Instant::now());
        r.polls(2);
        r.list = names(&[CLIENT]);
        r.poll();
        r.list = names(&[SERVER, CLIENT]);
        r.polls(3);
        assert_eq!(r.asked, 1, "the count was started over");
        // Two absent polls in a row fire again.
        r.list = names(&[CLIENT]);
        r.polls(2);
        assert_eq!(r.asked, 2);
    }

    #[test]
    fn a_list_that_never_names_the_server_is_never_a_leave() {
        for list in [&[][..], &[CLIENT, "cli00001"][..]] {
            let mut r = Room::new(Some(SERVER), list);
            r.polls(4 * PRESENCE_GONE_AFTER as usize);
            assert_eq!(r.asked, 0, "{list:?}");
            assert!(r.epochs.latched().is_some(), "the latch was kept");
        }
    }

    #[test]
    fn a_seen_server_that_leaves_asks_exactly_once() {
        let mut r = Room::new(Some(SERVER), &[SERVER, CLIENT]);
        r.polls(2);
        r.list = names(&[CLIENT]);
        r.polls(10);
        // The latch is cleared with the request: the watch can say no more.
        assert_eq!(r.asked, 1);
        assert_eq!(r.missing, 10);
        assert!(r.epochs.latched().is_none());
    }

    #[test]
    fn a_new_latch_must_be_seen_before_its_absence_counts() {
        const NEXT: &str = "srv00002";
        let mut r = Room::new(Some(SERVER), &[SERVER, CLIENT]);
        r.polls(2); // the first server is seen
        r.epochs.latch_endpoint(NEXT, Instant::now());
        r.polls(4 * PRESENCE_GONE_AFTER as usize); // the list does not name it yet
        assert_eq!(r.asked, 0, "an unseen new latch's absence counted");
        r.list = names(&[SERVER, NEXT, CLIENT]);
        // Named: the watch reads NEXT as present (SERVER stays in the
        // list for the room's own count).
        r.polls(3);
        r.list = names(&[SERVER, CLIENT]);
        r.polls(2);
        assert_eq!(r.asked, 1, "seen, then gone");
    }

    #[test]
    fn the_same_endpoint_latched_again_starts_unseen() {
        let mut r = Room::new(Some(SERVER), &[SERVER, CLIENT]);
        r.polls(2);
        r.list = names(&[CLIENT]);
        r.polls(2);
        assert_eq!(r.asked, 1);
        // The same name, a new latch, still absent.
        r.epochs.latch_endpoint(SERVER, Instant::now());
        r.polls(4 * PRESENCE_GONE_AFTER as usize);
        assert_eq!(
            r.asked, 1,
            "a second reconnect was asked from an empty list"
        );
    }

    #[test]
    fn no_bridge_no_verdict() {
        let mut r = Room::new(Some(SERVER), &[SERVER, CLIENT]);
        r.polls(2);
        r.list = names(&[CLIENT]);
        r.poll(); // one absent poll
        r.bridge = false;
        r.polls(5);
        assert_eq!(r.asked, 0);
        // The bridge back: the count starts from zero.
        r.bridge = true;
        assert_eq!(r.poll(), Presence::Unknown);
        assert_eq!(r.poll(), Presence::Gone);
        assert_eq!(r.asked, 1);
        // No live session to ask is no verdict either.
        let mut w = PresenceWatch::new();
        assert_eq!(w.poll(true, Some((1, SERVER)), None), Presence::Unknown);
    }

    #[test]
    fn an_occupants_address_is_read_by_its_last_segment() {
        assert_eq!(endpoint_name("room@muc.example/srv00001"), SERVER);
        assert_eq!(endpoint_name(SERVER), SERVER);
    }
}
