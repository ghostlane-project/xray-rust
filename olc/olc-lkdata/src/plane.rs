// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! The data half of one connection attempt (internal/engine/lkdata/plane.go):
//! its publisher, its roster and its relay windows. A reconnect replaces it
//! wholesale.

use ghostlane_atomic64::AtomicU64;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use olc_relaywin::Windows;
use olc_rtc::peer::Peer;
use olc_rtc::str0m::channel::ChannelId;
use tokio::sync::{watch, Notify};
use tokio_util::sync::CancellationToken;

use crate::{Config, CAPPED_NAME_LEN, LEFT_KEPT};

/// `StateDisconnected`: what a roster update reports for someone who left.
pub const STATE_DISCONNECTED: &str = "DISCONNECTED";

/// `windowMarksKept`.
const WINDOW_MARKS_KEPT: usize = 64;
/// `windowReportEvery`.
const WINDOW_REPORT_EVERY: Duration = Duration::from_secs(5);
/// `lossyDropLogEvery`.
const LOSSY_DROP_LOG_EVERY: u64 = 100;

/// The part of a roster entry that is read (`Participant`): the identity a
/// data packet is addressed to and the sender is stamped with, the sid and
/// whether the participant is still in the room.
#[derive(Debug, Clone, Copy)]
pub struct Participant<'a> {
    /// The sid.
    pub sid: &'a str,
    /// The identity.
    pub identity: &'a str,
    /// The state.
    pub state: &'a str,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Everyone else in the room: key to the other of identity and sid, and the
/// keys that have left.
#[derive(Default)]
struct Roster {
    peers: HashMap<String, String>,
    left: VecDeque<String>,
}

impl Roster {
    /// Whether a roster capped at `cap` takes these names: a capped one
    /// takes none over [`CAPPED_NAME_LEN`].
    fn names_fit(key: &str, value: &str, cap: usize) -> bool {
        cap == usize::MAX || key.len().max(value.len()) <= CAPPED_NAME_LEN
    }

    /// Whether `key` may be kept under a cap of `cap`: one the roster has, or
    /// one more while there is room.
    fn takes(&self, key: &str, cap: usize) -> bool {
        self.peers.len() < cap || self.peers.contains_key(key)
    }

    /// In a full roster, takes out one member that is not `confirmed`, to
    /// make room for one that has spoken. It has not left the room: it is
    /// taken again when it speaks.
    fn make_room(&mut self, confirmed: &str, cap: usize) -> Option<String> {
        if self.peers.len() < cap {
            return None;
        }
        let out = self.peers.keys().find(|k| *k != confirmed)?.clone();
        self.peers.remove(&out);
        Some(out)
    }

    fn has_left(&self, key: &str) -> bool {
        self.left.iter().any(|l| l == key)
    }

    /// Takes `key` out for good; whether it had not left before.
    fn depart(&mut self, key: &str) -> bool {
        self.peers.remove(key);
        if self.has_left(key) {
            return false;
        }
        if self.left.len() >= LEFT_KEPT {
            self.left.pop_front();
        }
        self.left.push_back(key.to_owned());
        true
    }

    /// Departs every other sid the roster holds under `identity`, and
    /// returns them (`supersedeLocked`): the service may never report the
    /// old one gone.
    fn supersede(&mut self, sid: &str, identity: &str) -> Vec<String> {
        let old: Vec<String> = self
            .peers
            .iter()
            .filter(|(other, held)| *held == identity && other.as_str() != sid)
            .map(|(other, _)| other.clone())
            .collect();
        for key in &old {
            self.depart(key);
        }
        old
    }
}

struct Publisher {
    peer: Peer,
    rel: ChannelId,
    lossy: ChannelId,
}

/// What the window's wire knows of one peer: whether it speaks the window,
/// and what the debug log reports of it (`relayPeer`). The log names a peer
/// by the order this attempt met it in, never by its identity.
struct RelayPeer {
    ordinal: u32,
    speaks: bool,
    marks: VecDeque<(u64, Instant)>,
    rtt: Duration,
    since: Option<Instant>,
    echoed: u64,
    delivered: u64,
}

/// The data half of one connection attempt.
pub struct Plane {
    pub(crate) cfg: Config,
    done: CancellationToken,
    local: Mutex<String>,
    publ: Mutex<Option<Publisher>>,
    rel_open: AtomicBool,
    lossy_open: AtomicBool,
    sub_open: AtomicBool,
    sub_ready: Notify,
    pub_ready: Notify,
    roster: Mutex<Roster>,
    /// Whether the roster holds another participant
    /// ([`Plane::wait_peer_settled`]).
    present: watch::Sender<bool>,
    /// The one remote key the tunnel handshake has authenticated.
    pub(crate) confirmed: Mutex<String>,
    pub(crate) win: Mutex<Windows>,
    relay_peers: Mutex<(u32, HashMap<String, RelayPeer>)>,
    lossy_drops: AtomicU64,
}

impl Plane {
    /// The plane of one attempt (`Lanes.NewPlane`).
    #[must_use]
    pub fn new(cfg: Config) -> Plane {
        let timing = cfg.timing;
        Plane {
            cfg,
            done: CancellationToken::new(),
            local: Mutex::default(),
            publ: Mutex::new(None),
            rel_open: AtomicBool::new(false),
            lossy_open: AtomicBool::new(false),
            sub_open: AtomicBool::new(false),
            sub_ready: Notify::new(),
            pub_ready: Notify::new(),
            roster: Mutex::default(),
            present: watch::channel(false).0,
            confirmed: Mutex::default(),
            win: Mutex::new(Windows::new(timing)),
            relay_peers: Mutex::new((0, HashMap::new())),
            lossy_drops: AtomicU64::new(0),
        }
    }

    /// Cancelled once the plane has ended; an engine whose attempt ends on
    /// one signal clones it (`Signal`). Cancelling it ends the plane for
    /// every later send, but only [`Plane::end`] drops the relay windows.
    #[must_use]
    pub fn done(&self) -> &CancellationToken {
        &self.done
    }

    /// Whether the plane has ended.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.done.is_cancelled()
    }

    /// Ends the plane (`End`): every waiter wakes, a later send sees it gone
    /// and every relay window goes with it.
    pub fn end(&self) {
        self.done.cancel();
        lock(&self.win).reset_all();
    }

    /// Records this participant's own key (`SetLocal`).
    pub fn set_local(&self, key: &str) {
        key.clone_into(&mut lock(&self.local));
    }

    /// This participant's own key, empty until [`Plane::set_local`].
    #[must_use]
    pub fn local(&self) -> String {
        lock(&self.local).clone()
    }

    /// The key the tunnel handshake bound this attempt to, or "".
    #[must_use]
    pub fn confirmed(&self) -> String {
        lock(&self.confirmed).clone()
    }

    /// The publisher connection and its two channels, once negotiation has
    /// made them.
    pub fn set_publisher(&self, peer: Peer, reliable: ChannelId, lossy: ChannelId) {
        *lock(&self.publ) = Some(Publisher {
            peer,
            rel: reliable,
            lossy,
        });
    }

    /// The publisher connection, the reliable channel and the lossy one.
    #[must_use]
    pub fn publisher(&self) -> Option<(Peer, ChannelId, ChannelId)> {
        lock(&self.publ)
            .as_ref()
            .map(|p| (p.peer.clone(), p.rel, p.lossy))
    }

    /// Takes the publisher connection away, to close it.
    pub fn take_publisher(&self) -> Option<Peer> {
        lock(&self.publ).take().map(|p| p.peer)
    }

    /// The publisher's channels are no longer open: the connections have
    /// closed.
    pub fn lanes_down(&self) {
        self.rel_open.store(false, Ordering::Release);
        self.lossy_open.store(false, Ordering::Release);
    }

    /// Records that a data channel opened on the publisher or the subscriber
    /// connection; `false` for a label that is no lane's.
    pub(crate) fn channel_open(&self, publisher: bool, label: &str) -> bool {
        match (publisher, label) {
            (true, crate::LABEL_RELIABLE) => {
                self.rel_open.store(true, Ordering::Release);
                self.pub_ready.notify_waiters();
            }
            (true, crate::LABEL_LOSSY) => self.lossy_open.store(true, Ordering::Release),
            (false, crate::LABEL_RELIABLE) => {
                self.sub_open.store(true, Ordering::Release);
                self.sub_ready.notify_waiters();
            }
            (false, crate::LABEL_LOSSY) => {}
            _ => return false,
        }
        true
    }

    /// Whether the publisher's lane is open.
    #[must_use]
    pub fn lane_open(&self, reliable: bool) -> bool {
        if reliable {
            self.rel_open.load(Ordering::Acquire)
        } else {
            self.lossy_open.load(Ordering::Acquire)
        }
    }

    /// Waits until the publisher's reliable lane is open.
    pub async fn publisher_ready(&self) {
        let ready = self.pub_ready.notified();
        if !self.rel_open.load(Ordering::Acquire) {
            ready.await;
        }
    }

    /// Waits until the subscriber's reliable lane is open.
    pub async fn subscriber_ready(&self) {
        let ready = self.sub_ready.notified();
        if !self.sub_open.load(Ordering::Acquire) {
            ready.await;
        }
    }

    /// Whether the roster names `key`. Every payload a confirmed client sends
    /// to the room asks it.
    #[must_use]
    pub fn in_room(&self, key: &str) -> bool {
        lock(&self.roster).peers.contains_key(key)
    }

    /// Whether the room has reported `key` gone during this attempt.
    #[must_use]
    pub fn has_left(&self, key: &str) -> bool {
        lock(&self.roster).has_left(key)
    }

    /// Whether anyone else is in the room.
    #[must_use]
    pub fn has_remote(&self) -> bool {
        !lock(&self.roster).peers.is_empty()
    }

    /// How many others are in the room.
    #[must_use]
    pub fn remote_count(&self) -> usize {
        lock(&self.roster).peers.len()
    }

    /// Records a sender the roster has not named yet (`NotePeer`), for a
    /// plane keyed by identity.
    pub fn note_peer(&self, identity: &str) {
        self.note(identity, "");
    }

    /// Records `key` with what the roster keeps under it (`note`): nothing
    /// for a key it has, or one that has left. With `by_sid` an identity
    /// heard under a new sid departs the old one. This is a member that has
    /// spoken: a full roster drops another, never the confirmed one, so that
    /// names listed before the host do not keep it out.
    pub(crate) fn note(&self, key: &str, value: &str) {
        if key.is_empty() || *lock(&self.local) == key {
            return;
        }
        let confirmed = self.confirmed();
        let cap = self.cfg.peers_kept;
        let (old, dropped) = {
            let mut r = lock(&self.roster);
            if r.peers.contains_key(key) || r.has_left(key) || !Roster::names_fit(key, value, cap) {
                return;
            }
            let old = if self.cfg.by_sid && !value.is_empty() {
                r.supersede(key, value)
            } else {
                Vec::new()
            };
            let dropped = r.make_room(&confirmed, cap);
            if !r.takes(key, cap) {
                return;
            }
            r.peers.insert(key.to_owned(), value.to_owned());
            (old, dropped)
        };
        if let Some(out) = dropped {
            self.forget_relay_peer(&out);
        }
        self.roster_moved(true, false);
        self.after_departure(&old, &old);
        if let Some(f) = &self.cfg.on_arrive {
            f(key);
        }
    }

    /// Folds one roster, the list a join answers with or an update, into the
    /// plane's (`ApplyParticipants`): a participant that has left is dropped,
    /// and this session is never its own peer. A participant that has left
    /// takes its relay window with it, and a roster that names it again
    /// later is stale: it stays gone.
    pub fn apply_participants<'a>(&self, list: impl IntoIterator<Item = Participant<'a>>) {
        let local = self.local();
        let (mut gone, mut departed, mut arrived) = (Vec::new(), Vec::new(), Vec::new());
        let empty = {
            let mut r = lock(&self.roster);
            for p in list {
                let (key, value) = if self.cfg.by_sid {
                    (p.sid, p.identity)
                } else {
                    (p.identity, p.sid)
                };
                if key.is_empty() || p.identity.is_empty() || key == local {
                    continue;
                }
                if p.state == STATE_DISCONNECTED {
                    if r.depart(key) {
                        departed.push(key.to_owned());
                    }
                    gone.push(key.to_owned());
                    continue;
                }
                if r.has_left(key) || !Roster::names_fit(key, value, self.cfg.peers_kept) {
                    continue;
                }
                if self.cfg.by_sid {
                    let old = r.supersede(key, value);
                    gone.extend(old.iter().cloned());
                    departed.extend(old);
                }
                if !r.takes(key, self.cfg.peers_kept) {
                    continue;
                }
                if r.peers.insert(key.to_owned(), value.to_owned()).is_none() {
                    arrived.push(key.to_owned());
                }
            }
            r.peers.is_empty()
        };
        self.roster_moved(!arrived.is_empty(), empty);
        self.after_departure(&gone, &departed);
        if let Some(f) = &self.cfg.on_arrive {
            for key in &arrived {
                f(key);
            }
        }
    }

    /// Takes one participant out of the roster for the rest of the attempt,
    /// on the room's word that it has left, and ends its relay window
    /// (`Depart`).
    pub fn depart(&self, key: &str) {
        let (new, empty) = {
            let mut r = lock(&self.roster);
            (r.depart(key), r.peers.is_empty())
        };
        self.roster_moved(false, empty);
        self.forget_relay_peer(key);
        if let (true, Some(f)) = (new, &self.cfg.on_depart) {
            f(key);
        }
    }

    /// Ends the relay windows of `gone` and tells the engine of those that
    /// had not departed before.
    fn after_departure(&self, gone: &[String], departed: &[String]) {
        for key in gone {
            self.forget_relay_peer(key);
        }
        if let Some(f) = &self.cfg.on_depart {
            for key in departed {
                f(key);
            }
        }
    }

    /// The roster changed: whether it holds anybody now.
    fn roster_moved(&self, arrived: bool, empty: bool) {
        if empty {
            self.present.send_replace(false);
        } else if arrived {
            self.present.send_replace(true);
        }
    }

    /// This attempt's data path: the publisher's reliable lane (the hello
    /// goes out on it) and the subscriber's (the answer comes in on it).
    fn data_path_up(&self) -> bool {
        self.rel_open.load(Ordering::Acquire) && self.sub_open.load(Ordering::Acquire)
    }

    /// Waits until another participant is in this plane's roster and its
    /// data path is up, with no fixed delay; on for as long as either is
    /// missing. The caller bounds it.
    pub async fn wait_peer_settled(&self) {
        let mut rx = self.present.subscribe();
        loop {
            let publisher = self.pub_ready.notified();
            let subscriber = self.sub_ready.notified();
            tokio::pin!(publisher, subscriber);
            publisher.as_mut().enable();
            subscriber.as_mut().enable();
            if *rx.borrow_and_update() && self.data_path_up() {
                return;
            }
            tokio::select! {
                r = rx.changed() => if r.is_err() { return },
                () = publisher => {}
                () = subscriber => {}
            }
        }
    }

    /// Puts into `key` the identity the roster holds under it, in place;
    /// whether it holds one. `key`'s own buffer is used.
    pub(crate) fn readdress(&self, key: &mut String) -> bool {
        let r = lock(&self.roster);
        match r.peers.get(key.as_str()) {
            Some(identity) if !identity.is_empty() => {
                key.clear();
                key.push_str(identity);
                true
            }
            _ => false,
        }
    }

    /// The sid the roster holds for `identity`, handed to `f`.
    pub(crate) fn with_sid_of<R>(&self, identity: &str, f: impl FnOnce(&str) -> R) -> Option<R> {
        lock(&self.roster)
            .peers
            .iter()
            .find(|(_, held)| *held == identity)
            .map(|(sid, _)| f(sid))
    }

    /// The sid the roster holds for `identity`.
    #[cfg(test)]
    pub(crate) fn sid_of(&self, identity: &str) -> Option<String> {
        lock(&self.roster)
            .peers
            .iter()
            .find(|(_, held)| *held == identity)
            .map(|(sid, _)| sid.clone())
    }

    /// The key the peer id `name` stands for, among every key this attempt
    /// has had in its roster (`keyOf`). Go caches the names; here each one is
    /// asked for when a peer is confirmed or addressed, which is rare.
    pub(crate) fn key_of(&self, name: &str, name_of: &dyn Fn(&str) -> String) -> Option<String> {
        let r = lock(&self.roster);
        r.peers
            .keys()
            .chain(r.left.iter())
            .find(|key| name_of(key) == name)
            .cloned()
    }

    /// `roomDest`: where a payload to `dest` goes. One to the room goes, on a
    /// client, to the server it confirmed while that server is in the room.
    pub(crate) fn room_dest(&self, dest: Vec<String>) -> Vec<String> {
        if !dest.is_empty() {
            return dest;
        }
        let bound = self.confirmed();
        if bound.is_empty() || !self.in_room(&bound) {
            return Vec::new();
        }
        vec![bound]
    }

    /// `windowKey`: the one participant a payload is addressed to, none for
    /// the room, several participants or one that has left.
    pub(crate) fn window_key(&self, dest: &[String]) -> String {
        match dest {
            [one] if !self.has_left(one) => one.clone(),
            _ => String::new(),
        }
    }

    /// `forgetRelayPeer`: ends the window toward `key` and everything this
    /// attempt knew of it.
    pub(crate) fn forget_relay_peer(&self, key: &str) {
        lock(&self.win).reset(key);
        lock(&self.relay_peers).1.remove(key);
    }

    fn relay_peer<'a>(
        state: &'a mut (u32, HashMap<String, RelayPeer>),
        id: &str,
    ) -> &'a mut RelayPeer {
        let (seq, peers) = state;
        peers.entry(id.to_owned()).or_insert_with(|| {
            *seq += 1;
            RelayPeer {
                ordinal: *seq,
                speaks: false,
                marks: VecDeque::new(),
                rtt: Duration::ZERO,
                since: None,
                echoed: 0,
                delivered: 0,
            }
        })
    }

    /// `noteSpeaker`.
    pub(crate) fn note_speaker(&self, id: &str) -> bool {
        let mut st = lock(&self.relay_peers);
        let p = Self::relay_peer(&mut st, id);
        if p.speaks {
            return false;
        }
        p.speaks = true;
        olc_net::debug!(
            "{}: peer {} speaks the relay window",
            self.cfg.prefix,
            p.ordinal
        );
        true
    }

    /// `Marks`: the server this session confirmed, or a peer that has spoken
    /// the window.
    pub(crate) fn marks(&self, key: &str) -> bool {
        if *lock(&self.confirmed) == key {
            return true;
        }
        lock(&self.relay_peers).1.get(key).is_some_and(|p| p.speaks)
    }

    /// `noteMark`.
    pub(crate) fn note_mark(&self, key: &str, counter: u64, now: Instant) {
        let mut st = lock(&self.relay_peers);
        let p = Self::relay_peer(&mut st, key);
        if p.marks.len() >= WINDOW_MARKS_KEPT {
            p.marks.pop_front();
        }
        p.marks.push_back((counter, now));
    }

    /// `noteEcho`.
    pub(crate) fn note_echo(&self, key: &str, counter: u64, turned_on: bool, now: Instant) {
        let prefix = self.cfg.prefix;
        let size = lock(&self.win).size(key);
        let mut st = lock(&self.relay_peers);
        let p = Self::relay_peer(&mut st, key);
        if turned_on {
            olc_net::debug!(
                "{prefix}: peer {} echoes marks - relay window on",
                p.ordinal
            );
        }
        while let Some(&(c, at)) = p.marks.front() {
            if c > counter {
                break;
            }
            if c == counter {
                p.rtt = now.saturating_duration_since(at);
            }
            p.marks.pop_front();
        }
        let Some(since) = p.since else {
            p.since = Some(now);
            p.echoed = counter;
            return;
        };
        p.delivered = p.delivered.wrapping_add(counter.wrapping_sub(p.echoed));
        p.echoed = counter;
        let elapsed = now.saturating_duration_since(since);
        if elapsed >= WINDOW_REPORT_EVERY {
            #[allow(clippy::cast_precision_loss)]
            let rate = p.delivered as f64 / elapsed.as_secs_f64() / 1000.0;
            olc_net::debug!(
                "{prefix}: relay window to peer {}: {rate:.1} kB/s delivered, echo rtt {}ms, window {} KiB",
                p.ordinal,
                p.rtt.as_millis(),
                size >> 10
            );
            p.since = Some(now);
            p.delivered = 0;
        }
    }

    /// `dropLossy`: one datagram thrown away over a budget, said every so
    /// often.
    pub(crate) fn drop_lossy(&self) {
        let n = self.lossy_drops.fetch_add(1, Ordering::Relaxed) + 1;
        if n % LOSSY_DROP_LOG_EVERY == 1 {
            olc_net::debug!(
                "{}: the lossy lane or a relay window is over its budget, {n} datagrams dropped",
                self.cfg.prefix
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn entry<'a>(sid: &'a str, identity: &'a str, state: &'a str) -> Participant<'a> {
        Participant {
            sid,
            identity,
            state,
        }
    }

    fn active<'a>(sid: &'a str, identity: &'a str) -> [Participant<'a>; 1] {
        [entry(sid, identity, "ACTIVE")]
    }

    /// The keys an engine was told of: departures, then arrivals.
    type Told = (Arc<Mutex<Vec<String>>>, Arc<Mutex<Vec<String>>>);

    fn watched(by_sid: bool) -> (Plane, Told) {
        let told = Told::default();
        let (departed, arrived) = told.clone();
        let mut cfg = Config::new("bitrix24");
        cfg.by_sid = by_sid;
        cfg.on_depart = Some(Arc::new(move |k: &str| lock(&departed).push(k.to_owned())));
        cfg.on_arrive = Some(Arc::new(move |k: &str| lock(&arrived).push(k.to_owned())));
        (Plane::new(cfg), told)
    }

    /// A roster that is full takes nobody new from the room's lists, keeps who
    /// it has and has room again when one leaves.
    #[test]
    fn a_roster_is_bounded() {
        let mut cfg = Config::new("bitrix24");
        cfg.by_sid = true;
        cfg.peers_kept = 3;
        let plane = Plane::new(cfg);
        for i in 0..5 {
            let (sid, identity) = (format!("PA_{i}"), format!("u{i}"));
            plane.apply_participants(active(&sid, &identity));
        }
        assert_eq!(plane.remote_count(), 3);
        assert_eq!(plane.sid_of("u0").as_deref(), Some("PA_0"));
        assert_eq!(plane.sid_of("u4"), None);
        // A new sid under a held identity takes the old one's place.
        plane.note("PA_2b", "u2");
        assert_eq!(plane.sid_of("u2").as_deref(), Some("PA_2b"));
        plane.depart("PA_0");
        plane.note("PA_9", "u9");
        assert_eq!(plane.sid_of("u9").as_deref(), Some("PA_9"));
    }

    fn full_roster(cap: usize) -> Plane {
        let mut cfg = Config::new("bitrix24");
        cfg.by_sid = true;
        cfg.peers_kept = cap;
        let plane = Plane::new(cfg);
        for i in 0..cap {
            let (sid, identity) = (format!("PA_{i}"), format!("u{i}"));
            plane.apply_participants(active(&sid, &identity));
        }
        plane
    }

    /// The host is listed after a roster's worth of others: once it speaks it
    /// is held, and once confirmed nobody who speaks after it takes its place.
    #[test]
    fn a_full_roster_never_keeps_the_host_out() {
        let plane = full_roster(3);
        plane.apply_participants(active("PA_host", "host"));
        assert_eq!(plane.sid_of("host"), None);
        plane.note("PA_host", "host");
        assert_eq!(plane.sid_of("host").as_deref(), Some("PA_host"));
        "PA_host".clone_into(&mut lock(&plane.confirmed));
        for i in 0..20 {
            plane.note(&format!("PA_x{i}"), &format!("x{i}"));
            assert_eq!(plane.sid_of("host").as_deref(), Some("PA_host"));
            assert_eq!(plane.remote_count(), 3);
        }
    }

    /// A sid over a capped roster's bound under a held identity leaves the
    /// held one as it was.
    #[test]
    fn a_name_over_its_bound_supersedes_nobody() {
        let plane = full_roster(3);
        let long = "s".repeat(CAPPED_NAME_LEN + 1);
        plane.note(&long, "u1");
        plane.apply_participants(active(&long, "u1"));
        assert_eq!(plane.sid_of("u1").as_deref(), Some("PA_1"));
        assert!(!plane.has_left("PA_1"));
    }

    /// One per participant that has spoken in the room; its marks are
    /// bounded by `WINDOW_MARKS_KEPT`.
    #[test]
    fn a_relay_peer_stays_small() {
        assert!(
            size_of::<RelayPeer>() <= 96,
            "RelayPeer is {} bytes",
            size_of::<RelayPeer>()
        );
    }

    #[test]
    fn the_roster_forgets_the_oldest_departure_first() {
        let mut r = Roster::default();
        for i in 0..=LEFT_KEPT {
            r.depart(&format!("p{i}"));
        }
        assert_eq!(r.left.len(), LEFT_KEPT);
        assert!(!r.has_left("p0"));
        assert!(r.has_left(&format!("p{LEFT_KEPT}")));
    }

    #[test]
    fn a_send_goes_to_the_confirmed_peer_only_while_it_is_in_the_room() {
        let g = Plane::new(Config::new("salutejazz"));
        assert!(g.room_dest(Vec::new()).is_empty());
        "srv".clone_into(&mut lock(&g.confirmed));
        assert!(g.room_dest(Vec::new()).is_empty(), "not in the room yet");
        g.note_peer("srv");
        assert_eq!(g.room_dest(Vec::new()), vec!["srv".to_owned()]);
        assert_eq!(g.window_key(&["srv".to_owned()]), "srv");
        lock(&g.roster).depart("srv");
        assert!(g.room_dest(Vec::new()).is_empty());
        assert_eq!(g.window_key(&["srv".to_owned()]), "");
        g.note_peer("srv");
        assert!(
            !g.in_room("srv"),
            "a departed identity does not come back from a packet"
        );
    }

    /// The first hello's wait: until another participant is in the roster
    /// (the join's list, a roster update, a sender seen in data) and this
    /// attempt's data path is up (the publisher's and the subscriber's
    /// reliable lanes), with no fixed delay; an empty roster holds it again.
    #[tokio::test]
    async fn the_first_hello_waits_for_a_participant_and_the_data_path() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let settling = |g: &Arc<Plane>| {
                let g = g.clone();
                tokio::spawn(async move { g.wait_peer_settled().await })
            };
            let pause = || tokio::time::sleep(Duration::from_millis(100));

            let g = Arc::new(Plane::new(Config::new("salutejazz")));
            let wait = settling(&g);
            pause().await;
            assert!(!wait.is_finished(), "settled with nobody in the room");
            g.apply_participants(active("PA_srv", "srv"));
            pause().await;
            assert!(!wait.is_finished(), "settled before the data path was up");
            assert!(g.channel_open(true, crate::LABEL_RELIABLE));
            pause().await;
            assert!(!wait.is_finished(), "settled with the subscriber lane down");
            assert!(g.channel_open(false, crate::LABEL_RELIABLE));
            // Up and somebody there: at once, no fixed delay.
            let up = tokio::time::Instant::now();
            wait.await.unwrap();
            assert!(
                up.elapsed() < Duration::from_millis(50),
                "{:?}",
                up.elapsed()
            );

            // It left (the SFU's roster): nobody again, so the wait goes on.
            g.apply_participants([entry("PA_srv", "srv", STATE_DISCONNECTED)]);
            let wait = settling(&g);
            pause().await;
            assert!(!wait.is_finished(), "settled after the room emptied");
            // A sender seen in data counts as an arrival.
            g.note_peer("srv2");
            wait.await.unwrap();

            // `participant-left` empties it as well.
            g.depart("srv2");
            let wait = settling(&g);
            pause().await;
            assert!(!wait.is_finished(), "settled after participant-left");
            g.apply_participants(active("PA_srv3", "srv3"));
            wait.await.unwrap();
        })
        .await
        .expect("a settle wait did not end");
    }

    /// `TestTheRosterReportsDepartures`.
    #[test]
    fn a_departure_is_reported_once() {
        let (g, (departed, _)) = watched(false);
        let list = [
            entry("PA_7700771", "7700771", STATE_DISCONNECTED),
            entry("PA_7700772", "7700772", "ACTIVE"),
        ];
        g.apply_participants(list);
        g.apply_participants(list);
        g.depart("7700771");
        assert_eq!(*lock(&departed), ["7700771"]);
    }

    /// `TestBySIDAMemberThatRejoinsIsANewMember`, the roster's half.
    #[test]
    fn by_sid_a_member_that_rejoins_is_a_new_member() {
        let (g, (departed, _)) = watched(true);
        g.set_local("PA_7700770");
        g.apply_participants(active("PA_7700771", "7700771"));
        assert!(g.in_room("PA_7700771"));
        g.apply_participants(active("PA_7700771b", "7700771"));
        assert_eq!(*lock(&departed), ["PA_7700771"]);
        assert!(!g.in_room("PA_7700771"));
        g.apply_participants([entry("PA_7700771", "7700771", STATE_DISCONNECTED)]);
        g.apply_participants(active("PA_7700771", "7700771"));
        assert_eq!(lock(&departed).len(), 1);
        assert!(g.in_room("PA_7700771b") && !g.in_room("PA_7700771"));
        assert_eq!(g.remote_count(), 1);
    }

    /// `TestASidFirstHeardInAPacketRetiresTheOldOne`, the roster's half.
    #[test]
    fn a_sid_first_heard_in_a_packet_retires_the_old_one() {
        let (g, (departed, _)) = watched(true);
        g.apply_participants(active("PA_7700771", "7700771"));
        g.note("PA_7700771b", "7700771");
        assert_eq!(*lock(&departed), ["PA_7700771"]);
        assert!(!g.in_room("PA_7700771"));
    }

    /// `TestANewcomerArrivesOnce`: the roster and a packet can each be the
    /// first to name a member.
    #[test]
    fn a_newcomer_arrives_once() {
        let (g, (_, arrived)) = watched(true);
        g.apply_participants(active("PA_7700771", "7700771"));
        g.apply_participants(active("PA_7700771", "7700771"));
        g.note("PA_7700772", "7700772");
        g.apply_participants(active("PA_7700772", "7700772"));
        assert_eq!(*lock(&arrived), ["PA_7700771", "PA_7700772"]);
    }

    /// This end is never its own peer, by identity or by sid.
    #[test]
    fn this_end_is_never_its_own_peer() {
        for (by_sid, local) in [(false, "7700770"), (true, "PA_7700770")] {
            let (g, (_, arrived)) = watched(by_sid);
            g.set_local(local);
            g.apply_participants(active("PA_7700770", "7700770"));
            g.note(local, "");
            assert!(!g.has_remote());
            assert!(lock(&arrived).is_empty());
        }
    }
}
