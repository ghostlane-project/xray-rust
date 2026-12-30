// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! One TURN host per attempt (`internal/engine/jitsi/turnhosts.go`).
//!
//! A relayed candidate does not say which TURN server it came from, so a
//! signal session offers one TURN host per attempt: a relay pair is then that
//! host's. A host whose relay pair never brought SCTP up (or whose ICE never
//! connected) is left out of the next attempts. The rotation lives on the
//! session and so outlives a rejoin; it is keyed by host name, so a fresh
//! list that names hosts it never saw offers the first of them, and a
//! skipped host stays skipped whether a later list names it or not.
//!
//! Memory: the skipped set holds one lower-cased host name per host the
//! focus ever advertised to this session (a handful: the extdisco answer
//! is bounded by [`crate::ice::MAX_SERVICES`] services per join); the
//! current list is replaced at every offer.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use olc_rtc::peer::PathKind;

use crate::ice::IceServer;

/// How long a relay pair may take to bring SCTP up (`relaySCTPDeadline`), and
/// how long the bridge may then take to answer over it.
pub const RELAY_SCTP_DEADLINE: Duration = Duration::from_secs(5);

/// The line (after `jitsi: `) written when ICE connected over a relay pair;
/// the gate reads it. Once per attempt, never an address.
pub const RELAY_PAIR_LOG: &str = "ICE connected over a relay pair";

/// The line (after `jitsi: `) written when ICE connected over any other
/// pair. Once per attempt, never an address.
pub const DIRECT_PAIR_LOG: &str = "ICE connected over a direct pair";

/// The port of TLS TURN the test hook keeps.
const TLS_PORT_443: &str = "443";

/// How often the pair's kind is asked for once ICE connected, and for how
/// long at most.
pub const PATH_POLL: Duration = Duration::from_millis(50);
/// The most the pair's kind is waited for.
pub const PATH_WAIT: Duration = Duration::from_secs(1);

/// The environment variable of the test hook.
pub const ICE_RELAY_ENV: &str = "OLCRTC_TEST_ICE_RELAY";

/// The line a build with the hook writes when the hook turns relay-only on;
/// the gate counts its relay client's cell only when the log holds it.
pub const ICE_RELAY_LINE: &str = "testhooks: ICE is relay-only over turns:443";

/// Go's `net.SplitHostPort` for what a URL's authority can be: `host:port`
/// or `[v6]:port`; anything else is an error.
fn split_host_port(s: &str) -> Option<(&str, &str)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        return (!port.contains(':')).then_some((host, port));
    }
    let (host, port) = s.split_once(':')?;
    (!host.contains(':') && !port.contains(':') && !host.contains(['[', ']']))
        .then_some((host, port))
}

/// The lower-cased host and the port of a `turn:` or `turns:` URL (the port
/// is empty when the URL names none); `None` for any other URL.
#[must_use]
pub fn turn_url_host_port(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once(':')?;
    if !scheme.eq_ignore_ascii_case("turn") && !scheme.eq_ignore_ascii_case("turns") {
        return None;
    }
    let rest = rest.split_once('?').map_or(rest, |(r, _)| r);
    Some(match split_host_port(rest) {
        Some((h, p)) => (h.to_lowercase(), p.to_owned()),
        None => (rest.to_lowercase(), String::new()),
    })
}

/// The host of a TURN URL, `None` for another URL or one with no host
/// (`turnURLHost` is `""` for both).
fn turn_host(url: &str) -> Option<String> {
    turn_url_host_port(url)
        .map(|(h, _)| h)
        .filter(|h| !h.is_empty())
}

/// Every non-TURN URL, and the TURN URLs `keep` accepts; a server left with
/// no URL is dropped (`filterTURN`).
fn filter_turn(servers: &[IceServer], keep: impl Fn(&str) -> bool) -> Vec<IceServer> {
    servers
        .iter()
        .filter_map(|s| {
            let urls: Vec<String> = s
                .urls
                .iter()
                .filter(|u| turn_host(u).is_none() || keep(u))
                .cloned()
                .collect();
            (!urls.is_empty()).then(|| IceServer {
                urls,
                username: s.username.clone(),
                credential: s.credential.clone(),
            })
        })
        .collect()
}

/// Chooses the one TURN host an attempt offers. The skipped set is never
/// pruned: a host stays skipped when a later list leaves it out, and comes
/// back skipped when a list names it again; the set is cleared only when
/// every host of the current list is skipped.
#[derive(Debug, Default)]
pub struct TurnRotation {
    skipped: BTreeSet<String>,
    current: Vec<String>,
}

impl TurnRotation {
    /// An empty rotation.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Keeps every non-TURN URL and the TURN URLs of one host: the first, in
    /// the order offered, that is not skipped. Returns the servers and that
    /// host (`None` when the list names no TURN host). When every host of
    /// the list is skipped the set is cleared and the first host is offered
    /// again.
    pub fn offer(&mut self, servers: &[IceServer]) -> (Vec<IceServer>, Option<String>) {
        let mut hosts: Vec<String> = Vec::new();
        for s in servers {
            for u in &s.urls {
                if let Some(h) = turn_host(u) {
                    if !hosts.contains(&h) {
                        hosts.push(h);
                    }
                }
            }
        }
        self.current.clone_from(&hosts);
        if hosts.is_empty() {
            return (servers.to_vec(), None);
        }
        let chosen = match hosts.iter().find(|h| !self.skipped.contains(*h)) {
            Some(h) => h.clone(),
            None => {
                self.skipped.clear();
                hosts[0].clone()
            }
        };
        let kept = filter_turn(servers, |u| {
            turn_host(u).as_deref() == Some(chosen.as_str())
        });
        (kept, Some(chosen))
    }

    /// Skips `host`, the one an attempt was offered, and says how many hosts
    /// of the current list are now left out of how many it names. A call
    /// from a past attempt names that attempt's host, so it cannot skip
    /// another's.
    pub fn fail(&mut self, host: &str) -> (usize, usize) {
        if host.is_empty() {
            return (0, 0);
        }
        self.skipped.insert(host.to_owned());
        let left = self
            .current
            .iter()
            .filter(|h| self.skipped.contains(*h))
            .count();
        (left, self.current.len())
    }

    /// The hosts now left out, sorted.
    #[must_use]
    pub fn skipped_hosts(&self) -> Vec<String> {
        self.skipped.iter().cloned().collect()
    }
}

/// What a stalled relay pair did (after `jitsi: `): the engine's words for one
/// that never opened the bridge channel, our own for one that fell silent then.
#[must_use]
pub fn stalled_text(bridge_open: bool) -> String {
    let secs = RELAY_SCTP_DEADLINE.as_secs();
    if bridge_open {
        format!("the relay pair opened the bridge channel and carried no answer for {secs}s")
    } else {
        format!("the relay pair carried no SCTP for {secs}s")
    }
}

/// What the next attempt will do (`nextHostText`).
#[must_use]
pub fn next_host_text(skipped: usize, of: usize) -> String {
    if of <= 1 {
        "the only TURN host is tried again".to_owned()
    } else if skipped >= of {
        "every TURN host failed, starting over".to_owned()
    } else {
        format!("another TURN host next attempt ({skipped} of {of} left out)")
    }
}

/// One peer connection's try: the TURN host it was offered (`None` for
/// none), whether its ICE ever connected, whether its bridge channel opened and
/// was answered on, whether it has been blamed and whether its pair line was
/// written. The ICE handling, the relay watch and the bridge wait of the attempt
/// hold it, never the session's current one.
#[derive(Debug)]
pub struct Attempt {
    /// The TURN host the attempt was offered.
    pub host: Option<String>,
    blamed: AtomicBool,
    connected: AtomicBool,
    pair_logged: AtomicBool,
    bridge_open: AtomicBool,
    bridge_answered: AtomicBool,
}

impl Attempt {
    /// An attempt offered `host`.
    #[must_use]
    pub fn new(host: Option<String>) -> Self {
        Self {
            host,
            blamed: AtomicBool::new(false),
            connected: AtomicBool::new(false),
            pair_logged: AtomicBool::new(false),
            bridge_open: AtomicBool::new(false),
            bridge_answered: AtomicBool::new(false),
        }
    }

    /// ICE connected, at any time: the first call says `true`.
    pub fn mark_connected(&self) -> bool {
        !self.connected.swap(true, Ordering::AcqRel)
    }

    /// Whether ICE ever connected.
    #[must_use]
    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// Takes the right to write the pair line: `true` once.
    pub fn take_pair_line(&self) -> bool {
        !self.pair_logged.swap(true, Ordering::AcqRel)
    }

    /// Whether the pair line was written.
    #[must_use]
    pub fn pair_logged(&self) -> bool {
        self.pair_logged.load(Ordering::Acquire)
    }

    /// The bridge channel opened.
    pub fn mark_bridge_open(&self) {
        self.bridge_open.store(true, Ordering::Release);
    }

    /// Whether the bridge channel opened.
    #[must_use]
    pub fn bridge_open(&self) -> bool {
        self.bridge_open.load(Ordering::Acquire)
    }

    /// The bridge said its hello over the channel.
    pub fn mark_bridge_answered(&self) {
        self.bridge_answered.store(true, Ordering::Release);
    }

    /// Whether the bridge said its hello over the channel.
    #[must_use]
    pub fn bridge_answered(&self) -> bool {
        self.bridge_answered.load(Ordering::Acquire)
    }
}

/// Skips the attempt's host, once for the attempt: how many hosts are left
/// out of how many, or `None` when the attempt had no host or was blamed
/// already.
pub fn blame(rot: &Mutex<TurnRotation>, a: &Attempt) -> Option<(usize, usize)> {
    let host = a.host.as_deref()?;
    if a.blamed.swap(true, Ordering::AcqRel) {
        return None;
    }
    Some(
        rot.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fail(host),
    )
}

/// What the relay watch asks of a peer connection.
pub trait RelayProbe: Sync {
    /// The kind of the nominated pair, once media went out on it.
    fn path(&self) -> Option<PathKind>;
    /// The bridge channel is open: the sign SCTP is up (str0m reports no
    /// SCTP state).
    fn bridge_open(&self) -> bool;
    /// The bridge said its hello over the channel: the sign the pair carries.
    /// A relay host can lose every packet once the channel is open.
    fn bridge_answered(&self) -> bool;
}

/// How a relay watch ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchEnd {
    /// The bridge answered in time.
    BridgeUp,
    /// A deadline passed: the bridge channel did not open, or the bridge did
    /// not answer over it.
    Stalled,
    /// The attempt ended first.
    Ended,
}

/// Whether the pair a signal session's ICE connected over is watched: a
/// relay pair, of a signal session, whose bridge has not answered yet.
#[must_use]
pub fn watches(path: Option<PathKind>, signal_session: bool, bridge_answered: bool) -> bool {
    path == Some(PathKind::Relay) && signal_session && !bridge_answered
}

/// Waits for the bridge over a relay pair: `deadline` for its channel to open,
/// and as long again, from there, for its hello. How it ended. The bridge is
/// looked at every [`PATH_POLL`]; `ended` is the attempt's end.
pub async fn watch_relay_pair(
    p: &dyn RelayProbe,
    deadline: Duration,
    ended: impl Future<Output = ()>,
) -> WatchEnd {
    let limit = tokio::time::sleep(deadline);
    tokio::pin!(limit);
    tokio::pin!(ended);
    let mut open = false;
    loop {
        if p.bridge_answered() {
            return WatchEnd::BridgeUp;
        }
        if !open && p.bridge_open() {
            open = true;
            limit.as_mut().reset(tokio::time::Instant::now() + deadline);
        }
        tokio::select! {
            biased;
            () = &mut ended => return WatchEnd::Ended,
            () = &mut limit => {
                if p.bridge_answered() {
                    return WatchEnd::BridgeUp;
                }
                if open || !p.bridge_open() {
                    return WatchEnd::Stalled;
                }
            }
            () = tokio::time::sleep(PATH_POLL) => {}
        }
    }
}

/// The servers whose URLs are `turns:` ones on port 443, whatever their
/// transport; a server left with none is dropped (`turnsOn443Only`).
#[must_use]
pub fn turns_on_443_only(servers: &[IceServer]) -> Vec<IceServer> {
    servers
        .iter()
        .filter_map(|s| {
            let urls: Vec<String> = s
                .urls
                .iter()
                .filter(|u| {
                    u.to_lowercase().starts_with("turns:")
                        && turn_url_host_port(u).is_some_and(|(_, port)| port == TLS_PORT_443)
                })
                .cloned()
                .collect();
            (!urls.is_empty()).then(|| IceServer {
                urls,
                username: s.username.clone(),
                credential: s.credential.clone(),
            })
        })
        .collect()
}

/// The hook's decision for the variable's value (`ICERelayTURNS443`):
/// `turns443` writes [`ICE_RELAY_LINE`] and is on; another non-empty value is
/// written and ignored, so a mistyped mode does not pass for a relay run.
#[cfg(feature = "ice-test-relay")]
fn hook_from(value: Option<&str>) -> bool {
    match value {
        None | Some("") => false,
        Some("turns443") => {
            olc_net::info!("{ICE_RELAY_LINE}");
            true
        }
        Some(v) => {
            olc_net::info!("testhooks: {ICE_RELAY_ENV}={v:?} ignored");
            false
        }
    }
}

/// Whether the test hook narrows this attempt to relay-only over
/// `turns:443`: with the cargo feature `ice-test-relay`, the variable is read
/// at each attempt. Without it this is `false` and nothing is read.
#[cfg(feature = "ice-test-relay")]
#[must_use]
pub fn ice_relay_turns443() -> bool {
    hook_from(std::env::var(ICE_RELAY_ENV).ok().as_deref())
}

/// Without the feature the hook is off and reads nothing.
#[cfg(not(feature = "ice-test-relay"))]
#[must_use]
pub const fn ice_relay_turns443() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn srv(urls: &[&str]) -> IceServer {
        IceServer {
            urls: urls.iter().map(|u| (*u).to_owned()).collect(),
            username: "u".into(),
            credential: "p".into(),
        }
    }

    fn list() -> Vec<IceServer> {
        vec![
            srv(&["stun:stun.acme.example:3478"]),
            srv(&[
                "turn:turn1.acme.example:34788?transport=udp",
                "turns:turn1.acme.example:443?transport=tcp",
            ]),
            srv(&["turn:Turn2.acme.example:34788?transport=udp"]),
            srv(&["turns:turn3.acme.example:5349"]),
        ]
    }

    fn urls(servers: &[IceServer]) -> Vec<String> {
        servers.iter().flat_map(|s| s.urls.clone()).collect()
    }

    #[test]
    fn host_and_port_of_a_turn_url() {
        let hp = |u: &str| turn_url_host_port(u);
        let s = |h: &str, p: &str| Some((h.to_owned(), p.to_owned()));
        assert_eq!(
            hp("turn:Turn1.Acme.Example:3478?transport=udp"),
            s("turn1.acme.example", "3478")
        );
        assert_eq!(
            hp("TURNS:turn1.acme.example:443"),
            s("turn1.acme.example", "443")
        );
        assert_eq!(hp("turns:turn1.acme.example"), s("turn1.acme.example", ""));
        assert_eq!(hp("turn:[2001:db8::1]:443"), s("2001:db8::1", "443"));
        assert_eq!(hp("stun:stun.acme.example:3478"), None);
        assert_eq!(hp("no-colon"), None);
    }

    #[test]
    fn one_host_per_attempt_in_list_order() {
        let mut rot = TurnRotation::new();
        let (kept, host) = rot.offer(&list());
        assert_eq!(host.as_deref(), Some("turn1.acme.example"));
        assert_eq!(
            urls(&kept),
            [
                "stun:stun.acme.example:3478",
                "turn:turn1.acme.example:34788?transport=udp",
                "turns:turn1.acme.example:443?transport=tcp",
            ],
            "every non-TURN URL and one host's TURN URLs, in order"
        );
        // No credentials are lost with the filtering.
        assert!(kept
            .iter()
            .all(|s| s.username == "u" && s.credential == "p"));
        // Nothing blamed: the same host again.
        assert_eq!(rot.offer(&list()).1.as_deref(), Some("turn1.acme.example"));
        // A list with no TURN host is given back whole.
        let plain = vec![srv(&["stun:stun.acme.example:3478"])];
        let (kept, host) = rot.offer(&plain);
        assert_eq!((kept, host), (plain, None));
    }

    #[test]
    fn a_failed_host_is_skipped_next_attempt() {
        let mut rot = TurnRotation::new();
        rot.offer(&list());
        assert_eq!(rot.fail("turn1.acme.example"), (1, 3));
        assert_eq!(rot.offer(&list()).1.as_deref(), Some("turn2.acme.example"));
        assert_eq!(rot.fail("turn2.acme.example"), (2, 3));
        assert_eq!(rot.offer(&list()).1.as_deref(), Some("turn3.acme.example"));
        assert_eq!(
            rot.skipped_hosts(),
            ["turn1.acme.example", "turn2.acme.example"]
        );
        assert_eq!(rot.fail(""), (0, 0), "an attempt with no host blames none");
    }

    #[test]
    fn when_every_host_is_skipped_the_set_clears() {
        let mut rot = TurnRotation::new();
        rot.offer(&list());
        for h in [
            "turn1.acme.example",
            "turn2.acme.example",
            "turn3.acme.example",
        ] {
            rot.fail(h);
        }
        assert_eq!(rot.skipped_hosts().len(), 3);
        let (_, host) = rot.offer(&list());
        assert_eq!(host.as_deref(), Some("turn1.acme.example"));
        assert!(rot.skipped_hosts().is_empty());
    }

    #[test]
    fn a_skipped_host_stays_skipped_when_a_later_list_leaves_it_out() {
        let mut rot = TurnRotation::new();
        rot.offer(&list());
        rot.fail("turn1.acme.example");
        // A fresh list that does not name it: its first host.
        let other = vec![
            srv(&["turn:turn4.acme.example:3478"]),
            srv(&["turn:turn2.acme.example:3478"]),
        ];
        assert_eq!(rot.offer(&other).1.as_deref(), Some("turn4.acme.example"));
        assert_eq!(rot.skipped_hosts(), ["turn1.acme.example"], "never pruned");
        // The first list again: the skipped host comes back skipped.
        assert_eq!(rot.offer(&list()).1.as_deref(), Some("turn2.acme.example"));
    }

    #[test]
    fn a_past_attempt_cannot_skip_a_newer_attempts_host() {
        let rot = Mutex::new(TurnRotation::new());
        let first = Attempt::new(rot.lock().unwrap().offer(&list()).1);
        assert!(blame(&rot, &first).is_some());
        let second = Attempt::new(rot.lock().unwrap().offer(&list()).1);
        assert_eq!(second.host.as_deref(), Some("turn2.acme.example"));
        // The first attempt blames late, again: it names its own host only
        // and only once.
        assert_eq!(blame(&rot, &first), None);
        assert_eq!(rot.lock().unwrap().skipped_hosts(), ["turn1.acme.example"]);
        assert_eq!(blame(&rot, &second), Some((2, 3)));
    }

    #[test]
    fn a_host_is_blamed_once_per_attempt() {
        let rot = Mutex::new(TurnRotation::new());
        let a = Attempt::new(rot.lock().unwrap().offer(&list()).1);
        assert_eq!(blame(&rot, &a), Some((1, 3)));
        assert_eq!(blame(&rot, &a), None);
        // An attempt with no host is never blamed.
        let none = Attempt::new(None);
        assert_eq!(blame(&rot, &none), None);
    }

    /// The words of `turnhosts.go:255-262`.
    #[test]
    fn the_next_host_text_is_gos() {
        assert_eq!(next_host_text(0, 0), "the only TURN host is tried again");
        assert_eq!(next_host_text(1, 1), "the only TURN host is tried again");
        assert_eq!(
            next_host_text(2, 2),
            "every TURN host failed, starting over"
        );
        assert_eq!(
            next_host_text(1, 3),
            "another TURN host next attempt (1 of 3 left out)"
        );
    }

    #[test]
    fn turns_443_only_keeps_tls_on_443() {
        let all = vec![
            srv(&["turn:turn1.acme.example:34788?transport=udp"]),
            srv(&[
                "turns:turn1.acme.example:443?transport=tcp",
                "TURNS:turn1.acme.example:443",
            ]),
            srv(&["turns:turn2.acme.example:5349"]),
            srv(&["stun:stun.acme.example:443"]),
            srv(&["turn:turn3.acme.example:443"]),
        ];
        let kept = turns_on_443_only(&all);
        assert_eq!(
            urls(&kept),
            [
                "turns:turn1.acme.example:443?transport=tcp",
                "TURNS:turn1.acme.example:443"
            ]
        );
        assert_eq!(kept.len(), 1, "a server left with no URL is dropped");
    }

    struct Probe {
        path: Option<PathKind>,
        open_after: Option<Duration>,
        answer_after: Option<Duration>,
        born: tokio::time::Instant,
    }

    impl RelayProbe for Probe {
        fn path(&self) -> Option<PathKind> {
            self.path
        }
        fn bridge_open(&self) -> bool {
            self.open_after.is_some_and(|d| self.born.elapsed() >= d)
        }
        fn bridge_answered(&self) -> bool {
            self.answer_after.is_some_and(|d| self.born.elapsed() >= d)
        }
    }

    /// A bridge that answers as soon as its channel is open.
    fn probe(path: Option<PathKind>, bridge_after: Option<Duration>) -> Probe {
        Probe {
            path,
            open_after: bridge_after,
            answer_after: bridge_after,
            born: tokio::time::Instant::now(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_pair_without_the_bridge_after_five_seconds_blames_and_ends_the_attempt() {
        let rot = Mutex::new(TurnRotation::new());
        let a = Attempt::new(rot.lock().unwrap().offer(&list()).1);
        let p = probe(Some(PathKind::Relay), None);
        assert!(watches(p.path(), true, p.bridge_answered()));
        let start = tokio::time::Instant::now();
        let end = watch_relay_pair(&p, RELAY_SCTP_DEADLINE, std::future::pending()).await;
        assert_eq!(end, WatchEnd::Stalled);
        assert_eq!(start.elapsed(), RELAY_SCTP_DEADLINE);
        // The caller's part: blame, and the words Go writes.
        let (skipped, of) = blame(&rot, &a).unwrap();
        assert_eq!(
            format!(
                "{} - {}",
                stalled_text(p.bridge_open()),
                next_host_text(skipped, of)
            ),
            "the relay pair carried no SCTP for 5s - another TURN host next attempt (1 of 3 left out)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_bridge_up_in_time_blames_nothing() {
        let p = probe(Some(PathKind::Relay), Some(Duration::from_secs(2)));
        let end = watch_relay_pair(&p, RELAY_SCTP_DEADLINE, std::future::pending()).await;
        assert_eq!(end, WatchEnd::BridgeUp);
        // The attempt ending first ends the watch with nothing blamed.
        let p = probe(Some(PathKind::Relay), None);
        let end = watch_relay_pair(&p, RELAY_SCTP_DEADLINE, async {
            tokio::time::sleep(Duration::from_secs(1)).await;
        })
        .await;
        assert_eq!(end, WatchEnd::Ended);
    }

    /// A relay host that loses everything once the channel is open is left as
    /// one that never carried a thing.
    #[tokio::test(start_paused = true)]
    async fn a_relay_pair_that_falls_silent_after_the_channel_opened_is_stalled_too() {
        let p = Probe {
            answer_after: None,
            ..probe(Some(PathKind::Relay), Some(Duration::from_secs(1)))
        };
        let start = tokio::time::Instant::now();
        let end = watch_relay_pair(&p, RELAY_SCTP_DEADLINE, std::future::pending()).await;
        assert_eq!(end, WatchEnd::Stalled);
        let took = start.elapsed();
        let from = Duration::from_secs(1) + RELAY_SCTP_DEADLINE;
        assert!(took >= from && took <= from + PATH_POLL, "{took:?}");
        assert_eq!(
            stalled_text(p.bridge_open()),
            "the relay pair opened the bridge channel and carried no answer for 5s"
        );
    }

    /// The answer has the deadline to itself: a slow path that took most of
    /// the first one to open the channel is not blamed for that.
    #[tokio::test(start_paused = true)]
    async fn the_bridge_s_answer_has_a_deadline_of_its_own() {
        let p = Probe {
            answer_after: Some(Duration::from_secs(9)),
            ..probe(Some(PathKind::Relay), Some(Duration::from_millis(4_990)))
        };
        let end = watch_relay_pair(&p, RELAY_SCTP_DEADLINE, std::future::pending()).await;
        assert_eq!(end, WatchEnd::BridgeUp);
        assert!(p.born.elapsed() >= Duration::from_secs(9));
    }

    #[test]
    fn a_direct_pair_is_not_watched() {
        assert!(!watches(Some(PathKind::DirectUdp), true, false));
        assert!(!watches(Some(PathKind::Tcp), true, false));
        assert!(!watches(None, true, false));
        // A plain session is never watched, nor a bridge that has answered.
        assert!(!watches(Some(PathKind::Relay), false, false));
        assert!(!watches(Some(PathKind::Relay), true, true));
        assert!(watches(Some(PathKind::Relay), true, false));
    }

    #[test]
    fn the_numbers_and_lines_are_the_engines() {
        let c = olc_interop::load_engine("jitsi/talk_constants.json");
        assert_eq!(
            RELAY_SCTP_DEADLINE.as_millis(),
            u128::from(c["relay_sctp_deadline_ms"].as_u64().unwrap())
        );
        assert_eq!(RELAY_PAIR_LOG, c["relay_pair_log"]);
        assert_eq!(DIRECT_PAIR_LOG, c["direct_pair_log"]);
        assert_eq!(ICE_RELAY_LINE, c["ice_relay_line"]);
        assert_eq!(ICE_RELAY_ENV, c["ice_relay_env"]);
    }

    #[cfg(feature = "ice-test-relay")]
    mod hook {
        use super::*;
        use crate::testlog::capture;

        #[test]
        fn the_hook_narrows_to_turns_443_and_relay_only() {
            let (on, lines) = capture(|| hook_from(Some("turns443")));
            assert!(on);
            assert!(
                lines.iter().any(|l| l.ends_with(ICE_RELAY_LINE)),
                "{lines:?}"
            );
            // Narrowing is the function above; both are applied by the
            // session in this order.
            let kept = turns_on_443_only(&list());
            assert_eq!(urls(&kept), ["turns:turn1.acme.example:443?transport=tcp"]);
        }

        #[test]
        fn a_mistyped_hook_is_said_and_ignored() {
            let (on, lines) = capture(|| hook_from(Some("turn443")));
            assert!(!on);
            assert!(
                lines
                    .iter()
                    .any(|l| l.ends_with("testhooks: OLCRTC_TEST_ICE_RELAY=\"turn443\" ignored")),
                "{lines:?}"
            );
            let (on, lines) = capture(|| hook_from(Some("")));
            assert!(!on && lines.is_empty());
            let (on, lines) = capture(|| hook_from(None));
            assert!(!on && lines.is_empty());
        }
    }

    #[cfg(not(feature = "ice-test-relay"))]
    #[test]
    fn the_hook_is_off_without_the_feature() {
        assert!(!ice_relay_turns443());
    }
}
